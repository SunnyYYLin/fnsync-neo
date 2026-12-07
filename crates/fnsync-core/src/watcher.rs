//! Event-driven local filesystem watcher (`notify` / `ReadDirectoryChangesW` on Windows).
//!
//! Uses coalesced debouncing and echo suppression with ZERO periodic full-disk polling loops
//! when idle (`docs/04-cfapi-sync-engine.md` §6.1).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::error::CoreResult;
use crate::filter::{normalize_rel_path, FilterEngine};

/// Configuration for [`FsWatcher`].
#[derive(Clone, Debug)]
pub struct FsWatcherConfig {
    /// Debounce window before flushing coalesced events (default `300ms`).
    pub debounce_window: Duration,
    /// Echo-suppression TTL for paths recently written by sync downloads (default `1500ms`).
    pub echo_ttl: Duration,
}

impl Default for FsWatcherConfig {
    fn default() -> Self {
        Self {
            debounce_window: Duration::from_millis(300),
            echo_ttl: Duration::from_millis(1500),
        }
    }
}

/// Coalesced local filesystem change emitted by [`FsWatcher`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalFsEvent {
    /// File or directory created.
    Create {
        /// Relative path using `/` separators.
        rel_path: String,
        /// `true` if directory.
        is_dir: bool,
    },
    /// File modified.
    Modify {
        /// Relative path using `/` separators.
        rel_path: String,
    },
    /// File or directory removed.
    Remove {
        /// Relative path using `/` separators.
        rel_path: String,
    },
    /// File or directory renamed/moved within the watch root.
    Rename {
        /// Source relative path.
        src_rel_path: String,
        /// Destination relative path.
        dst_rel_path: String,
        /// `true` if directory.
        is_dir: bool,
    },
}

/// Thread-safe echo suppressor preventing sync-induced local writes from re-triggering uploads.
#[derive(Clone, Debug)]
pub struct EchoSuppressor {
    ttl: Duration,
    entries: Arc<Mutex<HashMap<String, Instant>>>,
}

impl EchoSuppressor {
    /// Creates an [`EchoSuppressor`] with the given TTL.
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Marks `rel_path` as recently touched by the sync engine.
    pub fn suppress(&self, rel_path: &str) {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return;
        }
        if let Ok(mut map) = self.entries.lock() {
            map.insert(norm, Instant::now() + self.ttl);
        }
    }

    /// Returns `true` if `rel_path` is currently within its suppression window (lazily prunes expired).
    pub fn is_suppressed(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        let Ok(mut map) = self.entries.lock() else {
            return false;
        };
        let now = Instant::now();
        map.retain(|_, exp| *exp > now);
        map.contains_key(&norm)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CoalescedOp {
    Create { is_dir: bool },
    Modify,
    Remove,
}

/// Event-driven local directory watcher backed by `notify::RecommendedWatcher`.
pub struct FsWatcher {
    _watcher: RecommendedWatcher,
    echo: EchoSuppressor,
    shutdown_tx: watch::Sender<bool>,
    debouncer_task: Option<JoinHandle<()>>,
}

impl FsWatcher {
    /// Starts watching `root` recursively, returning the watcher handle and debounced event stream.
    ///
    /// When the filesystem is idle, the background task sleeps on `rx.recv().await` (0% CPU).
    pub fn start(
        root: PathBuf,
        filter: Arc<FilterEngine>,
        config: FsWatcherConfig,
    ) -> CoreResult<(Self, mpsc::UnboundedReceiver<Vec<LocalFsEvent>>)> {
        let (raw_tx, mut raw_rx) = mpsc::unbounded_channel::<notify::Result<Event>>();
        let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<LocalFsEvent>>();
        let echo = EchoSuppressor::new(config.echo_ttl);
        let echo_clone = echo.clone();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let mut watcher = notify::recommended_watcher(move |res| {
            let _ = raw_tx.send(res);
        })?;
        watcher.watch(&root, RecursiveMode::Recursive)?;

        let debounce_win = config.debounce_window;
        let max_debounce = Duration::from_secs(2).max(debounce_win);
        let debouncer_task = tokio::spawn(async move {
            let mut pending: BTreeMap<String, CoalescedOp> = BTreeMap::new();
            let mut rename_from: Option<String> = None;
            let mut pending_renames: Vec<LocalFsEvent> = Vec::new();

            loop {
                if *shutdown_rx.borrow_and_update() {
                    break;
                }
                if pending.is_empty() && pending_renames.is_empty() && rename_from.is_none() {
                    // Completely idle: park on channel recv without any timer tick.
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => break,
                        maybe = raw_rx.recv() => {
                            match maybe {
                                Some(Ok(ev)) => {
                                    ingest_event(&root, &filter, &echo_clone, ev, &mut pending, &mut rename_from, &mut pending_renames);
                                }
                                Some(Err(e)) => {
                                    tracing::warn!("fs watcher error: {e}");
                                }
                                None => break,
                            }
                        }
                    }
                    continue;
                }

                let burst_start = tokio::time::Instant::now();
                let max_deadline = burst_start + max_debounce;
                let mut deadline = (burst_start + debounce_win).min(max_deadline);
                loop {
                    if *shutdown_rx.borrow_and_update() {
                        return;
                    }
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => return,
                        maybe = raw_rx.recv() => {
                            match maybe {
                                Some(Ok(ev)) => {
                                    if ingest_event(&root, &filter, &echo_clone, ev, &mut pending, &mut rename_from, &mut pending_renames) {
                                        deadline = (tokio::time::Instant::now() + debounce_win).min(max_deadline);
                                    }
                                }
                                Some(Err(e)) => {
                                    tracing::warn!("fs watcher error: {e}");
                                }
                                None => return,
                            }
                        }
                        _ = tokio::time::sleep_until(deadline) => {
                            break;
                        }
                    }
                }

                // Flush coalesced batch.
                let mut batch = Vec::with_capacity(pending.len() + pending_renames.len());
                if let Some(orphan_src) = rename_from.take() {
                    batch.push(LocalFsEvent::Remove { rel_path: orphan_src });
                }
                batch.append(&mut pending_renames);
                for (rel_path, op) in std::mem::take(&mut pending) {
                    match op {
                        CoalescedOp::Create { is_dir } => {
                            batch.push(LocalFsEvent::Create { rel_path, is_dir });
                        }
                        CoalescedOp::Modify => {
                            batch.push(LocalFsEvent::Modify { rel_path });
                        }
                        CoalescedOp::Remove => {
                            batch.push(LocalFsEvent::Remove { rel_path });
                        }
                    }
                }
                if !batch.is_empty() && out_tx.send(batch).is_err() {
                    break;
                }
            }
        });

        Ok((
            Self {
                _watcher: watcher,
                echo,
                shutdown_tx,
                debouncer_task: Some(debouncer_task),
            },
            out_rx,
        ))
    }

    /// Returns a handle to the watcher's [`EchoSuppressor`] so downloads can suppress self-echoes.
    pub fn echo_suppressor(&self) -> EchoSuppressor {
        self.echo.clone()
    }

    /// Stops the filesystem watcher and background debouncer task cleanly.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(mut handle) = self.debouncer_task.take() {
            if tokio::time::timeout(Duration::from_secs(1), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
            }
        }
    }
}

impl Drop for FsWatcher {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.debouncer_task.take() {
            handle.abort();
        }
    }
}

fn ingest_event(
    root: &Path,
    filter: &FilterEngine,
    echo: &EchoSuppressor,
    ev: Event,
    pending: &mut BTreeMap<String, CoalescedOp>,
    rename_from: &mut Option<String>,
    pending_renames: &mut Vec<LocalFsEvent>,
) -> bool {
    use notify::event::{ModifyKind, RenameMode};

    // Handle paired Windows ReadDirectoryChangesW rename events.
    if let EventKind::Modify(ModifyKind::Name(mode)) = ev.kind {
        match mode {
            RenameMode::From => {
                if let Some(p) = ev.paths.first() {
                    if let Some(rel) = to_rel(root, p) {
                        if !echo.is_suppressed(&rel) {
                            *rename_from = Some(rel);
                            return true;
                        }
                    }
                }
                return false;
            }
            RenameMode::To => {
                if let Some(p) = ev.paths.first() {
                    if let Some(dst_rel) = to_rel(root, p) {
                        if echo.is_suppressed(&dst_rel) {
                            *rename_from = None;
                            return false;
                        }
                        let (is_dir, size, is_symlink) = probe_fs_meta(p);
                        if filter
                            .evaluate(&dst_rel, is_dir, size, is_symlink)
                            .is_ignored()
                        {
                            if let Some(src) = rename_from.take() {
                                pending.insert(src, CoalescedOp::Remove);
                                return true;
                            }
                            return false;
                        }
                        if let Some(src_rel) = rename_from.take() {
                            pending.remove(&src_rel);
                            pending.remove(&dst_rel);
                            pending_renames.push(LocalFsEvent::Rename {
                                src_rel_path: src_rel,
                                dst_rel_path: dst_rel,
                                is_dir,
                            });
                        } else {
                            merge_op(pending, dst_rel, CoalescedOp::Create { is_dir });
                        }
                        return true;
                    }
                }
                return false;
            }
            RenameMode::Both if ev.paths.len() >= 2 => {
                if let (Some(src), Some(dst)) =
                    (to_rel(root, &ev.paths[0]), to_rel(root, &ev.paths[1]))
                {
                    if echo.is_suppressed(&src) || echo.is_suppressed(&dst) {
                        return false;
                    }
                    let (is_dir, size, is_symlink) = probe_fs_meta(&ev.paths[1]);
                    if filter.evaluate(&dst, is_dir, size, is_symlink).is_allowed() {
                        pending.remove(&src);
                        pending.remove(&dst);
                        pending_renames.push(LocalFsEvent::Rename {
                            src_rel_path: src,
                            dst_rel_path: dst,
                            is_dir,
                        });
                        return true;
                    }
                }
                return false;
            }
            _ => {}
        }
    }

    let mut accepted = false;
    for path in &ev.paths {
        let Some(rel) = to_rel(root, path) else {
            continue;
        };
        if rel.is_empty() || echo.is_suppressed(&rel) {
            continue;
        }
        match ev.kind {
            EventKind::Create(_) => {
                let (is_dir, size, is_symlink) = probe_fs_meta(path);
                if filter.evaluate(&rel, is_dir, size, is_symlink).is_allowed() {
                    merge_op(pending, rel, CoalescedOp::Create { is_dir });
                    accepted = true;
                }
            }
            EventKind::Modify(_) => {
                let (is_dir, size, is_symlink) = probe_fs_meta(path);
                if is_dir {
                    continue;
                }
                if filter.evaluate(&rel, false, size, is_symlink).is_allowed() {
                    merge_op(pending, rel, CoalescedOp::Modify);
                    accepted = true;
                }
            }
            EventKind::Remove(_) if filter.evaluate(&rel, false, None, false).is_allowed() => {
                merge_op(pending, rel, CoalescedOp::Remove);
                accepted = true;
            }
            _ => {}
        }
    }
    accepted
}

fn merge_op(map: &mut BTreeMap<String, CoalescedOp>, rel_path: String, next: CoalescedOp) {
    match (map.get(&rel_path).cloned(), next) {
        (Some(CoalescedOp::Create { .. }), CoalescedOp::Modify) => {}
        (Some(CoalescedOp::Create { .. }), CoalescedOp::Remove) => {
            map.remove(&rel_path);
        }
        (Some(CoalescedOp::Remove), CoalescedOp::Create { .. }) => {
            map.insert(rel_path, CoalescedOp::Modify);
        }
        (_, op) => {
            map.insert(rel_path, op);
        }
    }
}

fn to_rel(root: &Path, full: &Path) -> Option<String> {
    if let Ok(rel) = full.strip_prefix(root) {
        return Some(normalize_rel_path(&rel.to_string_lossy()));
    }
    #[cfg(windows)]
    {
        strip_prefix_case_insensitive(root, full)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(any(windows, test))]
fn strip_prefix_case_insensitive(root: &Path, full: &Path) -> Option<String> {
    let normalize_for_prefix = |p: &Path| -> String {
        let s = p.to_string_lossy().replace('\\', "/");
        s.strip_prefix("//?/").unwrap_or(&s).to_string()
    };

    let root_s = normalize_for_prefix(root);
    let root_trimmed = root_s.trim_end_matches('/');
    let full_s = normalize_for_prefix(full);

    let mut full_iter = full_s.char_indices();
    let mut split_idx = 0usize;

    for rc in root_trimmed.chars() {
        let (idx, fc) = full_iter.next()?;
        if !rc.to_lowercase().eq(fc.to_lowercase()) {
            return None;
        }
        split_idx = idx + fc.len_utf8();
    }

    let rest = &full_s[split_idx..];
    if rest.is_empty() || rest.starts_with('/') || root_trimmed.ends_with(':') {
        Some(normalize_rel_path(rest))
    } else {
        None
    }
}

fn probe_fs_meta(path: &Path) -> (bool, Option<u64>, bool) {
    match std::fs::symlink_metadata(path) {
        Ok(m) => {
            let is_symlink = m.file_type().is_symlink();
            let is_dir = m.is_dir();
            let size = (!is_dir).then_some(m.len());
            (is_dir, size, is_symlink)
        }
        Err(_) => (false, None, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fnsync_proto::models::FilterRule;

    #[test]
    fn to_rel_case_insensitive_preserves_filename_casing() {
        let root = Path::new(r"c:\users\sunny\SyncRoot");
        let full = Path::new(r"C:\Users\Sunny\syncroot\SubFolder\MyReport_V2.TXT");
        let rel = strip_prefix_case_insensitive(root, full).unwrap();
        assert_eq!(rel, "SubFolder/MyReport_V2.TXT");

        #[cfg(windows)]
        {
            assert_eq!(
                to_rel(root, full).as_deref(),
                Some("SubFolder/MyReport_V2.TXT")
            );
            assert_eq!(
                to_rel(Path::new(r"c:\sync"), Path::new(r"C:\SYNC")).as_deref(),
                Some("")
            );
            assert_eq!(
                to_rel(Path::new(r"c:\sync"), Path::new(r"C:\sync2\file.txt")),
                None
            );
            assert_eq!(
                to_rel(
                    Path::new(r"\\?\c:\sync"),
                    Path::new(r"C:\Sync\Nested\Item.Bin")
                )
                .as_deref(),
                Some("Nested/Item.Bin")
            );
        }
    }

    #[tokio::test]
    async fn sliding_debounce_coalesces_burst_writes() {
        let dir = tempfile::tempdir().unwrap();
        let filter = Arc::new(FilterEngine::new(FilterRule::default(), Vec::new()).unwrap());
        let (watcher, mut rx) = FsWatcher::start(
            dir.path().to_path_buf(),
            filter,
            FsWatcherConfig {
                debounce_window: Duration::from_millis(120),
                echo_ttl: Duration::from_secs(1),
            },
        )
        .unwrap();

        let target = dir.path().join("BurstCopy.bin");
        // Emit 4 writes spaced 50ms apart (~150ms total > 120ms fixed debounce, < 2s max_debounce).
        std::fs::write(&target, b"chunk1").unwrap();
        for chunk in [b"chunk1-2".as_slice(), b"chunk1-2-3", b"chunk1-2-3-4"] {
            tokio::time::sleep(Duration::from_millis(50)).await;
            std::fs::write(&target, chunk).unwrap();
        }

        let batch = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("timed out waiting for coalesced batch")
            .expect("watcher channel closed");

        assert_eq!(batch.len(), 1, "expected burst writes to coalesce into 1 event: {batch:?}");
        assert!(matches!(
            &batch[0],
            LocalFsEvent::Create { rel_path, is_dir: false }
                | LocalFsEvent::Modify { rel_path }
                if rel_path == "BurstCopy.bin"
        ));

        // No trailing duplicate batch should follow once writes have stopped.
        let trailing = tokio::time::timeout(Duration::from_millis(250), rx.recv()).await;
        assert!(trailing.is_err(), "unexpected trailing batch: {trailing:?}");

        watcher.shutdown().await;
    }
}
