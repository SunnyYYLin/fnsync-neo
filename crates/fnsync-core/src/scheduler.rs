//! Actor coordination, path deduplication, status tracking, 3-way diff planning,
//! and event-triggered network recovery (`scheduler.rs`).
//!
//! Matches `docs/04-cfapi-sync-engine.md` §6 (`task_state`, `path_task_state`,
//! `task_dispatcher`, `status_tracker`, `network_recovery`) and `docs/01-frontend-and-db.md` §4.2.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fnsync_proto::models::{
    ExtendedLog, GlobalTasksStatus, SyncMode, SyncTotalStatus, TaskStatus, TrafficStat,
};
use tokio::sync::{broadcast, Notify, RwLock, Semaphore, SemaphorePermit};

use crate::error::{CoreError, CoreResult};
use crate::filter::normalize_rel_path;
use crate::store::BaseVersionRecord;
use crate::sync_client::TrafficMeter;

/// Broadcast events emitted by [`StatusTracker`] and [`crate::engine::SyncEngine`] to `fnsync-app`.
#[derive(Clone, Debug)]
pub enum EngineEvent {
    /// A task's [`TaskStatus`] changed (`"update_task_status"`).
    TaskStatusChanged {
        /// Task ID.
        task_id: i64,
        /// New [`TaskStatus`].
        status: TaskStatus,
    },
    /// Aggregate global status changed.
    GlobalStatusUpdated {
        /// Computed [`SyncTotalStatus`].
        total_status: SyncTotalStatus,
        /// Full [`GlobalTasksStatus`] breakdown.
        summary: GlobalTasksStatus,
    },
    /// Active transfer progress list updated (`"progress"`).
    Progress {
        /// Active transfer entries.
        extended_logs: Vec<ExtendedLog>,
    },
    /// A new sync log row was persisted (`"log-update"`).
    LogAdded {
        /// Task ID.
        task_id: i64,
        /// Log row ID.
        log_id: i64,
    },
    /// NAS account authentication expired (`401` / `4224`).
    AuthExpired {
        /// Account ID.
        nas_acc_id: i64,
        /// Reason.
        reason: String,
    },
    /// Network connectivity state changed for a task.
    NetworkStateChanged {
        /// Task ID.
        task_id: i64,
        /// `true` when online/connected.
        online: bool,
    },
    /// Cloud placeholder state changed (`SHChangeNotify` / DB sync).
    CloudPlaceholderUpdated {
        /// Task ID.
        task_id: i64,
        /// Relative path.
        rel_path: String,
    },
}

/// Runtime run-state of a single task (`task_state.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskRunState {
    /// Task is actively running / watching.
    Running,
    /// Task is paused by user.
    Paused,
    /// Task is stopped / removed from runtime.
    Stopped,
    /// Task encountered a fatal or recoverable error status.
    Errored(TaskStatus),
}

/// Manages per-task lifecycle run states (`task_state.rs`).
#[derive(Clone, Default)]
pub struct TaskStateActor {
    states: Arc<RwLock<HashMap<i64, TaskRunState>>>,
}

impl TaskStateActor {
    /// Sets the run state for `task_id`.
    pub async fn set_state(&self, task_id: i64, state: TaskRunState) {
        self.states.write().await.insert(task_id, state);
    }

    /// Reads the current run state for `task_id`.
    pub async fn get_state(&self, task_id: i64) -> Option<TaskRunState> {
        self.states.read().await.get(&task_id).copied()
    }

    /// Removes `task_id` from the state map.
    pub async fn remove(&self, task_id: i64) {
        self.states.write().await.remove(&task_id);
    }

    /// Returns `true` if `task_id` is currently [`TaskRunState::Running`].
    pub async fn is_running(&self, task_id: i64) -> bool {
        matches!(self.get_state(task_id).await, Some(TaskRunState::Running))
    }
}

/// Deduplicates in-flight operations per `(task_id, normalized_rel_path)` (`path_task_state.rs`, `04` §6.1).
#[derive(Clone, Default)]
pub struct PathTaskState {
    inner: Arc<Mutex<PathTaskStateInner>>,
    notify: Arc<Notify>,
}

#[derive(Default)]
struct PathTaskStateInner {
    active: HashSet<(i64, String)>,
}

/// RAII guard that releases an active `(task_id, rel_path)` slot when dropped.
pub struct PathTaskGuard {
    state: PathTaskState,
    key: (i64, String),
}

impl Drop for PathTaskGuard {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.active.remove(&self.key);
        drop(guard);
        self.state.notify.notify_waiters();
    }
}

impl PathTaskState {
    /// Non-blocking check & acquire: returns `None` if `(task_id, rel_path)` is already active
    /// (used by `hydration::hydrate_placeholder` to skip duplicate submissions).
    pub async fn try_acquire(&self, task_id: i64, rel_path: &str) -> Option<PathTaskGuard> {
        let key = (task_id, normalize_rel_path(rel_path));
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.active.contains(&key) {
            return None;
        }
        guard.active.insert(key.clone());
        Some(PathTaskGuard {
            state: self.clone(),
            key,
        })
    }

    /// Acquires `(task_id, rel_path)`, waiting via [`Notify`] without polling if busy.
    pub async fn acquire_wait(&self, task_id: i64, rel_path: &str) -> PathTaskGuard {
        let key = (task_id, normalize_rel_path(rel_path));
        loop {
            let notified = self.notify.notified();
            {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !guard.active.contains(&key) {
                    guard.active.insert(key.clone());
                    return PathTaskGuard {
                        state: self.clone(),
                        key,
                    };
                }
            }
            notified.await;
        }
    }

    /// Returns `true` if any operation is currently in flight for `(task_id, rel_path)`.
    pub async fn is_active(&self, task_id: i64, rel_path: &str) -> bool {
        let key = (task_id, normalize_rel_path(rel_path));
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
            .contains(&key)
    }
}

/// Bounded-concurrency dispatcher combining [`PathTaskState`] and a `tokio::sync::Semaphore` (`task_dispatcher.rs`).
#[derive(Clone)]
pub struct TaskDispatcher {
    semaphore: Arc<Semaphore>,
    path_state: PathTaskState,
    task_state: TaskStateActor,
}

impl TaskDispatcher {
    /// Creates a [`TaskDispatcher`] permitting up to `max_concurrent` parallel file transfers.
    pub fn new(
        max_concurrent: usize,
        path_state: PathTaskState,
        task_state: TaskStateActor,
    ) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            path_state,
            task_state,
        }
    }

    /// Acquires both the path lock (non-blocking or waiting) and a concurrency permit.
    pub async fn dispatch_permit(
        &self,
        task_id: i64,
        rel_path: &str,
        dedup_skip: bool,
    ) -> CoreResult<Option<(PathTaskGuard, SemaphorePermit<'_>)>> {
        if matches!(
            self.task_state.get_state(task_id).await,
            Some(TaskRunState::Paused | TaskRunState::Stopped)
        ) {
            return Err(CoreError::Cancelled(format!("task {task_id} is not active")));
        }

        let path_guard = if dedup_skip {
            match self.path_state.try_acquire(task_id, rel_path).await {
                Some(g) => g,
                None => return Ok(None),
            }
        } else {
            self.path_state.acquire_wait(task_id, rel_path).await
        };

        let sem_permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|_| CoreError::Cancelled("dispatcher semaphore closed".into()))?;
        Ok(Some((path_guard, sem_permit)))
    }
}

/// Per-task runtime counters tracked by [`StatusTracker`] (`04` §6.2).
#[derive(Clone, Debug)]
pub struct PerTaskTracker {
    /// Current lifecycle status.
    pub status: TaskStatus,
    /// Items currently processing.
    pub processing_file_count: u64,
    /// Items completed.
    pub completed_file_count: u64,
    /// Bytes remaining in active queue.
    pub processing_file_size: u64,
    /// Bytes completed.
    pub completed_file_size: u64,
    /// Number of failed items in current session.
    pub sync_error_count: u64,
    /// Execution start time (Unix seconds).
    pub execute_time: u64,
}

impl Default for PerTaskTracker {
    fn default() -> Self {
        Self {
            status: TaskStatus::Idle,
            processing_file_count: 0,
            completed_file_count: 0,
            processing_file_size: 0,
            completed_file_size: 0,
            sync_error_count: 0,
            execute_time: current_unix_secs(),
        }
    }
}

/// Aggregator for task statuses, active transfers (`ExtendedLog`), locked files, and broadcast UI events (`status_tracker.rs`).
#[derive(Clone)]
pub struct StatusTracker {
    tasks: Arc<RwLock<HashMap<i64, PerTaskTracker>>>,
    extended_logs: Arc<RwLock<HashMap<String, ExtendedLog>>>,
    locked_files: Arc<RwLock<HashMap<(i64, String), fnsync_proto::models::LockedFile>>>,
    events_tx: broadcast::Sender<EngineEvent>,
}

impl StatusTracker {
    /// Creates a new [`StatusTracker`] with a broadcast channel of capacity `256`.
    pub fn new() -> Self {
        let (events_tx, _) = broadcast::channel(256);
        Self {
            tasks: Arc::new(RwLock::new(HashMap::new())),
            extended_logs: Arc::new(RwLock::new(HashMap::new())),
            locked_files: Arc::new(RwLock::new(HashMap::new())),
            events_tx,
        }
    }

    /// Subscribes to [`EngineEvent`] notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.events_tx.subscribe()
    }

    /// Emits an arbitrary [`EngineEvent`] (e.g. `LogAdded`, `AuthExpired`).
    pub fn emit(&self, event: EngineEvent) {
        let _ = self.events_tx.send(event);
    }

    /// `InitTaskStatus` (`04` §6.2).
    pub async fn init_task_status(&self, task_id: i64, status: TaskStatus) {
        let mut map = self.tasks.write().await;
        map.insert(
            task_id,
            PerTaskTracker {
                status,
                execute_time: current_unix_secs(),
                ..PerTaskTracker::default()
            },
        );
        drop(map);
        self.broadcast_status_change(task_id, status).await;
    }

    /// `SetStatus` (`04` §6.2).
    pub async fn set_task_status(&self, task_id: i64, status: TaskStatus) {
        {
            let mut map = self.tasks.write().await;
            let entry = map.entry(task_id).or_default();
            entry.status = status;
        }
        self.broadcast_status_change(task_id, status).await;
    }

    /// `IncrementStatus`: increments active processing item & byte counters.
    pub async fn increment_processing(&self, task_id: i64, file_bytes: u64) {
        let became_syncing = {
            let mut map = self.tasks.write().await;
            let entry = map.entry(task_id).or_default();
            entry.processing_file_count = entry.processing_file_count.saturating_add(1);
            entry.processing_file_size = entry.processing_file_size.saturating_add(file_bytes);
            if matches!(
                entry.status,
                TaskStatus::Idle | TaskStatus::Completed | TaskStatus::SegmentCompleted
            ) {
                entry.status = TaskStatus::Syncing;
                true
            } else {
                false
            }
        };
        if became_syncing {
            self.broadcast_status_change(task_id, TaskStatus::Syncing)
                .await;
        }
    }

    /// `DecrementStatus`: moves an item from processing to completed (or records an error).
    pub async fn complete_item(&self, task_id: i64, file_bytes: u64, success: bool) {
        let new_status = {
            let mut map = self.tasks.write().await;
            let entry = map.entry(task_id).or_default();
            entry.processing_file_count = entry.processing_file_count.saturating_sub(1);
            entry.processing_file_size = entry.processing_file_size.saturating_sub(file_bytes);
            if success {
                entry.completed_file_count = entry.completed_file_count.saturating_add(1);
                entry.completed_file_size = entry.completed_file_size.saturating_add(file_bytes);
            } else {
                entry.sync_error_count = entry.sync_error_count.saturating_add(1);
            }
            if entry.processing_file_count == 0 && entry.status == TaskStatus::Syncing {
                entry.status = if entry.sync_error_count > 0 {
                    TaskStatus::SegmentCompleted
                } else {
                    TaskStatus::Completed
                };
            }
            entry.status
        };
        self.broadcast_status_change(task_id, new_status).await;
    }

    /// Returns the live [`TaskStatus`] for `task_id`, if tracked.
    pub async fn get_task_status(&self, task_id: i64) -> Option<TaskStatus> {
        self.tasks.read().await.get(&task_id).map(|t| t.status)
    }

    /// `RemoveTaskStatus` (`04` §6.2).
    pub async fn remove_task_status(&self, task_id: i64) {
        self.tasks.write().await.remove(&task_id);
        self.clear_task_extended_logs(task_id).await;
        self.clear_task_locked_files(task_id).await;
        let summary = self.global_status().await;
        let _ = self.events_tx.send(EngineEvent::GlobalStatusUpdated {
            total_status: SyncTotalStatus::from_global_status(&summary),
            summary,
        });
    }

    /// `ClearTask`: resets counters for `task_id` while retaining its entry.
    pub async fn clear_task(&self, task_id: i64) {
        {
            let mut map = self.tasks.write().await;
            if let Some(entry) = map.get_mut(&task_id) {
                *entry = PerTaskTracker::default();
            }
        }
        self.clear_task_extended_logs(task_id).await;
        self.clear_task_locked_files(task_id).await;
    }

    /// Marks `rel_path` as waiting on an OS file lock and broadcasts updated global status.
    pub async fn mark_locked_file(&self, task_id: i64, rel_path: &str, conflict_copy: bool) {
        {
            let mut map = self.locked_files.write().await;
            map.insert(
                (task_id, rel_path.to_string()),
                fnsync_proto::models::LockedFile {
                    task_id,
                    relative: rel_path.to_string(),
                    conflict_copy,
                },
            );
        }
        let summary = self.global_status().await;
        let _ = self.events_tx.send(EngineEvent::GlobalStatusUpdated {
            total_status: SyncTotalStatus::from_global_status(&summary),
            summary,
        });
    }

    /// Clears a previously recorded file lock for `(task_id, rel_path)`.
    pub async fn clear_locked_file(&self, task_id: i64, rel_path: &str) {
        let removed = {
            let mut map = self.locked_files.write().await;
            map.remove(&(task_id, rel_path.to_string())).is_some()
        };
        if removed {
            let summary = self.global_status().await;
            let _ = self.events_tx.send(EngineEvent::GlobalStatusUpdated {
                total_status: SyncTotalStatus::from_global_status(&summary),
                summary,
            });
        }
    }

    /// Clears all file locks belonging to `task_id`.
    pub async fn clear_task_locked_files(&self, task_id: i64) {
        self.locked_files
            .write()
            .await
            .retain(|(tid, _), _| *tid != task_id);
    }

    /// Returns all currently locked files waiting on external processes (`get_locked_files`).
    pub async fn list_locked_files(&self) -> Vec<fnsync_proto::models::LockedFile> {
        let mut items: Vec<_> = self.locked_files.read().await.values().cloned().collect();
        items.sort_by(|a, b| a.task_id.cmp(&b.task_id).then_with(|| a.relative.cmp(&b.relative)));
        items
    }

    /// Removes all active-transfer [`ExtendedLog`] entries belonging to `task_id`
    /// and emits [`EngineEvent::Progress`].
    pub async fn clear_task_extended_logs(&self, task_id: i64) {
        let upload_prefix = format!("upload:{task_id}:");
        let download_prefix = format!("download:{task_id}:");
        let hydrate_prefix = format!("hydrate:{task_id}:");
        let list = {
            let mut map = self.extended_logs.write().await;
            map.retain(|k, _| {
                !k.starts_with(&upload_prefix)
                    && !k.starts_with(&download_prefix)
                    && !k.starts_with(&hydrate_prefix)
            });
            map.values().cloned().collect::<Vec<_>>()
        };
        let _ = self
            .events_tx
            .send(EngineEvent::Progress { extended_logs: list });
    }

    /// Updates or inserts an active-transfer [`ExtendedLog`] entry and emits [`EngineEvent::Progress`].
    pub async fn upsert_extended_log(&self, key: impl Into<String>, entry: ExtendedLog) {
        let key = key.into();
        let list = {
            let mut map = self.extended_logs.write().await;
            if entry.status == 2 {
                map.insert(key, entry);
            } else {
                map.remove(&key);
            }
            map.values().cloned().collect::<Vec<_>>()
        };
        let _ = self
            .events_tx
            .send(EngineEvent::Progress { extended_logs: list });
    }

    /// Returns all currently active [`ExtendedLog`] transfers (`get_extended_logs`).
    pub async fn get_extended_logs(&self) -> Vec<ExtendedLog> {
        self.extended_logs.read().await.values().cloned().collect()
    }

    /// Computes per-task [`GlobalTasksStatus`] (`get_task_status_summary`, `01` §2.7).
    pub async fn task_summary(&self, task_id: i64) -> GlobalTasksStatus {
        let locked_waiting_count = self
            .locked_files
            .read()
            .await
            .keys()
            .filter(|(tid, _)| *tid == task_id)
            .count();
        let map = self.tasks.read().await;
        match map.get(&task_id) {
            Some(t) => {
                let mut out = aggregate_single(t);
                out.locked_waiting_count = locked_waiting_count;
                out
            }
            None => GlobalTasksStatus {
                time: current_unix_secs(),
                locked_waiting_count,
                ..GlobalTasksStatus::default()
            },
        }
    }

    /// Computes global [`GlobalTasksStatus`] across all tracked tasks (`01` §2.7 & §4.2).
    pub async fn global_status(&self) -> GlobalTasksStatus {
        let locked_waiting_count = self.locked_files.read().await.len();
        let map = self.tasks.read().await;
        let mut out = GlobalTasksStatus {
            task_count: map.len() as u64,
            time: current_unix_secs(),
            locked_waiting_count,
            ..GlobalTasksStatus::default()
        };
        for t in map.values() {
            accumulate_task(&mut out, t);
        }
        out
    }

    /// Computes the 11-step priority [`SyncTotalStatus`] (`0..=9`).
    pub async fn sync_total_status(&self) -> SyncTotalStatus {
        let summary = self.global_status().await;
        SyncTotalStatus::from_global_status(&summary)
    }

    /// Convenience helper sampling live [`TrafficStat`] from a [`TrafficMeter`].
    pub async fn traffic(&self, meter: &TrafficMeter) -> TrafficStat {
        meter.sample().await
    }

    async fn broadcast_status_change(&self, task_id: i64, status: TaskStatus) {
        let _ = self
            .events_tx
            .send(EngineEvent::TaskStatusChanged { task_id, status });
        let summary = self.global_status().await;
        let _ = self.events_tx.send(EngineEvent::GlobalStatusUpdated {
            total_status: SyncTotalStatus::from_global_status(&summary),
            summary,
        });
    }
}

impl Default for StatusTracker {
    fn default() -> Self {
        Self::new()
    }
}

fn aggregate_single(t: &PerTaskTracker) -> GlobalTasksStatus {
    let mut out = GlobalTasksStatus {
        task_count: 1,
        time: t.execute_time,
        ..GlobalTasksStatus::default()
    };
    accumulate_task(&mut out, t);
    out
}

fn accumulate_task(out: &mut GlobalTasksStatus, t: &PerTaskTracker) {
    out.processing_file_count += t.processing_file_count;
    out.completed_file_count += t.completed_file_count;
    out.processing_file_size += t.processing_file_size;
    out.completed_file_size += t.completed_file_size;
    out.sync_error_count += t.sync_error_count;

    match t.status {
        TaskStatus::Init => {
            out.connecting_count += 1;
            out.execute_count += 1;
        }
        TaskStatus::Syncing => {
            out.processing_count += 1;
            out.execute_count += 1;
        }
        TaskStatus::Paused => {
            out.paused_count += 1;
        }
        TaskStatus::Completed | TaskStatus::Idle | TaskStatus::SegmentCompleted => {
            out.completed_count += 1;
            out.execute_count += 1;
        }
        TaskStatus::AccountError | TaskStatus::SecurityCodeError => {
            out.account_exception_count += 1;
            out.execute_count += 1;
        }
        TaskStatus::NasNoPerm => {
            out.permission_exception_count += 1;
            out.execute_count += 1;
        }
        TaskStatus::Failed
        | TaskStatus::FailedLocalDir
        | TaskStatus::FailedNasDir
        | TaskStatus::VersionIncorrect
        | TaskStatus::NasNoAclSupport
        | TaskStatus::NasFileNotExists => {
            out.task_exception_count += 1;
            out.execute_count += 1;
        }
        TaskStatus::Error => {
            out.sync_failed_count += 1;
            out.execute_count += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// 3-way diff planner (`base_versions` + local + remote)
// ---------------------------------------------------------------------------

/// Observed local file/directory metadata for 3-way diffing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalEntryMeta {
    /// `true` if directory.
    pub is_dir: bool,
    /// Size in bytes (`0` for directories).
    pub size: u64,
    /// Modification timestamp (Unix seconds).
    pub mtime_secs: u64,
    /// Whether this local file is an unhydrated Cloud Files placeholder.
    pub is_dehydrated_placeholder: bool,
}

/// Observed remote NAS file/directory metadata for 3-way diffing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteEntryMeta {
    /// `true` if directory.
    pub is_dir: bool,
    /// Size in bytes (`0` for directories).
    pub size: u64,
    /// Modification timestamp (Unix seconds).
    pub mtime_secs: u64,
    /// Optional server version.
    pub version: Option<i64>,
    /// Tombstone flag.
    pub deleted: bool,
}

/// Planned action produced by [`three_way_diff`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreeWayAction {
    /// Everything matches; no transfer needed.
    Noop,
    /// Ensure directory exists on both sides.
    EnsureDir,
    /// Upload local file to NAS.
    Upload,
    /// Download remote file to local disk (or create placeholder if `open_cloud`).
    Download,
    /// Delete local file/placeholder because remote was deleted.
    DeleteLocal,
    /// Delete remote file because local was deleted.
    DeleteRemote,
    /// Both local and remote diverged since `base_version`; keep local conflict copy and download remote.
    ConflictKeepBoth,
}

/// Computes the 3-way diff decision from `(base, local, remote)` and [`SyncMode`].
pub fn three_way_diff(
    base: Option<&BaseVersionRecord>,
    local: Option<&LocalEntryMeta>,
    remote: Option<&RemoteEntryMeta>,
    mode: SyncMode,
    modify_missing_as_create: bool,
) -> ThreeWayAction {
    three_way_diff_with_mirror(base, local, remote, mode, modify_missing_as_create, false)
}

/// Computes the 3-way diff decision with optional one-way mirror deletion propagation (`open_mirror`, `0.2.6`).
pub fn three_way_diff_with_mirror(
    base: Option<&BaseVersionRecord>,
    local: Option<&LocalEntryMeta>,
    remote: Option<&RemoteEntryMeta>,
    mode: SyncMode,
    modify_missing_as_create: bool,
    open_mirror: bool,
) -> ThreeWayAction {
    let remote_active = remote.filter(|r| !r.deleted);

    match (base, local, remote_active) {
        // Neither exists.
        (_, None, None) => ThreeWayAction::Noop,

        // Only local exists.
        (None, Some(loc), None) => match mode {
            SyncMode::DownloadOnly => ThreeWayAction::Noop,
            SyncMode::UploadOnly | SyncMode::Bisynchronous => {
                if loc.is_dir {
                    ThreeWayAction::EnsureDir
                } else {
                    ThreeWayAction::Upload
                }
            }
        },

        // Only remote exists.
        (None, None, Some(rem)) => match mode {
            SyncMode::UploadOnly => ThreeWayAction::Noop,
            SyncMode::DownloadOnly | SyncMode::Bisynchronous => {
                if rem.is_dir {
                    ThreeWayAction::EnsureDir
                } else {
                    ThreeWayAction::Download
                }
            }
        },

        // Base existed, local disappeared, remote still exists.
        (Some(b), None, Some(rem)) => match mode {
            SyncMode::DownloadOnly => {
                if rem.is_dir {
                    ThreeWayAction::EnsureDir
                } else {
                    ThreeWayAction::Download
                }
            }
            SyncMode::UploadOnly => {
                if open_mirror {
                    ThreeWayAction::DeleteRemote
                } else {
                    ThreeWayAction::Noop
                }
            }
            SyncMode::Bisynchronous => {
                let remote_changed = rem
                    .version
                    .map(|v| v > b.server_version)
                    .unwrap_or(false);
                if remote_changed && modify_missing_as_create {
                    ThreeWayAction::Download
                } else {
                    ThreeWayAction::DeleteRemote
                }
            }
        },

        // Base existed, remote disappeared, local still exists.
        (Some(_), Some(_), None) => match mode {
            SyncMode::UploadOnly => ThreeWayAction::Upload,
            SyncMode::DownloadOnly => {
                if open_mirror {
                    ThreeWayAction::DeleteLocal
                } else {
                    ThreeWayAction::Noop
                }
            }
            SyncMode::Bisynchronous => ThreeWayAction::DeleteLocal,
        },

        // Both local and remote exist.
        (maybe_base, Some(loc), Some(rem)) => {
            if loc.is_dir && rem.is_dir {
                return ThreeWayAction::Noop;
            }
            if loc.is_dir != rem.is_dir {
                return match mode {
                    SyncMode::UploadOnly => ThreeWayAction::Upload,
                    SyncMode::DownloadOnly => ThreeWayAction::Download,
                    SyncMode::Bisynchronous => ThreeWayAction::ConflictKeepBoth,
                };
            }

            let local_matches_remote = loc.size == rem.size && loc.mtime_secs == rem.mtime_secs;
            if local_matches_remote {
                return ThreeWayAction::Noop;
            }

            if let Some(b) = maybe_base {
                let local_changed = b.local_size != Some(loc.size as i64)
                    || b.local_mtime != Some(loc.mtime_secs as i64);
                let remote_changed = rem
                    .version
                    .map(|v| v > b.server_version)
                    .unwrap_or(b.local_mtime != Some(rem.mtime_secs as i64));

                match (local_changed, remote_changed, mode) {
                    (false, false, _) => ThreeWayAction::Noop,
                    (true, false, SyncMode::DownloadOnly) => ThreeWayAction::Noop,
                    (true, false, _) => {
                        if loc.is_dehydrated_placeholder {
                            ThreeWayAction::Noop
                        } else {
                            ThreeWayAction::Upload
                        }
                    }
                    (false, true, SyncMode::UploadOnly) => ThreeWayAction::Noop,
                    (false, true, _) => ThreeWayAction::Download,
                    (true, true, SyncMode::UploadOnly) => ThreeWayAction::Upload,
                    (true, true, SyncMode::DownloadOnly) => ThreeWayAction::Download,
                    (true, true, SyncMode::Bisynchronous) => {
                        if loc.is_dehydrated_placeholder {
                            ThreeWayAction::Download
                        } else {
                            ThreeWayAction::ConflictKeepBoth
                        }
                    }
                }
            } else {
                // No prior base version: choose by mode or newer mtime in bisync.
                match mode {
                    SyncMode::UploadOnly => ThreeWayAction::Upload,
                    SyncMode::DownloadOnly => ThreeWayAction::Download,
                    SyncMode::Bisynchronous => {
                        if loc.is_dehydrated_placeholder || rem.mtime_secs > loc.mtime_secs {
                            ThreeWayAction::Download
                        } else if loc.mtime_secs > rem.mtime_secs {
                            ThreeWayAction::Upload
                        } else {
                            ThreeWayAction::ConflictKeepBoth
                        }
                    }
                }
            }
        }
    }
}

/// Event-triggered exponential backoff scheduler for network recovery (`network_recovery.rs`).
///
/// Completely dormant when healthy (no background polling loop).
#[derive(Clone)]
pub struct NetworkRecovery {
    min_delay: Duration,
    max_delay: Duration,
    wake_now: Arc<Notify>,
}

impl Default for NetworkRecovery {
    fn default() -> Self {
        Self::new(Duration::from_secs(2), Duration::from_secs(120))
    }
}

impl NetworkRecovery {
    /// Creates a [`NetworkRecovery`] backoff controller.
    pub fn new(min_delay: Duration, max_delay: Duration) -> Self {
        Self {
            min_delay,
            max_delay,
            wake_now: Arc::new(Notify::new()),
        }
    }

    /// Wakes any sleeping recovery attempt immediately (e.g. on `renew_task` / `network_restart`).
    pub fn trigger_now(&self) {
        self.wake_now.notify_waiters();
    }

    /// Returns a future that resolves when [`Self::trigger_now`] is called.
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.wake_now.notified()
    }

    /// Computes the exponential backoff duration for `attempt` (`0`-based).
    pub fn backoff_delay(&self, attempt: u32) -> Duration {
        let shift = attempt.min(10);
        self.min_delay
            .saturating_mul(1u32 << shift)
            .min(self.max_delay)
    }

    /// Sleeps for the backoff duration corresponding to `attempt` (`0`-based), returning `true`
    /// if woken early by [`Self::trigger_now`].
    pub async fn wait_backoff(&self, attempt: u32) -> bool {
        let delay = self.backoff_delay(attempt);
        tokio::select! {
            _ = tokio::time::sleep(delay) => false,
            _ = self.wake_now.notified() => true,
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn increment_processing_transitions_and_broadcasts_syncing() {
        let tracker = StatusTracker::new();
        let mut rx = tracker.subscribe();

        tracker.init_task_status(1, TaskStatus::SegmentCompleted).await;
        assert!(matches!(
            rx.recv().await.unwrap(),
            EngineEvent::TaskStatusChanged {
                task_id: 1,
                status: TaskStatus::SegmentCompleted
            }
        ));
        assert!(matches!(
            rx.recv().await.unwrap(),
            EngineEvent::GlobalStatusUpdated { .. }
        ));

        tracker.increment_processing(1, 512).await;
        assert!(matches!(
            rx.recv().await.unwrap(),
            EngineEvent::TaskStatusChanged {
                task_id: 1,
                status: TaskStatus::Syncing
            }
        ));
        assert!(matches!(
            rx.recv().await.unwrap(),
            EngineEvent::GlobalStatusUpdated {
                total_status: SyncTotalStatus::Syncing,
                ..
            }
        ));

        // Second item while already Syncing should not re-broadcast TaskStatusChanged.
        tracker.increment_processing(1, 256).await;
        assert!(rx.try_recv().is_err());

        // Transition from Idle also broadcasts Syncing.
        tracker.init_task_status(2, TaskStatus::Idle).await;
        let _ = rx.recv().await.unwrap();
        let _ = rx.recv().await.unwrap();
        tracker.increment_processing(2, 128).await;
        assert!(matches!(
            rx.recv().await.unwrap(),
            EngineEvent::TaskStatusChanged {
                task_id: 2,
                status: TaskStatus::Syncing
            }
        ));
    }

    #[tokio::test]
    async fn clear_task_extended_logs_and_get_task_status() {
        let tracker = StatusTracker::new();
        tracker.init_task_status(7, TaskStatus::Syncing).await;
        assert_eq!(tracker.get_task_status(7).await, Some(TaskStatus::Syncing));
        assert_eq!(tracker.get_task_status(99).await, None);

        let make_entry = |name: &str| ExtendedLog {
            name: name.into(),
            path: name.into(),
            is_dir: 0,
            file_size: Some(10),
            progress: Some(0.5),
            status: 2,
            created_at: 0,
            failed_code: 0,
            action_code: 1,
        };
        tracker
            .upsert_extended_log("upload:7:a.txt", make_entry("a.txt"))
            .await;
        tracker
            .upsert_extended_log("download:7:b.txt", make_entry("b.txt"))
            .await;
        tracker
            .upsert_extended_log("hydrate:7:c.txt", make_entry("c.txt"))
            .await;
        tracker
            .upsert_extended_log("upload:8:keep.txt", make_entry("keep.txt"))
            .await;
        assert_eq!(tracker.get_extended_logs().await.len(), 4);

        let mut rx = tracker.subscribe();
        tracker.clear_task_extended_logs(7).await;
        let rem = tracker.get_extended_logs().await;
        assert_eq!(rem.len(), 1);
        assert_eq!(rem[0].name, "keep.txt");
        assert!(matches!(
            rx.recv().await.unwrap(),
            EngineEvent::Progress { extended_logs } if extended_logs.len() == 1
        ));
    }

    #[tokio::test]
    async fn path_task_guard_unlocks_synchronously_outside_tokio_thread() {
        let state = PathTaskState::default();
        let guard = state.try_acquire(1, "docs/a.txt").await.unwrap();
        assert!(state.is_active(1, "docs/a.txt").await);

        std::thread::spawn(move || drop(guard)).join().unwrap();
        assert!(!state.is_active(1, "docs/a.txt").await);
        assert!(state.try_acquire(1, "docs/a.txt").await.is_some());
    }

    #[test]
    fn three_way_diff_respects_open_mirror_on_one_way_tasks() {
        let base = BaseVersionRecord {
            local_root: r"C:\Sync".into(),
            remote_root: "/vol1/Sync".into(),
            local_path: r"C:\Sync\a.txt".into(),
            remote_path: "a.txt".into(),
            server_version: 10,
            content_version: 2,
            local_size: Some(5),
            local_mtime: Some(100),
            updated_at: 100,
        };
        let loc = LocalEntryMeta {
            is_dir: false,
            size: 5,
            mtime_secs: 100,
            is_dehydrated_placeholder: false,
        };
        let rem = RemoteEntryMeta {
            is_dir: false,
            size: 5,
            mtime_secs: 100,
            version: Some(10),
            deleted: false,
        };

        assert_eq!(
            three_way_diff_with_mirror(Some(&base), None, Some(&rem), SyncMode::UploadOnly, false, false),
            ThreeWayAction::Noop
        );
        assert_eq!(
            three_way_diff_with_mirror(Some(&base), None, Some(&rem), SyncMode::UploadOnly, false, true),
            ThreeWayAction::DeleteRemote
        );
        assert_eq!(
            three_way_diff_with_mirror(Some(&base), Some(&loc), None, SyncMode::DownloadOnly, false, false),
            ThreeWayAction::Noop
        );
        assert_eq!(
            three_way_diff_with_mirror(Some(&base), Some(&loc), None, SyncMode::DownloadOnly, false, true),
            ThreeWayAction::DeleteLocal
        );
    }
}
