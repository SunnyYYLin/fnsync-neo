//! High-level transfer operations (`uploader`, `downloader`, `deleter`, `rename`, `gendir`, `travel`)
//! using [`crate::sync_client::SyncClient`] and `fast_rsync`.
//!
//! Matches `docs/03-auth-and-sync-protocol.md` §6 (`uploader.rs`, `downloader.rs`, `deleter.rs`, `travel.rs`).

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use fast_rsync::{apply as rsync_apply, diff as rsync_diff, Signature, SignatureOptions};
use fnsync_proto::http_sync::{
    compute_md5_hex, normalize_slashes, rsync_signature_options, StreamingMd5, TravelType,
};
use fnsync_proto::models::{ChildExistence, FolderLayerInfo};
use fnsync_proto::pb::{travel_node, FilterRule, TravelDirAttr};
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{CoreError, CoreResult};
use crate::hooks::HydrationSink;
use crate::sync_client::{DownloadStreamResponse, GenApplyRequest, SyncClient, SyncResponseMeta};

/// Maximum file size (`64 MiB`) eligible for in-memory `fast_rsync` diff/apply.
///
/// Files larger than this cap always stream from/to disk in 256 KiB chunks.
pub const RSYNC_MAX_IN_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
const STREAM_CHUNK_SIZE: usize = 262_144;

/// Options for [`upload_file`].
#[derive(Clone, Debug, Default)]
pub struct UploadOptions {
    /// Known remote server base version (`None` for brand-new remote files).
    pub sync_base_version: Option<i64>,
    /// Path generation counter (`x-path-generation`).
    pub path_generation: u64,
    /// Optional content version (`x-sync-content-version`).
    pub content_version: Option<i64>,
    /// Enable `fast_rsync` delta upload when `sync_base_version.is_some()`.
    pub use_rsync: bool,
}

/// Outcome of [`upload_file`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UploadOutcome {
    /// Upload or delta applied cleanly on NAS.
    Uploaded {
        /// New server version reported in `x-version`.
        server_version: Option<i64>,
        /// Server content version reported in `x-sync-content-version`.
        content_version: Option<i64>,
        /// Bytes transmitted over HTTP body.
        bytes_sent: u64,
        /// Whether `fast_rsync` delta mode was used.
        used_rsync: bool,
    },
    /// Server reported `"nochange"` / `"Server file no change"`.
    NoChange {
        /// Existing server version if returned.
        server_version: Option<i64>,
        /// Server content version if returned.
        content_version: Option<i64>,
    },
    /// Dual-side modification conflict reported by NAS (`apply_conflict` / `conflict`).
    Conflict {
        /// Conflict description from server.
        reason: String,
    },
}

/// Options for [`download_to_file`].
#[derive(Clone, Debug, Default)]
pub struct DownloadOptions {
    /// Expected remote file size.
    pub expected_size: Option<u64>,
    /// Expected remote server version (`x-base-version`).
    pub base_version: Option<i64>,
    /// Allow `fast_rsync` delta download via `POST /sync/gendiff` when local file already exists.
    pub use_rsync_if_local_exists: bool,
    /// Resume partial download from existing `.fnpart` staging file if present.
    pub resume_partial: bool,
}

/// Outcome of [`download_to_file`] or [`hydrate_to_sink`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadOutcome {
    /// Server version returned in `x-version`.
    pub server_version: Option<i64>,
    /// Server content version returned in `x-sync-content-version`.
    pub content_version: Option<i64>,
    /// Server modification timestamp (Unix seconds).
    pub fmtime_secs: Option<u64>,
    /// Server creation timestamp (Unix seconds).
    pub fctime_secs: Option<u64>,
    /// Final file byte size.
    pub bytes_written: u64,
    /// `true` if `POST /sync/gendiff` returned `"nodiff"` (metadata-only update).
    pub no_diff: bool,
    /// `true` if `fast_rsync` delta was applied.
    pub used_rsync: bool,
}

/// Flattened entry returned by [`travel_tree_flat`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteTreeEntry {
    /// Relative or normalized path from the travel root.
    pub path: String,
    /// `true` for directories (`TravelDirAttr`), `false` for files (`TravelFileAttr`).
    pub is_dir: bool,
    /// Creation time (Unix seconds).
    pub ct: Option<u64>,
    /// Modification time (Unix seconds).
    pub mt: Option<u64>,
    /// File size in bytes (`0` for directories).
    pub size: u64,
    /// Optional server checksum bytes.
    pub checksum: Vec<u8>,
    /// Tombstone flag.
    pub deleted: bool,
}

/// Uploads a local file to `remote_path`, using `fast_rsync` (`POST /sync/gensign` -> `diff` -> `POST /sync/genapply`)
/// when `opts.use_rsync && opts.sync_base_version.is_some()`, or full body upload otherwise (`03` §6.2).
pub async fn upload_file(
    client: &SyncClient,
    local_path: &Path,
    remote_path: &str,
    opts: UploadOptions,
) -> CoreResult<UploadOutcome> {
    upload_file_with_progress(client, local_path, remote_path, opts, None).await
}

/// Uploads a local file to `remote_path` while invoking `progress_cb(bytes_sent, total_bytes)`
/// per streamed upload chunk (`256 KiB`).
pub async fn upload_file_with_progress(
    client: &SyncClient,
    local_path: &Path,
    remote_path: &str,
    opts: UploadOptions,
    progress_cb: Option<Arc<dyn Fn(u64, u64) + Send + Sync>>,
) -> CoreResult<UploadOutcome> {
    let scan = scan_local_file_md5_with_retry(local_path).await?;

    let mut delta_body: Option<Bytes> = None;
    let mut used_rsync = false;
    let mut diff_md5 = None;

    if opts.use_rsync
        && opts.sync_base_version.is_some()
        && scan.file_size <= RSYNC_MAX_IN_MEMORY_BYTES
    {
        if let Ok(sig_resp) = client.gen_sign(remote_path).await {
            if let Ok(sig) = Signature::deserialize(sig_resp.signature_bytes) {
                let local_bytes = read_small_file_with_retry(local_path, RSYNC_MAX_IN_MEMORY_BYTES).await?;
                let indexed = sig.index();
                let mut delta = Vec::new();
                if rsync_diff(&indexed, &local_bytes, &mut delta).is_ok()
                    && delta.len() < local_bytes.len()
                {
                    diff_md5 = Some(compute_md5_hex(&delta));
                    delta_body = Some(Bytes::from(delta));
                    used_rsync = true;
                }
            }
        }
    }

    let (body, body_file, bytes_sent) = match delta_body {
        Some(delta) => {
            let len = delta.len() as u64;
            (delta, None, len)
        }
        None => (
            Bytes::new(),
            Some((local_path.to_path_buf(), scan.file_size)),
            scan.file_size,
        ),
    };

    let req = GenApplyRequest {
        remote_path: remote_path.to_string(),
        sync_base_version: opts.sync_base_version,
        checksum: scan.checksum,
        offset: 0,
        fmtime_secs: scan.fmtime_secs,
        file_ct_secs: scan.file_ct_secs,
        path_generation: opts.path_generation,
        need_rsync: used_rsync,
        diff_md5,
        content_version: opts.content_version,
        body,
        body_file,
        progress_cb,
    };

    let resp_meta = match client.gen_apply(req.clone()).await {
        Ok(m) => m,
        Err(CoreError::StaleRenamedPath(_)) => {
            // `03` §6.2: "stale upload after rename, retry once after 1s"
            tokio::time::sleep(Duration::from_secs(1)).await;
            client.gen_apply(req).await?
        }
        Err(CoreError::Conflict { reason, .. }) => {
            return Ok(UploadOutcome::Conflict { reason });
        }
        Err(e) => return Err(e),
    };

    if let Some(res) = resp_meta.result.as_deref() {
        let lower = res.to_ascii_lowercase();
        if lower == "nochange" || lower.contains("no change") {
            return Ok(UploadOutcome::NoChange {
                server_version: resp_meta.version,
                content_version: resp_meta.content_version,
            });
        }
    }

    Ok(UploadOutcome::Uploaded {
        server_version: resp_meta.version,
        content_version: resp_meta.content_version,
        bytes_sent,
        used_rsync,
    })
}

/// Downloads a remote file to `local_path` using atomic staging and `fast_rsync` delta when applicable (`03` §6.3).
pub async fn download_to_file(
    client: &SyncClient,
    remote_path: &str,
    local_path: &Path,
    opts: DownloadOptions,
    progress_cb: Option<&(dyn Fn(u64, u64) + Send + Sync)>,
) -> CoreResult<DownloadOutcome> {
    if let Some(parent) = local_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    // Attempt `POST /sync/gendiff` delta path when local base file exists and is within the 64 MiB rsync cap.
    let eligible_for_in_memory_rsync = opts.use_rsync_if_local_exists
        && opts.expected_size.is_none_or(|s| s <= RSYNC_MAX_IN_MEMORY_BYTES)
        && tokio::fs::metadata(local_path)
            .await
            .is_ok_and(|m| {
                m.is_file()
                    && m.len() <= RSYNC_MAX_IN_MEMORY_BYTES
                    && !is_dehydrated_cloud_meta(&m)
            });
    if eligible_for_in_memory_rsync {
        let local_bytes = tokio::fs::read(local_path).await?;
        let sig_opts: SignatureOptions = rsync_signature_options(local_bytes.len() as u64);
        let sig = Signature::calculate(&local_bytes, sig_opts);
        let sig_bytes = Bytes::from(sig.serialized().to_vec());
        let diff_resp = client.gen_diff(remote_path, sig_bytes, 0, None).await?;

        if diff_resp.no_diff {
            apply_remote_timestamps(local_path, diff_resp.meta.fmtime)?;
            return Ok(DownloadOutcome {
                server_version: diff_resp.meta.version,
                content_version: diff_resp.meta.content_version,
                fmtime_secs: diff_resp.meta.fmtime,
                fctime_secs: diff_resp.meta.fctime,
                bytes_written: local_bytes.len() as u64,
                no_diff: true,
                used_rsync: true,
            });
        }

        let staging = staging_path_for(local_path);
        let used_rsync = if diff_resp.is_raw_full {
            tokio::fs::write(&staging, &diff_resp.delta_bytes).await?;
            false
        } else {
            let mut patched = Vec::new();
            rsync_apply(&local_bytes, &diff_resp.delta_bytes, &mut patched)
                .map_err(|e| CoreError::Rsync(format!("fast_rsync apply failed: {e}")))?;
            tokio::fs::write(&staging, &patched).await?;
            true
        };
        let written = tokio::fs::metadata(&staging).await?.len();
        apply_remote_timestamps(&staging, diff_resp.meta.fmtime)?;
        atomic_replace_file(&staging, local_path).await?;

        if let Some(cb) = progress_cb {
            cb(written, written);
        }
        return Ok(DownloadOutcome {
            server_version: diff_resp.meta.version,
            content_version: diff_resp.meta.content_version,
            fmtime_secs: diff_resp.meta.fmtime,
            fctime_secs: diff_resp.meta.fctime,
            bytes_written: written,
            no_diff: false,
            used_rsync,
        });
    }

    // Full or range-resumed streaming download via `GET /sync/upload`.
    let staging = staging_path_for(local_path);
    let existing_len = if opts.resume_partial && staging.exists() {
        tokio::fs::metadata(&staging).await.map(|m| m.len()).unwrap_or(0)
    } else {
        0
    };

    let expected = opts.expected_size.unwrap_or(0);
    let stream_resp = client
        .download_stream(
            remote_path,
            expected,
            opts.base_version,
            (existing_len > 0).then_some(existing_len),
        )
        .await?;

    let meta = stream_resp.meta.clone();
    let append = stream_resp.status == 206 && existing_len > 0;
    let total_expected = meta
        .origin_len
        .or(opts.expected_size)
        .unwrap_or(0);

    let mut file = if append {
        tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&staging)
            .await?
    } else {
        tokio::fs::File::create(&staging).await?
    };

    let mut written = if append { existing_len } else { 0 };
    let mut stream = stream_resp.response.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        client.bandwidth().download.acquire(chunk.len()).await;
        client.bandwidth().meter.add_rx(chunk.len() as u64);
        file.write_all(&chunk).await?;
        written += chunk.len() as u64;
        if let Some(cb) = progress_cb {
            cb(written, total_expected.max(written));
        }
    }
    file.flush().await?;
    drop(file);
    if written == 0 {
        if let Some(cb) = progress_cb {
            cb(0, total_expected);
        }
    }

    if let Some(expected_total) = meta.origin_len.or(opts.expected_size) {
        if expected_total > 0 && written < expected_total {
            return Err(CoreError::SyncHttp {
                status: stream_resp.status,
                message: format!(
                    "server incomplete body: expected {expected_total} bytes, got {written}"
                ),
            });
        }
    }

    apply_remote_timestamps(&staging, meta.fmtime)?;
    atomic_replace_file(&staging, local_path).await?;

    Ok(DownloadOutcome {
        server_version: meta.version,
        content_version: meta.content_version,
        fmtime_secs: meta.fmtime,
        fctime_secs: meta.fctime,
        bytes_written: written,
        no_diff: false,
        used_rsync: false,
    })
}

/// Streams a remote file directly into a [`HydrationSink`] (e.g. `fnsync-cfapi`'s `DemandWriter`).
pub async fn hydrate_to_sink(
    client: &SyncClient,
    remote_path: &str,
    expected_size: u64,
    base_version: Option<i64>,
    start_offset: u64,
    sink: &mut dyn HydrationSink,
    progress_cb: Option<&(dyn Fn(u64, u64) + Send + Sync)>,
) -> CoreResult<DownloadOutcome> {
    let stream_resp = match client
        .download_stream(
            remote_path,
            expected_size,
            base_version,
            (start_offset > 0).then_some(start_offset),
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let _ = sink.abort(&e.to_string()).await;
            return Err(e);
        }
    };

    hydrate_response_to_sink(
        client,
        stream_resp,
        expected_size,
        start_offset,
        sink,
        progress_cb,
    )
    .await
}

/// Streams an already-opened [`DownloadStreamResponse`] directly into a [`HydrationSink`].
pub async fn hydrate_response_to_sink(
    client: &SyncClient,
    stream_resp: DownloadStreamResponse,
    expected_size: u64,
    start_offset: u64,
    sink: &mut dyn HydrationSink,
    progress_cb: Option<&(dyn Fn(u64, u64) + Send + Sync)>,
) -> CoreResult<DownloadOutcome> {
    let meta = stream_resp.meta.clone();
    let total_expected = meta.origin_len.unwrap_or(expected_size);
    let mut offset = meta.content_offset.unwrap_or(start_offset);
    let mut stream_pos = 0u64;
    let skip_leading = start_offset > 0 && meta.content_offset.is_none() && stream_resp.status != 206;
    let mut stream = stream_resp.response.bytes_stream();

    while let Some(chunk_res) = stream.next().await {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                let err = CoreError::Http(e);
                let _ = sink.abort(&err.to_string()).await;
                return Err(err);
            }
        };
        client.bandwidth().download.acquire(chunk.len()).await;
        client.bandwidth().meter.add_rx(chunk.len() as u64);

        let chunk_start = stream_pos;
        stream_pos += chunk.len() as u64;
        let slice = if skip_leading && chunk_start < start_offset {
            let skip = (start_offset - chunk_start) as usize;
            if skip >= chunk.len() {
                continue;
            }
            &chunk[skip..]
        } else {
            &chunk[..]
        };

        if let Err(e) = sink.write_chunk(offset, slice).await {
            let _ = sink.abort(&e.to_string()).await;
            return Err(e);
        }
        offset += slice.len() as u64;
        if let Some(cb) = progress_cb {
            cb(offset, total_expected.max(offset));
        }
    }

    if total_expected > 0 && offset < total_expected {
        let msg = format!(
            "server incomplete body during hydration: expected {total_expected}, got {offset}"
        );
        let _ = sink.abort(&msg).await;
        return Err(CoreError::SyncHttp {
            status: stream_resp.status,
            message: msg,
        });
    }

    sink.finish().await?;
    if offset == 0 {
        if let Some(cb) = progress_cb {
            cb(0, total_expected);
        }
    }
    Ok(DownloadOutcome {
        server_version: meta.version,
        content_version: meta.content_version,
        fmtime_secs: meta.fmtime,
        fctime_secs: meta.fctime,
        bytes_written: offset,
        no_diff: false,
        used_rsync: false,
    })
}

/// Deletes a remote path (`DELETE /sync/delete`), treating `"remote file already absent"` / 404 as success.
pub async fn delete_remote(
    client: &SyncClient,
    remote_path: &str,
    file_size: u64,
    base_version: Option<i64>,
) -> CoreResult<bool> {
    match client.delete(remote_path, file_size, base_version).await {
        Ok(meta) => Ok(meta.result.as_deref() != Some("PathNotExists")),
        Err(CoreError::SyncHttp { status, message })
            if status == 404
                || message.to_ascii_lowercase().contains("already absent")
                || message.contains("PathNotExists") =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Renames or moves a remote path (`POST /sync/rename`).
pub async fn rename_remote(
    client: &SyncClient,
    src_path: &str,
    dst_path: &str,
    base_version: Option<i64>,
) -> CoreResult<SyncResponseMeta> {
    client.rename(src_path, dst_path, base_version).await
}

/// Ensures a remote directory chain exists by calling `GET /sync/gendir` for each segment
/// prefixed with `client.watch_root()`.
pub async fn ensure_remote_dir_chain(client: &SyncClient, rel_dir: &str) -> CoreResult<()> {
    let root = normalize_slashes(client.watch_root())
        .trim_end_matches('/')
        .to_string();
    let norm = normalize_slashes(rel_dir);
    let trimmed = norm.trim_end_matches('/');
    let rel = if trimmed == root {
        ""
    } else if let Some(rest) = trimmed.strip_prefix(&format!("{root}/")) {
        rest
    } else {
        trimmed.trim_start_matches('/')
    };
    let mut acc = root;
    for seg in rel.split('/').filter(|s| !s.is_empty() && *s != ".") {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        client.gen_dir(&acc).await?;
    }
    Ok(())
}

/// Traverses the NAS tree via `POST /sync/travel` and flattens [`TravelDirAttr`] into [`RemoteTreeEntry`].
pub async fn travel_tree_flat(
    client: &SyncClient,
    remote_path: &str,
    travel_type: TravelType,
    check_acl: bool,
    filter_rule: &FilterRule,
) -> CoreResult<Vec<RemoteTreeEntry>> {
    let (_, tree) = client
        .travel(remote_path, travel_type, check_acl, filter_rule, false)
        .await?;
    let mut out = Vec::new();
    flatten_travel_dir(&tree, &mut out);
    Ok(out)
}

/// Converts a shallow `POST /sync/travel` listing into lazy UI [`FolderLayerInfo`] entries (`01` §2.8).
pub async fn travel_folder_layer(
    client: &SyncClient,
    watch_root: &str,
    parent_rel_path: &str,
) -> CoreResult<Vec<FolderLayerInfo>> {
    let norm_root = normalize_slashes(watch_root).trim_end_matches('/').to_string();
    let norm_parent = normalize_slashes(parent_rel_path)
        .trim_matches('/')
        .to_string();
    let target = if norm_parent.is_empty() {
        norm_root.clone()
    } else {
        format!("{norm_root}/{norm_parent}")
    };

    let rule = FilterRule {
        only_dir: true,
        ignore_dotfiles: true,
        ignore_extensions: Vec::new(),
        size_lower_bound: None,
        size_upper_bound: None,
    };
    let (_, dir_attr) = client
        .travel(&target, TravelType::Shallow, true, &rule, false)
        .await?;

    let mut layers = Vec::new();
    for child in dir_attr.dirs {
        if let Some(travel_node::Node::D(sub)) = child.node {
            if sub.deleted {
                continue;
            }
            let sub_norm = normalize_slashes(&sub.path);
            let rel = sub_norm
                .strip_prefix(&norm_root)
                .unwrap_or(&sub_norm)
                .trim_matches('/')
                .to_string();
            let name = rel.rsplit('/').next().unwrap_or(&rel).to_string();
            let child_existence = if sub.dirs.is_empty() {
                ChildExistence::Unknown
            } else {
                ChildExistence::HasChildren
            };
            layers.push(FolderLayerInfo {
                relative_path: rel,
                parent_relative_path: norm_parent.clone(),
                full_path: sub_norm,
                name,
                source: "nas".to_string(),
                child_existence,
            });
        }
    }
    Ok(layers)
}

fn flatten_travel_dir(dir: &TravelDirAttr, out: &mut Vec<RemoteTreeEntry>) {
    for node in &dir.dirs {
        match &node.node {
            Some(travel_node::Node::F(file)) => {
                out.push(RemoteTreeEntry {
                    path: normalize_slashes(&file.path),
                    is_dir: false,
                    ct: file.ct,
                    mt: file.mt,
                    size: file.sz.unwrap_or(0),
                    checksum: file.chksum.clone(),
                    deleted: file.deleted,
                });
            }
            Some(travel_node::Node::D(sub)) => {
                out.push(RemoteTreeEntry {
                    path: normalize_slashes(&sub.path),
                    is_dir: true,
                    ct: sub.ct,
                    mt: sub.mt,
                    size: 0,
                    checksum: Vec::new(),
                    deleted: sub.deleted,
                });
                flatten_travel_dir(sub, out);
            }
            None => {}
        }
    }
}

fn staging_path_for(target: &Path) -> std::path::PathBuf {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    target.with_file_name(format!(".{name}.fnsync_tmp"))
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn MoveFileExW(
        lpExistingFileName: *const u16,
        lpNewFileName: *const u16,
        dwFlags: u32,
    ) -> i32;
}

#[cfg(windows)]
fn to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Returns `true` when raw Win32 attributes indicate a dehydrated Cloud Files placeholder
/// (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x0040_0000` or `FILE_ATTRIBUTE_OFFLINE = 0x0000_1000`).
pub(crate) fn is_dehydrated_cloud_attributes(attrs: u32) -> bool {
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    (attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE)) != 0
}

fn is_dehydrated_cloud_meta(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        is_dehydrated_cloud_attributes(meta.file_attributes())
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Returns `true` if `path` currently resolves to a dehydrated Cloud Files placeholder.
pub(crate) fn is_dehydrated_cloud_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .ok()
        .is_some_and(|m| !m.is_dir() && is_dehydrated_cloud_meta(&m))
}

async fn atomic_replace_file(staging: &Path, target: &Path) -> CoreResult<()> {
    #[cfg(windows)]
    {
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        const ERROR_CLOUD_FILE_UNSUCCESSFUL: i32 = 389;
        const BACKOFF_MS: [u64; 4] = [50, 100, 200, 400];

        let src_wide = Arc::new(to_wide_null(staging));
        let dst_wide = Arc::new(to_wide_null(target));
        let mut attempt = 0usize;
        let move_err = loop {
            let src = Arc::clone(&src_wide);
            let dst = Arc::clone(&dst_wide);
            let res = tokio::task::spawn_blocking(move || {
                // SAFETY: `src` and `dst` are valid null-terminated UTF-16 buffers kept alive across the call.
                let ok = unsafe {
                    MoveFileExW(
                        src.as_ptr(),
                        dst.as_ptr(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                    )
                };
                if ok != 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            })
            .await
            .map_err(|e| CoreError::InvalidState(format!("atomic replace join error: {e}")))?;

            match res {
                Ok(()) => return Ok(()),
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(ERROR_SHARING_VIOLATION) | Some(ERROR_ACCESS_DENIED)
                    ) && attempt < BACKOFF_MS.len() =>
                {
                    let delay_ms = BACKOFF_MS[attempt];
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                Err(err) => break err,
            }
        };

        // Windows Cloud Files (`cldflt.sys`) can reject `MoveFileExW` replace over a placeholder
        // with `ERROR_CLOUD_FILE_UNSUCCESSFUL (389)` or `ERROR_ACCESS_DENIED`. Fall back to
        // overwriting/removing the target before cleaning up staging.
        if matches!(
            move_err.raw_os_error(),
            Some(ERROR_CLOUD_FILE_UNSUCCESSFUL) | Some(ERROR_ACCESS_DENIED)
        ) {
            if !is_dehydrated_cloud_file(target) {
                let staging_mtime = tokio::fs::metadata(staging)
                    .await
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(system_time_to_unix_secs);
                if tokio::fs::copy(staging, target).await.is_ok() {
                    let _ = apply_remote_timestamps(target, staging_mtime);
                    let _ = tokio::fs::remove_file(staging).await;
                    return Ok(());
                }
            }
            if target.exists() && tokio::fs::remove_file(target).await.is_ok() {
                let src = Arc::clone(&src_wide);
                let dst = Arc::clone(&dst_wide);
                let retry_move = tokio::task::spawn_blocking(move || {
                    let ok = unsafe {
                        MoveFileExW(
                            src.as_ptr(),
                            dst.as_ptr(),
                            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                        )
                    };
                    if ok != 0 {
                        Ok(())
                    } else {
                        Err(std::io::Error::last_os_error())
                    }
                })
                .await
                .map_err(|e| CoreError::InvalidState(format!("atomic replace join error: {e}")))?;
                if retry_move.is_ok() {
                    return Ok(());
                }
            }
        }
        Err(CoreError::Io(move_err))
    }
    #[cfg(not(windows))]
    {
        tokio::fs::rename(staging, target).await?;
        Ok(())
    }
}

fn apply_remote_timestamps(path: &Path, fmtime_secs: Option<u64>) -> CoreResult<()> {
    let Some(secs) = fmtime_secs else {
        return Ok(());
    };
    let Some(mtime) = UNIX_EPOCH.checked_add(Duration::from_secs(secs)) else {
        tracing::warn!(
            path = %path.display(),
            secs,
            "remote fmtime out of SystemTime range; skipping timestamp update"
        );
        return Ok(());
    };
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.set_modified(mtime)?;
    Ok(())
}

fn system_time_to_unix_secs(st: SystemTime) -> Option<u64> {
    st.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// Returns `true` when `err` indicates an active OS file-sharing/range lock (`32` / `33`).
pub fn is_file_locked_error(err: &CoreError) -> bool {
    matches!(err, CoreError::Io(io_err) if is_transient_file_lock(io_err))
}

fn is_transient_file_lock(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(32) | Some(33))
        || err.kind() == std::io::ErrorKind::PermissionDenied
}

struct LocalFileScan {
    fmtime_secs: u64,
    file_ct_secs: u64,
    file_size: u64,
    checksum: String,
}

async fn try_scan_local_file_md5(local_path: &Path) -> std::io::Result<LocalFileScan> {
    let mut file = tokio::fs::File::open(local_path).await?;
    let meta = file.metadata().await?;
    let fmtime_secs = meta
        .modified()
        .ok()
        .and_then(system_time_to_unix_secs)
        .unwrap_or(0);
    let file_ct_secs = meta
        .created()
        .ok()
        .and_then(system_time_to_unix_secs)
        .unwrap_or(fmtime_secs);

    let mut hasher = StreamingMd5::new();
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    let mut total_bytes = 0u64;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_bytes += n as u64;
    }

    Ok(LocalFileScan {
        fmtime_secs,
        file_ct_secs,
        file_size: total_bytes,
        checksum: hasher.finalize_hex(),
    })
}

async fn scan_local_file_md5_with_retry(local_path: &Path) -> CoreResult<LocalFileScan> {
    const LOCK_RETRY_BACKOFF_MS: [u64; 4] = [200, 500, 1000, 2000];
    let mut attempt = 0usize;
    loop {
        match try_scan_local_file_md5(local_path).await {
            Ok(res) => return Ok(res),
            Err(e) if is_transient_file_lock(&e) && attempt < LOCK_RETRY_BACKOFF_MS.len() => {
                let delay_ms = LOCK_RETRY_BACKOFF_MS[attempt];
                attempt += 1;
                tracing::debug!(
                    path = %local_path.display(),
                    attempt,
                    delay_ms,
                    error = %e,
                    "local file locked/in-use; retrying streaming MD5 scan"
                );
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            Err(e) => return Err(CoreError::Io(e)),
        }
    }
}

async fn read_small_file_with_retry(local_path: &Path, max_bytes: u64) -> CoreResult<Vec<u8>> {
    const LOCK_RETRY_BACKOFF_MS: [u64; 4] = [200, 500, 1000, 2000];
    let mut attempt = 0usize;
    loop {
        let res: std::io::Result<Vec<u8>> = async {
            let mut file = tokio::fs::File::open(local_path).await?;
            let meta = file.metadata().await?;
            if meta.len() > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::FileTooLarge,
                    "file exceeds in-memory rsync cap",
                ));
            }
            let mut buf = Vec::with_capacity(meta.len() as usize);
            file.read_to_end(&mut buf).await?;
            Ok(buf)
        }
        .await;

        match res {
            Ok(bytes) => return Ok(bytes),
            Err(e) if is_transient_file_lock(&e) && attempt < LOCK_RETRY_BACKOFF_MS.len() => {
                let delay_ms = LOCK_RETRY_BACKOFF_MS[attempt];
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            Err(e) => return Err(CoreError::Io(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_file_lock_detection() {
        let sharing = std::io::Error::from_raw_os_error(32);
        assert!(is_transient_file_lock(&sharing));
        let lock = std::io::Error::from_raw_os_error(33);
        assert!(is_transient_file_lock(&lock));
        let perm = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "locked");
        assert!(is_transient_file_lock(&perm));
        let not_found = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        assert!(!is_transient_file_lock(&not_found));
    }

    #[test]
    fn apply_remote_timestamps_ignores_out_of_range_seconds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ts.bin");
        std::fs::write(&path, b"hello").unwrap();
        apply_remote_timestamps(&path, Some(u64::MAX)).unwrap();
    }

    #[tokio::test]
    async fn atomic_replace_file_overwrites_existing_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        let staging = staging_path_for(&target);
        tokio::fs::write(&target, b"old-content").await.unwrap();
        tokio::fs::write(&staging, b"new-content").await.unwrap();
        atomic_replace_file(&staging, &target).await.unwrap();
        assert!(!staging.exists());
        assert_eq!(tokio::fs::read(&target).await.unwrap(), b"new-content");
    }

    #[test]
    fn is_dehydrated_cloud_attributes_detects_recall_and_offline_bits() {
        assert!(is_dehydrated_cloud_attributes(0x0040_1620));
        assert!(is_dehydrated_cloud_attributes(0x0040_0020));
        assert!(is_dehydrated_cloud_attributes(0x0000_1020));
        assert!(!is_dehydrated_cloud_attributes(0x0000_0020));
    }
}
