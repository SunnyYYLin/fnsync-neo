//! Decoupled Cloud Files & Hydration hook traits (`CloudFilesHook`, `HydrationSink`).
//!
//! `fnsync-core` has NO compile-time dependency on `fnsync-cfapi`. Instead, `fnsync-app`
//! implements [`CloudFilesHook`] and [`HydrationSink`] over `fnsync-cfapi` and injects them
//! into [`crate::engine::SyncEngine`].

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use fnsync_proto::models::{CfInSyncState, CfPinAction, CfPinState, NodeType, PlaceholderIdentity, Task};

use crate::error::CoreResult;

/// Request to create a Windows Cloud Files placeholder entry (file or directory).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaceholderCreateRequest {
    /// Owning sync task ID.
    pub task_id: i64,
    /// Local task sync root directory.
    pub sync_root: PathBuf,
    /// Relative path from `sync_root` using `/` or native separators.
    pub rel_path: String,
    /// Full local target path.
    pub local_path: PathBuf,
    /// Node UUID stored in `PlaceholderIdentity`.
    pub node_id: String,
    /// File or directory type.
    pub node_type: NodeType,
    /// Logical file size in bytes (`0` for directories).
    pub file_size: u64,
    /// Creation timestamp (Unix seconds).
    pub created_at_secs: u64,
    /// Modification timestamp (Unix seconds).
    pub modified_at_secs: u64,
    /// Mark placeholder in-sync immediately upon creation.
    pub mark_in_sync: bool,
}

/// Request to update metadata / hydration state of an existing placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaceholderUpdateRequest {
    /// Owning sync task ID.
    pub task_id: i64,
    /// Full local path.
    pub local_path: PathBuf,
    /// Node UUID stored in `PlaceholderIdentity`.
    pub node_id: String,
    /// Updated logical file size in bytes.
    pub file_size: u64,
    /// Creation timestamp (Unix seconds).
    pub created_at_secs: u64,
    /// Modification timestamp (Unix seconds).
    pub modified_at_secs: u64,
    /// Whether to mark the placeholder in-sync.
    pub mark_in_sync: bool,
    /// Whether to dehydrate the placeholder (`CF_UPDATE_FLAG_DEHYDRATE`).
    pub dehydrate: bool,
}

/// Observed Cloud Files state for a local file or directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaceholderState {
    /// Whether the path is an active Cloud Files placeholder.
    pub is_placeholder: bool,
    /// Parsed `PlaceholderIdentity` if present.
    pub identity: Option<PlaceholderIdentity>,
    /// Current Windows `CF_PIN_STATE`.
    pub pin_state: CfPinState,
    /// Current Windows `CF_IN_SYNC_STATE`.
    pub in_sync_state: CfInSyncState,
    /// Whether the file payload is locally hydrated (not partial/offline-only).
    pub hydrated: bool,
    /// Windows NTFS `FileIndex` / inode if retrieved.
    pub file_index: Option<u64>,
}

/// Streaming sink receiving downloaded payload bytes during on-demand hydration
/// (implemented by `fnsync-cfapi`'s `DemandWriter` bridge or in-memory/file sinks in tests).
#[async_trait]
pub trait HydrationSink: Send {
    /// Writes a sequential chunk starting at `offset` bytes.
    async fn write_chunk(&mut self, offset: u64, data: &[u8]) -> CoreResult<()>;

    /// Flushes any buffered bytes (e.g. `DemandWriter::flush`) and marks transfer complete.
    async fn finish(&mut self) -> CoreResult<()>;

    /// Signals an error/abort to the underlying CFAPI transfer handle.
    async fn abort(&mut self, _reason: &str) -> CoreResult<()> {
        Ok(())
    }
}

/// In-memory [`HydrationSink`] useful for unit tests and verification.
#[derive(Debug, Default)]
pub struct MemoryHydrationSink {
    /// Collected bytes in order.
    pub buffer: Vec<u8>,
    /// Whether [`HydrationSink::finish`] was called.
    pub finished: bool,
    /// Abort reason if [`HydrationSink::abort`] was called.
    pub aborted: Option<String>,
}

#[async_trait]
impl HydrationSink for MemoryHydrationSink {
    async fn write_chunk(&mut self, offset: u64, data: &[u8]) -> CoreResult<()> {
        let start = offset as usize;
        let end = start + data.len();
        if end > self.buffer.len() {
            self.buffer.resize(end, 0);
        }
        self.buffer[start..end].copy_from_slice(data);
        Ok(())
    }

    async fn finish(&mut self) -> CoreResult<()> {
        self.finished = true;
        Ok(())
    }

    async fn abort(&mut self, reason: &str) -> CoreResult<()> {
        self.aborted = Some(reason.to_string());
        Ok(())
    }
}

/// Asynchronous hook trait connecting `fnsync-core` sync logic to Windows Cloud Files (`fnsync-cfapi`).
///
/// Implementations must be safe to call concurrently across tasks; non-cloud tasks (`open_cloud == 0`)
/// or headless test environments can use [`NoopCloudFilesHook`].
#[async_trait]
pub trait CloudFilesHook: Send + Sync {
    /// Returns `true` when running in isolated test mode (no Windows SyncRoot registration).
    fn is_isolated(&self) -> bool {
        false
    }

    /// Registers a task's sync root with Windows StorageProvider / Cloud Files.
    ///
    /// Returns `true` when the sync root was freshly registered (not already
    /// registered under the same SyncRoot ID).
    async fn register_sync_root(&self, task: &Task) -> CoreResult<bool>;

    /// Unregisters a task's sync root.
    async fn unregister_sync_root(&self, task: &Task) -> CoreResult<()>;

    /// Connects a registered sync root and attaches CFAPI callbacks.
    async fn connect_sync_root(&self, task: &Task) -> CoreResult<()>;

    /// Disconnects an active sync root connection for `task_id`.
    async fn disconnect_sync_root(&self, task_id: i64) -> CoreResult<()>;

    /// Creates a cloud placeholder file or directory, optionally returning its local `file_index`.
    async fn create_placeholder(&self, req: PlaceholderCreateRequest) -> CoreResult<Option<u64>>;

    /// Updates placeholder metadata, in-sync state, or triggers dehydration.
    async fn update_placeholder(&self, req: PlaceholderUpdateRequest) -> CoreResult<()>;

    /// Marks an existing local placeholder as `CF_IN_SYNC_STATE_IN_SYNC`.
    async fn mark_in_sync(&self, path: &Path) -> CoreResult<()>;

    /// Sets the `CF_PIN_STATE` via [`CfPinAction`] (optionally recursive for directories).
    async fn set_pin_state(&self, path: &Path, action: CfPinAction, recurse: bool)
        -> CoreResult<()>;

    /// Dehydrates a hydrated placeholder (`free_space`).
    async fn dehydrate_placeholder(&self, path: &Path) -> CoreResult<()>;

    /// Synchronously hydrates a dehydrated placeholder from offset 0 to EOF.
    async fn hydrate_placeholder(&self, path: &Path) -> CoreResult<()>;

    /// Inspects current CFAPI placeholder state and `PlaceholderIdentity`.
    async fn get_placeholder_state(&self, path: &Path) -> CoreResult<Option<PlaceholderState>>;

    /// Notifies Windows Explorer (`SHChangeNotify`) that an item or directory changed.
    async fn notify_shell_update(&self, path: &Path, is_dir: bool) -> CoreResult<()>;

    /// Reports live transfer progress `[completed, total]` via Shell `IPropertyStore`.
    async fn update_transfer_progress(
        &self,
        path: &Path,
        completed: u64,
        total: u64,
    ) -> CoreResult<()>;
}

/// Default no-op [`CloudFilesHook`] used when `open_cloud` is disabled or in headless/non-CFAPI tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCloudFilesHook;

#[async_trait]
impl CloudFilesHook for NoopCloudFilesHook {
    async fn register_sync_root(&self, _task: &Task) -> CoreResult<bool> {
        Ok(false)
    }

    async fn unregister_sync_root(&self, _task: &Task) -> CoreResult<()> {
        Ok(())
    }

    async fn connect_sync_root(&self, _task: &Task) -> CoreResult<()> {
        Ok(())
    }

    async fn disconnect_sync_root(&self, _task_id: i64) -> CoreResult<()> {
        Ok(())
    }

    async fn create_placeholder(&self, _req: PlaceholderCreateRequest) -> CoreResult<Option<u64>> {
        Ok(None)
    }

    async fn update_placeholder(&self, _req: PlaceholderUpdateRequest) -> CoreResult<()> {
        Ok(())
    }

    async fn mark_in_sync(&self, _path: &Path) -> CoreResult<()> {
        Ok(())
    }

    async fn set_pin_state(
        &self,
        _path: &Path,
        _action: CfPinAction,
        _recurse: bool,
    ) -> CoreResult<()> {
        Ok(())
    }

    async fn dehydrate_placeholder(&self, _path: &Path) -> CoreResult<()> {
        Ok(())
    }

    async fn hydrate_placeholder(&self, _path: &Path) -> CoreResult<()> {
        Ok(())
    }

    async fn get_placeholder_state(&self, _path: &Path) -> CoreResult<Option<PlaceholderState>> {
        Ok(None)
    }

    async fn notify_shell_update(&self, _path: &Path, _is_dir: bool) -> CoreResult<()> {
        Ok(())
    }

    async fn update_transfer_progress(
        &self,
        _path: &Path,
        _completed: u64,
        _total: u64,
    ) -> CoreResult<()> {
        Ok(())
    }
}
