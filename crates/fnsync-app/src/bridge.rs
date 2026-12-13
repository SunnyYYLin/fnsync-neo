//! Bridge between `fnsync-core` (`CloudFilesHook`, `HydrationSink`, `SyncEngine`, `Store`)
//! and `fnsync-cfapi` (`registrar`, `connector`, `placeholder`, `DemandWriter`, `shell_notify`,
//! `CfSyncDelegate`, `CfMenuDelegate`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use async_trait::async_trait;
use fnsync_cfapi::{
    connector::SyncRootConnector,
    hydration::{DemandWriter, ShellProgressReporter},
    placeholder::{
        convert_to_placeholder, create_placeholders,
        dehydrate_placeholder as cf_dehydrate_placeholder, get_placeholder_info,
        hydrate_placeholder as cf_hydrate_placeholder, is_placeholder, mark_placeholder_in_sync,
        sync_placeholder_state, to_win32_path_string, PlaceholderCreateSpec,
        UPDATE_FLAGS_MARK_IN_SYNC_PARTIAL,
    },
    registrar::{register_sync_root, unregister_sync_root, SyncRootConfig},
    shell_notify::{notify_update_dir, notify_update_item},
    traits::{
        CancelFetchDataContext, CfMenuCommand, CfMenuDelegate, CfSyncDelegate,
        DehydrateCompletionContext, DehydrateContext, FetchDataContext, RenameCompletionContext,
    },
    CfError, CfResult, CldApi,
};
use fnsync_core::{
    hooks::{
        CloudFilesHook, HydrationSink, PlaceholderCreateRequest, PlaceholderState,
        PlaceholderUpdateRequest,
    },
    store::{FileNodeRecord, Store},
    CoreError, CoreResult, SyncEngine,
};
use fnsync_proto::{
    http_sync::unix_secs_to_filetime,
    models::{
        CfInSyncState, CfPinAction, FileStatus, MenuStates, NodeData, NodeType,
        PlaceholderIdentity, Task, ROOT_NODE_ID,
    },
};
use uuid::Uuid;
use windows::core::PCWSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::CloudFilters::{
    CF_FS_METADATA, CF_IN_SYNC_STATE, CF_SET_IN_SYNC_FLAG_NONE, CF_SET_PIN_FLAG_NONE,
    CF_SET_PIN_FLAG_RECURSE, CF_UPDATE_FLAGS, CF_UPDATE_FLAG_ALLOW_PARTIAL,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_BASIC_INFO, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_GENERIC_WRITE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    WRITE_DAC,
};

const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001_u32 as i32;
const MENU_ACTION_ACCESS: u32 = 0x0012_0116;

/// Converts a [`CfError`] into a [`CoreError`].
pub fn cf_err_to_core(err: CfError) -> CoreError {
    match err {
        CfError::Cancelled => CoreError::Cancelled("CFAPI operation cancelled".to_string()),
        CfError::Io(e) => CoreError::Io(e),
        CfError::Proto(e) => CoreError::Proto(e),
        CfError::Json(e) => CoreError::Json(e),
        other => CoreError::InvalidState(other.to_string()),
    }
}

/// Converts a [`CoreError`] into a [`CfError`].
pub fn core_err_to_cf(err: CoreError) -> CfError {
    match err {
        CoreError::Cancelled(_) => CfError::Cancelled,
        CoreError::Io(e) => CfError::Io(e),
        CoreError::Proto(e) => CfError::Proto(e),
        CoreError::Json(e) => CfError::Json(e),
        other => CfError::Delegate(other.to_string()),
    }
}

/// [`HydrationSink`] adapter forwarding downloaded payload chunks into `fnsync-cfapi`'s [`DemandWriter`].
pub struct DemandWriterHydrationSink<'a> {
    writer: &'a mut DemandWriter,
}

impl<'a> DemandWriterHydrationSink<'a> {
    /// Wraps a mutable [`DemandWriter`] reference as an async [`HydrationSink`].
    pub fn new(writer: &'a mut DemandWriter) -> Self {
        Self { writer }
    }
}

#[async_trait]
impl HydrationSink for DemandWriterHydrationSink<'_> {
    async fn write_chunk(&mut self, _offset: u64, data: &[u8]) -> CoreResult<()> {
        self.writer.write(data).map_err(cf_err_to_core)
    }

    async fn finish(&mut self) -> CoreResult<()> {
        self.writer.finish().map_err(cf_err_to_core)
    }

    async fn abort(&mut self, _reason: &str) -> CoreResult<()> {
        self.writer.fail(STATUS_UNSUCCESSFUL);
        Ok(())
    }
}

/// Bridges `fnsync-core` (`SyncEngine`, `Store`, `CloudFilesHook`) and `fnsync-cfapi`
/// (`SyncRootConnector`, `DemandWriter`, `PipeServer` delegates).
pub struct CloudFilesBridge {
    store: Store,
    cldapi: Arc<CldApi>,
    runtime: tokio::runtime::Handle,
    isolated: bool,
    explicit_aumid: Option<String>,
    sync_root_prefix: Option<String>,
    engine: OnceLock<Weak<SyncEngine>>,
    connections: Mutex<HashMap<i64, SyncRootConnector>>,
    ui_opener: OnceLock<Arc<dyn Fn() + Send + Sync>>,
}

impl CloudFilesBridge {
    /// Creates a new bridge, dynamically loading `cldapi.dll` via [`CldApi::global`].
    pub fn new(
        store: Store,
        runtime: tokio::runtime::Handle,
        isolated: bool,
    ) -> CfResult<Self> {
        let cldapi = CldApi::global()?;
        Ok(Self {
            store,
            cldapi,
            runtime,
            isolated,
            explicit_aumid: None,
            sync_root_prefix: None,
            engine: OnceLock::new(),
            connections: Mutex::new(HashMap::new()),
            ui_opener: OnceLock::new(),
        })
    }

    /// Creates a bridge with an explicit [`CldApi`] instance.
    pub fn with_cldapi(
        store: Store,
        cldapi: Arc<CldApi>,
        runtime: tokio::runtime::Handle,
        isolated: bool,
    ) -> Self {
        Self {
            store,
            cldapi,
            runtime,
            isolated,
            explicit_aumid: None,
            sync_root_prefix: None,
            engine: OnceLock::new(),
            connections: Mutex::new(HashMap::new()),
            ui_opener: OnceLock::new(),
        }
    }

    /// Configures optional explicit fallback AUMID and SyncRoot ID prefix overrides.
    pub fn with_sync_root_identity(
        mut self,
        explicit_aumid: Option<String>,
        sync_root_prefix: Option<String>,
    ) -> Self {
        self.explicit_aumid = explicit_aumid;
        self.sync_root_prefix = sync_root_prefix;
        self
    }

    /// Computes the Windows SyncRoot ID for `task`, honoring `sync_root_prefix` if set.
    pub fn sync_root_id_for(&self, task: &Task) -> String {
        if let Some(ref prefix) = self.sync_root_prefix {
            if !prefix.is_empty() {
                return format!("{prefix}!Task-{}", task.id);
            }
        }
        let ident = task.identifier.trim();
        if !ident.is_empty() {
            if ident.contains('!') {
                ident.to_string()
            } else {
                format!("{ident}!Task-{}", task.id)
            }
        } else {
            format!("FnSync!Task-{}", task.id)
        }
    }

    /// Builds a [`SyncRootConfig`] for `task` using this bridge's identity overrides.
    pub fn build_sync_root_config(&self, task: &Task) -> SyncRootConfig {
        let has_prefix = self
            .sync_root_prefix
            .as_ref()
            .is_some_and(|p| !p.is_empty());
        let display = if has_prefix {
            format!("飞牛同步 (ARM64) - {}", task.name)
        } else if task.name.trim().is_empty() {
            format!("FnSync Task {}", task.id)
        } else {
            task.name.clone()
        };
        let mut cfg = SyncRootConfig::new(self.sync_root_id_for(task), display, &task.pc_path);
        cfg.explicit_aumid = self.explicit_aumid.clone();
        cfg
    }

    /// Attaches a weak reference to [`SyncEngine`] after engine construction.
    pub fn attach_engine(&self, engine: &Arc<SyncEngine>) {
        let _ = self.engine.set(Arc::downgrade(engine));
    }

    /// Attaches a callback invoked when Explorer requests `OpenWeb` or `Settings`.
    pub fn attach_ui_opener(&self, opener: Arc<dyn Fn() + Send + Sync>) {
        let _ = self.ui_opener.set(opener);
    }

    /// Returns the underlying unified WAL [`Store`].
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Returns the loaded [`CldApi`] handle.
    pub fn cldapi(&self) -> &Arc<CldApi> {
        &self.cldapi
    }

    /// Returns whether `--isolated` mode is active (suppresses WinRT/registry/SyncRoot side effects).
    pub const fn is_isolated(&self) -> bool {
        self.isolated
    }

    fn require_engine(&self) -> CfResult<Arc<SyncEngine>> {
        self.engine
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| CfError::Delegate("SyncEngine is not attached or has shut down".to_string()))
    }

    /// Executes an async engine future from synchronous CFAPI/pipe threads without panicking
    /// even if invoked inside an active Tokio runtime during tests.
    fn block_on_engine<F, R>(&self, fut: F) -> R
    where
        F: std::future::Future<Output = R> + Send,
        R: Send,
    {
        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::scope(|s| {
                s.spawn(|| self.runtime.block_on(fut))
                    .join()
                    .expect("bridge helper thread panicked")
            })
        } else {
            self.runtime.block_on(fut)
        }
    }

    /// Resolves `(task_id, local_path)` from `PlaceholderIdentity` and/or local path via `Store`.
    pub fn resolve_task_and_path(
        &self,
        identity: Option<&PlaceholderIdentity>,
        raw_path: &str,
    ) -> CfResult<(i64, PathBuf)> {
        if let Some(id) = identity {
            let task_id = id.task_id as i64;
            if let Ok(Some(task)) = self.store.get_task(task_id) {
                if !raw_path.is_empty() {
                    return Ok((task_id, PathBuf::from(raw_path)));
                }
                if let Ok(Some(rel)) = self.store.resolve_node_path(task_id, &id.node_id) {
                    let full = PathBuf::from(&task.pc_path).join(rel.replace('/', "\\"));
                    return Ok((task_id, full));
                }
                return Ok((task_id, PathBuf::from(raw_path)));
            }
        }

        let path = Path::new(raw_path);
        if let Some(task) = find_task_for_path(&self.store, path).map_err(core_err_to_cf)? {
            return Ok((task.id, path.to_path_buf()));
        }

        Err(CfError::PathNotFound(format!(
            "no matching sync task for path '{raw_path}'"
        )))
    }

    /// Looks up a [`FileNodeRecord`] in `Store` by [`PlaceholderIdentity`] or fallback relative path.
    pub fn lookup_file_node(
        &self,
        task_id: i64,
        identity: Option<&PlaceholderIdentity>,
        local_path: &Path,
    ) -> CoreResult<Option<FileNodeRecord>> {
        if let Some(id) = identity {
            if let Some(node) = self.store.get_file_node(task_id, &id.node_id)? {
                return Ok(Some(node));
            }
        }
        if let Some(task) = self.store.get_task(task_id)? {
            if let Ok(rel) = strip_task_rel_path(&task, local_path) {
                return self.store.get_node_by_rel_path(task_id, &rel);
            }
        }
        Ok(None)
    }

    /// Returns the number of currently connected CFAPI sync roots.
    pub fn active_connection_count(&self) -> usize {
        self.connections.lock().map(|g| g.len()).unwrap_or(0)
    }
}

/// Cycle-free weak delegate wrapper passed to [`SyncRootConnector::connect`] and [`PipeServer`].
pub struct WeakBridgeDelegate(pub Weak<CloudFilesBridge>);

impl WeakBridgeDelegate {
    fn upgrade(&self) -> CfResult<Arc<CloudFilesBridge>> {
        self.0
            .upgrade()
            .ok_or_else(|| CfError::Delegate("CloudFilesBridge dropped".to_string()))
    }
}

impl CfSyncDelegate for WeakBridgeDelegate {
    fn on_fetch_data(&self, ctx: FetchDataContext, writer: &mut DemandWriter) -> CfResult<()> {
        self.upgrade()?.on_fetch_data(ctx, writer)
    }

    fn on_cancel_fetch_data(&self, ctx: CancelFetchDataContext) {
        if let Ok(b) = self.upgrade() {
            b.on_cancel_fetch_data(ctx);
        }
    }

    fn on_rename_completion(&self, ctx: RenameCompletionContext) -> CfResult<()> {
        self.upgrade()?.on_rename_completion(ctx)
    }

    fn on_dehydrate(&self, ctx: DehydrateContext) -> CfResult<()> {
        self.upgrade()?.on_dehydrate(ctx)
    }

    fn on_dehydrate_completion(&self, ctx: DehydrateCompletionContext) {
        if let Ok(b) = self.upgrade() {
            b.on_dehydrate_completion(ctx);
        }
    }
}

impl CfMenuDelegate for WeakBridgeDelegate {
    fn query_menu_states(&self, files: &[String]) -> CfResult<MenuStates> {
        self.upgrade()?.query_menu_states(files)
    }

    fn invoke(&self, command: &str, files: &[String]) -> CfResult<()> {
        self.upgrade()?.invoke(command, files)
    }
}

#[async_trait]
impl CloudFilesHook for CloudFilesBridge {
    fn is_isolated(&self) -> bool {
        self.isolated
    }

    async fn register_sync_root(&self, task: &Task) -> CoreResult<bool> {
        if self.isolated {
            tracing::debug!(task_id = task.id, "isolated mode: skipping register_sync_root");
            return Ok(false);
        }
        let cfg = self.build_sync_root_config(task);
        let path = cfg.sync_root_path.clone();
        if !path.exists() {
            tokio::fs::create_dir_all(&path).await?;
        }
        tokio::task::spawn_blocking(move || register_sync_root(&cfg))
            .await
            .map_err(|e| CoreError::InvalidState(format!("register_sync_root join error: {e}")))?
            .map(|res| {
                tracing::info!(
                    task_id = task.id,
                    newly_registered = res.was_newly_registered,
                    verified = res.verified_via_winrt,
                    aumid = res.wrote_fallback_aumid,
                    "registered Windows Cloud Files sync root"
                );
                res.was_newly_registered
            })
            .map_err(cf_err_to_core)
    }

    async fn unregister_sync_root(&self, task: &Task) -> CoreResult<()> {
        if self.isolated {
            tracing::debug!(task_id = task.id, "isolated mode: skipping unregister_sync_root");
            return Ok(());
        }
        let cldapi = Arc::clone(&self.cldapi);
        let sync_root_id = self.sync_root_id_for(task);
        let pc_path = PathBuf::from(&task.pc_path);
        tokio::task::spawn_blocking(move || {
            unregister_sync_root(Some(&cldapi), Some(&sync_root_id), Some(&pc_path), None)
        })
        .await
        .map_err(|e| CoreError::InvalidState(format!("unregister_sync_root join error: {e}")))?
        .map_err(cf_err_to_core)
    }

    async fn connect_sync_root(&self, task: &Task) -> CoreResult<()> {
        if self.isolated {
            tracing::debug!(task_id = task.id, "isolated mode: skipping connect_sync_root");
            return Ok(());
        }
        {
            let guard = self
                .connections
                .lock()
                .map_err(|_| CoreError::InvalidState("connections mutex poisoned".into()))?;
            if guard.contains_key(&task.id) {
                return Ok(());
            }
        }

        // Note: `Arc<CloudFilesBridge>` may own `connections`; if `connect_sync_root` is called
        // through `Arc<dyn CloudFilesHook>`, `engine` already holds an `Arc<CloudFilesBridge>`.
        // Use `Weak` via an Arc clone only if we have an engine attached; otherwise connect with
        // a temporary `WeakBridgeDelegate` backed by `engine` -> `cf_hook`? Since `CloudFilesBridge`
        // doesn't hold `Arc<Self>`, we wrap a lightweight `EngineBoundSyncDelegate` holding
        // `Weak<SyncEngine>` + `Store` + `CldApi` so there is zero Arc cycle!
        let delegate: Arc<dyn CfSyncDelegate> = Arc::new(EngineBoundSyncDelegate {
            store: self.store.clone(),
            cldapi: Arc::clone(&self.cldapi),
            runtime: self.runtime.clone(),
            engine: self.engine.get().cloned().unwrap_or_default(),
        });

        let cldapi = Arc::clone(&self.cldapi);
        let root_path = PathBuf::from(&task.pc_path);
        let connector = tokio::task::spawn_blocking(move || {
            SyncRootConnector::connect(cldapi, root_path, delegate)
        })
        .await
        .map_err(|e| CoreError::InvalidState(format!("connect_sync_root join error: {e}")))?
        .map_err(cf_err_to_core)?;

        let old = {
            let mut guard = self
                .connections
                .lock()
                .map_err(|_| CoreError::InvalidState("connections mutex poisoned".into()))?;
            guard.insert(task.id, connector)
        };
        if let Some(old_conn) = old {
            match tokio::task::spawn_blocking(move || old_conn.disconnect()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(task_id = task.id, "disconnect replaced connector failed: {e}");
                }
                Err(e) => {
                    tracing::warn!(task_id = task.id, "disconnect replaced connector join error: {e}");
                }
            }
        }
        Ok(())
    }

    async fn disconnect_sync_root(&self, task_id: i64) -> CoreResult<()> {
        let connector = {
            let mut guard = self
                .connections
                .lock()
                .map_err(|_| CoreError::InvalidState("connections mutex poisoned".into()))?;
            guard.remove(&task_id)
        };
        if let Some(conn) = connector {
            tokio::task::spawn_blocking(move || conn.disconnect())
                .await
                .map_err(|e| CoreError::InvalidState(format!("disconnect join error: {e}")))?
                .map_err(cf_err_to_core)?;
        }
        Ok(())
    }

    async fn create_placeholder(&self, req: PlaceholderCreateRequest) -> CoreResult<Option<u64>> {
        if self.isolated {
            if req.node_type == NodeType::Dir && !req.local_path.exists() {
                tokio::fs::create_dir_all(&req.local_path).await?;
            }
            return Ok(None);
        }
        let store = self.store.clone();
        let cldapi = Arc::clone(&self.cldapi);

        tokio::task::spawn_blocking(move || {
            let mut node_id = req.node_id.clone();
            let mut existing_node = if !node_id.is_empty() {
                store.get_file_node(req.task_id, &node_id)?
            } else {
                None
            };
            if existing_node.is_none() {
                if let Some(found) = store.get_node_by_rel_path(req.task_id, &req.rel_path)? {
                    if node_id.is_empty() {
                        node_id = found.node.id.clone();
                    }
                    existing_node = Some(found);
                }
            }
            if node_id.is_empty() {
                node_id = Uuid::new_v4().to_string();
            }

            let parent_dir = req.local_path.parent().unwrap_or(&req.sync_root);
            if !parent_dir.exists() {
                std::fs::create_dir_all(parent_dir)?;
            }
            let file_name = req
                .local_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| req.rel_path.clone());

            let identity = PlaceholderIdentity::new(req.task_id as u64, node_id.clone());
            if req.local_path.exists() {
                if !is_placeholder(&cldapi, &req.local_path).unwrap_or(false) {
                    convert_to_placeholder(&cldapi, &req.local_path, &identity, req.mark_in_sync)
                        .map_err(cf_err_to_core)?;
                } else if req.mark_in_sync {
                    mark_placeholder_in_sync(&cldapi, &req.local_path).map_err(cf_err_to_core)?;
                }
            } else {
                let mut spec = if req.node_type == NodeType::Dir {
                    PlaceholderCreateSpec::directory(file_name, identity)
                } else {
                    PlaceholderCreateSpec::file(file_name, req.file_size, identity)
                };
                spec.mark_in_sync = req.mark_in_sync;
                spec.creation_time = unix_secs_to_filetime(req.created_at_secs) as i64;
                spec.last_write_time = unix_secs_to_filetime(req.modified_at_secs) as i64;
                spec.last_access_time = spec.last_write_time;
                spec.change_time = spec.last_write_time;

                create_placeholders(&cldapi, parent_dir, &[spec]).map_err(cf_err_to_core)?;
            }

            let file_index = get_placeholder_info(&cldapi, &req.local_path)
                .ok()
                .and_then(|info| (info.file_id > 0).then_some(info.file_id as u64));

            if let Some(mut rec) = existing_node {
                rec.node.file_index = file_index.or(rec.node.file_index);
                rec.cf_in_sync = i32::from(req.mark_in_sync);
                store.upsert_file_node(&rec)?;
            }

            notify_update_item(&req.local_path);
            Ok(file_index)
        })
        .await
        .map_err(|e| CoreError::InvalidState(format!("create_placeholder join error: {e}")))?
    }

    async fn update_placeholder(&self, req: PlaceholderUpdateRequest) -> CoreResult<()> {
        if self.isolated {
            return Ok(());
        }
        let store = self.store.clone();
        let cldapi = Arc::clone(&self.cldapi);

        tokio::task::spawn_blocking(move || {
            let mut identity = PlaceholderIdentity::new(req.task_id as u64, req.node_id.clone());
            if identity.node_id.is_empty() {
                if let Some(task) = store.get_task(req.task_id)? {
                    if let Ok(rel) = strip_task_rel_path(&task, &req.local_path) {
                        if let Some(node) = store.get_node_by_rel_path(req.task_id, &rel)? {
                            identity.node_id = node.node.id;
                        }
                    }
                }
            }

            if req.dehydrate && req.local_path.is_file() {
                cf_dehydrate_placeholder(&cldapi, &req.local_path).map_err(cf_err_to_core)?;
            } else {
                let handle = open_write_dac_fallback(&req.local_path, FILE_GENERIC_WRITE.0)
                    .map_err(cf_err_to_core)?;
                let id_bytes = if identity.node_id.is_empty() {
                    None
                } else {
                    Some(identity.to_json_bytes()?)
                };
                let ctime = unix_secs_to_filetime(req.created_at_secs) as i64;
                let mtime = unix_secs_to_filetime(req.modified_at_secs) as i64;
                let fs_meta = CF_FS_METADATA {
                    BasicInfo: FILE_BASIC_INFO {
                        CreationTime: ctime,
                        LastAccessTime: mtime,
                        LastWriteTime: mtime,
                        ChangeTime: mtime,
                        FileAttributes: 0,
                    },
                    FileSize: req.file_size as i64,
                };
                if req.mark_in_sync {
                    if cldapi
                        .update_placeholder(
                            handle.0,
                            Some(&fs_meta),
                            id_bytes.as_deref(),
                            None,
                            CF_UPDATE_FLAGS(UPDATE_FLAGS_MARK_IN_SYNC_PARTIAL),
                        )
                        .is_err()
                    {
                        cldapi
                            .update_placeholder(
                                handle.0,
                                Some(&fs_meta),
                                id_bytes.as_deref(),
                                None,
                                CF_UPDATE_FLAG_ALLOW_PARTIAL,
                            )
                            .map_err(cf_err_to_core)?;
                        cldapi
                            .set_in_sync_state(
                                handle.0,
                                CF_IN_SYNC_STATE(CfInSyncState::InSync as i32),
                                CF_SET_IN_SYNC_FLAG_NONE,
                            )
                            .map_err(cf_err_to_core)?;
                    }
                } else {
                    cldapi
                        .update_placeholder(
                            handle.0,
                            Some(&fs_meta),
                            id_bytes.as_deref(),
                            None,
                            CF_UPDATE_FLAG_ALLOW_PARTIAL,
                        )
                        .map_err(cf_err_to_core)?;
                }
            }

            if !identity.node_id.is_empty() {
                if let Some(node) = store.get_file_node(req.task_id, &identity.node_id)? {
                    store.update_node_cf_state(
                        req.task_id,
                        &node.node.id,
                        node.cf_pin_state,
                        if req.mark_in_sync {
                            CfInSyncState::InSync as i32
                        } else {
                            node.cf_in_sync
                        },
                        if req.dehydrate { false } else { node.hydrated },
                        0,
                    )?;
                }
            }

            notify_update_item(&req.local_path);
            Ok(())
        })
        .await
        .map_err(|e| CoreError::InvalidState(format!("update_placeholder join error: {e}")))?
    }

    async fn mark_in_sync(&self, path: &Path) -> CoreResult<()> {
        if self.isolated {
            return Ok(());
        }
        let store = self.store.clone();
        let cldapi = Arc::clone(&self.cldapi);
        let path = path.to_path_buf();

        tokio::task::spawn_blocking(move || {
            if !is_placeholder(&cldapi, &path).unwrap_or(false) {
                if let Some(task) = find_task_for_path(&store, &path)? {
                    let rel = strip_task_rel_path_preserve_case(&task, &path)?;
                    if !rel.is_empty() {
                        let node_type = if path.is_dir() {
                            NodeType::Dir
                        } else {
                            NodeType::File
                        };
                        let node_id = ensure_file_node_for_rel(&store, task.id, &rel, node_type)?;
                        let identity = PlaceholderIdentity::new(task.id as u64, node_id.clone());
                        convert_to_placeholder(&cldapi, &path, &identity, true)
                            .map_err(cf_err_to_core)?;
                        if let Some(mut rec) = store.get_file_node(task.id, &node_id)? {
                            let file_index = get_placeholder_info(&cldapi, &path)
                                .ok()
                                .and_then(|info| (info.file_id > 0).then_some(info.file_id as u64));
                            rec.node.file_index = file_index.or(rec.node.file_index);
                            rec.cf_in_sync = CfInSyncState::InSync as i32;
                            rec.hydrated = true;
                            store.upsert_file_node(&rec)?;
                        }
                    }
                }
            } else {
                sync_placeholder_state(&cldapi, &path)
                    .or_else(|_| mark_placeholder_in_sync(&cldapi, &path))
                    .map_err(cf_err_to_core)?;
                if let Ok(info) = get_placeholder_info(&cldapi, &path) {
                    if let Ok(id) = info.parse_identity() {
                        let task_id = id.task_id as i64;
                        if let Some(node) = store.get_file_node(task_id, &id.node_id)? {
                            store.update_node_cf_state(
                                task_id,
                                &node.node.id,
                                node.cf_pin_state,
                                CfInSyncState::InSync as i32,
                                info.is_hydrated() || node.hydrated,
                                0,
                            )?;
                        }
                    }
                }
            }
            notify_update_item(&path);
            Ok(())
        })
        .await
        .map_err(|e| CoreError::InvalidState(format!("mark_in_sync join error: {e}")))?
    }

    async fn set_pin_state(&self, path: &Path, action: CfPinAction, recurse: bool) -> CoreResult<()> {
        if self.isolated {
            return Ok(());
        }
        let store = self.store.clone();
        let cldapi = Arc::clone(&self.cldapi);
        let path = path.to_path_buf();

        tokio::task::spawn_blocking(move || {
            let pin_flags = if recurse {
                CF_SET_PIN_FLAG_RECURSE
            } else {
                CF_SET_PIN_FLAG_NONE
            };
            let target_pin = action.to_pin_state();
            {
                let handle = open_path_raw(&path, MENU_ACTION_ACCESS).map_err(cf_err_to_core)?;
                cldapi
                    .set_pin_state(
                        handle.0,
                        windows::Win32::Storage::CloudFilters::CF_PIN_STATE(target_pin as i32),
                        pin_flags,
                    )
                    .map_err(cf_err_to_core)?;
            }
            if action.notifies_shell_item() {
                notify_update_item(&path);
            }
            if let Ok(info) = get_placeholder_info(&cldapi, &path) {
                if let Ok(id) = info.parse_identity() {
                    let task_id = id.task_id as i64;
                    if let Ok(Some(node)) = store.get_file_node(task_id, &id.node_id) {
                        let _ = store.update_node_cf_state(
                            task_id,
                            &node.node.id,
                            target_pin as i32,
                            node.cf_in_sync,
                            node.hydrated,
                            0,
                        );
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| CoreError::InvalidState(format!("set_pin_state join error: {e}")))?
    }

    async fn dehydrate_placeholder(&self, path: &Path) -> CoreResult<()> {
        if self.isolated {
            return Ok(());
        }
        let store = self.store.clone();
        let cldapi = Arc::clone(&self.cldapi);
        let path = path.to_path_buf();

        tokio::task::spawn_blocking(move || {
            cf_dehydrate_placeholder(&cldapi, &path).map_err(cf_err_to_core)?;
            if let Ok(info) = get_placeholder_info(&cldapi, &path) {
                if let Ok(id) = info.parse_identity() {
                    let task_id = id.task_id as i64;
                    if let Ok(Some(node)) = store.get_file_node(task_id, &id.node_id) {
                        let _ = store.update_node_cf_state(
                            task_id,
                            &node.node.id,
                            node.cf_pin_state,
                            CfInSyncState::InSync as i32,
                            false,
                            0,
                        );
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| CoreError::InvalidState(format!("dehydrate_placeholder join error: {e}")))?
    }

    async fn hydrate_placeholder(&self, path: &Path) -> CoreResult<()> {
        if self.isolated {
            return Ok(());
        }
        let cldapi = Arc::clone(&self.cldapi);
        let path = path.to_path_buf();

        tokio::task::spawn_blocking(move || {
            cf_hydrate_placeholder(&cldapi, &path).map_err(cf_err_to_core)
        })
        .await
        .map_err(|e| CoreError::InvalidState(format!("hydrate_placeholder join error: {e}")))?
    }

    async fn get_placeholder_state(&self, path: &Path) -> CoreResult<Option<PlaceholderState>> {
        let store = self.store.clone();
        let cldapi = Arc::clone(&self.cldapi);
        let path = path.to_path_buf();

        tokio::task::spawn_blocking(move || {
            if !path.exists() {
                return Ok(None);
            }
            let Ok(true) = is_placeholder(&cldapi, &path) else {
                return Ok(None);
            };
            let info = match get_placeholder_info(&cldapi, &path) {
                Ok(i) => i,
                Err(_) => return Ok(None),
            };
            let mut identity = info.parse_identity().ok();
            let file_index = (info.file_id > 0).then_some(info.file_id as u64);

            // Cross-check / enrich identity via Store `file_nodes` using `file_index` or path.
            let db_node = if let Some(ref id) = identity {
                store.get_file_node(id.task_id as i64, &id.node_id)?
            } else if let Some(task) = find_task_for_path(&store, &path)? {
                let by_idx = match file_index {
                    Some(idx) => store.find_node_by_file_index(task.id, idx)?,
                    None => None,
                };
                let by_path = if by_idx.is_some() {
                    by_idx
                } else if let Ok(rel) = strip_task_rel_path(&task, &path) {
                    store.get_node_by_rel_path(task.id, &rel)?
                } else {
                    None
                };
                if let Some(ref n) = by_path {
                    identity = Some(PlaceholderIdentity::new(task.id as u64, n.node.id.clone()));
                }
                by_path
            } else {
                None
            };

            #[cfg(windows)]
            let zero_byte_hydrated = {
                use std::os::windows::fs::MetadataExt;
                std::fs::symlink_metadata(&path)
                    .map(|m| !m.is_dir() && m.len() == 0 && (m.file_attributes() & 0x0040_0000) == 0)
                    .unwrap_or(false)
            };
            #[cfg(not(windows))]
            let zero_byte_hydrated = false;

            let hydrated = info.is_hydrated()
                || zero_byte_hydrated
                || db_node
                    .as_ref()
                    .is_some_and(|n| n.hydrated && n.node.file_size.unwrap_or(0) == 0);

            Ok(Some(PlaceholderState {
                is_placeholder: true,
                identity,
                pin_state: info.pin_state,
                in_sync_state: info.in_sync_state,
                hydrated,
                file_index,
            }))
        })
        .await
        .map_err(|e| CoreError::InvalidState(format!("get_placeholder_state join error: {e}")))?
    }

    async fn notify_shell_update(&self, path: &Path, is_dir: bool) -> CoreResult<()> {
        if is_dir {
            notify_update_dir(path);
        } else {
            notify_update_item(path);
        }
        Ok(())
    }

    async fn update_transfer_progress(
        &self,
        path: &Path,
        completed: u64,
        total: u64,
    ) -> CoreResult<()> {
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            // Non-fatal if Explorer property store isn't available on non-SyncRoot test dirs.
            let _ = ShellProgressReporter::set_transfer_progress(&path, completed, total);
        })
        .await
        .map_err(|e| CoreError::InvalidState(format!("update_transfer_progress join error: {e}")))?;
        Ok(())
    }
}

impl CfSyncDelegate for CloudFilesBridge {
    fn on_fetch_data(&self, ctx: FetchDataContext, writer: &mut DemandWriter) -> CfResult<()> {
        let engine = self.require_engine()?;
        let (task_id, local_path) =
            self.resolve_task_and_path(ctx.parsed_identity.as_ref(), &ctx.normalized_path)?;
        let expected_size = ctx.file_size.max(0) as u64;

        self.block_on_engine(async move {
            let mut sink = DemandWriterHydrationSink::new(writer);
            engine
                .on_cf_fetch_data(task_id, &local_path, 0, expected_size, &mut sink)
                .await
                .map(|_| ())
                .map_err(core_err_to_cf)
        })
    }

    fn on_cancel_fetch_data(&self, ctx: CancelFetchDataContext) {
        tracing::debug!(
            path = %ctx.normalized_path,
            offset = ctx.fetch_offset,
            len = ctx.fetch_length,
            "CFAPI CANCEL_FETCH_DATA received"
        );
    }

    fn on_rename_completion(&self, ctx: RenameCompletionContext) -> CfResult<()> {
        let engine = self.require_engine()?;
        let (task_id, _) =
            self.resolve_task_and_path(ctx.parsed_identity.as_ref(), &ctx.source_path)?;
        let old_path = PathBuf::from(&ctx.source_path);
        let new_path = PathBuf::from(&ctx.target_path);

        self.block_on_engine(async move {
            engine
                .on_cf_rename_completion(task_id, &old_path, &new_path)
                .await
                .map_err(core_err_to_cf)
        })
    }

    fn on_dehydrate(&self, ctx: DehydrateContext) -> CfResult<()> {
        let engine = self.require_engine()?;
        let (task_id, local_path) =
            self.resolve_task_and_path(ctx.parsed_identity.as_ref(), &ctx.normalized_path)?;

        self.block_on_engine(async move {
            engine
                .on_cf_dehydrate(task_id, &local_path)
                .await
                .map_err(core_err_to_cf)
        })
    }

    fn on_dehydrate_completion(&self, ctx: DehydrateCompletionContext) {
        tracing::debug!(
            path = %ctx.normalized_path,
            reason = ctx.reason,
            "CFAPI NOTIFY_DEHYDRATE_COMPLETION received"
        );
    }
}

impl CfMenuDelegate for CloudFilesBridge {
    fn query_menu_states(&self, files: &[String]) -> CfResult<MenuStates> {
        let engine = self.require_engine()?;
        self.block_on_engine(async move {
            engine
                .query_menu_states(files)
                .await
                .map_err(core_err_to_cf)
        })
    }

    fn invoke(&self, command: &str, files: &[String]) -> CfResult<()> {
        let cmd = CfMenuCommand::from_str(command)?;
        let engine = self.require_engine()?;

        match cmd.to_proto() {
            Some(proto_cmd) => self.block_on_engine(async move {
                engine
                    .invoke_menu_command(proto_cmd, files)
                    .await
                    .map_err(core_err_to_cf)
            }),
            None => match cmd {
                CfMenuCommand::SyncNow => {
                    if let Some(task) = first_task_for_files(&self.store, files).map_err(core_err_to_cf)? {
                        self.block_on_engine(async move {
                            engine.reload_task(task.id).await.map_err(core_err_to_cf)
                        })?;
                    }
                    Ok(())
                }
                CfMenuCommand::PauseSync => {
                    if let Some(task) = first_task_for_files(&self.store, files).map_err(core_err_to_cf)? {
                        self.block_on_engine(async move {
                            engine.pause_task(task.id).await.map_err(core_err_to_cf)
                        })?;
                    }
                    Ok(())
                }
                CfMenuCommand::ResumeSync => {
                    if let Some(task) = first_task_for_files(&self.store, files).map_err(core_err_to_cf)? {
                        self.block_on_engine(async move {
                            engine.resume_task(task.id).await.map_err(core_err_to_cf)
                        })?;
                    }
                    Ok(())
                }
                CfMenuCommand::OpenWeb | CfMenuCommand::Settings => {
                    if let Some(opener) = self.ui_opener.get() {
                        opener();
                    }
                    Ok(())
                }
                CfMenuCommand::CopyLink
                | CfMenuCommand::Share
                | CfMenuCommand::VersionHistory
                | CfMenuCommand::ViewOnline => Ok(()),
                CfMenuCommand::Download
                | CfMenuCommand::FreeSpace
                | CfMenuCommand::AlwaysStayLocal
                | CfMenuCommand::CancelAlwaysStayLocal => unreachable!(),
            },
        }
    }
}

/// Lightweight cycle-free [`CfSyncDelegate`] held inside [`SyncRootConnector`].
struct EngineBoundSyncDelegate {
    store: Store,
    #[allow(dead_code)]
    cldapi: Arc<CldApi>,
    runtime: tokio::runtime::Handle,
    engine: Weak<SyncEngine>,
}

impl EngineBoundSyncDelegate {
    fn require_engine(&self) -> CfResult<Arc<SyncEngine>> {
        self.engine
            .upgrade()
            .ok_or_else(|| CfError::Delegate("SyncEngine dropped".to_string()))
    }

    fn block_on<F, R>(&self, fut: F) -> R
    where
        F: std::future::Future<Output = R> + Send,
        R: Send,
    {
        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::scope(|s| {
                s.spawn(|| self.runtime.block_on(fut))
                    .join()
                    .expect("engine delegate helper thread panicked")
            })
        } else {
            self.runtime.block_on(fut)
        }
    }

    fn resolve(&self, identity: Option<&PlaceholderIdentity>, raw_path: &str) -> CfResult<(i64, PathBuf)> {
        if let Some(id) = identity {
            let task_id = id.task_id as i64;
            if let Ok(Some(task)) = self.store.get_task(task_id) {
                if !raw_path.is_empty() {
                    return Ok((task_id, PathBuf::from(raw_path)));
                }
                if let Ok(Some(rel)) = self.store.resolve_node_path(task_id, &id.node_id) {
                    return Ok((
                        task_id,
                        PathBuf::from(&task.pc_path).join(rel.replace('/', "\\")),
                    ));
                }
            }
        }
        let path = Path::new(raw_path);
        if let Some(task) = find_task_for_path(&self.store, path).map_err(core_err_to_cf)? {
            return Ok((task.id, path.to_path_buf()));
        }
        Err(CfError::PathNotFound(format!(
            "no matching sync task for path '{raw_path}'"
        )))
    }
}

impl CfSyncDelegate for EngineBoundSyncDelegate {
    fn on_fetch_data(&self, ctx: FetchDataContext, writer: &mut DemandWriter) -> CfResult<()> {
        let engine = self.require_engine()?;
        let (task_id, local_path) =
            self.resolve(ctx.parsed_identity.as_ref(), &ctx.normalized_path)?;
        let expected_size = ctx.file_size.max(0) as u64;
        self.block_on(async move {
            let mut sink = DemandWriterHydrationSink::new(writer);
            engine
                .on_cf_fetch_data(task_id, &local_path, 0, expected_size, &mut sink)
                .await
                .map(|_| ())
                .map_err(core_err_to_cf)
        })
    }

    fn on_cancel_fetch_data(&self, ctx: CancelFetchDataContext) {
        tracing::debug!(path = %ctx.normalized_path, "CFAPI CANCEL_FETCH_DATA");
    }

    fn on_rename_completion(&self, ctx: RenameCompletionContext) -> CfResult<()> {
        let engine = self.require_engine()?;
        let (task_id, _) = self.resolve(ctx.parsed_identity.as_ref(), &ctx.source_path)?;
        let old_path = PathBuf::from(&ctx.source_path);
        let new_path = PathBuf::from(&ctx.target_path);
        self.block_on(async move {
            engine
                .on_cf_rename_completion(task_id, &old_path, &new_path)
                .await
                .map_err(core_err_to_cf)
        })
    }

    fn on_dehydrate(&self, ctx: DehydrateContext) -> CfResult<()> {
        let engine = self.require_engine()?;
        let (task_id, local_path) =
            self.resolve(ctx.parsed_identity.as_ref(), &ctx.normalized_path)?;
        self.block_on(async move {
            engine
                .on_cf_dehydrate(task_id, &local_path)
                .await
                .map_err(core_err_to_cf)
        })
    }

    fn on_dehydrate_completion(&self, ctx: DehydrateCompletionContext) {
        tracing::debug!(path = %ctx.normalized_path, "CFAPI NOTIFY_DEHYDRATE_COMPLETION");
    }
}

fn ensure_file_node_for_rel(
    store: &Store,
    task_id: i64,
    rel_path: &str,
    node_type: NodeType,
) -> CoreResult<String> {
    if let Some(existing) = store.get_node_by_rel_path(task_id, rel_path)? {
        return Ok(existing.node.id);
    }
    let normalized = rel_path.replace('\\', "/");
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let mut parent_id = ROOT_NODE_ID.to_string();
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        if let Some(child) = store.get_child_by_name(task_id, &parent_id, seg)? {
            parent_id = child.node.id;
            if is_last {
                return Ok(parent_id);
            }
        } else {
            let new_id = Uuid::new_v4().to_string();
            let rec = FileNodeRecord::from_node(NodeData {
                id: new_id.clone(),
                parent_id: Some(parent_id.clone()),
                name: (*seg).to_string(),
                node_type: if is_last { node_type } else { NodeType::Dir },
                task_id,
                status: FileStatus::Initialized,
                version: None,
                local_modified_time: None,
                nas_modified_time: None,
                file_index: None,
                created_at: now_s,
                update_at: now_s,
                file_size: None,
                hash: None,
                pinned: false,
            });
            store.upsert_file_node(&rec)?;
            parent_id = new_id;
            if is_last {
                return Ok(parent_id);
            }
        }
    }
    Ok(ROOT_NODE_ID.to_string())
}

fn find_task_for_path(store: &Store, path: &Path) -> CoreResult<Option<Task>> {
    let tasks = store.get_all_tasks()?;
    let target_norm = normalize_win_path(path);
    let mut best: Option<(usize, Task)> = None;
    for task in tasks {
        let root_norm = normalize_win_path(Path::new(&task.pc_path));
        if target_norm == root_norm || target_norm.starts_with(&format!("{root_norm}\\")) {
            let len = root_norm.len();
            if best.as_ref().is_none_or(|(best_len, _)| len > *best_len) {
                best = Some((len, task));
            }
        }
    }
    Ok(best.map(|(_, t)| t))
}

fn first_task_for_files(store: &Store, files: &[String]) -> CoreResult<Option<Task>> {
    for file in files {
        if let Some(task) = find_task_for_path(store, Path::new(file))? {
            return Ok(Some(task));
        }
    }
    Ok(None)
}

fn strip_task_rel_path(task: &Task, local_path: &Path) -> CoreResult<String> {
    strip_task_rel_path_preserve_case(task, local_path)
}

/// Strips `task.pc_path` prefix case-insensitively on Windows while preserving original casing
/// in the returned forward-slash relative path segments.
fn strip_task_rel_path_preserve_case(task: &Task, local_path: &Path) -> CoreResult<String> {
    let root_raw = normalize_win_path_preserve_case(Path::new(&task.pc_path));
    let full_raw = normalize_win_path_preserve_case(local_path);
    let root_lower = root_raw.to_ascii_lowercase();
    let full_lower = full_raw.to_ascii_lowercase();

    if full_lower == root_lower {
        return Ok(String::new());
    }

    if !root_lower.is_empty()
        && full_lower.starts_with(&root_lower)
        && full_lower.as_bytes().get(root_lower.len()) == Some(&b'\\')
    {
        let rel = full_raw[root_lower.len()..]
            .trim_start_matches('\\')
            .replace('\\', "/");
        return Ok(rel);
    }

    Err(CoreError::InvalidState(format!(
        "path '{}' is outside sync root '{}'",
        local_path.display(),
        task.pc_path
    )))
}

fn normalize_win_path_preserve_case(p: &Path) -> String {
    p.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string()
}

fn normalize_win_path(p: &Path) -> String {
    normalize_win_path_preserve_case(p).to_ascii_lowercase()
}

struct OwnedWinHandle(HANDLE);

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

fn open_path_raw(path: &Path, desired_access: u32) -> CfResult<OwnedWinHandle> {
    let wide = to_win32_path_string(path)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<u16>>();
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            desired_access,
            share,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(FILE_FLAG_BACKUP_SEMANTICS.0),
            HANDLE::default(),
        )
    }
    .map_err(|e| CfError::from_windows_error("CreateFileW", e))?;
    if handle.is_invalid() || handle.0.is_null() {
        return Err(CfError::last_os_error("CreateFileW"));
    }
    Ok(OwnedWinHandle(handle))
}

fn open_write_dac_fallback(path: &Path, fallback_access: u32) -> CfResult<OwnedWinHandle> {
    open_path_raw(path, WRITE_DAC.0).or_else(|_| open_path_raw(path, fallback_access))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fnsync_proto::models::SyncMode;

    fn sample_task(pc_path: &str) -> Task {
        Task {
            id: 1,
            nas_acc_id: 1,
            name: "Demo".to_string(),
            address: "nas.local".to_string(),
            conn_type: "lan".to_string(),
            uuid: "task-uuid-1".to_string(),
            identifier: "FnSync!Task-1".to_string(),
            mode: SyncMode::Bisynchronous,
            nas_path: "/Demo".to_string(),
            pc_path: pc_path.to_string(),
            status: 1,
            is_init_sync: 1,
            created_at: 0,
            updated_at: 0,
            open_cloud: 1,
            open_mirror: 0,
        }
    }

    #[test]
    fn strip_task_rel_path_preserve_case_keeps_original_casing() {
        let task = sample_task(r"C:\Users\Sunny\SyncRoot\");
        let path = Path::new("c:/users/sunny/syncroot/SubDir/Antigravity-arm64.exe");
        let rel = strip_task_rel_path_preserve_case(&task, path).expect("should match prefix");
        assert_eq!(rel, "SubDir/Antigravity-arm64.exe");

        let exact_root = Path::new(r"c:\users\sunny\syncroot");
        assert_eq!(
            strip_task_rel_path_preserve_case(&task, exact_root).expect("exact root"),
            ""
        );

        let sibling = Path::new(r"C:\Users\Sunny\SyncRoot2\file.txt");
        assert!(
            strip_task_rel_path_preserve_case(&task, sibling).is_err(),
            "sibling prefix must not match"
        );
    }
}
