//! Low-power sync orchestrator (`SyncEngine`), task actors, and CFAPI / menu delegate methods.
//!
//! Coordinates [`Store`], [`NasClient`], [`EventWsClient`], [`SyncClient`], [`FilterEngine`],
//! [`FsWatcher`], [`StatusTracker`], [`PathTaskState`], [`TaskDispatcher`], and [`CloudFilesHook`]
//! without any dependency on `fnsync-cfapi` (`docs/04-cfapi-sync-engine.md` §3-§8).

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use fnsync_proto::http_sync::{
    compute_ops_hash_normalized, normalize_slashes, TravelType, CLIENT_SDK_VERSION,
};
use fnsync_proto::models::{
    ActionCode, CfInSyncState, CfPinAction, CfPinState, ConnType, ExtendedLog, FileStatus,
    FilterRule, GlobalTasksStatus, LockedFile, LogEntry, MenuCommand, MenuStates, NodeData,
    NodeType, SyncMode, SyncPrefer, SyncTotalStatus, Task, TaskStatus, TrafficStat, ROOT_NODE_ID,
};
use fnsync_proto::pb::{
    pb_file_event, CtlAddWatch, CtlDelWatch, CtlFilterRuleChange, MsgNasEvent, SyncDirection,
};
use tokio::sync::{broadcast, mpsc, watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};
use crate::event_ws::{EventWsClient, EventWsConfig, EventWsIncoming, SharedSyncSession};
use crate::filter::{build_conflict_path, normalize_rel_path, FilterEngine};
use crate::hooks::{
    CloudFilesHook, HydrationSink, NoopCloudFilesHook, PlaceholderCreateRequest,
    PlaceholderUpdateRequest,
};
use crate::nas_client::{NasClient, NasClientConfig};
use crate::scheduler::{
    three_way_diff_with_mirror, EngineEvent, LocalEntryMeta, NetworkRecovery, PathTaskState,
    RemoteEntryMeta, StatusTracker, TaskDispatcher, TaskRunState, TaskStateActor, ThreeWayAction,
};
use crate::store::{now_millis, now_secs, BaseVersionRecord, FileNodeRecord, Store};
use crate::sync_client::{BandwidthControl, SyncClient, SyncClientConfig};
use crate::transfer::{
    delete_remote, download_to_file, ensure_remote_dir_chain, hydrate_response_to_sink,
    is_file_locked_error, rename_remote, travel_tree_flat, upload_file,
    upload_file_with_progress, DownloadOptions, DownloadOutcome, UploadOptions, UploadOutcome,
};
use crate::watcher::{EchoSuppressor, FsWatcher, FsWatcherConfig, LocalFsEvent};

/// Configuration options for [`SyncEngine`].
#[derive(Clone, Debug)]
pub struct SyncEngineConfig {
    /// Maximum concurrent file transfers across all tasks (default `4`).
    pub max_concurrent_transfers: usize,
    /// Accept invalid/self-signed TLS certificates for Direct-IP LAN NAS connections (default `false`).
    pub danger_accept_invalid_certs: bool,
    /// Use TLS (`https://` / `wss://`) for NAS connections (default `true`).
    pub use_tls: bool,
    /// Local filesystem watcher debounce & echo-suppression config.
    pub watcher: FsWatcherConfig,
    /// Client version advertised in `x-client-version`.
    pub client_version: String,
}

impl Default for SyncEngineConfig {
    fn default() -> Self {
        Self {
            max_concurrent_transfers: 4,
            danger_accept_invalid_certs: false,
            use_tls: true,
            watcher: FsWatcherConfig::default(),
            client_version: CLIENT_SDK_VERSION.to_string(),
        }
    }
}

struct TaskRuntime {
    task: Task,
    sync_client: Option<SyncClient>,
    event_ws: Option<Arc<EventWsClient>>,
    echo: Option<EchoSuppressor>,
    shutdown_tx: watch::Sender<bool>,
    worker: Option<JoinHandle<()>>,
}

type RuntimeMap = Arc<RwLock<HashMap<i64, Arc<Mutex<TaskRuntime>>>>>;

/// Core FnSync engine orchestrating local tasks, NAS RPC/WS connections, transfers, and CFAPI hooks.
pub struct SyncEngine {
    config: SyncEngineConfig,
    store: Store,
    cf_hook: Arc<dyn CloudFilesHook>,
    task_state: TaskStateActor,
    path_state: PathTaskState,
    dispatcher: TaskDispatcher,
    status: StatusTracker,
    bandwidth: BandwidthControl,
    recovery: NetworkRecovery,
    runtimes: RuntimeMap,
    task_locks: RwLock<HashMap<i64, Arc<Mutex<()>>>>,
    shutting_down: AtomicBool,
}

impl SyncEngine {
    /// Creates a new [`SyncEngine`] with default configuration and a [`NoopCloudFilesHook`].
    pub fn with_store(store: Store) -> Self {
        Self::new(store, Arc::new(NoopCloudFilesHook), SyncEngineConfig::default())
    }

    /// Creates a new [`SyncEngine`] with an injected [`CloudFilesHook`] (e.g. `fnsync-cfapi` adapter).
    pub fn new(
        store: Store,
        cf_hook: Arc<dyn CloudFilesHook>,
        config: SyncEngineConfig,
    ) -> Self {
        let task_state = TaskStateActor::default();
        let path_state = PathTaskState::default();
        let dispatcher = TaskDispatcher::new(
            config.max_concurrent_transfers,
            path_state.clone(),
            task_state.clone(),
        );
        let status = StatusTracker::new();
        let bandwidth = BandwidthControl::default();
        let engine = Self {
            config,
            store,
            cf_hook,
            task_state,
            path_state,
            dispatcher,
            status,
            bandwidth,
            recovery: NetworkRecovery::default(),
            runtimes: Arc::new(RwLock::new(HashMap::new())),
            task_locks: RwLock::new(HashMap::new()),
            shutting_down: AtomicBool::new(false),
        };
        engine.load_speed_limits_from_store();
        engine
    }

    /// Returns the underlying unified WAL [`Store`].
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Returns the [`StatusTracker`].
    pub fn status_tracker(&self) -> &StatusTracker {
        &self.status
    }

    /// Returns the [`PathTaskState`] deduplication coordinator.
    pub fn path_state(&self) -> &PathTaskState {
        &self.path_state
    }

    /// Returns the shared [`BandwidthControl`].
    pub fn bandwidth(&self) -> &BandwidthControl {
        &self.bandwidth
    }

    /// Returns the [`CloudFilesHook`].
    pub fn cf_hook(&self) -> &Arc<dyn CloudFilesHook> {
        &self.cf_hook
    }

    /// Subscribes to broadcast [`EngineEvent`] notifications for `fnsync-app`.
    pub fn subscribe_events(&self) -> broadcast::Receiver<EngineEvent> {
        self.status.subscribe()
    }

    /// Reads `global_upload_speed_limit` and `global_download_speed_limit` from `system_table`.
    pub fn load_speed_limits_from_store(&self) {
        if let Ok(Some(up)) = self.store.get_setting("global_upload_speed_limit") {
            if let Ok(kbps) = up.trim().parse::<i64>() {
                self.bandwidth.upload.set_kbps(kbps);
            }
        }
        if let Ok(Some(down)) = self.store.get_setting("global_download_speed_limit") {
            if let Ok(kbps) = down.trim().parse::<i64>() {
                self.bandwidth.download.set_kbps(kbps);
            }
        }
    }

    /// Updates global upload and download speed limits (`-1` or `0` = unlimited, else KB/s).
    pub fn update_speed_limits(&self, upload_kbps: i64, download_kbps: i64) -> CoreResult<()> {
        self.bandwidth.upload.set_kbps(upload_kbps);
        self.bandwidth.download.set_kbps(download_kbps);
        self.store
            .set_setting("global_upload_speed_limit", &upload_kbps.to_string())?;
        self.store
            .set_setting("global_download_speed_limit", &download_kbps.to_string())?;
        Ok(())
    }

    /// Returns aggregated status across all tasks (`get_global_tasks_status`).
    pub async fn get_global_status(&self) -> GlobalTasksStatus {
        self.status.global_status().await
    }

    /// Returns the 11-step priority [`SyncTotalStatus`] (`0..=9`).
    pub async fn get_sync_total_status(&self) -> SyncTotalStatus {
        self.status.sync_total_status().await
    }

    /// Returns per-task status summary (`get_task_status_summary`).
    pub async fn get_task_summary(&self, task_id: i64) -> GlobalTasksStatus {
        self.status.task_summary(task_id).await
    }

    /// Returns the live [`TaskStatus`] tracked in memory for `task_id`, if active/initialized.
    pub async fn get_task_live_status(&self, task_id: i64) -> Option<TaskStatus> {
        self.status.get_task_status(task_id).await
    }

    /// Samples current upload/download traffic (`get_traffic_query`).
    pub async fn get_traffic(&self) -> TrafficStat {
        self.bandwidth.meter.sample().await
    }

    /// Returns active in-progress transfers (`get_extended_logs`).
    pub async fn get_extended_logs(&self) -> Vec<ExtendedLog> {
        self.status.get_extended_logs().await
    }

    /// Returns files currently waiting on OS file locks (`get_locked_files`, `0.2.6`).
    pub async fn get_locked_files(&self) -> Vec<LockedFile> {
        self.status.list_locked_files().await
    }

    /// Starts all persisted non-paused tasks on startup.
    pub async fn start_all_tasks(&self) -> CoreResult<()> {
        let tasks = self.store.get_all_tasks()?;
        for task in tasks {
            if self.shutting_down.load(Ordering::SeqCst) {
                break;
            }
            if task.status == TaskStatus::Paused.as_i32() {
                self.task_state
                    .set_state(task.id, TaskRunState::Paused)
                    .await;
                self.status
                    .init_task_status(task.id, TaskStatus::Paused)
                    .await;
            } else if let Err(e) = self.start_task(task.id).await {
                if self.shutting_down.load(Ordering::SeqCst) {
                    break;
                }
                tracing::warn!(task_id = task.id, "failed to start task: {e}");
            }
        }
        Ok(())
    }

    async fn task_lock(&self, task_id: i64) -> Arc<Mutex<()>> {
        if let Some(lock) = self.task_locks.read().await.get(&task_id).cloned() {
            return lock;
        }
        let mut map = self.task_locks.write().await;
        Arc::clone(map.entry(task_id).or_insert_with(|| Arc::new(Mutex::new(()))))
    }

    /// Starts a sync task by ID (initializes Cloud Files if `open_cloud == 1`, starts watcher & NAS WS).
    pub async fn start_task(&self, task_id: i64) -> CoreResult<()> {
        let lock = self.task_lock(task_id).await;
        let _guard = lock.lock().await;
        self.start_task_locked(task_id).await
    }

    async fn start_task_locked(&self, task_id: i64) -> CoreResult<()> {
        if self.shutting_down.load(Ordering::SeqCst) {
            return Err(CoreError::Cancelled("engine shutting down".into()));
        }

        if self.runtimes.read().await.contains_key(&task_id) {
            self.stop_runtime_locked(task_id).await;
        }

        let task = self
            .store
            .get_task(task_id)?
            .ok_or_else(|| CoreError::NotFound(format!("task {task_id}")))?;

        if task.conn_type == ConnType::FnId.as_str() {
            self.set_task_errored(task_id, TaskStatus::Failed).await?;
            return Err(CoreError::UnsupportedFnConnect);
        }

        // Verify local directory exists (`TaskStatus::FailedLocalDir = 10`).
        let pc_root = PathBuf::from(&task.pc_path);
        if !pc_root.exists() {
            if let Err(e) = std::fs::create_dir_all(&pc_root) {
                self.set_task_errored(task_id, TaskStatus::FailedLocalDir)
                    .await?;
                return Err(CoreError::Io(e));
            }
        }

        let rule = self
            .store
            .get_filter_rule_by_task_id(task_id)?
            .map(|r| FilterRule::from_db(&r))
            .unwrap_or_default();
        let excluded_folders = self.store.get_folder_filters(task_id)?;
        let filter = Arc::new(FilterEngine::new(rule, excluded_folders)?);

        self.task_state
            .set_state(task_id, TaskRunState::Running)
            .await;
        self.status
            .init_task_status(task_id, TaskStatus::Init)
            .await;
        let _ = self.store.update_task_status(task_id, TaskStatus::Init);

        // Guard against overlapping local folders (cannot safely register/connect two SyncRoots
        // or two independent watchers over the same or nested local folder).
        for other in self.store.get_all_tasks()? {
            if other.id == task_id || !paths_overlap_windows(&task.pc_path, &other.pc_path) {
                continue;
            }
            let other_active = self.runtimes.read().await.contains_key(&other.id)
                || (other.id < task_id && other.status != TaskStatus::Paused.as_i32());
            if other_active {
                self.set_task_errored(task_id, TaskStatus::Failed).await?;
                return Err(CoreError::Constraint(format!(
                    "local path '{}' overlaps existing task '{}' ('{}')",
                    task.pc_path, other.name, other.pc_path
                )));
            }
        }

        // Register & connect Cloud Files sync root if `open_cloud == 1`.
        let cloud_enabled = task.open_cloud != 0 && task.mode.supports_open_cloud();
        if cloud_enabled {
            let was_newly_registered = self.cf_hook.register_sync_root(&task).await?;
            if was_newly_registered {
                // Fresh SyncRoot registration (new SyncRoot ID, re-created folder, or migration
                // after old SyncRoot unregistration) has no surviving dehydrated placeholders from
                // an earlier SyncRoot; clear stale baselines so reconcile re-indexes instead of
                // interpreting missing placeholders as user deletions (`DeleteRemote`).
                let cleared = self
                    .store
                    .delete_base_versions_for_root(&task.pc_path, &task.nas_path)?;
                if cleared > 0 {
                    tracing::warn!(
                        task_id = task.id,
                        cleared_base_versions = cleared,
                        "cleared stale base versions after fresh SyncRoot registration"
                    );
                }
            }
            self.cf_hook.connect_sync_root(&task).await?;
        }

        // Start local event-driven filesystem watcher (`ReadDirectoryChangesW`).
        let (watcher, mut local_rx) = match FsWatcher::start(
            pc_root.clone(),
            Arc::clone(&filter),
            self.config.watcher.clone(),
        ) {
            Ok(started) => started,
            Err(e) => {
                if cloud_enabled {
                    let _ = self.cf_hook.disconnect_sync_root(task_id).await;
                }
                return Err(e);
            }
        };
        let echo = watcher.echo_suppressor();

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let rt_arc = Arc::new(Mutex::new(TaskRuntime {
            task: task.clone(),
            sync_client: None,
            event_ws: None,
            echo: Some(echo.clone()),
            shutdown_tx,
            worker: None,
        }));
        self.runtimes.write().await.insert(task_id, Arc::clone(&rt_arc));

        // Attempt initial NAS Event WS + SyncClient connection if account exists.
        // Initial tree reconciliation is deferred into the per-task worker so `task_lock`
        // is never held across long network/disk traversals (`H1` deadlock & startup starvation fix).
        let mut nas_rx_opt = None;
        let mut initial_reconcile_ctx: Option<(SyncClient, bool, bool, i64)> = None;
        let mut schedule_initial_reconnect = false;
        if let Some(mut acc) = self.store.get_nas_account_by_id(task.nas_acc_id)? {
            let mut refreshed_token = false;
            let connect_res = match self.connect_task_transport(&task, &acc, &filter).await {
                Ok(ok) => Ok(ok),
                Err(e) if e.is_auth_expired() => {
                    tracing::info!(
                        task_id,
                        nas_acc_id = acc.id,
                        "NAS transport auth expired; refreshing account token"
                    );
                    match self.refresh_account_token(acc.id).await {
                        Ok(_) => {
                            refreshed_token = true;
                            if let Some(updated) = self.store.get_nas_account_by_id(acc.id)? {
                                acc = updated;
                            }
                            self.connect_task_transport(&task, &acc, &filter).await
                        }
                        Err(refresh_err) => {
                            tracing::warn!(
                                task_id,
                                nas_acc_id = acc.id,
                                "account token refresh failed: {refresh_err}"
                            );
                            Err(e)
                        }
                    }
                }
                Err(e) => Err(e),
            };

            match connect_res {
                Ok((sync_client, event_ws, nas_rx)) => {
                    {
                        let mut g = rt_arc.lock().await;
                        g.sync_client = Some(sync_client.clone());
                        g.event_ws = Some(Arc::clone(&event_ws));
                    }
                    nas_rx_opt = Some(nas_rx);
                    self.status
                        .set_task_status(task_id, TaskStatus::Syncing)
                        .await;
                    let _ = self.store.update_task_status(task_id, TaskStatus::Syncing);
                    let modify_missing_as_create = event_ws
                        .handshake()
                        .server_settings
                        .modify_missing_as_create_default
                        .unwrap_or(false);
                    initial_reconcile_ctx =
                        Some((sync_client, modify_missing_as_create, refreshed_token, acc.id));
                }
                Err(e) => {
                    tracing::warn!(task_id, "NAS transport connect failed: {e}");
                    if e.is_transient() {
                        schedule_initial_reconnect = true;
                    }
                    self.set_task_error_from(task_id, acc.id, &e).await?;
                }
            }
        } else {
            // Local-only mode (no NAS account found yet): remain idle waiting on watcher.
            self.status.set_task_status(task_id, TaskStatus::Idle).await;
            let _ = self.store.update_task_status(task_id, TaskStatus::Idle);
        }

        // Spawn event-driven actor loop (zero periodic polling when idle).
        let store = self.store.clone();
        let config = self.config.clone();
        let bandwidth = self.bandwidth.clone();
        let status = self.status.clone();
        let task_state = self.task_state.clone();
        let dispatcher = self.dispatcher.clone();
        let cf_hook = Arc::clone(&self.cf_hook);
        let recovery = self.recovery.clone();
        let runtimes = Arc::clone(&self.runtimes);
        let rt_weak = Arc::downgrade(&rt_arc);
        let task_clone = task.clone();
        let filter_clone = Arc::clone(&filter);

        let worker = tokio::spawn(async move {
            let _watcher_guard = watcher;
            let mut nas_rx = nas_rx_opt;
            let mut recovery_attempt = if schedule_initial_reconnect { 1u32 } else { 0u32 };
            let mut reconnect_deadline: Option<tokio::time::Instant> = schedule_initial_reconnect
                .then(|| tokio::time::Instant::now() + recovery.backoff_delay(1));

            if let Some((init_client, modify_missing_as_create, refreshed_token, acc_id)) =
                initial_reconcile_ctx
            {
                let res = run_reconcile_with_auth_retry(ReconcileParams {
                    store: &store,
                    config: &config,
                    runtimes: &runtimes,
                    dispatcher: &dispatcher,
                    status: &status,
                    cf_hook: &cf_hook,
                    task: &task_clone,
                    client: &init_client,
                    filter: &filter_clone,
                    echo: &echo,
                    modify_missing_as_create,
                    already_refreshed: refreshed_token,
                    nas_acc_id: acc_id,
                    shutdown_rx: Some(&mut shutdown_rx),
                })
                .await;

                if *shutdown_rx.borrow_and_update() {
                    return;
                }
                match res {
                    Ok(()) => {
                        let _ = store.update_task_init_sync(task_clone.id, 1);
                        status
                            .set_task_status(task_clone.id, TaskStatus::Completed)
                            .await;
                        let _ = store.update_task_status(task_clone.id, TaskStatus::Completed);
                    }
                    Err(CoreError::Cancelled(_)) if *shutdown_rx.borrow_and_update() => return,
                    Err(e) if e.is_transient() => {
                        tracing::warn!(
                            task_id = task_clone.id,
                            error = %e,
                            "initial reconcile failed transiently; scheduling reconnect recovery"
                        );
                        nas_rx = None;
                        recovery_attempt = recovery_attempt.saturating_add(1);
                        reconnect_deadline = Some(
                            tokio::time::Instant::now() + recovery.backoff_delay(recovery_attempt),
                        );
                        set_task_error_from_parts(
                            &task_state,
                            &status,
                            &store,
                            task_clone.id,
                            acc_id,
                            &e,
                        )
                        .await;
                    }
                    Err(e) => {
                        tracing::warn!(task_id = task_clone.id, "initial reconcile error: {e}");
                        set_task_error_from_parts(
                            &task_state,
                            &status,
                            &store,
                            task_clone.id,
                            acc_id,
                            &e,
                        )
                        .await;
                    }
                }
            }

            loop {
                if *shutdown_rx.borrow_and_update() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    maybe_local = local_rx.recv() => {
                        match maybe_local {
                            Some(events) => {
                                if !task_state.is_running(task_clone.id).await {
                                    continue;
                                }
                                let maybe_client = if let Some(rt) = rt_weak.upgrade() {
                                    rt.lock().await.sync_client.clone()
                                } else {
                                    break;
                                };
                                if let Some(client) = maybe_client {
                                    let ctx = TaskExecCtx {
                                        store: store.clone(),
                                        dispatcher: dispatcher.clone(),
                                        status: status.clone(),
                                        cf_hook: Arc::clone(&cf_hook),
                                        task: task_clone.clone(),
                                        client,
                                        echo: echo.clone(),
                                    };
                                    let batch_res = match handle_local_batch(&ctx, &events).await {
                                        Err(e) if e.is_auth_expired() => {
                                            tracing::info!(
                                                task_id = task_clone.id,
                                                nas_acc_id = task_clone.nas_acc_id,
                                                "local batch auth expired; refreshing account token"
                                            );
                                            if refresh_account_token_with(
                                                &store,
                                                &config,
                                                &runtimes,
                                                task_clone.nas_acc_id,
                                            )
                                            .await
                                            .is_ok()
                                            {
                                                handle_local_batch(&ctx, &events).await
                                            } else {
                                                Err(e)
                                            }
                                        }
                                        other => other,
                                    };
                                    if let Err(e) = batch_res {
                                        tracing::warn!(task_id = task_clone.id, "local batch error: {e}");
                                        if e.is_transient() {
                                            status.emit(EngineEvent::NetworkStateChanged {
                                                task_id: task_clone.id,
                                                online: false,
                                            });
                                        }
                                    } else {
                                        recovery_attempt = 0;
                                    }
                                }
                            }
                            None => break,
                        }
                    }
                    maybe_nas = async {
                        match nas_rx.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match maybe_nas {
                            Some(EventWsIncoming::NasEvent(ev)) => {
                                if !task_state.is_running(task_clone.id).await {
                                    continue;
                                }
                                let maybe_client = if let Some(rt) = rt_weak.upgrade() {
                                    rt.lock().await.sync_client.clone()
                                } else {
                                    break;
                                };
                                if let Some(client) = maybe_client {
                                    let ctx = TaskExecCtx {
                                        store: store.clone(),
                                        dispatcher: dispatcher.clone(),
                                        status: status.clone(),
                                        cf_hook: Arc::clone(&cf_hook),
                                        task: task_clone.clone(),
                                        client,
                                        echo: echo.clone(),
                                    };
                                    let nas_res = match handle_nas_event_batch(&ctx, &filter_clone, ev.clone()).await {
                                        Err(e) if e.is_auth_expired() => {
                                            tracing::info!(
                                                task_id = task_clone.id,
                                                nas_acc_id = task_clone.nas_acc_id,
                                                "NAS event batch auth expired; refreshing account token"
                                            );
                                            if refresh_account_token_with(
                                                &store,
                                                &config,
                                                &runtimes,
                                                task_clone.nas_acc_id,
                                            )
                                            .await
                                            .is_ok()
                                            {
                                                handle_nas_event_batch(&ctx, &filter_clone, ev).await
                                            } else {
                                                Err(e)
                                            }
                                        }
                                        other => other,
                                    };
                                    if let Err(e) = nas_res {
                                        tracing::warn!(task_id = task_clone.id, "NAS event error: {e}");
                                    }
                                }
                            }
                            Some(EventWsIncoming::Closed(reason)) => {
                                tracing::warn!(
                                    task_id = task_clone.id,
                                    reason = ?reason,
                                    "NAS EventWs closed; keeping local watcher active and scheduling reconnect"
                                );
                                nas_rx = None;
                                if reconnect_deadline.is_none() {
                                    recovery_attempt = 0;
                                    reconnect_deadline = Some(
                                        tokio::time::Instant::now() + recovery.backoff_delay(recovery_attempt),
                                    );
                                }
                                status.emit(EngineEvent::NetworkStateChanged {
                                    task_id: task_clone.id,
                                    online: false,
                                });
                                status.set_task_status(task_clone.id, TaskStatus::Init).await;
                            }
                            Some(EventWsIncoming::Disconnected(reason)) => {
                                tracing::warn!(
                                    task_id = task_clone.id,
                                    reason = %reason,
                                    "NAS EventWs disconnected; keeping local watcher active and scheduling reconnect"
                                );
                                nas_rx = None;
                                if reconnect_deadline.is_none() {
                                    recovery_attempt = 0;
                                    reconnect_deadline = Some(
                                        tokio::time::Instant::now() + recovery.backoff_delay(recovery_attempt),
                                    );
                                }
                                status.emit(EngineEvent::NetworkStateChanged {
                                    task_id: task_clone.id,
                                    online: false,
                                });
                                status.set_task_status(task_clone.id, TaskStatus::Init).await;
                            }
                            None => {
                                tracing::warn!(
                                    task_id = task_clone.id,
                                    "NAS EventWs channel ended; keeping local watcher active and scheduling reconnect"
                                );
                                nas_rx = None;
                                if reconnect_deadline.is_none() {
                                    recovery_attempt = 0;
                                    reconnect_deadline = Some(
                                        tokio::time::Instant::now() + recovery.backoff_delay(recovery_attempt),
                                    );
                                }
                                status.emit(EngineEvent::NetworkStateChanged {
                                    task_id: task_clone.id,
                                    online: false,
                                });
                                status.set_task_status(task_clone.id, TaskStatus::Init).await;
                            }
                        }
                    }
                    _ = async {
                        match reconnect_deadline {
                            Some(dl) => {
                                tokio::select! {
                                    _ = tokio::time::sleep_until(dl) => {}
                                    _ = recovery.notified() => {}
                                }
                            }
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        if !can_auto_reconnect(task_state.get_state(task_clone.id).await) {
                            recovery_attempt = recovery_attempt.saturating_add(1);
                            reconnect_deadline = Some(
                                tokio::time::Instant::now() + recovery.backoff_delay(recovery_attempt),
                            );
                            continue;
                        }
                        let Some(rt) = rt_weak.upgrade() else {
                            break;
                        };
                        match store.get_nas_account_by_id(task_clone.nas_acc_id) {
                            Ok(Some(mut acc)) => {
                                let mut refreshed = false;
                                let conn_res = match connect_task_transport_with(
                                    &store,
                                    &config,
                                    &bandwidth,
                                    &task_clone,
                                    &acc,
                                    &filter_clone,
                                )
                                .await
                                {
                                    Ok(ok) => Ok(ok),
                                    Err(e) if e.is_auth_expired() => {
                                        tracing::info!(
                                            task_id = task_clone.id,
                                            nas_acc_id = acc.id,
                                            "EventWs reconnect auth expired; refreshing account token"
                                        );
                                        match refresh_account_token_with(
                                            &store,
                                            &config,
                                            &runtimes,
                                            acc.id,
                                        )
                                        .await
                                        {
                                            Ok(_) => {
                                                refreshed = true;
                                                if let Ok(Some(updated)) =
                                                    store.get_nas_account_by_id(acc.id)
                                                {
                                                    acc = updated;
                                                }
                                                connect_task_transport_with(
                                                    &store,
                                                    &config,
                                                    &bandwidth,
                                                    &task_clone,
                                                    &acc,
                                                    &filter_clone,
                                                )
                                                .await
                                            }
                                            Err(refresh_err) => {
                                                tracing::warn!(
                                                    task_id = task_clone.id,
                                                    nas_acc_id = acc.id,
                                                    "token refresh failed during EventWs reconnect: {refresh_err}"
                                                );
                                                Err(e)
                                            }
                                        }
                                    }
                                    Err(e) => Err(e),
                                };

                                match conn_res {
                                    Ok((new_sc, new_ws, new_rx)) => {
                                        let old_ws = {
                                            let mut g = rt.lock().await;
                                            g.sync_client = Some(new_sc.clone());
                                            g.event_ws.replace(Arc::clone(&new_ws))
                                        };
                                        if let Some(ws) = old_ws {
                                            tokio::spawn(async move {
                                                ws.shutdown().await;
                                            });
                                        }
                                        nas_rx = Some(new_rx);
                                        reconnect_deadline = None;
                                        recovery_attempt = 0;
                                        task_state
                                            .set_state(task_clone.id, TaskRunState::Running)
                                            .await;
                                        status.emit(EngineEvent::NetworkStateChanged {
                                            task_id: task_clone.id,
                                            online: true,
                                        });
                                        tracing::info!(
                                            task_id = task_clone.id,
                                            "NAS EventWs reconnected; triggering catch-up reconcile"
                                        );

                                        status
                                            .set_task_status(task_clone.id, TaskStatus::Syncing)
                                            .await;
                                        let modify_missing = new_ws
                                            .handshake()
                                            .server_settings
                                            .modify_missing_as_create_default
                                            .unwrap_or(false);
                                        let rec_res = run_reconcile_with_auth_retry(ReconcileParams {
                                            store: &store,
                                            config: &config,
                                            runtimes: &runtimes,
                                            dispatcher: &dispatcher,
                                            status: &status,
                                            cf_hook: &cf_hook,
                                            task: &task_clone,
                                            client: &new_sc,
                                            filter: &filter_clone,
                                            echo: &echo,
                                            modify_missing_as_create: modify_missing,
                                            already_refreshed: refreshed,
                                            nas_acc_id: acc.id,
                                            shutdown_rx: Some(&mut shutdown_rx),
                                        })
                                        .await;

                                        if *shutdown_rx.borrow_and_update() {
                                            break;
                                        }
                                        match rec_res {
                                            Ok(()) => {
                                                status
                                                    .set_task_status(task_clone.id, TaskStatus::Completed)
                                                    .await;
                                                let _ = store.update_task_status(
                                                    task_clone.id,
                                                    TaskStatus::Completed,
                                                );
                                            }
                                            Err(CoreError::Cancelled(_))
                                                if *shutdown_rx.borrow_and_update() =>
                                            {
                                                break;
                                            }
                                            Err(e) if e.is_transient() => {
                                                tracing::warn!(
                                                    task_id = task_clone.id,
                                                    error = %e,
                                                    "post-reconnect reconcile failed transiently; scheduling retry"
                                                );
                                                nas_rx = None;
                                                recovery_attempt = recovery_attempt.saturating_add(1);
                                                reconnect_deadline = Some(
                                                    tokio::time::Instant::now()
                                                        + recovery.backoff_delay(recovery_attempt),
                                                );
                                                set_task_error_from_parts(
                                                    &task_state,
                                                    &status,
                                                    &store,
                                                    task_clone.id,
                                                    acc.id,
                                                    &e,
                                                )
                                                .await;
                                            }
                                            Err(e) => {
                                                tracing::warn!(
                                                    task_id = task_clone.id,
                                                    error = %e,
                                                    "post-reconnect reconcile failed"
                                                );
                                                set_task_error_from_parts(
                                                    &task_state,
                                                    &status,
                                                    &store,
                                                    task_clone.id,
                                                    acc.id,
                                                    &e,
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                    Err(e) if e.is_auth_expired() => {
                                        reconnect_deadline = None;
                                        set_task_error_from_parts(
                                            &task_state,
                                            &status,
                                            &store,
                                            task_clone.id,
                                            acc.id,
                                            &e,
                                        )
                                        .await;
                                    }
                                    Err(e) => {
                                        recovery_attempt = recovery_attempt.saturating_add(1);
                                        reconnect_deadline = Some(
                                            tokio::time::Instant::now()
                                                + recovery.backoff_delay(recovery_attempt),
                                        );
                                        tracing::warn!(
                                            task_id = task_clone.id,
                                            attempt = recovery_attempt,
                                            error = %e,
                                            "NAS EventWs reconnect failed; keeping local watcher active"
                                        );
                                    }
                                }
                            }
                            Ok(None) => {
                                reconnect_deadline = None;
                            }
                            Err(e) => {
                                recovery_attempt = recovery_attempt.saturating_add(1);
                                reconnect_deadline = Some(
                                    tokio::time::Instant::now()
                                        + recovery.backoff_delay(recovery_attempt),
                                );
                                tracing::warn!(
                                    task_id = task_clone.id,
                                    error = %e,
                                    "failed to load NAS account for EventWs reconnect"
                                );
                            }
                        }
                    }
                }
            }
        });

        rt_arc.lock().await.worker = Some(worker);
        Ok(())
    }

    async fn connect_task_transport(
        &self,
        task: &Task,
        acc: &fnsync_proto::models::NasAccount,
        filter: &FilterEngine,
    ) -> CoreResult<(
        SyncClient,
        Arc<EventWsClient>,
        tokio::sync::mpsc::UnboundedReceiver<EventWsIncoming>,
    )> {
        connect_task_transport_with(
            &self.store,
            &self.config,
            &self.bandwidth,
            task,
            acc,
            filter,
        )
        .await
    }

    async fn set_task_error_from(
        &self,
        task_id: i64,
        nas_acc_id: i64,
        err: &CoreError,
    ) -> CoreResult<()> {
        set_task_error_from_parts(
            &self.task_state,
            &self.status,
            &self.store,
            task_id,
            nas_acc_id,
            err,
        )
        .await;
        Ok(())
    }

    async fn set_task_errored(&self, task_id: i64, status: TaskStatus) -> CoreResult<()> {
        self.task_state
            .set_state(task_id, TaskRunState::Errored(status))
            .await;
        self.status.set_task_status(task_id, status).await;
        let _ = self.store.update_task_status(task_id, status);
        Ok(())
    }

    /// Pauses a running task (`pause_task`).
    pub async fn pause_task(&self, task_id: i64) -> CoreResult<()> {
        let lock = self.task_lock(task_id).await;
        let _guard = lock.lock().await;
        self.stop_runtime_locked(task_id).await;
        self.task_state
            .set_state(task_id, TaskRunState::Paused)
            .await;
        self.status
            .set_task_status(task_id, TaskStatus::Paused)
            .await;
        self.store.update_task_status(task_id, TaskStatus::Paused)?;
        Ok(())
    }

    /// Resumes a paused task (`resume_task`).
    pub async fn resume_task(&self, task_id: i64) -> CoreResult<()> {
        let lock = self.task_lock(task_id).await;
        let _guard = lock.lock().await;
        self.start_task_locked(task_id).await
    }

    /// Four-phase hot restart (`reload_task`, `04` §6.1).
    pub async fn reload_task(&self, task_id: i64) -> CoreResult<()> {
        let lock = self.task_lock(task_id).await;
        let _guard = lock.lock().await;
        self.stop_runtime_locked(task_id).await;
        self.status.clear_task(task_id).await;
        let task = self
            .store
            .get_task(task_id)?
            .ok_or_else(|| CoreError::NotFound(format!("task {task_id}")))?;
        if task.status != TaskStatus::Paused.as_i32() {
            self.start_task_locked(task_id).await?;
        }
        Ok(())
    }

    /// Retries a failed/errored task and wakes network recovery (`renew_task`).
    pub async fn renew_task(&self, task_id: i64) -> CoreResult<()> {
        self.recovery.trigger_now();
        self.reload_task(task_id).await
    }

    /// Reloads all non-paused tasks belonging to `nas_acc_id` (`reload_account_tasks`, `0.2.6`).
    pub async fn reload_account_tasks(&self, nas_acc_id: i64) -> CoreResult<usize> {
        let tasks = self.store.get_all_tasks()?;
        let mut reloaded = 0usize;
        for t in tasks {
            if t.nas_acc_id == nas_acc_id && t.status != TaskStatus::Paused.as_i32() {
                self.reload_task(t.id).await?;
                reloaded += 1;
            }
        }
        Ok(reloaded)
    }

    /// Deletes a task, disconnects Cloud Files sync root if enabled, and removes persisted data (`delete_task`).
    pub async fn delete_task(&self, task_id: i64) -> CoreResult<()> {
        let lock = self.task_lock(task_id).await;
        let _guard = lock.lock().await;
        let task = self.store.get_task(task_id)?;
        self.stop_runtime_locked(task_id).await;
        self.task_state.remove(task_id).await;
        self.status.remove_task_status(task_id).await;

        if let Some(t) = task {
            if t.open_cloud != 0 {
                let _ = self.cf_hook.disconnect_sync_root(task_id).await;
                let _ = self.cf_hook.unregister_sync_root(&t).await;
            }
        }
        self.store.delete_task(task_id)?;
        Ok(())
    }

    /// Clears task index/base_versions data when switching sync mode (`clear_all_data_by_task_id`).
    pub async fn clear_task_data(&self, task_id: i64) -> CoreResult<()> {
        let lock = self.task_lock(task_id).await;
        let _guard = lock.lock().await;
        self.stop_runtime_locked(task_id).await;
        self.store.clear_task_sync_data(task_id)?;
        self.status.clear_task(task_id).await;
        Ok(())
    }

    /// Pushes updated filter rules to an active watch root (`CtlFilterRuleChange`) and reloads.
    pub async fn notify_filter_rule_changed(&self, task_id: i64) -> CoreResult<()> {
        if let Some(rt_arc) = self.runtimes.read().await.get(&task_id).cloned() {
            let rt = rt_arc.lock().await;
            if let Some(ws) = rt.event_ws.as_ref() {
                if let Some(acc) = self.store.get_nas_account_by_id(rt.task.nas_acc_id)? {
                    let rule = self
                        .store
                        .get_filter_rule_by_task_id(task_id)?
                        .map(|r| FilterRule::from_db(&r))
                        .unwrap_or_default();
                    ws.filter_rule_change(CtlFilterRuleChange {
                        ops_hash: compute_ops_hash_normalized(&rt.task.nas_path),
                        path: normalize_slashes(&rt.task.nas_path),
                        filter_rule: Some(rule.to_proto(false)),
                        uid: acc.uid,
                    })
                    .await?;
                }
            }
        }
        self.reload_task(task_id).await
    }

    /// Renews an expired NAS account token via `user.tokenLogin` and updates active sessions (`03` §2.3 Step 2b).
    pub async fn refresh_account_token(&self, nas_acc_id: i64) -> CoreResult<String> {
        refresh_account_token_with(&self.store, &self.config, &self.runtimes, nas_acc_id).await
    }

    /// Gracefully stops all active tasks and checkpoints the WAL SQLite database (`04` §8.3).
    pub async fn shutdown(&self) -> CoreResult<()> {
        self.shutting_down.store(true, Ordering::SeqCst);
        let ids: Vec<i64> = self.runtimes.read().await.keys().copied().collect();
        for id in ids {
            let lock = self.task_lock(id).await;
            let _guard = lock.lock().await;
            self.stop_runtime_locked(id).await;
        }
        self.store.checkpoint_wal()?;
        Ok(())
    }

    async fn stop_runtime_locked(&self, task_id: i64) {
        if let Some(rt_arc) = self.runtimes.write().await.remove(&task_id) {
            let mut rt = rt_arc.lock().await;
            let _ = rt.shutdown_tx.send(true);
            if let Some(ws) = rt.event_ws.take() {
                let _ = ws
                    .del_watch(CtlDelWatch {
                        path: normalize_slashes(&rt.task.nas_path),
                        ops_hash: compute_ops_hash_normalized(&rt.task.nas_path),
                    })
                    .await;
                ws.shutdown().await;
            }
            if let Some(mut handle) = rt.worker.take() {
                if tokio::time::timeout(Duration::from_secs(1), &mut handle)
                    .await
                    .is_err()
                {
                    handle.abort();
                }
            }
            if rt.task.open_cloud != 0 {
                let _ = self.cf_hook.disconnect_sync_root(task_id).await;
            }
        }
        self.status.clear_task_extended_logs(task_id).await;
    }

    // -----------------------------------------------------------------------
    // Initial & Incremental Sync Execution
    // -----------------------------------------------------------------------

    /// Reconciles the local filesystem and remote NAS tree using `three_way_diff`.
    pub async fn reconcile_task_tree(
        &self,
        task: &Task,
        client: &SyncClient,
        filter: &FilterEngine,
        echo: &EchoSuppressor,
        modify_missing_as_create: bool,
    ) -> CoreResult<()> {
        let ctx = TaskExecCtx {
            store: self.store.clone(),
            dispatcher: self.dispatcher.clone(),
            status: self.status.clone(),
            cf_hook: Arc::clone(&self.cf_hook),
            task: task.clone(),
            client: client.clone(),
            echo: echo.clone(),
        };
        reconcile_task_tree_with(&ctx, filter, modify_missing_as_create, None).await
    }

    // -----------------------------------------------------------------------
    // CFAPI & Shell Context Menu Delegate Entry Points
    // -----------------------------------------------------------------------

    /// Handles `CF_CALLBACK_TYPE_FETCH_DATA` (`04` §3.2 & §4.2): deduplicates via [`PathTaskState`],
    /// downloads from NAS through [`hydrate_response_to_sink`], and marks the placeholder hydrated + in-sync.
    pub async fn on_cf_fetch_data(
        &self,
        task_id: i64,
        local_path: &Path,
        start_offset: u64,
        expected_size: u64,
        sink: &mut dyn HydrationSink,
    ) -> CoreResult<DownloadOutcome> {
        let task = self
            .store
            .get_task(task_id)?
            .ok_or_else(|| CoreError::NotFound(format!("task {task_id}")))?;
        let rel_path = to_task_rel_path(&task, local_path)?;

        // Dedup check matching `04` §4.2 ("⏭️ 跳过重复下载任务提交（路径已在执行中）").
        let Some((_path_guard, _sem)) = self
            .dispatcher
            .dispatch_permit(task_id, &rel_path, true)
            .await?
        else {
            return Err(CoreError::Cancelled(format!(
                "hydration already in progress for {rel_path}"
            )));
        };

        let client = self.require_sync_client(task_id).await?;
        let base_ver = self
            .store
            .get_base_version(&task.pc_path, &task.nas_path, &rel_path)?
            .map(|b| b.server_version);

        let file_name = local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| rel_path.clone());
        let created_at = now_millis();
        let update_cf_progress = !self.cf_hook.is_isolated();
        let meta = TransferProgressMeta {
            ext_key: format!("hydrate:{task_id}:{rel_path}"),
            name: file_name,
            rel_path: rel_path.clone(),
            action_code: ActionCode::Download,
            expected_size,
            created_at,
            local_path: local_path.to_path_buf(),
            update_cf_progress,
        };
        self.status.increment_processing(task_id, expected_size).await;
        upsert_extended_transfer(&self.status, &meta, expected_size, Some(0.0), 2, 0).await;

        let (progress_cb, progress_guard) = make_throttled_progress_cb(
            self.status.clone(),
            Arc::clone(&self.cf_hook),
            meta.clone(),
        );

        let remote_path = join_remote_path(&task.nas_path, &rel_path);
        let range_start = (start_offset > 0).then_some(start_offset);
        let stream_res = match client
            .download_stream(&remote_path, expected_size, base_ver, range_start)
            .await
        {
            Err(e) if e.is_auth_expired() => {
                tracing::info!(
                    task_id,
                    nas_acc_id = task.nas_acc_id,
                    rel_path = %rel_path,
                    "hydration download auth expired; refreshing account token"
                );
                if self.refresh_account_token(task.nas_acc_id).await.is_ok() {
                    client
                        .download_stream(&remote_path, expected_size, base_ver, range_start)
                        .await
                } else {
                    Err(e)
                }
            }
            other => other,
        };
        let res = match stream_res {
            Ok(stream_resp) => {
                hydrate_response_to_sink(
                    &client,
                    stream_resp,
                    expected_size,
                    start_offset,
                    sink,
                    Some(&*progress_cb),
                )
                .await
            }
            Err(e) => {
                let _ = sink.abort(&e.to_string()).await;
                Err(e)
            }
        };
        progress_guard.finish().await;

        match res {
            Ok(outcome) => {
                if update_cf_progress {
                    let _ = self
                        .cf_hook
                        .update_transfer_progress(local_path, 0, 0)
                        .await;
                }
                self.suppress_runtime_echo(task_id, &rel_path).await;
                if let Err(e) = self.cf_hook.mark_in_sync(local_path).await {
                    tracing::warn!(task_id, rel_path = %rel_path, error = %e, "mark_in_sync after hydrate non-fatal");
                }
                if outcome.server_version.is_some() || outcome.content_version.is_some() {
                    let existing = self
                        .store
                        .get_base_version(&task.pc_path, &task.nas_path, &rel_path)?;
                    let local_size = if start_offset == 0 && outcome.bytes_written > 0 {
                        outcome.bytes_written as i64
                    } else {
                        existing
                            .as_ref()
                            .and_then(|b| b.local_size)
                            .unwrap_or(expected_size as i64)
                    };
                    let bv = BaseVersionRecord {
                        local_root: task.pc_path.clone(),
                        remote_root: task.nas_path.clone(),
                        local_path: local_path.to_string_lossy().into_owned(),
                        remote_path: rel_path.clone(),
                        server_version: outcome
                            .server_version
                            .or_else(|| existing.as_ref().map(|b| b.server_version))
                            .unwrap_or(1),
                        content_version: outcome
                            .content_version
                            .or_else(|| existing.as_ref().map(|b| b.content_version))
                            .unwrap_or(1),
                        local_size: Some(local_size),
                        local_mtime: outcome
                            .fmtime_secs
                            .map(|v| v as i64)
                            .or_else(|| existing.as_ref().and_then(|b| b.local_mtime)),
                        updated_at: now_secs(),
                    };
                    self.store.upsert_base_version(&bv)?;
                }
                if let Some(node) = self.store.get_node_by_rel_path(task_id, &rel_path)? {
                    self.store.update_node_cf_state(
                        task_id,
                        &node.node.id,
                        node.cf_pin_state,
                        CfInSyncState::InSync as i32,
                        true,
                        0,
                    )?;
                }
                upsert_extended_transfer(
                    &self.status,
                    &meta,
                    outcome.bytes_written,
                    Some(1.0),
                    1,
                    0,
                )
                .await;
                self.status
                    .complete_item(task_id, expected_size, true)
                    .await;
                record_action_log(
                    &self.store,
                    &self.status,
                    ActionLogParams {
                        task: &task,
                        action_code: ActionCode::Download,
                        is_dir: 0,
                        rel_path: &rel_path,
                        local_path,
                        err: None,
                    },
                )?;
                Ok(outcome)
            }
            Err(e) => {
                if update_cf_progress {
                    let _ = self
                        .cf_hook
                        .update_transfer_progress(local_path, 0, 0)
                        .await;
                }
                upsert_extended_transfer(
                    &self.status,
                    &meta,
                    expected_size,
                    None,
                    0,
                    e.to_sync_error_code(),
                )
                .await;
                self.status
                    .complete_item(task_id, expected_size, false)
                    .await;
                let _ = record_action_log(
                    &self.store,
                    &self.status,
                    ActionLogParams {
                        task: &task,
                        action_code: ActionCode::Download,
                        is_dir: 0,
                        rel_path: &rel_path,
                        local_path,
                        err: Some(&e),
                    },
                );
                Err(e)
            }
        }
    }

    /// Handles `CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION` (`04` §3.2): verifies both paths are inside
    /// `task.pc_path`, renames remotely via `POST /sync/rename` (or uploads if remote node is absent),
    /// and updates `file_base_versions` + `file_nodes`.
    pub async fn on_cf_rename_completion(
        &self,
        task_id: i64,
        old_path: &Path,
        new_path: &Path,
    ) -> CoreResult<()> {
        let task = self
            .store
            .get_task(task_id)?
            .ok_or_else(|| CoreError::NotFound(format!("task {task_id}")))?;
        let old_rel = to_task_rel_path(&task, old_path)?;
        let new_rel = to_task_rel_path(&task, new_path)?;
        let client = self.require_sync_client(task_id).await?;

        let base_ver = self
            .store
            .get_base_version(&task.pc_path, &task.nas_path, &old_rel)?
            .map(|b| b.server_version);

        let old_remote = join_remote_path(&task.nas_path, &old_rel);
        let new_remote = join_remote_path(&task.nas_path, &new_rel);
        match rename_remote(&client, &old_remote, &new_remote, base_ver).await {
            Ok(_) => {
                self.store.rename_base_version_prefix(
                    &task.pc_path,
                    &task.nas_path,
                    &old_rel,
                    &new_rel,
                    &old_path.to_string_lossy(),
                    &new_path.to_string_lossy(),
                )?;
                let name = new_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| new_rel.clone());
                let log_id = self.store.insert_log(&LogEntry {
                    task_id,
                    action_code: ActionCode::Rename as i32,
                    is_dir: i32::from(new_path.is_dir()),
                    name,
                    path: new_rel,
                    status: 1,
                    failed_code: 0,
                    failed_text: None,
                    sync_folder: task.name,
                    payload: None,
                })?;
                self.status.emit(EngineEvent::LogAdded { task_id, log_id });
                Ok(())
            }
            Err(CoreError::NotFound(_)) | Err(CoreError::SyncHttp { status: 404, .. }) => {
                // `04` §3.2: fallback to upload if NAS no longer has the source node.
                tracing::info!(
                    task_id,
                    old_rel,
                    new_rel,
                    "remote rename source missing on NAS; uploading new path"
                );
                if new_path.is_file() {
                    let _ = upload_file(&client, new_path, &new_remote, UploadOptions::default())
                        .await?;
                }
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Handles `CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE` / completion (`04` §3.2).
    pub async fn on_cf_dehydrate(&self, task_id: i64, local_path: &Path) -> CoreResult<()> {
        let task = self
            .store
            .get_task(task_id)?
            .ok_or_else(|| CoreError::NotFound(format!("task {task_id}")))?;
        let rel_path = to_task_rel_path(&task, local_path)?;
        if let Some(node) = self.store.get_node_by_rel_path(task_id, &rel_path)? {
            self.store.update_node_cf_state(
                task_id,
                &node.node.id,
                node.cf_pin_state,
                CfInSyncState::InSync as i32,
                false,
                0,
            )?;
        }
        self.status.emit(EngineEvent::CloudPlaceholderUpdated {
            task_id,
            rel_path,
        });
        Ok(())
    }

    /// Computes Explorer context menu visibility flags (`QueryMenuStates`, `04` §5.3).
    pub async fn query_menu_states(&self, files: &[String]) -> CoreResult<MenuStates> {
        if files.is_empty() {
            return Ok(MenuStates::default());
        }
        let tasks = self.store.get_all_tasks()?;
        let mut states = MenuStates::default();

        for file in files {
            let file_path = Path::new(file);
            let Some(task) = find_task_for_path(&tasks, file_path) else {
                return Ok(MenuStates::default());
            };
            if task.open_cloud == 0 || task.status == TaskStatus::Paused.as_i32() {
                return Ok(MenuStates::default());
            }
            if let Ok(rel) = to_task_rel_path(task, file_path) {
                if self.path_state.is_active(task.id, &rel).await {
                    states.has_running_task = true;
                }
            }
            if let Some(ph) = self.cf_hook.get_placeholder_state(file_path).await? {
                if !ph.is_placeholder {
                    continue;
                }
                if !ph.hydrated {
                    states.download = true;
                } else {
                    states.free_space = true;
                }
                if ph.pin_state == CfPinState::Pinned {
                    states.cancel_stay_local = true;
                } else {
                    states.always_stay_local = true;
                }
            }
        }
        Ok(states)
    }

    /// Executes an Explorer context menu command (`Invoke`, `04` §5.3).
    pub async fn invoke_menu_command(
        &self,
        command: MenuCommand,
        files: &[String],
    ) -> CoreResult<()> {
        let tasks = self.store.get_all_tasks()?;
        for file in files {
            let path = Path::new(file);
            let Some(task) = find_task_for_path(&tasks, path) else {
                continue;
            };
            let rel_path = to_task_rel_path(task, path)?;

            match command {
                MenuCommand::Download => {
                    if task.open_cloud != 0 && !self.cf_hook.is_isolated() {
                        spawn_menu_hydrate_task(Arc::clone(&self.cf_hook), task.id, path.to_path_buf());
                    } else if let Ok(client) = self.require_sync_client(task.id).await {
                        let remote_path = join_remote_path(&task.nas_path, &rel_path);
                        self.suppress_runtime_echo(task.id, &rel_path).await;
                        let _ = download_to_file(
                            &client,
                            &remote_path,
                            path,
                            DownloadOptions::default(),
                            None,
                        )
                        .await?;
                        self.suppress_runtime_echo(task.id, &rel_path).await;
                        if let Err(e) = self.cf_hook.mark_in_sync(path).await {
                            tracing::warn!(task_id = task.id, rel_path = %rel_path, error = %e, "mark_in_sync after menu download non-fatal");
                        }
                        if let Some(node) = self.store.get_node_by_rel_path(task.id, &rel_path)? {
                            self.store.update_node_cf_state(
                                task.id,
                                &node.node.id,
                                node.cf_pin_state,
                                CfInSyncState::InSync as i32,
                                true,
                                0,
                            )?;
                        }
                    }
                }
                MenuCommand::FreeSpace => {
                    // `04` §5.3: cancel pin (`Unspecified`) before dehydrating.
                    let recurse = path.is_dir();
                    self.cf_hook
                        .set_pin_state(path, CfPinAction::Unspecified, recurse)
                        .await?;
                    if path.is_file() {
                        self.suppress_runtime_echo(task.id, &rel_path).await;
                        self.cf_hook.dehydrate_placeholder(path).await?;
                        if let Some(node) = self.store.get_node_by_rel_path(task.id, &rel_path)? {
                            self.store.update_node_cf_state(
                                task.id,
                                &node.node.id,
                                CfPinState::Unspecified as i32,
                                CfInSyncState::InSync as i32,
                                false,
                                0,
                            )?;
                        }
                    } else if recurse && task.open_cloud != 0 && !self.cf_hook.is_isolated() {
                        let echo = self
                            .runtimes
                            .read()
                            .await
                            .get(&task.id)
                            .and_then(|rt| rt.try_lock().ok().and_then(|g| g.echo.clone()));
                        spawn_menu_dehydrate_dir_task(
                            Arc::clone(&self.cf_hook),
                            echo,
                            task.clone(),
                            path.to_path_buf(),
                        );
                    }
                }
                MenuCommand::AlwaysStayLocal => {
                    let recurse = path.is_dir();
                    self.cf_hook
                        .set_pin_state(path, CfPinAction::Pinned, recurse)
                        .await?;
                    if let Some(node) = self.store.get_node_by_rel_path(task.id, &rel_path)? {
                        self.store.update_node_cf_state(
                            task.id,
                            &node.node.id,
                            CfPinState::Pinned as i32,
                            node.cf_in_sync,
                            node.hydrated,
                            0,
                        )?;
                    }
                    if task.open_cloud != 0 && !self.cf_hook.is_isolated() {
                        spawn_menu_hydrate_task(Arc::clone(&self.cf_hook), task.id, path.to_path_buf());
                    }
                }
                MenuCommand::CancelAlwaysStayLocal => {
                    let recurse = path.is_dir();
                    self.cf_hook
                        .set_pin_state(path, CfPinAction::Unspecified, recurse)
                        .await?;
                    if let Some(node) = self.store.get_node_by_rel_path(task.id, &rel_path)? {
                        self.store.update_node_cf_state(
                            task.id,
                            &node.node.id,
                            CfPinState::Unspecified as i32,
                            node.cf_in_sync,
                            node.hydrated,
                            0,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn suppress_runtime_echo(&self, task_id: i64, rel_path: &str) {
        if let Some(rt_arc) = self.runtimes.read().await.get(&task_id).cloned() {
            if let Some(echo) = rt_arc.lock().await.echo.as_ref() {
                echo.suppress(rel_path);
            }
        }
    }

    async fn require_sync_client(&self, task_id: i64) -> CoreResult<SyncClient> {
        let rt_arc = self
            .runtimes
            .read()
            .await
            .get(&task_id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("active runtime for task {task_id}")))?;
        let rt = rt_arc.lock().await;
        rt.sync_client
            .clone()
            .ok_or_else(|| CoreError::InvalidState(format!("task {task_id} has no active NAS SyncClient")))
    }
}

pub use crate::store::paths_overlap_windows;

// ---------------------------------------------------------------------------
// Internal batch & reconciliation helpers
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct TaskExecCtx {
    store: Store,
    dispatcher: TaskDispatcher,
    status: StatusTracker,
    cf_hook: Arc<dyn CloudFilesHook>,
    task: Task,
    client: SyncClient,
    echo: EchoSuppressor,
}

#[derive(Clone)]
struct TransferProgressMeta {
    ext_key: String,
    name: String,
    rel_path: String,
    action_code: ActionCode,
    expected_size: u64,
    created_at: i64,
    local_path: PathBuf,
    update_cf_progress: bool,
}

struct ActionLogParams<'a> {
    task: &'a Task,
    action_code: ActionCode,
    is_dir: i32,
    rel_path: &'a str,
    local_path: &'a Path,
    err: Option<&'a CoreError>,
}

struct ReconcileParams<'a> {
    store: &'a Store,
    config: &'a SyncEngineConfig,
    runtimes: &'a RuntimeMap,
    dispatcher: &'a TaskDispatcher,
    status: &'a StatusTracker,
    cf_hook: &'a Arc<dyn CloudFilesHook>,
    task: &'a Task,
    client: &'a SyncClient,
    filter: &'a FilterEngine,
    echo: &'a EchoSuppressor,
    modify_missing_as_create: bool,
    already_refreshed: bool,
    nas_acc_id: i64,
    shutdown_rx: Option<&'a mut watch::Receiver<bool>>,
}

fn can_auto_reconnect(state: Option<TaskRunState>) -> bool {
    matches!(
        state,
        Some(TaskRunState::Running)
            | Some(TaskRunState::Errored(TaskStatus::Error | TaskStatus::Failed))
    )
}

async fn set_task_error_from_parts(
    task_state: &TaskStateActor,
    status: &StatusTracker,
    store: &Store,
    task_id: i64,
    nas_acc_id: i64,
    err: &CoreError,
) {
    let err_status = if err.is_auth_expired() {
        status.emit(EngineEvent::AuthExpired {
            nas_acc_id,
            reason: err.to_string(),
        });
        TaskStatus::AccountError
    } else {
        TaskStatus::Error
    };
    task_state
        .set_state(task_id, TaskRunState::Errored(err_status))
        .await;
    status.set_task_status(task_id, err_status).await;
    let _ = store.update_task_status(task_id, err_status);
}

async fn refresh_account_token_with(
    store: &Store,
    config: &SyncEngineConfig,
    runtimes: &RuntimeMap,
    nas_acc_id: i64,
) -> CoreResult<String> {
    let acc = store
        .get_nas_account_by_id(nas_acc_id)?
        .ok_or_else(|| CoreError::NotFound(format!("nas_account {nas_acc_id}")))?;
    let conn_type: ConnType = acc.conn_type.parse()?;
    let store_use_tls = store
        .get_setting("use_tls")
        .ok()
        .flatten()
        .map(|v| v != "0")
        .unwrap_or(config.use_tls);
    let tls = if acc.address.trim().ends_with(":5666") {
        false
    } else {
        store_use_tls
    };
    let danger_accept_invalid_certs = store
        .get_setting("danger_accept_invalid_certs")
        .ok()
        .flatten()
        .map(|v| v != "0")
        .unwrap_or(config.danger_accept_invalid_certs);
    let cfg = NasClientConfig {
        conn_type,
        address: acc.address.clone(),
        tls,
        danger_accept_invalid_certs,
        request_timeout: Duration::from_secs(30),
        keepalive_interval: Duration::from_secs(30),
    };
    if cfg.conn_type == ConnType::FnId {
        return Err(CoreError::UnsupportedFnConnect);
    }
    let client = NasClient::new(NasClientConfig {
        conn_type: ConnType::Ip,
        ..cfg
    })?;
    client.connect_ws().await?;
    if !acc.secret.is_empty() {
        client.set_hmac_secret(Some(acc.secret.clone())).await?;
    }
    let (resp, _fresh_si) = client
        .token_login_fresh(&acc.long_token, &acc.secret)
        .await?;
    let new_lt = (!resp.long_token.is_empty()).then_some(resp.long_token.as_str());
    store.update_nas_tokens(nas_acc_id, &resp.token, new_lt)?;

    let rts: Vec<Arc<Mutex<TaskRuntime>>> = runtimes.read().await.values().cloned().collect();
    for rt_arc in rts {
        let rt = rt_arc.lock().await;
        if rt.task.nas_acc_id == nas_acc_id {
            if let Some(sc) = rt.sync_client.as_ref() {
                sc.session().update_token(&resp.token).await;
            }
            if let Some(ws) = rt.event_ws.as_ref() {
                let _ = ws.refresh_token(&resp.token).await;
            }
        }
    }
    Ok(resp.token)
}

async fn await_until_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn run_reconcile_with_auth_retry(params: ReconcileParams<'_>) -> CoreResult<()> {
    let mut shutdown_rx = params.shutdown_rx;
    let ctx = TaskExecCtx {
        store: params.store.clone(),
        dispatcher: params.dispatcher.clone(),
        status: params.status.clone(),
        cf_hook: Arc::clone(params.cf_hook),
        task: params.task.clone(),
        client: params.client.clone(),
        echo: params.echo.clone(),
    };
    let res = reconcile_task_tree_with(
        &ctx,
        params.filter,
        params.modify_missing_as_create,
        shutdown_rx.as_deref_mut(),
    )
    .await;

    match res {
        Ok(()) => Ok(()),
        Err(e) if e.is_auth_expired() && !params.already_refreshed => {
            tracing::info!(
                task_id = params.task.id,
                nas_acc_id = params.nas_acc_id,
                "reconcile auth expired; refreshing account token"
            );
            match refresh_account_token_with(
                params.store,
                params.config,
                params.runtimes,
                params.nas_acc_id,
            )
            .await
            {
                Ok(_) => {
                    reconcile_task_tree_with(
                        &ctx,
                        params.filter,
                        params.modify_missing_as_create,
                        shutdown_rx,
                    )
                    .await
                }
                Err(refresh_err) => {
                    tracing::warn!(
                        task_id = params.task.id,
                        nas_acc_id = params.nas_acc_id,
                        "account token refresh failed during reconcile: {refresh_err}"
                    );
                    Err(e)
                }
            }
        }
        Err(e) => Err(e),
    }
}

async fn reconcile_task_tree_with(
    ctx: &TaskExecCtx,
    filter: &FilterEngine,
    modify_missing_as_create: bool,
    mut shutdown_rx: Option<&mut watch::Receiver<bool>>,
) -> CoreResult<()> {
    let task = &ctx.task;
    let client = &ctx.client;
    let proto_rule = filter.rule().to_proto(false);
    let remote_entries = if let Some(rx) = shutdown_rx.as_deref_mut() {
        tokio::select! {
            biased;
            _ = await_until_shutdown(rx) => {
                return Err(CoreError::Cancelled("reconcile cancelled by shutdown".into()));
            }
            res = travel_tree_flat(client, &task.nas_path, TravelType::Normal, true, &proto_rule) => res?,
        }
    } else {
        travel_tree_flat(
            client,
            &task.nas_path,
            TravelType::Normal,
            true,
            &proto_rule,
        )
        .await?
    };

    tracing::info!(
        task_id = task.id,
        remote_count = remote_entries.len(),
        "reconcile_task_tree fetched remote tree"
    );

    let norm_root = normalize_slashes(&task.nas_path)
        .trim_end_matches('/')
        .to_string();
    let mut remote_map: HashMap<String, RemoteEntryMeta> = HashMap::new();
    for r in remote_entries {
        let Some(rel) = strip_watch_root(&norm_root, &r.path) else {
            continue;
        };
        if filter
            .evaluate(&rel, r.is_dir, (!r.is_dir).then_some(r.size), false)
            .is_ignored()
        {
            continue;
        }
        remote_map.insert(
            rel,
            RemoteEntryMeta {
                is_dir: r.is_dir,
                size: r.size,
                mtime_secs: r.mt.unwrap_or(0),
                version: None,
                deleted: r.deleted,
            },
        );
    }

    let local_root = PathBuf::from(&task.pc_path);
    let local_map = if let Some(rx) = shutdown_rx.as_deref_mut() {
        tokio::select! {
            biased;
            _ = await_until_shutdown(rx) => {
                return Err(CoreError::Cancelled("reconcile cancelled by shutdown".into()));
            }
            res = scan_local_tree(&local_root, filter, &ctx.cf_hook) => res?,
        }
    } else {
        scan_local_tree(&local_root, filter, &ctx.cf_hook).await?
    };

    // Preload base_versions once to avoid N per-file SQLite SELECTs on large trees.
    let base_map: HashMap<String, BaseVersionRecord> = ctx
        .store
        .list_base_versions_for_root(&task.pc_path, &task.nas_path)?
        .into_iter()
        .map(|bv| (normalize_rel_path(&bv.remote_path), bv))
        .collect();

    let mut all_paths: Vec<String> = remote_map
        .keys()
        .chain(local_map.keys())
        .cloned()
        .collect();
    all_paths.sort();
    all_paths.dedup();

    let mut planned: Vec<(String, ThreeWayAction)> = Vec::with_capacity(all_paths.len());
    let mut delete_remote_count = 0usize;
    let mut delete_local_count = 0usize;
    for rel in all_paths {
        let base = base_map.get(&rel);
        let local_meta = local_map.get(&rel);
        let remote_meta = remote_map.get(&rel);
        let action = three_way_diff_with_mirror(
            base,
            local_meta,
            remote_meta,
            task.mode,
            modify_missing_as_create,
            task.open_mirror != 0,
        );
        match action {
            ThreeWayAction::DeleteRemote => delete_remote_count += 1,
            ThreeWayAction::DeleteLocal => delete_local_count += 1,
            _ => {}
        }
        planned.push((rel, action));
    }

    if delete_remote_count >= 50 || delete_local_count >= 50 {
        tracing::warn!(
            task_id = task.id,
            task_name = %task.name,
            delete_remote_count,
            delete_local_count,
            remote_count = remote_map.len(),
            local_count = local_map.len(),
            base_count = base_map.len(),
            "reconcile planned bulk deletes"
        );
    }

    for (rel, action) in planned {
        if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(CoreError::Cancelled("reconcile cancelled by shutdown".into()));
        }
        let base = base_map.get(&rel);
        let local_meta = local_map.get(&rel);
        let remote_meta = remote_map.get(&rel);

        let item_res = if let Some(rx) = shutdown_rx.as_deref_mut() {
            tokio::select! {
                biased;
                _ = await_until_shutdown(rx) => {
                    return Err(CoreError::Cancelled("reconcile cancelled by shutdown".into()));
                }
                res = execute_three_way_action(ctx, &rel, local_meta, remote_meta, base, action) => res,
            }
        } else {
            execute_three_way_action(ctx, &rel, local_meta, remote_meta, base, action).await
        };

        if let Err(e) = item_res {
            if e.is_auth_expired() || matches!(e, CoreError::PermissionDenied(_)) {
                return Err(e);
            }
            tracing::warn!(
                task_id = task.id,
                rel_path = %rel,
                error = %e,
                "reconcile item failed; continuing"
            );
        }
    }
    Ok(())
}

async fn connect_task_transport_with(
    store: &Store,
    config: &SyncEngineConfig,
    bandwidth: &BandwidthControl,
    task: &Task,
    acc: &fnsync_proto::models::NasAccount,
    filter: &FilterEngine,
) -> CoreResult<(
    SyncClient,
    Arc<EventWsClient>,
    tokio::sync::mpsc::UnboundedReceiver<EventWsIncoming>,
)> {
    let session_id = if acc.si.is_empty() {
        Uuid::new_v4().to_string()
    } else {
        acc.si.clone()
    };
    let conn_id = fnsync_proto::event_ws::random_gensign_nonce().to_string();

    let store_use_tls = store
        .get_setting("use_tls")
        .ok()
        .flatten()
        .map(|v| v != "0")
        .unwrap_or(config.use_tls);
    let use_tls = if task.address.trim().ends_with(":5666") {
        false
    } else {
        store_use_tls
    };
    let danger_accept_invalid_certs = store
        .get_setting("danger_accept_invalid_certs")
        .ok()
        .flatten()
        .map(|v| v != "0")
        .unwrap_or(config.danger_accept_invalid_certs);

    let mut ev_cfg = EventWsConfig::new(&task.address, use_tls, &session_id, &conn_id);
    ev_cfg.danger_accept_invalid_certs = danger_accept_invalid_certs;
    ev_cfg.client_version = config.client_version.clone();

    tracing::info!(
        task_id = task.id,
        address = %task.address,
        use_tls,
        danger_accept_invalid_certs,
        nas_path = %task.nas_path,
        "connecting task EventWsClient"
    );
    let (event_ws, nas_rx) = EventWsClient::connect(ev_cfg).await?;
    let hs = event_ws.handshake().clone();
    tracing::info!(
        task_id = task.id,
        nas_id = %hs.nas_id,
        server_version = ?hs.server_version,
        is_protobuf = hs.is_protobuf,
        "EventWsClient handshake complete"
    );
    let ops_hash = compute_ops_hash_normalized(&task.nas_path);

    let watch_resp = event_ws
        .add_watch(CtlAddWatch {
            ops_hash,
            path: normalize_slashes(&task.nas_path),
            filter_rule: Some(filter.rule().to_proto(false)),
            uid: acc.uid,
            sync_direction: SyncDirection::from_sync_mode(task.mode) as i32,
            token: acc.token.clone(),
        })
        .await?;
    if let Some(err_variant) = watch_resp.resp {
        use fnsync_proto::pb::watch_resp::Resp;
        return Err(match err_variant {
            Resp::PemDenied(_) | Resp::NoAcl(_) => {
                CoreError::PermissionDenied("AddWatch permission denied".into())
            }
            Resp::NoAclSupport(_) => {
                CoreError::VersionMismatch("NAS volume lacks ACL support".into())
            }
            Resp::PathNotExists(_) => {
                CoreError::NotFound(format!("NAS watch root missing: {}", task.nas_path))
            }
            Resp::Error(msg) => {
                if msg.to_ascii_lowercase().contains("invalid uid or token") {
                    CoreError::AuthExpired(msg)
                } else {
                    CoreError::SyncHttp {
                        status: 0,
                        message: msg,
                    }
                }
            }
        });
    }
    tracing::info!(task_id = task.id, ops_hash, "CtlAddWatch succeeded");

    let shared_session = SharedSyncSession::new(
        event_ws.aead_ctx(),
        &acc.token,
        hs.server_settings,
        hs.server_version,
    );
    let sync_client = SyncClient::new(
        SyncClientConfig {
            address: task.address.clone(),
            tls: use_tls,
            danger_accept_invalid_certs,
            watch_root: normalize_slashes(&task.nas_path),
            conn_id,
            ops_hash,
            uid: acc.uid as u32,
            sync_mode: task.mode,
            session_id: Some(session_id),
            request_timeout: Duration::from_secs(60),
        },
        shared_session,
        bandwidth.clone(),
    )?;

    Ok((sync_client, Arc::new(event_ws), nas_rx))
}

async fn handle_local_batch(ctx: &TaskExecCtx, events: &[LocalFsEvent]) -> CoreResult<()> {
    tracing::info!(
        task_id = ctx.task.id,
        count = events.len(),
        "processing local fs event batch"
    );
    let pc_root = PathBuf::from(&ctx.task.pc_path);
    let mut deferred_err: Option<CoreError> = None;

    for ev in events {
        let rel = event_rel_path(ev).to_string();
        if let Err(e) = handle_local_event(ctx, &pc_root, ev.clone()).await {
            tracing::warn!(
                task_id = ctx.task.id,
                rel_path = %rel,
                error = %e,
                "local fs event failed; continuing"
            );
            if e.is_transient() || e.is_auth_expired() {
                deferred_err = Some(e);
            }
        }
    }

    if let Some(err) = deferred_err {
        return Err(err);
    }
    Ok(())
}

fn event_rel_path(ev: &LocalFsEvent) -> &str {
    match ev {
        LocalFsEvent::Create { rel_path, .. }
        | LocalFsEvent::Modify { rel_path }
        | LocalFsEvent::Remove { rel_path } => rel_path,
        LocalFsEvent::Rename { dst_rel_path, .. } => dst_rel_path,
    }
}

async fn handle_local_event(ctx: &TaskExecCtx, pc_root: &Path, ev: LocalFsEvent) -> CoreResult<()> {
    let task = &ctx.task;
    let client = &ctx.client;
    let store = &ctx.store;
    let dispatcher = &ctx.dispatcher;
    let status = &ctx.status;
    let cf_hook = &ctx.cf_hook;
    let echo = &ctx.echo;

    match ev {
        LocalFsEvent::Create { rel_path, is_dir }
            if matches!(task.mode, SyncMode::Bisynchronous | SyncMode::UploadOnly) =>
        {
            let full_path = pc_root.join(rel_path.replace('/', "\\"));
            if is_dir || is_dir_hint(&full_path) {
                ensure_remote_dir_chain(client, &rel_path).await?;
                if task.open_cloud != 0 && !cf_hook.is_isolated() {
                    echo.suppress(&rel_path);
                    if let Err(e) = cf_hook.mark_in_sync(&full_path).await {
                        tracing::warn!(task_id = task.id, rel_path = %rel_path, error = %e, "mark_in_sync after dir create non-fatal");
                    }
                }
                return Ok(());
            }
            if !full_path.is_file() {
                return Ok(());
            }
            let local_meta = read_local_meta(&full_path, cf_hook).await?;
            if local_meta.is_dehydrated_placeholder {
                return Ok(());
            }
            let base = store.get_base_version(&task.pc_path, &task.nas_path, &rel_path)?;
            execute_upload(ctx, &rel_path, &full_path, &local_meta, base.as_ref()).await?;
        }
        LocalFsEvent::Modify { rel_path }
            if matches!(task.mode, SyncMode::Bisynchronous | SyncMode::UploadOnly) =>
        {
            let full_path = pc_root.join(rel_path.replace('/', "\\"));
            if is_dir_hint(&full_path) {
                ensure_remote_dir_chain(client, &rel_path).await?;
                if task.open_cloud != 0 && !cf_hook.is_isolated() {
                    echo.suppress(&rel_path);
                    if let Err(e) = cf_hook.mark_in_sync(&full_path).await {
                        tracing::warn!(task_id = task.id, rel_path = %rel_path, error = %e, "mark_in_sync after dir modify non-fatal");
                    }
                }
                return Ok(());
            }
            if !full_path.is_file() {
                return Ok(());
            }
            let local_meta = read_local_meta(&full_path, cf_hook).await?;
            if local_meta.is_dehydrated_placeholder {
                if task.open_cloud != 0 && !cf_hook.is_isolated() {
                    if let Err(e) =
                        reconcile_placeholder_pin_state(cf_hook, echo, task.id, &rel_path, &full_path)
                            .await
                    {
                        tracing::warn!(task_id = task.id, rel_path = %rel_path, error = %e, "reconcile_placeholder_pin_state on modify non-fatal");
                    }
                }
                return Ok(());
            }
            let base = store.get_base_version(&task.pc_path, &task.nas_path, &rel_path)?;
            if let Some(ref b) = base {
                if b.local_size == Some(local_meta.size as i64)
                    && b.local_mtime == Some(local_meta.mtime_secs as i64)
                {
                    if task.open_cloud != 0 && !cf_hook.is_isolated() {
                        ensure_local_in_sync(cf_hook, echo, task.id, &rel_path, &full_path).await?;
                        if let Err(e) = reconcile_placeholder_pin_state(
                            cf_hook, echo, task.id, &rel_path, &full_path,
                        )
                        .await
                        {
                            tracing::warn!(task_id = task.id, rel_path = %rel_path, error = %e, "reconcile_placeholder_pin_state on unchanged modify non-fatal");
                        }
                    }
                    return Ok(());
                }
            }
            execute_upload(ctx, &rel_path, &full_path, &local_meta, base.as_ref()).await?;
        }
        LocalFsEvent::Remove { rel_path } => {
            if task.mode == SyncMode::Bisynchronous
                || (task.mode == SyncMode::UploadOnly && task.open_mirror != 0)
            {
                let Some((_pg, _perm)) =
                    dispatcher.dispatch_permit(task.id, &rel_path, false).await?
                else {
                    return Ok(());
                };
                let base = store.get_base_version(&task.pc_path, &task.nas_path, &rel_path)?;
                let size = base.as_ref().and_then(|b| b.local_size).unwrap_or(0) as u64;
                let ver = base.as_ref().map(|b| b.server_version);
                let remote_path = join_remote_path(&task.nas_path, &rel_path);
                let local_full = pc_root.join(rel_path.replace('/', "\\"));
                match delete_remote(client, &remote_path, size, ver).await {
                    Ok(_) => {
                        store.delete_base_version(&task.pc_path, &task.nas_path, &rel_path)?;
                        let _ = record_action_log(
                            store,
                            status,
                            ActionLogParams {
                                task,
                                action_code: ActionCode::Delete,
                                is_dir: 0,
                                rel_path: &rel_path,
                                local_path: &local_full,
                                err: None,
                            },
                        );
                    }
                    Err(e) => {
                        let _ = record_action_log(
                            store,
                            status,
                            ActionLogParams {
                                task,
                                action_code: ActionCode::Delete,
                                is_dir: 0,
                                rel_path: &rel_path,
                                local_path: &local_full,
                                err: Some(&e),
                            },
                        );
                        return Err(e);
                    }
                }
            }
        }
        LocalFsEvent::Rename {
            src_rel_path,
            dst_rel_path,
            ..
        } => {
            if matches!(task.mode, SyncMode::Bisynchronous | SyncMode::UploadOnly) {
                let Some((_pg, _perm)) =
                    dispatcher.dispatch_permit(task.id, &dst_rel_path, false).await?
                else {
                    return Ok(());
                };
                let base = store.get_base_version(&task.pc_path, &task.nas_path, &src_rel_path)?;
                let dst_full = pc_root.join(dst_rel_path.replace('/', "\\"));
                let src_full = pc_root.join(src_rel_path.replace('/', "\\"));
                let src_remote = join_remote_path(&task.nas_path, &src_rel_path);
                let dst_remote = join_remote_path(&task.nas_path, &dst_rel_path);
                rename_remote(
                    client,
                    &src_remote,
                    &dst_remote,
                    base.as_ref().map(|b| b.server_version),
                )
                .await?;
                store.rename_base_version_prefix(
                    &task.pc_path,
                    &task.nas_path,
                    &src_rel_path,
                    &dst_rel_path,
                    &src_full.to_string_lossy(),
                    &dst_full.to_string_lossy(),
                )?;
                let is_dir = i32::from(dst_full.is_dir());
                let _ = record_action_log(
                    store,
                    status,
                    ActionLogParams {
                        task,
                        action_code: ActionCode::Rename,
                        is_dir,
                        rel_path: &dst_rel_path,
                        local_path: &dst_full,
                        err: None,
                    },
                );
            }
        }
        _ => {}
    }
    Ok(())
}

async fn handle_nas_event_batch(
    ctx: &TaskExecCtx,
    filter: &FilterEngine,
    batch: MsgNasEvent,
) -> CoreResult<()> {
    let task = &ctx.task;
    if task.mode == SyncMode::UploadOnly {
        return Ok(());
    }
    let norm_root = normalize_slashes(&task.nas_path)
        .trim_end_matches('/')
        .to_string();
    let pc_root = PathBuf::from(&task.pc_path);
    let store = &ctx.store;
    let status = &ctx.status;
    let cf_hook = &ctx.cf_hook;
    let echo = &ctx.echo;

    for ev in batch.events {
        let Some(kind) = ev.event else {
            continue;
        };
        match kind {
            pb_file_event::Event::Create(c) => {
                let Some(rel) = strip_watch_root(&norm_root, &c.path) else {
                    continue;
                };
                if filter
                    .evaluate(&rel, c.is_dir, c.file_size, false)
                    .is_ignored()
                {
                    continue;
                }
                let local_path = pc_root.join(rel.replace('/', "\\"));
                if c.is_dir {
                    echo.suppress(&rel);
                    tokio::fs::create_dir_all(&local_path).await?;
                    if task.open_cloud != 0 && !cf_hook.is_isolated() {
                        let node_id = ensure_node_uuid(store, task.id, &rel, NodeType::Dir)?;
                        let _ = cf_hook
                            .create_placeholder(PlaceholderCreateRequest {
                                task_id: task.id,
                                sync_root: pc_root.clone(),
                                rel_path: rel,
                                local_path,
                                node_id,
                                node_type: NodeType::Dir,
                                file_size: 0,
                                created_at_secs: c.fmtime.unwrap_or(0),
                                modified_at_secs: c.fmtime.unwrap_or(0),
                                mark_in_sync: true,
                            })
                            .await?;
                    }
                } else if task.open_cloud != 0 && !cf_hook.is_isolated() {
                    echo.suppress(&rel);
                    let node_id = ensure_node_uuid(store, task.id, &rel, NodeType::File)?;
                    let _ = cf_hook
                        .create_placeholder(PlaceholderCreateRequest {
                            task_id: task.id,
                            sync_root: pc_root.clone(),
                            rel_path: rel.clone(),
                            local_path: local_path.clone(),
                            node_id,
                            node_type: NodeType::File,
                            file_size: c.file_size.unwrap_or(0),
                            created_at_secs: c.fmtime.unwrap_or(0),
                            modified_at_secs: c.fmtime.unwrap_or(0),
                            mark_in_sync: true,
                        })
                        .await?;
                    if let Err(e) =
                        reconcile_placeholder_pin_state(cf_hook, echo, task.id, &rel, &local_path)
                            .await
                    {
                        tracing::warn!(task_id = task.id, rel_path = %rel, error = %e, "reconcile_placeholder_pin_state after NAS create non-fatal");
                    }
                } else {
                    let rem = RemoteEntryMeta {
                        is_dir: false,
                        size: c.file_size.unwrap_or(0),
                        mtime_secs: c.fmtime.unwrap_or(0),
                        version: None,
                        deleted: false,
                    };
                    execute_download(ctx, &rel, &local_path, &rem).await?;
                }
            }
            pb_file_event::Event::Modify(m) => {
                let Some(rel) = strip_watch_root(&norm_root, &m.path) else {
                    continue;
                };
                if filter
                    .evaluate(&rel, false, m.file_size, false)
                    .is_ignored()
                {
                    continue;
                }
                let local_path = pc_root.join(rel.replace('/', "\\"));
                if task.open_cloud != 0 && !cf_hook.is_isolated() {
                    if let Some(ph) = cf_hook.get_placeholder_state(&local_path).await? {
                        if ph.is_placeholder && !ph.hydrated && ph.pin_state != CfPinState::Pinned {
                            let node_id = ensure_node_uuid(store, task.id, &rel, NodeType::File)?;
                            echo.suppress(&rel);
                            cf_hook
                                .update_placeholder(PlaceholderUpdateRequest {
                                    task_id: task.id,
                                    local_path: local_path.clone(),
                                    node_id,
                                    file_size: m.file_size.unwrap_or(0),
                                    created_at_secs: m.fmtime.unwrap_or(0),
                                    modified_at_secs: m.fmtime.unwrap_or(0),
                                    mark_in_sync: true,
                                    dehydrate: false,
                                })
                                .await?;
                            let server_version =
                                m.fmtime.filter(|&t| t > 0).map(|t| t as i64).unwrap_or(1);
                            store.upsert_base_version(&BaseVersionRecord {
                                local_root: task.pc_path.clone(),
                                remote_root: task.nas_path.clone(),
                                local_path: local_path.to_string_lossy().into_owned(),
                                remote_path: rel.clone(),
                                server_version,
                                content_version: 1,
                                local_size: m.file_size.map(|s| s as i64),
                                local_mtime: m.fmtime.map(|t| t as i64),
                                updated_at: now_secs(),
                            })?;
                            continue;
                        }
                    }
                }
                let rem = RemoteEntryMeta {
                    is_dir: false,
                    size: m.file_size.unwrap_or(0),
                    mtime_secs: m.fmtime.unwrap_or(0),
                    version: None,
                    deleted: false,
                };
                execute_download(ctx, &rel, &local_path, &rem).await?;
            }
            pb_file_event::Event::Remove(r) => {
                let allow_local_delete = task.mode == SyncMode::Bisynchronous
                    || (task.mode == SyncMode::DownloadOnly && task.open_mirror != 0);
                if !allow_local_delete {
                    continue;
                }
                let Some(rel) = strip_watch_root(&norm_root, &r.path) else {
                    continue;
                };
                let local_path = pc_root.join(rel.replace('/', "\\"));
                let is_dir = i32::from(local_path.is_dir());
                echo.suppress(&rel);
                if local_path.is_dir() {
                    let _ = tokio::fs::remove_dir_all(&local_path).await;
                } else if local_path.exists() {
                    let _ = tokio::fs::remove_file(&local_path).await;
                }
                store.delete_base_version(&task.pc_path, &task.nas_path, &rel)?;
                let _ = record_action_log(
                    store,
                    status,
                    ActionLogParams {
                        task,
                        action_code: ActionCode::Delete,
                        is_dir,
                        rel_path: &rel,
                        local_path: &local_path,
                        err: None,
                    },
                );
            }
            pb_file_event::Event::Rename(rn) => {
                let (Some(src_rel), Some(dst_rel)) = (
                    strip_watch_root(&norm_root, &rn.src_path),
                    strip_watch_root(&norm_root, &rn.dst_path),
                ) else {
                    continue;
                };
                let src_local = pc_root.join(src_rel.replace('/', "\\"));
                let dst_local = pc_root.join(dst_rel.replace('/', "\\"));
                if src_local.exists() {
                    echo.suppress(&src_rel);
                    echo.suppress(&dst_rel);
                    if let Some(p) = dst_local.parent() {
                        let _ = tokio::fs::create_dir_all(p).await;
                    }
                    let _ = tokio::fs::rename(&src_local, &dst_local).await;
                    store.rename_base_version_prefix(
                        &task.pc_path,
                        &task.nas_path,
                        &src_rel,
                        &dst_rel,
                        &src_local.to_string_lossy(),
                        &dst_local.to_string_lossy(),
                    )?;
                    let is_dir = i32::from(dst_local.is_dir());
                    let _ = record_action_log(
                        store,
                        status,
                        ActionLogParams {
                            task,
                            action_code: ActionCode::Rename,
                            is_dir,
                            rel_path: &dst_rel,
                            local_path: &dst_local,
                            err: None,
                        },
                    );
                }
            }
        }
    }
    Ok(())
}

async fn ensure_local_in_sync(
    cf_hook: &Arc<dyn CloudFilesHook>,
    echo: &EchoSuppressor,
    task_id: i64,
    rel_path: &str,
    local_path: &Path,
) -> CoreResult<()> {
    let needs_in_sync = match cf_hook.get_placeholder_state(local_path).await? {
        Some(state) => state.in_sync_state != CfInSyncState::InSync,
        None => true,
    };
    if needs_in_sync {
        echo.suppress(rel_path);
        if let Err(e) = cf_hook.mark_in_sync(local_path).await {
            tracing::warn!(
                task_id,
                rel_path = %rel_path,
                error = %e,
                "mark_in_sync non-fatal"
            );
        }
    }
    Ok(())
}

fn collect_files_under(path: &Path) -> Vec<PathBuf> {
    if path.is_file() {
        return vec![path.to_path_buf()];
    }
    if !path.is_dir() {
        return Vec::new();
    }
    let mut files = Vec::new();
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(p);
            } else {
                files.push(p);
            }
        }
    }
    files
}

fn spawn_menu_hydrate_task(cf_hook: Arc<dyn CloudFilesHook>, task_id: i64, target_path: PathBuf) {
    tokio::spawn(async move {
        let is_dir = target_path.is_dir();
        let files = tokio::task::spawn_blocking({
            let tp = target_path.clone();
            move || collect_files_under(&tp)
        })
        .await
        .unwrap_or_default();

        let sem = Arc::new(tokio::sync::Semaphore::new(4));
        let mut set = tokio::task::JoinSet::new();
        for file_path in files {
            let permit = match Arc::clone(&sem).acquire_owned().await {
                Ok(p) => p,
                Err(_) => break,
            };
            let hook = Arc::clone(&cf_hook);
            set.spawn(async move {
                let _permit = permit;
                if let Ok(Some(ph)) = hook.get_placeholder_state(&file_path).await {
                    if ph.is_placeholder && !ph.hydrated {
                        if let Err(e) = hook.hydrate_placeholder(&file_path).await {
                            tracing::warn!(
                                task_id,
                                path = %file_path.display(),
                                error = %e,
                                "background menu hydrate failed"
                            );
                        }
                    }
                }
            });
        }
        while set.join_next().await.is_some() {}
        let _ = cf_hook.notify_shell_update(&target_path, is_dir).await;
    });
}

fn spawn_menu_dehydrate_dir_task(
    cf_hook: Arc<dyn CloudFilesHook>,
    echo: Option<EchoSuppressor>,
    task: Task,
    target_path: PathBuf,
) {
    tokio::spawn(async move {
        let files = tokio::task::spawn_blocking({
            let tp = target_path.clone();
            move || collect_files_under(&tp)
        })
        .await
        .unwrap_or_default();

        for file_path in files {
            if let Some(ref e) = echo {
                if let Ok(rel) = to_task_rel_path(&task, &file_path) {
                    e.suppress(&rel);
                }
            }
            if let Ok(Some(ph)) = cf_hook.get_placeholder_state(&file_path).await {
                if ph.is_placeholder && ph.hydrated {
                    if let Err(e) = cf_hook.dehydrate_placeholder(&file_path).await {
                        tracing::warn!(
                            task_id = task.id,
                            path = %file_path.display(),
                            error = %e,
                            "background menu dehydrate failed"
                        );
                    }
                }
            }
        }
        let _ = cf_hook.notify_shell_update(&target_path, true).await;
    });
}

async fn reconcile_placeholder_pin_state(
    cf_hook: &Arc<dyn CloudFilesHook>,
    echo: &EchoSuppressor,
    task_id: i64,
    rel_path: &str,
    local_path: &Path,
) -> CoreResult<()> {
    if cf_hook.is_isolated()
        || std::fs::symlink_metadata(local_path).is_err_and(|_| true)
        || std::fs::symlink_metadata(local_path).is_ok_and(|m| m.is_dir())
    {
        return Ok(());
    }
    let Some(ph) = cf_hook.get_placeholder_state(local_path).await? else {
        return Ok(());
    };
    if !ph.is_placeholder {
        return Ok(());
    }
    match (ph.pin_state, ph.hydrated) {
        (CfPinState::Pinned, false) => {
            tracing::debug!(task_id, rel_path = %rel_path, "hydrating pinned dehydrated placeholder");
            cf_hook.hydrate_placeholder(local_path).await?;
        }
        (CfPinState::Unpinned, true) => {
            tracing::debug!(task_id, rel_path = %rel_path, "dehydrating unpinned hydrated placeholder");
            echo.suppress(rel_path);
            cf_hook
                .set_pin_state(local_path, CfPinAction::Unspecified, false)
                .await?;
            cf_hook.dehydrate_placeholder(local_path).await?;
        }
        (CfPinState::Unpinned, false) => {
            echo.suppress(rel_path);
            cf_hook
                .set_pin_state(local_path, CfPinAction::Unspecified, false)
                .await?;
        }
        _ => {}
    }
    Ok(())
}

async fn execute_three_way_action(
    ctx: &TaskExecCtx,
    rel_path: &str,
    local_meta: Option<&LocalEntryMeta>,
    remote_meta: Option<&RemoteEntryMeta>,
    base: Option<&BaseVersionRecord>,
    action: ThreeWayAction,
) -> CoreResult<()> {
    let task = &ctx.task;
    let store = &ctx.store;
    let status = &ctx.status;
    let cf_hook = &ctx.cf_hook;
    let client = &ctx.client;
    let echo = &ctx.echo;
    let pc_root = PathBuf::from(&task.pc_path);
    let local_path = pc_root.join(rel_path.replace('/', "\\"));

    match action {
        ThreeWayAction::Noop => {
            if task.open_cloud != 0 && !cf_hook.is_isolated() && local_meta.is_some() {
                ensure_local_in_sync(cf_hook, echo, task.id, rel_path, &local_path).await?;
                if local_meta.is_some_and(|m| !m.is_dir) {
                    if let Err(e) = reconcile_placeholder_pin_state(
                        cf_hook, echo, task.id, rel_path, &local_path,
                    )
                    .await
                    {
                        tracing::warn!(
                            task_id = task.id,
                            rel_path = %rel_path,
                            error = %e,
                            "reconcile_placeholder_pin_state non-fatal"
                        );
                    }
                }
            }
            if base.is_none() {
                if let (Some(lm), Some(rm)) = (local_meta, remote_meta) {
                    if !lm.is_dir && !rm.is_dir && lm.size == rm.size {
                        let server_version = rm.version.unwrap_or(if rm.mtime_secs > 0 {
                            rm.mtime_secs as i64
                        } else {
                            1
                        });
                        let bv = BaseVersionRecord {
                            local_root: task.pc_path.clone(),
                            remote_root: task.nas_path.clone(),
                            local_path: local_path.to_string_lossy().into_owned(),
                            remote_path: rel_path.to_string(),
                            server_version,
                            content_version: 1,
                            local_size: Some(lm.size as i64),
                            local_mtime: Some(lm.mtime_secs as i64),
                            updated_at: now_secs(),
                        };
                        store.upsert_base_version(&bv)?;
                    }
                }
            }
            Ok(())
        }
        ThreeWayAction::EnsureDir => {
            if local_meta.is_none() {
                echo.suppress(rel_path);
                tokio::fs::create_dir_all(&local_path).await?;
                if task.open_cloud != 0 && !cf_hook.is_isolated() {
                    let node_id = ensure_node_uuid(store, task.id, rel_path, NodeType::Dir)?;
                    let _ = cf_hook
                        .create_placeholder(PlaceholderCreateRequest {
                            task_id: task.id,
                            sync_root: pc_root,
                            rel_path: rel_path.to_string(),
                            local_path,
                            node_id,
                            node_type: NodeType::Dir,
                            file_size: 0,
                            created_at_secs: remote_meta.map(|r| r.mtime_secs).unwrap_or(0),
                            modified_at_secs: remote_meta.map(|r| r.mtime_secs).unwrap_or(0),
                            mark_in_sync: true,
                        })
                        .await?;
                }
            } else if task.open_cloud != 0 && !cf_hook.is_isolated() {
                ensure_local_in_sync(cf_hook, echo, task.id, rel_path, &local_path).await?;
            }
            if remote_meta.is_none() && task.mode != SyncMode::DownloadOnly {
                ensure_remote_dir_chain(client, rel_path).await?;
            }
            Ok(())
        }
        ThreeWayAction::Upload => {
            if let Some(lm) = local_meta {
                execute_upload(ctx, rel_path, &local_path, lm, base).await?;
            }
            Ok(())
        }
        ThreeWayAction::Download => {
            if let Some(rm) = remote_meta {
                let mut updated_placeholder_only = false;
                if task.open_cloud != 0 && !cf_hook.is_isolated() {
                    if local_meta.is_none() {
                        echo.suppress(rel_path);
                        let node_id = ensure_node_uuid(store, task.id, rel_path, NodeType::File)?;
                        let _ = cf_hook
                            .create_placeholder(PlaceholderCreateRequest {
                                task_id: task.id,
                                sync_root: pc_root,
                                rel_path: rel_path.to_string(),
                                local_path: local_path.clone(),
                                node_id,
                                node_type: NodeType::File,
                                file_size: rm.size,
                                created_at_secs: rm.mtime_secs,
                                modified_at_secs: rm.mtime_secs,
                                mark_in_sync: true,
                            })
                            .await?;
                        if let Err(e) = reconcile_placeholder_pin_state(
                            cf_hook, echo, task.id, rel_path, &local_path,
                        )
                        .await
                        {
                            tracing::warn!(
                                task_id = task.id,
                                rel_path = %rel_path,
                                error = %e,
                                "reconcile_placeholder_pin_state after placeholder download non-fatal"
                            );
                        }
                        updated_placeholder_only = true;
                    } else if local_meta.is_some_and(|lm| lm.is_dehydrated_placeholder) {
                        if let Some(ph) = cf_hook.get_placeholder_state(&local_path).await? {
                            if ph.is_placeholder
                                && !ph.hydrated
                                && ph.pin_state != CfPinState::Pinned
                            {
                                let node_id =
                                    ensure_node_uuid(store, task.id, rel_path, NodeType::File)?;
                                echo.suppress(rel_path);
                                cf_hook
                                    .update_placeholder(PlaceholderUpdateRequest {
                                        task_id: task.id,
                                        local_path: local_path.clone(),
                                        node_id,
                                        file_size: rm.size,
                                        created_at_secs: rm.mtime_secs,
                                        modified_at_secs: rm.mtime_secs,
                                        mark_in_sync: true,
                                        dehydrate: false,
                                    })
                                    .await?;
                                updated_placeholder_only = true;
                            }
                        }
                    }
                }
                if updated_placeholder_only {
                    let server_version = rm.version.unwrap_or(if rm.mtime_secs > 0 {
                        rm.mtime_secs as i64
                    } else {
                        1
                    });
                    store.upsert_base_version(&BaseVersionRecord {
                        local_root: task.pc_path.clone(),
                        remote_root: task.nas_path.clone(),
                        local_path: local_path.to_string_lossy().into_owned(),
                        remote_path: rel_path.to_string(),
                        server_version,
                        content_version: base.map(|b| b.content_version).unwrap_or(1),
                        local_size: Some(rm.size as i64),
                        local_mtime: Some(rm.mtime_secs as i64),
                        updated_at: now_secs(),
                    })?;
                } else {
                    execute_download(ctx, rel_path, &local_path, rm).await?;
                }
            }
            Ok(())
        }
        ThreeWayAction::DeleteLocal => {
            echo.suppress(rel_path);
            let is_dir = i32::from(local_path.is_dir() || local_meta.is_some_and(|m| m.is_dir));
            if local_path.is_dir() {
                let _ = tokio::fs::remove_dir_all(&local_path).await;
            } else if local_path.exists() {
                let _ = tokio::fs::remove_file(&local_path).await;
            }
            store.delete_base_version(&task.pc_path, &task.nas_path, rel_path)?;
            record_action_log(
                store,
                status,
                ActionLogParams {
                    task,
                    action_code: ActionCode::Delete,
                    is_dir,
                    rel_path,
                    local_path: &local_path,
                    err: None,
                },
            )?;
            Ok(())
        }
        ThreeWayAction::DeleteRemote => {
            let sz = base.and_then(|b| b.local_size).unwrap_or(0) as u64;
            let bv = base.map(|b| b.server_version);
            let remote_path = join_remote_path(&task.nas_path, rel_path);
            let is_dir = i32::from(remote_meta.is_some_and(|m| m.is_dir));
            match delete_remote(client, &remote_path, sz, bv).await {
                Ok(_) => {
                    store.delete_base_version(&task.pc_path, &task.nas_path, rel_path)?;
                    record_action_log(
                        store,
                        status,
                        ActionLogParams {
                            task,
                            action_code: ActionCode::Delete,
                            is_dir,
                            rel_path,
                            local_path: &local_path,
                            err: None,
                        },
                    )?;
                    Ok(())
                }
                Err(e) => {
                    let _ = record_action_log(
                        store,
                        status,
                        ActionLogParams {
                            task,
                            action_code: ActionCode::Delete,
                            is_dir,
                            rel_path,
                            local_path: &local_path,
                            err: Some(&e),
                        },
                    );
                    Err(e)
                }
            }
        }
        ThreeWayAction::ConflictKeepBoth => {
            let sync_prefer = store.get_sync_prefer().unwrap_or(SyncPrefer::Remote);
            if sync_prefer == SyncPrefer::Local {
                if let Some(lm) = local_meta {
                    execute_upload(ctx, rel_path, &local_path, lm, None).await?;
                    return Ok(());
                }
            }
            let conflict_rel = build_conflict_path(rel_path, "local", now_secs().max(0) as u64);
            let conflict_local = pc_root.join(conflict_rel.replace('/', "\\"));
            echo.suppress(rel_path);
            echo.suppress(&conflict_rel);
            if local_path.exists() && tokio::fs::rename(&local_path, &conflict_local).await.is_ok()
            {
                let is_dir = i32::from(conflict_local.is_dir());
                let _ = record_action_log(
                    store,
                    status,
                    ActionLogParams {
                        task,
                        action_code: ActionCode::Rename,
                        is_dir,
                        rel_path: &conflict_rel,
                        local_path: &conflict_local,
                        err: None,
                    },
                );
            }
            if let Some(rm) = remote_meta {
                execute_download(ctx, rel_path, &local_path, rm).await?;
            }
            Ok(())
        }
    }
}

async fn resolve_upload_conflict_keep_both(
    ctx: &TaskExecCtx,
    rel_path: &str,
    local_path: &Path,
    local_meta: &LocalEntryMeta,
    meta: &TransferProgressMeta,
    remote_meta: RemoteEntryMeta,
    conflict_err: CoreError,
) -> CoreResult<()> {
    let task = &ctx.task;
    let store = &ctx.store;
    let status = &ctx.status;
    let echo = &ctx.echo;

    let conflict_rel = build_conflict_path(rel_path, "local", now_secs().max(0) as u64);
    let conflict_local = PathBuf::from(&task.pc_path).join(conflict_rel.replace('/', "\\"));
    echo.suppress(rel_path);
    echo.suppress(&conflict_rel);

    if let Err(rename_err) = tokio::fs::rename(local_path, &conflict_local).await {
        tracing::warn!(
            task_id = task.id,
            rel_path = %rel_path,
            conflict_rel = %conflict_rel,
            error = %rename_err,
            "conflict rename failed before remote download"
        );
        upsert_extended_transfer(
            status,
            meta,
            local_meta.size,
            None,
            0,
            conflict_err.to_sync_error_code(),
        )
        .await;
        status.complete_item(task.id, local_meta.size, false).await;
        let _ = record_action_log(
            store,
            status,
            ActionLogParams {
                task,
                action_code: ActionCode::Upload,
                is_dir: 0,
                rel_path,
                local_path,
                err: Some(&conflict_err),
            },
        );
        return Err(CoreError::Io(rename_err));
    }

    let is_dir = i32::from(conflict_local.is_dir());
    let _ = record_action_log(
        store,
        status,
        ActionLogParams {
            task,
            action_code: ActionCode::Rename,
            is_dir,
            rel_path: &conflict_rel,
            local_path: &conflict_local,
            err: None,
        },
    );
    upsert_extended_transfer(status, meta, local_meta.size, Some(1.0), 1, 0).await;
    status.complete_item(task.id, local_meta.size, true).await;

    execute_download(ctx, rel_path, local_path, &remote_meta).await
}

async fn execute_upload(
    ctx: &TaskExecCtx,
    rel_path: &str,
    local_path: &Path,
    local_meta: &LocalEntryMeta,
    base: Option<&BaseVersionRecord>,
) -> CoreResult<()> {
    let task = &ctx.task;
    let store = &ctx.store;
    let dispatcher = &ctx.dispatcher;
    let status = &ctx.status;
    let cf_hook = &ctx.cf_hook;
    let client = &ctx.client;
    let echo = &ctx.echo;

    let Some((pg, perm)) = dispatcher.dispatch_permit(task.id, rel_path, false).await? else {
        return Ok(());
    };
    let file_name = local_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| rel_path.to_string());
    let created_at = now_millis();
    let update_cf_progress = task.open_cloud != 0 && !cf_hook.is_isolated();
    let meta = TransferProgressMeta {
        ext_key: format!("upload:{}:{rel_path}", task.id),
        name: file_name,
        rel_path: rel_path.to_string(),
        action_code: ActionCode::Upload,
        expected_size: local_meta.size,
        created_at,
        local_path: local_path.to_path_buf(),
        update_cf_progress,
    };

    status.increment_processing(task.id, local_meta.size).await;
    upsert_extended_transfer(status, &meta, local_meta.size, Some(0.0), 2, 0).await;

    let (progress_cb, progress_guard) =
        make_throttled_progress_cb(status.clone(), Arc::clone(cf_hook), meta.clone());

    let remote_path = join_remote_path(&task.nas_path, rel_path);
    let mut outcome = upload_file_with_progress(
        client,
        local_path,
        &remote_path,
        UploadOptions {
            sync_base_version: base.map(|b| b.server_version),
            path_generation: 0,
            content_version: base.map(|b| b.content_version),
            use_rsync: base.is_some(),
        },
        Some(progress_cb),
    )
    .await;
    progress_guard.finish().await;

    let should_retry_local_overwrite = base.is_some()
        && task.mode == SyncMode::Bisynchronous
        && store.get_sync_prefer().unwrap_or(SyncPrefer::Remote) == SyncPrefer::Local
        && match &outcome {
            Ok(UploadOutcome::Conflict { .. }) => true,
            Err(CoreError::SyncHttp { status: 406, message }) => {
                !message.contains("checksum_eq=true")
            }
            _ => false,
        };
    if should_retry_local_overwrite {
        let (retry_cb, retry_guard) =
            make_throttled_progress_cb(status.clone(), Arc::clone(cf_hook), meta.clone());
        outcome = upload_file_with_progress(
            client,
            local_path,
            &remote_path,
            UploadOptions {
                sync_base_version: None,
                path_generation: 0,
                content_version: None,
                use_rsync: false,
            },
            Some(retry_cb),
        )
        .await;
        retry_guard.finish().await;
    }

    if update_cf_progress {
        let _ = cf_hook.update_transfer_progress(local_path, 0, 0).await;
    }

    match outcome {
        Ok(UploadOutcome::Uploaded {
            server_version,
            content_version,
            ..
        }) => {
            status.clear_locked_file(task.id, rel_path).await;
            let ver = server_version
                .unwrap_or_else(|| base.map(|b| b.server_version + 1).unwrap_or(1));
            let cv = content_version
                .unwrap_or_else(|| base.map(|b| b.content_version + 1).unwrap_or(1));
            let bv = BaseVersionRecord {
                local_root: task.pc_path.clone(),
                remote_root: task.nas_path.clone(),
                local_path: local_path.to_string_lossy().into_owned(),
                remote_path: rel_path.to_string(),
                server_version: ver,
                content_version: cv,
                local_size: Some(local_meta.size as i64),
                local_mtime: Some(local_meta.mtime_secs as i64),
                updated_at: now_secs(),
            };
            store.atomic_commit_file_sync(None, Some(&bv), None, None)?;
            record_action_log(
                store,
                status,
                ActionLogParams {
                    task,
                    action_code: ActionCode::Upload,
                    is_dir: 0,
                    rel_path,
                    local_path,
                    err: None,
                },
            )?;
            if update_cf_progress {
                echo.suppress(rel_path);
                if let Err(e) = cf_hook.mark_in_sync(local_path).await {
                    tracing::warn!(task_id = task.id, error = %e, "mark_in_sync after upload non-fatal");
                }
            }
            upsert_extended_transfer(status, &meta, local_meta.size, Some(1.0), 1, 0).await;
            status.complete_item(task.id, local_meta.size, true).await;
            Ok(())
        }
        Ok(UploadOutcome::NoChange {
            server_version,
            content_version,
        }) => {
            status.clear_locked_file(task.id, rel_path).await;
            if let Some(ver) = server_version.or_else(|| base.map(|b| b.server_version)) {
                let bv = BaseVersionRecord {
                    local_root: task.pc_path.clone(),
                    remote_root: task.nas_path.clone(),
                    local_path: local_path.to_string_lossy().into_owned(),
                    remote_path: rel_path.to_string(),
                    server_version: ver,
                    content_version: content_version
                        .unwrap_or_else(|| base.map(|b| b.content_version).unwrap_or(1)),
                    local_size: Some(local_meta.size as i64),
                    local_mtime: Some(local_meta.mtime_secs as i64),
                    updated_at: now_secs(),
                };
                store.upsert_base_version(&bv)?;
            }
            if update_cf_progress {
                echo.suppress(rel_path);
                if let Err(e) = cf_hook.mark_in_sync(local_path).await {
                    tracing::warn!(task_id = task.id, error = %e, "mark_in_sync after upload non-fatal");
                }
            }
            upsert_extended_transfer(status, &meta, local_meta.size, Some(1.0), 1, 0).await;
            status.complete_item(task.id, local_meta.size, true).await;
            Ok(())
        }
        Ok(UploadOutcome::Conflict { reason }) => {
            // Release the upload dispatch permit before delegating to execute_download for the same path.
            drop(pg);
            drop(perm);
            resolve_upload_conflict_keep_both(
                ctx,
                rel_path,
                local_path,
                local_meta,
                &meta,
                RemoteEntryMeta {
                    is_dir: false,
                    size: 0,
                    mtime_secs: 0,
                    version: None,
                    deleted: false,
                },
                CoreError::Conflict {
                    path: rel_path.to_string(),
                    reason,
                },
            )
            .await
        }
        Err(CoreError::SyncHttp { status: 406, message })
            if message.contains("checksum_eq=true") =>
        {
            let ver = parse_kv_i64(&message, "server_version")
                .or_else(|| base.map(|b| b.server_version))
                .unwrap_or(1);
            let cv = parse_kv_i64(&message, "server_content_version")
                .or_else(|| parse_kv_i64(&message, "content_version"))
                .unwrap_or_else(|| base.map(|b| b.content_version).unwrap_or(1));
            let bv = BaseVersionRecord {
                local_root: task.pc_path.clone(),
                remote_root: task.nas_path.clone(),
                local_path: local_path.to_string_lossy().into_owned(),
                remote_path: rel_path.to_string(),
                server_version: ver,
                content_version: cv,
                local_size: Some(local_meta.size as i64),
                local_mtime: Some(local_meta.mtime_secs as i64),
                updated_at: now_secs(),
            };
            store.upsert_base_version(&bv)?;
            if update_cf_progress {
                echo.suppress(rel_path);
                if let Err(e) = cf_hook.mark_in_sync(local_path).await {
                    tracing::warn!(task_id = task.id, error = %e, "mark_in_sync after 406 checksum_eq=true non-fatal");
                }
            }
            upsert_extended_transfer(status, &meta, local_meta.size, Some(1.0), 1, 0).await;
            status.complete_item(task.id, local_meta.size, true).await;
            Ok(())
        }
        Err(CoreError::SyncHttp { status: 406, message })
            if task.mode == SyncMode::Bisynchronous && !message.contains("checksum_eq=true") =>
        {
            let server_file_size = parse_kv_i64(&message, "server_file_size")
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(0);
            let server_mtime = parse_kv_i64(&message, "server_version")
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(0);
            // Release the upload dispatch permit before delegating to execute_download for the same path.
            drop(pg);
            drop(perm);
            resolve_upload_conflict_keep_both(
                ctx,
                rel_path,
                local_path,
                local_meta,
                &meta,
                RemoteEntryMeta {
                    is_dir: false,
                    size: server_file_size,
                    mtime_secs: server_mtime,
                    version: None,
                    deleted: false,
                },
                CoreError::SyncHttp {
                    status: 406,
                    message,
                },
            )
            .await
        }
        Err(e) => {
            if is_file_locked_error(&e) {
                status.mark_locked_file(task.id, rel_path, false).await;
            }
            upsert_extended_transfer(
                status,
                &meta,
                local_meta.size,
                None,
                0,
                e.to_sync_error_code(),
            )
            .await;
            status.complete_item(task.id, local_meta.size, false).await;
            let _ = record_action_log(
                store,
                status,
                ActionLogParams {
                    task,
                    action_code: ActionCode::Upload,
                    is_dir: 0,
                    rel_path,
                    local_path,
                    err: Some(&e),
                },
            );
            Err(e)
        }
    }
}

async fn execute_download(
    ctx: &TaskExecCtx,
    rel_path: &str,
    local_path: &Path,
    remote_meta: &RemoteEntryMeta,
) -> CoreResult<()> {
    let task = &ctx.task;
    let store = &ctx.store;
    let dispatcher = &ctx.dispatcher;
    let status = &ctx.status;
    let cf_hook = &ctx.cf_hook;
    let client = &ctx.client;
    let echo = &ctx.echo;

    let Some((_pg, _perm)) = dispatcher.dispatch_permit(task.id, rel_path, false).await? else {
        return Ok(());
    };
    let file_name = local_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| rel_path.to_string());
    let created_at = now_millis();
    let update_cf_progress = task.open_cloud != 0 && !cf_hook.is_isolated();
    let meta = TransferProgressMeta {
        ext_key: format!("download:{}:{rel_path}", task.id),
        name: file_name,
        rel_path: rel_path.to_string(),
        action_code: ActionCode::Download,
        expected_size: remote_meta.size,
        created_at,
        local_path: local_path.to_path_buf(),
        update_cf_progress,
    };

    echo.suppress(rel_path);
    status.increment_processing(task.id, remote_meta.size).await;
    upsert_extended_transfer(status, &meta, remote_meta.size, Some(0.0), 2, 0).await;

    let (progress_cb, progress_guard) =
        make_throttled_progress_cb(status.clone(), Arc::clone(cf_hook), meta.clone());

    let remote_path = join_remote_path(&task.nas_path, rel_path);
    let is_dehydrated = crate::transfer::is_dehydrated_cloud_file(local_path)
        || cf_hook
            .get_placeholder_state(local_path)
            .await
            .ok()
            .flatten()
            .is_some_and(|ph| ph.is_placeholder && !ph.hydrated);
    let res = download_to_file(
        client,
        &remote_path,
        local_path,
        DownloadOptions {
            expected_size: Some(remote_meta.size),
            base_version: remote_meta.version,
            use_rsync_if_local_exists: local_path.exists() && !is_dehydrated,
            resume_partial: true,
        },
        Some(&*progress_cb),
    )
    .await;
    progress_guard.finish().await;

    if update_cf_progress {
        let _ = cf_hook.update_transfer_progress(local_path, 0, 0).await;
    }

    match res {
        Ok(outcome) => {
            status.clear_locked_file(task.id, rel_path).await;
            let bv = BaseVersionRecord {
                local_root: task.pc_path.clone(),
                remote_root: task.nas_path.clone(),
                local_path: local_path.to_string_lossy().into_owned(),
                remote_path: rel_path.to_string(),
                server_version: outcome.server_version.unwrap_or(1),
                content_version: outcome.content_version.unwrap_or(1),
                local_size: Some(outcome.bytes_written as i64),
                local_mtime: outcome.fmtime_secs.map(|v| v as i64),
                updated_at: now_secs(),
            };
            store.atomic_commit_file_sync(None, Some(&bv), None, None)?;
            record_action_log(
                store,
                status,
                ActionLogParams {
                    task,
                    action_code: ActionCode::Download,
                    is_dir: 0,
                    rel_path,
                    local_path,
                    err: None,
                },
            )?;
            if update_cf_progress {
                echo.suppress(rel_path);
                if let Err(e) = cf_hook.mark_in_sync(local_path).await {
                    tracing::warn!(task_id = task.id, error = %e, "mark_in_sync after download non-fatal");
                }
            }
            upsert_extended_transfer(status, &meta, outcome.bytes_written, Some(1.0), 1, 0).await;
            status.complete_item(task.id, remote_meta.size, true).await;
            Ok(())
        }
        Err(e) => {
            if is_file_locked_error(&e) {
                status.mark_locked_file(task.id, rel_path, false).await;
            }
            upsert_extended_transfer(
                status,
                &meta,
                remote_meta.size,
                None,
                0,
                e.to_sync_error_code(),
            )
            .await;
            status.complete_item(task.id, remote_meta.size, false).await;
            let _ = record_action_log(
                store,
                status,
                ActionLogParams {
                    task,
                    action_code: ActionCode::Download,
                    is_dir: 0,
                    rel_path,
                    local_path,
                    err: Some(&e),
                },
            );
            Err(e)
        }
    }
}

async fn upsert_extended_transfer(
    status: &StatusTracker,
    meta: &TransferProgressMeta,
    file_size: u64,
    progress: Option<f64>,
    transfer_status: i32,
    failed_code: i64,
) {
    status
        .upsert_extended_log(
            meta.ext_key.clone(),
            ExtendedLog {
                name: meta.name.clone(),
                path: meta.rel_path.clone(),
                is_dir: 0,
                file_size: Some(file_size),
                progress,
                status: transfer_status,
                created_at: meta.created_at,
                failed_code,
                action_code: meta.action_code as i32,
            },
        )
        .await;
}

const PROGRESS_THROTTLE_INTERVAL: Duration = Duration::from_millis(120);
const SHELL_CF_PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Default)]
struct ThrottleState {
    last_emit: Option<Instant>,
    fired_nonzero: bool,
    fired_complete: bool,
}

type ProgressTxSlot = Arc<std::sync::Mutex<Option<mpsc::UnboundedSender<(u64, u64)>>>>;

struct ThrottledProgressGuard {
    tx_slot: ProgressTxSlot,
    handle: Option<JoinHandle<()>>,
    cf_handle: Option<JoinHandle<()>>,
}

impl ThrottledProgressGuard {
    async fn finish(mut self) {
        if let Ok(mut slot) = self.tx_slot.lock() {
            slot.take();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
        if let Some(cf_handle) = self.cf_handle.take() {
            let _ = cf_handle.await;
        }
    }
}

impl Drop for ThrottledProgressGuard {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.tx_slot.lock() {
            slot.take();
        }
    }
}

fn make_throttled_progress_cb(
    status: StatusTracker,
    cf_hook: Arc<dyn CloudFilesHook>,
    meta: TransferProgressMeta,
) -> (Arc<dyn Fn(u64, u64) + Send + Sync>, ThrottledProgressGuard) {
    let (tx, mut rx) = mpsc::unbounded_channel::<(u64, u64)>();
    let tx_slot = Arc::new(std::sync::Mutex::new(Some(tx)));

    let (cf_tx_opt, cf_handle) = if meta.update_cf_progress {
        let (cf_tx, mut cf_rx) = watch::channel::<Option<(u64, u64)>>(None);
        let cf_path = meta.local_path.clone();
        let cf_task = tokio::spawn(async move {
            let mut last_cf_update: Option<Instant> = None;
            while cf_rx.changed().await.is_ok() {
                let Some((completed, total)) = *cf_rx.borrow_and_update() else {
                    continue;
                };
                let is_complete =
                    (total > 0 && completed >= total) || (total == 0 && completed == 0);
                let due = is_complete
                    || last_cf_update
                        .is_none_or(|prev| prev.elapsed() >= SHELL_CF_PROGRESS_INTERVAL);
                if due {
                    last_cf_update = Some(Instant::now());
                    let _ = cf_hook
                        .update_transfer_progress(&cf_path, completed, total.max(completed))
                        .await;
                }
            }
        });
        (Some(cf_tx), Some(cf_task))
    } else {
        (None, None)
    };

    let handle = tokio::spawn(async move {
        while let Some((completed, total)) = rx.recv().await {
            let effective_total = if total > 0 { total } else { meta.expected_size };
            let progress = if effective_total == 0 {
                1.0
            } else {
                (completed as f64 / effective_total as f64).clamp(0.0, 1.0)
            };
            upsert_extended_transfer(&status, &meta, effective_total, Some(progress), 2, 0).await;
            if let Some(ref cf_tx) = cf_tx_opt {
                let _ = cf_tx.send(Some((completed, total)));
            }
        }
    });

    let throttle = Arc::new(std::sync::Mutex::new(ThrottleState::default()));
    let tx_cb = Arc::clone(&tx_slot);
    let cb: Arc<dyn Fn(u64, u64) + Send + Sync> = Arc::new(move |completed: u64, total: u64| {
        let is_complete = (total > 0 && completed >= total) || (total == 0 && completed == 0);
        let should_emit = {
            let Ok(mut st) = throttle.lock() else {
                return;
            };
            let now = Instant::now();
            let first = st.last_emit.is_none();
            let first_nonzero = completed > 0 && !st.fired_nonzero;
            let completion_edge = is_complete && !st.fired_complete;
            let interval_elapsed = st
                .last_emit
                .is_some_and(|prev| now.duration_since(prev) >= PROGRESS_THROTTLE_INTERVAL);
            if first || first_nonzero || completion_edge || interval_elapsed {
                st.last_emit = Some(now);
                if completed > 0 {
                    st.fired_nonzero = true;
                }
                if is_complete {
                    st.fired_complete = true;
                }
                true
            } else {
                false
            }
        };
        if should_emit {
            if let Ok(guard) = tx_cb.lock() {
                if let Some(ref sender) = *guard {
                    let _ = sender.send((completed, total));
                }
            }
        }
    });

    (
        cb,
        ThrottledProgressGuard {
            tx_slot,
            handle: Some(handle),
            cf_handle,
        },
    )
}

fn record_action_log(
    store: &Store,
    status: &StatusTracker,
    params: ActionLogParams<'_>,
) -> CoreResult<i64> {
    let name = params
        .local_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| params.rel_path.to_string());
    let (entry_status, failed_code, failed_text) = match params.err {
        None => (1, 0, None),
        Some(e) => (0, e.to_sync_error_code(), Some(e.to_string())),
    };
    let log_id = store.insert_log(&LogEntry {
        task_id: params.task.id,
        action_code: params.action_code as i32,
        is_dir: params.is_dir,
        name,
        path: params.rel_path.to_string(),
        status: entry_status,
        failed_code,
        failed_text,
        sync_folder: params.task.name.clone(),
        payload: None,
    })?;
    status.emit(EngineEvent::LogAdded {
        task_id: params.task.id,
        log_id,
    });
    Ok(log_id)
}

async fn scan_local_tree(
    root: &Path,
    filter: &FilterEngine,
    cf_hook: &Arc<dyn CloudFilesHook>,
) -> CoreResult<HashMap<String, LocalEntryMeta>> {
    let mut out = HashMap::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(mut rd) = tokio::fs::read_dir(&dir).await else {
            continue;
        };
        while let Ok(Some(entry)) = rd.next_entry().await {
            let path = entry.path();
            let Ok(rel_raw) = path.strip_prefix(root) else {
                continue;
            };
            let rel = normalize_rel_path(&rel_raw.to_string_lossy());
            if rel.is_empty() {
                continue;
            }
            let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
                continue;
            };
            let is_symlink = meta.file_type().is_symlink();
            let is_dir = meta.is_dir();
            let size = (!is_dir).then_some(meta.len());
            if filter.evaluate(&rel, is_dir, size, is_symlink).is_ignored() {
                continue;
            }
            let mtime_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let is_dehydrated_placeholder = if is_dir {
                false
            } else {
                cf_hook
                    .get_placeholder_state(&path)
                    .await?
                    .map(|s| s.is_placeholder && !s.hydrated)
                    .unwrap_or(false)
            };
            out.insert(
                rel,
                LocalEntryMeta {
                    is_dir,
                    size: meta.len(),
                    mtime_secs,
                    is_dehydrated_placeholder,
                },
            );
            if is_dir {
                stack.push(path);
            }
        }
    }
    Ok(out)
}

async fn read_local_meta(
    path: &Path,
    cf_hook: &Arc<dyn CloudFilesHook>,
) -> CoreResult<LocalEntryMeta> {
    let meta = tokio::fs::symlink_metadata(path).await?;
    let is_dir = meta.is_dir();
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let is_dehydrated_placeholder = if is_dir {
        false
    } else {
        cf_hook
            .get_placeholder_state(path)
            .await?
            .map(|s| s.is_placeholder && !s.hydrated)
            .unwrap_or(false)
    };
    Ok(LocalEntryMeta {
        is_dir,
        size: meta.len(),
        mtime_secs,
        is_dehydrated_placeholder,
    })
}

fn ensure_node_uuid(
    store: &Store,
    task_id: i64,
    rel_path: &str,
    node_type: NodeType,
) -> CoreResult<String> {
    if let Some(existing) = store.get_node_by_rel_path(task_id, rel_path)? {
        return Ok(existing.node.id);
    }
    let norm = normalize_rel_path(rel_path);
    let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let mut parent_id = ROOT_NODE_ID.to_string();
    let now_s = now_secs();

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

fn join_remote_path(nas_root: &str, rel_path: &str) -> String {
    let root = normalize_slashes(nas_root).trim_end_matches('/').to_string();
    let norm_rel = normalize_slashes(rel_path);
    let trimmed = norm_rel.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." || trimmed == root {
        return root;
    }
    if let Some(rest) = trimmed.strip_prefix(&format!("{root}/")) {
        let r = rest.trim_matches('/');
        return if r.is_empty() {
            root
        } else {
            format!("{root}/{r}")
        };
    }
    let clean_rel = trimmed.trim_start_matches('/');
    if root.is_empty() {
        clean_rel.to_string()
    } else if clean_rel.is_empty() {
        root
    } else {
        format!("{root}/{clean_rel}")
    }
}

fn strip_watch_root(norm_root: &str, remote_path: &str) -> Option<String> {
    let root = normalize_slashes(norm_root).trim_end_matches('/').to_string();
    let norm = normalize_slashes(remote_path);
    if norm.contains('\0') {
        return None;
    }

    let rel_raw = if root.is_empty() {
        if norm_root.starts_with('/') && !norm.starts_with('/') {
            return None;
        }
        norm.trim_start_matches('/')
    } else {
        let rest = norm.strip_prefix(&root)?;
        if !rest.starts_with('/') {
            return None;
        }
        rest.trim_start_matches('/')
    };

    let rel = rel_raw.trim_end_matches('/');
    if rel.is_empty() || rel.contains(':') || rel.contains('\0') {
        return None;
    }

    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
    }
    if !Path::new(rel)
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }

    Some(rel.to_string())
}

fn to_task_rel_path(task: &Task, local_path: &Path) -> CoreResult<String> {
    let root = Path::new(&task.pc_path);
    let rel = local_path
        .strip_prefix(root)
        .map_err(|_| {
            CoreError::InvalidState(format!(
                "path {} is outside task {} root {}",
                local_path.display(),
                task.id,
                task.pc_path
            ))
        })?;
    Ok(normalize_rel_path(&rel.to_string_lossy()))
}

fn find_task_for_path<'a>(tasks: &'a [Task], path: &Path) -> Option<&'a Task> {
    tasks.iter().find(|t| path.starts_with(Path::new(&t.pc_path)))
}

fn parse_kv_i64(message: &str, key: &str) -> Option<i64> {
    let prefix = format!("{key}=");
    let bytes = message.as_bytes();
    let mut start = 0usize;
    while let Some(rel_idx) = message[start..].find(&prefix) {
        let idx = start + rel_idx;
        let boundary_ok = idx == 0 || {
            let prev = bytes[idx - 1];
            !prev.is_ascii_alphanumeric() && prev != b'_'
        };
        if boundary_ok {
            let rest = &message[idx + prefix.len()..];
            let digits: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '-')
                .collect();
            if let Ok(val) = digits.parse::<i64>() {
                return Some(val);
            }
        }
        start = idx + 1;
    }
    None
}

fn is_dir_hint(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.is_dir())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fnsync_proto::event_ws::AeadCtx;
    use fnsync_proto::models::{FilterRule as ModelFilterRule, TaskEntryCreate};

    #[test]
    fn parse_kv_i64_extracts_server_version() {
        assert_eq!(
            parse_kv_i64(
                "content matches server, server_version=42, checksum_eq=true",
                "server_version"
            ),
            Some(42)
        );
        assert_eq!(
            parse_kv_i64("checksum_eq=true", "server_version"),
            None
        );
        let msg = "server content version is newer: client_content_version=1795680632, server_content_version=1795680633, server_version=1795680632";
        assert_eq!(parse_kv_i64(msg, "server_content_version"), Some(1795680633));
        assert_eq!(parse_kv_i64(msg, "client_content_version"), Some(1795680632));
        assert_eq!(parse_kv_i64(msg, "content_version"), None);
    }

    #[tokio::test]
    async fn execute_three_way_noop_marks_in_sync_and_upserts_base() {
        let dir = tempfile::tempdir().unwrap();
        let sync_root = dir.path().join("SyncRoot");
        std::fs::create_dir_all(&sync_root).unwrap();
        let local_file = sync_root.join("note.txt");
        std::fs::write(&local_file, b"hello").unwrap();

        let store = Store::open_in_memory().unwrap();
        let task_id = store
            .create_task(&TaskEntryCreate {
                name: "Sync".into(),
                address: "127.0.0.1:5666".into(),
                conn_type: "ip".into(),
                uuid: "u1".into(),
                identifier: "id1".into(),
                mode: SyncMode::Bisynchronous,
                nas_path: "/vol1/1000/Sync".into(),
                pc_path: sync_root.to_string_lossy().into_owned(),
                status: TaskStatus::Idle.as_i32(),
                nas_acc_id: 1,
                is_init_sync: 0,
                filter_rule: ModelFilterRule::default().to_db(),
                open_cloud: true,
                open_mirror: false,
            })
            .unwrap();
        let task = store.get_task(task_id).unwrap().unwrap();

        let cf_hook: Arc<dyn CloudFilesHook> = Arc::new(NoopCloudFilesHook);
        let dispatcher = TaskDispatcher::new(2, PathTaskState::default(), TaskStateActor::default());
        let status = StatusTracker::new();
        let echo = EchoSuppressor::new(Duration::from_secs(2));
        let client = SyncClient::new(
            SyncClientConfig {
                address: "127.0.0.1:5666".into(),
                tls: false,
                danger_accept_invalid_certs: false,
                watch_root: "/vol1/1000/Sync".into(),
                conn_id: "c1".into(),
                ops_hash: 1,
                uid: 1000,
                sync_mode: SyncMode::Bisynchronous,
                session_id: None,
                request_timeout: Duration::from_secs(5),
            },
            SharedSyncSession::new(
                Arc::new(AeadCtx::pre_ecdh()),
                "tok",
                fnsync_proto::pb::ServerSettings::default_fallback(),
                None,
            ),
            BandwidthControl::default(),
        )
        .unwrap();

        let local_meta = LocalEntryMeta {
            is_dir: false,
            size: 5,
            mtime_secs: 100,
            is_dehydrated_placeholder: false,
        };
        let remote_meta = RemoteEntryMeta {
            is_dir: false,
            size: 5,
            mtime_secs: 100,
            version: Some(9),
            deleted: false,
        };

        let ctx = TaskExecCtx {
            store: store.clone(),
            dispatcher,
            status,
            cf_hook,
            task: task.clone(),
            client,
            echo: echo.clone(),
        };
        execute_three_way_action(
            &ctx,
            "note.txt",
            Some(&local_meta),
            Some(&remote_meta),
            None,
            ThreeWayAction::Noop,
        )
        .await
        .unwrap();

        assert!(echo.is_suppressed("note.txt"));
        let base = store
            .get_base_version(&task.pc_path, &task.nas_path, "note.txt")
            .unwrap()
            .expect("base version should be upserted on Noop");
        assert_eq!(base.server_version, 9);
        assert_eq!(base.local_size, Some(5));
    }

    #[tokio::test]
    async fn lifecycle_operations_serialize_without_deadlock() {
        let dir = tempfile::tempdir().unwrap();
        let sync_root = dir.path().join("SyncRoot");
        std::fs::create_dir_all(&sync_root).unwrap();

        let store = Store::open_in_memory().unwrap();
        let task_id = store
            .create_task(&TaskEntryCreate {
                name: "Sync".into(),
                address: "127.0.0.1:5666".into(),
                conn_type: "ip".into(),
                uuid: "u2".into(),
                identifier: "id2".into(),
                mode: SyncMode::Bisynchronous,
                nas_path: "/vol1/1000/Sync".into(),
                pc_path: sync_root.to_string_lossy().into_owned(),
                status: TaskStatus::Idle.as_i32(),
                nas_acc_id: 999,
                is_init_sync: 0,
                filter_rule: ModelFilterRule::default().to_db(),
                open_cloud: false,
                open_mirror: false,
            })
            .unwrap();

        let engine = Arc::new(SyncEngine::with_store(store));
        engine.start_task(task_id).await.unwrap();
        engine.reload_task(task_id).await.unwrap();
        engine.pause_task(task_id).await.unwrap();
        engine.resume_task(task_id).await.unwrap();
        engine.clear_task_data(task_id).await.unwrap();
        engine.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn execute_three_way_noop_falls_back_to_mtime_when_version_none() {
        let dir = tempfile::tempdir().unwrap();
        let sync_root = dir.path().join("SyncRoot");
        std::fs::create_dir_all(&sync_root).unwrap();
        std::fs::write(sync_root.join("a.txt"), b"hello").unwrap();
        std::fs::write(sync_root.join("b.txt"), b"world").unwrap();

        let store = Store::open_in_memory().unwrap();
        let task_id = store
            .create_task(&TaskEntryCreate {
                name: "Sync".into(),
                address: "127.0.0.1:5666".into(),
                conn_type: "ip".into(),
                uuid: "u-noop".into(),
                identifier: "id-noop".into(),
                mode: SyncMode::Bisynchronous,
                nas_path: "/vol1/1000/Sync".into(),
                pc_path: sync_root.to_string_lossy().into_owned(),
                status: TaskStatus::Idle.as_i32(),
                nas_acc_id: 1,
                is_init_sync: 0,
                filter_rule: ModelFilterRule::default().to_db(),
                open_cloud: false,
                open_mirror: false,
            })
            .unwrap();
        let task = store.get_task(task_id).unwrap().unwrap();
        let cf_hook: Arc<dyn CloudFilesHook> = Arc::new(NoopCloudFilesHook);
        let dispatcher = TaskDispatcher::new(2, PathTaskState::default(), TaskStateActor::default());
        let status = StatusTracker::new();
        let echo = EchoSuppressor::new(Duration::from_secs(2));
        let client = SyncClient::new(
            SyncClientConfig {
                address: "127.0.0.1:5666".into(),
                tls: false,
                danger_accept_invalid_certs: false,
                watch_root: "/vol1/1000/Sync".into(),
                conn_id: "c1".into(),
                ops_hash: 1,
                uid: 1000,
                sync_mode: SyncMode::Bisynchronous,
                session_id: None,
                request_timeout: Duration::from_secs(5),
            },
            SharedSyncSession::new(
                Arc::new(AeadCtx::pre_ecdh()),
                "tok",
                fnsync_proto::pb::ServerSettings::default_fallback(),
                None,
            ),
            BandwidthControl::default(),
        )
        .unwrap();

        let ctx = TaskExecCtx {
            store: store.clone(),
            dispatcher,
            status,
            cf_hook,
            task: task.clone(),
            client,
            echo,
        };
        let lm = LocalEntryMeta {
            is_dir: false,
            size: 5,
            mtime_secs: 1_700_000_555,
            is_dehydrated_placeholder: false,
        };
        let rm_with_mtime = RemoteEntryMeta {
            is_dir: false,
            size: 5,
            mtime_secs: 1_700_000_555,
            version: None,
            deleted: false,
        };
        execute_three_way_action(
            &ctx,
            "a.txt",
            Some(&lm),
            Some(&rm_with_mtime),
            None,
            ThreeWayAction::Noop,
        )
        .await
        .unwrap();
        let bv_a = store
            .get_base_version(&task.pc_path, &task.nas_path, "a.txt")
            .unwrap()
            .unwrap();
        assert_eq!(bv_a.server_version, 1_700_000_555);

        let rm_zero_mtime = RemoteEntryMeta {
            is_dir: false,
            size: 5,
            mtime_secs: 0,
            version: None,
            deleted: false,
        };
        execute_three_way_action(
            &ctx,
            "b.txt",
            Some(&lm),
            Some(&rm_zero_mtime),
            None,
            ThreeWayAction::Noop,
        )
        .await
        .unwrap();
        let bv_b = store
            .get_base_version(&task.pc_path, &task.nas_path, "b.txt")
            .unwrap()
            .unwrap();
        assert_eq!(bv_b.server_version, 1);
    }

    #[tokio::test]
    async fn throttled_progress_cb_updates_and_cleans_extended_logs() {
        let status = StatusTracker::new();
        let mut rx = status.subscribe();
        let cf_hook: Arc<dyn CloudFilesHook> = Arc::new(NoopCloudFilesHook);
        let key = "upload:1:big.bin".to_string();
        let created_at = 1_700_000_000_000i64;

        let (cb, guard) = make_throttled_progress_cb(
            status.clone(),
            cf_hook,
            TransferProgressMeta {
                ext_key: key.clone(),
                name: "big.bin".into(),
                rel_path: "big.bin".into(),
                action_code: ActionCode::Upload,
                expected_size: 1000,
                created_at,
                local_path: PathBuf::from("big.bin"),
                update_cf_progress: false,
            },
        );

        // First non-zero chunk fires immediately; immediate second chunk is throttled.
        cb(100, 1000);
        cb(200, 1000);
        tokio::time::sleep(Duration::from_millis(130)).await;
        // Interval elapsed -> fires.
        cb(600, 1000);
        // 100% completion fires immediately without waiting 120ms.
        cb(1000, 1000);

        guard.finish().await;

        let mut progress_values = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let EngineEvent::Progress { extended_logs } = ev {
                if let Some(entry) = extended_logs.first() {
                    progress_values.push(entry.progress.unwrap());
                }
            }
        }
        assert_eq!(progress_values, vec![0.1, 0.6, 1.0]);
        assert_eq!(status.get_extended_logs().await.len(), 1);

        // Cleanup with status: 1 removes active extended_log.
        status
            .upsert_extended_log(
                key,
                ExtendedLog {
                    name: "big.bin".into(),
                    path: "big.bin".into(),
                    is_dir: 0,
                    file_size: Some(1000),
                    progress: Some(1.0),
                    status: 1,
                    created_at,
                    failed_code: 0,
                    action_code: ActionCode::Upload as i32,
                },
            )
            .await;
        assert!(status.get_extended_logs().await.is_empty());
    }

    #[tokio::test]
    async fn execute_three_way_delete_local_records_log_and_emits_event() {
        let dir = tempfile::tempdir().unwrap();
        let sync_root = dir.path().join("SyncRoot");
        std::fs::create_dir_all(&sync_root).unwrap();
        let victim = sync_root.join("gone.txt");
        std::fs::write(&victim, b"bye").unwrap();

        let store = Store::open_in_memory().unwrap();
        let task_id = store
            .create_task(&TaskEntryCreate {
                name: "Sync".into(),
                address: "127.0.0.1:5666".into(),
                conn_type: "ip".into(),
                uuid: "u-del".into(),
                identifier: "id-del".into(),
                mode: SyncMode::Bisynchronous,
                nas_path: "/vol1/1000/Sync".into(),
                pc_path: sync_root.to_string_lossy().into_owned(),
                status: TaskStatus::Idle.as_i32(),
                nas_acc_id: 1,
                is_init_sync: 0,
                filter_rule: ModelFilterRule::default().to_db(),
                open_cloud: false,
                open_mirror: false,
            })
            .unwrap();
        let task = store.get_task(task_id).unwrap().unwrap();
        let cf_hook: Arc<dyn CloudFilesHook> = Arc::new(NoopCloudFilesHook);
        let dispatcher = TaskDispatcher::new(2, PathTaskState::default(), TaskStateActor::default());
        let status = StatusTracker::new();
        let mut rx = status.subscribe();
        let echo = EchoSuppressor::new(Duration::from_secs(2));
        let client = SyncClient::new(
            SyncClientConfig {
                address: "127.0.0.1:5666".into(),
                tls: false,
                danger_accept_invalid_certs: false,
                watch_root: "/vol1/1000/Sync".into(),
                conn_id: "c1".into(),
                ops_hash: 1,
                uid: 1000,
                sync_mode: SyncMode::Bisynchronous,
                session_id: None,
                request_timeout: Duration::from_secs(5),
            },
            SharedSyncSession::new(
                Arc::new(AeadCtx::pre_ecdh()),
                "tok",
                fnsync_proto::pb::ServerSettings::default_fallback(),
                None,
            ),
            BandwidthControl::default(),
        )
        .unwrap();

        let ctx = TaskExecCtx {
            store: store.clone(),
            dispatcher,
            status,
            cf_hook,
            task,
            client,
            echo,
        };
        let lm = LocalEntryMeta {
            is_dir: false,
            size: 3,
            mtime_secs: 100,
            is_dehydrated_placeholder: false,
        };
        execute_three_way_action(
            &ctx,
            "gone.txt",
            Some(&lm),
            None,
            None,
            ThreeWayAction::DeleteLocal,
        )
        .await
        .unwrap();

        assert!(!victim.exists());
        let ev = rx.recv().await.unwrap();
        assert!(matches!(ev, EngineEvent::LogAdded { task_id: id, .. } if id == task_id));
        let logs = store
            .query_logs(&fnsync_proto::models::GetLogsParams {
                page: 1,
                page_size: Some(10),
                action_code: Some(ActionCode::Delete as i32),
                task_id: Some(task_id),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(logs.total, 1);
        assert_eq!(logs.list[0].path, "gone.txt");
        assert_eq!(logs.list[0].status, 1);
    }

    #[test]
    fn paths_overlap_windows_detects_exact_case_trailing_and_nested() {
        assert!(paths_overlap_windows(r"C:\Users\demo\Music", r"c:/users/demo/music\"));
        assert!(paths_overlap_windows(r"C:\Users\demo\Music", r"C:\Users\demo\Music\Albums"));
        assert!(paths_overlap_windows(r"C:\Users\demo\Music\Albums", r"C:\Users\demo\Music"));
        assert!(!paths_overlap_windows(r"C:\Users\demo\Music", r"C:\Users\demo\Music2"));
        assert!(!paths_overlap_windows("", r"C:\Users\demo\Music"));
    }

    #[test]
    fn strip_watch_root_enforces_segment_boundaries_and_rejects_traversal() {
        assert_eq!(
            strip_watch_root("/vol1/1000/Sync", "/vol1/1000/Sync/docs/a.txt").as_deref(),
            Some("docs/a.txt")
        );
        assert_eq!(
            strip_watch_root("/vol1/1000/Sync", r"\vol1\1000\Sync\sub\b.txt").as_deref(),
            Some("sub/b.txt")
        );
        // Exact watch root has no relative child path.
        assert_eq!(strip_watch_root("/vol1/1000/Sync", "/vol1/1000/Sync/"), None);
        // Must require `/` boundary (reject sibling prefix).
        assert_eq!(
            strip_watch_root("/vol1/1000/Sync", "/vol1/1000/Sync2/a.txt"),
            None
        );
        // Reject outside paths, `..`, `.`, `:`, and `\0`.
        assert_eq!(strip_watch_root("/vol1/1000/Sync", "/etc/passwd"), None);
        assert_eq!(
            strip_watch_root("/vol1/1000/Sync", "/vol1/1000/Sync/../secret.txt"),
            None
        );
        assert_eq!(
            strip_watch_root("/vol1/1000/Sync", r"/vol1/1000/Sync\..\secret.txt"),
            None
        );
        assert_eq!(
            strip_watch_root("/vol1/1000/Sync", "/vol1/1000/Sync/./a.txt"),
            None
        );
        assert_eq!(
            strip_watch_root("/vol1/1000/Sync", "/vol1/1000/Sync/C:/evil.txt"),
            None
        );
        assert_eq!(
            strip_watch_root("/vol1/1000/Sync", "/vol1/1000/Sync/a\0b.txt"),
            None
        );
    }

    #[tokio::test]
    async fn shutdown_prevents_subsequent_start_task_and_live_status_exposed() {
        let dir = tempfile::tempdir().unwrap();
        let sync_root = dir.path().join("SyncRoot");
        std::fs::create_dir_all(&sync_root).unwrap();

        let store = Store::open_in_memory().unwrap();
        let task_id = store
            .create_task(&TaskEntryCreate {
                name: "Sync".into(),
                address: "127.0.0.1:5666".into(),
                conn_type: "ip".into(),
                uuid: "u-sd".into(),
                identifier: "id-sd".into(),
                mode: SyncMode::Bisynchronous,
                nas_path: "/vol1/1000/Sync".into(),
                pc_path: sync_root.to_string_lossy().into_owned(),
                status: TaskStatus::Idle.as_i32(),
                nas_acc_id: 999,
                is_init_sync: 0,
                filter_rule: ModelFilterRule::default().to_db(),
                open_cloud: false,
                open_mirror: false,
            })
            .unwrap();

        let engine = SyncEngine::with_store(store);
        assert_eq!(engine.get_task_live_status(task_id).await, None);
        engine.start_task(task_id).await.unwrap();
        assert_eq!(
            engine.get_task_live_status(task_id).await,
            Some(TaskStatus::Idle)
        );

        engine.shutdown().await.unwrap();
        let err = engine.start_task(task_id).await.unwrap_err();
        assert!(matches!(err, CoreError::Cancelled(_)));
    }

    #[tokio::test]
    async fn reconcile_placeholder_pin_state_hydrates_pinned_and_dehydrates_unpinned() {
        use std::sync::Mutex;
        use crate::hooks::PlaceholderState;

        struct PinMockHook {
            state: Mutex<PlaceholderState>,
            ops: Mutex<Vec<String>>,
        }

        #[async_trait::async_trait]
        impl CloudFilesHook for PinMockHook {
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
            async fn set_pin_state(&self, _path: &Path, action: CfPinAction, _recurse: bool) -> CoreResult<()> {
                self.state.lock().unwrap().pin_state = action.to_pin_state();
                self.ops.lock().unwrap().push(format!("pin:{action:?}"));
                Ok(())
            }
            async fn dehydrate_placeholder(&self, _path: &Path) -> CoreResult<()> {
                self.state.lock().unwrap().hydrated = false;
                self.ops.lock().unwrap().push("dehydrate".into());
                Ok(())
            }
            async fn hydrate_placeholder(&self, _path: &Path) -> CoreResult<()> {
                self.state.lock().unwrap().hydrated = true;
                self.ops.lock().unwrap().push("hydrate".into());
                Ok(())
            }
            async fn get_placeholder_state(&self, _path: &Path) -> CoreResult<Option<PlaceholderState>> {
                Ok(Some(self.state.lock().unwrap().clone()))
            }
            async fn notify_shell_update(&self, _path: &Path, _is_dir: bool) -> CoreResult<()> {
                Ok(())
            }
            async fn update_transfer_progress(&self, _path: &Path, _c: u64, _t: u64) -> CoreResult<()> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("ConnectWiFi.ps1");
        std::fs::write(&file_path, b"content").unwrap();

        let hook = Arc::new(PinMockHook {
            state: Mutex::new(PlaceholderState {
                is_placeholder: true,
                identity: None,
                pin_state: CfPinState::Pinned,
                in_sync_state: CfInSyncState::InSync,
                hydrated: false,
                file_index: Some(1),
            }),
            ops: Mutex::new(Vec::new()),
        });
        let cf_hook: Arc<dyn CloudFilesHook> = hook.clone();
        let echo = EchoSuppressor::new(Duration::from_secs(2));

        reconcile_placeholder_pin_state(&cf_hook, &echo, 6, "Profiles/ConnectWiFi.ps1", &file_path)
            .await
            .unwrap();
        assert!(hook.state.lock().unwrap().hydrated);
        assert_eq!(hook.ops.lock().unwrap().as_slice(), &["hydrate"]);

        hook.state.lock().unwrap().pin_state = CfPinState::Unpinned;
        reconcile_placeholder_pin_state(&cf_hook, &echo, 6, "Profiles/ConnectWiFi.ps1", &file_path)
            .await
            .unwrap();
        assert!(!hook.state.lock().unwrap().hydrated);
        assert_eq!(hook.state.lock().unwrap().pin_state, CfPinState::Unspecified);
        assert_eq!(
            hook.ops.lock().unwrap().as_slice(),
            &["hydrate", "pin:Unspecified", "dehydrate"]
        );
    }

    #[tokio::test]
    async fn execute_upload_406_conflict_renames_local_and_downloads_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos + 4);
                    }
                };
                let Some(hdr_end) = header_end else {
                    continue;
                };
                let hdr_text = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                let content_len = hdr_text
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < hdr_end + content_len {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let first_line = hdr_text.lines().next().unwrap_or("");
                if first_line.starts_with("POST /sync/genapply") {
                    let body = "server content version is newer and was last written by another connection: client_content_version=1795680632, server_content_version=1795680633, client_version=None, server_version=1795680632, checksum_eq=false, client_file_size=12, server_file_size=11";
                    let resp = format!(
                        "HTTP/1.1 406 Not Acceptable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else if first_line.starts_with("POST /sync/gendiff") {
                    let body = b"server-data";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nx-version: 1795680632\r\nx-sync-content-version: 1795680633\r\nx-fmtime: 1795680632\r\nx-origin-len: 11\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                    sock.write_all(body).await.unwrap();
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let sync_root = dir.path().join("SyncRoot");
        std::fs::create_dir_all(&sync_root).unwrap();
        let local_file = sync_root.join("exam.xls");
        std::fs::write(&local_file, b"local-change").unwrap();

        let store = Store::open_in_memory().unwrap();
        let task_id = store
            .create_task(&TaskEntryCreate {
                name: "Sync".into(),
                address: addr.to_string(),
                conn_type: "ip".into(),
                uuid: "u406".into(),
                identifier: "id406".into(),
                mode: SyncMode::Bisynchronous,
                nas_path: "/vol1/1000/Sync".into(),
                pc_path: sync_root.to_string_lossy().into_owned(),
                status: TaskStatus::Idle.as_i32(),
                nas_acc_id: 1,
                is_init_sync: 0,
                filter_rule: ModelFilterRule::default().to_db(),
                open_cloud: false,
                open_mirror: false,
            })
            .unwrap();
        let task = store.get_task(task_id).unwrap().unwrap();

        let cf_hook: Arc<dyn CloudFilesHook> = Arc::new(NoopCloudFilesHook);
        let dispatcher = TaskDispatcher::new(2, PathTaskState::default(), TaskStateActor::default());
        let status = StatusTracker::new();
        let echo = EchoSuppressor::new(Duration::from_secs(2));
        let client = SyncClient::new(
            SyncClientConfig {
                address: addr.to_string(),
                tls: false,
                danger_accept_invalid_certs: false,
                watch_root: "/vol1/1000/Sync".into(),
                conn_id: "c1".into(),
                ops_hash: 1,
                uid: 1000,
                sync_mode: SyncMode::Bisynchronous,
                session_id: None,
                request_timeout: Duration::from_secs(5),
            },
            SharedSyncSession::new(
                Arc::new(AeadCtx::pre_ecdh()),
                "tok",
                fnsync_proto::pb::ServerSettings::default_fallback(),
                None,
            ),
            BandwidthControl::default(),
        )
        .unwrap();

        let local_meta = LocalEntryMeta {
            is_dir: false,
            size: 12,
            mtime_secs: 1796841000,
            is_dehydrated_placeholder: false,
        };
        let ctx = TaskExecCtx {
            store: store.clone(),
            dispatcher,
            status,
            cf_hook,
            task: task.clone(),
            client,
            echo,
        };

        execute_upload(&ctx, "exam.xls", &local_file, &local_meta, None)
            .await
            .unwrap();
        let _ = srv.await;

        assert_eq!(std::fs::read(&local_file).unwrap(), b"server-data");

        let conflicts: Vec<_> = std::fs::read_dir(&sync_root)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.starts_with("exam")
                    && name.contains("Conflicted Copy")
                    && name.contains("local")
                    && name.ends_with(".xls")
            })
            .collect();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(std::fs::read(conflicts[0].path()).unwrap(), b"local-change");

        let base = store
            .get_base_version(&task.pc_path, &task.nas_path, "exam.xls")
            .unwrap()
            .expect("base version should be updated after 406 conflict resolution");
        assert_eq!(base.server_version, 1795680632);
        assert_eq!(base.content_version, 1795680633);
        assert_eq!(base.local_size, Some(11));
    }

    #[tokio::test]
    async fn execute_upload_406_sync_prefer_local_overwrites_nas() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut genapply_calls = 0usize;
            while genapply_calls < 2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos + 4);
                    }
                };
                let Some(hdr_end) = header_end else {
                    continue;
                };
                let hdr_text = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                let content_len = hdr_text
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < hdr_end + content_len {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let first_line = hdr_text.lines().next().unwrap_or("");
                if first_line.starts_with("POST /sync/gensign") {
                    sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await
                        .unwrap();
                } else if first_line.starts_with("POST /sync/genapply") {
                    genapply_calls += 1;
                    if genapply_calls == 1 {
                        let body = "server content version is newer: client_content_version=1795680632, server_content_version=1795680633, server_version=1795680632, checksum_eq=false, client_file_size=12, server_file_size=11";
                        let resp = format!(
                            "HTTP/1.1 406 Not Acceptable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        sock.write_all(resp.as_bytes()).await.unwrap();
                    } else {
                        assert!(!hdr_text.to_ascii_lowercase().contains("x-sync-base-version:"));
                        sock.write_all(
                            b"HTTP/1.1 200 OK\r\nx-version: 1795680650\r\nx-sync-content-version: 1795680651\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    }
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let sync_root = dir.path().join("SyncRoot");
        std::fs::create_dir_all(&sync_root).unwrap();
        let local_file = sync_root.join("exam.xls");
        std::fs::write(&local_file, b"local-winner").unwrap();

        let store = Store::open_in_memory().unwrap();
        store.set_setting("sync_prefer", "local").unwrap();
        let task_id = store
            .create_task(&TaskEntryCreate {
                name: "Sync".into(),
                address: addr.to_string(),
                conn_type: "ip".into(),
                uuid: "u406loc".into(),
                identifier: "id406loc".into(),
                mode: SyncMode::Bisynchronous,
                nas_path: "/vol1/1000/Sync".into(),
                pc_path: sync_root.to_string_lossy().into_owned(),
                status: TaskStatus::Idle.as_i32(),
                nas_acc_id: 1,
                is_init_sync: 0,
                filter_rule: ModelFilterRule::default().to_db(),
                open_cloud: false,
                open_mirror: false,
            })
            .unwrap();
        let task = store.get_task(task_id).unwrap().unwrap();

        let cf_hook: Arc<dyn CloudFilesHook> = Arc::new(NoopCloudFilesHook);
        let dispatcher = TaskDispatcher::new(2, PathTaskState::default(), TaskStateActor::default());
        let status = StatusTracker::new();
        let echo = EchoSuppressor::new(Duration::from_secs(2));
        let client = SyncClient::new(
            SyncClientConfig {
                address: addr.to_string(),
                tls: false,
                danger_accept_invalid_certs: false,
                watch_root: "/vol1/1000/Sync".into(),
                conn_id: "c1".into(),
                ops_hash: 1,
                uid: 1000,
                sync_mode: SyncMode::Bisynchronous,
                session_id: None,
                request_timeout: Duration::from_secs(5),
            },
            SharedSyncSession::new(
                Arc::new(AeadCtx::pre_ecdh()),
                "tok",
                fnsync_proto::pb::ServerSettings::default_fallback(),
                None,
            ),
            BandwidthControl::default(),
        )
        .unwrap();

        let local_meta = LocalEntryMeta {
            is_dir: false,
            size: 12,
            mtime_secs: 1796841000,
            is_dehydrated_placeholder: false,
        };
        let existing_base = BaseVersionRecord {
            local_root: task.pc_path.clone(),
            remote_root: task.nas_path.clone(),
            local_path: local_file.to_string_lossy().into_owned(),
            remote_path: "exam.xls".into(),
            server_version: 1795680632,
            content_version: 1795680632,
            local_size: Some(11),
            local_mtime: Some(1795680632),
            updated_at: 1795680632,
        };
        let ctx = TaskExecCtx {
            store: store.clone(),
            dispatcher,
            status,
            cf_hook,
            task: task.clone(),
            client,
            echo,
        };

        execute_upload(&ctx, "exam.xls", &local_file, &local_meta, Some(&existing_base))
            .await
            .unwrap();
        let _ = srv.await;

        assert_eq!(std::fs::read(&local_file).unwrap(), b"local-winner");
        let conflicts: Vec<_> = std::fs::read_dir(&sync_root)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("Conflicted Copy"))
            .collect();
        assert!(conflicts.is_empty());

        let base = store
            .get_base_version(&task.pc_path, &task.nas_path, "exam.xls")
            .unwrap()
            .unwrap();
        assert_eq!(base.server_version, 1795680650);
        assert_eq!(base.content_version, 1795680651);
        assert_eq!(base.local_size, Some(12));
    }

    #[test]
    fn can_auto_reconnect_allows_running_and_transient_failed_only() {
        assert!(can_auto_reconnect(Some(TaskRunState::Running)));
        assert!(can_auto_reconnect(Some(TaskRunState::Errored(
            TaskStatus::Error
        ))));
        assert!(can_auto_reconnect(Some(TaskRunState::Errored(
            TaskStatus::Failed
        ))));
        assert!(!can_auto_reconnect(None));
        assert!(!can_auto_reconnect(Some(TaskRunState::Paused)));
        assert!(!can_auto_reconnect(Some(TaskRunState::Stopped)));
        assert!(!can_auto_reconnect(Some(TaskRunState::Errored(
            TaskStatus::AccountError
        ))));
        assert!(!can_auto_reconnect(Some(TaskRunState::Errored(
            TaskStatus::FailedLocalDir
        ))));
    }

    #[tokio::test]
    async fn reconcile_download_updates_unpinned_dehydrated_placeholder_without_downloading() {
        use std::sync::Mutex;
        use crate::hooks::PlaceholderState;

        struct UpdateMockHook {
            updates: Mutex<Vec<(u64, u64)>>,
        }

        #[async_trait::async_trait]
        impl CloudFilesHook for UpdateMockHook {
            async fn register_sync_root(&self, _task: &Task) -> CoreResult<bool> {
                Ok(false)
            }
            async fn connect_sync_root(&self, _task: &Task) -> CoreResult<()> {
                Ok(())
            }
            async fn disconnect_sync_root(&self, _task_id: i64) -> CoreResult<()> {
                Ok(())
            }
            async fn unregister_sync_root(&self, _task: &Task) -> CoreResult<()> {
                Ok(())
            }
            async fn create_placeholder(&self, _req: PlaceholderCreateRequest) -> CoreResult<Option<u64>> {
                Ok(None)
            }
            async fn update_placeholder(&self, req: PlaceholderUpdateRequest) -> CoreResult<()> {
                self.updates
                    .lock()
                    .unwrap()
                    .push((req.file_size, req.modified_at_secs));
                Ok(())
            }
            async fn mark_in_sync(&self, _path: &Path) -> CoreResult<()> {
                Ok(())
            }
            async fn set_pin_state(&self, _path: &Path, _action: CfPinAction, _recurse: bool) -> CoreResult<()> {
                Ok(())
            }
            async fn dehydrate_placeholder(&self, _path: &Path) -> CoreResult<()> {
                Ok(())
            }
            async fn hydrate_placeholder(&self, _path: &Path) -> CoreResult<()> {
                Ok(())
            }
            async fn get_placeholder_state(&self, _path: &Path) -> CoreResult<Option<PlaceholderState>> {
                Ok(Some(PlaceholderState {
                    is_placeholder: true,
                    identity: None,
                    pin_state: CfPinState::Unspecified,
                    in_sync_state: CfInSyncState::InSync,
                    hydrated: false,
                    file_index: Some(1),
                }))
            }
            async fn notify_shell_update(&self, _path: &Path, _is_dir: bool) -> CoreResult<()> {
                Ok(())
            }
            async fn update_transfer_progress(&self, _path: &Path, _c: u64, _t: u64) -> CoreResult<()> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let sync_root = dir.path().join("OnlineDocs");
        std::fs::create_dir_all(&sync_root).unwrap();
        let store = Store::open_in_memory().unwrap();
        let task_id = store
            .create_task(&TaskEntryCreate {
                name: "OnlineDocs".into(),
                address: "127.0.0.1:9".into(),
                conn_type: "ip".into(),
                uuid: "u1".into(),
                identifier: "id-ph".into(),
                mode: SyncMode::Bisynchronous,
                nas_path: "/vol2/1000/sync/Documents".into(),
                pc_path: sync_root.to_string_lossy().into_owned(),
                status: TaskStatus::Idle.as_i32(),
                nas_acc_id: 1,
                is_init_sync: 1,
                filter_rule: ModelFilterRule::default().to_db(),
                open_cloud: true,
                open_mirror: false,
            })
            .unwrap();
        let task = store.get_task(task_id).unwrap().unwrap();
        let client = SyncClient::new(
            SyncClientConfig {
                address: "127.0.0.1:9".into(),
                tls: false,
                danger_accept_invalid_certs: false,
                watch_root: task.nas_path.clone(),
                conn_id: "c1".into(),
                ops_hash: 1,
                uid: 1000,
                sync_mode: SyncMode::Bisynchronous,
                session_id: None,
                request_timeout: Duration::from_secs(1),
            },
            SharedSyncSession::new(
                Arc::new(AeadCtx::pre_ecdh()),
                "tok",
                fnsync_proto::pb::ServerSettings::default_fallback(),
                None,
            ),
            BandwidthControl::default(),
        )
        .unwrap();

        let hook = Arc::new(UpdateMockHook {
            updates: Mutex::new(Vec::new()),
        });
        let cf_hook: Arc<dyn CloudFilesHook> = hook.clone();
        let dispatcher = TaskDispatcher::new(2, PathTaskState::default(), TaskStateActor::default());
        let status = StatusTracker::new();
        let echo = EchoSuppressor::new(Duration::from_secs(2));
        let ctx = TaskExecCtx {
            store: store.clone(),
            dispatcher,
            status,
            cf_hook,
            task: task.clone(),
            client,
            echo,
        };

        let local_meta = LocalEntryMeta {
            is_dir: false,
            size: 204809,
            mtime_secs: 1796879137,
            is_dehydrated_placeholder: true,
        };
        let remote_meta = RemoteEntryMeta {
            is_dir: false,
            size: 300000,
            mtime_secs: 1797151000,
            version: Some(1797151000),
            deleted: false,
        };

        execute_three_way_action(
            &ctx,
            "NPEE/6.jpg",
            Some(&local_meta),
            Some(&remote_meta),
            None,
            ThreeWayAction::Download,
        )
        .await
        .unwrap();

        assert_eq!(hook.updates.lock().unwrap().as_slice(), &[(300000, 1797151000)]);
        let bv = store
            .get_base_version(&task.pc_path, &task.nas_path, "NPEE/6.jpg")
            .unwrap()
            .unwrap();
        assert_eq!(bv.server_version, 1797151000);
        assert_eq!(bv.local_size, Some(300000));
        assert_eq!(bv.local_mtime, Some(1797151000));
    }
}
