//! Application lifecycle coordinator wiring `Store`, `CloudFilesBridge`, `SyncEngine`,
//! `PipeServer`, and `axum` local Web Dashboard.

use std::net::SocketAddr;
use std::sync::Arc;

use fnsync_cfapi::pipe_server::{PipeServer, PipeServerConfig};
use fnsync_core::{hooks::CloudFilesHook, CoreError, CoreResult, Store, SyncEngine, SyncEngineConfig};
use tokio::sync::Notify;

use crate::autostart::set_autostart_enabled;
use crate::bridge::{cf_err_to_core, CloudFilesBridge, WeakBridgeDelegate};
use crate::config::RuntimeConfig;
use crate::web::{bind_web_server, open_url_in_browser, AppState};

/// Running FnSync application services handle.
pub struct AppInstance {
    pub config: RuntimeConfig,
    pub store: Store,
    pub bridge: Arc<CloudFilesBridge>,
    pub engine: Arc<SyncEngine>,
    pub state: AppState,
    pub bind_addr: SocketAddr,
    pub shutdown_notify: Arc<Notify>,
    pipe_server: Option<PipeServer>,
    web_handle: Option<tokio::task::JoinHandle<()>>,
    startup_tasks_handle: Option<tokio::task::JoinHandle<()>>,
}

impl AppInstance {
    /// Boots all FnSync services on `runtime` using `config`.
    pub async fn start(config: RuntimeConfig, runtime: tokio::runtime::Handle) -> CoreResult<Self> {
        std::fs::create_dir_all(&config.data_dir)?;
        let store = Store::open(config.db_path())?;

        let use_tls = store
            .get_setting("use_tls")
            .ok()
            .flatten()
            .map(|v| v != "0")
            .unwrap_or(true);
        let danger_accept_invalid_certs = store
            .get_setting("danger_accept_invalid_certs")
            .ok()
            .flatten()
            .map(|v| v != "0")
            .unwrap_or(true);

        let bridge = Arc::new(
            CloudFilesBridge::new(store.clone(), runtime.clone(), config.isolated)
                .map_err(cf_err_to_core)?
                .with_sync_root_identity(
                    config.explicit_aumid.clone(),
                    config.sync_root_prefix.clone(),
                ),
        );

        let engine_cfg = SyncEngineConfig {
            use_tls,
            danger_accept_invalid_certs,
            ..SyncEngineConfig::default()
        };
        let engine = Arc::new(SyncEngine::new(
            store.clone(),
            Arc::clone(&bridge) as Arc<dyn CloudFilesHook>,
            engine_cfg,
        ));
        bridge.attach_engine(&engine);

        let shutdown_notify = Arc::new(Notify::new());
        let state = AppState::new(Arc::clone(&engine), config.clone(), Arc::clone(&shutdown_notify));

        let (bind_addr, web_handle) = bind_web_server(state.clone(), config.port).await?;
        let dashboard_url = format!("http://127.0.0.1:{}/", bind_addr.port());

        let url_clone = dashboard_url.clone();
        bridge.attach_ui_opener(Arc::new(move || {
            let _ = open_url_in_browser(&url_clone);
        }));

        let pipe_cfg = PipeServerConfig {
            pipe_name: config.pipe_name.clone(),
            listen_backlog: 4,
            ..PipeServerConfig::default()
        };
        let pipe_delegate = Arc::new(WeakBridgeDelegate(Arc::downgrade(&bridge)));
        let pipe_server = PipeServer::start(pipe_cfg, pipe_delegate).map_err(cf_err_to_core)?;

        if config.autostart {
            if let Err(e) = set_autostart_enabled(config.isolated, true) {
                tracing::warn!("failed to configure autostart: {e}");
            }
        }

        let engine_for_startup = Arc::clone(&engine);
        let startup_tasks_handle = Some(runtime.spawn(async move {
            if let Err(e) = engine_for_startup.start_all_tasks().await {
                tracing::warn!("start_all_tasks completed with error: {e}");
            }
        }));

        tracing::info!(
            url = %dashboard_url,
            pipe = %config.pipe_name,
            isolated = config.isolated,
            "fnsync-app started"
        );

        Ok(Self {
            config,
            store,
            bridge,
            engine,
            state,
            bind_addr,
            shutdown_notify,
            pipe_server: Some(pipe_server),
            web_handle: Some(web_handle),
            startup_tasks_handle,
        })
    }

    /// Returns the local HTTP dashboard URL (`http://127.0.0.1:<port>/`).
    pub fn dashboard_url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.bind_addr.port())
    }

    /// Gracefully stops the pipe server, web server, NAS clients, and `SyncEngine` (checkpointing WAL).
    pub async fn shutdown(mut self) -> CoreResult<()> {
        self.shutdown_notify.notify_waiters();

        let clients: Vec<Arc<fnsync_core::NasClient>> = {
            let mut guard = self.state.nas_clients.write().await;
            guard.drain().map(|(_, c)| c).collect()
        };
        for c in clients {
            c.close().await;
        }

        if let Some(pipe) = self.pipe_server.take() {
            tokio::task::spawn_blocking(move || pipe.stop())
                .await
                .map_err(|e| CoreError::InvalidState(format!("pipe stop join error: {e}")))?;
        }

        if let Some(handle) = self.web_handle.take() {
            // Do not block process exit indefinitely if a browser tab keeps `/api/events` SSE open.
            let abort_handle = handle.abort_handle();
            if tokio::time::timeout(std::time::Duration::from_millis(500), handle)
                .await
                .is_err()
            {
                abort_handle.abort();
            }
        }

        if let Some(handle) = self.startup_tasks_handle.take() {
            handle.abort();
        }

        self.engine.shutdown().await?;
        tracing::info!("fnsync-app shutdown complete");
        Ok(())
    }
}
