//! On-demand local HTTP server & embedded Web Dashboard (`axum` bound to `127.0.0.1:<port>`).
//!
//! Zero resident WebView2 processes: the UI is served directly as a self-contained static page
//! (`include_str!("ui.html")`) and opened in the user's default browser via `ShellExecuteW` only
//! when requested.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use fnsync_core::{
    normalize_direct_address, settings_to_map, travel_folder_layer, CoreError, EngineEvent,
    NasAccountCreate, NasClient, NasClientConfig, Store, SyncEngine,
};
use fnsync_proto::models::{
    ConnType, FilterRule, FolderLayerInfo, GetLogsParams, GlobalTasksStatus, NasAccount,
    SyncMode, SyncTotalStatus, Task, TaskEntryCreate, TaskEntryUpdate, TaskStatus, TrafficStat,
};
use futures_util::stream::Stream;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, Notify, RwLock};
use uuid::Uuid;

use crate::autostart::{is_autostart_enabled, set_autostart_enabled};
use crate::config::RuntimeConfig;
use crate::logging::recent_runtime_logs;

const INDEX_HTML: &str = include_str!("ui.html");

/// Shared state for all `axum` API handlers.
#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<SyncEngine>,
    pub store: Store,
    pub config: RuntimeConfig,
    pub nas_clients: Arc<RwLock<HashMap<i64, Arc<NasClient>>>>,
    pub bind_addr: Arc<OnceLock<SocketAddr>>,
    pub shutdown_notify: Arc<Notify>,
}

impl AppState {
    /// Creates a new [`AppState`].
    pub fn new(
        engine: Arc<SyncEngine>,
        config: RuntimeConfig,
        shutdown_notify: Arc<Notify>,
    ) -> Self {
        let store = engine.store().clone();
        Self {
            engine,
            store,
            config,
            nas_clients: Arc::new(RwLock::new(HashMap::new())),
            bind_addr: Arc::new(OnceLock::new()),
            shutdown_notify,
        }
    }

    /// Returns the local dashboard URL (`http://127.0.0.1:<port>/`).
    pub fn dashboard_url(&self) -> Option<String> {
        self.bind_addr
            .get()
            .map(|addr| format!("http://127.0.0.1:{}/", addr.port()))
    }
}

/// Builds the `axum` [`Router`] with all REST + SSE endpoints.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/api/health", get(get_health))
        .route("/api/status", get(get_status))
        .route("/api/events", get(sse_events))
        .route("/api/login", post(post_login))
        .route("/api/logout", post(post_logout))
        .route("/api/accounts", get(get_accounts))
        .route("/api/nas/ls", get(get_nas_ls))
        .route("/api/nas/mkdir", post(post_nas_mkdir))
        .route("/api/local/ls", get(get_local_ls))
        .route("/api/tasks", get(get_tasks).post(post_task))
        .route("/api/tasks/pause-all", post(post_pause_all))
        .route("/api/tasks/resume-all", post(post_resume_all))
        .route("/api/tasks/:id", put(put_task).delete(delete_task))
        .route("/api/tasks/:id/pause", post(post_pause_task))
        .route("/api/tasks/:id/resume", post(post_resume_task))
        .route("/api/tasks/:id/reload", post(post_reload_task))
        .route(
            "/api/tasks/:id/folders",
            get(get_task_folders).put(put_task_folders),
        )
        .route("/api/tasks/:id/remote-folders", get(get_task_remote_folders))
        .route("/api/logs", get(get_logs).delete(delete_logs))
        .route("/api/settings", get(get_settings).put(put_settings))
        .with_state(state)
}

/// Binds `127.0.0.1:<port>` and returns the bound [`SocketAddr`] and server future.
pub async fn bind_web_server(
    state: AppState,
    port: u16,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let addr = listener.local_addr()?;
    let _ = state.bind_addr.set(addr);

    let router = build_router(state.clone());
    let shutdown = Arc::clone(&state.shutdown_notify);

    let handle = tokio::spawn(async move {
        let server = axum::serve(listener, router).with_graceful_shutdown(async move {
            shutdown.notified().await;
        });
        if let Err(e) = server.await {
            tracing::error!("axum server error: {e}");
        }
    });

    Ok((addr, handle))
}

/// Opens a URL in the user's default browser using Win32 `ShellExecuteW`.
pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let verb: Vec<u16> = "open\0".encode_utf16().collect();
    let target: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res.0 as isize) <= 32 {
        return Err(format!("ShellExecuteW failed with code {}", res.0 as isize));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "bad_request",
            message: msg.into(),
        }
    }

    fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: msg.into(),
        }
    }

    fn conflict(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code,
            message: msg.into(),
        }
    }

    fn from_core(err: CoreError) -> Self {
        match err {
            CoreError::NotFound(m) => Self::not_found(m),
            CoreError::Constraint(m) if m == "exists_task_failed" => {
                Self::conflict("exists_task_failed", "Account still has active sync tasks")
            }
            CoreError::Constraint(m) => Self::conflict("constraint", m),
            CoreError::UnsupportedFnConnect => Self::bad_request(
                "FN Connect (fnid) is unsupported; use Direct-IP or hostname",
            ),
            CoreError::AuthExpired(m) => Self {
                status: StatusCode::UNAUTHORIZED,
                code: "auth_expired",
                message: m,
            },
            CoreError::PermissionDenied(m) => Self {
                status: StatusCode::FORBIDDEN,
                code: "permission_denied",
                message: m,
            },
            CoreError::Proto(e) => Self::bad_request(e.to_string()),
            other => Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "internal_error",
                message: other.to_string(),
            },
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "ok": false,
                "error": self.code,
                "message": self.message,
            })),
        )
            .into_response()
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn serve_index() -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Html(INDEX_HTML),
    )
}

async fn get_health(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "isolated": state.config.isolated,
        "pipe_name": state.config.pipe_name,
        "data_dir": state.config.data_dir,
        "dashboard_url": state.dashboard_url(),
    }))
}

#[derive(Serialize)]
struct StatusSnapshot {
    total_status: i32,
    total_status_label: &'static str,
    summary: GlobalTasksStatus,
    traffic: TrafficStat,
    extended_logs: Vec<fnsync_proto::models::ExtendedLog>,
    paused_all: bool,
}

async fn build_status_snapshot(engine: &SyncEngine) -> StatusSnapshot {
    let summary = engine.get_global_status().await;
    let total = SyncTotalStatus::from_global_status(&summary);
    let traffic = engine.get_traffic().await;
    let extended_logs = engine.get_extended_logs().await;
    let paused_all = summary.task_count > 0 && summary.paused_count == summary.task_count;
    StatusSnapshot {
        total_status: total as i32,
        total_status_label: status_label(total),
        summary,
        traffic,
        extended_logs,
        paused_all,
    }
}

pub fn status_label(s: SyncTotalStatus) -> &'static str {
    match s {
        SyncTotalStatus::NoTask => "No Tasks",
        SyncTotalStatus::Syncing => "Syncing",
        SyncTotalStatus::Completed => "Completed",
        SyncTotalStatus::Paused => "Paused",
        SyncTotalStatus::AccountError => "Account Error",
        SyncTotalStatus::SyncFailed => "Sync Failed",
        SyncTotalStatus::StatusError => "Status Error",
        SyncTotalStatus::Connecting => "Connecting",
        SyncTotalStatus::PermissionError => "Permission Error",
    }
}

async fn get_status(State(state): State<AppState>) -> Json<StatusSnapshot> {
    Json(build_status_snapshot(&state.engine).await)
}

async fn sse_events(
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let initial = build_status_snapshot(&state.engine).await;
    let rx = state.engine.subscribe_events();

    struct SseState {
        rx: broadcast::Receiver<EngineEvent>,
        engine: Arc<SyncEngine>,
        initial: Option<StatusSnapshot>,
    }

    let stream = futures_util::stream::unfold(
        SseState {
            rx,
            engine: Arc::clone(&state.engine),
            initial: Some(initial),
        },
        |mut st| async move {
            if let Some(snap) = st.initial.take() {
                let data = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string());
                let ev = Event::default().event("status").data(data);
                return Some((Ok(ev), st));
            }

            match st.rx.recv().await {
                Ok(engine_ev) => {
                    let (name, payload) = serialize_engine_event(&st.engine, engine_ev).await;
                    let ev = Event::default().event(name).data(payload);
                    Some((Ok(ev), st))
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let snap = build_status_snapshot(&st.engine).await;
                    let data = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string());
                    let ev = Event::default().event("status").data(data);
                    Some((Ok(ev), st))
                }
                Err(broadcast::error::RecvError::Closed) => None,
            }
        },
    );

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(30))
            .text("ping"),
    )
}

async fn serialize_engine_event(engine: &SyncEngine, ev: EngineEvent) -> (&'static str, String) {
    let (name, val) = match ev {
        EngineEvent::TaskStatusChanged { task_id, status } => (
            "task_status",
            json!({ "task_id": task_id, "status": status as i32 }),
        ),
        EngineEvent::GlobalStatusUpdated {
            total_status,
            summary,
        } => {
            let traffic = engine.get_traffic().await;
            (
                "global_status",
                json!({
                    "total_status": total_status as i32,
                    "total_status_label": status_label(total_status),
                    "summary": summary,
                    "traffic": traffic,
                }),
            )
        }
        EngineEvent::Progress { extended_logs } => {
            ("progress", json!({ "extended_logs": extended_logs }))
        }
        EngineEvent::LogAdded { task_id, log_id } => {
            ("log_added", json!({ "task_id": task_id, "log_id": log_id }))
        }
        EngineEvent::AuthExpired { nas_acc_id, reason } => (
            "auth_expired",
            json!({ "nas_acc_id": nas_acc_id, "reason": reason }),
        ),
        EngineEvent::NetworkStateChanged { task_id, online } => (
            "network_state",
            json!({ "task_id": task_id, "online": online }),
        ),
        EngineEvent::CloudPlaceholderUpdated { task_id, rel_path } => (
            "cloud_placeholder",
            json!({ "task_id": task_id, "rel_path": rel_path }),
        ),
    };
    (name, val.to_string())
}

// ---------------------------------------------------------------------------
// Direct-IP EasyTier NAS Auth & Storage Browser
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LoginRequest {
    address: String,
    username: String,
    password: String,
    #[serde(default = "default_conn_type")]
    conn_type: String,
    #[serde(default = "default_true")]
    use_tls: bool,
    #[serde(default = "default_true")]
    danger_accept_invalid_certs: bool,
}

fn default_conn_type() -> String {
    "ip".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Serialize)]
struct AccountView {
    id: i64,
    nas_id: String,
    uid: u64,
    nas_name: String,
    address: String,
    username: String,
    conn_type: String,
    failed_code: i64,
    fnos_version: String,
    created_at: i64,
    updated_at: i64,
}

impl From<NasAccount> for AccountView {
    fn from(a: NasAccount) -> Self {
        Self {
            id: a.id,
            nas_id: a.nas_id,
            uid: a.uid,
            nas_name: a.nas_name,
            address: a.address,
            username: a.username,
            conn_type: a.conn_type,
            failed_code: a.failed_code,
            fnos_version: a.fnos_version,
            created_at: a.created_at,
            updated_at: a.updated_at,
        }
    }
}

async fn post_login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<Value>, ApiError> {
    let conn_type: ConnType = req
        .conn_type
        .trim()
        .parse()
        .map_err(|_| ApiError::bad_request(format!("invalid conn_type: {}", req.conn_type)))?;
    if conn_type == ConnType::FnId {
        return Err(ApiError::from_core(CoreError::UnsupportedFnConnect));
    }
    if req.address.trim().is_empty() || req.username.trim().is_empty() || req.password.is_empty() {
        return Err(ApiError::bad_request(
            "address, username, and password are required",
        ));
    }

    let normalized_addr =
        normalize_direct_address(&req.address, req.use_tls).map_err(ApiError::from_core)?;
    let cfg = NasClientConfig {
        conn_type,
        address: normalized_addr.clone(),
        tls: req.use_tls,
        danger_accept_invalid_certs: req.danger_accept_invalid_certs,
        request_timeout: Duration::from_secs(20),
        keepalive_interval: Duration::from_secs(30),
    };
    let client = NasClient::new(cfg).map_err(ApiError::from_core)?;

    // Probe is advisory (some LAN/test servers may only expose /websocket?type=main).
    let _ = client.probe_sync_server().await;
    client.connect_ws().await.map_err(ApiError::from_core)?;

    let login = client
        .login_password(req.username.trim(), &req.password)
        .await
        .map_err(ApiError::from_core)?;
    let nas_info = client
        .fetch_nas_info(Some(&login.decrypted_secret))
        .await
        .map_err(ApiError::from_core)?;

    let uid = login.resp.uid.or(Some(nas_info.uid)).unwrap_or(1000);
    let computer_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "FnSync-ARM64".into());

    let acc_id = if let Some(existing) = state
        .store
        .get_nas_account_by_nas_id(&nas_info.machine_id)
        .map_err(ApiError::from_core)?
    {
        state
            .store
            .update_nas_account_by_auth(
                existing.id,
                req.username.trim(),
                &login.resp.token,
                &login.resp.long_token,
                &login.decrypted_secret,
                "",
            )
            .map_err(ApiError::from_core)?;
        state
            .store
            .update_nas_conn_type(existing.id, conn_type.as_str(), &normalized_addr)
            .map_err(ApiError::from_core)?;
        existing.id
    } else {
        state
            .store
            .insert_nas_account(&NasAccountCreate {
                nas_id: nas_info.machine_id.clone(),
                uid,
                nas_name: if nas_info.host_name.is_empty() {
                    normalized_addr.clone()
                } else {
                    nas_info.host_name.clone()
                },
                address: normalized_addr.clone(),
                username: req.username.trim().to_string(),
                conn_type: conn_type.as_str().to_string(),
                secret_data: String::new(),
                long_token: login.resp.long_token.clone(),
                token: login.resp.token.clone(),
                failed_code: 0,
                pub_key: login.pub_key_pem.clone(),
                secret: login.decrypted_secret.clone(),
                si: login.si.clone(),
                computer_name,
                fnos_version: nas_info.trim_version.clone(),
                cookie: String::new(),
            })
            .map_err(ApiError::from_core)?
    };

    let _ = state.store.set_setting(
        "use_tls",
        if req.use_tls { "1" } else { "0" },
    );
    let _ = state.store.set_setting(
        "danger_accept_invalid_certs",
        if req.danger_accept_invalid_certs { "1" } else { "0" },
    );

    state
        .nas_clients
        .write()
        .await
        .insert(acc_id, Arc::new(client));

    let account = state
        .store
        .get_nas_account_by_id(acc_id)
        .map_err(ApiError::from_core)?
        .ok_or_else(|| ApiError::not_found("created account missing"))?;

    Ok(Json(json!({
        "ok": true,
        "account": AccountView::from(account),
    })))
}

#[derive(Deserialize)]
struct LogoutRequest {
    nas_acc_id: i64,
    #[serde(default)]
    force: bool,
}

async fn post_logout(
    State(state): State<AppState>,
    Json(req): Json<LogoutRequest>,
) -> Result<Json<Value>, ApiError> {
    if req.force {
        let tasks = state
            .store
            .get_tasks_id_and_status_by_nas_acc_id(req.nas_acc_id)
            .map_err(ApiError::from_core)?;
        for (task_id, _) in tasks {
            state
                .engine
                .delete_task(task_id)
                .await
                .map_err(ApiError::from_core)?;
        }
    }

    state
        .store
        .delete_nas_account(req.nas_acc_id)
        .map_err(ApiError::from_core)?;

    if let Some(client) = state.nas_clients.write().await.remove(&req.nas_acc_id) {
        client.close().await;
    }

    Ok(Json(json!({ "ok": true })))
}

async fn get_accounts(State(state): State<AppState>) -> Result<Json<Vec<AccountView>>, ApiError> {
    let rows = state
        .store
        .get_all_nas_accounts()
        .map_err(ApiError::from_core)?;
    Ok(Json(rows.into_iter().map(AccountView::from).collect()))
}

async fn get_or_connect_nas_client(
    state: &AppState,
    nas_acc_id: i64,
) -> Result<(Arc<NasClient>, NasAccount), ApiError> {
    let acc = state
        .store
        .get_nas_account_by_id(nas_acc_id)
        .map_err(ApiError::from_core)?
        .ok_or_else(|| ApiError::not_found(format!("nas_account {nas_acc_id}")))?;

    if let Some(client) = state.nas_clients.read().await.get(&nas_acc_id).cloned() {
        return Ok((client, acc));
    }

    let conn_type: ConnType = acc
        .conn_type
        .parse()
        .map_err(|_| ApiError::bad_request(format!("unsupported conn_type {}", acc.conn_type)))?;
    let use_tls = state
        .store
        .get_setting("use_tls")
        .ok()
        .flatten()
        .map(|v| v != "0")
        .unwrap_or(true);
    let insecure = state
        .store
        .get_setting("danger_accept_invalid_certs")
        .ok()
        .flatten()
        .map(|v| v != "0")
        .unwrap_or(true);

    let client = NasClient::new(NasClientConfig {
        conn_type,
        address: acc.address.clone(),
        tls: use_tls,
        danger_accept_invalid_certs: insecure,
        request_timeout: Duration::from_secs(20),
        keepalive_interval: Duration::from_secs(30),
    })
    .map_err(ApiError::from_core)?;

    client.connect_ws().await.map_err(ApiError::from_core)?;
    if !acc.secret.is_empty() {
        client
            .set_hmac_secret(Some(acc.secret.clone()))
            .await
            .map_err(ApiError::from_core)?;
        if !acc.long_token.is_empty() && !acc.si.is_empty() {
            if let Ok(resp) = client
                .token_login(&acc.si, &acc.long_token, &acc.secret)
                .await
            {
                let lt = (!resp.long_token.is_empty()).then_some(resp.long_token.as_str());
                let _ = state.store.update_nas_tokens(acc.id, &resp.token, lt);
            }
        }
    }

    let arc = Arc::new(client);
    state
        .nas_clients
        .write()
        .await
        .insert(nas_acc_id, Arc::clone(&arc));
    Ok((arc, acc))
}

#[derive(Deserialize)]
struct NasLsQuery {
    nas_acc_id: i64,
    #[serde(default)]
    path: String,
}

#[derive(Serialize)]
struct NasFsItem {
    name: String,
    path: String,
    is_dir: bool,
    size: u64,
    source: String,
}

async fn get_nas_ls(
    State(state): State<AppState>,
    Query(q): Query<NasLsQuery>,
) -> Result<Json<Value>, ApiError> {
    let (client, acc) = get_or_connect_nas_client(&state, q.nas_acc_id).await?;
    let secret = (!acc.secret.is_empty()).then_some(acc.secret.as_str());
    let req_path = q.path.trim();

    if req_path.is_empty() || req_path == "/" {
        let mut items: Vec<NasFsItem> = Vec::new();
        if let Ok(ls_dir) = client.file_ls_dir(secret).await {
            collect_nas_items(&ls_dir, &mut items, "storage", true);
        }
        if let Ok(stor) = client.get_user_storage(secret).await {
            collect_storage_roots(&stor, acc.uid, &mut items);
        }
        if let Ok(team) = client.file_team_ls_dir(secret).await {
            collect_nas_items(&team, &mut items, "team", true);
        }
        dedup_nas_items(&mut items);
        return Ok(Json(json!({ "path": "/", "items": items })));
    }

    let resp = client
        .file_ls(req_path, secret)
        .await
        .map_err(ApiError::from_core)?;
    let mut items: Vec<NasFsItem> = Vec::new();
    collect_nas_items(&resp, &mut items, "ls", false);
    dedup_nas_items(&mut items);
    Ok(Json(json!({ "path": req_path, "items": items })))
}

#[derive(Deserialize)]
struct NasMkdirRequest {
    nas_acc_id: i64,
    path: String,
}

async fn post_nas_mkdir(
    State(state): State<AppState>,
    Json(req): Json<NasMkdirRequest>,
) -> Result<Json<Value>, ApiError> {
    if req.path.trim().is_empty() {
        return Err(ApiError::bad_request("path is required"));
    }
    let (client, acc) = get_or_connect_nas_client(&state, req.nas_acc_id).await?;
    let secret = (!acc.secret.is_empty()).then_some(acc.secret.as_str());
    let res = client
        .file_mkdir(req.path.trim(), secret)
        .await
        .map_err(ApiError::from_core)?;
    Ok(Json(json!({ "ok": true, "result": res })))
}

#[derive(Deserialize)]
struct LocalLsQuery {
    #[serde(default)]
    path: String,
}

#[derive(Serialize)]
struct LocalFsItem {
    name: String,
    path: String,
    is_dir: bool,
}

async fn get_local_ls(Query(q): Query<LocalLsQuery>) -> Result<Json<Value>, ApiError> {
    let raw = q.path.trim();
    if raw.is_empty() {
        let mut roots = Vec::new();
        if let Ok(profile) = std::env::var("USERPROFILE") {
            roots.push(LocalFsItem {
                name: "User Profile".to_string(),
                path: profile,
                is_dir: true,
            });
        }
        for letter in b'C'..=b'Z' {
            let drive = format!("{}:\\", letter as char);
            if Path::new(&drive).exists() {
                roots.push(LocalFsItem {
                    name: drive.clone(),
                    path: drive,
                    is_dir: true,
                });
            }
        }
        return Ok(Json(json!({ "path": "", "items": roots })));
    }

    let dir = PathBuf::from(raw);
    if !dir.is_dir() {
        return Err(ApiError::not_found(format!(
            "local directory not found: {raw}"
        )));
    }
    let mut items = Vec::new();
    let mut rd = tokio::fs::read_dir(&dir)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    while let Ok(Some(entry)) = rd.next_entry().await {
        let Ok(ft) = entry.file_type().await else {
            continue;
        };
        if ft.is_dir() {
            items.push(LocalFsItem {
                name: entry.file_name().to_string_lossy().into_owned(),
                path: entry.path().to_string_lossy().into_owned(),
                is_dir: true,
            });
        }
    }
    items.sort_by_key(|a| a.name.to_lowercase());
    Ok(Json(json!({ "path": raw, "items": items })))
}

// ---------------------------------------------------------------------------
// Tasks, Filter Rules & Selective Folder Sync
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct TaskView {
    #[serde(flatten)]
    task: Task,
    filter_rule: FilterRule,
    excluded_folders: Vec<String>,
    runtime_status: i32,
    processing_file_count: u64,
    completed_file_count: u64,
    processing_file_size: u64,
    completed_file_size: u64,
    sync_error_count: u64,
}

async fn get_tasks(State(state): State<AppState>) -> Result<Json<Vec<TaskView>>, ApiError> {
    let tasks = state.store.get_all_tasks().map_err(ApiError::from_core)?;
    let mut out = Vec::with_capacity(tasks.len());
    for task in tasks {
        let filter_rule = state
            .store
            .get_filter_rule_by_task_id(task.id)
            .map_err(ApiError::from_core)?
            .map(|db| FilterRule::from_db(&db))
            .unwrap_or_default();
        let excluded_folders = state
            .store
            .get_folder_filters(task.id)
            .map_err(ApiError::from_core)?;
        let summary = state.engine.get_task_summary(task.id).await;
        let runtime_status = task.status;
        out.push(TaskView {
            task,
            filter_rule,
            excluded_folders,
            runtime_status,
            processing_file_count: summary.processing_file_count,
            completed_file_count: summary.completed_file_count,
            processing_file_size: summary.processing_file_size,
            completed_file_size: summary.completed_file_size,
            sync_error_count: summary.sync_error_count,
        });
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
struct CreateTaskRequest {
    name: String,
    nas_acc_id: i64,
    mode: SyncMode,
    nas_path: String,
    pc_path: String,
    #[serde(default)]
    open_cloud: bool,
    #[serde(default)]
    filter_rule: Option<FilterRule>,
    #[serde(default)]
    excluded_folders: Option<Vec<String>>,
    #[serde(default)]
    paused: bool,
}

async fn post_task(
    State(state): State<AppState>,
    Json(req): Json<CreateTaskRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if req.name.trim().is_empty() || req.nas_path.trim().is_empty() || req.pc_path.trim().is_empty()
    {
        return Err(ApiError::bad_request(
            "name, nas_path, and pc_path are required",
        ));
    }

    let acc = state
        .store
        .get_nas_account_by_id(req.nas_acc_id)
        .map_err(ApiError::from_core)?
        .ok_or_else(|| ApiError::not_found(format!("nas_account {}", req.nas_acc_id)))?;

    let mut rule = req.filter_rule.unwrap_or_default();
    rule.validate_and_normalize()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let open_cloud = req.open_cloud && req.mode.supports_open_cloud();
    let initial_status = if req.paused {
        TaskStatus::Paused.as_i32()
    } else {
        TaskStatus::Init.as_i32()
    };

    let task_id = state
        .store
        .create_task(&TaskEntryCreate {
            name: req.name.trim().to_string(),
            address: acc.address.clone(),
            conn_type: acc.conn_type.clone(),
            uuid: Uuid::new_v4().to_string(),
            identifier: format!("tieren.SyncFile-{}-{}", acc.username, acc.address),
            mode: req.mode,
            nas_path: req.nas_path.trim().to_string(),
            pc_path: req.pc_path.trim().to_string(),
            status: initial_status,
            nas_acc_id: acc.id,
            is_init_sync: 0,
            filter_rule: rule.to_db(),
            open_cloud,
        })
        .map_err(ApiError::from_core)?;

    if let Some(folders) = req.excluded_folders {
        state
            .store
            .set_folder_filters(task_id, &folders)
            .map_err(ApiError::from_core)?;
    }

    if !req.paused {
        if let Err(e) = state.engine.start_task(task_id).await {
            tracing::warn!(task_id, "start_task returned warning: {e}");
        }
    }

    let task = state
        .store
        .get_task(task_id)
        .map_err(ApiError::from_core)?
        .ok_or_else(|| ApiError::not_found("created task missing"))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "ok": true, "task": task })),
    ))
}

#[derive(Deserialize)]
struct UpdateTaskRequest {
    name: String,
    mode: SyncMode,
    #[serde(default)]
    open_cloud: Option<bool>,
    #[serde(default)]
    filter_rule: Option<FilterRule>,
    #[serde(default)]
    excluded_folders: Option<Vec<String>>,
}

async fn put_task(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<UpdateTaskRequest>,
) -> Result<Json<Value>, ApiError> {
    let existing = state
        .store
        .get_task(id)
        .map_err(ApiError::from_core)?
        .ok_or_else(|| ApiError::not_found(format!("task {id}")))?;

    let mut rule = match req.filter_rule {
        Some(r) => r,
        None => state
            .store
            .get_filter_rule_by_task_id(id)
            .map_err(ApiError::from_core)?
            .map(|db| FilterRule::from_db(&db))
            .unwrap_or_default(),
    };
    rule.validate_and_normalize()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let mode_changed = existing.mode != req.mode;
    let effective_open_cloud = req
        .open_cloud
        .map(|oc| oc && req.mode.supports_open_cloud());

    if mode_changed {
        state
            .engine
            .clear_task_data(id)
            .await
            .map_err(ApiError::from_core)?;
    }

    state
        .store
        .update_task(
            id,
            &TaskEntryUpdate {
                name: req.name.trim().to_string(),
                mode: req.mode,
                filter_rule: rule.to_db(),
                open_cloud: effective_open_cloud,
            },
        )
        .map_err(ApiError::from_core)?;

    if let Some(folders) = req.excluded_folders {
        state
            .store
            .set_folder_filters(id, &folders)
            .map_err(ApiError::from_core)?;
    }

    let _ = state.engine.notify_filter_rule_changed(id).await;
    let updated = state
        .store
        .get_task(id)
        .map_err(ApiError::from_core)?
        .ok_or_else(|| ApiError::not_found(format!("task {id}")))?;
    Ok(Json(json!({ "ok": true, "task": updated })))
}

async fn delete_task(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiError> {
    state
        .engine
        .delete_task(id)
        .await
        .map_err(ApiError::from_core)?;
    Ok(Json(json!({ "ok": true })))
}

async fn post_pause_task(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiError> {
    state
        .engine
        .pause_task(id)
        .await
        .map_err(ApiError::from_core)?;
    Ok(Json(json!({ "ok": true })))
}

async fn post_resume_task(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiError> {
    state
        .engine
        .resume_task(id)
        .await
        .map_err(ApiError::from_core)?;
    Ok(Json(json!({ "ok": true })))
}

async fn post_reload_task(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiError> {
    state
        .engine
        .reload_task(id)
        .await
        .map_err(ApiError::from_core)?;
    Ok(Json(json!({ "ok": true })))
}

async fn post_pause_all(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let tasks = state.store.get_all_tasks().map_err(ApiError::from_core)?;
    for task in tasks {
        if task.status != TaskStatus::Paused.as_i32() {
            let _ = state.engine.pause_task(task.id).await;
        }
    }
    Ok(Json(json!({ "ok": true })))
}

async fn post_resume_all(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let tasks = state.store.get_all_tasks().map_err(ApiError::from_core)?;
    for task in tasks {
        if task.status == TaskStatus::Paused.as_i32() {
            let _ = state.engine.resume_task(task.id).await;
        }
    }
    Ok(Json(json!({ "ok": true })))
}

async fn get_task_folders(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Vec<String>>, ApiError> {
    let excluded = state
        .store
        .get_folder_filters(id)
        .map_err(ApiError::from_core)?;
    Ok(Json(excluded))
}

#[derive(Deserialize)]
struct PutFoldersRequest {
    excluded_folders: Vec<String>,
}

async fn put_task_folders(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<PutFoldersRequest>,
) -> Result<Json<Value>, ApiError> {
    state
        .store
        .set_folder_filters(id, &req.excluded_folders)
        .map_err(ApiError::from_core)?;
    let _ = state.engine.reload_task(id).await;
    Ok(Json(json!({ "ok": true, "excluded_folders": req.excluded_folders })))
}

#[derive(Deserialize)]
struct RemoteFoldersQuery {
    #[serde(default)]
    parent: String,
}

async fn get_task_remote_folders(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
    Query(q): Query<RemoteFoldersQuery>,
) -> Result<Json<Vec<FolderLayerInfo>>, ApiError> {
    let task = state
        .store
        .get_task(id)
        .map_err(ApiError::from_core)?
        .ok_or_else(|| ApiError::not_found(format!("task {id}")))?;

    // Prefer NasClient `file.ls` when connected so selective-sync picker works even when task is paused.
    let (client, acc) = get_or_connect_nas_client(&state, task.nas_acc_id).await?;
    let secret = (!acc.secret.is_empty()).then_some(acc.secret.as_str());
    let norm_root = task.nas_path.replace('\\', "/").trim_end_matches('/').to_string();
    let norm_parent = q.parent.replace('\\', "/").trim_matches('/').to_string();
    let target = if norm_parent.is_empty() {
        norm_root.clone()
    } else {
        format!("{norm_root}/{norm_parent}")
    };

    if let Ok(resp) = client.file_ls(&target, secret).await {
        let mut items = Vec::new();
        collect_nas_items(&resp, &mut items, "ls", false);
        let layers = items
            .into_iter()
            .filter(|i| i.is_dir)
            .map(|i| {
                let rel = i
                    .path
                    .replace('\\', "/")
                    .strip_prefix(&norm_root)
                    .unwrap_or(&i.path)
                    .trim_matches('/')
                    .to_string();
                FolderLayerInfo {
                    relative_path: rel,
                    parent_relative_path: norm_parent.clone(),
                    full_path: i.path,
                    name: i.name,
                    source: "nas".to_string(),
                    child_existence: fnsync_proto::models::ChildExistence::Unknown,
                }
            })
            .collect::<Vec<_>>();
        return Ok(Json(layers));
    }

    // Fallback: unused reference check for travel_folder_layer symbol availability.
    let _ = travel_folder_layer;
    Ok(Json(Vec::new()))
}

// ---------------------------------------------------------------------------
// Logs & Settings
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LogsQuery {
    #[serde(default = "default_page")]
    page: u64,
    page_size: Option<u64>,
    #[serde(default)]
    keyword: String,
    task_id: Option<i64>,
    action_code: Option<i32>,
    status: Option<i32>,
}

fn default_page() -> u64 {
    1
}

async fn get_logs(
    State(state): State<AppState>,
    Query(q): Query<LogsQuery>,
) -> Result<Json<fnsync_proto::models::QueryLogsResponse>, ApiError> {
    let resp = state
        .store
        .query_logs(&GetLogsParams {
            page: q.page.max(1),
            page_size: Some(q.page_size.unwrap_or(50).clamp(1, 200)),
            start_time: String::new(),
            end_time: String::new(),
            keyword: q.keyword,
            action_code: q.action_code,
            is_dir: None,
            task_id: q.task_id,
            status: q.status,
        })
        .map_err(ApiError::from_core)?;
    Ok(Json(resp))
}

async fn delete_logs(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let removed = state.store.clear_all_logs().map_err(ApiError::from_core)?;
    Ok(Json(json!({ "ok": true, "removed": removed })))
}

async fn get_settings(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let entries = state
        .store
        .get_all_settings()
        .map_err(ApiError::from_core)?;
    let map = settings_to_map(entries);
    let upload_kbps = map
        .get("global_upload_speed_limit")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(-1);
    let download_kbps = map
        .get("global_download_speed_limit")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(-1);

    Ok(Json(json!({
        "settings": map,
        "upload_limit_kbps": upload_kbps,
        "download_limit_kbps": download_kbps,
        "autostart": is_autostart_enabled(state.config.isolated),
        "isolated": state.config.isolated,
        "pipe_name": state.config.pipe_name,
        "data_dir": state.config.data_dir,
        "runtime_logs": recent_runtime_logs(),
    })))
}

#[derive(Deserialize)]
struct UpdateSettingsRequest {
    upload_limit_kbps: Option<i64>,
    download_limit_kbps: Option<i64>,
    autostart: Option<bool>,
    language: Option<String>,
    theme: Option<String>,
    log_save_day: Option<u64>,
    log_save_size: Option<u64>,
    use_tls: Option<bool>,
    danger_accept_invalid_certs: Option<bool>,
}

async fn put_settings(
    State(state): State<AppState>,
    Json(req): Json<UpdateSettingsRequest>,
) -> Result<Json<Value>, ApiError> {
    if req.upload_limit_kbps.is_some() || req.download_limit_kbps.is_some() {
        let cur_up = state
            .store
            .get_setting("global_upload_speed_limit")
            .ok()
            .flatten()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(-1);
        let cur_down = state
            .store
            .get_setting("global_download_speed_limit")
            .ok()
            .flatten()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(-1);
        let up = req.upload_limit_kbps.unwrap_or(cur_up);
        let down = req.download_limit_kbps.unwrap_or(cur_down);
        state
            .engine
            .update_speed_limits(up, down)
            .map_err(ApiError::from_core)?;
    }

    if let Some(enabled) = req.autostart {
        set_autostart_enabled(state.config.isolated, enabled).map_err(ApiError::bad_request)?;
        state
            .store
            .set_setting("autostart", if enabled && !state.config.isolated { "1" } else { "0" })
            .map_err(ApiError::from_core)?;
    }
    if let Some(ref lang) = req.language {
        state
            .store
            .set_setting("language", lang)
            .map_err(ApiError::from_core)?;
    }
    if let Some(ref theme) = req.theme {
        state
            .store
            .set_setting("theme", theme)
            .map_err(ApiError::from_core)?;
    }
    if let Some(days) = req.log_save_day {
        state
            .store
            .set_setting("log_save_day", &days.to_string())
            .map_err(ApiError::from_core)?;
    }
    if let Some(rows) = req.log_save_size {
        state
            .store
            .set_setting("log_save_size", &rows.to_string())
            .map_err(ApiError::from_core)?;
    }
    if let Some(tls) = req.use_tls {
        state
            .store
            .set_setting("use_tls", if tls { "1" } else { "0" })
            .map_err(ApiError::from_core)?;
    }
    if let Some(insecure) = req.danger_accept_invalid_certs {
        state
            .store
            .set_setting("danger_accept_invalid_certs", if insecure { "1" } else { "0" })
            .map_err(ApiError::from_core)?;
    }

    get_settings(State(state)).await
}

// ---------------------------------------------------------------------------
// NAS JSON response normalization helpers
// ---------------------------------------------------------------------------

fn collect_storage_roots(val: &Value, uid: u64, out: &mut Vec<NasFsItem>) {
    let Some(arr) = val
        .get("stor")
        .or_else(|| val.get("data"))
        .or_else(|| val.get("list"))
        .and_then(|v| v.as_array())
    else {
        return;
    };
    for entry in arr {
        let stor_id = entry
            .get("storId")
            .or_else(|| entry.get("id"))
            .and_then(|v| v.as_i64())
            .unwrap_or(1);
        let name = entry
            .get("name")
            .or_else(|| entry.get("label"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("Storage {stor_id}"));
        let path = entry
            .get("path")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("/vol{stor_id}/{uid}"));
        out.push(NasFsItem {
            name,
            path,
            is_dir: true,
            size: 0,
            source: "storage".to_string(),
        });
    }
}

fn collect_nas_items(val: &Value, out: &mut Vec<NasFsItem>, source: &str, force_dir: bool) {
    let arr_opt = val
        .get("files")
        .or_else(|| val.get("list"))
        .or_else(|| val.get("dirs"))
        .or_else(|| val.get("data"))
        .and_then(|v| v.as_array());
    let Some(arr) = arr_opt else {
        return;
    };
    for item in arr {
        let path = item
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                path.rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&path)
                    .to_string()
            });
        if path.is_empty() && name.is_empty() {
            continue;
        }
        let is_dir = force_dir
            || item
                .get("isDir")
                .or_else(|| item.get("is_dir"))
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| {
                    item.get("type")
                        .and_then(|v| v.as_str())
                        .is_some_and(|t| t.eq_ignore_ascii_case("dir") || t.eq_ignore_ascii_case("folder"))
                });
        let size = item
            .get("size")
            .or_else(|| item.get("fileSize"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        out.push(NasFsItem {
            name,
            path,
            is_dir,
            size,
            source: source.to_string(),
        });
    }
}

fn dedup_nas_items(items: &mut Vec<NasFsItem>) {
    let mut seen = std::collections::HashSet::new();
    items.retain(|i| seen.insert(i.path.clone()));
    items.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
}
