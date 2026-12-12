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

use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use fnsync_core::filter::is_forbidden_drive_root;
use fnsync_core::{
    normalize_direct_address, resolve_direct_target, settings_to_map, travel_folder_layer,
    CoreError, EngineEvent, LoginOutcome, LoginSuccess, NasAccountCreate, NasClient,
    NasClientConfig, Store, SyncEngine, TwoFactorChallenge,
};
use fnsync_proto::models::{
    ConnType, FilterRule, FolderLayerInfo, GetLogsParams, GlobalTasksStatus, LockedFile,
    NasAccount, SyncMode, SyncPrefer, SyncTotalStatus, Task, TaskEntryCreate, TaskEntryUpdate,
    TaskStatus, TrafficStat,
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

/// Pending 2FA verification session waiting for the user's 6-digit TOTP/OTP code.
pub struct Pending2faSession {
    pub client: Arc<NasClient>,
    pub challenge: TwoFactorChallenge,
    pub conn_type: ConnType,
    pub address: String,
    pub username: String,
    pub use_tls: bool,
    pub danger_accept_invalid_certs: bool,
}

/// Shared state for all `axum` API handlers.
#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<SyncEngine>,
    pub store: Store,
    pub config: RuntimeConfig,
    pub nas_clients: Arc<RwLock<HashMap<i64, Arc<NasClient>>>>,
    pub pending_2fa: Arc<RwLock<HashMap<String, Arc<Pending2faSession>>>>,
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
            pending_2fa: Arc::new(RwLock::new(HashMap::new())),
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
        .route("/api/system/info", get(get_system_info))
        .route("/api/system/quit", post(post_system_quit))
        .route("/api/status", get(get_status))
        .route("/api/locked-files", get(get_locked_files))
        .route("/api/events", get(sse_events))
        .route("/api/login", post(post_login))
        .route("/api/login/verify-2fa", post(post_verify_2fa))
        .route("/api/logout", post(post_logout))
        .route("/api/accounts", get(get_accounts))
        .route("/api/accounts/oauth", post(post_accounts_oauth))
        .route("/api/accounts/:id/connection", put(put_account_connection))
        .route(
            "/api/accounts/:id/reload-tasks",
            post(post_reload_account_tasks),
        )
        .route("/api/nas/ls", get(get_nas_ls))
        .route("/api/nas/mkdir", post(post_nas_mkdir))
        .route("/api/local/ls", get(get_local_ls))
        .route("/api/local/check-path", get(get_local_check_path))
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
        .layer(middleware::from_fn(loopback_cors_middleware))
        .with_state(state)
}

fn is_allowed_cors_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if matches!(
        trimmed,
        "http://tauri.localhost" | "https://tauri.localhost" | "tauri://localhost"
    ) {
        return true;
    }
    for prefix in [
        "http://127.0.0.1",
        "https://127.0.0.1",
        "http://localhost",
        "https://localhost",
        "http://[::1]",
        "https://[::1]",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            if rest.is_empty() {
                return true;
            }
            if let Some(port_str) = rest.strip_prefix(':') {
                return !port_str.is_empty() && port_str.parse::<u16>().is_ok();
            }
        }
    }
    false
}

fn apply_cors_headers(headers: &mut axum::http::HeaderMap, origin_header: Option<&HeaderValue>) {
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    match origin_header {
        Some(val) => {
            if let Ok(s) = val.to_str() {
                if is_allowed_cors_origin(s) {
                    if let Ok(echoed) = HeaderValue::from_str(s.trim()) {
                        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, echoed);
                    }
                }
            }
        }
        None => {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            );
        }
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type"),
    );
}

async fn loopback_cors_middleware(req: Request, next: Next) -> Response {
    let origin = req.headers().get(header::ORIGIN).cloned();
    if req.method() == Method::OPTIONS {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::NO_CONTENT;
        apply_cors_headers(resp.headers_mut(), origin.as_ref());
        return resp;
    }

    let mut resp = next.run(req).await;
    apply_cors_headers(resp.headers_mut(), origin.as_ref());
    resp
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
            CoreError::Constraint(m) => {
                if let Some(msg) = m.strip_prefix("path_overlap:") {
                    Self::conflict("path_overlap", msg.trim())
                } else if let Some(msg) = m.strip_prefix("nas_path_duplicate:") {
                    Self::conflict("nas_path_duplicate", msg.trim())
                } else {
                    Self::conflict("constraint", m)
                }
            }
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

async fn get_system_info(State(state): State<AppState>) -> Json<Value> {
    let port = state
        .bind_addr
        .get()
        .map(|addr| addr.port())
        .unwrap_or(state.config.port);
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "arch": std::env::consts::ARCH,
        "data_dir": state.config.data_dir,
        "log_path": state.config.log_path(),
        "port": port,
        "pipe_name": state.config.pipe_name,
        "isolated": state.config.isolated,
    }))
}

async fn post_system_quit(State(state): State<AppState>) -> Json<Value> {
    state.shutdown_notify.notify_waiters();
    Json(json!({ "ok": true }))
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
        SyncTotalStatus::LockedWaiting => "Locked Waiting",
    }
}

async fn get_status(State(state): State<AppState>) -> Json<StatusSnapshot> {
    Json(build_status_snapshot(&state.engine).await)
}

async fn get_locked_files(State(state): State<AppState>) -> Json<Vec<LockedFile>> {
    Json(state.engine.get_locked_files().await)
}

async fn post_reload_account_tasks(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiError> {
    let reloaded = state
        .engine
        .reload_account_tasks(id)
        .await
        .map_err(ApiError::from_core)?;
    Ok(Json(json!({ "ok": true, "reloaded": reloaded })))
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
            let traffic = engine.get_traffic().await;
            let total_status = engine.get_sync_total_status().await;
            (
                "progress",
                json!({
                    "extended_logs": extended_logs,
                    "traffic": traffic,
                    "total_status": total_status as i32,
                    "total_status_label": status_label(total_status),
                }),
            )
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

    let (primary_addr, primary_tls, scheme_explicit) =
        resolve_direct_target(&req.address, req.use_tls).map_err(ApiError::from_core)?;

    tracing::info!(
        address = %primary_addr,
        tls = primary_tls,
        insecure = req.danger_accept_invalid_certs,
        "connecting to NAS direct endpoint"
    );

    let (client, active_addr, active_tls) = match connect_nas_client_with_fallback(
        conn_type,
        &req.address,
        primary_addr,
        primary_tls,
        scheme_explicit,
        req.danger_accept_invalid_certs,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            tracing::warn!(error = %err, "NAS WebSocket connect failed");
            return Err(ApiError::from_core(err));
        }
    };

    let outcome = match client
        .login_password(req.username.trim(), &req.password)
        .await
    {
        Ok(o) => o,
        Err(err) => {
            tracing::warn!(address = %active_addr, error = %err, "NAS user.login failed");
            return Err(ApiError::from_core(err));
        }
    };

    match outcome {
        LoginOutcome::TwoFactorRequired(challenge) => {
            let challenge_id = Uuid::new_v4().to_string();
            let host_name = challenge.host_name.clone();
            let secure_email = challenge.secure_email.clone();
            let is_bound = challenge.is_bound;
            let is_enforced = challenge.is_enforced;
            tracing::info!(
                address = %active_addr,
                is_bound,
                is_enforced,
                "NAS requires 2FA verification"
            );
            state.pending_2fa.write().await.insert(
                challenge_id.clone(),
                Arc::new(Pending2faSession {
                    client: Arc::new(client),
                    challenge,
                    conn_type,
                    address: active_addr.clone(),
                    username: req.username.trim().to_string(),
                    use_tls: active_tls,
                    danger_accept_invalid_certs: req.danger_accept_invalid_certs,
                }),
            );
            Ok(Json(json!({
                "ok": true,
                "twofa_required": true,
                "challenge_id": challenge_id,
                "host_name": host_name,
                "secure_email": secure_email,
                "is_bound": is_bound,
                "is_enforced": is_enforced,
                "address": active_addr,
                "use_tls": active_tls,
            })))
        }
        LoginOutcome::Success(login) => {
            let account = finalize_login_account(
                &state,
                Arc::new(client),
                login,
                conn_type,
                active_addr,
                req.username.trim().to_string(),
                active_tls,
                req.danger_accept_invalid_certs,
            )
            .await?;
            Ok(Json(json!({
                "ok": true,
                "twofa_required": false,
                "account": AccountView::from(account),
            })))
        }
    }
}

#[derive(Deserialize)]
struct Verify2faRequest {
    challenge_id: String,
    code: String,
    #[serde(default = "default_true")]
    trust_device: bool,
}

async fn post_verify_2fa(
    State(state): State<AppState>,
    Json(req): Json<Verify2faRequest>,
) -> Result<Json<Value>, ApiError> {
    if req.challenge_id.trim().is_empty() || req.code.trim().is_empty() {
        return Err(ApiError::bad_request(
            "challenge_id and verification code are required",
        ));
    }
    let session = state
        .pending_2fa
        .read()
        .await
        .get(req.challenge_id.trim())
        .cloned()
        .ok_or_else(|| ApiError::not_found("2FA challenge expired or not found"))?;

    tracing::info!(
        address = %session.address,
        trust_device = req.trust_device,
        "submitting 2FA verification code"
    );

    let login = match session
        .client
        .verify_login_2fa(&session.challenge, req.code.trim(), req.trust_device)
        .await
    {
        Ok(ok) => ok,
        Err(err) => {
            tracing::warn!(address = %session.address, error = %err, "NAS 2FA verify failed");
            return Err(ApiError::from_core(err));
        }
    };

    state
        .pending_2fa
        .write()
        .await
        .remove(req.challenge_id.trim());

    let account = finalize_login_account(
        &state,
        Arc::clone(&session.client),
        login,
        session.conn_type,
        session.address.clone(),
        session.username.clone(),
        session.use_tls,
        session.danger_accept_invalid_certs,
    )
    .await?;

    Ok(Json(json!({
        "ok": true,
        "twofa_required": false,
        "account": AccountView::from(account),
    })))
}

async fn connect_nas_client_with_fallback(
    conn_type: ConnType,
    raw_input: &str,
    primary_addr: String,
    primary_tls: bool,
    scheme_explicit: bool,
    danger_accept_invalid_certs: bool,
) -> Result<(NasClient, String, bool), CoreError> {
    let primary_cfg = NasClientConfig {
        conn_type,
        address: primary_addr.clone(),
        tls: primary_tls,
        danger_accept_invalid_certs,
        request_timeout: Duration::from_secs(20),
        keepalive_interval: Duration::from_secs(30),
    };
    let primary_client = NasClient::new(primary_cfg)?;
    let _ = primary_client.probe_sync_server().await;
    match primary_client.connect_ws().await {
        Ok(()) => Ok((primary_client, primary_addr, primary_tls)),
        Err(first_err) if !scheme_explicit => {
            let fallback_tls = !primary_tls;
            let trimmed = raw_input.trim().trim_end_matches('/');
            let has_port = if trimmed.starts_with('[') {
                trimmed.contains("]:")
            } else {
                trimmed.matches(':').count() == 1
            };
            let fallback_addr = if has_port {
                primary_addr.clone()
            } else {
                normalize_direct_address(trimmed, fallback_tls)?
            };
            tracing::warn!(
                primary = %primary_addr,
                primary_tls,
                fallback = %fallback_addr,
                fallback_tls,
                error = %first_err,
                "primary NAS WS connect failed, retrying fallback scheme"
            );
            let fb_cfg = NasClientConfig {
                conn_type,
                address: fallback_addr.clone(),
                tls: fallback_tls,
                danger_accept_invalid_certs,
                request_timeout: Duration::from_secs(20),
                keepalive_interval: Duration::from_secs(30),
            };
            let fb_client = NasClient::new(fb_cfg)?;
            let _ = fb_client.probe_sync_server().await;
            match fb_client.connect_ws().await {
                Ok(()) => Ok((fb_client, fallback_addr, fallback_tls)),
                Err(second_err) => Err(CoreError::InvalidState(format!(
                    "primary ({primary_addr} tls={primary_tls}): {first_err}; fallback ({fallback_addr} tls={fallback_tls}): {second_err}"
                ))),
            }
        }
        Err(first_err) => Err(first_err),
    }
}

#[allow(clippy::too_many_arguments)]
async fn finalize_login_account(
    state: &AppState,
    client: Arc<NasClient>,
    login: LoginSuccess,
    conn_type: ConnType,
    normalized_addr: String,
    username: String,
    use_tls: bool,
    danger_accept_invalid_certs: bool,
) -> Result<NasAccount, ApiError> {
    let nas_info = match client.fetch_nas_info(Some(&login.decrypted_secret)).await {
        Ok(info) => info,
        Err(err) => {
            tracing::warn!(
                address = %normalized_addr,
                error = %err,
                "fetch_nas_info failed; falling back to login response metadata"
            );
            if login.resp.machine_id.is_empty() {
                return Err(ApiError::from_core(err));
            }
            fnsync_proto::auth::NasInfo {
                machine_id: login.resp.machine_id.clone(),
                host_name: login.resp.host_name.clone(),
                uid: login.resp.uid.unwrap_or(1000),
                trim_version: String::new(),
                os_edition: None,
            }
        }
    };

    let machine_id = if nas_info.machine_id.is_empty() {
        if login.resp.machine_id.is_empty() {
            normalized_addr.clone()
        } else {
            login.resp.machine_id.clone()
        }
    } else {
        nas_info.machine_id.clone()
    };
    let host_name = if !nas_info.host_name.is_empty() {
        nas_info.host_name.clone()
    } else if !login.resp.host_name.is_empty() {
        login.resp.host_name.clone()
    } else {
        normalized_addr.clone()
    };
    let uid = login.resp.uid.unwrap_or(nas_info.uid);
    let computer_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "FnSync-ARM64".into());

    let acc_id = if let Some(existing) = state
        .store
        .get_nas_account_by_nas_id(&machine_id)
        .map_err(ApiError::from_core)?
    {
        state
            .store
            .update_nas_account_by_auth(
                existing.id,
                &username,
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
                nas_id: machine_id,
                uid,
                nas_name: host_name,
                address: normalized_addr.clone(),
                username,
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

    let _ = state
        .store
        .set_setting("use_tls", if use_tls { "1" } else { "0" });
    let _ = state.store.set_setting(
        "danger_accept_invalid_certs",
        if danger_accept_invalid_certs { "1" } else { "0" },
    );

    state.nas_clients.write().await.insert(acc_id, client);

    tracing::info!(acc_id, address = %normalized_addr, "NAS account connected");

    state
        .store
        .get_nas_account_by_id(acc_id)
        .map_err(ApiError::from_core)?
        .ok_or_else(|| ApiError::not_found("created account missing"))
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

#[derive(Deserialize)]
struct OauthAccountRequest {
    conn_type: String,
    address: String,
    token: String,
    secret: String,
    long_token: String,
    #[serde(default)]
    cookie: String,
    uid: u64,
    username: String,
    machine_id: String,
    #[serde(default)]
    nas_name: Option<String>,
}

fn resolve_account_connection_target(
    store: &Store,
    raw_conn_type: &str,
    raw_address: &str,
) -> Result<(ConnType, String), ApiError> {
    let conn_type: ConnType = raw_conn_type
        .trim()
        .parse()
        .map_err(|_| ApiError::bad_request(format!("invalid conn_type: {raw_conn_type}")))?;
    if conn_type == ConnType::FnId {
        return Err(ApiError::from_core(CoreError::UnsupportedFnConnect));
    }

    let raw_addr = raw_address.trim();
    if raw_addr.is_empty() {
        return Err(ApiError::bad_request("address is required"));
    }

    let use_tls = store
        .get_setting("use_tls")
        .ok()
        .flatten()
        .map(|v| v != "0")
        .unwrap_or(true);
    let (normalized_addr, _, _) =
        resolve_direct_target(raw_addr, use_tls).map_err(ApiError::from_core)?;
    Ok((conn_type, normalized_addr))
}

async fn post_accounts_oauth(
    State(state): State<AppState>,
    Json(req): Json<OauthAccountRequest>,
) -> Result<Json<Value>, ApiError> {
    let raw_addr = req.address.trim();
    let username = req.username.trim();
    let machine_id = req.machine_id.trim();
    if raw_addr.is_empty()
        || username.is_empty()
        || req.token.trim().is_empty()
        || machine_id.is_empty()
    {
        return Err(ApiError::bad_request(
            "address, username, token, and machine_id are required",
        ));
    }

    let (conn_type, normalized_addr) =
        resolve_account_connection_target(&state.store, &req.conn_type, raw_addr)?;

    let existing = match state
        .store
        .get_nas_account_by_nas_id(machine_id)
        .map_err(ApiError::from_core)?
    {
        Some(acc) => {
            if acc.uid != req.uid {
                return Err(ApiError::conflict(
                    "account_conflict",
                    "当前NAS已登录，不允许登录其它账号",
                ));
            }
            Some(acc)
        }
        None => match state
            .store
            .get_nas_account_by_address_and_username(&normalized_addr, username)
            .map_err(ApiError::from_core)?
        {
            Some(acc) => Some(acc),
            None if raw_addr != normalized_addr => state
                .store
                .get_nas_account_by_address_and_username(raw_addr, username)
                .map_err(ApiError::from_core)?,
            None => None,
        },
    };

    let acc_id = if let Some(acc) = existing {
        state
            .store
            .update_nas_account_by_auth(
                acc.id,
                username,
                req.token.trim(),
                req.long_token.trim(),
                req.secret.trim(),
                req.cookie.trim(),
            )
            .map_err(ApiError::from_core)?;
        state
            .store
            .update_nas_conn_type(acc.id, conn_type.as_str(), &normalized_addr)
            .map_err(ApiError::from_core)?;
        if let Some(client) = state.nas_clients.write().await.remove(&acc.id) {
            client.close().await;
        }
        acc.id
    } else {
        let nas_name = req
            .nas_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&normalized_addr)
            .to_string();
        let computer_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "FnSync-ARM64".into());
        state
            .store
            .insert_nas_account(&NasAccountCreate {
                nas_id: machine_id.to_string(),
                uid: req.uid,
                nas_name,
                address: normalized_addr,
                username: username.to_string(),
                conn_type: conn_type.as_str().to_string(),
                secret_data: String::new(),
                long_token: req.long_token.trim().to_string(),
                token: req.token.trim().to_string(),
                failed_code: 0,
                pub_key: String::new(),
                secret: req.secret.trim().to_string(),
                si: String::new(),
                computer_name,
                fnos_version: String::new(),
                cookie: req.cookie.trim().to_string(),
            })
            .map_err(ApiError::from_core)?
    };

    let account = state
        .store
        .get_nas_account_by_id(acc_id)
        .map_err(ApiError::from_core)?
        .ok_or_else(|| ApiError::not_found("saved account missing"))?;

    Ok(Json(json!({
        "ok": true,
        "account": AccountView::from(account),
    })))
}

#[derive(Deserialize)]
struct UpdateAccountConnectionRequest {
    conn_type: String,
    address: String,
}

async fn put_account_connection(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<UpdateAccountConnectionRequest>,
) -> Result<Json<Value>, ApiError> {
    let (conn_type, normalized_addr) =
        resolve_account_connection_target(&state.store, &req.conn_type, &req.address)?;

    state
        .store
        .update_nas_conn_type(id, conn_type.as_str(), &normalized_addr)
        .map_err(ApiError::from_core)?;

    if let Some(client) = state.nas_clients.write().await.remove(&id) {
        client.close().await;
    }

    let tasks = state
        .store
        .get_tasks_id_and_status_by_nas_acc_id(id)
        .map_err(ApiError::from_core)?;
    let reload_ids: Vec<i64> = tasks
        .into_iter()
        .filter(|&(_, status)| status != TaskStatus::Paused.as_i32())
        .map(|(task_id, _)| task_id)
        .collect();
    if !reload_ids.is_empty() {
        let engine = Arc::clone(&state.engine);
        tokio::spawn(async move {
            for task_id in reload_ids {
                if let Err(e) = engine.reload_task(task_id).await {
                    tracing::warn!(
                        task_id,
                        acc_id = id,
                        "reload_task after connection update failed: {e}"
                    );
                }
            }
        });
    }

    Ok(Json(json!({ "ok": true })))
}

async fn get_or_connect_nas_client(
    state: &AppState,
    nas_acc_id: i64,
) -> Result<(Arc<NasClient>, NasAccount), ApiError> {
    let mut acc = state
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
        if !acc.long_token.is_empty() {
            match client
                .token_login_fresh(&acc.long_token, &acc.secret)
                .await
            {
                Ok((resp, _fresh_si)) => {
                    let lt = (!resp.long_token.is_empty()).then_some(resp.long_token.as_str());
                    let _ = state.store.update_nas_tokens(acc.id, &resp.token, lt);
                    acc.token = resp.token;
                    if !resp.long_token.is_empty() {
                        acc.long_token = resp.long_token;
                    }
                }
                Err(e) => {
                    tracing::warn!(acc_id = acc.id, error = %e, "NAS token_login_fresh failed on reconnect");
                }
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
            collect_nas_items(&ls_dir, None, acc.uid, &mut items, "storage", true);
        }
        if let Ok(stor) = client.get_user_storage(secret).await {
            collect_storage_roots(&stor, acc.uid, &mut items);
        }
        if let Ok(team) = client.file_team_ls_dir(secret).await {
            collect_nas_items(&team, None, acc.uid, &mut items, "team", true);
        }
        dedup_nas_items(&mut items);
        return Ok(Json(json!({ "path": "/", "parent": "", "items": items })));
    }

    let norm_req = format!("/{}", req_path.trim_matches('/'));
    let rpc_path = norm_req.trim_start_matches('/');
    let resp = client
        .file_ls(rpc_path, secret)
        .await
        .map_err(ApiError::from_core)?;
    let mut items: Vec<NasFsItem> = Vec::new();
    collect_nas_items(&resp, Some(&norm_req), acc.uid, &mut items, "ls", false);
    dedup_nas_items(&mut items);
    let parent = compute_nas_parent(&norm_req);
    Ok(Json(json!({ "path": norm_req, "parent": parent, "items": items })))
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
    let parent = dir
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(Json(json!({ "path": raw, "parent": parent, "items": items })))
}

#[derive(Deserialize)]
struct CheckPathQuery {
    #[serde(default)]
    path: String,
    #[serde(default)]
    open_cloud: bool,
}

async fn get_local_check_path(Query(q): Query<CheckPathQuery>) -> Json<Value> {
    Json(json!({
        "forbidden_drive_root": is_forbidden_drive_root(&q.path, q.open_cloud),
    }))
}

// ---------------------------------------------------------------------------
// Tasks, Filter Rules & Selective Folder Sync
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct TaskView {
    #[serde(flatten)]
    task: Task,
    nas_name: String,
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
    let accounts = state
        .store
        .get_all_nas_accounts()
        .map_err(ApiError::from_core)?;
    let account_names: HashMap<i64, String> = accounts
        .into_iter()
        .map(|acc| (acc.id, acc.nas_name))
        .collect();

    let mut out = Vec::with_capacity(tasks.len());
    for task in tasks {
        let nas_name = account_names
            .get(&task.nas_acc_id)
            .cloned()
            .unwrap_or_default();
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
        let runtime_status = state
            .engine
            .get_task_live_status(task.id)
            .await
            .map(|s| s.as_i32())
            .unwrap_or(task.status);
        out.push(TaskView {
            task,
            nas_name,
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
    open_mirror: bool,
    #[serde(default)]
    filter_rule: Option<FilterRule>,
    #[serde(default)]
    excluded_folders: Option<Vec<String>>,
    #[serde(default)]
    paused: bool,
}

fn normalize_nas_path_for_dup_check(path: &str) -> String {
    let norm = path.trim().replace('\\', "/");
    let trimmed = norm.trim_end_matches('/');
    if trimmed.is_empty() && norm.starts_with('/') {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn validate_task_paths_unique(
    tasks: &[Task],
    exclude_task_id: Option<i64>,
    nas_acc_id: i64,
    pc_path: &str,
    nas_path: &str,
) -> Result<(), ApiError> {
    let target_nas = normalize_nas_path_for_dup_check(nas_path);
    for other in tasks {
        if Some(other.id) == exclude_task_id {
            continue;
        }
        if fnsync_core::engine::paths_overlap_windows(pc_path, &other.pc_path) {
            return Err(ApiError::conflict(
                "path_overlap",
                format!(
                    "本地文件夹 '{}' 与已有同步任务「{}」('{}') 重叠，请选择其他目录",
                    pc_path, other.name, other.pc_path
                ),
            ));
        }
        if other.nas_acc_id == nas_acc_id
            && !target_nas.is_empty()
            && normalize_nas_path_for_dup_check(&other.nas_path) == target_nas
        {
            return Err(ApiError::conflict(
                "nas_path_duplicate",
                format!(
                    "NAS 目录 '{}' 已绑定到同步任务「{}」",
                    nas_path, other.name
                ),
            ));
        }
    }
    Ok(())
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
    if is_forbidden_drive_root(req.pc_path.trim(), req.open_cloud) {
        return Err(ApiError::bad_request(
            "请勿选择磁盘根目录作为同步目录",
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

    let existing_tasks = state.store.get_all_tasks().map_err(ApiError::from_core)?;
    validate_task_paths_unique(
        &existing_tasks,
        None,
        acc.id,
        req.pc_path.trim(),
        req.nas_path.trim(),
    )?;

    let open_cloud = req.open_cloud && req.mode.supports_open_cloud();
    let open_mirror = req.open_mirror && !req.mode.supports_open_cloud();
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
            open_mirror,
        })
        .map_err(ApiError::from_core)?;

    if let Some(folders) = req.excluded_folders {
        state
            .store
            .set_folder_filters(task_id, &folders)
            .map_err(ApiError::from_core)?;
    }

    if !req.paused {
        let engine = Arc::clone(&state.engine);
        tokio::spawn(async move {
            if let Err(e) = engine.start_task(task_id).await {
                tracing::warn!(task_id, "background start_task returned warning: {e}");
            }
        });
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
    open_mirror: Option<bool>,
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
    if state.engine.get_task_live_status(id).await == Some(TaskStatus::Syncing) {
        return Err(ApiError::conflict(
            "task_syncing",
            "任务正在同步，请先暂停任务再修改设置",
        ));
    }

    let existing = state
        .store
        .get_task(id)
        .map_err(ApiError::from_core)?
        .ok_or_else(|| ApiError::not_found(format!("task {id}")))?;

    let all_tasks = state.store.get_all_tasks().map_err(ApiError::from_core)?;
    validate_task_paths_unique(
        &all_tasks,
        Some(id),
        existing.nas_acc_id,
        &existing.pc_path,
        &existing.nas_path,
    )?;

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
    let effective_open_mirror = req
        .open_mirror
        .map(|m| m && !req.mode.supports_open_cloud());
    let mirror_widened = existing.open_mirror == 0 && effective_open_mirror == Some(true);

    if mode_changed || mirror_widened {
        tracing::info!(
            task_id = id,
            mode_changed,
            mirror_widened,
            "sync config changed; deletion propagation widened or mode changed, clearing baselines and re-merging as first sync"
        );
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
                open_mirror: effective_open_mirror,
            },
        )
        .map_err(ApiError::from_core)?;

    if let Some(folders) = req.excluded_folders {
        state
            .store
            .set_folder_filters(id, &folders)
            .map_err(ApiError::from_core)?;
    }

    let engine = Arc::clone(&state.engine);
    tokio::spawn(async move {
        let _ = engine.notify_filter_rule_changed(id).await;
    });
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
    let _task = state
        .store
        .get_task(id)
        .map_err(ApiError::from_core)?
        .ok_or_else(|| ApiError::not_found(format!("task {id}")))?;
    let engine = Arc::clone(&state.engine);
    tokio::spawn(async move {
        if let Err(e) = engine.resume_task(id).await {
            tracing::warn!(task_id = id, "background resume_task failed: {e}");
        }
    });
    Ok(Json(json!({ "ok": true })))
}

async fn post_reload_task(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiError> {
    let _task = state
        .store
        .get_task(id)
        .map_err(ApiError::from_core)?
        .ok_or_else(|| ApiError::not_found(format!("task {id}")))?;
    let engine = Arc::clone(&state.engine);
    tokio::spawn(async move {
        if let Err(e) = engine.reload_task(id).await {
            tracing::warn!(task_id = id, "background reload_task failed: {e}");
        }
    });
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
    let paused_ids: Vec<i64> = tasks
        .into_iter()
        .filter(|t| t.status == TaskStatus::Paused.as_i32())
        .map(|t| t.id)
        .collect();
    if !paused_ids.is_empty() {
        let engine = Arc::clone(&state.engine);
        tokio::spawn(async move {
            for task_id in paused_ids {
                if let Err(e) = engine.resume_task(task_id).await {
                    tracing::warn!(task_id, "background resume_task failed: {e}");
                }
            }
        });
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
    let engine = Arc::clone(&state.engine);
    tokio::spawn(async move {
        let _ = engine.reload_task(id).await;
    });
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

    if let Ok(resp) = client.file_ls(target.trim_start_matches('/'), secret).await {
        let mut items = Vec::new();
        collect_nas_items(&resp, Some(&target), acc.uid, &mut items, "ls", false);
        let layers = items
            .into_iter()
            .filter(|i| i.is_dir)
            .filter_map(|i| {
                let rel = i
                    .path
                    .replace('\\', "/")
                    .strip_prefix(&norm_root)
                    .unwrap_or(&i.path)
                    .trim_matches('/')
                    .to_string();
                if rel.is_empty() || rel == norm_parent {
                    return None;
                }
                Some(FolderLayerInfo {
                    relative_path: rel,
                    parent_relative_path: norm_parent.clone(),
                    full_path: i.path,
                    name: i.name,
                    source: "nas".to_string(),
                    child_existence: fnsync_proto::models::ChildExistence::Unknown,
                })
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

#[derive(Serialize)]
struct EnrichedLogRow {
    #[serde(flatten)]
    log: fnsync_proto::models::LogRow,
    local_path: Option<String>,
}

#[derive(Serialize)]
struct EnrichedQueryLogsResponse {
    total: u64,
    list: Vec<EnrichedLogRow>,
}

fn resolve_log_local_path(pc_path: &str, entry_path: &str) -> Option<String> {
    let base = pc_path.trim();
    if base.is_empty() {
        return None;
    }
    let rel_norm = entry_path
        .trim()
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_string();
    if rel_norm.is_empty() {
        return Some(base.to_string());
    }
    let mut joined = PathBuf::from(base);
    for seg in rel_norm.split('/').filter(|s| !s.is_empty() && *s != ".") {
        if seg == ".." {
            continue;
        }
        joined.push(seg);
    }
    Some(joined.to_string_lossy().into_owned())
}

async fn get_logs(
    State(state): State<AppState>,
    Query(q): Query<LogsQuery>,
) -> Result<Json<EnrichedQueryLogsResponse>, ApiError> {
    let store = state.store.clone();
    let params = GetLogsParams {
        page: q.page.max(1),
        page_size: Some(q.page_size.unwrap_or(50).clamp(1, 200)),
        start_time: String::new(),
        end_time: String::new(),
        keyword: q.keyword,
        action_code: q.action_code,
        is_dir: None,
        task_id: q.task_id,
        status: q.status,
    };
    let (resp, task_pc_paths) = tokio::task::spawn_blocking(move || {
        let resp = store.query_logs(&params)?;
        let task_pc_paths: HashMap<i64, String> = store
            .get_all_tasks()?
            .into_iter()
            .map(|t| (t.id, t.pc_path))
            .collect();
        Ok::<_, CoreError>((resp, task_pc_paths))
    })
    .await
    .map_err(|e| ApiError::from_core(CoreError::InvalidState(format!("get_logs join error: {e}"))))?
    .map_err(ApiError::from_core)?;
    let list = resp
        .list
        .into_iter()
        .map(|log| {
            let local_path = task_pc_paths
                .get(&log.task_id)
                .and_then(|pc_path| resolve_log_local_path(pc_path, &log.path));
            EnrichedLogRow { log, local_path }
        })
        .collect();
    Ok(Json(EnrichedQueryLogsResponse {
        total: resp.total,
        list,
    }))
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

    let sync_prefer = state.store.get_sync_prefer().unwrap_or_default();

    Ok(Json(json!({
        "settings": map,
        "upload_limit_kbps": upload_kbps,
        "download_limit_kbps": download_kbps,
        "sync_prefer": sync_prefer.as_str(),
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
    sync_prefer: Option<String>,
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
    if let Some(ref prefer_raw) = req.sync_prefer {
        let prefer = prefer_raw
            .parse::<SyncPrefer>()
            .map_err(|_| ApiError::bad_request("sync_prefer must be 'remote' or 'local'"))?;
        state
            .store
            .set_setting("sync_prefer", prefer.as_str())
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

fn compute_nas_parent(norm_path: &str) -> String {
    let trimmed = norm_path.trim_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    match trimmed.rsplit_once('/') {
        Some((p, _)) if !p.is_empty() => format!("/{p}"),
        _ => "/".to_string(),
    }
}

fn json_flag_true(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| v.as_i64().is_some_and(|n| n != 0))
}

fn collect_nas_items(
    val: &Value,
    parent_path: Option<&str>,
    uid: u64,
    out: &mut Vec<NasFsItem>,
    source: &str,
    force_dir: bool,
) {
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
        let raw_path = item
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                raw_path
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(raw_path)
                    .to_string()
            });
        let path = if !raw_path.is_empty() {
            if raw_path.starts_with('/') {
                raw_path.to_string()
            } else {
                format!("/{raw_path}")
            }
        } else if name.is_empty() {
            String::new()
        } else if source == "team" {
            let v = item.get("v").and_then(|x| x.as_i64()).unwrap_or(1);
            format!("/vol{v}/@team/{name}")
        } else if let Some(parent) = parent_path {
            let base = parent.trim_end_matches('/');
            if base.is_empty() {
                format!("/{name}")
            } else {
                format!("{base}/{name}")
            }
        } else if let Some(v) = item.get("v").and_then(|x| x.as_i64()) {
            format!("/vol{v}/{uid}/{name}")
        } else {
            format!("/{name}")
        };

        if path.is_empty() && name.is_empty() {
            continue;
        }
        let is_dir = force_dir
            || item
                .get("dir")
                .or_else(|| item.get("isDir"))
                .or_else(|| item.get("is_dir"))
                .is_some_and(json_flag_true)
            || item
                .get("type")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.eq_ignore_ascii_case("dir") || t.eq_ignore_ascii_case("folder"));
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

#[cfg(test)]
mod tests {
    use super::*;
    use fnsync_core::Store;
    use tempfile::TempDir;

    async fn spawn_test_server() -> (TempDir, AppState, String) {
        let dir = TempDir::new().unwrap();
        let store = Store::open_in_memory().unwrap();
        let engine = Arc::new(SyncEngine::with_store(store));
        let config = RuntimeConfig {
            data_dir: dir.path().to_path_buf(),
            port: 0,
            pipe_name: r"\\.\pipe\FnSyncWebUnitTest".to_string(),
            isolated: true,
            no_tray: true,
            autostart: false,
            open_browser: false,
            explicit_aumid: None,
            sync_root_prefix: None,
        };
        let shutdown = Arc::new(Notify::new());
        let state = AppState::new(engine, config, shutdown);
        let (addr, _handle) = bind_web_server(state.clone(), 0).await.unwrap();
        let base = format!("http://127.0.0.1:{}", addr.port());
        (dir, state, base)
    }

    #[tokio::test]
    async fn cors_preflight_and_get_origin_echo_and_wildcard() {
        let (_dir, state, base) = spawn_test_server().await;
        let client = reqwest::Client::new();

        for origin in [
            "http://tauri.localhost",
            "https://tauri.localhost",
            "tauri://localhost",
            "http://127.0.0.1:1420",
            "http://localhost:5173",
        ] {
            let preflight = client
                .request(reqwest::Method::OPTIONS, format!("{base}/api/tasks"))
                .header("Origin", origin)
                .header("Access-Control-Request-Method", "POST")
                .send()
                .await
                .unwrap();
            assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
            assert_eq!(
                preflight
                    .headers()
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok()),
                Some(origin)
            );
            assert_eq!(
                preflight
                    .headers()
                    .get("access-control-allow-methods")
                    .and_then(|v| v.to_str().ok()),
                Some("GET, POST, PUT, DELETE, OPTIONS")
            );
            assert_eq!(
                preflight
                    .headers()
                    .get("access-control-allow-headers")
                    .and_then(|v| v.to_str().ok()),
                Some("Content-Type")
            );

            let get_resp = client
                .get(format!("{base}/api/health"))
                .header("Origin", origin)
                .send()
                .await
                .unwrap();
            assert_eq!(get_resp.status(), StatusCode::OK);
            assert_eq!(
                get_resp
                    .headers()
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok()),
                Some(origin)
            );
        }

        // Without Origin header, fallback to `*`.
        let no_origin = client.get(format!("{base}/api/health")).send().await.unwrap();
        assert_eq!(
            no_origin
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );

        // Untrusted origin does not receive Allow-Origin.
        let untrusted = client
            .get(format!("{base}/api/health"))
            .header("Origin", "https://example.com")
            .send()
            .await
            .unwrap();
        assert!(untrusted
            .headers()
            .get("access-control-allow-origin")
            .is_none());

        state.shutdown_notify.notify_waiters();
    }

    #[tokio::test]
    async fn system_info_returns_expected_runtime_metadata() {
        let (dir, state, base) = spawn_test_server().await;
        let client = reqwest::Client::new();

        let info: Value = client
            .get(format!("{base}/api/system/info"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(info["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(info["arch"], std::env::consts::ARCH);
        assert_eq!(info["data_dir"], dir.path().to_string_lossy().as_ref());
        assert_eq!(
            info["log_path"],
            dir.path().join("fnsync.log").to_string_lossy().as_ref()
        );
        assert_eq!(info["port"], state.bind_addr.get().unwrap().port());
        assert_eq!(info["pipe_name"], r"\\.\pipe\FnSyncWebUnitTest");
        assert_eq!(info["isolated"], true);

        state.shutdown_notify.notify_waiters();
    }

    #[tokio::test]
    async fn oauth_and_update_account_connection_cascade_to_tasks() {
        let (dir, state, base) = spawn_test_server().await;
        let client = reqwest::Client::new();

        let oauth_resp = client
            .post(format!("{base}/api/accounts/oauth"))
            .json(&json!({
                "conn_type": "ip",
                "address": "127.0.0.1:5667",
                "token": "test-tok-1",
                "secret": "test-sec-1",
                "long_token": "test-lt-1",
                "cookie": "sid=abc",
                "uid": 1000,
                "username": "tester",
                "machine_id": "machine-test-01",
                "nas_name": "TestNAS"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(oauth_resp.status(), StatusCode::OK);
        let oauth_json: Value = oauth_resp.json().await.unwrap();
        assert_eq!(oauth_json["ok"], true);
        let acc_id = oauth_json["account"]["id"].as_i64().unwrap();
        assert_eq!(oauth_json["account"]["nas_name"], "TestNAS");

        // Upsert existing account by machine_id with updated token.
        let oauth_upsert: Value = client
            .post(format!("{base}/api/accounts/oauth"))
            .json(&json!({
                "conn_type": "ip",
                "address": "127.0.0.1:5667",
                "token": "test-tok-2",
                "secret": "test-sec-2",
                "long_token": "test-lt-2",
                "uid": 1000,
                "username": "tester",
                "machine_id": "machine-test-01"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(oauth_upsert["account"]["id"], acc_id);

        // Create a paused task under this account and check GET /api/tasks includes nas_name.
        let pc_dir = dir.path().join("SyncFolder");
        std::fs::create_dir_all(&pc_dir).unwrap();
        let task_resp: Value = client
            .post(format!("{base}/api/tasks"))
            .json(&json!({
                "name": "Docs",
                "nas_acc_id": acc_id,
                "mode": "bisynchronous",
                "nas_path": "/vol1/1000/Docs",
                "pc_path": pc_dir.to_string_lossy(),
                "paused": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let task_id = task_resp["task"]["id"].as_i64().unwrap();

        let tasks_before: Vec<Value> = client
            .get(format!("{base}/api/tasks"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tasks_before.len(), 1);
        assert_eq!(tasks_before[0]["nas_name"], "TestNAS");

        // Update account connection type & address and verify cascade to account and task.
        let conn_resp = client
            .put(format!("{base}/api/accounts/{acc_id}/connection"))
            .json(&json!({
                "conn_type": "host",
                "address": "nas.example.test:5667"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(conn_resp.status(), StatusCode::OK);
        let conn_json: Value = conn_resp.json().await.unwrap();
        assert_eq!(conn_json["ok"], true);

        let updated_acc = state.store.get_nas_account_by_id(acc_id).unwrap().unwrap();
        assert_eq!(updated_acc.conn_type, "host");
        assert_eq!(updated_acc.address, "nas.example.test:5667");

        let updated_task = state.store.get_task(task_id).unwrap().unwrap();
        assert_eq!(updated_task.conn_type, "host");
        assert_eq!(updated_task.address, "nas.example.test:5667");

        // Reject fnid and return 404 for missing account id.
        let fnid_resp = client
            .put(format!("{base}/api/accounts/{acc_id}/connection"))
            .json(&json!({ "conn_type": "fnid", "address": "demo-fnid" }))
            .send()
            .await
            .unwrap();
        assert_eq!(fnid_resp.status(), StatusCode::BAD_REQUEST);

        let missing_resp = client
            .put(format!("{base}/api/accounts/99999/connection"))
            .json(&json!({ "conn_type": "ip", "address": "127.0.0.1:5667" }))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

        state.shutdown_notify.notify_waiters();
    }

    #[tokio::test]
    async fn system_quit_notifies_shutdown_and_returns_ok() {
        let (_dir, state, base) = spawn_test_server().await;
        let client = reqwest::Client::new();

        let waiter = tokio::spawn({
            let shutdown = Arc::clone(&state.shutdown_notify);
            async move {
                shutdown.notified().await;
            }
        });
        // Let the spawned waiter register on `Notify` before firing the request.
        tokio::task::yield_now().await;

        let resp = client
            .post(format!("{base}/api/system/quit"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body, json!({ "ok": true }));

        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("shutdown_notify should wake waiter")
            .unwrap();
    }

    #[tokio::test]
    async fn progress_event_includes_traffic_and_total_status() {
        let store = Store::open_in_memory().unwrap();
        let engine = SyncEngine::with_store(store);
        let ev = EngineEvent::Progress {
            extended_logs: vec![fnsync_proto::models::ExtendedLog {
                name: "demo.bin".to_string(),
                path: "sub/demo.bin".to_string(),
                is_dir: 0,
                file_size: Some(1024),
                progress: Some(0.5),
                status: 2,
                created_at: 1_700_000_000_000,
                failed_code: 0,
                action_code: 1,
            }],
        };

        let (name, payload) = serialize_engine_event(&engine, ev).await;
        assert_eq!(name, "progress");
        let parsed: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(parsed["extended_logs"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["extended_logs"][0]["name"], "demo.bin");
        assert!(parsed["traffic"]["tx"].is_u64());
        assert!(parsed["traffic"]["rx"].is_u64());
        assert_eq!(parsed["total_status"], SyncTotalStatus::NoTask as i32);
        assert_eq!(parsed["total_status_label"], "No Tasks");
    }

    #[tokio::test]
    async fn get_logs_includes_computed_local_path() {
        let (dir, state, base) = spawn_test_server().await;
        let client = reqwest::Client::new();

        let acc_id = state
            .store
            .insert_nas_account(&NasAccountCreate {
                nas_id: "machine-log-test".into(),
                uid: 1000,
                nas_name: "TestNAS".into(),
                address: "127.0.0.1:5667".into(),
                username: "tester".into(),
                conn_type: "ip".into(),
                secret_data: String::new(),
                long_token: "lt".into(),
                token: "tk".into(),
                failed_code: 0,
                pub_key: String::new(),
                secret: "sec".into(),
                si: String::new(),
                computer_name: "PC".into(),
                fnos_version: String::new(),
                cookie: String::new(),
            })
            .unwrap();
        let pc_dir = dir.path().join("DocsSync");
        std::fs::create_dir_all(&pc_dir).unwrap();
        let task_id = state
            .store
            .create_task(&TaskEntryCreate {
                name: "Docs".into(),
                address: "127.0.0.1:5667".into(),
                conn_type: "ip".into(),
                uuid: Uuid::new_v4().to_string(),
                identifier: "id".into(),
                mode: SyncMode::Bisynchronous,
                nas_path: "/vol1/1000/Docs".into(),
                pc_path: pc_dir.to_string_lossy().into_owned(),
                status: TaskStatus::Paused.as_i32(),
                nas_acc_id: acc_id,
                is_init_sync: 0,
                filter_rule: FilterRule::default().to_db(),
                open_cloud: false,
                open_mirror: false,
            })
            .unwrap();

        state
            .store
            .insert_log(&fnsync_proto::models::LogEntry {
                task_id,
                action_code: 1,
                is_dir: 0,
                name: "report.pdf".into(),
                path: "/nested/dir/report.pdf".into(),
                status: 1,
                failed_code: 0,
                failed_text: None,
                sync_folder: "Docs".into(),
                payload: None,
            })
            .unwrap();
        state
            .store
            .insert_log(&fnsync_proto::models::LogEntry {
                task_id: 99999,
                action_code: 2,
                is_dir: 0,
                name: "orphan.txt".into(),
                path: "orphan.txt".into(),
                status: 1,
                failed_code: 0,
                failed_text: None,
                sync_folder: "Gone".into(),
                payload: None,
            })
            .unwrap();

        let logs_json: Value = client
            .get(format!("{base}/api/logs?page=1&page_size=20"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(logs_json["total"], 2);
        let list = logs_json["list"].as_array().unwrap();
        let matched = list.iter().find(|r| r["name"] == "report.pdf").unwrap();
        let expected_local = pc_dir
            .join("nested")
            .join("dir")
            .join("report.pdf")
            .to_string_lossy()
            .into_owned();
        assert_eq!(matched["local_path"], expected_local);

        let orphan = list.iter().find(|r| r["name"] == "orphan.txt").unwrap();
        assert!(orphan["local_path"].is_null());

        state.shutdown_notify.notify_waiters();
    }

    #[tokio::test]
    async fn post_task_rejects_overlapping_pc_path_and_duplicate_nas_path_with_409() {
        let (dir, state, base) = spawn_test_server().await;
        let client = reqwest::Client::new();

        let acc_id = state
            .store
            .insert_nas_account(&NasAccountCreate {
                nas_id: "machine-dup-test".into(),
                uid: 1000,
                nas_name: "TestNAS".into(),
                address: "127.0.0.1:5667".into(),
                username: "tester".into(),
                conn_type: "ip".into(),
                secret_data: String::new(),
                long_token: "lt".into(),
                token: "tk".into(),
                failed_code: 0,
                pub_key: String::new(),
                secret: "sec".into(),
                si: String::new(),
                computer_name: "PC".into(),
                fnos_version: String::new(),
                cookie: String::new(),
            })
            .unwrap();
        let music_dir = dir.path().join("Music");
        let sub_dir = music_dir.join("Sub");
        let other_local = dir.path().join("OtherLocal");
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::create_dir_all(&other_local).unwrap();

        state
            .store
            .create_task(&TaskEntryCreate {
                name: "Music".into(),
                address: "127.0.0.1:5667".into(),
                conn_type: "ip".into(),
                uuid: Uuid::new_v4().to_string(),
                identifier: "id".into(),
                mode: SyncMode::Bisynchronous,
                nas_path: "/vol2/1000/sync/Music".into(),
                pc_path: music_dir.to_string_lossy().into_owned(),
                status: TaskStatus::Paused.as_i32(),
                nas_acc_id: acc_id,
                is_init_sync: 0,
                filter_rule: FilterRule::default().to_db(),
                open_cloud: false,
                open_mirror: false,
            })
            .unwrap();

        // Exact duplicate local path -> 409 path_overlap
        let resp_exact = client
            .post(format!("{base}/api/tasks"))
            .json(&json!({
                "name": "DupExact",
                "nas_acc_id": acc_id,
                "mode": "bisynchronous",
                "nas_path": "/vol2/1000/sync/Other",
                "pc_path": music_dir.to_string_lossy().into_owned(),
                "paused": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_exact.status(), reqwest::StatusCode::CONFLICT);
        let body_exact: Value = resp_exact.json().await.unwrap();
        assert_eq!(body_exact["error"], "path_overlap");

        // Nested child local path -> 409 path_overlap
        let resp_child = client
            .post(format!("{base}/api/tasks"))
            .json(&json!({
                "name": "DupChild",
                "nas_acc_id": acc_id,
                "mode": "bisynchronous",
                "nas_path": "/vol2/1000/sync/Other2",
                "pc_path": sub_dir.to_string_lossy().into_owned(),
                "paused": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_child.status(), reqwest::StatusCode::CONFLICT);

        // Parent local path -> 409 path_overlap
        let resp_parent = client
            .post(format!("{base}/api/tasks"))
            .json(&json!({
                "name": "DupParent",
                "nas_acc_id": acc_id,
                "mode": "bisynchronous",
                "nas_path": "/vol2/1000/sync/Other3",
                "pc_path": dir.path().to_string_lossy().into_owned(),
                "paused": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_parent.status(), reqwest::StatusCode::CONFLICT);

        // Distinct local path + duplicate NAS path -> 409 nas_path_duplicate
        let resp_nas = client
            .post(format!("{base}/api/tasks"))
            .json(&json!({
                "name": "DupNas",
                "nas_acc_id": acc_id,
                "mode": "bisynchronous",
                "nas_path": "/vol2/1000/sync/Music/",
                "pc_path": other_local.to_string_lossy().into_owned(),
                "paused": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_nas.status(), reqwest::StatusCode::CONFLICT);
        let body_nas: Value = resp_nas.json().await.unwrap();
        assert_eq!(body_nas["error"], "nas_path_duplicate");

        assert_eq!(state.store.get_all_tasks().unwrap().len(), 1);
        state.shutdown_notify.notify_waiters();
    }

    #[tokio::test]
    async fn resume_and_reload_return_404_when_missing_and_post_task_returns_promptly() {
        let (dir, state, base) = spawn_test_server().await;
        let client = reqwest::Client::new();

        let resp_resume_missing = client
            .post(format!("{base}/api/tasks/99999/resume"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_resume_missing.status(), reqwest::StatusCode::NOT_FOUND);

        let resp_reload_missing = client
            .post(format!("{base}/api/tasks/99999/reload"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_reload_missing.status(), reqwest::StatusCode::NOT_FOUND);

        let acc_id = state
            .store
            .insert_nas_account(&NasAccountCreate {
                nas_id: "machine-async-create".into(),
                uid: 1000,
                nas_name: "TestNAS".into(),
                address: "127.0.0.1:5667".into(),
                username: "tester".into(),
                conn_type: "ip".into(),
                secret_data: String::new(),
                long_token: "lt".into(),
                token: "tk".into(),
                failed_code: 0,
                pub_key: String::new(),
                secret: "sec".into(),
                si: String::new(),
                computer_name: "PC".into(),
                fnos_version: String::new(),
                cookie: String::new(),
            })
            .unwrap();
        let sync_dir = dir.path().join("AsyncCreateDir");
        std::fs::create_dir_all(&sync_dir).unwrap();

        let started = std::time::Instant::now();
        let resp_create = client
            .post(format!("{base}/api/tasks"))
            .json(&json!({
                "name": "AsyncCreate",
                "nas_acc_id": acc_id,
                "mode": "bisynchronous",
                "nas_path": "/vol2/1000/sync/AsyncCreate",
                "pc_path": sync_dir.to_string_lossy().into_owned(),
                "open_cloud": false,
                "paused": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_create.status(), reqwest::StatusCode::CREATED);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "POST /api/tasks should return promptly instead of blocking on network/reconcile"
        );

        state.shutdown_notify.notify_waiters();
    }

    #[tokio::test]
    async fn oauth_rejects_different_uid_for_same_machine_id_with_409() {
        let (_dir, state, base) = spawn_test_server().await;
        let client = reqwest::Client::new();

        let first = client
            .post(format!("{base}/api/accounts/oauth"))
            .json(&json!({
                "conn_type": "ip",
                "address": "127.0.0.1:5667",
                "token": "tok-alice",
                "secret": "sec-alice",
                "long_token": "lt-alice",
                "uid": 1000,
                "username": "alice",
                "machine_id": "machine-conflict-01",
                "nas_name": "TestNAS"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);

        let conflict = client
            .post(format!("{base}/api/accounts/oauth"))
            .json(&json!({
                "conn_type": "ip",
                "address": "127.0.0.1:5667",
                "token": "tok-bob",
                "secret": "sec-bob",
                "long_token": "lt-bob",
                "uid": 1001,
                "username": "bob",
                "machine_id": "machine-conflict-01",
                "nas_name": "TestNAS"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        let body: Value = conflict.json().await.unwrap();
        assert_eq!(body["error"], "account_conflict");
        assert_eq!(body["message"], "当前NAS已登录，不允许登录其它账号");

        let stored = state
            .store
            .get_nas_account_by_nas_id("machine-conflict-01")
            .unwrap()
            .unwrap();
        assert_eq!(stored.uid, 1000);
        assert_eq!(stored.username, "alice");

        state.shutdown_notify.notify_waiters();
    }

    #[test]
    fn constraint_error_prefixes_map_to_conflict_codes() {
        let overlap = ApiError::from_core(CoreError::Constraint(
            "path_overlap: directory overlaps".to_string(),
        ));
        assert_eq!(overlap.status, StatusCode::CONFLICT);
        assert_eq!(overlap.code, "path_overlap");
        assert_eq!(overlap.message, "directory overlaps");

        let dup = ApiError::from_core(CoreError::Constraint(
            "nas_path_duplicate: nas dir bound".to_string(),
        ));
        assert_eq!(dup.status, StatusCode::CONFLICT);
        assert_eq!(dup.code, "nas_path_duplicate");
        assert_eq!(dup.message, "nas dir bound");
    }

    #[tokio::test]
    async fn endpoints_026_check_path_locked_files_and_sync_prefer_work() {
        let (_dir, state, base) = spawn_test_server().await;
        let client = reqwest::Client::new();

        let chk: Value = client
            .get(format!("{base}/api/local/check-path?path=C:%5C&open_cloud=true"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(chk["forbidden_drive_root"], true);

        let chk_ok: Value = client
            .get(format!("{base}/api/local/check-path?path=C:%5CUsers%5CSunny%5CTest"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(chk_ok["forbidden_drive_root"], false);

        let locked: Value = client
            .get(format!("{base}/api/locked-files"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(locked, json!([]));

        let set_res: Value = client
            .put(format!("{base}/api/settings"))
            .json(&json!({ "sync_prefer": "local" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(set_res["sync_prefer"], "local");

        let bad_task = client
            .post(format!("{base}/api/tasks"))
            .json(&json!({
                "name": "RootBad",
                "nas_acc_id": 1,
                "mode": "bisynchronous",
                "nas_path": "/vol1/Sync",
                "pc_path": "C:\\",
                "paused": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_task.status(), StatusCode::BAD_REQUEST);

        state.shutdown_notify.notify_waiters();
    }
}
