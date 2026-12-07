//! Direct-IP NAS HTTP/HTTPS probe and `/websocket?type=main` JSON-RPC client.
//!
//! Implements Direct-IP / LAN mode ONLY (`docs/03-auth-and-sync-protocol.md` §1-§2);
//! `libtrimcon.dll` / FN Connect (`conn_type = "fnid"`) is cleanly rejected.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use fnsync_proto::auth::{
    gen_reqid, hmac_sign_json, verify_hmac_signed, AppCenterAppInfo, AuthCrypto, FilePathRpcReq,
    GetRsaPubReq, GetRsaPubResp, GetUserStorageReq, NasInfo, SimpleNasRpcReq, SysInfoHostNameResp,
    SysInfoMachineIdResp, SysInfoTrimVersionResp, UserLoginReq, UserLoginResp, UserTokenLoginReq,
    UserTokenLoginResp, WsPingReq, DEFAULT_NAS_HTTPS_PORT, DEFAULT_NAS_HTTP_PORT,
    ERRNO_LOGIN_FAILED, FN_SYNC_PROBE_PATH, MAIN_WEBSOCKET_PATH, SYNC_COMM_ACTION_HEADER,
};
use fnsync_proto::http_sync::{build_ws_url, SYNC_COMM_PATH};
use fnsync_proto::models::{nas_errno, ConnType};
use futures_util::{SinkExt, StreamExt};
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::Connector;

use crate::error::{CoreError, CoreResult};

/// Configuration for [`NasClient`] in Direct-IP / Host mode.
#[derive(Clone, Debug)]
pub struct NasClientConfig {
    /// Connection mode (`ConnType::Ip` or `ConnType::Host`; `ConnType::FnId` is rejected).
    pub conn_type: ConnType,
    /// Target host or `host:port` (normalized automatically).
    pub address: String,
    /// Use HTTPS/WSS (`true` by default).
    pub tls: bool,
    /// Accept self-signed/invalid TLS certificates (default `false` per `03` §1.1).
    pub danger_accept_invalid_certs: bool,
    /// HTTP & RPC request timeout (default `30s`).
    pub request_timeout: Duration,
    /// Keepalive ping interval when idle on `/websocket?type=main` (default `30s`).
    pub keepalive_interval: Duration,
}

impl NasClientConfig {
    /// Creates a default Direct-IP HTTPS configuration for `address`.
    pub fn direct_ip(address: impl Into<String>, tls: bool) -> Self {
        Self {
            conn_type: ConnType::Ip,
            address: address.into(),
            tls,
            danger_accept_invalid_certs: false,
            request_timeout: Duration::from_secs(30),
            keepalive_interval: Duration::from_secs(30),
        }
    }
}

/// Successful password login result including the decrypted Base64 HMAC secret.
#[derive(Clone, Debug)]
pub struct LoginSuccess {
    /// Raw `user.login` response.
    pub resp: UserLoginResp,
    /// Decrypted Base64 HMAC signing secret.
    pub decrypted_secret: String,
    /// Server `si` identifier from `util.crypto.getRSAPub`.
    pub si: String,
    /// Server RSA public key PEM from `util.crypto.getRSAPub`.
    pub pub_key_pem: String,
}

/// Normalizes a direct-IP or hostname input (`01` §7.1, `03` §1.1), stripping scheme and
/// appending default port `:5667` (TLS) or `:5666` (plaintext) if omitted.
pub fn normalize_direct_address(raw: &str, tls: bool) -> CoreResult<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_start_matches("wss://")
        .trim_start_matches("ws://")
        .trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(CoreError::InvalidState("NAS address cannot be empty".into()));
    }
    let default_port = if tls {
        DEFAULT_NAS_HTTPS_PORT
    } else {
        DEFAULT_NAS_HTTP_PORT
    };
    if trimmed.starts_with('[') {
        if trimmed.contains("]:") {
            return Ok(trimmed.to_string());
        }
        return Ok(format!("{trimmed}:{default_port}"));
    }
    // Bare IPv6 literal with multiple colons and no brackets.
    if trimmed.matches(':').count() > 1 {
        return Ok(format!("[{trimmed}]:{default_port}"));
    }
    if trimmed.contains(':') {
        return Ok(trimmed.to_string());
    }
    Ok(format!("{trimmed}:{default_port}"))
}

/// Builds a `tokio_tungstenite::Connector` honoring `danger_accept_invalid_certs`.
pub(crate) fn build_ws_connector(
    tls: bool,
    danger_accept_invalid_certs: bool,
) -> CoreResult<Option<Connector>> {
    if !tls {
        return Ok(Some(Connector::Plain));
    }
    if !danger_accept_invalid_certs {
        return Ok(None);
    }
    let native = native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| CoreError::InvalidState(format!("tls connector build failed: {e}")))?;
    Ok(Some(Connector::NativeTls(native)))
}

/// Direct-IP HTTP + `/websocket?type=main` NAS RPC client.
pub struct NasClient {
    config: NasClientConfig,
    normalized_addr: String,
    http: reqwest::Client,
    crypto: AuthCrypto,
    session: Mutex<Option<RpcSessionHandle>>,
    shutdown_tx: watch::Sender<bool>,
}

type PendingRpcMap = Arc<Mutex<HashMap<String, oneshot::Sender<CoreResult<Value>>>>>;

struct RpcSessionHandle {
    outbound_tx: mpsc::UnboundedSender<Message>,
    pending: PendingRpcMap,
    hmac_secret: Arc<Mutex<Option<String>>>,
    reader_task: JoinHandle<()>,
}

impl Drop for RpcSessionHandle {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

impl NasClient {
    /// Constructs a new [`NasClient`] for direct-IP or direct-host NAS access.
    pub fn new(config: NasClientConfig) -> CoreResult<Self> {
        if config.conn_type == ConnType::FnId {
            return Err(CoreError::UnsupportedFnConnect);
        }
        let normalized_addr = normalize_direct_address(&config.address, config.tls)?;
        let http = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .danger_accept_invalid_certs(config.danger_accept_invalid_certs)
            .build()?;
        let (shutdown_tx, _) = watch::channel(false);
        Ok(Self {
            config,
            normalized_addr,
            http,
            crypto: AuthCrypto::new(),
            session: Mutex::new(None),
            shutdown_tx,
        })
    }

    /// Returns the normalized `<host>:<port>` address.
    pub fn address(&self) -> &str {
        &self.normalized_addr
    }

    /// Returns the HTTP(S) base URL (`http(s)://<host>:<port>`).
    pub fn http_base_url(&self) -> String {
        let scheme = if self.config.tls { "https" } else { "http" };
        format!("{scheme}://{}", self.normalized_addr)
    }

    /// Returns the `/websocket?type=main` URL.
    pub fn main_ws_url(&self) -> String {
        build_ws_url(self.config.tls, &self.normalized_addr, MAIN_WEBSOCKET_PATH)
    }

    /// Pre-flight probe (`GET /fn-sync/`, `03` §1.1).
    pub async fn probe_sync_server(&self) -> CoreResult<()> {
        let url = format!("{}{FN_SYNC_PROBE_PATH}", self.http_base_url());
        let resp = self.http.get(&url).send().await?;
        let status = resp.status();
        if status.is_success() || status.as_u16() == 401 || status.as_u16() == 403 {
            Ok(())
        } else {
            Err(CoreError::SyncHttp {
                status: status.as_u16(),
                message: format!("fn_sync_server_not_found (status={status})"),
            })
        }
    }

    /// Queries NAS OS edition via `GET /sync/comm` with `x-comm-action: Lw==` (`03` §1.2).
    pub async fn query_os_edition(&self) -> CoreResult<String> {
        let url = format!("{}{SYNC_COMM_PATH}", self.http_base_url());
        let resp = self
            .http
            .get(&url)
            .header(SYNC_COMM_ACTION_HEADER.0, SYNC_COMM_ACTION_HEADER.1)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(CoreError::SyncHttp {
                status: status.as_u16(),
                message: "query_nas_os_edition failed".into(),
            });
        }
        Ok(resp.text().await?)
    }

    /// Opens (or reuses) the `/websocket?type=main` RPC connection.
    pub async fn connect_ws(&self) -> CoreResult<()> {
        let mut guard = self.session.lock().await;
        if let Some(handle) = guard.as_ref() {
            if !handle.reader_task.is_finished() {
                return Ok(());
            }
        }
        let handle = self.spawn_ws_session().await?;
        *guard = Some(handle);
        Ok(())
    }

    /// Connects to `/websocket?type=main` with exponential backoff (`1s..=60s`), waking on shutdown.
    pub async fn connect_ws_with_backoff(&self, max_attempts: usize) -> CoreResult<()> {
        let mut delay = Duration::from_secs(1);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        for attempt in 1..=max_attempts.max(1) {
            if *shutdown_rx.borrow_and_update() {
                return Err(CoreError::Cancelled("NasClient shutdown during reconnect".into()));
            }
            match self.connect_ws().await {
                Ok(()) => return Ok(()),
                Err(e) if attempt == max_attempts.max(1) => return Err(e),
                Err(e) => {
                    tracing::warn!(attempt, delay_secs = delay.as_secs(), "NAS WS connect failed: {e}");
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => {
                            return Err(CoreError::Cancelled("NasClient shutdown during reconnect".into()));
                        }
                        _ = tokio::time::sleep(delay) => {}
                    }
                    delay = (delay * 2).min(Duration::from_secs(60));
                }
            }
        }
        unreachable!()
    }

    /// Closes the active `/websocket?type=main` session cleanly.
    pub async fn close(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.session.lock().await.take() {
            let _ = handle.outbound_tx.send(Message::Close(None));
            handle.reader_task.abort();
        }
    }

    /// Sets the HMAC secret used to verify signed server responses on `/websocket?type=main`.
    pub async fn set_hmac_secret(&self, secret_b64: Option<String>) -> CoreResult<()> {
        self.connect_ws().await?;
        let guard = self.session.lock().await;
        if let Some(handle) = guard.as_ref() {
            *handle.hmac_secret.lock().await = secret_b64;
        }
        Ok(())
    }

    async fn spawn_ws_session(&self) -> CoreResult<RpcSessionHandle> {
        let url = self.main_ws_url();
        let connector =
            build_ws_connector(self.config.tls, self.config.danger_accept_invalid_certs)?;
        let (ws_stream, _) =
            tokio_tungstenite::connect_async_tls_with_config(&url, None, false, connector).await?;

        let (mut ws_sink, mut ws_source) = ws_stream.split();
        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<Message>();
        let pending: PendingRpcMap = Arc::new(Mutex::new(HashMap::new()));
        let hmac_secret: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let pending_clone = Arc::clone(&pending);
        let secret_clone = Arc::clone(&hmac_secret);
        let keepalive_interval = self.config.keepalive_interval;
        let outbound_tx_ping = outbound_tx.clone();

        let reader_task = tokio::spawn(async move {
            let mut ping_deadline = tokio::time::Instant::now() + keepalive_interval;
            loop {
                tokio::select! {
                    maybe_out = outbound_rx.recv() => {
                        match maybe_out {
                            Some(msg) => {
                                if ws_sink.send(msg).await.is_err() {
                                    break;
                                }
                                ping_deadline = tokio::time::Instant::now() + keepalive_interval;
                            }
                            None => break,
                        }
                    }
                    maybe_in = ws_source.next() => {
                        match maybe_in {
                            Some(Ok(Message::Text(text))) => {
                                ping_deadline = tokio::time::Instant::now() + keepalive_interval;
                                dispatch_ws_text(&text, &pending_clone, &secret_clone).await;
                            }
                            Some(Ok(Message::Binary(bin))) => {
                                ping_deadline = tokio::time::Instant::now() + keepalive_interval;
                                if let Ok(text) = String::from_utf8(bin.to_vec()) {
                                    dispatch_ws_text(&text, &pending_clone, &secret_clone).await;
                                }
                            }
                            Some(Ok(Message::Ping(payload))) => {
                                ping_deadline = tokio::time::Instant::now() + keepalive_interval;
                                let _ = ws_sink.send(Message::Pong(payload)).await;
                            }
                            Some(Ok(Message::Pong(_))) => {
                                ping_deadline = tokio::time::Instant::now() + keepalive_interval;
                            }
                            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                            Some(Ok(Message::Frame(_))) => {}
                        }
                    }
                    _ = tokio::time::sleep_until(ping_deadline) => {
                        if let Ok(ping_json) = serde_json::to_string(&WsPingReq::default()) {
                            if outbound_tx_ping.send(Message::Text(ping_json)).is_err() {
                                break;
                            }
                        }
                        ping_deadline = tokio::time::Instant::now() + keepalive_interval;
                    }
                }
            }

            let mut map = pending_clone.lock().await;
            for (_, tx) in map.drain() {
                let _ = tx.send(Err(CoreError::InvalidState(
                    "NAS main websocket closed".into(),
                )));
            }
        });

        Ok(RpcSessionHandle {
            outbound_tx,
            pending,
            hmac_secret,
            reader_task,
        })
    }

    /// Sends a JSON-RPC request over `/websocket?type=main`, optionally HMAC-SHA256 signing it.
    pub async fn send_rpc_json(
        &self,
        mut payload: Value,
        hmac_secret: Option<&str>,
    ) -> CoreResult<Value> {
        self.connect_ws().await?;
        let reqid = payload
            .get("reqid")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                let id = gen_reqid();
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert("reqid".to_string(), Value::String(id.clone()));
                }
                id
            });

        let wire_text = if let Some(secret) = hmac_secret {
            hmac_sign_json(secret, &payload)?
        } else {
            serde_json::to_string(&payload)?
        };

        let (tx, rx) = oneshot::channel();
        {
            let guard = self.session.lock().await;
            let handle = guard
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("NAS WS session missing".into()))?;
            if let Some(sec) = hmac_secret {
                *handle.hmac_secret.lock().await = Some(sec.to_string());
            }
            handle.pending.lock().await.insert(reqid.clone(), tx);
            if handle.outbound_tx.send(Message::Text(wire_text)).is_err() {
                handle.pending.lock().await.remove(&reqid);
                return Err(CoreError::InvalidState(
                    "failed to queue WS RPC message".into(),
                ));
            }
        }

        match tokio::time::timeout(self.config.request_timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(CoreError::InvalidState("WS RPC response channel dropped".into())),
            Err(_) => {
                if let Some(handle) = self.session.lock().await.as_ref() {
                    handle.pending.lock().await.remove(&reqid);
                }
                Err(CoreError::Timeout(format!("NAS RPC reqid={reqid}")))
            }
        }
    }

    async fn send_typed_rpc<Req, Resp>(
        &self,
        req: &Req,
        hmac_secret: Option<&str>,
    ) -> CoreResult<Resp>
    where
        Req: serde::Serialize,
        Resp: DeserializeOwned,
    {
        let value = serde_json::to_value(req)?;
        let resp_val = self.send_rpc_json(value, hmac_secret).await?;
        check_nas_errno(&resp_val)?;
        Ok(serde_json::from_value(resp_val)?)
    }

    /// Step 1 (`03` §2.3): fetches the NAS RSA public key PEM and `si` session identifier.
    pub async fn get_rsa_pub(&self) -> CoreResult<GetRsaPubResp> {
        let req = GetRsaPubReq::new(gen_reqid());
        self.send_typed_rpc(&req, None).await
    }

    /// Step 2a (`03` §2.3): performs encrypted `user.login` and decrypts the HMAC `secret`.
    pub async fn login_password(
        &self,
        username: &str,
        password: &str,
    ) -> CoreResult<LoginSuccess> {
        let rsa_resp = self.get_rsa_pub().await?;
        let inner = UserLoginReq::new(gen_reqid(), &rsa_resp.si, username, password);
        let reqid = inner.reqid.clone();
        let mut encrypted_val = serde_json::to_value(
            self.crypto.encrypt_params(&rsa_resp.pub_key, &inner)?,
        )?;
        // Attach outer reqid so multiplexed WS correlation matches echoed reqid.
        if let Some(obj) = encrypted_val.as_object_mut() {
            obj.insert("reqid".to_string(), Value::String(reqid));
        }

        let resp_val = self.send_rpc_json(encrypted_val, None).await?;
        if let Some(errno) = resp_val.get("errno").and_then(|v| v.as_i64()) {
            if errno == ERRNO_LOGIN_FAILED {
                return Err(CoreError::AuthExpired("login_failed (errno=0x20000)".into()));
            }
            if errno != 0 {
                return Err(CoreError::NasRpc {
                    errno,
                    message: format!("user.login failed with errno={errno}"),
                });
            }
        }
        let resp: UserLoginResp = serde_json::from_value(resp_val)?;
        let decrypted_secret = self.crypto.aes_cbc_decrypt(&resp.secret)?;
        self.set_hmac_secret(Some(decrypted_secret.clone())).await?;
        Ok(LoginSuccess {
            resp,
            decrypted_secret,
            si: rsa_resp.si,
            pub_key_pem: rsa_resp.pub_key,
        })
    }

    /// Step 2b (`03` §2.3): renews the short-lived `token` via HMAC-signed `user.tokenLogin`.
    pub async fn token_login(
        &self,
        si: &str,
        long_token: &str,
        secret_b64: &str,
    ) -> CoreResult<UserTokenLoginResp> {
        let req = UserTokenLoginReq::new(gen_reqid(), si, long_token);
        let resp_val = self
            .send_rpc_json(serde_json::to_value(&req)?, Some(secret_b64))
            .await?;
        check_nas_errno(&resp_val)?;
        Ok(serde_json::from_value(resp_val)?)
    }

    /// Calls `appcgi.sysinfo.getHostName`.
    pub async fn get_host_name(&self, hmac_secret: Option<&str>) -> CoreResult<SysInfoHostNameResp> {
        let req = SimpleNasRpcReq::get_host_name(gen_reqid());
        self.send_typed_rpc(&req, hmac_secret).await
    }

    /// Calls `appcgi.sysinfo.getMachineId`.
    pub async fn get_machine_id(&self, hmac_secret: Option<&str>) -> CoreResult<SysInfoMachineIdResp> {
        let req = SimpleNasRpcReq::get_machine_id(gen_reqid());
        self.send_typed_rpc(&req, hmac_secret).await
    }

    /// Calls `appcgi.sysinfo.getTrimVersion`.
    pub async fn get_trim_version(
        &self,
        hmac_secret: Option<&str>,
    ) -> CoreResult<SysInfoTrimVersionResp> {
        let req = SimpleNasRpcReq::get_trim_version(gen_reqid());
        self.send_typed_rpc(&req, hmac_secret).await
    }

    /// Fetches combined [`NasInfo`] (`getHostName`, `getMachineId`, optional `query_os_edition`).
    pub async fn fetch_nas_info(&self, hmac_secret: Option<&str>) -> CoreResult<NasInfo> {
        let host = self.get_host_name(hmac_secret).await?;
        let machine = self.get_machine_id(hmac_secret).await?;
        let os_edition = self.query_os_edition().await.ok();
        Ok(NasInfo {
            machine_id: machine.machine_id,
            host_name: host.host_name,
            uid: host.uid,
            trim_version: host.trim_version,
            os_edition,
        })
    }

    /// Queries AppCenter applications (`appcgi.appcenter.list` / `appcenter`).
    pub async fn query_appcenter_apps(
        &self,
        hmac_secret: Option<&str>,
    ) -> CoreResult<Vec<AppCenterAppInfo>> {
        let req = SimpleNasRpcReq {
            req: "appcgi.appcenter.list".to_string(),
            reqid: gen_reqid(),
        };
        let resp_val = self
            .send_rpc_json(serde_json::to_value(&req)?, hmac_secret)
            .await?;
        check_nas_errno(&resp_val)?;
        if let Some(arr) = resp_val.get("apps").or_else(|| resp_val.get("data")) {
            let apps: Vec<AppCenterAppInfo> = serde_json::from_value(arr.clone())?;
            return Ok(apps);
        }
        Ok(Vec::new())
    }

    /// Queries NAS user storage volumes (`stor.getUserStorage`).
    pub async fn get_user_storage(&self, hmac_secret: Option<&str>) -> CoreResult<Value> {
        let req = GetUserStorageReq::new(gen_reqid());
        let resp = self
            .send_rpc_json(serde_json::to_value(&req)?, hmac_secret)
            .await?;
        check_nas_errno(&resp)?;
        Ok(resp)
    }

    /// Lists top-level directories (`file.lsDir`).
    pub async fn file_ls_dir(&self, hmac_secret: Option<&str>) -> CoreResult<Value> {
        let req = SimpleNasRpcReq::file_ls_dir(gen_reqid());
        let resp = self
            .send_rpc_json(serde_json::to_value(&req)?, hmac_secret)
            .await?;
        check_nas_errno(&resp)?;
        Ok(resp)
    }

    /// Lists entries under `path` (`file.ls`).
    pub async fn file_ls(&self, path: &str, hmac_secret: Option<&str>) -> CoreResult<Value> {
        let req = FilePathRpcReq::file_ls(gen_reqid(), path);
        let resp = self
            .send_rpc_json(serde_json::to_value(&req)?, hmac_secret)
            .await?;
        check_nas_errno(&resp)?;
        Ok(resp)
    }

    /// Lists team shared root folders (`file.team.lsDir`).
    pub async fn file_team_ls_dir(&self, hmac_secret: Option<&str>) -> CoreResult<Value> {
        let req = SimpleNasRpcReq::file_team_ls_dir(gen_reqid());
        let resp = self
            .send_rpc_json(serde_json::to_value(&req)?, hmac_secret)
            .await?;
        check_nas_errno(&resp)?;
        Ok(resp)
    }

    /// Creates a remote directory (`file.mkdir`).
    pub async fn file_mkdir(&self, path: &str, hmac_secret: Option<&str>) -> CoreResult<Value> {
        let req = FilePathRpcReq::file_mkdir(gen_reqid(), path);
        let resp = self
            .send_rpc_json(serde_json::to_value(&req)?, hmac_secret)
            .await?;
        check_nas_errno(&resp)?;
        Ok(resp)
    }
}

async fn dispatch_ws_text(
    raw_text: &str,
    pending: &PendingRpcMap,
    secret: &Arc<Mutex<Option<String>>>,
) {
    let trimmed = raw_text.trim();
    let json_str = if trimmed.starts_with('{') {
        trimmed.to_string()
    } else {
        let guard = secret.lock().await;
        if let Some(sec) = guard.as_deref() {
            match verify_hmac_signed(sec, trimmed) {
                Ok(body) => body,
                Err(_) => return,
            }
        } else {
            return;
        }
    };

    let Ok(val) = serde_json::from_str::<Value>(&json_str) else {
        return;
    };
    if val.get("res").and_then(|v| v.as_str()) == Some("pong") {
        return;
    }
    if let Some(reqid) = val.get("reqid").and_then(|v| v.as_str()) {
        if let Some(tx) = pending.lock().await.remove(reqid) {
            let _ = tx.send(Ok(val));
        }
    }
}

fn check_nas_errno(val: &Value) -> CoreResult<()> {
    let Some(errno) = val.get("errno").and_then(|v| v.as_i64()) else {
        return Ok(());
    };
    if errno == 0 {
        return Ok(());
    }
    if errno == nas_errno::NOT_LOGGED_IN || errno == nas_errno::LOGIN_FAILED {
        return Err(CoreError::AuthExpired(format!("nas errno={errno}")));
    }
    if errno == nas_errno::INSUFFICIENT_PERMISSIONS {
        return Err(CoreError::PermissionDenied(format!("nas errno={errno}")));
    }
    if errno == nas_errno::DISK_SPACE_INSUFFICIENT || errno == nas_errno::INSUFFICIENT_CAPACITY {
        return Err(CoreError::StorageFull(format!("nas errno={errno}")));
    }
    let msg = val
        .get("msg")
        .and_then(|v| v.as_str())
        .unwrap_or("nas rpc failed")
        .to_string();
    Err(CoreError::NasRpc {
        errno,
        message: msg,
    })
}
