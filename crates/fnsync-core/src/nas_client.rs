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
    SysInfoMachineIdResp, SysInfoTrimVersionResp, UserLogin2faVerifyReq, UserLoginReq,
    UserLoginResp, UserTokenLoginReq, UserTokenLoginResp, WsPingReq, DEFAULT_NAS_HTTPS_PORT,
    DEFAULT_NAS_HTTP_PORT, ERRNO_2FA_CODE_ERROR, ERRNO_IP_BANNED, ERRNO_LOGIN_FAILED,
    FN_SYNC_PROBE_PATH, MAIN_WEBSOCKET_PATH, SYNC_COMM_ACTION_HEADER,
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

/// Successful password or 2FA login result including the Base64 HMAC secret.
#[derive(Clone, Debug)]
pub struct LoginSuccess {
    /// Raw `user.login` or `user.2fa.loginVerify` response.
    pub resp: UserLoginResp,
    /// Decrypted Base64 HMAC signing secret.
    pub decrypted_secret: String,
    /// Server `si` identifier from `util.crypto.getRSAPub`.
    pub si: String,
    /// Server RSA public key PEM from `util.crypto.getRSAPub`.
    pub pub_key_pem: String,
}

/// Intermediate 2FA challenge returned when `user.login` requires TOTP/2FA verification.
#[derive(Clone, Debug)]
pub struct TwoFactorChallenge {
    /// Temporary `accessToken` to submit with `user.2fa.loginVerify`.
    pub access_token: String,
    /// Server `si` identifier from `util.crypto.getRSAPub`.
    pub si: String,
    /// Server RSA public key PEM from `util.crypto.getRSAPub`.
    pub pub_key_pem: String,
    /// NAS host name (when included in `user.login` response).
    pub host_name: String,
    /// Masked recovery email hint (when included).
    pub secure_email: String,
    /// Whether 2FA is enforced by policy.
    pub is_enforced: bool,
    /// Whether TOTP secret is bound on this user.
    pub is_bound: bool,
    /// Client device identifier (`did`) used during Step 1.
    pub device_id: String,
}

/// Outcome of [`NasClient::login_password`].
#[derive(Clone, Debug)]
pub enum LoginOutcome {
    /// Login completed immediately (no 2FA required or trusted device).
    Success(LoginSuccess),
    /// Second factor (`user.2fa.loginVerify`) is required.
    TwoFactorRequired(TwoFactorChallenge),
}

/// Resolves a direct-IP or hostname input into `(normalized_addr, effective_tls, scheme_explicit)`.
///
/// - Explicit `http://` / `ws://` forces `effective_tls = false`, `scheme_explicit = true`, default `:5666`.
/// - Explicit `https://` / `wss://` forces `effective_tls = true`, `scheme_explicit = true`, default `:5667`.
/// - Bare `host:5666` picks `effective_tls = false`, `scheme_explicit = false`.
/// - Bare `host:5667` picks `effective_tls = true`, `scheme_explicit = false`.
/// - Bare `host` uses `requested_tls` and appends `:5667` or `:5666`, `scheme_explicit = false`.
pub fn resolve_direct_target(raw: &str, requested_tls: bool) -> CoreResult<(String, bool, bool)> {
    let s = raw.trim();
    let (scheme_tls, scheme_explicit, rest) = if let Some(r) = s.strip_prefix("https://") {
        (true, true, r)
    } else if let Some(r) = s.strip_prefix("wss://") {
        (true, true, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (false, true, r)
    } else if let Some(r) = s.strip_prefix("ws://") {
        (false, true, r)
    } else {
        (requested_tls, false, s)
    };

    let host_part = rest.trim_end_matches('/');
    if host_part.is_empty() {
        return Err(CoreError::InvalidState("NAS address cannot be empty".into()));
    }

    let explicit_port = extract_explicit_port(host_part);
    let effective_tls = if scheme_explicit {
        scheme_tls
    } else {
        match explicit_port {
            Some(DEFAULT_NAS_HTTP_PORT) => false,
            Some(DEFAULT_NAS_HTTPS_PORT) => true,
            _ => requested_tls,
        }
    };

    let normalized = normalize_direct_address(host_part, effective_tls)?;
    Ok((normalized, effective_tls, scheme_explicit))
}

fn extract_explicit_port(host_part: &str) -> Option<u16> {
    if host_part.starts_with('[') {
        host_part
            .rsplit_once("]:")
            .and_then(|(_, p)| p.parse::<u16>().ok())
    } else if host_part.matches(':').count() == 1 {
        host_part
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
    } else {
        None
    }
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
            .no_proxy()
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
        let (ws_stream, _) = tokio::time::timeout(
            Duration::from_secs(15),
            tokio_tungstenite::connect_async_tls_with_config(&url, None, false, connector),
        )
        .await
        .map_err(|_| CoreError::Timeout(format!("NAS main WS connect timed out: {url}")))??;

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
        self.send_rpc_raw(reqid, wire_text, hmac_secret).await
    }

    /// Sends a pre-serialized JSON-RPC payload correlated by `correlation_reqid`.
    pub async fn send_rpc_raw(
        &self,
        correlation_reqid: String,
        wire_text: String,
        hmac_secret: Option<&str>,
    ) -> CoreResult<Value> {
        self.connect_ws().await?;
        let (tx, rx) = oneshot::channel();
        {
            let guard = self.session.lock().await;
            let handle = guard
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("NAS WS session missing".into()))?;
            if let Some(sec) = hmac_secret {
                *handle.hmac_secret.lock().await = Some(sec.to_string());
            }
            handle
                .pending
                .lock()
                .await
                .insert(correlation_reqid.clone(), tx);
            if handle.outbound_tx.send(Message::Text(wire_text)).is_err() {
                handle.pending.lock().await.remove(&correlation_reqid);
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
                    handle.pending.lock().await.remove(&correlation_reqid);
                }
                Err(CoreError::Timeout(format!(
                    "NAS RPC reqid={correlation_reqid}"
                )))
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
        let payload = unwrap_data_envelope(&resp_val);
        Ok(serde_json::from_value(payload)?)
    }

    /// Step 1 (`03` §2.3): fetches the NAS RSA public key PEM and `si` session identifier.
    pub async fn get_rsa_pub(&self) -> CoreResult<GetRsaPubResp> {
        let req = GetRsaPubReq::new(gen_reqid());
        self.send_typed_rpc(&req, None).await
    }

    /// Step 2a (`03` §2.3): performs encrypted `user.login` (without outer `reqid`) and
    /// returns either [`LoginOutcome::Success`] or [`LoginOutcome::TwoFactorRequired`].
    pub async fn login_password(
        &self,
        username: &str,
        password: &str,
    ) -> CoreResult<LoginOutcome> {
        self.login_password_with_did(username, password, None).await
    }

    /// Step 2a with an optional client device identifier (`did`) for trusted-device 2FA.
    pub async fn login_password_with_did(
        &self,
        username: &str,
        password: &str,
        did: Option<&str>,
    ) -> CoreResult<LoginOutcome> {
        let rsa_resp = self.get_rsa_pub().await?;
        let device_id = did
            .map(str::to_string)
            .unwrap_or_else(default_client_did);
        let inner = UserLoginReq::new(gen_reqid(), &rsa_resp.si, username, password)
            .with_did(device_id.clone());
        let reqid = inner.reqid.clone();
        // Outer envelope MUST NOT inject `reqid` (`{"req":"encrypted","iv":...,"rsa":...,"aes":...}`).
        let wire_text = serde_json::to_string(&self.crypto.encrypt_params(&rsa_resp.pub_key, &inner)?)?;

        let resp_val = self.send_rpc_raw(reqid, wire_text, None).await?;
        check_login_errno(&resp_val, "user.login")?;
        let resp: UserLoginResp = serde_json::from_value(unwrap_data_envelope(&resp_val))?;

        let needs_2fa = (!resp.access_token.is_empty() || resp.secret.is_empty())
            && ((resp.is_bind_twofa_secret && !resp.is_trusted_device)
                || (resp.is_twofa_enforced && resp.secret.is_empty()));
        if needs_2fa {
            return Ok(LoginOutcome::TwoFactorRequired(TwoFactorChallenge {
                access_token: resp.access_token,
                si: rsa_resp.si,
                pub_key_pem: rsa_resp.pub_key,
                host_name: resp.host_name,
                secure_email: resp.secure_email,
                is_enforced: resp.is_twofa_enforced,
                is_bound: resp.is_bind_twofa_secret,
                device_id,
            }));
        }

        let decrypted_secret = self.crypto.aes_cbc_decrypt_secret(&resp.secret)?;
        self.set_hmac_secret(Some(decrypted_secret.clone())).await?;
        Ok(LoginOutcome::Success(LoginSuccess {
            resp,
            decrypted_secret,
            si: rsa_resp.si,
            pub_key_pem: rsa_resp.pub_key,
        }))
    }

    /// Step 2a-bis: submits encrypted `user.2fa.loginVerify` to complete 2FA login.
    pub async fn verify_login_2fa(
        &self,
        challenge: &TwoFactorChallenge,
        code: &str,
        trust_device: bool,
    ) -> CoreResult<LoginSuccess> {
        let inner = UserLogin2faVerifyReq::new(
            gen_reqid(),
            &challenge.si,
            &challenge.access_token,
            code.trim(),
            trust_device,
            &challenge.device_id,
        );
        let reqid = inner.reqid.clone();
        let wire_text =
            serde_json::to_string(&self.crypto.encrypt_params(&challenge.pub_key_pem, &inner)?)?;
        let resp_val = self.send_rpc_raw(reqid, wire_text, None).await?;
        check_login_errno(&resp_val, "user.2fa.loginVerify")?;
        let resp: UserLoginResp = serde_json::from_value(unwrap_data_envelope(&resp_val))?;
        let decrypted_secret = self.crypto.aes_cbc_decrypt_secret(&resp.secret)?;
        self.set_hmac_secret(Some(decrypted_secret.clone())).await?;
        Ok(LoginSuccess {
            resp,
            decrypted_secret,
            si: challenge.si.clone(),
            pub_key_pem: challenge.pub_key_pem.clone(),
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
        Ok(serde_json::from_value(unwrap_data_envelope(&resp_val))?)
    }

    /// Renews the short-lived `token` on a freshly opened WS session by fetching a live `si`
    /// from `util.crypto.getRSAPub` before invoking HMAC-signed `user.tokenLogin`.
    pub async fn token_login_fresh(
        &self,
        long_token: &str,
        secret_b64: &str,
    ) -> CoreResult<(UserTokenLoginResp, String)> {
        let rsa = self.get_rsa_pub().await?;
        let resp = self.token_login(&rsa.si, long_token, secret_b64).await?;
        Ok((resp, rsa.si))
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
                Err(e) => {
                    tracing::warn!(len = trimmed.len(), "NAS WS HMAC verification failed: {e}");
                    return;
                }
            }
        } else {
            tracing::warn!(len = trimmed.len(), "NAS WS received signed frame without HMAC secret");
            return;
        }
    };

    let Ok(val) = serde_json::from_str::<Value>(&json_str) else {
        tracing::warn!(len = json_str.len(), "NAS WS failed to parse JSON text frame");
        return;
    };
    if val.get("res").and_then(|v| v.as_str()) == Some("pong") {
        return;
    }
    if let Some(reqid) = val.get("reqid").and_then(|v| v.as_str()) {
        if let Some(tx) = pending.lock().await.remove(reqid) {
            let _ = tx.send(Ok(val));
        } else {
            let errno = val.get("errno").and_then(|v| v.as_i64());
            let keys: Vec<&str> = val
                .as_object()
                .map(|m| m.keys().map(String::as_str).collect())
                .unwrap_or_default();
            tracing::warn!(reqid, ?errno, ?keys, "NAS WS frame had unmatched reqid");
        }
    } else {
        let errno = val.get("errno").and_then(|v| v.as_i64());
        let keys: Vec<&str> = val
            .as_object()
            .map(|m| m.keys().map(String::as_str).collect())
            .unwrap_or_default();
        tracing::warn!(?errno, ?keys, "NAS WS frame missing reqid");
    }
}

fn default_client_did() -> String {
    let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "FnSyncARM64".into());
    format!("fnsync-arm64-{host}")
}

fn unwrap_data_envelope(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let Some(data_obj) = obj.get("data").and_then(|d| d.as_object()) else {
        return val.clone();
    };
    let mut merged = obj.clone();
    for (k, v) in data_obj {
        merged.entry(k.clone()).or_insert_with(|| v.clone());
    }
    Value::Object(merged)
}

fn extract_nas_error_msg(val: &Value, default_msg: &str) -> String {
    val.get("errmsg")
        .or_else(|| val.get("msg"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_msg)
        .to_string()
}

fn check_login_errno(val: &Value, method: &str) -> CoreResult<()> {
    let Some(errno) = val.get("errno").and_then(|v| v.as_i64()) else {
        return Ok(());
    };
    if errno == 0 {
        return Ok(());
    }
    if errno == ERRNO_LOGIN_FAILED {
        return Err(CoreError::AuthExpired(
            "Invalid username or password (errno=0x20000)".into(),
        ));
    }
    if errno == ERRNO_2FA_CODE_ERROR {
        return Err(CoreError::NasRpc {
            errno,
            message: "Invalid 2FA verification code (errno=135168)".into(),
        });
    }
    if errno == ERRNO_IP_BANNED {
        return Err(CoreError::PermissionDenied(
            "Current IP is temporarily banned due to repeated login failures (errno=131089)".into(),
        ));
    }
    let msg = extract_nas_error_msg(val, &format!("{method} failed with errno={errno}"));
    Err(CoreError::NasRpc { errno, message: msg })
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
    let msg = extract_nas_error_msg(val, "nas rpc failed");
    Err(CoreError::NasRpc {
        errno,
        message: msg,
    })
}
