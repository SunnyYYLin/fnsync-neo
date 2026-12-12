//! Encrypted `/sync/event/register` WebSocket client (`Pre-ECDH PSK -> X25519 ECDH -> ChaCha20-Poly1305`).
//!
//! Matches `docs/03-auth-and-sync-protocol.md` §3 and `fnsync_proto::event_ws`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use fnsync_proto::event_ws::{
    AeadCtx, WsUpgradeHeaders, EVENT_REGISTER_PATH, WS_WIRE_FORMAT_PROTOBUF,
};
use fnsync_proto::http_sync::{build_ws_url, headers};
use fnsync_proto::pb::{
    msg_ctl_action, ws_message, CtlAddWatch, CtlCustomMsg, CtlCustomResp, CtlDelWatch,
    CtlFilterRuleChange, CtlRefreshToken, CtlRefreshTokenResp, MsgCtlAction, MsgNasEvent,
    ServerSettings, WatchResp, WsMessage,
};
use futures_util::{SinkExt, StreamExt};
use prost::Message as ProstMessage;
use tokio::sync::{mpsc, oneshot, watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

use crate::error::{CoreError, CoreResult};
use crate::nas_client::{build_ws_connector, normalize_direct_address};

/// Configuration for [`EventWsClient`].
#[derive(Clone, Debug)]
pub struct EventWsConfig {
    /// NAS host or `host:port`.
    pub address: String,
    /// Use `wss://` (`true`) or `ws://` (`false`).
    pub tls: bool,
    /// Accept self-signed certificates when `tls == true` (default `false`).
    pub danger_accept_invalid_certs: bool,
    /// Session identifier (`x-sessionid`).
    pub session_id: String,
    /// Connection identifier (`x-connid`).
    pub conn_id: String,
    /// Client version string (`x-client-version`).
    pub client_version: String,
    /// Minimum idle heartbeat interval (default `20s`).
    pub heartbeat_min: Duration,
    /// Maximum adaptive heartbeat interval when completely idle (default `60s`).
    pub heartbeat_max: Duration,
    /// Timeout waiting for handshake or control responses (default `15s`).
    pub rpc_timeout: Duration,
}

impl EventWsConfig {
    /// Creates a default Direct-IP `/sync/event/register` configuration.
    pub fn new(
        address: impl Into<String>,
        tls: bool,
        session_id: impl Into<String>,
        conn_id: impl Into<String>,
    ) -> Self {
        Self {
            address: address.into(),
            tls,
            danger_accept_invalid_certs: false,
            session_id: session_id.into(),
            conn_id: conn_id.into(),
            client_version: fnsync_proto::http_sync::CLIENT_SDK_VERSION.to_string(),
            heartbeat_min: Duration::from_secs(20),
            heartbeat_max: Duration::from_secs(60),
            rpc_timeout: Duration::from_secs(15),
        }
    }
}

/// Handshake result returned by [`EventWsClient::connect`].
#[derive(Clone, Debug)]
pub struct EventWsHandshake {
    /// NAS identifier reported in `MsgHandshakeResp`.
    pub nas_id: String,
    /// Whether the watch/session already existed (`MsgHandshakePerm`).
    pub has_exists: bool,
    /// Negotiated server settings from `x-server-settings` (or fallback).
    pub server_settings: ServerSettings,
    /// Negotiated server version header (`x-server-version`), if returned.
    pub server_version: Option<String>,
    /// Whether the peer declared protobuf wire format (`x-ws-wire-format`).
    pub is_protobuf: bool,
}

/// High-level events emitted by the `/sync/event/register` background reader loop.
#[derive(Clone, Debug)]
pub enum EventWsIncoming {
    /// Real-time NAS filesystem change batch (`MsgNasEvent`).
    NasEvent(MsgNasEvent),
    /// Server requested connection close (`MsgClose`).
    Closed(Option<u64>),
    /// Transport or AEAD error terminated the WebSocket loop.
    Disconnected(String),
}

/// Active encrypted `/sync/event/register` WebSocket client.
pub struct EventWsClient {
    aead: Arc<AeadCtx>,
    handshake: EventWsHandshake,
    req_counter: AtomicU64,
    outbound_tx: mpsc::UnboundedSender<WsMessage>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<CoreResult<msg_ctl_action::Action>>>>>,
    rpc_timeout: Duration,
    shutdown_tx: watch::Sender<bool>,
    task_handle: Mutex<Option<JoinHandle<()>>>,
}

impl EventWsClient {
    /// Connects to `<ws|wss>://<addr>/sync/event/register`, performs Pre-ECDH PSK upgrade,
    /// rotates to ephemeral X25519 ECDH ChaCha20-Poly1305 AEAD, and completes `HandShakeReq`.
    pub async fn connect(
        config: EventWsConfig,
    ) -> CoreResult<(Self, mpsc::UnboundedReceiver<EventWsIncoming>)> {
        let normalized_addr = normalize_direct_address(&config.address, config.tls)?;
        let ws_url = build_ws_url(config.tls, &normalized_addr, EVENT_REGISTER_PATH);

        let pre_ecdh = AeadCtx::pre_ecdh();
        let (ephemeral_secret, client_pubkey) = AeadCtx::generate_ephemeral_keypair();
        let upgrade_headers = WsUpgradeHeaders::build(
            &pre_ecdh,
            &config.session_id,
            &config.conn_id,
            &client_pubkey,
            &config.client_version,
            false,
        )?;

        let mut request = ws_url.into_client_request()?;
        for (name, val) in upgrade_headers.to_header_pairs() {
            let h_name = http::HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| CoreError::InvalidState(format!("invalid header name {name}: {e}")))?;
            let h_val = http::HeaderValue::from_str(&val)
                .map_err(|e| CoreError::InvalidState(format!("invalid header value {name}: {e}")))?;
            request.headers_mut().insert(h_name, h_val);
        }

        let connector = build_ws_connector(config.tls, config.danger_accept_invalid_certs)?;
        let (mut ws_stream, http_resp) = tokio::time::timeout(
            Duration::from_secs(15),
            tokio_tungstenite::connect_async_tls_with_config(request, None, false, connector),
        )
        .await
        .map_err(|_| CoreError::Timeout("event WS connect timed out".into()))??;

        let server_version = http_resp
            .headers()
            .get("x-server-version")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let is_protobuf = http_resp
            .headers()
            .get("x-ws-wire-format")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.eq_ignore_ascii_case(WS_WIRE_FORMAT_PROTOBUF))
            .unwrap_or(false);
        tracing::debug!(
            server_version = ?server_version,
            is_protobuf,
            "connected /sync/event/register HTTP 101"
        );
        if !is_protobuf {
            tracing::warn!(
                "missing x-ws-wire-format header, server may be legacy json-v1 peer"
            );
        }

        let server_settings = http_resp
            .headers()
            .get(headers::X_SERVER_SETTINGS)
            .and_then(|v| v.to_str().ok())
            .and_then(|b64| ServerSettings::decode_header(b64).ok())
            .unwrap_or_else(ServerSettings::default_fallback);

        // Step 1: Client pubkey was sent in `x-client` HTTP Upgrade header; await plaintext
        // `WsMessage::ServerPubKey` whose `pubkey` field is encrypted under `PRE_ECDH_PSK`.
        let server_pubkey = loop {
            let frame = tokio::time::timeout(config.rpc_timeout, ws_stream.next())
                .await
                .map_err(|_| CoreError::Timeout("waiting for MsgServerPubKey".into()))?
                .ok_or_else(|| {
                    CoreError::InvalidState("WS closed before MsgServerPubKey".into())
                })??;
            match frame {
                Message::Binary(bin) => {
                    let msg = ProstMessage::decode(bin.as_slice())
                        .map_err(fnsync_proto::ProtoError::from)?;
                    let msg: WsMessage = msg;
                    if let Some(ws_message::Action::ServerPubKey(sp)) = msg.action {
                        break pre_ecdh.decrypt(&sp.pubkey)?;
                    }
                    tracing::debug!(
                        action = ?msg.action,
                        "ignoring non-ServerPubKey frame prior to ECDH"
                    );
                }
                Message::Close(reason) => {
                    return Err(CoreError::InvalidState(format!(
                        "server closed WS during ECDH: {reason:?}"
                    )));
                }
                other => {
                    tracing::debug!(?other, "ignoring non-binary WS frame during ECDH");
                }
            }
        };

        // Step 2: Rotate to ephemeral X25519 ECDH shared secret with zeroized counters.
        let post_ecdh = Arc::new(AeadCtx::from_ecdh_ephemeral(
            ephemeral_secret,
            &server_pubkey,
        )?);

        // Step 3: Send HandshakeReq under post-ECDH AEAD and collect HandshakeResp / HandshakePerm.
        let hs_frame = post_ecdh.encrypt_ws_message(&WsMessage::handshake_req())?;
        ws_send_with_timeout(&mut ws_stream, Message::Binary(hs_frame))
            .await
            .map_err(|e| CoreError::InvalidState(format!("handshake send failed: {e}")))?;

        let mut nas_id = String::new();
        let mut has_exists = false;
        let deadline = tokio::time::Instant::now() + config.rpc_timeout;
        let mut got_resp = false;
        while !got_resp {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(CoreError::Timeout("waiting for MsgHandshakeResp".into()));
            }
            let frame = tokio::time::timeout(remaining, ws_stream.next())
                .await
                .map_err(|_| CoreError::Timeout("waiting for MsgHandshakeResp".into()))?
                .ok_or_else(|| CoreError::InvalidState("WS closed during handshake".into()))??;
            match frame {
                Message::Binary(bin) => {
                    let msg = post_ecdh.decrypt_ws_message(&bin)?;
                    match msg.action {
                        Some(ws_message::Action::HandshakeResp(hr)) => {
                            nas_id = hr.nasid;
                            got_resp = true;
                        }
                        Some(ws_message::Action::HandshakePerm(hp)) => {
                            has_exists = hp.has_exists;
                            // Wait for HandshakeResp if perm arrived first, or finish if resp already arrived.
                            if !nas_id.is_empty() {
                                got_resp = true;
                            }
                        }
                        Some(ws_message::Action::Ping(_)) => {
                            let pong = post_ecdh.encrypt_ws_message(&WsMessage::pong())?;
                            ws_send_with_timeout(&mut ws_stream, Message::Binary(pong))
                                .await
                                .map_err(|e| {
                                    CoreError::InvalidState(format!("handshake pong send failed: {e}"))
                                })?;
                        }
                        _ => {}
                    }
                }
                Message::Close(_) => {
                    return Err(CoreError::InvalidState(
                        "server closed WS during handshake".into(),
                    ));
                }
                _ => {}
            }
        }

        let handshake = EventWsHandshake {
            nas_id,
            has_exists,
            server_settings,
            server_version,
            is_protobuf,
        };

        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<WsMessage>();
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel::<EventWsIncoming>();
        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<CoreResult<msg_ctl_action::Action>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let pending_loop = Arc::clone(&pending);
        let aead_loop = Arc::clone(&post_ecdh);
        let hb_min = config.heartbeat_min.max(Duration::from_secs(1));
        let hb_max = config.heartbeat_max.max(hb_min);

        let task_handle = tokio::spawn(async move {
            let (mut ws_sink, mut ws_source) = ws_stream.split();
            let mut current_hb = hb_min;
            let mut hb_deadline = tokio::time::Instant::now() + current_hb;
            let mut last_rx = tokio::time::Instant::now();
            let dead_after = hb_max.saturating_mul(2);

            loop {
                if *shutdown_rx.borrow_and_update() {
                    let _ = ws_send_with_timeout(&mut ws_sink, Message::Close(None)).await;
                    break;
                }
                let dead_deadline = last_rx + dead_after;
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        let _ = ws_send_with_timeout(&mut ws_sink, Message::Close(None)).await;
                        break;
                    }
                    maybe_out = outbound_rx.recv() => {
                        match maybe_out {
                            Some(msg) => {
                                match aead_loop.encrypt_ws_message(&msg) {
                                    Ok(frame) => {
                                        if let Err(err) = ws_send_with_timeout(&mut ws_sink, Message::Binary(frame)).await {
                                            let _ = incoming_tx.send(EventWsIncoming::Disconnected(err));
                                            break;
                                        }
                                        current_hb = hb_min;
                                        hb_deadline = tokio::time::Instant::now() + current_hb;
                                    }
                                    Err(e) => {
                                        tracing::error!("AEAD encrypt WsMessage failed: {e}");
                                    }
                                }
                            }
                            None => break,
                        }
                    }
                    maybe_in = ws_source.next() => {
                        match maybe_in {
                            Some(Ok(Message::Binary(bin))) => {
                                last_rx = tokio::time::Instant::now();
                                current_hb = hb_min;
                                hb_deadline = last_rx + current_hb;
                                match aead_loop.decrypt_ws_message(&bin) {
                                    Ok(ws_msg) => {
                                        match ws_msg.action {
                                            Some(ws_message::Action::NasEvent(ev)) => {
                                                let _ = incoming_tx.send(EventWsIncoming::NasEvent(ev));
                                            }
                                            Some(ws_message::Action::CtlAction(ctl)) => {
                                                if let Some(act) = ctl.action {
                                                    if let Some(tx) = pending_loop.lock().await.remove(&ctl.req_id) {
                                                        let _ = tx.send(Ok(act));
                                                    }
                                                }
                                            }
                                            Some(ws_message::Action::HandshakePerm(_)) => {}
                                            Some(ws_message::Action::Ping(_)) => {
                                                if let Ok(pong) = aead_loop.encrypt_ws_message(&WsMessage::pong()) {
                                                    if let Err(err) = ws_send_with_timeout(&mut ws_sink, Message::Binary(pong)).await {
                                                        let _ = incoming_tx.send(EventWsIncoming::Disconnected(err));
                                                        break;
                                                    }
                                                }
                                            }
                                            Some(ws_message::Action::Pong(_)) => {}
                                            Some(ws_message::Action::Close(c)) => {
                                                let _ = incoming_tx.send(EventWsIncoming::Closed(Some(c.connid)));
                                                break;
                                            }
                                            _ => {}
                                        }
                                    }
                                    Err(e) => {
                                        let _ = incoming_tx.send(EventWsIncoming::Disconnected(format!("AEAD decrypt error: {e}")));
                                        break;
                                    }
                                }
                            }
                            Some(Ok(Message::Ping(p))) => {
                                last_rx = tokio::time::Instant::now();
                                current_hb = hb_min;
                                hb_deadline = last_rx + current_hb;
                                if let Err(err) = ws_send_with_timeout(&mut ws_sink, Message::Pong(p)).await {
                                    let _ = incoming_tx.send(EventWsIncoming::Disconnected(err));
                                    break;
                                }
                            }
                            Some(Ok(Message::Pong(_))) => {
                                last_rx = tokio::time::Instant::now();
                                hb_deadline = tokio::time::Instant::now() + current_hb;
                            }
                            Some(Ok(Message::Close(_))) => {
                                let _ = incoming_tx.send(EventWsIncoming::Closed(None));
                                break;
                            }
                            Some(Err(e)) => {
                                let _ = incoming_tx.send(EventWsIncoming::Disconnected(e.to_string()));
                                break;
                            }
                            None => {
                                let _ = incoming_tx.send(EventWsIncoming::Disconnected("ws eof".into()));
                                break;
                            }
                            Some(Ok(_)) => {
                                last_rx = tokio::time::Instant::now();
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(hb_deadline) => {
                        if last_rx.elapsed() >= dead_after {
                            let _ = incoming_tx.send(EventWsIncoming::Disconnected(format!(
                                "event ws silent for > {}s",
                                dead_after.as_secs()
                            )));
                            break;
                        }
                        if let Ok(ping) = aead_loop.encrypt_ws_message(&WsMessage::ping()) {
                            if let Err(err) = ws_send_with_timeout(&mut ws_sink, Message::Binary(ping)).await {
                                let _ = incoming_tx.send(EventWsIncoming::Disconnected(format!("heartbeat send failed: {err}")));
                                break;
                            }
                        }
                        // Adaptive idle backoff: slowly relax heartbeat when quiet (0 busy polling).
                        current_hb = (current_hb * 2).min(hb_max);
                        hb_deadline = tokio::time::Instant::now() + current_hb;
                    }
                    _ = tokio::time::sleep_until(dead_deadline) => {
                        let _ = incoming_tx.send(EventWsIncoming::Disconnected(format!(
                            "event ws silent for > {}s",
                            dead_after.as_secs()
                        )));
                        break;
                    }
                }
            }

            let mut map = pending_loop.lock().await;
            for (_, tx) in map.drain() {
                let _ = tx.send(Err(CoreError::InvalidState(
                    "event websocket disconnected".into(),
                )));
            }
        });

        Ok((
            Self {
                aead: post_ecdh,
                handshake,
                req_counter: AtomicU64::new(1),
                outbound_tx,
                pending,
                rpc_timeout: config.rpc_timeout,
                shutdown_tx,
                task_handle: Mutex::new(Some(task_handle)),
            },
            incoming_rx,
        ))
    }

    /// Returns the active post-ECDH [`AeadCtx`] (shared with `/sync/*` HTTP `Authorization: Bearer`).
    pub fn aead_ctx(&self) -> Arc<AeadCtx> {
        Arc::clone(&self.aead)
    }

    /// Returns negotiated handshake metadata (`nas_id`, `ServerSettings`, etc.).
    pub fn handshake(&self) -> &EventWsHandshake {
        &self.handshake
    }

    /// Sends a [`MsgCtlAction`] and awaits its correlated response by `req_id`.
    pub async fn send_ctl_action(
        &self,
        action: msg_ctl_action::Action,
    ) -> CoreResult<msg_ctl_action::Action> {
        let req_id = self.req_counter.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(req_id, tx);

        let frame = WsMessage {
            action: Some(ws_message::Action::CtlAction(MsgCtlAction {
                req_id,
                action: Some(action),
            })),
        };

        if self.outbound_tx.send(frame).is_err() {
            self.pending.lock().await.remove(&req_id);
            return Err(CoreError::InvalidState(
                "event websocket outbound channel closed".into(),
            ));
        }

        match tokio::time::timeout(self.rpc_timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(CoreError::InvalidState(
                "event websocket ctl response dropped".into(),
            )),
            Err(_) => {
                self.pending.lock().await.remove(&req_id);
                Err(CoreError::Timeout(format!("CtlAction req_id={req_id}")))
            }
        }
    }

    /// Sends a fire-and-forget control action (used for notifications like `DelWatch` / `FilterRuleChange`
    /// where servers may not always send a reply frame).
    pub fn send_ctl_fire_and_forget(&self, action: msg_ctl_action::Action) -> CoreResult<u64> {
        let req_id = self.req_counter.fetch_add(1, Ordering::Relaxed);
        let frame = WsMessage {
            action: Some(ws_message::Action::CtlAction(MsgCtlAction {
                req_id,
                action: Some(action),
            })),
        };
        self.outbound_tx
            .send(frame)
            .map_err(|_| CoreError::InvalidState("event websocket closed".into()))?;
        Ok(req_id)
    }

    /// Registers a remote watch root (`CtlAddWatch`) and maps `WatchResp` errors cleanly.
    pub async fn add_watch(&self, watch: CtlAddWatch) -> CoreResult<WatchResp> {
        match self
            .send_ctl_action(msg_ctl_action::Action::AddWatch(watch))
            .await?
        {
            msg_ctl_action::Action::WatchResp(resp) => Ok(resp),
            other => Err(CoreError::InvalidState(format!(
                "unexpected CtlAction response to AddWatch: {other:?}"
            ))),
        }
    }

    /// Unregisters a remote watch root (`CtlDelWatch`).
    pub async fn del_watch(&self, del: CtlDelWatch) -> CoreResult<()> {
        self.send_ctl_fire_and_forget(msg_ctl_action::Action::DelWatch(del))?;
        Ok(())
    }

    /// Pushes updated filter rules to the NAS watcher (`CtlFilterRuleChange`).
    pub async fn filter_rule_change(&self, change: CtlFilterRuleChange) -> CoreResult<()> {
        self.send_ctl_fire_and_forget(msg_ctl_action::Action::FilterRuleChange(change))?;
        Ok(())
    }

    /// Pushes a refreshed NAS auth token to the active sync connection (`CtlRefreshToken`).
    pub async fn refresh_token(&self, token: impl Into<String>) -> CoreResult<CtlRefreshTokenResp> {
        match self
            .send_ctl_action(msg_ctl_action::Action::RefreshToken(CtlRefreshToken {
                token: token.into(),
            }))
            .await?
        {
            msg_ctl_action::Action::RefreshTokenResp(resp) => Ok(resp),
            other => Err(CoreError::InvalidState(format!(
                "unexpected CtlAction response to RefreshToken: {other:?}"
            ))),
        }
    }

    /// Sends a custom control message (`CtlCustomMsg`) and awaits `CtlCustomResp`.
    pub async fn custom_msg(&self, data: Vec<u8>) -> CoreResult<CtlCustomResp> {
        match self
            .send_ctl_action(msg_ctl_action::Action::CustomMsg(CtlCustomMsg { data }))
            .await?
        {
            msg_ctl_action::Action::CustomResp(resp) => Ok(resp),
            other => Err(CoreError::InvalidState(format!(
                "unexpected CtlAction response to CustomMsg: {other:?}"
            ))),
        }
    }

    /// Closes the event WebSocket cleanly and waits for the background loop to exit.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(mut handle) = self.task_handle.lock().await.take() {
            if tokio::time::timeout(Duration::from_secs(2), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
            }
        }
    }
}

impl Drop for EventWsClient {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.task_handle.try_lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

/// Thread-safe holder for the latest active session token and post-ECDH [`AeadCtx`],
/// allowing `SyncClient` to pick up rotated keys/tokens seamlessly across reconnects.
#[derive(Clone)]
pub struct SharedSyncSession {
    inner: Arc<RwLock<SyncSessionInner>>,
}

#[derive(Clone)]
struct SyncSessionInner {
    aead: Arc<AeadCtx>,
    user_token: String,
    server_settings: ServerSettings,
    server_version: Option<String>,
}

impl SharedSyncSession {
    /// Creates a new [`SharedSyncSession`].
    pub fn new(
        aead: Arc<AeadCtx>,
        user_token: impl Into<String>,
        server_settings: ServerSettings,
        server_version: Option<String>,
    ) -> Self {
        Self {
            inner: Arc::new(RwLock::new(SyncSessionInner {
                aead,
                user_token: user_token.into(),
                server_settings,
                server_version,
            })),
        }
    }

    /// Updates the post-ECDH [`AeadCtx`] after a reconnect.
    pub async fn update_aead(&self, aead: Arc<AeadCtx>) {
        self.inner.write().await.aead = aead;
    }

    /// Updates the active NAS session token after `user.tokenLogin`.
    pub async fn update_token(&self, token: impl Into<String>) {
        self.inner.write().await.user_token = token.into();
    }

    /// Returns a snapshot of `(aead, user_token, server_settings, server_version)`.
    pub async fn snapshot(&self) -> (Arc<AeadCtx>, String, ServerSettings, Option<String>) {
        let g = self.inner.read().await;
        (
            Arc::clone(&g.aead),
            g.user_token.clone(),
            g.server_settings,
            g.server_version.clone(),
        )
    }
}

async fn ws_send_with_timeout<S>(ws_sink: &mut S, msg: Message) -> Result<(), String>
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    match tokio::time::timeout(Duration::from_secs(10), ws_sink.send(msg)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("ws send timed out after 10s".to_string()),
    }
}
