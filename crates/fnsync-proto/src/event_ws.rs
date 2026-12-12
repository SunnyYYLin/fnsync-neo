//! `/sync/event/register` handshake, pre-ECDH static PSK, `gensign`, X25519 ECDH,
//! and ChaCha20-Poly1305 AEAD framing (`docs/03-auth-and-sync-protocol.md` §3).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use prost::Message;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

use crate::error::ProtoError;
use crate::pb::WsMessage;

type HmacSha256 = Hmac<Sha256>;

/// Hardcoded 32-byte pre-ECDH static PSK (`0x142c545d8`, `03` §3.1).
pub const PRE_ECDH_PSK: [u8; 32] = *b"Aef72m9S13^pOmz37PRh10INt2v0x#bn";

/// Hardcoded 26-byte HMAC-SHA256 key used by `gensign` (`0x140fef3e0`, `03` §3.1).
pub const GENSIGN_HMAC_KEY: &[u8] = b"zF01TfcmzRhmcs3qlzk4zh36nC";

/// Hardcoded prefix prepended to `gensign` HMAC input (`0x142b40f88`).
pub const GENSIGN_PREFIX: &str = "Fb93ZNftshbftT9143nbFtf8Md_";

/// WebSocket event/control endpoint path.
pub const EVENT_REGISTER_PATH: &str = "/sync/event/register";

/// `x-ws-wire-format` header value selecting binary Protobuf framing.
pub const WS_WIRE_FORMAT_PROTOBUF: &str = "protobuf";

/// `x-session-mode` header value for detached WebSocket sessions (`0.2.6`).
pub const SESSION_MODE_DETACHED_V1: &str = "detached-v1";

/// `x-event-mode` header value for cursor pull mode (`0.2.6`).
pub const EVENT_MODE_PULL_V1: &str = "pull-v1";

/// Inclusive lower bound for `gensign` random nonce (`0x2710`).
pub const GENSIGN_NONCE_MIN: u64 = 10_000;
/// Exclusive upper bound for `gensign` random nonce (`0x5F5E100`).
pub const GENSIGN_NONCE_MAX: u64 = 100_000_000;

/// Minimum valid AEAD wire frame size (`12B nonce + 16B Poly1305 tag = 28B`).
pub const AEAD_MIN_FRAME_LEN: usize = 12 + 16;

/// Legacy `JsonV1WsAction` variants (`0..=9`) used when `x-ws-wire-format` is absent (`03` §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum JsonV1WsAction {
    /// Client X25519 public key (`0`).
    ClientPubKey = 0,
    /// Server X25519 public key (`1`).
    ServerPubKey = 1,
    /// Handshake request (`2`).
    HandshakeReq = 2,
    /// Handshake response (`3`).
    HandshakeResp = 3,
    /// Handshake permission check (`4`).
    HandshakePerm = 4,
    /// Control action (`5`).
    CtlAction = 5,
    /// NAS filesystem event batch (`6`).
    NasEvent = 6,
    /// Ping (`7`).
    Ping = 7,
    /// Pong (`8`).
    Pong = 8,
    /// Close (`9`).
    Close = 9,
}

/// Computes `gensign` plaintext token for a given `session_id`, `path`, `nonce`, and `timestamp_ms`.
///
/// Format (`03` §3.1, verified at `0x140fef3e0` -> `0x140a43ff0`):
/// - `sid_sha = lowercase_hex(SHA256(session_id))`
/// - HMAC input: `Fb93ZNftshbftT9143nbFtf8Md_<path>_<nonce>_<timestamp_ms>_<sid_sha>`
/// - HMAC key: `"zF01TfcmzRhmcs3qlzk4zh36nC"`
/// - Output: `nonce=<nonce>&timestamp=<timestamp_ms>&sign=<lowercase_hex_hmac_sha256>`
pub fn gensign_with(session_id: &str, path: &str, nonce: u64, timestamp_ms: u128) -> String {
    let sid_sha = to_lowercase_hex(&Sha256::digest(session_id.as_bytes()));
    let hmac_input = format!("{GENSIGN_PREFIX}{path}_{nonce}_{timestamp_ms}_{sid_sha}");
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(GENSIGN_HMAC_KEY).expect("26-byte HMAC key is always valid");
    mac.update(hmac_input.as_bytes());
    let digest = mac.finalize().into_bytes();
    let sig_hex = to_lowercase_hex(&digest);
    format!("nonce={nonce}&timestamp={timestamp_ms}&sign={sig_hex}")
}

/// Generates a random `nonce` in `[10_000, 100_000_000)` and current UTC millisecond timestamp,
/// then computes the `gensign` plaintext token for `(session_id, path)`.
pub fn gensign(session_id: &str, path: &str) -> String {
    let nonce = random_gensign_nonce();
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    gensign_with(session_id, path, nonce, timestamp_ms)
}

/// Convenience wrapper for `gensign(session_id, "/sync/event/register")`.
pub fn gensign_event_register(session_id: &str) -> String {
    gensign(session_id, EVENT_REGISTER_PATH)
}

/// Samples a uniform `u64` nonce in `[10_000, 100_000_000)` via `OsRng`.
pub fn random_gensign_nonce() -> u64 {
    let span = GENSIGN_NONCE_MAX - GENSIGN_NONCE_MIN;
    let mut buf = [0u8; 8];
    OsRng.fill_bytes(&mut buf);
    GENSIGN_NONCE_MIN + (u64::from_le_bytes(buf) % span)
}

/// ChaCha20-Poly1305 AEAD context with explicit 12-byte nonce prefix `[0,0,0,0 || counter_u64_le]`.
///
/// Matches `AeadCtx` in `fn-sync-client.exe` (`0x141748280`, `0x141748580`, `0x1417487e0`, `0x1417486c0`):
/// - Pre-ECDH stage uses [`AeadCtx::pre_ecdh()`] (`PRE_ECDH_PSK`).
/// - Post-ECDH stage uses [`AeadCtx::from_ecdh_ephemeral`] or [`AeadCtx::from_shared_secret`]
///   with the raw 32-byte X25519 shared secret (no HKDF/SHA-256 KDF) and separate `send_counter`
///   / `recv_counter` initialized to `0`.
pub struct AeadCtx {
    key: [u8; 32],
    cipher: ChaCha20Poly1305,
    send_counter: AtomicU64,
    recv_counter: AtomicU64,
}

impl std::fmt::Debug for AeadCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AeadCtx")
            .field("send_counter", &self.send_counter.load(Ordering::Relaxed))
            .field("recv_counter", &self.recv_counter.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl AeadCtx {
    /// Initializes a pre-ECDH context using [`PRE_ECDH_PSK`].
    pub fn pre_ecdh() -> Self {
        Self::from_shared_secret(PRE_ECDH_PSK)
    }

    /// Initializes an AEAD context directly from a raw 32-byte ChaCha20-Poly1305 key.
    pub fn from_shared_secret(key: [u8; 32]) -> Self {
        let cipher = ChaCha20Poly1305::new((&key).into());
        Self {
            key,
            cipher,
            send_counter: AtomicU64::new(0),
            recv_counter: AtomicU64::new(0),
        }
    }

    /// Derives a post-ECDH [`AeadCtx`] from an [`EphemeralSecret`] and raw 32-byte peer X25519 public key.
    pub fn from_ecdh_ephemeral(
        local_secret: EphemeralSecret,
        peer_pubkey: &[u8],
    ) -> Result<Self, ProtoError> {
        let peer_arr: [u8; 32] = peer_pubkey
            .try_into()
            .map_err(|_| ProtoError::InvalidPublicKeyLength(peer_pubkey.len()))?;
        let shared = local_secret.diffie_hellman(&PublicKey::from(peer_arr));
        Ok(Self::from_shared_secret(*shared.as_bytes()))
    }

    /// Derives a post-ECDH [`AeadCtx`] from a [`StaticSecret`] and raw 32-byte peer X25519 public key.
    pub fn from_ecdh_static(
        local_secret: &StaticSecret,
        peer_pubkey: &[u8],
    ) -> Result<Self, ProtoError> {
        let peer_arr: [u8; 32] = peer_pubkey
            .try_into()
            .map_err(|_| ProtoError::InvalidPublicKeyLength(peer_pubkey.len()))?;
        let shared = local_secret.diffie_hellman(&PublicKey::from(peer_arr));
        Ok(Self::from_shared_secret(*shared.as_bytes()))
    }

    /// Generates an ephemeral X25519 `(secret, public_key_32B)` pair using `OsRng`.
    pub fn generate_ephemeral_keypair() -> (EphemeralSecret, [u8; 32]) {
        let secret = EphemeralSecret::random_from_rng(OsRng);
        let pubkey = PublicKey::from(&secret).to_bytes();
        (secret, pubkey)
    }

    /// Generates a static/reusable X25519 `(secret, public_key_32B)` pair using `OsRng` (useful for tests/servers).
    pub fn generate_static_keypair() -> (StaticSecret, [u8; 32]) {
        let secret = StaticSecret::random_from_rng(OsRng);
        let pubkey = PublicKey::from(&secret).to_bytes();
        (secret, pubkey)
    }

    /// Builds the 12-byte ChaCha20-Poly1305 nonce: `[0, 0, 0, 0 || counter_u64_le]`.
    pub fn nonce_from_counter(counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());
        nonce
    }

    /// Extracts the `u64` little-endian counter from a 12-byte nonce if its first 4 bytes are zero.
    pub fn counter_from_nonce(nonce: &[u8; 12]) -> Option<u64> {
        if nonce[0..4] != [0, 0, 0, 0] {
            return None;
        }
        let tail: [u8; 8] = nonce[4..12].try_into().ok()?;
        Some(u64::from_le_bytes(tail))
    }

    /// Returns the raw 32-byte AEAD key.
    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// Returns the current send counter value without incrementing.
    pub fn send_counter(&self) -> u64 {
        self.send_counter.load(Ordering::Relaxed)
    }

    /// Returns the current receive counter value without incrementing.
    pub fn recv_counter(&self) -> u64 {
        self.recv_counter.load(Ordering::Relaxed)
    }

    /// Resets both `send_counter` and `recv_counter` to `0`.
    pub fn reset_counters(&self) {
        self.send_counter.store(0, Ordering::Relaxed);
        self.recv_counter.store(0, Ordering::Relaxed);
    }

    /// Atomically allocates the next send counter and encrypts `plaintext` into
    /// `[nonce (12B) || ciphertext || Poly1305 tag (16B)]`.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, ProtoError> {
        let counter = self.send_counter.fetch_add(1, Ordering::Relaxed);
        self.encrypt_with_counter(counter, plaintext)
    }

    /// Encrypts `plaintext` with an explicit `counter` into
    /// `[nonce (12B) || ciphertext || Poly1305 tag (16B)]`.
    pub fn encrypt_with_counter(
        &self,
        counter: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtoError> {
        let nonce_bytes = Self::nonce_from_counter(counter);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct_and_tag = self
            .cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| ProtoError::AeadEncrypt)?;

        let mut frame = Vec::with_capacity(12 + ct_and_tag.len());
        frame.extend_from_slice(&nonce_bytes);
        frame.extend_from_slice(&ct_and_tag);
        Ok(frame)
    }

    /// Decrypts `[nonce (12B) || ciphertext || Poly1305 tag (16B)]`, slicing `frame[0..12]`
    /// as the nonce and incrementing `recv_counter`.
    pub fn decrypt(&self, frame: &[u8]) -> Result<Vec<u8>, ProtoError> {
        if frame.len() < AEAD_MIN_FRAME_LEN {
            return Err(ProtoError::AeadFrameTooShort {
                min: AEAD_MIN_FRAME_LEN,
                actual: frame.len(),
            });
        }
        let nonce = Nonce::from_slice(&frame[0..12]);
        let plaintext = self
            .cipher
            .decrypt(nonce, &frame[12..])
            .map_err(|_| ProtoError::AeadDecrypt)?;
        self.recv_counter.fetch_add(1, Ordering::Relaxed);
        Ok(plaintext)
    }

    /// Encrypts `plaintext` and encodes `[nonce_12B || ct || tag_16B]` with Standard Base64.
    pub fn encrypt_b64(&self, plaintext: &[u8]) -> Result<String, ProtoError> {
        let frame = self.encrypt(plaintext)?;
        Ok(B64_STANDARD.encode(frame))
    }

    /// Decodes Standard Base64 `b64_frame` and decrypts `[nonce_12B || ct || tag_16B]`.
    pub fn decrypt_b64(&self, b64_frame: &str) -> Result<Vec<u8>, ProtoError> {
        let raw = B64_STANDARD.decode(b64_frame.trim())?;
        self.decrypt(&raw)
    }

    /// Serializes a [`WsMessage`] with `prost` and encrypts it into an AEAD binary WS frame.
    pub fn encrypt_ws_message(&self, msg: &WsMessage) -> Result<Vec<u8>, ProtoError> {
        let proto_bytes = msg.encode_to_vec();
        self.encrypt(&proto_bytes)
    }

    /// Decrypts an AEAD binary WS frame and decodes it as a [`WsMessage`].
    pub fn decrypt_ws_message(&self, frame: &[u8]) -> Result<WsMessage, ProtoError> {
        let plain = self.decrypt(frame)?;
        Ok(WsMessage::decode(plain.as_slice())?)
    }
}

/// HTTP Upgrade headers for `WS /sync/event/register` (`03` §3.1 + `0.2.6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsUpgradeHeaders {
    /// `x-sessionid`
    pub session_id: String,
    /// `x-sign` (`Base64(AEAD_PSK(gensign_plain))`)
    pub sign: String,
    /// `x-connid`
    pub conn_id: String,
    /// `x-client` (`Base64(AEAD_PSK(client_x25519_pubkey_32B))`)
    pub client: String,
    /// `x-ws-wire-format` (`"protobuf"`)
    pub ws_wire_format: String,
    /// `x-client-version`
    pub client_version: String,
    /// `x-session-mode` (`"detached-v1"`)
    pub session_mode: Option<String>,
    /// `x-client-app-version` (`"0.2.6"`)
    pub client_app_version: Option<String>,
    /// Optional `Cookie: mode=relay` (only when relay mode is enabled; `None` for direct IP).
    pub cookie: Option<String>,
}

impl WsUpgradeHeaders {
    /// Builds `/sync/event/register` Upgrade headers using a fresh random `gensign` token
    /// and the supplied pre-ECDH [`AeadCtx`] (typically [`AeadCtx::pre_ecdh()`]).
    pub fn build(
        pre_ecdh: &AeadCtx,
        session_id: impl Into<String>,
        conn_id: impl Into<String>,
        client_pubkey: &[u8; 32],
        client_version: impl Into<String>,
        relay_mode: bool,
    ) -> Result<Self, ProtoError> {
        let session_id = session_id.into();
        let sign_plain = gensign_event_register(&session_id);
        Self::build_with_sign_plain(
            pre_ecdh,
            session_id,
            conn_id,
            client_pubkey,
            client_version,
            &sign_plain,
            relay_mode,
        )
    }

    /// Deterministic builder taking an explicit `sign_plain` string (useful for unit tests).
    pub fn build_with_sign_plain(
        pre_ecdh: &AeadCtx,
        session_id: impl Into<String>,
        conn_id: impl Into<String>,
        client_pubkey: &[u8; 32],
        client_version: impl Into<String>,
        sign_plain: &str,
        relay_mode: bool,
    ) -> Result<Self, ProtoError> {
        let sign = pre_ecdh.encrypt_b64(sign_plain.as_bytes())?;
        let client = pre_ecdh.encrypt_b64(client_pubkey)?;
        Ok(Self {
            session_id: session_id.into(),
            sign,
            conn_id: conn_id.into(),
            client,
            ws_wire_format: WS_WIRE_FORMAT_PROTOBUF.to_string(),
            client_version: client_version.into(),
            session_mode: Some(SESSION_MODE_DETACHED_V1.to_string()),
            client_app_version: Some(crate::http_sync::CLIENT_APP_VERSION.to_string()),
            cookie: relay_mode.then(|| "mode=relay".to_string()),
        })
    }

    /// Returns ordered `(header_name, header_value)` pairs ready to attach to an HTTP Upgrade request.
    pub fn to_header_pairs(&self) -> Vec<(String, String)> {
        let mut headers = Vec::with_capacity(9);
        if let Some(cookie) = &self.cookie {
            headers.push(("Cookie".to_string(), cookie.clone()));
        }
        headers.push(("x-sessionid".to_string(), self.session_id.clone()));
        headers.push(("x-sign".to_string(), self.sign.clone()));
        headers.push(("x-connid".to_string(), self.conn_id.clone()));
        headers.push(("x-client".to_string(), self.client.clone()));
        headers.push((
            "x-ws-wire-format".to_string(),
            self.ws_wire_format.clone(),
        ));
        headers.push((
            "x-client-version".to_string(),
            self.client_version.clone(),
        ));
        if let Some(session_mode) = &self.session_mode {
            headers.push(("x-session-mode".to_string(), session_mode.clone()));
        }
        if let Some(app_ver) = &self.client_app_version {
            headers.push(("x-client-app-version".to_string(), app_ver.clone()));
        }
        headers
    }
}

/// Formats bytes as lowercase hexadecimal string.
pub(crate) fn to_lowercase_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
