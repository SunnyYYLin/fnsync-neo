//! `/sync/*` HTTP sync wire protocol helpers, route table, `x-*` headers, `x-checksum`,
//! `Authorization: Bearer`, and `fast_rsync` signature options.
//!
//! Matches `docs/03-auth-and-sync-protocol.md` §5 & §6 (`chanel.rs`, `uploader.rs`, `downloader.rs`).

use std::hash::Hasher;

use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use fast_rsync::SignatureOptions;
use md5::{Digest, Md5};
use siphasher::sip::SipHasher24;

use crate::error::ProtoError;
use crate::event_ws::{to_lowercase_hex, AeadCtx};
use crate::models::SyncMode;

/// File size threshold (`100 MiB = 104,857,600` bytes) switching `fast_rsync` block size
/// between `1 KiB` and `1 MiB` (`03` §6.1).
pub const RSYNC_SMALL_FILE_THRESHOLD: u64 = 104_857_600;
/// `fast_rsync` block size for files `<= 100 MiB` (`1024` bytes).
pub const RSYNC_SMALL_BLOCK_SIZE: u32 = 1024;
/// `fast_rsync` block size for files `> 100 MiB` (`1 MiB = 1,048,576` bytes).
pub const RSYNC_LARGE_BLOCK_SIZE: u32 = 1_048_576;
/// `fast_rsync` MD4 cryptographic hash truncation length (`16` bytes = full MD4).
pub const RSYNC_CRYPTO_HASH_SIZE: u32 = 16;
/// `fast_rsync` delta format magic (`"rs\x026"`, `0x36027372`).
pub const RSYNC_DELTA_MAGIC: u32 = 0x3602_7372;

/// Minimum trimOS version required for Team Folder access (`01` §4.2, `03` §2.3).
pub const TEAM_FOLDER_MIN_TRIM_VERSION: &str = "1.2.0";
/// Minimum server version required for ACL-safe team path access (`03` §5.3).
pub const ACL_MIN_SERVER_VERSION: &str = "0.20.8";
/// Official `fnsync-rs` SDK protocol version string matching `0.2.6` (`x-client-version`).
pub const CLIENT_SDK_VERSION: &str = "0.20.11";
/// Official desktop app version string matching `0.2.6` (`x-client-app-version`).
pub const CLIENT_APP_VERSION: &str = "0.2.6";

/// Windows FILETIME ticks between `1601-01-01` and Unix epoch `1970-01-01`.
pub const FILETIME_UNIX_EPOCH_DIFF: u64 = 116_444_736_000_000_000;
/// Windows FILETIME ticks per second (`10_000_000`).
pub const FILETIME_TICKS_PER_SEC: u64 = 10_000_000;

/// NAS OS edition query endpoint (`GET /sync/comm` with `x-comm-action: Lw==`).
pub const SYNC_COMM_PATH: &str = "/sync/comm";

/// Canonical `x-*` request and response header names used on `/sync/*`.
pub mod headers {
    /// Standard Base64 of `\`-normalized remote relative path.
    pub const X_FILE: &str = "x-file";
    /// Standard Base64 of `\`-normalized watch root path.
    pub const X_WATCH_ROOT: &str = "x-watch-root";
    /// Connection ID string.
    pub const X_CONNID: &str = "x-connid";
    /// Decimal `u16` trace ID.
    pub const X_TRACE_ID: &str = "x-trace-id";
    /// Decimal SipHash-2-4 `u64` of watch root.
    pub const X_OPS_HASH: &str = "x-ops-hash";
    /// Decimal `u32` user ID.
    pub const X_UID: &str = "x-uid";
    /// Decimal `u8` sync mode (`1=uploadonly`, `2=downloadonly` inferred, `3=bisynchronous`).
    pub const X_SYNC_MODE: &str = "x-sync-mode";
    /// Decimal `u64` nonce.
    pub const X_NONCE: &str = "x-nonce";
    /// Decimal Unix millisecond timestamp.
    pub const X_TM: &str = "x-tm";
    /// Decimal `u32` route magic from the BE table at `0x14261d170`.
    pub const X_MAGIC: &str = "x-magic";
    /// Active NAS session token.
    pub const X_USER_TOKEN: &str = "x-user-token";
    /// Optional session identifier.
    pub const X_SESSION: &str = "x-session";
    /// Bearer AEAD token (`Bearer <Base64(AEAD_ECDH(...))>`).
    pub const AUTHORIZATION: &str = "Authorization";
    /// Payload byte length (`genapply`, `travel`).
    pub const X_BODYLEN: &str = "x-bodylen";
    /// Expected server base version (`genapply`).
    pub const X_SYNC_BASE_VERSION: &str = "x-sync-base-version";
    /// Optional expected base version (`upload`, `delete`, `rename`).
    pub const X_BASE_VERSION: &str = "x-base-version";
    /// Lowercase 32-char hex MD5 of `file_size.to_be_bytes() || remote_path_utf8`.
    pub const X_CHECKSUM: &str = "x-checksum";
    /// File creation timestamp in Unix seconds.
    pub const X_FILE_CT: &str = "x-file-ct";
    /// File modification timestamp in Unix seconds (request & response).
    pub const X_FMTIME: &str = "x-fmtime";
    /// Server file creation timestamp in Unix seconds (response).
    pub const X_FCTIME: &str = "x-fctime";
    /// Expected file size (`upload`, `delete`).
    pub const X_FILESIZE: &str = "x-filesize";
    /// Upload/apply byte offset (`genapply`).
    pub const X_OFFSET: &str = "x-offset";
    /// MD5 hash of delta payload (`gendiff`).
    pub const X_DIFFMD5: &str = "x-diffmd5";
    /// `"true"` or `"false"` (`genapply`).
    pub const X_NEED_RSYNC: &str = "x-need-rsync";
    /// Path generation counter (`genapply`).
    pub const X_PATH_GENERATION: &str = "x-path-generation";
    /// Content version (`genapply`).
    pub const X_SYNC_CONTENT_VERSION: &str = "x-sync-content-version";
    /// Base64 source path (`rename`).
    pub const X_SRC: &str = "x-src";
    /// Base64 destination path (`rename`).
    pub const X_DST: &str = "x-dst";
    /// `"normal"` or `"shallow"` (`travel`).
    pub const X_TRAVEL_TYPE: &str = "x-travel-type";
    /// `"true"` or `"false"` (`travel`).
    pub const X_CHECK_ACL: &str = "x-check-acl";
    /// Base64 protobuf `ServerSettings` response header.
    pub const X_SERVER_SETTINGS: &str = "x-server-settings";
    /// Result status string response header (`"nodiff"`, `"succ down"`, `"PathNotExists"`, `"nochange"`).
    pub const X_RESULT: &str = "x-result";
    /// Server file version response header.
    pub const X_VERSION: &str = "x-version";
    /// Content byte offset response header.
    pub const X_CONTENT_OFFSET: &str = "x-content-offset";
    /// Returned chunk/diff byte length response header.
    pub const X_CONTENT_LEN: &str = "x-content-len";
    /// Original full file byte length response header.
    pub const X_ORIGIN_LEN: &str = "x-origin-len";
    /// WebSocket / HTTP event mode header (`"pull-v1"`).
    pub const X_EVENT_MODE: &str = "x-event-mode";
    /// WebSocket session mode header (`"detached-v1"`).
    pub const X_SESSION_MODE: &str = "x-session-mode";
    /// Server event stream epoch (`event/pull`).
    pub const X_EVENT_EPOCH: &str = "x-event-epoch";
    /// Event pull cursor (`event/pull`).
    pub const X_EVENT_CURSOR: &str = "x-event-cursor";
    /// Full pull hint (`event/pull`).
    pub const X_EVENT_FULL: &str = "x-event-full";
    /// Sync conflict resolution protocol mode (`"base-v1"`).
    pub const X_SYNC_CONFLICT_MODE: &str = "x-sync-conflict-mode";
    /// Suppress remote overwrite (`0.2.6`).
    pub const X_SYNC_NO_REPLACE: &str = "x-sync-no-replace";
    /// Travel content filter hint (`0.2.6`).
    pub const X_TRAVEL_CONTENT: &str = "x-travel-content";
    /// Conflict rejection reason detail response header (`0.2.6`).
    pub const X_CONFLICT_DETAIL: &str = "x-conflict-detail";
    /// Sync epoch header (`0.2.6`).
    pub const X_SYNC_EPOCH: &str = "x-sync-epoch";
    /// Sync sequence ID header (`0.2.6`).
    pub const X_SYNC_ID: &str = "x-sync-id";
    /// Expected server base epoch (`0.2.6`).
    pub const X_SYNC_BASE_EPOCH: &str = "x-sync-base-epoch";
    /// Expected server base ID (`0.2.6`).
    pub const X_SYNC_BASE_ID: &str = "x-sync-base-id";
    /// Expected server base metadata size (`0.2.6`).
    pub const X_SYNC_BASE_META_SIZE: &str = "x-sync-base-meta-size";
    /// Expected server base mtime (`0.2.6`).
    pub const X_SYNC_BASE_MTIME: &str = "x-sync-base-mtime";
    /// Expected server base hash (`0.2.6`).
    pub const X_SYNC_BASE_HASH: &str = "x-sync-base-hash";
    /// Expected server base size (`0.2.6`).
    pub const X_SYNC_BASE_SIZE: &str = "x-sync-base-size";
    /// Content hash header (`0.2.6`).
    pub const X_SYNC_CONTENT_HASH: &str = "x-sync-content-hash";
    /// Target file length header (`0.2.6`).
    pub const X_SYNC_TARGET_FILE_LEN: &str = "x-sync-target-file-len";
    /// Client app version string (`"0.2.6"`).
    pub const X_CLIENT_APP_VERSION: &str = "x-client-app-version";
    /// Client device name (`0.2.6`).
    pub const X_DEVICE_NAME: &str = "x-device-name";
    /// Client device ID (`0.2.6`).
    pub const X_DEVICE_ID: &str = "x-device-id";
    /// NAS username (`0.2.6`).
    pub const X_USERNAME: &str = "x-username";
    /// Client LAN IP (`0.2.6`).
    pub const X_LAN_IP: &str = "x-lan-ip";
}

/// Big-endian 4-byte `x-magic` constants indexed by route ordinal `0..=8` (`0x14261d170` / `0.2.6`).
pub const SYNC_MAGIC_BE_TABLE: [[u8; 4]; 9] = [
    [0x00, 0x00, 0x93, 0x86], // 0: /sync/gendiff     = 37766
    [0x00, 0x08, 0x98, 0x86], // 1: /sync/gensign     = 563334
    [0x00, 0x00, 0x78, 0x95], // 2: /sync/genapply    = 30869
    [0x00, 0x02, 0x19, 0x26], // 3: /sync/upload      = 137510
    [0x00, 0x05, 0x87, 0x44], // 4: /sync/delete      = 362308
    [0x00, 0x06, 0x19, 0x34], // 5: /sync/gendir      = 399668
    [0x00, 0x31, 0x39, 0x67], // 6: /sync/rename      = 3225959
    [0x00, 0x07, 0x19, 0x96], // 7: /sync/travel      = 465302
    [0x00, 0x07, 0x19, 0x97], // 8: /sync/event/pull  = 465303
];

/// All 9 HTTP sync routes in `chanel.rs` (`03` §5.1 + `0.2.6` `/sync/event/pull`).
///
/// Note: There is no `/sync/download` route; full-file downloads use [`SyncRoute::Upload`]
/// (`GET /sync/upload`) and delta downloads use [`SyncRoute::GenDiff`] (`POST /sync/gendiff`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum SyncRoute {
    /// `POST /sync/gendiff` (`x-magic = 37766`).
    GenDiff = 0,
    /// `POST /sync/gensign` (`x-magic = 563334`).
    GenSign = 1,
    /// `POST /sync/genapply` (`x-magic = 30869`).
    GenApply = 2,
    /// `GET /sync/upload` (`x-magic = 137510`, server -> client full/range download).
    Upload = 3,
    /// `DELETE /sync/delete` (`x-magic = 362308`).
    Delete = 4,
    /// `GET /sync/gendir` (`x-magic = 399668`, create remote directory, checks 2xx only).
    GenDir = 5,
    /// `POST /sync/rename` (`x-magic = 3225959`).
    Rename = 6,
    /// `POST /sync/travel` (`x-magic = 465302`).
    Travel = 7,
    /// `POST /sync/event/pull` (`x-magic = 465303`, `0.2.6`).
    EventPull = 8,
}

impl SyncRoute {
    /// All 9 routes in canonical `chanel::do_send` jump-table order (`0..=8`).
    pub const ALL: [SyncRoute; 9] = [
        Self::GenDiff,
        Self::GenSign,
        Self::GenApply,
        Self::Upload,
        Self::Delete,
        Self::GenDir,
        Self::Rename,
        Self::Travel,
        Self::EventPull,
    ];

    /// HTTP method string (`"GET"`, `"POST"`, or `"DELETE"`).
    pub const fn method(self) -> &'static str {
        match self {
            Self::GenDiff
            | Self::GenSign
            | Self::GenApply
            | Self::Rename
            | Self::Travel
            | Self::EventPull => "POST",
            Self::Upload | Self::GenDir => "GET",
            Self::Delete => "DELETE",
        }
    }

    /// URL path starting with `/sync/...`.
    pub const fn path(self) -> &'static str {
        match self {
            Self::GenDiff => "/sync/gendiff",
            Self::GenSign => "/sync/gensign",
            Self::GenApply => "/sync/genapply",
            Self::Upload => "/sync/upload",
            Self::Delete => "/sync/delete",
            Self::GenDir => "/sync/gendir",
            Self::Rename => "/sync/rename",
            Self::Travel => "/sync/travel",
            Self::EventPull => "/sync/event/pull",
        }
    }

    /// Raw big-endian 4-byte `x-magic` entry from `SYNC_MAGIC_BE_TABLE`.
    pub const fn magic_be_bytes(self) -> [u8; 4] {
        SYNC_MAGIC_BE_TABLE[self as usize]
    }

    /// `x-magic` decimal `u32` value (`u32::from_be_bytes(magic_be_bytes)`).
    pub const fn magic(self) -> u32 {
        u32::from_be_bytes(self.magic_be_bytes())
    }

    /// Builds `<http|https>://<address>/sync/<route>` (`03` §5.1).
    pub fn build_url(self, tls: bool, address: &str) -> String {
        let scheme = if tls { "https" } else { "http" };
        let trimmed = address.trim_end_matches('/');
        format!("{scheme}://{trimmed}{}", self.path())
    }
}

/// Builds `<ws|wss>://<address><path>` (`03` §1.1 & §3.1).
pub fn build_ws_url(tls: bool, address: &str, path: &str) -> String {
    let scheme = if tls { "wss" } else { "ws" };
    let trimmed = address.trim_end_matches('/');
    if path.starts_with('/') {
        format!("{scheme}://{trimmed}{path}")
    } else {
        format!("{scheme}://{trimmed}/{path}")
    }
}

/// Traversal mode for `POST /sync/travel` (`x-travel-type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TravelType {
    /// Recursive full tree walk (`"normal"`).
    Normal,
    /// Single-level shallow listing (`"shallow"`).
    Shallow,
}

impl TravelType {
    /// Wire header value (`"normal"` or `"shallow"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Shallow => "shallow",
        }
    }
}

/// Replaces Windows backslashes (`\`) with forward slashes (`/`) (`0x141737500`).
pub fn normalize_slashes(path: &str) -> String {
    path.replace('\\', "/")
}

/// Normalizes `\` -> `/` and Standard Base64-encodes a sync path header
/// (`x-file`, `x-watch-root`, `x-src`, `x-dst`).
pub fn encode_sync_path(path: &str) -> String {
    let normalized = normalize_slashes(path);
    B64_STANDARD.encode(normalized.as_bytes())
}

/// Decodes a Standard Base64 sync path header back to UTF-8.
pub fn decode_sync_path(b64: &str) -> Result<String, ProtoError> {
    let raw = B64_STANDARD.decode(b64.trim())?;
    Ok(String::from_utf8(raw)?)
}

/// Computes `x-ops-hash` / `CtlAddWatch.ops_hash` using SipHash-2-4 (`0x141729250`).
pub fn compute_ops_hash(watch_root: &str) -> u64 {
    let mut hasher = SipHasher24::new();
    hasher.write(watch_root.as_bytes());
    hasher.finish()
}

/// Normalizes `\` -> `/` before computing SipHash-2-4 `ops_hash`.
pub fn compute_ops_hash_normalized(watch_root: &str) -> u64 {
    let normalized = normalize_slashes(watch_root);
    compute_ops_hash(&normalized)
}

/// Builds the plaintext buffer encrypted into `Authorization: Bearer ...`:
/// `u64_be(nonce) || u128_be(tm_ms) || utf8(x_file_b64)` (`03` §5.2).
pub fn build_sync_auth_plaintext(nonce: u64, tm_ms: u128, x_file_b64: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + 16 + x_file_b64.len());
    buf.extend_from_slice(&nonce.to_be_bytes());
    buf.extend_from_slice(&tm_ms.to_be_bytes());
    buf.extend_from_slice(x_file_b64.as_bytes());
    buf
}

/// Builds `Authorization: Bearer <Base64(AEAD_ECDH(u64_be(nonce) || u128_be(tm_ms) || utf8(x_file_b64)))>`
/// using the post-ECDH [`AeadCtx`] (`03` §5.2).
pub fn build_sync_auth_bearer(
    aead: &AeadCtx,
    nonce: u64,
    tm_ms: u128,
    x_file_b64: &str,
) -> Result<String, ProtoError> {
    let plaintext = build_sync_auth_plaintext(nonce, tm_ms, x_file_b64);
    let token_b64 = aead.encrypt_b64(&plaintext)?;
    Ok(format!("Bearer {token_b64}"))
}

/// Decrypts and parses a `Bearer <b64>` header produced by [`build_sync_auth_bearer`],
/// returning `(nonce, tm_ms, x_file_b64)`.
pub fn parse_sync_auth_bearer(
    aead: &AeadCtx,
    auth_header: &str,
) -> Result<(u64, u128, String), ProtoError> {
    let b64 = auth_header
        .strip_prefix("Bearer ")
        .ok_or(ProtoError::AeadDecrypt)?;
    let plain = aead.decrypt_b64(b64)?;
    if plain.len() < 24 {
        return Err(ProtoError::AeadFrameTooShort {
            min: 24,
            actual: plain.len(),
        });
    }
    let nonce = u64::from_be_bytes(plain[0..8].try_into().expect("8 bytes"));
    let tm_ms = u128::from_be_bytes(plain[8..24].try_into().expect("16 bytes"));
    let x_file_b64 = String::from_utf8(plain[24..].to_vec())?;
    Ok((nonce, tm_ms, x_file_b64))
}

/// Computes `x-checksum`: lowercase 32-char hex MD5 over
/// `file_size.to_be_bytes() || remote_path_utf8` (`03` §5.3).
pub fn compute_x_checksum(file_size: u64, remote_path: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(file_size.to_be_bytes());
    hasher.update(remote_path.as_bytes());
    let digest = hasher.finalize();
    to_lowercase_hex(&digest)
}

/// Computes lowercase 32-char hex MD5 of arbitrary bytes (e.g. `x-diffmd5`).
pub fn compute_md5_hex(data: &[u8]) -> String {
    let digest = Md5::digest(data);
    to_lowercase_hex(&digest)
}

/// Incremental MD5 hasher for streaming large files without loading them into memory.
#[derive(Clone, Debug, Default)]
pub struct StreamingMd5 {
    hasher: Md5,
}

impl StreamingMd5 {
    /// Creates a new streaming MD5 hasher.
    pub fn new() -> Self {
        Self { hasher: Md5::new() }
    }

    /// Feeds a chunk of bytes into the MD5 digest.
    pub fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    /// Finalizes the digest and returns lowercase 32-char hex.
    pub fn finalize_hex(self) -> String {
        let digest = self.hasher.finalize();
        to_lowercase_hex(&digest)
    }
}

/// Returns the `fast_rsync` block size (`1 KiB` for `<= 100 MiB`, `1 MiB` otherwise).
pub const fn rsync_block_size(file_size: u64) -> u32 {
    if file_size <= RSYNC_SMALL_FILE_THRESHOLD {
        RSYNC_SMALL_BLOCK_SIZE
    } else {
        RSYNC_LARGE_BLOCK_SIZE
    }
}

/// Returns `fast_rsync::SignatureOptions` matching `fn-sync-client.exe` (`03` §6.1):
/// `block_size = 1 KiB <= 100 MiB else 1 MiB`, `crypto_hash_size = 16` (`MD4`).
pub const fn rsync_signature_options(file_size: u64) -> SignatureOptions {
    SignatureOptions {
        block_size: rsync_block_size(file_size),
        crypto_hash_size: RSYNC_CRYPTO_HASH_SIZE,
    }
}

/// Converts Unix seconds (`u64`) to Windows `FILETIME` (`100ns` intervals since `1601-01-01`).
pub const fn unix_secs_to_filetime(secs: u64) -> u64 {
    secs.saturating_mul(FILETIME_TICKS_PER_SEC)
        .saturating_add(FILETIME_UNIX_EPOCH_DIFF)
}

/// Converts Windows `FILETIME` back to Unix seconds (`u64`), returning `None` if before 1970.
pub const fn filetime_to_unix_secs(filetime: u64) -> Option<u64> {
    if filetime < FILETIME_UNIX_EPOCH_DIFF {
        None
    } else {
        Some((filetime - FILETIME_UNIX_EPOCH_DIFF) / FILETIME_TICKS_PER_SEC)
    }
}

/// Inputs required to construct the common `/sync/*` HTTP headers (`03` §5.2).
#[derive(Clone, Debug)]
pub struct CommonSyncHeadersParams<'a> {
    /// Target `/sync/*` route.
    pub route: SyncRoute,
    /// Remote file/dir path relative to watch root (encoded as `x-file`).
    pub remote_path: &'a str,
    /// Watch root path (encoded as `x-watch-root`).
    pub watch_root: &'a str,
    /// Connection ID (`x-connid`).
    pub conn_id: &'a str,
    /// Per-request trace ID (`x-trace-id`).
    pub trace_id: u16,
    /// Watch root SipHash-2-4 (`x-ops-hash`).
    pub ops_hash: u64,
    /// NAS user ID (`x-uid`).
    pub uid: u32,
    /// Task sync mode (`x-sync-mode`).
    pub sync_mode: SyncMode,
    /// Request replay-protection nonce (`x-nonce`).
    pub nonce: u64,
    /// Unix millisecond timestamp (`x-tm`).
    pub tm_ms: u128,
    /// NAS session auth token (`x-user-token`).
    pub user_token: &'a str,
    /// Optional session identifier (`x-session`).
    pub session: Option<&'a str>,
    /// Include `Cookie: mode=relay` (always `false` for direct-IP mode).
    pub relay_mode: bool,
}

/// Builds the complete common HTTP header list for a `/sync/*` request (`03` §5.2).
pub fn build_common_sync_headers(
    aead: &AeadCtx,
    params: &CommonSyncHeadersParams<'_>,
) -> Result<Vec<(String, String)>, ProtoError> {
    let x_file_b64 = encode_sync_path(params.remote_path);
    let x_watch_root_b64 = encode_sync_path(params.watch_root);
    let auth_bearer = build_sync_auth_bearer(aead, params.nonce, params.tm_ms, &x_file_b64)?;

    let mut out = Vec::with_capacity(14);
    out.push((headers::X_FILE.to_string(), x_file_b64));
    out.push((headers::X_WATCH_ROOT.to_string(), x_watch_root_b64));
    out.push((headers::X_CONNID.to_string(), params.conn_id.to_string()));
    out.push((headers::X_TRACE_ID.to_string(), params.trace_id.to_string()));
    out.push((headers::X_OPS_HASH.to_string(), params.ops_hash.to_string()));
    out.push((headers::X_UID.to_string(), params.uid.to_string()));
    out.push((
        headers::X_SYNC_MODE.to_string(),
        params.sync_mode.to_x_sync_mode().to_string(),
    ));
    out.push((headers::X_NONCE.to_string(), params.nonce.to_string()));
    out.push((headers::X_TM.to_string(), params.tm_ms.to_string()));
    out.push((headers::X_MAGIC.to_string(), params.route.magic().to_string()));
    out.push((
        headers::X_USER_TOKEN.to_string(),
        params.user_token.to_string(),
    ));
    out.push((headers::AUTHORIZATION.to_string(), auth_bearer));
    if let Some(session) = params.session {
        out.push((headers::X_SESSION.to_string(), session.to_string()));
    }
    if params.relay_mode {
        out.push(("Cookie".to_string(), "mode=relay".to_string()));
    }
    Ok(out)
}
