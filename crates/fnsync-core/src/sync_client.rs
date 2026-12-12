//! HTTP `/sync/*` transport client covering all 8 `SyncRoute` routes and `tokio` token-bucket throttling.
//!
//! Matches `docs/03-auth-and-sync-protocol.md` §5 (`chanel.rs`) and `fnsync_proto::http_sync`.

use std::sync::atomic::{AtomicI64, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use fnsync_proto::http_sync::{
    build_common_sync_headers, encode_sync_path, headers, normalize_slashes,
    CommonSyncHeadersParams, SyncRoute, TravelType, ACL_MIN_SERVER_VERSION,
};
use fnsync_proto::models::{SyncMode, TrafficStat};
use fnsync_proto::pb::{travel_node, FilterRule, ServerSettings, TravelDirAttr, TravelNode};
use futures_util::StreamExt;
use prost::Message;
use rand::RngCore;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use tokio::sync::Mutex;

use crate::error::{CoreError, CoreResult};
use crate::event_ws::SharedSyncSession;
use crate::nas_client::normalize_direct_address;

/// Asynchronous `tokio` token-bucket rate limiter (zero busy polling).
#[derive(Debug)]
pub struct RateLimiter {
    /// Bytes per second (`<= 0` means unlimited).
    rate_bps: AtomicI64,
    state: Mutex<TokenBucketState>,
}

#[derive(Debug)]
struct TokenBucketState {
    tokens: f64,
    last_refill: Instant,
}

impl RateLimiter {
    /// Creates a rate limiter from a KB/s setting (`<= 0` = unlimited, `01` §8.1).
    pub fn from_kbps(kbps: i64) -> Self {
        let bps = if kbps <= 0 { -1 } else { kbps.saturating_mul(1024) };
        Self {
            rate_bps: AtomicI64::new(bps),
            state: Mutex::new(TokenBucketState {
                tokens: if bps > 0 { bps as f64 } else { 0.0 },
                last_refill: Instant::now(),
            }),
        }
    }

    /// Updates the rate limit dynamically in KB/s (`<= 0` or `-1` disables throttling).
    pub fn set_kbps(&self, kbps: i64) {
        let bps = if kbps <= 0 { -1 } else { kbps.saturating_mul(1024) };
        self.rate_bps.store(bps, Ordering::Relaxed);
    }

    /// Updates the rate limit dynamically in bytes/sec (`None` or `Some(0)` disables throttling).
    pub fn set_bytes_per_sec(&self, bps: Option<u64>) {
        let raw = match bps {
            Some(v) if v > 0 => v.min(i64::MAX as u64) as i64,
            _ => -1,
        };
        self.rate_bps.store(raw, Ordering::Relaxed);
    }

    /// Returns the configured limit in bytes/sec (`None` when unlimited).
    pub fn limit_bytes_per_sec(&self) -> Option<u64> {
        let v = self.rate_bps.load(Ordering::Relaxed);
        (v > 0).then_some(v as u64)
    }

    /// Acquires `bytes` tokens, sleeping asynchronously when bucket capacity is exceeded.
    pub async fn acquire(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut remaining = bytes as f64;
        loop {
            let bps = self.rate_bps.load(Ordering::Relaxed);
            if bps <= 0 {
                return;
            }
            let rate = bps as f64;
            let burst = rate.max(64.0 * 1024.0);

            let wait_dur = {
                let mut st = self.state.lock().await;
                let now = Instant::now();
                let elapsed = now.duration_since(st.last_refill).as_secs_f64();
                if elapsed > 0.0 {
                    st.tokens = (st.tokens + elapsed * rate).min(burst);
                    st.last_refill = now;
                }
                if st.tokens >= remaining {
                    st.tokens -= remaining;
                    return;
                }
                if st.tokens > 0.0 {
                    remaining -= st.tokens;
                    st.tokens = 0.0;
                }
                let deficit = remaining.min(burst);
                Duration::from_secs_f64((deficit / rate).max(0.001))
            };

            tokio::time::sleep(wait_dur).await;
        }
    }
}

/// Sliding 1-second bandwidth meter producing [`TrafficStat`] (`tx` / `rx` bytes/sec).
#[derive(Debug)]
pub struct TrafficMeter {
    tx_total: AtomicU64,
    rx_total: AtomicU64,
    window: Mutex<TrafficWindow>,
}

#[derive(Debug)]
struct TrafficWindow {
    last_sample: Instant,
    last_tx: u64,
    last_rx: u64,
    cached_stat: TrafficStat,
}

impl Default for TrafficMeter {
    fn default() -> Self {
        Self {
            tx_total: AtomicU64::new(0),
            rx_total: AtomicU64::new(0),
            window: Mutex::new(TrafficWindow {
                last_sample: Instant::now(),
                last_tx: 0,
                last_rx: 0,
                cached_stat: TrafficStat::default(),
            }),
        }
    }
}

impl TrafficMeter {
    /// Records uploaded bytes.
    pub fn add_tx(&self, bytes: u64) {
        self.tx_total.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Records downloaded bytes.
    pub fn add_rx(&self, bytes: u64) {
        self.rx_total.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Computes current upload/download bytes/sec rate.
    pub async fn sample(&self) -> TrafficStat {
        let mut w = self.window.lock().await;
        let now = Instant::now();
        let dt = now.duration_since(w.last_sample).as_secs_f64();
        if dt >= 0.25 {
            let cur_tx = self.tx_total.load(Ordering::Relaxed);
            let cur_rx = self.rx_total.load(Ordering::Relaxed);
            let dtx = cur_tx.saturating_sub(w.last_tx);
            let drx = cur_rx.saturating_sub(w.last_rx);
            w.cached_stat = TrafficStat {
                tx: ((dtx as f64) / dt) as u64,
                rx: ((drx as f64) / dt) as u64,
            };
            w.last_tx = cur_tx;
            w.last_rx = cur_rx;
            w.last_sample = now;
        }
        w.cached_stat
    }
}

/// Shared upload/download rate limiters and bandwidth meter across the engine.
#[derive(Clone, Debug)]
pub struct BandwidthControl {
    /// Global upload rate limiter.
    pub upload: Arc<RateLimiter>,
    /// Global download rate limiter.
    pub download: Arc<RateLimiter>,
    /// Global live traffic meter.
    pub meter: Arc<TrafficMeter>,
}

impl Default for BandwidthControl {
    fn default() -> Self {
        Self::new(-1, -1)
    }
}

impl BandwidthControl {
    /// Creates bandwidth controls initialized with KB/s limits (`-1` = unlimited).
    pub fn new(upload_kbps: i64, download_kbps: i64) -> Self {
        Self {
            upload: Arc::new(RateLimiter::from_kbps(upload_kbps)),
            download: Arc::new(RateLimiter::from_kbps(download_kbps)),
            meter: Arc::new(TrafficMeter::default()),
        }
    }
}

/// Parsed response headers common across `/sync/*` endpoints (`03` §5.3).
#[derive(Clone, Debug, Default)]
pub struct SyncResponseMeta {
    /// Decoded `x-server-settings` header (or `None` when absent).
    pub server_settings: Option<ServerSettings>,
    /// `x-result` status (`"nodiff"`, `"succ down"`, `"PathNotExists"`, `"nochange"`, etc.).
    pub result: Option<String>,
    /// `x-version` server file version.
    pub version: Option<i64>,
    /// `x-sync-content-version` server content version.
    pub content_version: Option<i64>,
    /// `x-fctime` server creation timestamp (Unix seconds).
    pub fctime: Option<u64>,
    /// `x-fmtime` server modification timestamp (Unix seconds).
    pub fmtime: Option<u64>,
    /// `x-content-offset` byte offset.
    pub content_offset: Option<u64>,
    /// Returned chunk/diff byte length response header.
    pub content_len: Option<u64>,
    /// Original full file byte length (`x-origin-len`).
    pub origin_len: Option<u64>,
    /// Sync epoch header (`x-sync-epoch`, `0.2.6`).
    pub sync_epoch: Option<i64>,
    /// Sync sequence ID header (`x-sync-id`, `0.2.6`).
    pub sync_id: Option<i64>,
    /// Server content hash header (`x-sync-content-hash`, `0.2.6`).
    pub content_hash: Option<String>,
    /// Conflict detail reason (`x-conflict-detail`, `0.2.6`).
    pub conflict_detail: Option<String>,
}

impl SyncResponseMeta {
    /// Extracts typed `x-*` metadata from HTTP response headers.
    pub fn from_headers(map: &HeaderMap) -> Self {
        let get_str = |name: &str| -> Option<String> {
            map.get(name)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
        };
        let get_u64 = |name: &str| -> Option<u64> {
            get_str(name).and_then(|s| s.parse::<u64>().ok())
        };
        let get_i64 = |name: &str| -> Option<i64> {
            get_str(name).and_then(|s| s.parse::<i64>().ok())
        };

        Self {
            server_settings: get_str(headers::X_SERVER_SETTINGS)
                .and_then(|b64| ServerSettings::decode_header(&b64).ok()),
            result: get_str(headers::X_RESULT),
            version: get_i64(headers::X_VERSION),
            content_version: get_i64(headers::X_SYNC_CONTENT_VERSION),
            fctime: get_u64(headers::X_FCTIME),
            fmtime: get_u64(headers::X_FMTIME),
            content_offset: get_u64(headers::X_CONTENT_OFFSET),
            content_len: get_u64(headers::X_CONTENT_LEN),
            origin_len: get_u64(headers::X_ORIGIN_LEN),
            sync_epoch: get_i64(headers::X_SYNC_EPOCH),
            sync_id: get_i64(headers::X_SYNC_ID),
            content_hash: get_str(headers::X_SYNC_CONTENT_HASH),
            conflict_detail: get_str(headers::X_CONFLICT_DETAIL),
        }
    }
}

/// Chunk size (`256 KiB`) used when streaming `POST /sync/genapply` uploads.
const UPLOAD_CHUNK_SIZE: usize = 262_144;

/// Parameters for `POST /sync/genapply`.
#[derive(Clone, Default)]
pub struct GenApplyRequest {
    /// Remote file path relative to watch root (or full remote path per endpoint).
    pub remote_path: String,
    /// Expected server base version (`x-sync-base-version`).
    pub sync_base_version: Option<i64>,
    /// Checksum from `compute_x_checksum(file_size, remote_path)`.
    pub checksum: String,
    /// Upload byte offset (`x-offset`).
    pub offset: u64,
    /// File modification timestamp in Unix seconds (`x-fmtime`).
    pub fmtime_secs: u64,
    /// File creation timestamp in Unix seconds (`x-file-ct`).
    pub file_ct_secs: u64,
    /// Path generation counter (`x-path-generation`).
    pub path_generation: u64,
    /// `true` when body is a `fast_rsync` delta; `false` for full file upload.
    pub need_rsync: bool,
    /// Optional MD5 of delta payload (`x-diffmd5`).
    pub diff_md5: Option<String>,
    /// Optional content version (`x-sync-content-version`).
    pub content_version: Option<i64>,
    /// Raw full-file or `fast_rsync` delta body.
    pub body: Bytes,
    /// Optional file path + byte length for streaming full uploads without buffering in RAM.
    pub body_file: Option<(std::path::PathBuf, u64)>,
    /// Optional progress callback `(sent_so_far, total_len)` invoked per streamed chunk.
    pub progress_cb: Option<Arc<dyn Fn(u64, u64) + Send + Sync>>,
}

impl std::fmt::Debug for GenApplyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenApplyRequest")
            .field("remote_path", &self.remote_path)
            .field("sync_base_version", &self.sync_base_version)
            .field("checksum", &self.checksum)
            .field("offset", &self.offset)
            .field("fmtime_secs", &self.fmtime_secs)
            .field("file_ct_secs", &self.file_ct_secs)
            .field("path_generation", &self.path_generation)
            .field("need_rsync", &self.need_rsync)
            .field("diff_md5", &self.diff_md5)
            .field("content_version", &self.content_version)
            .field("body_len", &self.body.len())
            .field("body_file", &self.body_file)
            .field("has_progress_cb", &self.progress_cb.is_some())
            .finish()
    }
}

/// Response from `POST /sync/gensign`.
#[derive(Clone, Debug)]
pub struct GenSignResponse {
    /// Response metadata headers.
    pub meta: SyncResponseMeta,
    /// Serialized `fast_rsync::Signature` bytes.
    pub signature_bytes: Vec<u8>,
}

/// Response from `POST /sync/gendiff`.
#[derive(Clone, Debug)]
pub struct GenDiffResponse {
    /// Response metadata headers.
    pub meta: SyncResponseMeta,
    /// `true` if `x-result == "nodiff"` with empty body (remote matches local).
    pub no_diff: bool,
    /// `true` if server returned `409` / `x-result: nodiff` with raw full file bytes instead of a delta.
    pub is_raw_full: bool,
    /// `fast_rsync` delta payload bytes (or raw full file when `is_raw_full == true`; empty when `no_diff == true`).
    pub delta_bytes: Vec<u8>,
}

/// Streaming response from `GET /sync/upload` (`server -> client` full or ranged download).
pub struct DownloadStreamResponse {
    /// Parsed `x-*` response headers.
    pub meta: SyncResponseMeta,
    /// HTTP status code (`200` or `206`).
    pub status: u16,
    /// Underlying `reqwest::Response` stream.
    pub response: reqwest::Response,
}

/// Configuration for [`SyncClient`].
#[derive(Clone, Debug)]
pub struct SyncClientConfig {
    /// Direct NAS host or `host:port`.
    pub address: String,
    /// Use `https://` (`true`) or `http://` (`false`).
    pub tls: bool,
    /// Accept self-signed certificates when `tls == true` (default `false`).
    pub danger_accept_invalid_certs: bool,
    /// Watch root path (`x-watch-root`, `CtlAddWatch.path`).
    pub watch_root: String,
    /// Connection identifier (`x-connid`).
    pub conn_id: String,
    /// SipHash-2-4 watch root hash (`x-ops-hash`).
    pub ops_hash: u64,
    /// NAS user ID (`x-uid`).
    pub uid: u32,
    /// Task sync mode (`x-sync-mode`).
    pub sync_mode: SyncMode,
    /// Optional `x-session` header.
    pub session_id: Option<String>,
    /// Per-request HTTP timeout (default `60s` for transfers).
    pub request_timeout: Duration,
}

/// HTTP `/sync/*` client implementing all 8 routes in `chanel.rs`.
#[derive(Clone)]
pub struct SyncClient {
    config: SyncClientConfig,
    normalized_addr: String,
    http: reqwest::Client,
    session: SharedSyncSession,
    bandwidth: BandwidthControl,
    trace_seq: Arc<AtomicU16>,
}

impl SyncClient {
    /// Creates a new [`SyncClient`].
    pub fn new(
        config: SyncClientConfig,
        session: SharedSyncSession,
        bandwidth: BandwidthControl,
    ) -> CoreResult<Self> {
        let normalized_addr = normalize_direct_address(&config.address, config.tls)?;
        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(config.request_timeout)
            .danger_accept_invalid_certs(config.danger_accept_invalid_certs)
            .build()?;
        Ok(Self {
            config,
            normalized_addr,
            http,
            session,
            bandwidth,
            trace_seq: Arc::new(AtomicU16::new(1)),
        })
    }

    /// Returns the shared bandwidth controller (`upload`, `download`, `meter`).
    pub fn bandwidth(&self) -> &BandwidthControl {
        &self.bandwidth
    }

    /// Returns the shared sync session handle.
    pub fn session(&self) -> &SharedSyncSession {
        &self.session
    }

    /// Returns the configured `watch_root`.
    pub fn watch_root(&self) -> &str {
        &self.config.watch_root
    }

    async fn build_headers(
        &self,
        route: SyncRoute,
        remote_path: &str,
        extra: Vec<(&str, String)>,
    ) -> CoreResult<HeaderMap> {
        let (aead, user_token, _, _) = self.session.snapshot().await;
        let trace_id = self.trace_seq.fetch_add(1, Ordering::Relaxed);
        let nonce = rand::rngs::OsRng.next_u64();
        let tm_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();

        let params = CommonSyncHeadersParams {
            route,
            remote_path,
            watch_root: &self.config.watch_root,
            conn_id: &self.config.conn_id,
            trace_id,
            ops_hash: self.config.ops_hash,
            uid: self.config.uid,
            sync_mode: self.config.sync_mode,
            nonce,
            tm_ms,
            user_token: &user_token,
            session: self.config.session_id.as_deref(),
            relay_mode: false,
        };

        let common = build_common_sync_headers(&aead, &params)?;
        let mut map = HeaderMap::new();
        for (k, v) in common {
            let hn = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| CoreError::InvalidState(format!("invalid header {k}: {e}")))?;
            let hv = HeaderValue::from_str(&v)
                .map_err(|e| CoreError::InvalidState(format!("invalid header value {k}: {e}")))?;
            map.insert(hn, hv);
        }
        for (k, v) in extra {
            let hn = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| CoreError::InvalidState(format!("invalid header {k}: {e}")))?;
            let hv = HeaderValue::from_str(&v)
                .map_err(|e| CoreError::InvalidState(format!("invalid header value {k}: {e}")))?;
            map.insert(hn, hv);
        }
        Ok(map)
    }

    fn route_url(&self, route: SyncRoute) -> String {
        route.build_url(self.config.tls, &self.normalized_addr)
    }

    /// Route 1: `POST /sync/gensign` — requests remote file's `fast_rsync` signature.
    pub async fn gen_sign(&self, remote_path: &str) -> CoreResult<GenSignResponse> {
        let headers = self
            .build_headers(SyncRoute::GenSign, remote_path, Vec::new())
            .await?;
        let resp = self
            .http
            .post(self.route_url(SyncRoute::GenSign))
            .headers(headers)
            .timeout(self.config.request_timeout)
            .send()
            .await?;
        let status = resp.status();
        let meta = SyncResponseMeta::from_headers(resp.headers());
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(map_http_error(status.as_u16(), body));
        }
        let signature_bytes = resp.bytes().await?.to_vec();
        self.bandwidth.meter.add_rx(signature_bytes.len() as u64);
        Ok(GenSignResponse {
            meta,
            signature_bytes,
        })
    }

    /// Route 0: `POST /sync/gendiff` — sends local `fast_rsync` signature to fetch server delta.
    pub async fn gen_diff(
        &self,
        remote_path: &str,
        local_signature: Bytes,
        range_start: u64,
        diff_md5: Option<&str>,
    ) -> CoreResult<GenDiffResponse> {
        let mut extra = vec![("range", format!("bytes={range_start}-"))];
        if let Some(md5) = diff_md5 {
            extra.push((headers::X_DIFFMD5, md5.to_string()));
        }
        let headers = self
            .build_headers(SyncRoute::GenDiff, remote_path, extra)
            .await?;

        self.bandwidth.upload.acquire(local_signature.len()).await;
        self.bandwidth.meter.add_tx(local_signature.len() as u64);

        let resp = self
            .http
            .post(self.route_url(SyncRoute::GenDiff))
            .headers(headers)
            .body(local_signature)
            .send()
            .await?;
        let status = resp.status();
        let meta = SyncResponseMeta::from_headers(resp.headers());
        let is_nodiff_409 = status.as_u16() == 409
            && meta
                .result
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("nodiff"));
        if !status.is_success() && !is_nodiff_409 {
            let body = resp.text().await.unwrap_or_default();
            return Err(map_http_error(status.as_u16(), body));
        }

        let delta_bytes = resp.bytes().await?.to_vec();
        self.bandwidth.download.acquire(delta_bytes.len()).await;
        self.bandwidth.meter.add_rx(delta_bytes.len() as u64);

        let is_nodiff_hdr = meta
            .result
            .as_deref()
            .is_some_and(|r| r.eq_ignore_ascii_case("nodiff"));
        let is_raw_full = is_nodiff_409 || (is_nodiff_hdr && !delta_bytes.is_empty());
        let no_diff = is_nodiff_hdr && !is_raw_full && delta_bytes.is_empty();

        Ok(GenDiffResponse {
            meta,
            no_diff,
            is_raw_full,
            delta_bytes,
        })
    }

    /// Route 2: `POST /sync/genapply` — uploads full file or `fast_rsync` delta body.
    pub async fn gen_apply(&self, req: GenApplyRequest) -> CoreResult<SyncResponseMeta> {
        let body_len: u64 = if let Some((_, len)) = &req.body_file {
            *len
        } else {
            req.body.len() as u64
        };
        let mut extra = vec![
            (headers::X_CHECKSUM, req.checksum),
            (headers::X_BODYLEN, body_len.to_string()),
            (headers::X_OFFSET, req.offset.to_string()),
            (headers::X_FMTIME, req.fmtime_secs.to_string()),
            (headers::X_FILE_CT, req.file_ct_secs.to_string()),
            (headers::X_PATH_GENERATION, req.path_generation.to_string()),
            (headers::X_NEED_RSYNC, req.need_rsync.to_string()),
        ];
        if let Some(bv) = req.sync_base_version {
            extra.push((headers::X_SYNC_BASE_VERSION, bv.to_string()));
        }
        if let Some(md5) = req.diff_md5 {
            extra.push((headers::X_DIFFMD5, md5));
        }
        if let Some(cv) = req.content_version {
            extra.push((headers::X_SYNC_CONTENT_VERSION, cv.to_string()));
        }

        let mut headers = self
            .build_headers(SyncRoute::GenApply, &req.remote_path, extra)
            .await?;
        headers.insert(reqwest::header::CONTENT_LENGTH, HeaderValue::from(body_len));

        let req_body = if body_len == 0 {
            if let Some(ref cb) = req.progress_cb {
                cb(0, 0);
            }
            reqwest::Body::from(Bytes::new())
        } else if let Some((file_path, total_len)) = req.body_file.clone() {
            let file = tokio::fs::File::open(&file_path).await?;
            let bandwidth = self.bandwidth.clone();
            let progress_cb = req.progress_cb;
            let stream = futures_util::stream::unfold(
                (file, 0u64, total_len, bandwidth, progress_cb),
                move |(mut file, mut sent, total_len, bandwidth, progress_cb)| async move {
                    if sent >= total_len {
                        return None;
                    }
                    let remaining = (total_len - sent) as usize;
                    let to_read = remaining.min(UPLOAD_CHUNK_SIZE);
                    let mut buf = vec![0u8; to_read];
                    let mut filled = 0usize;
                    while filled < to_read {
                        match tokio::io::AsyncReadExt::read(&mut file, &mut buf[filled..]).await {
                            Ok(0) => break,
                            Ok(n) => filled += n,
                            Err(e) => {
                                return Some((
                                    Err(e),
                                    (file, total_len, total_len, bandwidth, progress_cb),
                                ))
                            }
                        }
                    }
                    if filled == 0 {
                        return Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "file truncated during streaming upload",
                            )),
                            (file, total_len, total_len, bandwidth, progress_cb),
                        ));
                    }
                    buf.truncate(filled);
                    bandwidth.upload.acquire(filled).await;
                    bandwidth.meter.add_tx(filled as u64);
                    sent += filled as u64;
                    if let Some(ref cb) = progress_cb {
                        cb(sent, total_len);
                    }
                    Some((
                        Ok::<Bytes, std::io::Error>(Bytes::from(buf)),
                        (file, sent, total_len, bandwidth, progress_cb),
                    ))
                },
            );
            reqwest::Body::wrap_stream(stream)
        } else {
            let body = req.body;
            let total_len = body.len() as u64;
            let bandwidth = self.bandwidth.clone();
            let progress_cb = req.progress_cb;
            let stream = futures_util::stream::unfold(
                (body, 0usize, bandwidth, progress_cb),
                move |(body, offset, bandwidth, progress_cb)| async move {
                    if offset >= body.len() {
                        return None;
                    }
                    let end = (offset + UPLOAD_CHUNK_SIZE).min(body.len());
                    let chunk = body.slice(offset..end);
                    let chunk_len = chunk.len();
                    bandwidth.upload.acquire(chunk_len).await;
                    bandwidth.meter.add_tx(chunk_len as u64);
                    if let Some(ref cb) = progress_cb {
                        cb(end as u64, total_len);
                    }
                    Some((
                        Ok::<Bytes, std::io::Error>(chunk),
                        (body, end, bandwidth, progress_cb),
                    ))
                },
            );
            reqwest::Body::wrap_stream(stream)
        };

        let resp = self
            .http
            .post(self.route_url(SyncRoute::GenApply))
            .headers(headers)
            .body(req_body)
            .send()
            .await?;
        let status = resp.status();
        let meta = SyncResponseMeta::from_headers(resp.headers());
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(map_http_error(status.as_u16(), body));
        }
        if let Some(res_str) = meta.result.as_deref() {
            let lower = res_str.to_ascii_lowercase();
            if lower.contains("stale") || lower == "uploadconflictstalerenamedpath" {
                return Err(CoreError::StaleRenamedPath(req.remote_path));
            }
            if lower.contains("conflict") {
                return Err(CoreError::Conflict {
                    path: req.remote_path,
                    reason: res_str.to_string(),
                });
            }
        }
        Ok(meta)
    }

    /// Route 0 (`POST /sync/gendiff`, empty body): opens a streaming download from NAS.
    ///
    /// Live `fn-sync-server` (`0.20.12`) returns `HTTP 409` with `x-result: nodiff`,
    /// `x-origin-len`, `x-content-len`, and the raw file bytes in the response body;
    /// `GET /sync/upload` is the upload precheck (`upload_precheck`).
    pub async fn download_stream(
        &self,
        remote_path: &str,
        _file_size: u64,
        base_version: Option<i64>,
        range_start: Option<u64>,
    ) -> CoreResult<DownloadStreamResponse> {
        let start = range_start.unwrap_or(0);
        let mut extra = vec![("range", format!("bytes={start}-"))];
        if let Some(bv) = base_version {
            extra.push((headers::X_BASE_VERSION, bv.to_string()));
        }
        let headers = self
            .build_headers(SyncRoute::GenDiff, remote_path, extra)
            .await?;
        let resp = self
            .http
            .post(self.route_url(SyncRoute::GenDiff))
            .headers(headers)
            .body(Bytes::new())
            .send()
            .await?;
        let status = resp.status().as_u16();
        let meta = SyncResponseMeta::from_headers(resp.headers());
        let is_nodiff_409 = status == 409
            && meta
                .result
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("nodiff"));
        if !resp.status().is_success() && !is_nodiff_409 {
            let body = resp.text().await.unwrap_or_default();
            return Err(map_http_error(status, body));
        }
        Ok(DownloadStreamResponse {
            meta,
            status,
            response: resp,
        })
    }

    /// Route 3 (`GET /sync/upload`): queries upload pre-check metadata (`x-need-rsync`, `x-path-generation`).
    pub async fn upload_precheck(
        &self,
        remote_path: &str,
        file_size: u64,
        base_version: Option<i64>,
    ) -> CoreResult<SyncResponseMeta> {
        let mut extra = vec![(headers::X_FILESIZE, file_size.to_string())];
        if let Some(bv) = base_version {
            extra.push((headers::X_BASE_VERSION, bv.to_string()));
        }
        let headers = self
            .build_headers(SyncRoute::Upload, remote_path, extra)
            .await?;
        let resp = self
            .http
            .get(self.route_url(SyncRoute::Upload))
            .headers(headers)
            .send()
            .await?;
        let status = resp.status().as_u16();
        let meta = SyncResponseMeta::from_headers(resp.headers());
        if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(map_http_error(status, body));
        }
        Ok(meta)
    }

    /// Convenience helper draining `GET /sync/upload` through the download rate limiter.
    pub async fn download_bytes(
        &self,
        remote_path: &str,
        file_size: u64,
        base_version: Option<i64>,
        range_start: Option<u64>,
    ) -> CoreResult<(SyncResponseMeta, Vec<u8>)> {
        let stream_resp = self
            .download_stream(remote_path, file_size, base_version, range_start)
            .await?;
        let meta = stream_resp.meta;
        let mut stream = stream_resp.response.bytes_stream();
        let mut out = Vec::with_capacity(file_size as usize);
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res?;
            self.bandwidth.download.acquire(chunk.len()).await;
            self.bandwidth.meter.add_rx(chunk.len() as u64);
            out.extend_from_slice(&chunk);
        }
        Ok((meta, out))
    }

    /// Route 4: `DELETE /sync/delete` — deletes a remote file or directory.
    pub async fn delete(
        &self,
        remote_path: &str,
        file_size: u64,
        base_version: Option<i64>,
    ) -> CoreResult<SyncResponseMeta> {
        let mut extra = vec![(headers::X_FILESIZE, file_size.to_string())];
        if let Some(bv) = base_version {
            extra.push((headers::X_BASE_VERSION, bv.to_string()));
        }
        let headers = self
            .build_headers(SyncRoute::Delete, remote_path, extra)
            .await?;
        let resp = self
            .http
            .delete(self.route_url(SyncRoute::Delete))
            .headers(headers)
            .timeout(self.config.request_timeout)
            .send()
            .await?;
        let status = resp.status();
        let meta = SyncResponseMeta::from_headers(resp.headers());
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(map_http_error(status.as_u16(), body));
        }
        Ok(meta)
    }

    /// Route 5: `GET /sync/gendir` — creates a remote directory (checks 2xx only).
    pub async fn gen_dir(&self, remote_path: &str) -> CoreResult<SyncResponseMeta> {
        let headers = self
            .build_headers(SyncRoute::GenDir, remote_path, Vec::new())
            .await?;
        let resp = self
            .http
            .get(self.route_url(SyncRoute::GenDir))
            .headers(headers)
            .timeout(self.config.request_timeout)
            .send()
            .await?;
        let status = resp.status();
        let meta = SyncResponseMeta::from_headers(resp.headers());
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(map_http_error(status.as_u16(), body));
        }
        Ok(meta)
    }

    /// Route 6: `POST /sync/rename` — renames/moves a remote file or directory.
    pub async fn rename(
        &self,
        src_path: &str,
        dst_path: &str,
        base_version: Option<i64>,
    ) -> CoreResult<SyncResponseMeta> {
        let mut extra = vec![
            (headers::X_SRC, encode_sync_path(src_path)),
            (headers::X_DST, encode_sync_path(dst_path)),
        ];
        if let Some(bv) = base_version {
            extra.push((headers::X_BASE_VERSION, bv.to_string()));
        }
        let headers = self
            .build_headers(SyncRoute::Rename, dst_path, extra)
            .await?;
        let resp = self
            .http
            .post(self.route_url(SyncRoute::Rename))
            .headers(headers)
            .timeout(self.config.request_timeout)
            .send()
            .await?;
        let status = resp.status();
        let meta = SyncResponseMeta::from_headers(resp.headers());
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(map_http_error(status.as_u16(), body));
        }
        Ok(meta)
    }

    /// Route 7: `POST /sync/travel` — traverses the remote NAS tree (`TravelDirAttr` protobuf).
    pub async fn travel(
        &self,
        remote_path: &str,
        travel_type: TravelType,
        check_acl: bool,
        filter_rule: &FilterRule,
        use_json_filter: bool,
    ) -> CoreResult<(SyncResponseMeta, TravelDirAttr)> {
        let (aead, _, _, server_version) = self.session.snapshot().await;
        if normalize_slashes(remote_path).contains("@team") {
            ensure_acl_server_version(server_version.as_deref())?;
        }

        let body_bytes = if use_json_filter {
            serde_json::to_vec(filter_rule)?
        } else {
            filter_rule.encode_to_vec()
        };

        let extra = vec![
            (headers::X_BODYLEN, body_bytes.len().to_string()),
            (headers::X_TRAVEL_TYPE, travel_type.as_str().to_string()),
            (headers::X_CHECK_ACL, check_acl.to_string()),
        ];
        let headers = self
            .build_headers(SyncRoute::Travel, remote_path, extra)
            .await?;

        let resp = self
            .http
            .post(self.route_url(SyncRoute::Travel))
            .headers(headers)
            .body(body_bytes)
            .send()
            .await?;
        let status = resp.status();
        let meta = SyncResponseMeta::from_headers(resp.headers());
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(map_http_error(status.as_u16(), body));
        }
        let raw = resp.bytes().await?;
        self.bandwidth.meter.add_rx(raw.len() as u64);
        let decrypted = aead.decrypt(&raw)?;
        let node = TravelNode::decode(decrypted.as_slice())
            .map_err(|e| CoreError::Proto(fnsync_proto::ProtoError::ProtoDecode(e)))?;
        let tree = match node.node {
            Some(travel_node::Node::D(dir)) => dir,
            Some(travel_node::Node::F(file)) => TravelDirAttr {
                path: remote_path.to_string(),
                dirs: vec![TravelNode {
                    node: Some(travel_node::Node::F(file)),
                }],
                ct: None,
                mt: None,
                deleted: false,
            },
            None => TravelDirAttr::default(),
        };
        Ok((meta, tree))
    }

    /// Route 8: `POST /sync/event/pull` — cursor-based remote event pull (`0.2.6`).
    pub async fn event_pull(
        &self,
        remote_root: &str,
        epoch: Option<i64>,
        cursor: Option<i64>,
        full: bool,
    ) -> CoreResult<(SyncResponseMeta, Bytes)> {
        let mut extra = vec![(headers::X_EVENT_FULL, full.to_string())];
        if let Some(ep) = epoch {
            extra.push((headers::X_EVENT_EPOCH, ep.to_string()));
        }
        if let Some(cur) = cursor {
            extra.push((headers::X_EVENT_CURSOR, cur.to_string()));
        }
        let headers = self
            .build_headers(SyncRoute::EventPull, remote_root, extra)
            .await?;

        let resp = self
            .http
            .post(self.route_url(SyncRoute::EventPull))
            .headers(headers)
            .body(Bytes::new())
            .send()
            .await?;
        let status = resp.status();
        let meta = SyncResponseMeta::from_headers(resp.headers());
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(map_http_error(status.as_u16(), body));
        }
        let raw = resp.bytes().await?;
        self.bandwidth.meter.add_rx(raw.len() as u64);
        Ok((meta, raw))
    }
}

/// Validates that team path ACL access has server version `> 0.20.8` (`03` §5.3).
pub fn ensure_acl_server_version(server_version: Option<&str>) -> CoreResult<()> {
    let Some(ver) = server_version else {
        return Err(CoreError::VersionMismatch(format!(
            "team path access requires a known server version > {ACL_MIN_SERVER_VERSION} for ACL-safe access"
        )));
    };
    if !is_version_gt(ver, ACL_MIN_SERVER_VERSION) {
        return Err(CoreError::VersionMismatch(format!(
            "server version {ver} must be > {ACL_MIN_SERVER_VERSION} for @team ACL-safe access"
        )));
    }
    Ok(())
}

fn is_version_gt(actual: &str, min_exclusive: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.trim()
            .trim_start_matches('v')
            .split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    };
    parse(actual) > parse(min_exclusive)
}

fn map_http_error(status: u16, body: String) -> CoreError {
    let lower = body.to_ascii_lowercase();
    if status == 401 || lower.contains("unauthorized") {
        return CoreError::AuthExpired(format!("HTTP {status}: {body}"));
    }
    if status == 403 || lower.contains("no perm") || lower.contains("pemdenied") {
        return CoreError::PermissionDenied(format!("HTTP {status}: {body}"));
    }
    if status == 406 {
        return CoreError::SyncHttp {
            status,
            message: body,
        };
    }
    if lower.contains("disk quota exceeded") || lower.contains("no space left") {
        return CoreError::StorageFull(body);
    }
    if lower.contains("conflict") {
        return CoreError::Conflict {
            path: String::new(),
            reason: body,
        };
    }
    CoreError::SyncHttp {
        status,
        message: body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_clamps_large_bytes_per_sec() {
        let limiter = RateLimiter::from_kbps(-1);
        limiter.set_bytes_per_sec(Some(u64::MAX));
        assert_eq!(limiter.limit_bytes_per_sec(), Some(i64::MAX as u64));
    }

    #[test]
    fn sync_response_meta_parses_content_version_and_406_mapping() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(headers::X_VERSION, HeaderValue::from_static("12"));
        hdrs.insert(
            headers::X_SYNC_CONTENT_VERSION,
            HeaderValue::from_static("7"),
        );
        let meta = SyncResponseMeta::from_headers(&hdrs);
        assert_eq!(meta.version, Some(12));
        assert_eq!(meta.content_version, Some(7));

        let err = map_http_error(406, "checksum_eq=false".to_string());
        assert!(matches!(
            err,
            CoreError::SyncHttp {
                status: 406,
                ref message
            } if message == "checksum_eq=false"
        ));
    }

    #[tokio::test]
    async fn gen_apply_streams_in_256kib_chunks_with_content_length_and_live_tx() {
        use std::sync::atomic::AtomicUsize;
        use fnsync_proto::event_ws::AeadCtx;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received_len = Arc::new(AtomicUsize::new(0));
        let received_len_srv = Arc::clone(&received_len);

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
                let header_end;
                loop {
                    let n = stream.read(&mut tmp).await.unwrap();
                    assert!(n > 0, "unexpected EOF reading headers");
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .expect("explicit Content-Length header required");
                while buf.len() < header_end + content_len {
                    let n = stream.read(&mut tmp).await.unwrap();
                    assert!(n > 0, "unexpected EOF reading body");
                    buf.extend_from_slice(&tmp[..n]);
                }
                received_len_srv.store(content_len, Ordering::SeqCst);
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nx-version: 11\r\n\r\n";
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let session = SharedSyncSession::new(
            Arc::new(AeadCtx::pre_ecdh()),
            "tok",
            ServerSettings::default_fallback(),
            None,
        );
        let bw = BandwidthControl::default();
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
            session,
            bw.clone(),
        )
        .unwrap();

        // 1. Multi-chunk body (600_000 bytes => 3 chunks: 262_144, 524_288, 600_000).
        let payload = vec![0xABu8; 600_000];
        let progress_calls = Arc::new(std::sync::Mutex::new(Vec::<(u64, u64)>::new()));
        let calls_cb = Arc::clone(&progress_calls);
        let meta = client
            .gen_apply(GenApplyRequest {
                remote_path: "/vol1/1000/Sync/big.bin".into(),
                checksum: "deadbeef".into(),
                body: Bytes::from(payload),
                progress_cb: Some(Arc::new(move |sent, total| {
                    calls_cb.lock().unwrap().push((sent, total));
                })),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(meta.version, Some(11));
        assert_eq!(received_len.load(Ordering::SeqCst), 600_000);
        assert_eq!(
            *progress_calls.lock().unwrap(),
            vec![
                (262_144, 600_000),
                (524_288, 600_000),
                (600_000, 600_000),
            ]
        );
        assert_eq!(bw.meter.tx_total.load(Ordering::Relaxed), 600_000);

        // 2. Empty body invokes progress_cb(0, 0) and transmits Content-Length: 0 cleanly.
        let empty_calls = Arc::new(std::sync::Mutex::new(Vec::<(u64, u64)>::new()));
        let empty_cb = Arc::clone(&empty_calls);
        let meta_empty = client
            .gen_apply(GenApplyRequest {
                remote_path: "/vol1/1000/Sync/empty.txt".into(),
                checksum: "d41d8cd98f00b204e9800998ecf8427e".into(),
                body: Bytes::new(),
                progress_cb: Some(Arc::new(move |sent, total| {
                    empty_cb.lock().unwrap().push((sent, total));
                })),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(meta_empty.version, Some(11));
        assert_eq!(received_len.load(Ordering::SeqCst), 0);
        assert_eq!(*empty_calls.lock().unwrap(), vec![(0, 0)]);
        assert_eq!(bw.meter.tx_total.load(Ordering::Relaxed), 600_000);

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn gen_apply_streams_body_file_in_256kib_chunks() {
        use fnsync_proto::event_ws::AeadCtx;
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("stream_upload.bin");
        let payload = vec![0x5Au8; 600_000];
        tokio::fs::write(&file_path, &payload).await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received_len = Arc::new(AtomicUsize::new(0));
        let received_len_srv = Arc::clone(&received_len);

        let srv = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 8192];
            let header_end;
            loop {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
            }
            let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let content_len = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .expect("explicit Content-Length header required");
            while buf.len() < header_end + content_len {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
            }
            assert_eq!(buf[header_end..header_end + content_len], vec![0x5Au8; 600_000]);
            received_len_srv.store(content_len, Ordering::SeqCst);
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nx-version: 15\r\n\r\n";
            stream.write_all(resp.as_bytes()).await.unwrap();
        });

        let session = SharedSyncSession::new(
            Arc::new(AeadCtx::pre_ecdh()),
            "tok",
            ServerSettings::default_fallback(),
            None,
        );
        let bw = BandwidthControl::default();
        let client = SyncClient::new(
            SyncClientConfig {
                address: addr.to_string(),
                tls: false,
                danger_accept_invalid_certs: false,
                watch_root: "/vol1/1000/Sync".into(),
                conn_id: "c2".into(),
                ops_hash: 1,
                uid: 1000,
                sync_mode: SyncMode::Bisynchronous,
                session_id: None,
                request_timeout: Duration::from_secs(5),
            },
            session,
            bw.clone(),
        )
        .unwrap();

        let progress_calls = Arc::new(std::sync::Mutex::new(Vec::<(u64, u64)>::new()));
        let calls_cb = Arc::clone(&progress_calls);
        let meta = client
            .gen_apply(GenApplyRequest {
                remote_path: "/vol1/1000/Sync/stream_upload.bin".into(),
                checksum: "cafebabe".into(),
                body_file: Some((file_path, 600_000)),
                progress_cb: Some(Arc::new(move |sent, total| {
                    calls_cb.lock().unwrap().push((sent, total));
                })),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(meta.version, Some(15));
        assert_eq!(received_len.load(Ordering::SeqCst), 600_000);
        assert_eq!(
            *progress_calls.lock().unwrap(),
            vec![
                (262_144, 600_000),
                (524_288, 600_000),
                (600_000, 600_000),
            ]
        );
        assert_eq!(bw.meter.tx_total.load(Ordering::Relaxed), 600_000);

        srv.await.unwrap();
    }
}
