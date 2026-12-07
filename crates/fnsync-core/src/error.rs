//! Unified error types and sync error-code mappings for `fnsync-core`.

use fnsync_proto::models::sync_error_code;
use fnsync_proto::ProtoError;
use thiserror::Error;

/// Convenience result alias for `fnsync-core`.
pub type CoreResult<T> = Result<T, CoreError>;

/// Unified error type across storage, network, protocol, watcher, and sync engine operations.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Wire protocol / crypto error from `fnsync-proto`.
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),

    /// SQLite storage error.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// HTTP client / transport error.
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    /// WebSocket transport error.
    #[error("websocket error: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),

    /// Filesystem I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Regex compilation error.
    #[error("regex error: {0}")]
    Regex(#[from] regex::Error),

    /// Filesystem watcher (`notify`) error.
    #[error("watcher error: {0}")]
    Watcher(#[from] notify::Error),

    /// Direct-IP client does not support FN Connect / `libtrimcon.dll` relay (`conn_type = "fnid"`).
    #[error("FN Connect (fnid) is unsupported in Direct-IP mode; use direct IP or hostname")]
    UnsupportedFnConnect,

    /// Authentication / session expired (HTTP 401 or NAS `errno = 4224` / `login_failed`).
    #[error("authentication failed or session expired: {0}")]
    AuthExpired(String),

    /// NAS RPC returned a non-zero error code.
    #[error("nas rpc error (errno={errno}): {message}")]
    NasRpc {
        /// NAS JSON-RPC error code.
        errno: i64,
        /// Human-readable error message.
        message: String,
    },

    /// Sync HTTP endpoint returned an unexpected status or `x-result` error.
    #[error("sync http error (status={status}): {message}")]
    SyncHttp {
        /// HTTP status code (or 0 if synthetic).
        status: u16,
        /// Server response body or `x-result` message.
        message: String,
    },

    /// Dual-side file modification conflict during upload or rename.
    #[error("sync conflict on {path}: {reason}")]
    Conflict {
        /// Conflicting relative or local path.
        path: String,
        /// Reason reported by server or 3-way diff.
        reason: String,
    },

    /// Remote stale rename conflict (`UploadConflictStaleRenamedPath`).
    #[error("stale path after rename: {0}")]
    StaleRenamedPath(String),

    /// `fast_rsync` delta application or signature deserialization error.
    #[error("rsync delta error: {0}")]
    Rsync(String),

    /// Requested task, account, or node does not exist.
    #[error("not found: {0}")]
    NotFound(String),

    /// Operation rejected because a constraint or precondition failed (e.g. `exists_task_failed`).
    #[error("constraint error: {0}")]
    Constraint(String),

    /// Server version is too old for the requested capability (e.g. ACL team folder `> 0.20.8`).
    #[error("version mismatch: {0}")]
    VersionMismatch(String),

    /// Insufficient permissions on local or remote path.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// Remote or local storage quota / disk full error.
    #[error("storage full: {0}")]
    StorageFull(String),

    /// Operation was cancelled or task was paused/stopped.
    #[error("cancelled: {0}")]
    Cancelled(String),

    /// Cloud Files hook failure.
    #[error("cloud files hook error: {0}")]
    CloudFiles(String),

    /// Invalid state or argument.
    #[error("invalid state: {0}")]
    InvalidState(String),

    /// Timeout waiting for RPC or WebSocket response.
    #[error("timed out: {0}")]
    Timeout(String),
}

impl CoreError {
    /// Maps this error to the closest frontend sync error code (`01` §4.3A).
    pub fn to_sync_error_code(&self) -> i64 {
        match self {
            Self::AuthExpired(_) => sync_error_code::USER_LOGIN_EXPIRED,
            Self::Conflict { .. } => sync_error_code::FILE_CONFLICT,
            Self::VersionMismatch(_) => sync_error_code::INCORRECT_VERSION,
            Self::PermissionDenied(_) => sync_error_code::INSUFFICIENT_PERMISSIONS,
            Self::StorageFull(_) => sync_error_code::NAS_STORAGE_FULL,
            Self::NotFound(_) => sync_error_code::FILE_DIR_NOT_EXIST,
            Self::SyncHttp { status: 401, .. } => sync_error_code::USER_LOGIN_EXPIRED,
            Self::SyncHttp { status: 403, .. } => sync_error_code::INSUFFICIENT_PERMISSIONS,
            Self::SyncHttp { status: 404, .. } => sync_error_code::FILE_DIR_NOT_EXIST,
            Self::SyncHttp { status: 502, .. } => sync_error_code::NAS_CONNECTION_ERROR_502,
            Self::Http(_) | Self::WebSocket(_) | Self::Timeout(_) => {
                sync_error_code::NAS_CONNECTION_ERROR_1005
            }
            Self::Io(e) => match e.kind() {
                std::io::ErrorKind::NotFound => sync_error_code::SOURCE_NOT_EXIST_2,
                std::io::ErrorKind::PermissionDenied => sync_error_code::INSUFFICIENT_PERMISSIONS,
                std::io::ErrorKind::AlreadyExists => sync_error_code::FILE_EXISTS,
                _ => sync_error_code::FAILED_1001,
            },
            Self::NasRpc { errno, .. } => match *errno {
                4100 => sync_error_code::FILE_DIR_NOT_EXIST,
                4102 => sync_error_code::FILE_EXISTS,
                4121 => sync_error_code::READ_ONLY_FS,
                4224 | 0x2_0000 => sync_error_code::USER_LOGIN_EXPIRED,
                4352 | 65281 => sync_error_code::INSUFFICIENT_PERMISSIONS,
                4099 | 4386 => sync_error_code::NAS_STORAGE_FULL,
                _ => *errno,
            },
            _ => sync_error_code::UNKNOWN_ERROR,
        }
    }

    /// Returns `true` if this error indicates an expired/invalid NAS auth token.
    pub fn is_auth_expired(&self) -> bool {
        matches!(
            self,
            Self::AuthExpired(_)
                | Self::SyncHttp { status: 401, .. }
                | Self::NasRpc {
                    errno: 4224 | 0x2_0000,
                    ..
                }
        )
    }

    /// Returns `true` if this error is transient and eligible for network recovery retry.
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Http(_)
                | Self::WebSocket(_)
                | Self::Timeout(_)
                | Self::StaleRenamedPath(_)
                | Self::SyncHttp {
                    status: 502..=504,
                    ..
                }
        )
    }
}
