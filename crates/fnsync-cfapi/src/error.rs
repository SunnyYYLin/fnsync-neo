//! Error types for `fnsync-cfapi`.

use thiserror::Error;
use windows::Win32::Foundation::WIN32_ERROR;
use windows_core::HRESULT;

/// Result type alias for `fnsync-cfapi` operations.
pub type CfResult<T> = Result<T, CfError>;

/// Errors produced by the Windows Cloud Files engine and named-pipe IPC server.
#[derive(Debug, Error)]
pub enum CfError {
    /// Host Windows version is older than Windows 10 1709 (Build 16299).
    #[error("unsupported Windows version {major}.{minor}.{build}; requires Windows 10 1709 (build 16299) or later")]
    UnsupportedWindowsVersion {
        /// Major OS version.
        major: u32,
        /// Minor OS version.
        minor: u32,
        /// OS build number.
        build: u32,
    },

    /// Failed to load `cldapi.dll`.
    #[error("failed to load cldapi.dll: {0}")]
    CldApiLoadFailed(String),

    /// A required export was not found in `cldapi.dll`.
    #[error("missing cldapi.dll export: {0}")]
    MissingSymbol(&'static str),

    /// Invalid input argument (maps to `E_INVALIDARG` / `0x80070057`).
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Required file or directory path does not exist (maps to `0x80070002`).
    #[error("path not found: {0}")]
    PathNotFound(String),

    /// Win32 API error.
    #[error("Win32 error in {op}: code={code:#010x} ({message})")]
    Win32 {
        /// Operation description.
        op: &'static str,
        /// Win32 error code.
        code: u32,
        /// Human-readable diagnostic message.
        message: String,
    },

    /// HRESULT / COM / WinRT / CFAPI error.
    #[error("HRESULT error in {op}: hr={hr:#010x} ({message})")]
    HResult {
        /// Operation description.
        op: &'static str,
        /// Raw `HRESULT` integer.
        hr: i32,
        /// Human-readable diagnostic message.
        message: String,
    },

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Protocol conversion error from `fnsync-proto`.
    #[error("protocol error: {0}")]
    Proto(#[from] fnsync_proto::ProtoError),

    /// Standard I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Hydration or transfer operation was cancelled.
    #[error("operation cancelled")]
    Cancelled,

    /// Transient CFAPI transfer error exhausted all retry attempts.
    #[error("CfExecute retry exhausted after {attempts} attempts (last hr={last_hr:#010x})")]
    RetryExhausted {
        /// Total attempts performed.
        attempts: usize,
        /// Last observed HRESULT.
        last_hr: i32,
    },

    /// Named-pipe IPC message exceeded the 16 MiB safety limit.
    #[error("IPC message too large: {size} bytes exceeds max {max} bytes")]
    MessageTooLarge {
        /// Observed size in bytes.
        size: usize,
        /// Maximum allowed bytes.
        max: usize,
    },

    /// Unrecognized context-menu command string.
    #[error("Unknown command: {0}")]
    UnknownCommand(String),

    /// Delegate-supplied error.
    #[error("delegate error: {0}")]
    Delegate(String),
}

impl CfError {
    /// Constructs a [`CfError::HResult`] from a [`windows_core::HRESULT`].
    pub fn from_hresult(op: &'static str, hr: HRESULT) -> Self {
        Self::HResult {
            op,
            hr: hr.0,
            message: hr.message(),
        }
    }

    /// Constructs a [`CfError::HResult`] from a [`windows_core::Error`].
    pub fn from_windows_error(op: &'static str, err: windows_core::Error) -> Self {
        Self::HResult {
            op,
            hr: err.code().0,
            message: err.message(),
        }
    }

    /// Constructs a [`CfError::Win32`] from a [`WIN32_ERROR`].
    pub fn from_win32(op: &'static str, err: WIN32_ERROR) -> Self {
        let hr = err.to_hresult();
        Self::Win32 {
            op,
            code: err.0,
            message: hr.message(),
        }
    }

    /// Constructs a [`CfError::Win32`] from `std::io::Error::last_os_error()`.
    pub fn last_os_error(op: &'static str) -> Self {
        let io_err = std::io::Error::last_os_error();
        let code = io_err.raw_os_error().unwrap_or(0) as u32;
        Self::Win32 {
            op,
            code,
            message: io_err.to_string(),
        }
    }

    /// Returns the underlying `HRESULT` if this is [`CfError::HResult`].
    pub const fn as_hresult(&self) -> Option<i32> {
        match self {
            Self::HResult { hr, .. } => Some(*hr),
            Self::RetryExhausted { last_hr, .. } => Some(*last_hr),
            _ => None,
        }
    }
}
