//! Shared domain models, enums, error code mappings, filter rules, CFAPI state types,
//! and `\\.\pipe\FnSyncContextMenu` IPC schemas.
//!
//! Aligned with `docs/01-frontend-and-db.md`, `docs/02-shell-and-provider.md`, and
//! `docs/04-cfapi-sync-engine.md`.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ProtoError;
use crate::pb;

/// Implements integer `Serialize` and `Deserialize` for a `#[repr(i32)]` enum that implements `TryFrom<i32>`.
macro_rules! impl_i32_enum_serde {
    ($ty:ty) => {
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_i32(*self as i32)
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = i32::deserialize(deserializer)?;
                <$ty>::try_from(raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

// ---------------------------------------------------------------------------
// Sync & Connection Enums (01 §2.10, §4.1, §4.2)
// ---------------------------------------------------------------------------

/// Preferred conflict winner configured in `system_table.sync_prefer` (`0.2.6`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyncPrefer {
    /// Keep NAS version and rename local copy to a conflict file (`"remote"`, default).
    #[default]
    Remote,
    /// Keep local version and overwrite NAS file (`"local"`).
    Local,
}

impl SyncPrefer {
    /// Canonical lowercase string stored in `system_table`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Remote => "remote",
            Self::Local => "local",
        }
    }
}

impl fmt::Display for SyncPrefer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SyncPrefer {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "remote" => Ok(Self::Remote),
            "local" => Ok(Self::Local),
            other => Err(ProtoError::InvalidEnumValue {
                kind: "SyncPrefer",
                value: other.to_string(),
            }),
        }
    }
}

/// File currently held open / locked by another process (`get_locked_files`, `0.2.6`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedFile {
    /// Owning task ID.
    #[serde(default)]
    pub task_id: i64,
    /// Relative path inside sync root.
    pub relative: String,
    /// Whether the lock occurred while handling a conflict copy.
    #[serde(default)]
    pub conflict_copy: bool,
}

/// Task synchronization mode (`tasks.mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyncMode {
    /// Two-way real-time synchronization (`"bisynchronous"`). Only mode supporting `open_cloud`.
    Bisynchronous,
    /// Download only (`"downloadonly"`). NAS -> PC only.
    DownloadOnly,
    /// Upload only (`"uploadonly"`). PC -> NAS only.
    UploadOnly,
}

impl SyncMode {
    /// Canonical lowercase database/API string representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Bisynchronous => "bisynchronous",
            Self::DownloadOnly => "downloadonly",
            Self::UploadOnly => "uploadonly",
        }
    }

    /// Returns `true` if Windows/macOS on-demand Cloud Files mode (`open_cloud`) is supported.
    pub const fn supports_open_cloud(&self) -> bool {
        matches!(self, Self::Bisynchronous)
    }

    /// Numeric `x-sync-mode` header value.
    ///
    /// `tasks::file_list` (`0x140dd1a23..0x140dd1dc7`) writes `1` for `"uploadonly"` and
    /// `3` for `"bisynchronous"`; `2` for `"downloadonly"` is inferred between `1` and `3`.
    pub const fn to_x_sync_mode(&self) -> u8 {
        match self {
            Self::UploadOnly => 1,
            Self::DownloadOnly => 2,
            Self::Bisynchronous => 3,
        }
    }
}

impl fmt::Display for SyncMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SyncMode {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "bisynchronous" => Ok(Self::Bisynchronous),
            "downloadonly" => Ok(Self::DownloadOnly),
            "uploadonly" => Ok(Self::UploadOnly),
            other => Err(ProtoError::InvalidEnumValue {
                kind: "SyncMode",
                value: other.to_string(),
            }),
        }
    }
}

/// NAS connection mode (`nas_accounts.conn_type`, `tasks.conn_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnType {
    /// Direct IPv4/IPv6 connection (`"ip"`).
    Ip,
    /// Direct hostname/domain connection (`"host"`).
    Host,
    /// FN Connect ID (`"fnid"`).
    FnId,
}

impl ConnType {
    /// Canonical lowercase string representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Host => "host",
            Self::FnId => "fnid",
        }
    }
}

impl fmt::Display for ConnType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ConnType {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ip" => Ok(Self::Ip),
            "host" => Ok(Self::Host),
            "fnid" => Ok(Self::FnId),
            other => Err(ProtoError::InvalidEnumValue {
                kind: "ConnType",
                value: other.to_string(),
            }),
        }
    }
}

/// Resolved transport address type returned by `get_addr_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AddrType {
    /// Local area network direct IP.
    Lan,
    /// Peer-to-peer relay/direct tunnel.
    P2p,
    /// Relay proxy.
    Proxy,
    /// IPv4 direct.
    V4,
    /// IPv6 direct.
    V6,
    /// Hostname.
    Host,
    /// Generic IP.
    Ip,
}

/// Per-task lifecycle status (`tasks.status`, `01` §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum TaskStatus {
    /// Connecting / initializing (`1`).
    Init = 1,
    /// Active transfer in progress (`2`).
    Syncing = 2,
    /// Paused by user (`3`).
    Paused = 3,
    /// Synchronization completed (`4`).
    Completed = 4,
    /// Task status error (`5`).
    Failed = 5,
    /// Partial success with some item errors (`6`).
    SegmentCompleted = 6,
    /// Synchronization failed (`7`).
    Error = 7,
    /// Idle / completed (`8`).
    Idle = 8,
    /// NAS account authentication error (`9`).
    AccountError = 9,
    /// Local directory missing or inaccessible (`10`).
    FailedLocalDir = 10,
    /// Remote NAS directory missing or inaccessible (`11`).
    FailedNasDir = 11,
    /// Client/server protocol version mismatch (`12`).
    VersionIncorrect = 12,
    /// NAS volume lacks ACL support (`14`).
    NasNoAclSupport = 14,
    /// Insufficient NAS permissions (`15`).
    NasNoPerm = 15,
    /// NAS target path does not exist (`16`).
    NasFileNotExists = 16,
    /// OAuth/relay security code invalid (`17`).
    SecurityCodeError = 17,
}

impl TaskStatus {
    /// Returns the numeric database/protocol discriminant.
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

impl TryFrom<i32> for TaskStatus {
    type Error = ProtoError;

    fn try_from(value: i32) -> Result<Self, ProtoError> {
        match value {
            1 => Ok(Self::Init),
            2 => Ok(Self::Syncing),
            3 => Ok(Self::Paused),
            4 => Ok(Self::Completed),
            5 => Ok(Self::Failed),
            6 => Ok(Self::SegmentCompleted),
            7 => Ok(Self::Error),
            8 => Ok(Self::Idle),
            9 => Ok(Self::AccountError),
            10 => Ok(Self::FailedLocalDir),
            11 => Ok(Self::FailedNasDir),
            12 => Ok(Self::VersionIncorrect),
            14 => Ok(Self::NasNoAclSupport),
            15 => Ok(Self::NasNoPerm),
            16 => Ok(Self::NasFileNotExists),
            17 => Ok(Self::SecurityCodeError),
            other => Err(ProtoError::InvalidEnumValue {
                kind: "TaskStatus",
                value: other.to_string(),
            }),
        }
    }
}

impl_i32_enum_serde!(TaskStatus);

/// Aggregated global tray/status indicator (`01` §4.2, `0.2.6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum SyncTotalStatus {
    /// No configured tasks (`0`).
    NoTask = 0,
    /// At least one task actively syncing (`1`).
    Syncing = 1,
    /// All tasks completed (`2`).
    Completed = 2,
    /// All tasks paused (`3`).
    Paused = 3,
    /// Account authentication/session error (`5`).
    AccountError = 5,
    /// Sync operation failure (`6`).
    SyncFailed = 6,
    /// Task configuration/directory status error (`7`).
    StatusError = 7,
    /// Connecting to NAS (`8`).
    Connecting = 8,
    /// Permission error (`9`).
    PermissionError = 9,
    /// One or more files are locked by another application (`10`, `0.2.6`).
    LockedWaiting = 10,
}

impl SyncTotalStatus {
    /// Computes aggregate status from [`GlobalTasksStatus`] using the exact frontend priority
    /// order documented in `01-frontend-and-db.md` §4.2 + `0.2.6` (`LockedWaiting`).
    pub const fn from_global_status(s: &GlobalTasksStatus) -> Self {
        if s.task_count == 0 {
            Self::NoTask
        } else if s.paused_count == s.task_count {
            Self::Paused
        } else if s.connecting_count > 0 {
            Self::Connecting
        } else if s.account_exception_count > 0 {
            Self::AccountError
        } else if s.permission_exception_count > 0 {
            Self::PermissionError
        } else if s.task_exception_count > 0 {
            Self::StatusError
        } else if s.sync_failed_count > 0 {
            Self::SyncFailed
        } else if s.processing_count > 0 && s.execute_count > 0 {
            Self::Syncing
        } else if s.locked_waiting_count > 0 {
            Self::LockedWaiting
        } else if s.completed_count == s.execute_count {
            Self::Completed
        } else if s.sync_error_count > 0 {
            Self::SyncFailed
        } else {
            Self::NoTask
        }
    }
}

impl TryFrom<i32> for SyncTotalStatus {
    type Error = ProtoError;

    fn try_from(value: i32) -> Result<Self, ProtoError> {
        match value {
            0 => Ok(Self::NoTask),
            1 => Ok(Self::Syncing),
            2 => Ok(Self::Completed),
            3 => Ok(Self::Paused),
            5 => Ok(Self::AccountError),
            6 => Ok(Self::SyncFailed),
            7 => Ok(Self::StatusError),
            8 => Ok(Self::Connecting),
            9 => Ok(Self::PermissionError),
            10 => Ok(Self::LockedWaiting),
            other => Err(ProtoError::InvalidEnumValue {
                kind: "SyncTotalStatus",
                value: other.to_string(),
            }),
        }
    }
}

impl_i32_enum_serde!(SyncTotalStatus);

/// Sync log action code (`logs.action_code`, `01` §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum ActionCode {
    /// File uploaded to NAS (`1`).
    Upload = 1,
    /// File downloaded from NAS (`2`).
    Download = 2,
    /// File or directory deleted (`3`).
    Delete = 3,
    /// File or directory renamed (`4`).
    Rename = 4,
    /// Sync exception (`5`).
    Exception = 5,
    /// Cloud placeholder metadata created (`6`).
    MetaCreate = 6,
    /// File or directory moved (`7`).
    Move = 7,
}

impl TryFrom<i32> for ActionCode {
    type Error = ProtoError;

    fn try_from(value: i32) -> Result<Self, ProtoError> {
        match value {
            1 => Ok(Self::Upload),
            2 => Ok(Self::Download),
            3 => Ok(Self::Delete),
            4 => Ok(Self::Rename),
            5 => Ok(Self::Exception),
            6 => Ok(Self::MetaCreate),
            7 => Ok(Self::Move),
            other => Err(ProtoError::InvalidEnumValue {
                kind: "ActionCode",
                value: other.to_string(),
            }),
        }
    }
}

impl_i32_enum_serde!(ActionCode);

// ---------------------------------------------------------------------------
// File Index Node Types (01 §8.3, 04 §7.2 & §8.2)
// ---------------------------------------------------------------------------

/// Fixed UUID of the synthetic root entry in `file_nodes` / `file_index_task_<id>`.
pub const ROOT_NODE_ID: &str = "00000000-0000-0000-0000-000000000001";

/// File index node status (`04` §7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum FileStatus {
    /// Synced / completed (`1`).
    Completed = 1,
    /// Tombstone / deleted (`2`).
    Deleted = 2,
    /// Initialized / pending (`3`).
    Initialized = 3,
}

impl TryFrom<i32> for FileStatus {
    type Error = ProtoError;

    fn try_from(value: i32) -> Result<Self, ProtoError> {
        match value {
            1 => Ok(Self::Completed),
            2 => Ok(Self::Deleted),
            3 => Ok(Self::Initialized),
            other => Err(ProtoError::InvalidEnumValue {
                kind: "FileStatus",
                value: other.to_string(),
            }),
        }
    }
}

impl_i32_enum_serde!(FileStatus);

/// File index node type (`"file"` | `"dir"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeType {
    /// Regular file.
    File,
    /// Directory.
    Dir,
}

impl NodeType {
    /// Canonical lowercase string.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
        }
    }
}

/// File node metadata matching RocksDB `NodeData` (`01` §8.3, `04` §7.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeData {
    /// Node UUID (root uses [`ROOT_NODE_ID`]).
    pub id: String,
    /// Parent node UUID (`None` for root).
    pub parent_id: Option<String>,
    /// Entry file or directory name.
    pub name: String,
    /// Node type (`"file"` or `"dir"`).
    #[serde(rename = "type")]
    pub node_type: NodeType,
    /// Owning task ID.
    pub task_id: i64,
    /// Node lifecycle status (`1=Completed`, `2=Deleted`, `3=Initialized`).
    pub status: FileStatus,
    /// Remote server version.
    pub version: Option<i64>,
    /// Local filesystem mtime (Unix seconds).
    pub local_modified_time: Option<i64>,
    /// NAS filesystem mtime (Unix seconds).
    pub nas_modified_time: Option<i64>,
    /// Windows `BY_HANDLE_FILE_INFORMATION` FileIndex / inode.
    pub file_index: Option<u64>,
    /// Creation timestamp (Unix seconds).
    pub created_at: i64,
    /// Last update timestamp (Unix seconds).
    pub update_at: i64,
    /// File size in bytes.
    pub file_size: Option<u64>,
    /// Content hash hex.
    pub hash: Option<String>,
    /// Always-stay-local pin marker.
    #[serde(default)]
    pub pinned: bool,
}

// ---------------------------------------------------------------------------
// Filter Rules (01 §2.10 & §5.1, 04 §6.3)
// ---------------------------------------------------------------------------

/// Default lower size bound in bytes (10 KiB) when disabled/reset (`01` §5.1).
pub const DEFAULT_FILTER_SIZE_LOWER: u64 = 10 * 1024;
/// Default upper size bound in bytes (10 GiB) when disabled/reset (`01` §5.1).
pub const DEFAULT_FILTER_SIZE_UPPER: u64 = 10 * 1024 * 1024 * 1024;
/// Hard upper size limit enforced by UI validation (100 GiB, `01` §5.1).
pub const MAX_FILTER_SIZE_BYTES: u64 = 100 * 1024 * 1024 * 1024;
/// Sentinel string stored in `task_filter_rules.ignore_extensions` representing an empty list.
pub const FILTER_EXT_EMPTY_SENTINEL: &str = "~#0";

/// Built-in temporary / conflict filename regex (`file_filter.rs` @ `0x1426cb103`).
///
/// Upstream's overly-broad `.*FNSYNC.*` was narrowed to internal `.fnsync*` / `.fnsync_tmp` / `.fnpart`
/// temp/staging files so legitimate user filenames containing `fnsync` (e.g. `re-fnsync.png`) are not ignored.
pub const BUILTIN_TEMP_FILE_REGEX: &str = r"(?i)(.*\.crdownload$|.*冲突副本.*|.*Conflicted Copy.*|.*の競合コピー.*|^Icon\r$|.*sync_temp_dir.*|^\.fnsync.*|.*\.fnsync_tmp$|.*\.fnpart$|.*\.tmp$|.*\.temp$|^#.*)";

/// Built-in Safari `.download` package regex (`file_filter.rs` @ `0x1426cb1b0`).
pub const BUILTIN_SAFARI_DOWNLOAD_REGEX: &str = r".*[/\\][^/\\]*\.download([/\\].*|$)";

/// Domain representation of a task file filter rule (`01` §5.1, `04` §6.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRule {
    /// Ignore files/directories starting with `.`.
    pub ignore_dotfiles: bool,
    /// Enable extension exclusion list.
    pub enable_ignore_ext: bool,
    /// Normalized lowercase extensions without leading dot (e.g. `["lnk", "pst", "swp"]`).
    pub ignore_extensions: Vec<String>,
    /// Enable minimum file size filter.
    pub enable_size_lower: bool,
    /// Lower size limit in bytes.
    pub size_lower_bound: u64,
    /// Enable maximum file size filter.
    pub enable_size_upper: bool,
    /// Upper size limit in bytes.
    pub size_upper_bound: u64,
}

impl Default for FilterRule {
    /// Official UI defaults (`getDefaultFilterRule` in `01` §5.1).
    fn default() -> Self {
        Self {
            ignore_dotfiles: true,
            enable_ignore_ext: true,
            ignore_extensions: vec!["lnk".into(), "pst".into(), "swp".into()],
            enable_size_lower: false,
            size_lower_bound: DEFAULT_FILTER_SIZE_LOWER,
            enable_size_upper: false,
            size_upper_bound: DEFAULT_FILTER_SIZE_UPPER,
        }
    }
}

impl FilterRule {
    /// Normalizes extensions (strips leading `.`, lowercases, filters `~#0`, deduplicates)
    /// and validates size bounds (`<= 100 GiB`, `lower <= upper` when both enabled).
    pub fn validate_and_normalize(&mut self) -> Result<(), ProtoError> {
        let mut unique = BTreeSet::new();
        let mut normalized = Vec::with_capacity(self.ignore_extensions.len());
        for ext in &self.ignore_extensions {
            let trimmed = ext.trim().trim_start_matches('.').to_ascii_lowercase();
            if trimmed.is_empty() || trimmed == FILTER_EXT_EMPTY_SENTINEL {
                continue;
            }
            if !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(ProtoError::InvalidFilterRule(format!(
                    "invalid extension token: {ext}"
                )));
            }
            if unique.insert(trimmed.clone()) {
                normalized.push(trimmed);
            }
        }
        self.ignore_extensions = normalized;

        if self.enable_size_lower && self.size_lower_bound > MAX_FILTER_SIZE_BYTES {
            return Err(ProtoError::InvalidFilterRule(format!(
                "size_lower_bound {} exceeds 100 GiB limit",
                self.size_lower_bound
            )));
        }
        if self.enable_size_upper && self.size_upper_bound > MAX_FILTER_SIZE_BYTES {
            return Err(ProtoError::InvalidFilterRule(format!(
                "size_upper_bound {} exceeds 100 GiB limit",
                self.size_upper_bound
            )));
        }
        if self.enable_size_lower
            && self.enable_size_upper
            && self.size_lower_bound > self.size_upper_bound
        {
            return Err(ProtoError::InvalidFilterRule(format!(
                "size_lower_bound ({}) > size_upper_bound ({})",
                self.size_lower_bound, self.size_upper_bound
            )));
        }
        Ok(())
    }

    /// Converts to the Protobuf [`pb::FilterRule`] wire representation.
    pub fn to_proto(&self, only_dir: bool) -> pb::FilterRule {
        pb::FilterRule {
            only_dir,
            ignore_dotfiles: self.ignore_dotfiles,
            ignore_extensions: if self.enable_ignore_ext {
                self.ignore_extensions
                    .iter()
                    .filter(|s| !s.is_empty() && s.as_str() != FILTER_EXT_EMPTY_SENTINEL)
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            },
            size_lower_bound: self.enable_size_lower.then_some(self.size_lower_bound),
            size_upper_bound: self.enable_size_upper.then_some(self.size_upper_bound),
        }
    }

    /// Converts from a database/IPC [`TaskFilterRuleDb`] row, honoring the `"~#0"` sentinel.
    pub fn from_db(db: &TaskFilterRuleDb) -> Self {
        let ignore_extensions = db
            .ignore_extensions
            .split(',')
            .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != FILTER_EXT_EMPTY_SENTINEL)
            .collect();
        let size_lower_bound = db
            .size_lower_bound
            .trim()
            .parse::<u64>()
            .unwrap_or(DEFAULT_FILTER_SIZE_LOWER);
        let size_upper_bound = db
            .size_upper_bound
            .trim()
            .parse::<u64>()
            .unwrap_or(DEFAULT_FILTER_SIZE_UPPER);
        Self {
            ignore_dotfiles: db.ignore_dotfiles != 0,
            enable_ignore_ext: db.enable_ignore_ext != 0,
            ignore_extensions,
            enable_size_lower: db.enable_size_lower != 0,
            size_lower_bound,
            enable_size_upper: db.enable_size_upper != 0,
            size_upper_bound,
        }
    }

    /// Serializes into the [`TaskFilterRuleDb`] Tauri/DB struct.
    pub fn to_db(&self) -> TaskFilterRuleDb {
        let exts = if self.ignore_extensions.is_empty() {
            FILTER_EXT_EMPTY_SENTINEL.to_string()
        } else {
            self.ignore_extensions.join(",")
        };
        TaskFilterRuleDb {
            ignore_dotfiles: i32::from(self.ignore_dotfiles),
            enable_ignore_ext: i32::from(self.enable_ignore_ext),
            ignore_extensions: exts,
            enable_size_lower: i32::from(self.enable_size_lower),
            size_lower_bound: self.size_lower_bound.to_string(),
            enable_size_upper: i32::from(self.enable_size_upper),
            size_upper_bound: self.size_upper_bound.to_string(),
        }
    }
}

/// Tauri / SQLite filter rule payload (`01` §2.10 `TaskFilterRuleDb`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskFilterRuleDb {
    /// `0` or `1`.
    pub ignore_dotfiles: i32,
    /// `0` or `1`.
    pub enable_ignore_ext: i32,
    /// Comma-separated lowercase extensions without leading dot, or `"~#0"` when empty.
    pub ignore_extensions: String,
    /// `0` or `1`.
    pub enable_size_lower: i32,
    /// Byte count as decimal string.
    pub size_lower_bound: String,
    /// `0` or `1`.
    pub enable_size_upper: i32,
    /// Byte count as decimal string.
    pub size_upper_bound: String,
}

// ---------------------------------------------------------------------------
// CFAPI Constants, Pin State Machine & Placeholder Identity (04 §2, §4)
// ---------------------------------------------------------------------------

/// FnSync Windows Cloud Files provider GUID (`{9f8c2d6e-7b4a-4c5f-9e3b-7a449112582f}`).
pub const PROVIDER_ID_STR: &str = "9f8c2d6e-7b4a-4c5f-9e3b-7a449112582f";
/// FnSync Cloud Files provider GUID little-endian raw bytes (`04` §2.1).
pub const PROVIDER_ID_BYTES: [u8; 16] = [
    0x6e, 0x2d, 0x8c, 0x9f, 0x4a, 0x7b, 0x5f, 0x4c, 0x9e, 0x3b, 0x7a, 0x44, 0x91, 0x12, 0x58, 0x2f,
];
/// `StorageProviderSyncRootInfo::Context` UTF-8 bytes (`"FnSync State"`).
pub const SYNC_ROOT_CONTEXT: &[u8] = b"FnSync State";
/// `StorageProviderSyncRootInfo::Version` string.
pub const PROVIDER_VERSION: &str = "1.0.0";
/// Relative path to provider icon asset.
pub const PROVIDER_ICON_REL_PATH: &str = "assets/provider.ico";
/// Fallback AUMID written when MSIX identity package is absent.
pub const FALLBACK_AUMID: &str = "com.fn-sync-client.app_63bvr9rkhv4y8!TrimSync";
/// `StorageProviderSyncRootInfo::InSyncPolicy`: `FileCreationTime (0x01) | DirectoryCreationTime (0x10)`.
pub const SYNC_ROOT_IN_SYNC_POLICY: u32 = 0x11;
/// `CfConnectSyncRoot` flags: `REQUIRE_PROCESS_INFO (0x2) | REQUIRE_FULL_FILE_PATH (0x4)`.
pub const CF_CONNECT_FLAGS: u32 = 0x6;
/// `DemandWriter` ring buffer capacity in bytes (1 MiB).
pub const DEMAND_WRITER_RING_BYTES: usize = 0x10_0000;
/// `DemandWriter` flush granularity in bytes (4 KiB).
pub const DEMAND_WRITER_FLUSH_BYTES: usize = 0x1000;
/// `DemandWriter` transient sharing/lock retry backoff schedule in milliseconds (10 retries = 11 attempts).
pub const HYDRATION_RETRY_DELAYS_MS: [u64; 10] = [
    200, 500, 1000, 1500, 2000, 3000, 4000, 5000, 5000, 5000,
];
/// `PKEY_StorageProviderTransferProgress` GUID (`{e77e90df-6271-4f5b-834f-2dd1f245dda4}`, `pid = 4`).
pub const PKEY_TRANSFER_PROGRESS_FMTID: &str = "e77e90df-6271-4f5b-834f-2dd1f245dda4";
/// `PKEY_StorageProviderTransferProgress` property ID (`4`).
pub const PKEY_TRANSFER_PROGRESS_PID: u32 = 4;

/// Windows `CF_PIN_STATE` numeric values (`04` §4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum CfPinState {
    /// `CF_PIN_STATE_UNSPECIFIED` (`0`).
    Unspecified = 0,
    /// `CF_PIN_STATE_PINNED` (`1`).
    Pinned = 1,
    /// `CF_PIN_STATE_UNPINNED` (`2`).
    Unpinned = 2,
    /// `CF_PIN_STATE_EXCLUDED` (`3`).
    Excluded = 3,
    /// `CF_PIN_STATE_INHERIT` (`4`).
    Inherit = 4,
}

impl TryFrom<i32> for CfPinState {
    type Error = ProtoError;

    fn try_from(value: i32) -> Result<Self, ProtoError> {
        match value {
            0 => Ok(Self::Unspecified),
            1 => Ok(Self::Pinned),
            2 => Ok(Self::Unpinned),
            3 => Ok(Self::Excluded),
            4 => Ok(Self::Inherit),
            other => Err(ProtoError::InvalidEnumValue {
                kind: "CfPinState",
                value: other.to_string(),
            }),
        }
    }
}

/// Windows `CF_IN_SYNC_STATE` numeric values (`04` §4.4 / §4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum CfInSyncState {
    /// `CF_IN_SYNC_STATE_NOT_IN_SYNC` (`0`).
    NotInSync = 0,
    /// `CF_IN_SYNC_STATE_IN_SYNC` (`1`).
    InSync = 1,
}

/// Action index passed to `menu_cfapi_action(path, action_idx)` (`04` §4.5, table `@ 0x1426cc024`).
///
/// Note the distinction between `action_idx` (`0..=4`) and the resulting `CF_PIN_STATE` (`0..=4`):
/// - `0` (`Pinned`) -> `CF_PIN_STATE_PINNED` (`1`)
/// - `1` (`Unpinned`) -> `CF_PIN_STATE_UNPINNED` (`2`)
/// - `2` (`Unspecified`) -> `CF_PIN_STATE_UNSPECIFIED` (`0`)
/// - `3` (`Excluded`) -> `CF_PIN_STATE_EXCLUDED` (`3`)
/// - `4` (`Inherit`) -> `CF_PIN_STATE_INHERIT` (`4`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CfPinAction {
    /// Always keep on this device (`action_idx = 0` -> `CF_PIN_STATE_PINNED`).
    Pinned = 0,
    /// Unpin / allow OS dehydration (`action_idx = 1` -> `CF_PIN_STATE_UNPINNED`).
    Unpinned = 1,
    /// Reset to unspecified (`action_idx = 2` -> `CF_PIN_STATE_UNSPECIFIED`; triggers `SHCNE_UPDATEITEM`).
    Unspecified = 2,
    /// Exclude from sync (`action_idx = 3` -> `CF_PIN_STATE_EXCLUDED`).
    Excluded = 3,
    /// Inherit parent directory pin state (`action_idx = 4` -> `CF_PIN_STATE_INHERIT`).
    Inherit = 4,
}

impl CfPinAction {
    /// Action index in the `0x1426cc024` lookup table.
    pub const fn action_index(self) -> u8 {
        self as u8
    }

    /// Maps this action to the corresponding Windows [`CfPinState`].
    pub const fn to_pin_state(self) -> CfPinState {
        match self {
            Self::Pinned => CfPinState::Pinned,
            Self::Unpinned => CfPinState::Unpinned,
            Self::Unspecified => CfPinState::Unspecified,
            Self::Excluded => CfPinState::Excluded,
            Self::Inherit => CfPinState::Inherit,
        }
    }

    /// Whether `SHChangeNotify(SHCNE_UPDATEITEM)` is emitted after applying this action (`04` §4.5).
    pub const fn notifies_shell_item(self) -> bool {
        matches!(self, Self::Unspecified)
    }
}

impl TryFrom<u8> for CfPinAction {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Pinned),
            1 => Ok(Self::Unpinned),
            2 => Ok(Self::Unspecified),
            3 => Ok(Self::Excluded),
            4 => Ok(Self::Inherit),
            other => Err(ProtoError::InvalidEnumValue {
                kind: "CfPinAction",
                value: other.to_string(),
            }),
        }
    }
}

/// CFAPI placeholder `FileIdentity` payload (`04` §4.1).
///
/// Serializes as `{"task_id":1,"node_id":"..."}` and deserializes both JSON objects
/// and 2-element JSON arrays `[task_id, "node_id"]` for backward compatibility.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlaceholderIdentity {
    /// Owning sync task ID.
    pub task_id: u64,
    /// Node UUID matching `file_nodes.node_id` / RocksDB `node:<uuid>`.
    pub node_id: String,
}

impl PlaceholderIdentity {
    /// Creates a new [`PlaceholderIdentity`].
    pub fn new(task_id: u64, node_id: impl Into<String>) -> Self {
        Self {
            task_id,
            node_id: node_id.into(),
        }
    }

    /// Encodes to UTF-8 JSON bytes for `CF_PLACEHOLDER_CREATE_INFO::FileIdentity`.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(serde_json::to_vec(self)?)
    }

    /// Parses UTF-8 JSON bytes from `CF_CALLBACK_INFO::FileIdentity` or `CfGetPlaceholderInfo`.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        Ok(serde_json::from_slice(bytes)?)
    }
}

impl<'de> Deserialize<'de> for PlaceholderIdentity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct IdentityVisitor;

        #[derive(Deserialize)]
        struct IdentityObj {
            task_id: u64,
            node_id: String,
        }

        impl<'de> Visitor<'de> for IdentityVisitor {
            type Value = PlaceholderIdentity;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a PlaceholderIdentity map or [task_id, node_id] sequence")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let task_id = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let node_id = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                Ok(PlaceholderIdentity { task_id, node_id })
            }

            fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                let obj = IdentityObj::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(PlaceholderIdentity {
                    task_id: obj.task_id,
                    node_id: obj.node_id,
                })
            }
        }

        deserializer.deserialize_any(IdentityVisitor)
    }
}

// ---------------------------------------------------------------------------
// Shell Context Menu Named Pipe IPC (02 §2, 04 §5)
// ---------------------------------------------------------------------------

/// Named pipe path for Explorer context menu IPC.
pub const CONTEXT_MENU_PIPE_NAME: &str = r"\\.\pipe\FnSyncContextMenu";
/// `WaitNamedPipeW` timeout in milliseconds.
pub const PIPE_WAIT_TIMEOUT_MS: u32 = 5_000;
/// `ReadFile` chunk size in bytes (64 KiB).
pub const PIPE_CHUNK_SIZE: usize = 64 * 1024;
/// Maximum single IPC message size in bytes (16 MiB).
pub const PIPE_MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// Client-side `MenuStates` SipHash cache TTL in nanoseconds (500 ms).
pub const MENU_CACHE_TTL_NS: u64 = 500_000_000;

/// Valid context menu commands sent in [`PipeMessage::Invoke`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MenuCommand {
    /// Download cloud-only placeholder (`"download"`).
    #[serde(rename = "download")]
    Download,
    /// Dehydrate local file to cloud-only (`"free_space"`).
    #[serde(rename = "free_space")]
    FreeSpace,
    /// Pin file/directory offline (`"always_stay_local"`).
    #[serde(rename = "always_stay_local")]
    AlwaysStayLocal,
    /// Unpin file/directory (`"cancel_always_stay_local"`).
    #[serde(rename = "cancel_always_stay_local")]
    CancelAlwaysStayLocal,
}

impl MenuCommand {
    /// Exact wire command string sent in `Invoke.command`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::FreeSpace => "free_space",
            Self::AlwaysStayLocal => "always_stay_local",
            Self::CancelAlwaysStayLocal => "cancel_always_stay_local",
        }
    }
}

impl fmt::Display for MenuCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MenuCommand {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "download" => Ok(Self::Download),
            "free_space" => Ok(Self::FreeSpace),
            "always_stay_local" => Ok(Self::AlwaysStayLocal),
            "cancel_always_stay_local" => Ok(Self::CancelAlwaysStayLocal),
            other => Err(ProtoError::InvalidEnumValue {
                kind: "MenuCommand",
                value: other.to_string(),
            }),
        }
    }
}

/// Request sent from `trim_ext.dll` / `trim_menu_ext.dll` over `\\.\pipe\FnSyncContextMenu`
/// (`IpcRequest` in `02` §2.2 & `04` §5.2).
///
/// Framed as raw UTF-8 `serde_json` message in `PIPE_READMODE_MESSAGE` without length prefix
/// or trailing newline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PipeMessage {
    /// Query enabled/disabled flags for selected file paths.
    QueryMenuStates {
        /// Full local filesystem paths selected in Explorer.
        files: Vec<String>,
    },
    /// Execute a cloud file menu action against selected paths.
    Invoke {
        /// Command name (`"download"`, `"free_space"`, `"always_stay_local"`, `"cancel_always_stay_local"`).
        command: String,
        /// Full local filesystem paths selected in Explorer.
        files: Vec<String>,
    },
    /// Liveness check (`"Ping"`).
    Ping,
}

impl PipeMessage {
    /// Convenience constructor for [`PipeMessage::Invoke`] using typed [`MenuCommand`].
    pub fn invoke(command: MenuCommand, files: Vec<String>) -> Self {
        Self::Invoke {
            command: command.as_str().to_string(),
            files,
        }
    }

    /// Serializes to raw UTF-8 JSON bytes (no length prefix or newline).
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(serde_json::to_vec(self)?)
    }

    /// Deserializes from raw UTF-8 JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        Ok(serde_json::from_slice(bytes)?)
    }
}

/// Context menu visibility state returned inside [`PipeResponse::MenuStates`].
///
/// Note: The 5th field is serialized on the wire as `"cancel_stay_local"` (without `always_`),
/// whereas [`PipeMessage::Invoke`] sends `"cancel_always_stay_local"`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MenuStates {
    /// `true` if a conflicting hydration/task is active (shell extensions hide menu when `true`).
    pub has_running_task: bool,
    /// Enable `"download"` command.
    pub download: bool,
    /// Enable `"free_space"` command.
    pub free_space: bool,
    /// Enable `"always_stay_local"` command.
    pub always_stay_local: bool,
    /// Enable `"cancel_always_stay_local"` command (wire field name: `cancel_stay_local`).
    pub cancel_stay_local: bool,
}

impl MenuStates {
    /// Returns `true` when the root menu item should be visible in Explorer
    /// (`!has_running_task && any_action_enabled`).
    pub const fn any_enabled(&self) -> bool {
        !self.has_running_task
            && (self.download
                || self.free_space
                || self.always_stay_local
                || self.cancel_stay_local)
    }
}

/// Response returned from the main process over `\\.\pipe\FnSyncContextMenu`
/// (`IpcResponse` in `02` §2.2 & `04` §5.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PipeResponse {
    /// Command succeeded (`"Ok"`).
    Ok,
    /// Reply to `"Ping"` (`"Pong"`).
    Pong,
    /// Computed menu state flags.
    MenuStates(MenuStates),
    /// Error description (`{"Error":"..."}`).
    Error(String),
}

impl PipeResponse {
    /// Serializes to raw UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(serde_json::to_vec(self)?)
    }

    /// Deserializes from raw UTF-8 JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        Ok(serde_json::from_slice(bytes)?)
    }
}

// ---------------------------------------------------------------------------
// Tauri v2 & SQLite Domain Structs (01 §2.10)
// ---------------------------------------------------------------------------

/// `system_table` key/value pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemTableEntry {
    /// Setting key (snake_case).
    pub key: String,
    /// Setting value string.
    pub value: String,
}

/// Bandwidth statistics returned by `get_traffic_query`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficStat {
    /// Upload rate in bytes/sec.
    pub tx: u64,
    /// Download rate in bytes/sec.
    pub rx: u64,
}

/// Saved NAS account record (`nas_accounts` SQLite table).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NasAccount {
    /// Primary key.
    pub id: i64,
    /// NAS `machineId`.
    pub nas_id: String,
    /// NAS user ID.
    pub uid: u64,
    /// NAS hostname / display name.
    pub nas_name: String,
    /// Normalized `<host>:<port>` or FN ID.
    pub address: String,
    /// Username.
    pub username: String,
    /// Connection mode (`"ip"`, `"host"`, `"fnid"`).
    pub conn_type: String,
    /// Encrypted password payload (legacy login).
    pub secret_data: String,
    /// Long-lived renewal token.
    pub long_token: String,
    /// Active session token.
    pub token: String,
    /// Last error code (`0` = OK).
    pub failed_code: i64,
    /// Server RSA public key PEM.
    pub pub_key: String,
    /// Base64 HMAC signing secret.
    pub secret: String,
    /// Session identifier (`si`).
    pub si: String,
    /// Computer name registered with NAS.
    pub computer_name: String,
    /// NAS trimOS / fnOS version string.
    pub fnos_version: String,
    /// Creation timestamp (ms).
    pub created_at: i64,
    /// Last update timestamp (ms).
    pub updated_at: i64,
    /// Optional OAuth/relay cookie.
    #[serde(default)]
    pub cookie: String,
}

/// Legacy password connection request (`connect_nas`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NasConnectionConfig {
    /// Connection mode (`"ip"`, `"host"`, `"fnid"`).
    pub conn_type: String,
    /// Address (`<ip>:<port>` or hostname).
    pub address: String,
    /// NAS username.
    pub username: String,
    /// NAS password.
    pub password: String,
}

/// OAuth connection payload (`connect_nas_by_auth`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OauthConnectionConfig {
    /// Connection mode.
    pub conn_type: String,
    /// Address.
    pub address: String,
    /// Session token.
    pub token: String,
    /// Base64 HMAC secret.
    pub secret: String,
    /// Long-lived renewal token.
    pub long_token: String,
    /// OAuth cookie.
    #[serde(default)]
    pub cookie: String,
    /// NAS user ID.
    pub uid: u64,
    /// NAS username.
    pub username: String,
    /// NAS machine ID.
    pub machine_id: String,
}

/// Sync task record (`tasks` SQLite table).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    /// Task primary key.
    pub id: i64,
    /// Foreign key to `nas_accounts.id`.
    pub nas_acc_id: i64,
    /// User-visible task / sync root display name.
    pub name: String,
    /// NAS address.
    pub address: String,
    /// Connection mode.
    pub conn_type: String,
    /// Task UUID.
    pub uuid: String,
    /// Provider identifier (e.g. `tieren.SyncFile-<user>-<addr>`).
    pub identifier: String,
    /// Sync mode (`bisynchronous` / `downloadonly` / `uploadonly`).
    pub mode: SyncMode,
    /// Remote NAS path.
    pub nas_path: String,
    /// Local PC path.
    pub pc_path: String,
    /// Numeric [`TaskStatus`].
    pub status: i32,
    /// Initial sync flag (`0` / `1`).
    pub is_init_sync: i32,
    /// Creation timestamp (ms).
    pub created_at: i64,
    /// Update timestamp (ms).
    pub updated_at: i64,
    /// Windows/macOS Cloud Files on-demand sync flag (`0` / `1`).
    pub open_cloud: i32,
    /// Mirror deletion propagation flag for one-way modes (`0` / `1`, `0.2.6`).
    #[serde(default)]
    pub open_mirror: i32,
}

/// Task creation input (`add_task`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskEntryCreate {
    /// Task name.
    pub name: String,
    /// NAS address.
    pub address: String,
    /// Connection mode.
    pub conn_type: String,
    /// Task UUID.
    pub uuid: String,
    /// Provider identifier.
    pub identifier: String,
    /// Sync mode.
    pub mode: SyncMode,
    /// Remote NAS path.
    pub nas_path: String,
    /// Local PC path.
    pub pc_path: String,
    /// Initial status (`0`).
    pub status: i32,
    /// Account ID.
    pub nas_acc_id: i64,
    /// Initial sync flag (`0`).
    pub is_init_sync: i32,
    /// Initial filter rule.
    pub filter_rule: TaskFilterRuleDb,
    /// On-demand cloud files enabled.
    pub open_cloud: bool,
    /// Mirror deletion propagation enabled for one-way modes (`0.2.6`).
    #[serde(default)]
    pub open_mirror: bool,
}

/// Task update payload (`update_task`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskEntryUpdate {
    /// Updated display name.
    pub name: String,
    /// Updated sync mode.
    pub mode: SyncMode,
    /// Updated filter rule.
    pub filter_rule: TaskFilterRuleDb,
    /// Optional 4th field (`open_cloud` / future extension; defaulted when omitted by JS).
    #[serde(default)]
    pub open_cloud: Option<bool>,
    /// Optional mirror deletion flag (`open_mirror`, `0.2.6`).
    #[serde(default)]
    pub open_mirror: Option<bool>,
}

/// Aggregated status across tasks (`get_global_tasks_status` / `get_task_status_summary`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalTasksStatus {
    /// Tasks currently processing/syncing.
    pub processing_count: u64,
    /// Tasks completed.
    pub completed_count: u64,
    /// Tasks paused.
    pub paused_count: u64,
    /// Total task count.
    pub task_count: u64,
    /// Tasks currently connecting.
    pub connecting_count: u64,
    /// Account exception count.
    pub account_exception_count: u64,
    /// Task exception count.
    pub task_exception_count: u64,
    /// Permission exception count.
    pub permission_exception_count: u64,
    /// Failed sync count.
    pub sync_failed_count: u64,
    /// Sync error count.
    pub sync_error_count: u64,
    /// Active/executing task count.
    pub execute_count: u64,
    /// Current Unix timestamp in seconds.
    pub time: u64,
    /// Total bytes remaining/processing.
    pub processing_file_size: u64,
    /// Total bytes completed.
    pub completed_file_size: u64,
    /// Total files remaining/processing.
    pub processing_file_count: u64,
    /// Total files completed.
    pub completed_file_count: u64,
    /// Files currently waiting on external OS file lock (`0.2.6`).
    #[serde(default)]
    pub locked_waiting_count: usize,
}

/// Selective sync folder tree child-existence indicator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildExistence {
    /// Directory contains subdirectories.
    HasChildren,
    /// Directory has no subdirectories.
    NoChildren,
    /// Child status unknown.
    Unknown,
}

/// Lazy folder tree node (`cmd_get_folder_layer_with_params`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderLayerInfo {
    /// Relative path from sync root.
    pub relative_path: String,
    /// Parent relative path.
    pub parent_relative_path: String,
    /// Full remote/local path.
    pub full_path: String,
    /// Folder display name.
    pub name: String,
    /// Origin (`"nas"`, `"local"`, `"root"`, etc.).
    pub source: String,
    /// Subdirectory presence.
    pub child_existence: ChildExistence,
}

/// Paginated log query parameters (`query_logs`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetLogsParams {
    /// 1-based page number.
    pub page: u64,
    /// Optional page size.
    pub page_size: Option<u64>,
    /// Start timestamp in milliseconds as string, or `""`.
    pub start_time: String,
    /// End timestamp in milliseconds as string, or `""`.
    pub end_time: String,
    /// Filename/path substring filter.
    pub keyword: String,
    /// Optional [`ActionCode`] filter.
    pub action_code: Option<i32>,
    /// Optional directory filter (`0` / `1`).
    pub is_dir: Option<i32>,
    /// Optional task ID filter.
    pub task_id: Option<i64>,
    /// Optional status (`0 = Failed`, `1 = Success`).
    pub status: Option<i32>,
}

/// Sync log record input (`add_log`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Task ID.
    pub task_id: i64,
    /// Numeric [`ActionCode`].
    pub action_code: i32,
    /// `0` = file, `1` = directory.
    pub is_dir: i32,
    /// Entry name.
    pub name: String,
    /// Relative or full path.
    pub path: String,
    /// `0` = failed, `1` = success.
    pub status: i32,
    /// Error code (`0` when succeeded).
    pub failed_code: i64,
    /// Failure description.
    pub failed_text: Option<String>,
    /// Sync folder name.
    pub sync_folder: String,
    /// Optional serialized metadata payload.
    pub payload: Option<String>,
}

/// Persisted log row returned by `query_logs` / `get_logs_by_size`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogRow {
    /// Log row ID.
    pub id: i64,
    /// Task ID.
    pub task_id: i64,
    /// Numeric [`ActionCode`].
    pub action_code: i32,
    /// `0` = file, `1` = directory.
    pub is_dir: i32,
    /// Entry name.
    pub name: String,
    /// Path.
    pub path: String,
    /// `0` = failed, `1` = success.
    pub status: i32,
    /// Error code.
    pub failed_code: i64,
    /// Failure text.
    pub failed_text: Option<String>,
    /// Sync folder name.
    pub sync_folder: String,
    /// Optional payload.
    pub payload: Option<String>,
    /// Millisecond Unix timestamp.
    pub created_at: i64,
    /// File size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
    /// Transfer progress (`0.0..=1.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<f64>,
}

/// Live active-transfer entry (`get_extended_logs` / `progress` event).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExtendedLog {
    /// Entry name.
    pub name: String,
    /// Entry path.
    pub path: String,
    /// `0` or `1`.
    pub is_dir: i32,
    /// File size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
    /// Progress (`0.0..=1.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<f64>,
    /// `2` = in-progress, `0` = failed, `1` = success.
    pub status: i32,
    /// Millisecond Unix timestamp.
    pub created_at: i64,
    /// Error code.
    pub failed_code: i64,
    /// Numeric [`ActionCode`].
    pub action_code: i32,
}

/// Paginated response returned by `query_logs`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct QueryLogsResponse {
    /// Total matching rows.
    pub total: u64,
    /// Rows for current page.
    pub list: Vec<LogRow>,
}

// ---------------------------------------------------------------------------
// Sync & NAS RPC Error Code Constants (01 §4.3)
// ---------------------------------------------------------------------------

/// Well-known sync/OS error codes mapped by frontend `getErrorCodeMap` (`01` §4.3A).
pub mod sync_error_code {
    /// Operation not allowed.
    pub const OPERATION_NOT_ALLOWED: i64 = 1;
    /// Source file does not exist (ENOENT).
    pub const SOURCE_NOT_EXIST_2: i64 = 2;
    /// Source path does not exist (ESRCH / Windows ERROR_PATH_NOT_FOUND).
    pub const SOURCE_NOT_EXIST_3: i64 = 3;
    /// Storage space I/O error.
    pub const STORAGE_ERROR: i64 = 5;
    /// File already exists (EEXIST).
    pub const FILE_EXISTS: i64 = 17;
    /// Insufficient disk space (ENOSPC).
    pub const DISK_SPACE_INSUFFICIENT_28: i64 = 28;
    /// Directory already exists.
    pub const DIR_EXISTS: i64 = 66;
    /// Insufficient disk space (Windows ERROR_DISK_FULL).
    pub const DISK_SPACE_INSUFFICIENT_112: i64 = 112;
    /// Insufficient disk space (EDQUOT).
    pub const DISK_SPACE_INSUFFICIENT_122: i64 = 122;
    /// Invalid file/directory/volume syntax (Windows ERROR_INVALID_NAME).
    pub const INVALID_FILE_NAME_SYNTAX: i64 = 123;
    /// Generic failure.
    pub const FAILED_1001: i64 = 1001;
    /// Generic failure.
    pub const FAILED_1002: i64 = 1002;
    /// Failed to delete remote file.
    pub const DELETE_REMOTE_FILE_FAILED: i64 = 1003;
    /// Connection failed.
    pub const CONNECTION_FAILED: i64 = 1004;
    /// NAS connection error.
    pub const NAS_CONNECTION_ERROR_1005: i64 = 1005;
    /// Failed to create directory.
    pub const CREATE_DIR_FAILED: i64 = 1006;
    /// Source file does not exist.
    pub const SOURCE_FILE_NOT_EXIST: i64 = 1008;
    /// Insufficient permissions.
    pub const INSUFFICIENT_PERMISSIONS: i64 = 1009;
    /// Storage space is full.
    pub const STORAGE_FULL: i64 = 1010;
    /// Read-only file system.
    pub const READ_ONLY_FS: i64 = 1011;
    /// Missing machine ID.
    pub const NO_MACHINE_ID: i64 = 1012;
    /// Task already exists.
    pub const TASK_EXISTS: i64 = 1013;
    /// Failed to remove task.
    pub const REMOVE_TASK_FAILED: i64 = 1014;
    /// NAS connection error.
    pub const NAS_CONNECTION_ERROR_1016: i64 = 1016;
    /// Incorrect protocol/client version.
    pub const INCORRECT_VERSION: i64 = 1017;
    /// File name too long or invalid.
    pub const FILE_NAME_TOO_LONG: i64 = 1018;
    /// User login expired.
    pub const USER_LOGIN_EXPIRED: i64 = 1021;
    /// File conflict.
    pub const FILE_CONFLICT: i64 = 1024;
    /// Unknown error.
    pub const UNKNOWN_ERROR: i64 = 9999;
    /// Duplicate client creation.
    pub const DUPLICATE_CLIENT_CREATION: i64 = 1_000_031;
    /// NAS storage is full.
    pub const NAS_STORAGE_FULL: i64 = 1_000_039;
    /// NAS connection error - HTTP 502.
    pub const NAS_CONNECTION_ERROR_502: i64 = 1_000_041;
    /// File/directory does not exist.
    pub const FILE_DIR_NOT_EXIST: i64 = 1_000_042;
    /// `trimacl` is not supported on target volume.
    pub const NO_TRIMACL_SUPPORT: i64 = 1_000_045;
    /// NAS folder has no permission.
    pub const NAS_FOLDER_NO_PERMISSION: i64 = 1_000_046;
}

/// Well-known NAS JSON-RPC `errno` codes (`01` §4.3B, `03` §2.3).
pub mod nas_errno {
    /// Internal system error.
    pub const SYSTEM_INTERNAL_ERROR: i64 = 4096;
    /// System busy.
    pub const SYSTEM_BUSY: i64 = 4097;
    /// Out of memory.
    pub const OUT_OF_MEMORY: i64 = 4098;
    /// Insufficient disk space.
    pub const DISK_SPACE_INSUFFICIENT: i64 = 4099;
    /// File or directory does not exist.
    pub const FILE_OR_DIR_NOT_EXIST: i64 = 4100;
    /// Invalid file name or path.
    pub const INVALID_FILE_NAME_OR_PATH: i64 = 4101;
    /// File or directory already exists.
    pub const FILE_OR_DIR_EXISTS: i64 = 4102;
    /// Storage space does not exist or is not mounted.
    pub const STORAGE_NOT_EXIST_OR_MOUNTED: i64 = 4103;
    /// File name or path length exceeds limit.
    pub const FILE_NAME_OR_PATH_TOO_LONG: i64 = 4104;
    /// Destination path is a directory.
    pub const DEST_PATH_IS_DIR: i64 = 4105;
    /// Destination path is not a directory.
    pub const DEST_PATH_NOT_DIR: i64 = 4112;
    /// Read-only file system.
    pub const READ_ONLY_FS: i64 = 4121;
    /// I/O error.
    pub const IO_ERROR: i64 = 4128;
    /// Database read/write error.
    pub const DATABASE_ERROR: i64 = 4208;
    /// Not logged in / session expired.
    pub const NOT_LOGGED_IN: i64 = 4224;
    /// Insufficient permissions.
    pub const INSUFFICIENT_PERMISSIONS: i64 = 4352;
    /// Insufficient available capacity.
    pub const INSUFFICIENT_CAPACITY: i64 = 4386;
    /// Parameter error.
    pub const PARAM_ERROR: i64 = 8192;
    /// Signature verification failed.
    pub const SIGNATURE_VERIFICATION_FAILED: i64 = 65534;
    /// Unknown error.
    pub const UNKNOWN_ERROR: i64 = 65535;
    /// Login failed (`0x20000`, `03` §2.3).
    pub const LOGIN_FAILED: i64 = 0x2_0000;
    /// Remote directory already exists.
    pub const REMOTE_DIR_EXISTS: i64 = 327_851;
}
