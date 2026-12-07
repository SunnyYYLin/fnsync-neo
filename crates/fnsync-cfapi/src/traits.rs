//! Delegate traits (`CfSyncDelegate`, `CfMenuDelegate`) and callback contexts for `fnsync-cfapi`.
//!
//! `fnsync-cfapi` depends ONLY on `fnsync-proto`, never on `fnsync-core`. Application crates
//! such as `fnsync-app` implement [`CfSyncDelegate`] and [`CfMenuDelegate`] to wire `fnsync-core`
//! to the Windows Cloud Files engine and Explorer context-menu pipe server.

use std::fmt;
use std::str::FromStr;

use fnsync_proto::{MenuCommand, MenuStates, PlaceholderIdentity};

use crate::error::{CfError, CfResult};
use crate::hydration::DemandWriter;

/// Metadata supplied to [`CfSyncDelegate::on_fetch_data`] (`CF_CALLBACK_TYPE_FETCH_DATA`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchDataContext {
    /// Raw `CF_CONNECTION_KEY` value.
    pub connection_key: i64,
    /// Raw `CF_TRANSFER_KEY` value.
    pub transfer_key: i64,
    /// Request key (`CF_CALLBACK_INFO::RequestKey`).
    pub request_key: i64,
    /// Full normalized path of the placeholder being hydrated.
    pub normalized_path: String,
    /// Raw `FileIdentity` buffer attached to the placeholder.
    pub file_identity: Vec<u8>,
    /// Parsed [`PlaceholderIdentity`] if `file_identity` is valid JSON.
    pub parsed_identity: Option<PlaceholderIdentity>,
    /// Required starting byte offset.
    pub required_file_offset: i64,
    /// Required byte length.
    pub required_length: i64,
    /// Optional starting byte offset.
    pub optional_file_offset: i64,
    /// Optional byte length.
    pub optional_length: i64,
    /// Total file size recorded on the placeholder.
    pub file_size: i64,
    /// `CF_CALLBACK_FETCH_DATA_FLAGS` bitmask.
    pub fetch_flags: u32,
    /// Requesting process ID (`0` if unavailable).
    pub process_id: u32,
    /// Requesting process image path (`None` if unavailable).
    pub process_image_path: Option<String>,
}

/// Metadata supplied to [`CfSyncDelegate::on_cancel_fetch_data`] (`CF_CALLBACK_TYPE_CANCEL_FETCH_DATA`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancelFetchDataContext {
    /// Full normalized path of the placeholder.
    pub normalized_path: String,
    /// Raw `FileIdentity` buffer.
    pub file_identity: Vec<u8>,
    /// Parsed [`PlaceholderIdentity`].
    pub parsed_identity: Option<PlaceholderIdentity>,
    /// `CF_CALLBACK_CANCEL_FLAGS` bitmask.
    pub cancel_flags: u32,
    /// Cancelled fetch offset.
    pub fetch_offset: i64,
    /// Cancelled fetch length.
    pub fetch_length: i64,
}

/// Metadata supplied to [`CfSyncDelegate::on_rename_completion`] (`CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenameCompletionContext {
    /// Original normalized path before the rename/move.
    pub source_path: String,
    /// New normalized path after the rename/move.
    pub target_path: String,
    /// Raw `FileIdentity` buffer.
    pub file_identity: Vec<u8>,
    /// Parsed [`PlaceholderIdentity`].
    pub parsed_identity: Option<PlaceholderIdentity>,
    /// Whether the renamed item is a directory (`CF_CALLBACK_RENAME_FLAG_IS_DIRECTORY`).
    pub is_directory: bool,
    /// `CF_CALLBACK_RENAME_COMPLETION_FLAGS` bitmask.
    pub flags: u32,
}

/// Metadata supplied to [`CfSyncDelegate::on_dehydrate`] (`CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DehydrateContext {
    /// Full normalized path of the placeholder being dehydrated.
    pub normalized_path: String,
    /// Raw `FileIdentity` buffer.
    pub file_identity: Vec<u8>,
    /// Parsed [`PlaceholderIdentity`].
    pub parsed_identity: Option<PlaceholderIdentity>,
    /// `CF_CALLBACK_DEHYDRATION_REASON` numeric code.
    pub reason: u32,
    /// `CF_CALLBACK_DEHYDRATE_FLAGS` bitmask.
    pub flags: u32,
}

/// Metadata supplied to [`CfSyncDelegate::on_dehydrate_completion`] (`CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE_COMPLETION`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DehydrateCompletionContext {
    /// Full normalized path of the dehydrated placeholder.
    pub normalized_path: String,
    /// Raw `FileIdentity` buffer.
    pub file_identity: Vec<u8>,
    /// Parsed [`PlaceholderIdentity`].
    pub parsed_identity: Option<PlaceholderIdentity>,
    /// `CF_CALLBACK_DEHYDRATION_REASON` numeric code.
    pub reason: u32,
    /// `CF_CALLBACK_DEHYDRATE_COMPLETION_FLAGS` bitmask.
    pub flags: u32,
}

/// Sync engine delegate invoked by Windows CFAPI callbacks (`04` §3.2).
///
/// Implementations are called from Windows CFAPI worker threads; if the downstream sync engine is
/// async (e.g. Tokio), bridge using channels or `tokio::runtime::Handle::block_on`.
pub trait CfSyncDelegate: Send + Sync + 'static {
    /// Handles `CF_CALLBACK_TYPE_FETCH_DATA` by streaming bytes into `writer`.
    ///
    /// Returning `Ok(())` assumes `writer.finish()` was called (or `connector` calls `finish()`
    /// if bytes remain). Returning `Err(_)` causes `connector` to fail the CFAPI transfer cleanly.
    fn on_fetch_data(&self, ctx: FetchDataContext, writer: &mut DemandWriter) -> CfResult<()>;

    /// Handles `CF_CALLBACK_TYPE_CANCEL_FETCH_DATA`.
    ///
    /// Note (`04` §3.2): the official client logs this event without forcibly aborting the
    /// background download task unless configured to cancel.
    fn on_cancel_fetch_data(&self, _ctx: CancelFetchDataContext) {}

    /// Handles `CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION`.
    fn on_rename_completion(&self, _ctx: RenameCompletionContext) -> CfResult<()> {
        Ok(())
    }

    /// Handles `CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE` after CFAPI `ACK_DEHYDRATE` & In-Sync marking.
    fn on_dehydrate(&self, _ctx: DehydrateContext) -> CfResult<()> {
        Ok(())
    }

    /// Handles `CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE_COMPLETION`.
    fn on_dehydrate_completion(&self, _ctx: DehydrateCompletionContext) {}
}

/// Extended set of Explorer context-menu actions supported by [`CfMenuDelegate`].
///
/// Includes the 4 core RE-verified CFAPI shell commands from [`fnsync_proto::MenuCommand`]
/// (`download`, `free_space`, `always_stay_local`, `cancel_always_stay_local`) as well as
/// extended cloud actions (`sync_now`, `copy_link`, `open_web`, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CfMenuCommand {
    /// Download cloud-only placeholder (`"download"`).
    Download,
    /// Dehydrate local file to cloud-only (`"free_space"`).
    FreeSpace,
    /// Pin file/directory offline (`"always_stay_local"`).
    AlwaysStayLocal,
    /// Unpin file/directory (`"cancel_always_stay_local"`, maps to `MenuStates.cancel_stay_local`).
    CancelAlwaysStayLocal,
    /// Trigger immediate sync (`"sync_now"`).
    SyncNow,
    /// Pause sync for the owning task (`"pause_sync"`).
    PauseSync,
    /// Resume sync for the owning task (`"resume_sync"`).
    ResumeSync,
    /// Copy NAS share/web link (`"copy_link"`).
    CopyLink,
    /// Open item in NAS web portal (`"open_web"`).
    OpenWeb,
    /// Open share dialog (`"share"`).
    Share,
    /// View remote version history (`"version_history"`).
    VersionHistory,
    /// View item online (`"view_online"`).
    ViewOnline,
    /// Open task/provider settings (`"settings"`).
    Settings,
}

impl CfMenuCommand {
    /// All 13 canonical command variants in deterministic order.
    pub const ALL: [Self; 13] = [
        Self::Download,
        Self::FreeSpace,
        Self::AlwaysStayLocal,
        Self::CancelAlwaysStayLocal,
        Self::SyncNow,
        Self::PauseSync,
        Self::ResumeSync,
        Self::CopyLink,
        Self::OpenWeb,
        Self::Share,
        Self::VersionHistory,
        Self::ViewOnline,
        Self::Settings,
    ];

    /// Canonical wire string used in `PipeMessage::Invoke.command`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::FreeSpace => "free_space",
            Self::AlwaysStayLocal => "always_stay_local",
            Self::CancelAlwaysStayLocal => "cancel_always_stay_local",
            Self::SyncNow => "sync_now",
            Self::PauseSync => "pause_sync",
            Self::ResumeSync => "resume_sync",
            Self::CopyLink => "copy_link",
            Self::OpenWeb => "open_web",
            Self::Share => "share",
            Self::VersionHistory => "version_history",
            Self::ViewOnline => "view_online",
            Self::Settings => "settings",
        }
    }

    /// Converts to the 4-variant [`fnsync_proto::MenuCommand`] if applicable.
    pub const fn to_proto(self) -> Option<MenuCommand> {
        match self {
            Self::Download => Some(MenuCommand::Download),
            Self::FreeSpace => Some(MenuCommand::FreeSpace),
            Self::AlwaysStayLocal => Some(MenuCommand::AlwaysStayLocal),
            Self::CancelAlwaysStayLocal => Some(MenuCommand::CancelAlwaysStayLocal),
            _ => None,
        }
    }
}

impl From<MenuCommand> for CfMenuCommand {
    fn from(cmd: MenuCommand) -> Self {
        match cmd {
            MenuCommand::Download => Self::Download,
            MenuCommand::FreeSpace => Self::FreeSpace,
            MenuCommand::AlwaysStayLocal => Self::AlwaysStayLocal,
            MenuCommand::CancelAlwaysStayLocal => Self::CancelAlwaysStayLocal,
        }
    }
}

impl fmt::Display for CfMenuCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CfMenuCommand {
    type Err = CfError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "download" => Ok(Self::Download),
            "free_space" => Ok(Self::FreeSpace),
            "always_stay_local" => Ok(Self::AlwaysStayLocal),
            "cancel_always_stay_local" => Ok(Self::CancelAlwaysStayLocal),
            "sync_now" => Ok(Self::SyncNow),
            "pause_sync" => Ok(Self::PauseSync),
            "resume_sync" => Ok(Self::ResumeSync),
            "copy_link" => Ok(Self::CopyLink),
            "open_web" => Ok(Self::OpenWeb),
            "share" => Ok(Self::Share),
            "version_history" => Ok(Self::VersionHistory),
            "view_online" => Ok(Self::ViewOnline),
            "settings" => Ok(Self::Settings),
            other => Err(CfError::UnknownCommand(other.to_string())),
        }
    }
}

/// Delegate invoked by the `\\.\pipe\FnSyncContextMenu` IPC server (`04` §5.3).
pub trait CfMenuDelegate: Send + Sync + 'static {
    /// Computes [`MenuStates`] for the currently selected Explorer paths.
    fn query_menu_states(&self, files: &[String]) -> CfResult<MenuStates>;

    /// Executes a menu command against the selected Explorer paths.
    ///
    /// Implementations can parse `command` via [`CfMenuCommand::from_str`] (or `MenuCommand::from_str`)
    /// and return [`CfError::UnknownCommand`] for unsupported verbs.
    fn invoke(&self, command: &str, files: &[String]) -> CfResult<()>;

    /// Typed convenience wrapper around [`CfMenuDelegate::invoke`].
    fn invoke_command(&self, command: CfMenuCommand, files: &[String]) -> CfResult<()> {
        self.invoke(command.as_str(), files)
    }
}

impl<T: CfSyncDelegate + ?Sized> CfSyncDelegate for std::sync::Arc<T> {
    fn on_fetch_data(&self, ctx: FetchDataContext, writer: &mut DemandWriter) -> CfResult<()> {
        (**self).on_fetch_data(ctx, writer)
    }

    fn on_cancel_fetch_data(&self, ctx: CancelFetchDataContext) {
        (**self).on_cancel_fetch_data(ctx);
    }

    fn on_rename_completion(&self, ctx: RenameCompletionContext) -> CfResult<()> {
        (**self).on_rename_completion(ctx)
    }

    fn on_dehydrate(&self, ctx: DehydrateContext) -> CfResult<()> {
        (**self).on_dehydrate(ctx)
    }

    fn on_dehydrate_completion(&self, ctx: DehydrateCompletionContext) {
        (**self).on_dehydrate_completion(ctx);
    }
}

impl<T: CfMenuDelegate + ?Sized> CfMenuDelegate for std::sync::Arc<T> {
    fn query_menu_states(&self, files: &[String]) -> CfResult<MenuStates> {
        (**self).query_menu_states(files)
    }

    fn invoke(&self, command: &str, files: &[String]) -> CfResult<()> {
        (**self).invoke(command, files)
    }
}
