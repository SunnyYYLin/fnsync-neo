//! `fnsync-cfapi`: Native ARM64 Windows Cloud Files API (CFAPI) engine and
//! `\\.\pipe\FnSyncContextMenu` IPC server for FnSync.
//!
//! Depends ONLY on `fnsync-proto` (not `fnsync-core`). Application crates wire `fnsync-core`
//! to `fnsync-cfapi` by implementing [`CfSyncDelegate`] and [`CfMenuDelegate`].

#![warn(missing_docs)]

pub mod cldapi;
pub mod connector;
pub mod error;
pub mod hydration;
pub mod pipe_server;
pub mod placeholder;
pub mod registrar;
pub mod shell_notify;
pub mod traits;

pub use cldapi::{
    ensure_min_windows_version, query_windows_version, CfConnectionKey, CfOplockHandle,
    CfPlaceholderInfo, CfTransferKey, CldApi, Win32Handle, CLDAPI_EXPORT_NAMES,
    MIN_WINDOWS_BUILD, MIN_WINDOWS_MAJOR,
};
pub use connector::{build_callback_table, SyncRootConnector};
pub use error::{CfError, CfResult};
pub use hydration::{
    is_retryable_transfer_hr, CfTransferSink, DemandWriter, ProgressReporter,
    ShellProgressReporter, SleepFn, TransferSink, PKEY_STORAGE_PROVIDER_TRANSFER_PROGRESS,
    RETRYABLE_TRANSFER_HRS,
};
pub use pipe_server::{dispatch_request, send_pipe_request, PipeServer, PipeServerConfig};
pub use placeholder::{
    convert_to_placeholder, create_placeholders, dehydrate_placeholder, filetime_to_i64,
    get_placeholder_info, hydrate_placeholder, is_placeholder, mark_placeholder_in_sync,
    menu_cfapi_action, read_placeholder_identity, revert_placeholder, sync_placeholder_state,
    to_win32_path_string, PlaceholderCreateSpec, UPDATE_FLAGS_DEHYDRATE,
    UPDATE_FLAGS_MARK_IN_SYNC_PARTIAL,
};
pub use registrar::{
    build_cf_sync_registration, fn_sync_provider_guid, provider_id_string, register_sync_root,
    unregister_sync_root, CfSyncRegistrationSpec, RegisterResult, SyncRootConfig,
};
pub use shell_notify::{
    notify_assoc_changed, notify_attributes, notify_update_dir, notify_update_item,
};
pub use traits::{
    CancelFetchDataContext, CfMenuCommand, CfMenuDelegate, CfSyncDelegate,
    DehydrateCompletionContext, DehydrateContext, FetchDataContext, RenameCompletionContext,
};

// Re-export core CFAPI/IPC model types from `fnsync-proto` for caller convenience.
pub use fnsync_proto::{
    CfInSyncState, CfPinAction, CfPinState, MenuCommand, MenuStates, PipeMessage, PipeResponse,
    PlaceholderIdentity,
};
