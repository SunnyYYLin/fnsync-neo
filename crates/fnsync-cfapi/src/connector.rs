//! SyncRoot CFAPI connection and 5-callback dispatcher (`04` §3.1-§3.2).

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use fnsync_proto::{PlaceholderIdentity, CF_CONNECT_FLAGS as PROTO_CF_CONNECT_FLAGS};
use windows::Win32::Foundation::NTSTATUS;
use windows::Win32::Storage::CloudFilters::{
    CF_CALLBACK_INFO, CF_CALLBACK_PARAMETERS, CF_CALLBACK_REGISTRATION,
    CF_CALLBACK_TYPE_CANCEL_FETCH_DATA, CF_CALLBACK_TYPE_FETCH_DATA, CF_CALLBACK_TYPE_NONE,
    CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE, CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE_COMPLETION,
    CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION, CF_CONNECT_FLAGS, CF_OPERATION_ACK_DEHYDRATE_FLAG_NONE,
    CF_OPERATION_INFO, CF_OPERATION_PARAMETERS, CF_OPERATION_PARAMETERS_0,
    CF_OPERATION_PARAMETERS_0_1, CF_OPERATION_TYPE_ACK_DEHYDRATE,
};

use crate::cldapi::{CfConnectionKey, CldApi};
use crate::error::CfResult;
use crate::hydration::DemandWriter;
use crate::placeholder::mark_placeholder_in_sync;
use crate::shell_notify::pcwstr_to_string;
use crate::traits::{
    CancelFetchDataContext, CfSyncDelegate, DehydrateCompletionContext, DehydrateContext,
    FetchDataContext, RenameCompletionContext,
};

const STATUS_SUCCESS: i32 = 0;
const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001_u32 as i32;

struct ConnectorState {
    cldapi: Arc<CldApi>,
    delegate: Arc<dyn CfSyncDelegate>,
    inflight: AtomicUsize,
    zero_cv_mu: Mutex<()>,
    zero_cv: Condvar,
}

struct InflightGuard {
    state: Arc<ConnectorState>,
}

impl InflightGuard {
    fn enter(state: Arc<ConnectorState>) -> Self {
        state.inflight.fetch_add(1, Ordering::AcqRel);
        Self { state }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if self.state.inflight.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _guard = self
                .state
                .zero_cv_mu
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.state.zero_cv.notify_all();
        }
    }
}

/// Active CFAPI connection holding the `CfConnectionKey` RAII guard and callback state.
///
/// Dropping [`SyncRootConnector`] disconnects `CfDisconnectSyncRoot` first, waits for any
/// in-flight callbacks to finish, and only then drops the shared callback state, guaranteeing no
/// callback executes against freed state.
pub struct SyncRootConnector {
    // Field order matters: `connection_key` drops BEFORE `raw_state` is reclaimed.
    connection_key: Option<CfConnectionKey>,
    raw_state: *const ConnectorState,
    sync_root_path: PathBuf,
}

unsafe impl Send for SyncRootConnector {}
unsafe impl Sync for SyncRootConnector {}

impl SyncRootConnector {
    /// Connects `sync_root_path` via `CfConnectSyncRoot` (`flags = 0x6`) and registers the 5
    /// FnSync callbacks (`FETCH_DATA`, `CANCEL_FETCH_DATA`, `NOTIFY_RENAME_COMPLETION`,
    /// `NOTIFY_DEHYDRATE`, `NOTIFY_DEHYDRATE_COMPLETION`) (`04` §3.1-§3.2).
    pub fn connect(
        cldapi: Arc<CldApi>,
        sync_root_path: impl Into<PathBuf>,
        delegate: Arc<dyn CfSyncDelegate>,
    ) -> CfResult<Self> {
        let sync_root_path = sync_root_path.into();
        let state = Arc::new(ConnectorState {
            cldapi: Arc::clone(&cldapi),
            delegate,
            inflight: AtomicUsize::new(0),
            zero_cv_mu: Mutex::new(()),
            zero_cv: Condvar::new(),
        });
        let raw_state = Arc::into_raw(state);

        let table = build_callback_table();
        let conn = unsafe {
            cldapi.connect_sync_root(
                &sync_root_path,
                table.as_ptr(),
                raw_state.cast(),
                CF_CONNECT_FLAGS(PROTO_CF_CONNECT_FLAGS as i32),
            )
        };

        match conn {
            Ok(connection_key) => Ok(Self {
                connection_key: Some(connection_key),
                raw_state,
                sync_root_path,
            }),
            Err(err) => {
                unsafe {
                    drop(Arc::from_raw(raw_state));
                }
                Err(err)
            }
        }
    }

    /// Returns the connected sync root path.
    pub fn sync_root_path(&self) -> &Path {
        &self.sync_root_path
    }

    /// Returns the raw `CF_CONNECTION_KEY` value.
    pub fn connection_key_i64(&self) -> Option<i64> {
        self.connection_key.as_ref().map(CfConnectionKey::raw_i64)
    }

    /// Explicitly disconnects the sync root and drops callback state.
    pub fn disconnect(mut self) -> CfResult<()> {
        self.disconnect_and_cleanup()
    }

    fn disconnect_and_cleanup(&mut self) -> CfResult<()> {
        if let Some(key) = self.connection_key.take() {
            if let Err(err) = key.disconnect() {
                // `CfDisconnectSyncRoot` failed; CFAPI may still invoke callbacks with `raw_state`.
                // Leak `raw_state` rather than risking a UAF.
                self.raw_state = std::ptr::null();
                return Err(err);
            }
        }
        if !self.raw_state.is_null() {
            let state_ref = unsafe { &*self.raw_state };
            {
                let mut guard = state_ref
                    .zero_cv_mu
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                while state_ref.inflight.load(Ordering::Acquire) > 0 {
                    guard = state_ref
                        .zero_cv
                        .wait(guard)
                        .unwrap_or_else(|e| e.into_inner());
                }
            }
            unsafe {
                drop(Arc::from_raw(self.raw_state));
            }
            self.raw_state = std::ptr::null();
        }
        Ok(())
    }
}

impl Drop for SyncRootConnector {
    fn drop(&mut self) {
        let _ = self.disconnect_and_cleanup();
    }
}

/// Returns the static 5-callback + sentinel `CF_CALLBACK_REGISTRATION` table (`04` §3.2).
pub const fn build_callback_table() -> [CF_CALLBACK_REGISTRATION; 6] {
    [
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_FETCH_DATA,
            Callback: Some(cb_fetch_data),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_CANCEL_FETCH_DATA,
            Callback: Some(cb_cancel_fetch_data),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION,
            Callback: Some(cb_rename_completion),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE,
            Callback: Some(cb_dehydrate),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE_COMPLETION,
            Callback: Some(cb_dehydrate_completion),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_NONE,
            Callback: None,
        },
    ]
}

unsafe fn extract_identity(info: &CF_CALLBACK_INFO) -> (Vec<u8>, Option<PlaceholderIdentity>) {
    if info.FileIdentity.is_null() || info.FileIdentityLength == 0 {
        return (Vec::new(), None);
    }
    let slice =
        std::slice::from_raw_parts(info.FileIdentity.cast::<u8>(), info.FileIdentityLength as usize);
    let parsed = PlaceholderIdentity::from_json_bytes(slice).ok();
    (slice.to_vec(), parsed)
}

unsafe fn resolve_full_path_string(info: &CF_CALLBACK_INFO, path_str: &str) -> String {
    if path_str.is_empty()
        || path_str.starts_with(r"\\")
        || path_str.as_bytes().get(1) == Some(&b':')
    {
        return path_str.to_string();
    }
    let dos = pcwstr_to_string(info.VolumeDosName);
    if !dos.is_empty() {
        format!("{dos}{path_str}")
    } else {
        path_str.to_string()
    }
}

unsafe fn state_from_info(info: &CF_CALLBACK_INFO) -> Option<Arc<ConnectorState>> {
    let ptr = info.CallbackContext as *const ConnectorState;
    if ptr.is_null() {
        None
    } else {
        Arc::increment_strong_count(ptr);
        Some(Arc::from_raw(ptr))
    }
}

unsafe extern "system" fn cb_fetch_data(
    callback_info: *const CF_CALLBACK_INFO,
    callback_params: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(|| {
        if callback_info.is_null() || callback_params.is_null() {
            return;
        }
        let info = &*callback_info;
        let params = &*callback_params;
        let Some(state) = state_from_info(info) else {
            return;
        };
        let _inflight = InflightGuard::enter(Arc::clone(&state));

        let raw_normalized = pcwstr_to_string(info.NormalizedPath);
        let normalized_path = resolve_full_path_string(info, &raw_normalized);
        let full_path = PathBuf::from(&normalized_path);
        let (file_identity, parsed_identity) = extract_identity(info);
        let fetch = params.Anonymous.FetchData;

        let (process_id, process_image_path) = if !info.ProcessInfo.is_null() {
            let pinfo = &*info.ProcessInfo;
            let img = pcwstr_to_string(pinfo.ImagePath);
            (
                pinfo.ProcessId,
                if img.is_empty() { None } else { Some(img) },
            )
        } else {
            (0, None)
        };

        let ctx = FetchDataContext {
            connection_key: info.ConnectionKey.0,
            transfer_key: info.TransferKey,
            request_key: info.RequestKey,
            normalized_path,
            file_identity,
            parsed_identity,
            required_file_offset: fetch.RequiredFileOffset,
            required_length: fetch.RequiredLength,
            optional_file_offset: fetch.OptionalFileOffset,
            optional_length: fetch.OptionalLength,
            file_size: info.FileSize,
            fetch_flags: fetch.Flags.0 as u32,
            process_id,
            process_image_path,
        };

        let total_size = info.FileSize.max(0) as u64;
        let Ok(mut writer) = DemandWriter::new(
            Arc::clone(&state.cldapi),
            info.ConnectionKey,
            info.TransferKey,
            info.RequestKey,
            total_size,
            Some(full_path),
        ) else {
            return;
        };

        match state.delegate.on_fetch_data(ctx, &mut writer) {
            Ok(()) => {
                if let Err(_e) = writer.finish() {
                    writer.fail(STATUS_UNSUCCESSFUL);
                }
            }
            Err(_e) => {
                writer.fail(STATUS_UNSUCCESSFUL);
            }
        }
    });
}

unsafe extern "system" fn cb_cancel_fetch_data(
    callback_info: *const CF_CALLBACK_INFO,
    callback_params: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(|| {
        if callback_info.is_null() || callback_params.is_null() {
            return;
        }
        let info = &*callback_info;
        let params = &*callback_params;
        let Some(state) = state_from_info(info) else {
            return;
        };
        let _inflight = InflightGuard::enter(Arc::clone(&state));

        let raw_normalized = pcwstr_to_string(info.NormalizedPath);
        let normalized_path = resolve_full_path_string(info, &raw_normalized);
        let (file_identity, parsed_identity) = extract_identity(info);
        let cancel = params.Anonymous.Cancel;
        let fetch_range = cancel.Anonymous.FetchData;

        state.delegate.on_cancel_fetch_data(CancelFetchDataContext {
            normalized_path,
            file_identity,
            parsed_identity,
            cancel_flags: cancel.Flags.0 as u32,
            fetch_offset: fetch_range.FileOffset,
            fetch_length: fetch_range.Length,
        });
    });
}

unsafe extern "system" fn cb_rename_completion(
    callback_info: *const CF_CALLBACK_INFO,
    callback_params: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(|| {
        if callback_info.is_null() || callback_params.is_null() {
            return;
        }
        let info = &*callback_info;
        let params = &*callback_params;
        let Some(state) = state_from_info(info) else {
            return;
        };
        let _inflight = InflightGuard::enter(Arc::clone(&state));

        let raw_target = pcwstr_to_string(info.NormalizedPath);
        let target_path = resolve_full_path_string(info, &raw_target);
        let (file_identity, parsed_identity) = extract_identity(info);
        let rename = params.Anonymous.RenameCompletion;
        let raw_source = pcwstr_to_string(rename.SourcePath);
        let source_path = resolve_full_path_string(info, &raw_source);
        let target_full = PathBuf::from(&target_path);

        let _ = state.delegate.on_rename_completion(RenameCompletionContext {
            source_path,
            target_path,
            file_identity,
            parsed_identity,
            is_directory: target_full.is_dir(),
            flags: rename.Flags.0 as u32,
        });
    });
}

unsafe extern "system" fn cb_dehydrate(
    callback_info: *const CF_CALLBACK_INFO,
    callback_params: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(|| {
        if callback_info.is_null() || callback_params.is_null() {
            return;
        }
        let info = &*callback_info;
        let params = &*callback_params;
        let Some(state) = state_from_info(info) else {
            return;
        };
        let _inflight = InflightGuard::enter(Arc::clone(&state));

        let raw_normalized = pcwstr_to_string(info.NormalizedPath);
        let normalized_path = resolve_full_path_string(info, &raw_normalized);
        let full_path = PathBuf::from(&normalized_path);
        let (file_identity, parsed_identity) = extract_identity(info);
        let dehydrate = params.Anonymous.Dehydrate;

        let ctx = DehydrateContext {
            normalized_path,
            file_identity: file_identity.clone(),
            parsed_identity,
            reason: dehydrate.Reason.0 as u32,
            flags: dehydrate.Flags.0 as u32,
        };

        let status = match state.delegate.on_dehydrate(ctx) {
            Ok(()) => STATUS_SUCCESS,
            Err(_) => STATUS_UNSUCCESSFUL,
        };

        let (id_ptr, id_len): (*const c_void, u32) = if file_identity.is_empty() {
            (std::ptr::null(), 0)
        } else {
            (file_identity.as_ptr().cast(), file_identity.len() as u32)
        };

        let op_info = CF_OPERATION_INFO {
            StructSize: std::mem::size_of::<CF_OPERATION_INFO>() as u32,
            Type: CF_OPERATION_TYPE_ACK_DEHYDRATE,
            ConnectionKey: info.ConnectionKey,
            TransferKey: info.TransferKey,
            CorrelationVector: info.CorrelationVector,
            SyncStatus: std::ptr::null(),
            RequestKey: info.RequestKey,
        };
        let mut op_params = CF_OPERATION_PARAMETERS {
            ParamSize: (std::mem::offset_of!(CF_OPERATION_PARAMETERS, Anonymous)
                + std::mem::size_of::<CF_OPERATION_PARAMETERS_0_1>()) as u32,
            Anonymous: CF_OPERATION_PARAMETERS_0 {
                AckDehydrate: CF_OPERATION_PARAMETERS_0_1 {
                    Flags: CF_OPERATION_ACK_DEHYDRATE_FLAG_NONE,
                    CompletionStatus: NTSTATUS(status),
                    FileIdentity: id_ptr,
                    FileIdentityLength: id_len,
                },
            },
        };

        if state.cldapi.execute(&op_info, &mut op_params).is_ok() && status == STATUS_SUCCESS {
            let _ = mark_placeholder_in_sync(&state.cldapi, &full_path);
        }
    });
}

unsafe extern "system" fn cb_dehydrate_completion(
    callback_info: *const CF_CALLBACK_INFO,
    callback_params: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(|| {
        if callback_info.is_null() || callback_params.is_null() {
            return;
        }
        let info = &*callback_info;
        let params = &*callback_params;
        let Some(state) = state_from_info(info) else {
            return;
        };
        let _inflight = InflightGuard::enter(Arc::clone(&state));

        let raw_normalized = pcwstr_to_string(info.NormalizedPath);
        let normalized_path = resolve_full_path_string(info, &raw_normalized);
        let (file_identity, parsed_identity) = extract_identity(info);
        let dc = params.Anonymous.DehydrateCompletion;

        state.delegate.on_dehydrate_completion(DehydrateCompletionContext {
            normalized_path,
            file_identity,
            parsed_identity,
            reason: dc.Reason.0 as u32,
            flags: dc.Flags.0 as u32,
        });
    });
}
