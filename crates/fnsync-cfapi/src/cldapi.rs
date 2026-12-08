//! Dynamic `cldapi.dll` loader (`04` §1.1), OS version gate (`04` §1.2), and safe RAII wrappers.

use std::ffi::c_void;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use fnsync_proto::{CfInSyncState, CfPinState, PlaceholderIdentity};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, FreeLibrary, HANDLE, HMODULE, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::CloudFilters::{
    CF_CALLBACK_REGISTRATION, CF_CONNECTION_KEY, CF_CONNECT_FLAGS, CF_CONVERT_FLAGS,
    CF_CREATE_FLAGS, CF_FILE_RANGE, CF_FS_METADATA, CF_IN_SYNC_STATE, CF_OPEN_FILE_FLAGS,
    CF_OPERATION_INFO, CF_OPERATION_PARAMETERS, CF_PIN_STATE, CF_PLACEHOLDER_CREATE_INFO,
    CF_PLACEHOLDER_INFO_CLASS, CF_PLACEHOLDER_STANDARD_INFO, CF_PLACEHOLDER_STATE,
    CF_REVERT_FLAGS, CF_SET_IN_SYNC_FLAGS, CF_SET_PIN_FLAGS, CF_SYNC_PROVIDER_STATUS,
    CF_UPDATE_FLAGS,
};
use windows::Win32::System::IO::OVERLAPPED;
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::SystemInformation::OSVERSIONINFOW;
use windows_core::HRESULT;

use crate::error::{CfError, CfResult};
use crate::shell_notify::str_to_wide_null;

/// Minimum Windows 10 build required by `DemandWriter::new` (`16299` = RS3 1709).
pub const MIN_WINDOWS_MAJOR: u32 = 10;
/// Minimum Windows 10 build number (`0x3fab` = 16299).
pub const MIN_WINDOWS_BUILD: u32 = 16_299;

/// Exact list of the 17 `cldapi.dll` exports dynamically resolved at runtime (`04` §1.1).
pub const CLDAPI_EXPORT_NAMES: [&str; 17] = [
    "CfConnectSyncRoot",
    "CfDisconnectSyncRoot",
    "CfUnregisterSyncRoot",
    "CfExecute",
    "CfGetTransferKey",
    "CfReleaseTransferKey",
    "CfGetPlaceholderInfo",
    "CfCreatePlaceholders",
    "CfConvertToPlaceholder",
    "CfOpenFileWithOplock",
    "CfCloseHandle",
    "CfGetPlaceholderStateFromAttributeTag",
    "CfUpdatePlaceholder",
    "CfRevertPlaceholder",
    "CfSetInSyncState",
    "CfSetPinState",
    "CfUpdateSyncProviderStatus",
];

type FnCfConnectSyncRoot = unsafe extern "system" fn(
    sync_root_path: PCWSTR,
    callback_table: *const CF_CALLBACK_REGISTRATION,
    callback_context: *const c_void,
    connect_flags: CF_CONNECT_FLAGS,
    connection_key: *mut CF_CONNECTION_KEY,
) -> HRESULT;

type FnCfDisconnectSyncRoot = unsafe extern "system" fn(connection_key: CF_CONNECTION_KEY) -> HRESULT;

type FnCfUnregisterSyncRoot = unsafe extern "system" fn(sync_root_path: PCWSTR) -> HRESULT;

type FnCfExecute = unsafe extern "system" fn(
    op_info: *const CF_OPERATION_INFO,
    op_params: *mut CF_OPERATION_PARAMETERS,
) -> HRESULT;

type FnCfGetTransferKey =
    unsafe extern "system" fn(file_handle: HANDLE, transfer_key: *mut i64) -> HRESULT;

type FnCfReleaseTransferKey =
    unsafe extern "system" fn(file_handle: HANDLE, transfer_key: *const i64);

type FnCfGetPlaceholderInfo = unsafe extern "system" fn(
    file_handle: HANDLE,
    info_class: CF_PLACEHOLDER_INFO_CLASS,
    info_buffer: *mut c_void,
    info_buffer_length: u32,
    returned_length: *mut u32,
) -> HRESULT;

type FnCfCreatePlaceholders = unsafe extern "system" fn(
    base_directory_path: PCWSTR,
    placeholder_array: *mut CF_PLACEHOLDER_CREATE_INFO,
    placeholder_count: u32,
    create_flags: CF_CREATE_FLAGS,
    entries_processed: *mut u32,
) -> HRESULT;

type FnCfConvertToPlaceholder = unsafe extern "system" fn(
    file_handle: HANDLE,
    file_identity: *const c_void,
    file_identity_length: u32,
    convert_flags: CF_CONVERT_FLAGS,
    convert_usn: *mut i64,
    overlapped: *mut OVERLAPPED,
) -> HRESULT;

type FnCfOpenFileWithOplock = unsafe extern "system" fn(
    file_path: PCWSTR,
    flags: CF_OPEN_FILE_FLAGS,
    protected_handle: *mut HANDLE,
) -> HRESULT;

type FnCfCloseHandle = unsafe extern "system" fn(file_handle: HANDLE);

type FnCfGetPlaceholderStateFromAttributeTag =
    unsafe extern "system" fn(file_attributes: u32, reparse_tag: u32) -> CF_PLACEHOLDER_STATE;

type FnCfUpdatePlaceholder = unsafe extern "system" fn(
    file_handle: HANDLE,
    fs_metadata: *const CF_FS_METADATA,
    file_identity: *const c_void,
    file_identity_length: u32,
    dehydrate_range_array: *const CF_FILE_RANGE,
    dehydrate_range_count: u32,
    update_flags: CF_UPDATE_FLAGS,
    update_usn: *mut i64,
    overlapped: *mut OVERLAPPED,
) -> HRESULT;

type FnCfRevertPlaceholder = unsafe extern "system" fn(
    file_handle: HANDLE,
    revert_flags: CF_REVERT_FLAGS,
    overlapped: *mut OVERLAPPED,
) -> HRESULT;

type FnCfSetInSyncState = unsafe extern "system" fn(
    file_handle: HANDLE,
    in_sync_state: CF_IN_SYNC_STATE,
    in_sync_flags: CF_SET_IN_SYNC_FLAGS,
    in_sync_usn: *mut i64,
) -> HRESULT;

type FnCfSetPinState = unsafe extern "system" fn(
    file_handle: HANDLE,
    pin_state: CF_PIN_STATE,
    pin_flags: CF_SET_PIN_FLAGS,
    overlapped: *mut OVERLAPPED,
) -> HRESULT;

type FnCfUpdateSyncProviderStatus = unsafe extern "system" fn(
    connection_key: CF_CONNECTION_KEY,
    provider_status: CF_SYNC_PROVIDER_STATUS,
) -> HRESULT;

type FnCfHydratePlaceholder = unsafe extern "system" fn(
    file_handle: HANDLE,
    starting_offset: i64,
    length: i64,
    hydrate_flags: u32,
    overlapped: *mut OVERLAPPED,
) -> HRESULT;

type FnRtlGetVersion = unsafe extern "system" fn(*mut OSVERSIONINFOW) -> i32;

/// Queries the real Windows OS `(major, minor, build)` via `ntdll!RtlGetVersion`.
pub fn query_windows_version() -> CfResult<(u32, u32, u32)> {
    let ntdll_wide = str_to_wide_null("ntdll.dll");
    let module = unsafe { GetModuleHandleW(PCWSTR(ntdll_wide.as_ptr())) }
        .map_err(|e| CfError::from_windows_error("GetModuleHandleW(ntdll.dll)", e))?;
    let proc_addr = unsafe { GetProcAddress(module, windows::core::s!("RtlGetVersion")) }
        .ok_or(CfError::MissingSymbol("RtlGetVersion"))?;
    let rtl_get_version: FnRtlGetVersion = unsafe { std::mem::transmute(proc_addr) };

    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    let status = unsafe { rtl_get_version(&mut info) };
    if status != 0 {
        return Err(CfError::HResult {
            op: "RtlGetVersion",
            hr: status,
            message: format!("NTSTATUS {status:#010x}"),
        });
    }
    Ok((info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber))
}

/// Checks whether the current OS meets Windows 10 1709 (build 16299) or newer (`04` §1.2).
pub fn ensure_min_windows_version() -> CfResult<(u32, u32, u32)> {
    let (major, minor, build) = query_windows_version()?;
    if major > MIN_WINDOWS_MAJOR || (major == MIN_WINDOWS_MAJOR && build >= MIN_WINDOWS_BUILD) {
        Ok((major, minor, build))
    } else {
        Err(CfError::UnsupportedWindowsVersion {
            major,
            minor,
            build,
        })
    }
}

/// Dynamically resolved `cldapi.dll` function table (`04` §1.1).
///
/// Frees the loaded `HMODULE` on `Drop`. Share via [`Arc<CldApi>`] or [`CldApi::global`].
pub struct CldApi {
    module: HMODULE,
    cf_connect_sync_root: FnCfConnectSyncRoot,
    cf_disconnect_sync_root: FnCfDisconnectSyncRoot,
    cf_unregister_sync_root: FnCfUnregisterSyncRoot,
    cf_execute: FnCfExecute,
    cf_get_transfer_key: FnCfGetTransferKey,
    cf_release_transfer_key: FnCfReleaseTransferKey,
    cf_get_placeholder_info: FnCfGetPlaceholderInfo,
    cf_create_placeholders: FnCfCreatePlaceholders,
    cf_convert_to_placeholder: FnCfConvertToPlaceholder,
    cf_open_file_with_oplock: FnCfOpenFileWithOplock,
    cf_close_handle: FnCfCloseHandle,
    cf_get_placeholder_state_from_attribute_tag: FnCfGetPlaceholderStateFromAttributeTag,
    cf_update_placeholder: FnCfUpdatePlaceholder,
    cf_revert_placeholder: FnCfRevertPlaceholder,
    cf_set_in_sync_state: FnCfSetInSyncState,
    cf_set_pin_state: FnCfSetPinState,
    cf_update_sync_provider_status: FnCfUpdateSyncProviderStatus,
    cf_hydrate_placeholder: FnCfHydratePlaceholder,
}

// Function pointers and HMODULE are process-global and thread-safe to share across threads.
unsafe impl Send for CldApi {}
unsafe impl Sync for CldApi {}

impl Drop for CldApi {
    fn drop(&mut self) {
        if !self.module.is_invalid() {
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

unsafe fn resolve_symbol<T>(module: HMODULE, name_cstr: &'static [u8], symbol_name: &'static str) -> CfResult<T> {
    debug_assert!(name_cstr.ends_with(b"\0"));
    let proc_addr = GetProcAddress(module, PCSTR(name_cstr.as_ptr()))
        .ok_or(CfError::MissingSymbol(symbol_name))?;
    Ok(std::mem::transmute_copy(&proc_addr))
}

static GLOBAL_CLDAPI: OnceLock<Arc<CldApi>> = OnceLock::new();

impl CldApi {
    /// Returns a process-wide cached `Arc<CldApi>` instance.
    pub fn global() -> CfResult<Arc<Self>> {
        if let Some(existing) = GLOBAL_CLDAPI.get() {
            return Ok(Arc::clone(existing));
        }
        let loaded = Arc::new(Self::load()?);
        let _ = GLOBAL_CLDAPI.set(Arc::clone(&loaded));
        Ok(GLOBAL_CLDAPI
            .get()
            .map(Arc::clone)
            .unwrap_or(loaded))
    }

    /// Dynamically loads `cldapi.dll` and resolves all 17 CFAPI exports.
    pub fn load() -> CfResult<Self> {
        let dll = str_to_wide_null("cldapi.dll");
        let module = unsafe { LoadLibraryW(PCWSTR(dll.as_ptr())) }
            .map_err(|e| CfError::CldApiLoadFailed(e.to_string()))?;

        let result = unsafe { Self::resolve_from_module(module) };
        if result.is_err() && !module.is_invalid() {
            unsafe {
                let _ = FreeLibrary(module);
            }
        }
        result
    }

    unsafe fn resolve_from_module(module: HMODULE) -> CfResult<Self> {
        Ok(Self {
            module,
            cf_connect_sync_root: resolve_symbol(module, b"CfConnectSyncRoot\0", "CfConnectSyncRoot")?,
            cf_disconnect_sync_root: resolve_symbol(module, b"CfDisconnectSyncRoot\0", "CfDisconnectSyncRoot")?,
            cf_unregister_sync_root: resolve_symbol(module, b"CfUnregisterSyncRoot\0", "CfUnregisterSyncRoot")?,
            cf_execute: resolve_symbol(module, b"CfExecute\0", "CfExecute")?,
            cf_get_transfer_key: resolve_symbol(module, b"CfGetTransferKey\0", "CfGetTransferKey")?,
            cf_release_transfer_key: resolve_symbol(module, b"CfReleaseTransferKey\0", "CfReleaseTransferKey")?,
            cf_get_placeholder_info: resolve_symbol(module, b"CfGetPlaceholderInfo\0", "CfGetPlaceholderInfo")?,
            cf_create_placeholders: resolve_symbol(module, b"CfCreatePlaceholders\0", "CfCreatePlaceholders")?,
            cf_convert_to_placeholder: resolve_symbol(module, b"CfConvertToPlaceholder\0", "CfConvertToPlaceholder")?,
            cf_open_file_with_oplock: resolve_symbol(module, b"CfOpenFileWithOplock\0", "CfOpenFileWithOplock")?,
            cf_close_handle: resolve_symbol(module, b"CfCloseHandle\0", "CfCloseHandle")?,
            cf_get_placeholder_state_from_attribute_tag: resolve_symbol(
                module,
                b"CfGetPlaceholderStateFromAttributeTag\0",
                "CfGetPlaceholderStateFromAttributeTag",
            )?,
            cf_update_placeholder: resolve_symbol(module, b"CfUpdatePlaceholder\0", "CfUpdatePlaceholder")?,
            cf_revert_placeholder: resolve_symbol(module, b"CfRevertPlaceholder\0", "CfRevertPlaceholder")?,
            cf_set_in_sync_state: resolve_symbol(module, b"CfSetInSyncState\0", "CfSetInSyncState")?,
            cf_set_pin_state: resolve_symbol(module, b"CfSetPinState\0", "CfSetPinState")?,
            cf_update_sync_provider_status: resolve_symbol(
                module,
                b"CfUpdateSyncProviderStatus\0",
                "CfUpdateSyncProviderStatus",
            )?,
            cf_hydrate_placeholder: resolve_symbol(
                module,
                b"CfHydratePlaceholder\0",
                "CfHydratePlaceholder",
            )?,
        })
    }

    /// Returns the list of all 17 dynamically resolved symbol names.
    pub const fn resolved_symbol_names(&self) -> &'static [&'static str; 17] {
        &CLDAPI_EXPORT_NAMES
    }

    /// Calls `CfConnectSyncRoot` and wraps the key in an RAII [`CfConnectionKey`].
    ///
    /// # Safety
    /// `callback_table` must point to a valid `CF_CALLBACK_REGISTRATION` array terminated by
    /// `CF_CALLBACK_REGISTRATION_END`, and all registered callbacks/context must remain valid
    /// until the returned [`CfConnectionKey`] is disconnected/dropped.
    pub unsafe fn connect_sync_root(
        self: &Arc<Self>,
        sync_root_path: &Path,
        callback_table: *const CF_CALLBACK_REGISTRATION,
        callback_context: *const c_void,
        connect_flags: CF_CONNECT_FLAGS,
    ) -> CfResult<CfConnectionKey> {
        let wide = str_to_wide_null(&sync_root_path.to_string_lossy());
        let mut key = CF_CONNECTION_KEY::default();
        let hr = (self.cf_connect_sync_root)(
            PCWSTR(wide.as_ptr()),
            callback_table,
            callback_context,
            connect_flags,
            &mut key,
        );
        if hr.is_err() {
            return Err(CfError::from_hresult("CfConnectSyncRoot", hr));
        }
        Ok(CfConnectionKey {
            cldapi: Arc::clone(self),
            key,
            disconnected: false,
        })
    }

    /// Calls `CfDisconnectSyncRoot`.
    pub fn disconnect_sync_root(&self, key: CF_CONNECTION_KEY) -> CfResult<()> {
        let hr = unsafe { (self.cf_disconnect_sync_root)(key) };
        if hr.is_err() {
            return Err(CfError::from_hresult("CfDisconnectSyncRoot", hr));
        }
        Ok(())
    }

    /// Calls `CfUnregisterSyncRoot`.
    pub fn unregister_sync_root(&self, sync_root_path: &Path) -> CfResult<()> {
        let wide = str_to_wide_null(&sync_root_path.to_string_lossy());
        let hr = unsafe { (self.cf_unregister_sync_root)(PCWSTR(wide.as_ptr())) };
        if hr.is_err() {
            return Err(CfError::from_hresult("CfUnregisterSyncRoot", hr));
        }
        Ok(())
    }

    /// Calls `CfExecute`.
    ///
    /// # Safety
    /// `op_info` and `op_params` must satisfy Windows Cloud Filter API invariants.
    pub unsafe fn execute(
        &self,
        op_info: &CF_OPERATION_INFO,
        op_params: &mut CF_OPERATION_PARAMETERS,
    ) -> Result<(), HRESULT> {
        let hr = (self.cf_execute)(op_info as *const _, op_params as *mut _);
        if hr.is_err() {
            Err(hr)
        } else {
            Ok(())
        }
    }

    /// Calls `CfGetTransferKey` on an owned [`Win32Handle`], returning an RAII [`CfTransferKey`].
    pub fn get_transfer_key(self: &Arc<Self>, file_handle: Arc<Win32Handle>) -> CfResult<CfTransferKey> {
        let mut transfer_key = 0i64;
        let hr = unsafe { (self.cf_get_transfer_key)(file_handle.raw(), &mut transfer_key) };
        if hr.is_err() {
            return Err(CfError::from_hresult("CfGetTransferKey", hr));
        }
        Ok(CfTransferKey {
            cldapi: Arc::clone(self),
            file_handle,
            key: transfer_key,
            released: false,
        })
    }

    /// Calls `CfReleaseTransferKey`.
    pub fn release_transfer_key(&self, file_handle: HANDLE, transfer_key: i64) {
        unsafe {
            (self.cf_release_transfer_key)(file_handle, &transfer_key);
        }
    }

    /// Calls `CfGetPlaceholderInfo` (`CF_PLACEHOLDER_INFO_STANDARD`) and returns [`CfPlaceholderInfo`].
    pub fn get_placeholder_info(&self, file_handle: HANDLE) -> CfResult<CfPlaceholderInfo> {
        const MAX_PLACEHOLDER_INFO_BYTES: usize = 64 * 1024;
        let mut buf_len = 512usize;
        loop {
            let word_count = buf_len.div_ceil(std::mem::size_of::<u64>());
            let mut aligned_buf = vec![0u64; word_count];
            let mut returned = 0u32;
            let hr = unsafe {
                (self.cf_get_placeholder_info)(
                    file_handle,
                    windows::Win32::Storage::CloudFilters::CF_PLACEHOLDER_INFO_STANDARD,
                    aligned_buf.as_mut_ptr().cast(),
                    buf_len as u32,
                    &mut returned,
                )
            };
            // ERROR_MORE_DATA (0x800700ea) or STATUS_BUFFER_TOO_SMALL (0x8007007a)
            if hr.0 == 0x8007_00ea_u32 as i32 || hr.0 == 0x8007_007a_u32 as i32 {
                if buf_len >= MAX_PLACEHOLDER_INFO_BYTES {
                    return Err(CfError::from_hresult("CfGetPlaceholderInfo", hr));
                }
                let next_len = (returned as usize)
                    .max(buf_len * 2)
                    .min(MAX_PLACEHOLDER_INFO_BYTES);
                if next_len <= buf_len {
                    return Err(CfError::from_hresult("CfGetPlaceholderInfo", hr));
                }
                buf_len = next_len;
                continue;
            }
            if hr.is_err() {
                return Err(CfError::from_hresult("CfGetPlaceholderInfo", hr));
            }
            let returned_len = returned as usize;
            if returned_len > buf_len {
                return Err(CfError::InvalidArgument(format!(
                    "CfGetPlaceholderInfo returned length {returned_len} exceeds buffer length {buf_len}"
                )));
            }
            let byte_slice = unsafe {
                std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), returned_len)
            };
            return CfPlaceholderInfo::from_raw_buffer(byte_slice);
        }
    }

    /// Calls `CfCreatePlaceholders`.
    ///
    /// # Safety
    /// Each `CF_PLACEHOLDER_CREATE_INFO` element must point to valid `RelativeFileName` and `FileIdentity` buffers.
    pub unsafe fn create_placeholders(
        &self,
        base_dir: &Path,
        entries: &mut [CF_PLACEHOLDER_CREATE_INFO],
        flags: CF_CREATE_FLAGS,
    ) -> CfResult<u32> {
        let wide = str_to_wide_null(&base_dir.to_string_lossy());
        let mut processed = 0u32;
        let hr = (self.cf_create_placeholders)(
            PCWSTR(wide.as_ptr()),
            entries.as_mut_ptr(),
            entries.len() as u32,
            flags,
            &mut processed,
        );
        if hr.is_err() {
            return Err(CfError::from_hresult("CfCreatePlaceholders", hr));
        }
        Ok(processed)
    }

    /// Calls `CfConvertToPlaceholder`.
    pub fn convert_to_placeholder(
        &self,
        file_handle: HANDLE,
        file_identity: Option<&[u8]>,
        flags: CF_CONVERT_FLAGS,
    ) -> CfResult<i64> {
        let (ptr, len) = match file_identity {
            Some(bytes) if !bytes.is_empty() => (bytes.as_ptr().cast(), bytes.len() as u32),
            _ => (std::ptr::null(), 0),
        };
        let mut usn = 0i64;
        let hr = unsafe {
            (self.cf_convert_to_placeholder)(
                file_handle,
                ptr,
                len,
                flags,
                &mut usn,
                std::ptr::null_mut(),
            )
        };
        if hr.is_err() {
            return Err(CfError::from_hresult("CfConvertToPlaceholder", hr));
        }
        Ok(usn)
    }

    /// Calls `CfOpenFileWithOplock` and wraps the protected handle in [`CfOplockHandle`].
    pub fn open_file_with_oplock(
        self: &Arc<Self>,
        file_path: &Path,
        flags: CF_OPEN_FILE_FLAGS,
    ) -> CfResult<CfOplockHandle> {
        let wide = str_to_wide_null(&file_path.to_string_lossy());
        let mut handle = HANDLE::default();
        let hr = unsafe { (self.cf_open_file_with_oplock)(PCWSTR(wide.as_ptr()), flags, &mut handle) };
        if hr.is_err() {
            return Err(CfError::from_hresult("CfOpenFileWithOplock", hr));
        }
        Ok(CfOplockHandle {
            cldapi: Arc::clone(self),
            handle,
        })
    }

    /// Calls `CfCloseHandle`.
    pub fn close_handle(&self, handle: HANDLE) {
        unsafe {
            (self.cf_close_handle)(handle);
        }
    }

    /// Calls `CfGetPlaceholderStateFromAttributeTag`.
    pub fn get_placeholder_state_from_attribute_tag(
        &self,
        file_attributes: u32,
        reparse_tag: u32,
    ) -> CF_PLACEHOLDER_STATE {
        unsafe { (self.cf_get_placeholder_state_from_attribute_tag)(file_attributes, reparse_tag) }
    }

    /// Calls `CfUpdatePlaceholder`.
    pub fn update_placeholder(
        &self,
        file_handle: HANDLE,
        fs_metadata: Option<&CF_FS_METADATA>,
        file_identity: Option<&[u8]>,
        dehydrate_ranges: Option<&[CF_FILE_RANGE]>,
        flags: CF_UPDATE_FLAGS,
    ) -> CfResult<i64> {
        let fs_ptr = fs_metadata.map_or(std::ptr::null(), |m| m as *const _);
        let (id_ptr, id_len) = match file_identity {
            Some(bytes) if !bytes.is_empty() => (bytes.as_ptr().cast(), bytes.len() as u32),
            _ => (std::ptr::null(), 0),
        };
        let (range_ptr, range_count) = match dehydrate_ranges {
            Some(ranges) if !ranges.is_empty() => (ranges.as_ptr(), ranges.len() as u32),
            _ => (std::ptr::null(), 0),
        };
        let mut usn = 0i64;
        let hr = unsafe {
            (self.cf_update_placeholder)(
                file_handle,
                fs_ptr,
                id_ptr,
                id_len,
                range_ptr,
                range_count,
                flags,
                &mut usn,
                std::ptr::null_mut(),
            )
        };
        if hr.is_err() {
            return Err(CfError::from_hresult("CfUpdatePlaceholder", hr));
        }
        Ok(usn)
    }

    /// Calls `CfRevertPlaceholder`.
    pub fn revert_placeholder(&self, file_handle: HANDLE, flags: CF_REVERT_FLAGS) -> CfResult<()> {
        let hr = unsafe { (self.cf_revert_placeholder)(file_handle, flags, std::ptr::null_mut()) };
        if hr.is_err() {
            return Err(CfError::from_hresult("CfRevertPlaceholder", hr));
        }
        Ok(())
    }

    /// Calls `CfSetInSyncState`.
    pub fn set_in_sync_state(
        &self,
        file_handle: HANDLE,
        in_sync_state: CF_IN_SYNC_STATE,
        flags: CF_SET_IN_SYNC_FLAGS,
    ) -> CfResult<i64> {
        let mut usn = 0i64;
        let hr = unsafe { (self.cf_set_in_sync_state)(file_handle, in_sync_state, flags, &mut usn) };
        if hr.is_err() {
            return Err(CfError::from_hresult("CfSetInSyncState", hr));
        }
        Ok(usn)
    }

    /// Calls `CfSetPinState`.
    pub fn set_pin_state(
        &self,
        file_handle: HANDLE,
        pin_state: CF_PIN_STATE,
        flags: CF_SET_PIN_FLAGS,
    ) -> CfResult<()> {
        let hr = unsafe { (self.cf_set_pin_state)(file_handle, pin_state, flags, std::ptr::null_mut()) };
        if hr.is_err() {
            return Err(CfError::from_hresult("CfSetPinState", hr));
        }
        Ok(())
    }

    /// Calls `CfUpdateSyncProviderStatus`.
    pub fn update_sync_provider_status(
        &self,
        connection_key: CF_CONNECTION_KEY,
        status: CF_SYNC_PROVIDER_STATUS,
    ) -> CfResult<()> {
        let hr = unsafe { (self.cf_update_sync_provider_status)(connection_key, status) };
        if hr.is_err() {
            return Err(CfError::from_hresult("CfUpdateSyncProviderStatus", hr));
        }
        Ok(())
    }

    /// Hydrates a placeholder range via `CfHydratePlaceholder` (`length = -1` hydrates to EOF).
    pub fn hydrate_placeholder(
        &self,
        file_handle: HANDLE,
        starting_offset: i64,
        length: i64,
    ) -> CfResult<()> {
        let hr = unsafe {
            (self.cf_hydrate_placeholder)(
                file_handle,
                starting_offset,
                length,
                0,
                std::ptr::null_mut(),
            )
        };
        if hr.is_err() {
            return Err(CfError::from_hresult("CfHydratePlaceholder", hr));
        }
        Ok(())
    }
}

/// Owned Win32 `HANDLE` that closes via `CloseHandle` on `Drop`.
#[derive(Debug)]
pub struct Win32Handle(HANDLE);

unsafe impl Send for Win32Handle {}
unsafe impl Sync for Win32Handle {}

impl Win32Handle {
    /// Wraps a raw Win32 `HANDLE`. Returns `None` if null or `INVALID_HANDLE_VALUE`.
    pub fn from_raw(handle: HANDLE) -> Option<Self> {
        if handle.is_invalid() || handle.0.is_null() {
            None
        } else {
            Some(Self(handle))
        }
    }

    /// Returns the underlying raw `HANDLE`.
    pub const fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Win32Handle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// RAII wrapper for `CF_CONNECTION_KEY` that calls `CfDisconnectSyncRoot` on `Drop`.
pub struct CfConnectionKey {
    cldapi: Arc<CldApi>,
    key: CF_CONNECTION_KEY,
    disconnected: bool,
}

unsafe impl Send for CfConnectionKey {}
unsafe impl Sync for CfConnectionKey {}

impl CfConnectionKey {
    /// Returns the raw `CF_CONNECTION_KEY`.
    pub const fn raw(&self) -> CF_CONNECTION_KEY {
        self.key
    }

    /// Returns the numeric internal connection key integer.
    pub const fn raw_i64(&self) -> i64 {
        self.key.0
    }

    /// Explicitly disconnects the sync root connection before drop.
    pub fn disconnect(mut self) -> CfResult<()> {
        self.disconnected = true;
        self.cldapi.disconnect_sync_root(self.key)
    }
}

impl Drop for CfConnectionKey {
    fn drop(&mut self) {
        if !self.disconnected && !self.key.is_invalid() {
            let _ = self.cldapi.disconnect_sync_root(self.key);
            self.disconnected = true;
        }
    }
}

/// RAII wrapper for a CFAPI `CF_TRANSFER_KEY` obtained via `CfGetTransferKey`.
pub struct CfTransferKey {
    cldapi: Arc<CldApi>,
    file_handle: Arc<Win32Handle>,
    key: i64,
    released: bool,
}

unsafe impl Send for CfTransferKey {}
unsafe impl Sync for CfTransferKey {}

impl CfTransferKey {
    /// Returns the raw transfer key integer (`i64`).
    pub const fn raw(&self) -> i64 {
        self.key
    }

    /// Explicitly releases the transfer key.
    pub fn release(mut self) {
        if !self.released {
            self.cldapi
                .release_transfer_key(self.file_handle.raw(), self.key);
            self.released = true;
        }
    }
}

impl Drop for CfTransferKey {
    fn drop(&mut self) {
        if !self.released {
            self.cldapi
                .release_transfer_key(self.file_handle.raw(), self.key);
            self.released = true;
        }
    }
}

/// RAII wrapper for a protected handle opened with `CfOpenFileWithOplock`.
pub struct CfOplockHandle {
    cldapi: Arc<CldApi>,
    handle: HANDLE,
}

unsafe impl Send for CfOplockHandle {}
unsafe impl Sync for CfOplockHandle {}

impl CfOplockHandle {
    /// Returns the underlying protected `HANDLE`.
    pub const fn raw(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for CfOplockHandle {
    fn drop(&mut self) {
        if !self.handle.is_invalid() && !self.handle.0.is_null() {
            self.cldapi.close_handle(self.handle);
        }
    }
}

/// Safe Rust representation of `CF_PLACEHOLDER_STANDARD_INFO` (`04` §4.4 & §4.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfPlaceholderInfo {
    /// Bytes currently materialized on disk.
    pub on_disk_data_size: i64,
    /// Bytes validated with the filter.
    pub validated_data_size: i64,
    /// Modified local bytes not yet synced.
    pub modified_data_size: i64,
    /// Property store size.
    pub properties_size: i64,
    /// Current `CF_PIN_STATE`.
    pub pin_state: CfPinState,
    /// Current `CF_IN_SYNC_STATE`.
    pub in_sync_state: CfInSyncState,
    /// NTFS FileId.
    pub file_id: i64,
    /// Sync root FileId.
    pub sync_root_file_id: i64,
    /// Raw `FileIdentity` buffer bytes.
    pub file_identity: Vec<u8>,
}

impl CfPlaceholderInfo {
    /// Parses a raw buffer returned by `CfGetPlaceholderInfo(CF_PLACEHOLDER_INFO_STANDARD)`.
    pub fn from_raw_buffer(buf: &[u8]) -> CfResult<Self> {
        let header_size = std::mem::offset_of!(CF_PLACEHOLDER_STANDARD_INFO, FileIdentity);
        if buf.len() < header_size {
            return Err(CfError::InvalidArgument(format!(
                "CF_PLACEHOLDER_STANDARD_INFO buffer too short: {} < {}",
                buf.len(),
                header_size
            )));
        }

        let mut raw_header = [0u8; std::mem::size_of::<CF_PLACEHOLDER_STANDARD_INFO>()];
        let copy_header_len = buf.len().min(raw_header.len());
        raw_header[..copy_header_len].copy_from_slice(&buf[..copy_header_len]);
        let info = unsafe {
            std::ptr::read_unaligned(raw_header.as_ptr().cast::<CF_PLACEHOLDER_STANDARD_INFO>())
        };
        let id_len = info.FileIdentityLength as usize;
        let available = buf.len().saturating_sub(header_size);
        let copy_len = id_len.min(available);
        let file_identity = buf[header_size..header_size + copy_len].to_vec();

        let pin_state = CfPinState::try_from(info.PinState.0)?;
        let in_sync_state = if info.InSyncState.0 == 1 {
            CfInSyncState::InSync
        } else {
            CfInSyncState::NotInSync
        };

        Ok(Self {
            on_disk_data_size: info.OnDiskDataSize,
            validated_data_size: info.ValidatedDataSize,
            modified_data_size: info.ModifiedDataSize,
            properties_size: info.PropertiesSize,
            pin_state,
            in_sync_state,
            file_id: info.FileId,
            sync_root_file_id: info.SyncRootFileId,
            file_identity,
        })
    }

    /// Parses [`PlaceholderIdentity`] from `self.file_identity` (`{"task_id":u64,"node_id":uuid}` or legacy tuple).
    pub fn parse_identity(&self) -> CfResult<PlaceholderIdentity> {
        if self.file_identity.is_empty() {
            return Err(CfError::InvalidArgument(
                "placeholder FileIdentity is empty".to_string(),
            ));
        }
        Ok(PlaceholderIdentity::from_json_bytes(&self.file_identity)?)
    }

    /// Returns `true` if the placeholder is fully hydrated on disk (non-zero validated/on-disk or zero-byte file).
    pub const fn is_hydrated(&self) -> bool {
        self.on_disk_data_size > 0 && self.validated_data_size >= self.on_disk_data_size
    }
}
