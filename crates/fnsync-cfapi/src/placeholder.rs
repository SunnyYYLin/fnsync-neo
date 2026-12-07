//! CFAPI placeholder creation, inspection, dehydration, and Pin/In-Sync state machine (`04` §4).

use std::path::Path;

use fnsync_proto::{CfInSyncState, CfPinAction, CfPinState, PlaceholderIdentity};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{FILETIME, HANDLE, MAX_PATH};
use windows::Win32::Storage::CloudFilters::{
    CF_CONVERT_FLAGS, CF_CONVERT_FLAG_MARK_IN_SYNC, CF_CONVERT_FLAG_NONE, CF_CREATE_FLAG_NONE,
    CF_FS_METADATA, CF_IN_SYNC_STATE, CF_PIN_STATE, CF_PLACEHOLDER_CREATE_FLAGS,
    CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC, CF_PLACEHOLDER_CREATE_FLAG_NONE,
    CF_PLACEHOLDER_CREATE_FLAG_SUPERSEDE, CF_PLACEHOLDER_CREATE_INFO,
    CF_PLACEHOLDER_STATE_PLACEHOLDER, CF_REVERT_FLAG_NONE, CF_SET_IN_SYNC_FLAG_NONE,
    CF_SET_PIN_FLAG_NONE, CF_SET_PIN_FLAG_RECURSE, CF_UPDATE_FLAGS,
    CF_UPDATE_FLAG_ALLOW_PARTIAL, CF_UPDATE_FLAG_DEHYDRATE, CF_UPDATE_FLAG_MARK_IN_SYNC,
    CF_UPDATE_FLAG_VERIFY_IN_SYNC,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FindClose, FindFirstFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_BASIC_INFO, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_WRITE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, WIN32_FIND_DATAW,
};
use windows::Win32::Storage::FileSystem::WRITE_DAC;

use crate::cldapi::{CfPlaceholderInfo, CldApi, Win32Handle};
use crate::error::{CfError, CfResult};
use crate::shell_notify::{notify_update_item, str_to_wide_null};

/// `CfUpdatePlaceholder` flags for refreshing modified in-sync state (`04` §4.4):
/// `CF_UPDATE_FLAG_MARK_IN_SYNC (0x02) | CF_UPDATE_FLAG_ALLOW_PARTIAL (0x100)`.
pub const UPDATE_FLAGS_MARK_IN_SYNC_PARTIAL: i32 =
    CF_UPDATE_FLAG_MARK_IN_SYNC.0 | CF_UPDATE_FLAG_ALLOW_PARTIAL.0;

/// `CfUpdatePlaceholder` flags for dehydration (`04` §4.4):
/// `CF_UPDATE_FLAG_VERIFY_IN_SYNC (0x01) | CF_UPDATE_FLAG_DEHYDRATE (0x04) | CF_UPDATE_FLAG_ALLOW_PARTIAL (0x100)`.
pub const UPDATE_FLAGS_DEHYDRATE: i32 =
    CF_UPDATE_FLAG_VERIFY_IN_SYNC.0 | CF_UPDATE_FLAG_DEHYDRATE.0 | CF_UPDATE_FLAG_ALLOW_PARTIAL.0;

/// Access mask used by `menu_cfapi_action` (`04` §4.5: `0x120116`).
const MENU_ACTION_ACCESS: u32 = 0x0012_0116;

/// Input specification for creating a file or directory placeholder via [`create_placeholders`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaceholderCreateSpec {
    /// Name or relative path under `base_dir`.
    pub relative_name: String,
    /// `true` for a directory placeholder, `false` for a file placeholder.
    pub is_directory: bool,
    /// Logical file size in bytes (`0` for directories).
    pub file_size: u64,
    /// Creation timestamp (Windows 100-ns FILETIME ticks).
    pub creation_time: i64,
    /// Last-write timestamp (Windows 100-ns FILETIME ticks).
    pub last_write_time: i64,
    /// Last-access timestamp (Windows 100-ns FILETIME ticks).
    pub last_access_time: i64,
    /// Change timestamp (Windows 100-ns FILETIME ticks).
    pub change_time: i64,
    /// Win32 file attribute flags (`0` uses `FILE_ATTRIBUTE_DIRECTORY` / `FILE_ATTRIBUTE_NORMAL`).
    pub file_attributes: u32,
    /// Placeholder identity serialized to UTF-8 JSON (`{"task_id":..,"node_id":..}`).
    pub identity: PlaceholderIdentity,
    /// Sets `CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC`.
    pub mark_in_sync: bool,
    /// Sets `CF_PLACEHOLDER_CREATE_FLAG_OVERWRITE`.
    pub overwrite: bool,
}

impl PlaceholderCreateSpec {
    /// Builds a basic file placeholder spec.
    pub fn file(
        relative_name: impl Into<String>,
        file_size: u64,
        identity: PlaceholderIdentity,
    ) -> Self {
        Self {
            relative_name: relative_name.into(),
            is_directory: false,
            file_size,
            creation_time: 0,
            last_write_time: 0,
            last_access_time: 0,
            change_time: 0,
            file_attributes: FILE_ATTRIBUTE_NORMAL.0,
            identity,
            mark_in_sync: true,
            overwrite: false,
        }
    }

    /// Builds a basic directory placeholder spec.
    pub fn directory(relative_name: impl Into<String>, identity: PlaceholderIdentity) -> Self {
        Self {
            relative_name: relative_name.into(),
            is_directory: true,
            file_size: 0,
            creation_time: 0,
            last_write_time: 0,
            last_access_time: 0,
            change_time: 0,
            file_attributes: FILE_ATTRIBUTE_DIRECTORY.0,
            identity,
            mark_in_sync: true,
            overwrite: false,
        }
    }

    fn to_cf_fs_metadata(&self) -> CF_FS_METADATA {
        let attrs = if self.file_attributes != 0 {
            self.file_attributes
        } else if self.is_directory {
            FILE_ATTRIBUTE_DIRECTORY.0
        } else {
            FILE_ATTRIBUTE_NORMAL.0
        };
        CF_FS_METADATA {
            BasicInfo: FILE_BASIC_INFO {
                CreationTime: self.creation_time,
                LastAccessTime: self.last_access_time,
                LastWriteTime: self.last_write_time,
                ChangeTime: self.change_time,
                FileAttributes: attrs,
            },
            FileSize: if self.is_directory {
                0
            } else {
                self.file_size as i64
            },
        }
    }
}

/// Converts a Windows [`FILETIME`] into a signed 64-bit integer timestamp.
pub const fn filetime_to_i64(ft: FILETIME) -> i64 {
    ((ft.dwHighDateTime as i64) << 32) | (ft.dwLowDateTime as i64)
}

fn open_path_handle(path: &Path, desired_access: u32) -> CfResult<Win32Handle> {
    let wide = str_to_wide_null(&path.to_string_lossy());
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            desired_access,
            share,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(FILE_FLAG_BACKUP_SEMANTICS.0),
            HANDLE::default(),
        )
    }
    .map_err(|e| CfError::from_windows_error("CreateFileW", e))?;

    Win32Handle::from_raw(handle).ok_or_else(|| CfError::last_os_error("CreateFileW"))
}

fn open_write_dac_with_fallback(path: &Path, fallback_access: u32) -> CfResult<Win32Handle> {
    open_path_handle(path, WRITE_DAC.0).or_else(|_| open_path_handle(path, fallback_access))
}

/// Creates one or more placeholders under `base_dir` via `CfCreatePlaceholders`.
pub fn create_placeholders(
    cldapi: &CldApi,
    base_dir: &Path,
    specs: &[PlaceholderCreateSpec],
) -> CfResult<u32> {
    if specs.is_empty() {
        return Ok(0);
    }

    let mut wide_names = Vec::with_capacity(specs.len());
    let mut id_bytes = Vec::with_capacity(specs.len());
    let mut entries = Vec::with_capacity(specs.len());

    for spec in specs {
        wide_names.push(str_to_wide_null(&spec.relative_name));
        id_bytes.push(spec.identity.to_json_bytes()?);
    }

    for (i, spec) in specs.iter().enumerate() {
        let mut flags = CF_PLACEHOLDER_CREATE_FLAG_NONE;
        if spec.mark_in_sync {
            flags |= CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;
        }
        if spec.overwrite {
            flags |= CF_PLACEHOLDER_CREATE_FLAG_SUPERSEDE;
        }
        if spec.is_directory {
            // CF_PLACEHOLDER_CREATE_FLAG_DISABLE_ON_DEMAND_POPULATION (0x01) is not forced when
            // PopulationPolicy::Full is active, unless explicitly desired; keep standard flags.
            flags |= CF_PLACEHOLDER_CREATE_FLAGS(0);
        }
        entries.push(CF_PLACEHOLDER_CREATE_INFO {
            RelativeFileName: PCWSTR(wide_names[i].as_ptr()),
            FsMetadata: spec.to_cf_fs_metadata(),
            FileIdentity: id_bytes[i].as_ptr().cast(),
            FileIdentityLength: id_bytes[i].len() as u32,
            Flags: flags,
            Result: windows_core::HRESULT(0),
            CreateUsn: 0,
        });
    }

    unsafe { cldapi.create_placeholders(base_dir, &mut entries, CF_CREATE_FLAG_NONE) }
}

/// Queries `CF_PLACEHOLDER_STANDARD_INFO` for `path`.
pub fn get_placeholder_info(cldapi: &CldApi, path: &Path) -> CfResult<CfPlaceholderInfo> {
    let handle = open_path_handle(path, 0)?;
    cldapi.get_placeholder_info(handle.raw())
}

/// Reads and parses [`PlaceholderIdentity`] from an existing placeholder at `path`.
pub fn read_placeholder_identity(cldapi: &CldApi, path: &Path) -> CfResult<PlaceholderIdentity> {
    get_placeholder_info(cldapi, path)?.parse_identity()
}

/// Checks whether `path` is a CFAPI placeholder via `CfGetPlaceholderStateFromAttributeTag`.
pub fn is_placeholder(cldapi: &CldApi, path: &Path) -> CfResult<bool> {
    let wide = str_to_wide_null(&path.to_string_lossy());
    if wide.len() > MAX_PATH as usize && !path.to_string_lossy().starts_with(r"\\?\") {
        // Still allow FindFirstFileW; Windows handles extended paths if prefixed.
    }
    let mut find_data = WIN32_FIND_DATAW::default();
    let find_handle = unsafe { FindFirstFileW(PCWSTR(wide.as_ptr()), &mut find_data) }
        .map_err(|e| CfError::from_windows_error("FindFirstFileW", e))?;
    unsafe {
        let _ = FindClose(find_handle);
    }
    let state = cldapi.get_placeholder_state_from_attribute_tag(
        find_data.dwFileAttributes,
        find_data.dwReserved0,
    );
    if (state.0 & CF_PLACEHOLDER_STATE_PLACEHOLDER.0) != 0 {
        return Ok(true);
    }
    // cldflt.sys strips reparse/offline/sparse attributes from FindFirstFileW for processes
    // without PHCM_EXPOSE_PLACEHOLDERS; verify via CfGetPlaceholderInfo on a 0-access handle.
    Ok(get_placeholder_info(cldapi, path).is_ok())
}

/// Converts an existing normal file or directory into a CFAPI placeholder.
pub fn convert_to_placeholder(
    cldapi: &CldApi,
    path: &Path,
    identity: &PlaceholderIdentity,
    mark_in_sync: bool,
) -> CfResult<i64> {
    let handle = open_write_dac_with_fallback(path, FILE_GENERIC_WRITE.0)?;
    let id_bytes = identity.to_json_bytes()?;
    let flags: CF_CONVERT_FLAGS = if mark_in_sync {
        CF_CONVERT_FLAG_MARK_IN_SYNC
    } else {
        CF_CONVERT_FLAG_NONE
    };
    cldapi.convert_to_placeholder(handle.raw(), Some(&id_bytes), flags)
}

/// Marks a placeholder In-Sync (`CF_IN_SYNC_STATE_IN_SYNC`) and notifies Explorer (`04` §4.6).
pub fn mark_placeholder_in_sync(cldapi: &CldApi, path: &Path) -> CfResult<()> {
    {
        let handle = open_write_dac_with_fallback(path, FILE_GENERIC_WRITE.0)?;
        cldapi.set_in_sync_state(
            handle.raw(),
            CF_IN_SYNC_STATE(CfInSyncState::InSync as i32),
            CF_SET_IN_SYNC_FLAG_NONE,
        )?;
    }
    notify_update_item(path);
    Ok(())
}

/// Sets `CF_PIN_STATE` using the exact `menu_cfapi_action` mapping table (`04` §4.5).
pub fn menu_cfapi_action(cldapi: &CldApi, path: &Path, action: CfPinAction) -> CfResult<()> {
    let is_dir = path.is_dir();
    let pin_flags = if is_dir {
        CF_SET_PIN_FLAG_RECURSE
    } else {
        CF_SET_PIN_FLAG_NONE
    };
    let target_pin = action.to_pin_state();
    {
        let handle = open_path_handle(path, MENU_ACTION_ACCESS)?;
        cldapi.set_pin_state(handle.raw(), CF_PIN_STATE(target_pin as i32), pin_flags)?;
    }
    if action.notifies_shell_item() {
        notify_update_item(path);
    }
    Ok(())
}

/// Dehydrates a synced placeholder to free local disk space (`04` §4.4).
pub fn dehydrate_placeholder(cldapi: &CldApi, path: &Path) -> CfResult<()> {
    {
        let handle = open_write_dac_with_fallback(path, MENU_ACTION_ACCESS)?;
        let info = cldapi.get_placeholder_info(handle.raw())?;

        if info.modified_data_size > 0 && info.in_sync_state == CfInSyncState::InSync {
            cldapi.update_placeholder(
                handle.raw(),
                None,
                None,
                None,
                CF_UPDATE_FLAGS(UPDATE_FLAGS_MARK_IN_SYNC_PARTIAL),
            )?;
        }

        cldapi.update_placeholder(
            handle.raw(),
            None,
            None,
            None,
            CF_UPDATE_FLAGS(UPDATE_FLAGS_DEHYDRATE),
        )?;
    }
    notify_update_item(path);
    Ok(())
}

/// Self-heals Pin and In-Sync states for an existing placeholder (`04` §4.5 `sync_placeholder_state`).
pub fn sync_placeholder_state(cldapi: &CldApi, path: &Path) -> CfResult<()> {
    if !is_placeholder(cldapi, path)? {
        return Ok(());
    }
    let handle = open_write_dac_with_fallback(path, MENU_ACTION_ACCESS)?;
    let info = cldapi.get_placeholder_info(handle.raw())?;

    match info.pin_state {
        CfPinState::Unpinned => {
            cldapi.set_pin_state(
                handle.raw(),
                CF_PIN_STATE(CfPinState::Unspecified as i32),
                CF_SET_PIN_FLAG_NONE,
            )?;
        }
        CfPinState::Excluded => {
            cldapi.set_pin_state(
                handle.raw(),
                CF_PIN_STATE(CfPinState::Inherit as i32),
                CF_SET_PIN_FLAG_NONE,
            )?;
        }
        _ => {}
    }

    if info.in_sync_state != CfInSyncState::InSync
        && cldapi
            .update_placeholder(
                handle.raw(),
                None,
                None,
                None,
                CF_UPDATE_FLAG_MARK_IN_SYNC,
            )
            .is_err()
    {
        cldapi.set_in_sync_state(
            handle.raw(),
            CF_IN_SYNC_STATE(CfInSyncState::InSync as i32),
            CF_SET_IN_SYNC_FLAG_NONE,
        )?;
    }
    Ok(())
}

/// Reverts a placeholder back to a regular local file (`CfRevertPlaceholder`).
pub fn revert_placeholder(cldapi: &CldApi, path: &Path) -> CfResult<()> {
    let handle = open_write_dac_with_fallback(path, FILE_GENERIC_WRITE.0)?;
    cldapi.revert_placeholder(handle.raw(), CF_REVERT_FLAG_NONE)
}
