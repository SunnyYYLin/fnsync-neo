//! Windows per-user Run-key autostart management (`HKCU\...\Run`), strictly disabled in `--isolated` mode.

use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
};

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VALUE_NAME: &str = "FnSyncNeo";
const LEGACY_AUTOSTART_VALUE_NAME: &str = "FnSyncArm64";

fn query_run_value_exists(hkey: HKEY, value_name: &str) -> bool {
    let name_w = to_wide_null(value_name);
    let mut size = 0u32;
    unsafe { RegQueryValueExW(hkey, PCWSTR(name_w.as_ptr()), None, None, None, Some(&mut size)) }
        .is_ok()
}

fn delete_run_value_if_exists(hkey: HKEY, value_name: &str) -> Result<(), String> {
    let name_w = to_wide_null(value_name);
    let del_err = unsafe { RegDeleteValueW(hkey, PCWSTR(name_w.as_ptr())) };
    if del_err.is_err() && del_err != ERROR_FILE_NOT_FOUND {
        return Err(format!("RegDeleteValueW failed for {value_name}: {:?}", del_err));
    }
    Ok(())
}

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Checks whether the HKCU Run autostart entry exists (always `false` in `--isolated` mode).
pub fn is_autostart_enabled(isolated: bool) -> bool {
    if isolated {
        return false;
    }
    let subkey_w = to_wide_null(RUN_SUBKEY);
    let mut hkey = HKEY::default();
    let err = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if err.is_err() {
        return false;
    }
    let _guard = OwnedRegKey(hkey);
    query_run_value_exists(hkey, AUTOSTART_VALUE_NAME)
        || query_run_value_exists(hkey, LEGACY_AUTOSTART_VALUE_NAME)
}

/// Enables or disables the HKCU Run autostart entry.
///
/// In `--isolated` mode this is a strict no-op to prevent modifying production user registry state.
pub fn set_autostart_enabled(isolated: bool, enabled: bool) -> Result<(), String> {
    if isolated {
        return Ok(());
    }
    let subkey_w = to_wide_null(RUN_SUBKEY);
    let name_w = to_wide_null(AUTOSTART_VALUE_NAME);

    if enabled {
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("current_exe failed: {e}"))?
            .to_string_lossy()
            .into_owned();
        let cmd = format!("\"{exe_path}\"");
        let cmd_w = to_wide_null(&cmd);

        let mut hkey = HKEY::default();
        let err = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey_w.as_ptr()),
                0,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hkey,
                None,
            )
        };
        if err.is_err() {
            return Err(format!("RegCreateKeyExW failed: {:?}", err));
        }
        let _guard = OwnedRegKey(hkey);
        let bytes = unsafe {
            std::slice::from_raw_parts(
                cmd_w.as_ptr().cast::<u8>(),
                cmd_w.len() * std::mem::size_of::<u16>(),
            )
        };
        let set_err = unsafe { RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), 0, REG_SZ, Some(bytes)) };
        if set_err.is_err() {
            return Err(format!("RegSetValueExW failed: {:?}", set_err));
        }
        let _ = delete_run_value_if_exists(hkey, LEGACY_AUTOSTART_VALUE_NAME);
    } else {
        let mut hkey = HKEY::default();
        let err = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey_w.as_ptr()),
                0,
                KEY_WRITE,
                &mut hkey,
            )
        };
        if err.is_err() {
            return Ok(());
        }
        let _guard = OwnedRegKey(hkey);
        delete_run_value_if_exists(hkey, AUTOSTART_VALUE_NAME)?;
        delete_run_value_if_exists(hkey, LEGACY_AUTOSTART_VALUE_NAME)?;
    }

    Ok(())
}
