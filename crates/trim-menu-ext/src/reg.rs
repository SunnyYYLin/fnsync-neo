use std::ffi::c_void;

use windows::core::{HRESULT, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, HANDLE, HMODULE, MAX_PATH, S_OK,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};

pub const CLSID_STR: &str = "{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7d0}";
pub const MENU_FRIENDLY_NAME: &str = "飞牛同步传统右键菜单";
pub const APPROVED_PATH: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved";

pub const CONTEXT_MENU_TARGETS: [&str; 6] = [
    r"Software\Classes\*\shellex\ContextMenuHandlers\FnSyncTraditionalMenu",
    r"Software\Classes\AllFileSystemObjects\shellex\ContextMenuHandlers\FnSyncTraditionalMenu",
    r"Software\Classes\Directory\shellex\ContextMenuHandlers\FnSyncTraditionalMenu",
    r"Software\Classes\Directory\Background\shellex\ContextMenuHandlers\FnSyncTraditionalMenu",
    r"Software\Classes\Folder\shellex\ContextMenuHandlers\FnSyncTraditionalMenu",
    r"Software\Classes\Drive\shellex\ContextMenuHandlers\FnSyncTraditionalMenu",
];

pub fn clsid_key_path() -> String {
    format!(r"Software\Classes\CLSID\{CLSID_STR}")
}

pub fn clsid_inproc_path() -> String {
    format!(r"Software\Classes\CLSID\{CLSID_STR}\InprocServer32")
}

struct OwnedKey(HKEY);

impl Drop for OwnedKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

struct OwnedToken(HANDLE);

impl Drop for OwnedToken {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn is_process_elevated() -> bool {
    let mut token = HANDLE::default();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let _owned = OwnedToken(token);
    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    ok.is_ok() && elevation.TokenIsElevated != 0
}

pub fn module_file_path(hmodule: HMODULE) -> Option<String> {
    let mut buf = vec![0u16; MAX_PATH as usize * 4];
    let len = unsafe { GetModuleFileNameW(hmodule, &mut buf) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len]))
}

fn set_reg_sz(root: HKEY, subkey: &str, name: Option<&str>, value: &str) -> windows::core::Result<()> {
    let wide_sub = to_wide(subkey);
    let mut key = HKEY::default();
    let err = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(wide_sub.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut key,
            None,
        )
    };
    if err.is_err() {
        return Err(HRESULT::from_win32(err.0).into());
    }
    let _owned = OwnedKey(key);
    let wide_name = name.map(to_wide);
    let name_ptr = wide_name
        .as_ref()
        .map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr()));
    let wide_val = to_wide(value);
    let bytes = unsafe {
        std::slice::from_raw_parts(wide_val.as_ptr() as *const u8, wide_val.len() * 2)
    };
    let err = unsafe { RegSetValueExW(key, name_ptr, 0, REG_SZ, Some(bytes)) };
    if err.is_err() {
        return Err(HRESULT::from_win32(err.0).into());
    }
    Ok(())
}

fn delete_reg_tree_if_exists(root: HKEY, subkey: &str) -> windows::core::Result<()> {
    let wide_sub = to_wide(subkey);
    let err = unsafe { RegDeleteTreeW(root, PCWSTR(wide_sub.as_ptr())) };
    if err.is_ok() || err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
        Ok(())
    } else {
        Err(HRESULT::from_win32(err.0).into())
    }
}

fn delete_reg_value_if_exists(root: HKEY, subkey: &str, value_name: &str) -> windows::core::Result<()> {
    let wide_sub = to_wide(subkey);
    let mut key = HKEY::default();
    let err = unsafe { RegOpenKeyExW(root, PCWSTR(wide_sub.as_ptr()), 0, KEY_WRITE, &mut key) };
    if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
        return Ok(());
    }
    if err.is_err() {
        return Err(HRESULT::from_win32(err.0).into());
    }
    let _owned = OwnedKey(key);
    let wide_name = to_wide(value_name);
    let err = unsafe { RegDeleteValueW(key, PCWSTR(wide_name.as_ptr())) };
    if err.is_ok() || err == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(HRESULT::from_win32(err.0).into())
    }
}

pub fn register_server(hmodule: HMODULE) -> HRESULT {
    let Some(dll_path) = module_file_path(hmodule) else {
        return windows::Win32::Foundation::E_FAIL;
    };
    let root = if is_process_elevated() {
        HKEY_LOCAL_MACHINE
    } else {
        HKEY_CURRENT_USER
    };

    let res = (|| -> windows::core::Result<()> {
        let clsid_key = clsid_key_path();
        set_reg_sz(root, &clsid_key, None, MENU_FRIENDLY_NAME)?;
        set_reg_sz(root, &clsid_key, Some("ContextMenuOptIn"), "")?;

        let inproc_key = clsid_inproc_path();
        set_reg_sz(root, &inproc_key, None, &dll_path)?;
        set_reg_sz(root, &inproc_key, Some("ThreadingModel"), "Apartment")?;

        for target in CONTEXT_MENU_TARGETS {
            set_reg_sz(root, target, None, CLSID_STR)?;
        }

        set_reg_sz(root, APPROVED_PATH, Some(CLSID_STR), MENU_FRIENDLY_NAME)?;
        Ok(())
    })();

    match res {
        Ok(()) => {
            unsafe {
                SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
            }
            S_OK
        }
        Err(e) => e.code(),
    }
}

fn unregister_in_hive(root: HKEY) -> windows::core::Result<()> {
    for target in CONTEXT_MENU_TARGETS {
        delete_reg_tree_if_exists(root, target)?;
    }
    delete_reg_tree_if_exists(root, &clsid_key_path())?;
    delete_reg_value_if_exists(root, APPROVED_PATH, CLSID_STR)?;
    Ok(())
}

pub fn unregister_server() -> HRESULT {
    if let Err(e) = unregister_in_hive(HKEY_CURRENT_USER) {
        return e.code();
    }
    if is_process_elevated() {
        if let Err(e) = unregister_in_hive(HKEY_LOCAL_MACHINE) {
            return e.code();
        }
    }
    unsafe {
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
    }
    S_OK
}
