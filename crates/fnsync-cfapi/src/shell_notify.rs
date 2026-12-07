//! Windows Shell change notification helpers (`04` §4.6).

use std::path::Path;

use windows::core::PCWSTR;
use windows::Win32::UI::Shell::{
    SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNE_ATTRIBUTES, SHCNE_UPDATEDIR, SHCNE_UPDATEITEM,
    SHCNF_FLUSHNOWAIT, SHCNF_IDLIST, SHCNF_PATHW,
};

fn to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Notifies Explorer that a single item's cloud state/icon has changed (`SHCNE_UPDATEITEM`).
pub fn notify_update_item(path: impl AsRef<Path>) {
    let wide = to_wide_null(path.as_ref());
    unsafe {
        SHChangeNotify(
            SHCNE_UPDATEITEM,
            SHCNF_PATHW | SHCNF_FLUSHNOWAIT,
            Some(wide.as_ptr().cast()),
            None,
        );
    }
}

/// Notifies Explorer that a file's attributes have changed (`SHCNE_ATTRIBUTES`).
pub fn notify_attributes(path: impl AsRef<Path>) {
    let wide = to_wide_null(path.as_ref());
    unsafe {
        SHChangeNotify(
            SHCNE_ATTRIBUTES,
            SHCNF_PATHW | SHCNF_FLUSHNOWAIT,
            Some(wide.as_ptr().cast()),
            None,
        );
    }
}

/// Notifies Explorer that a directory and optionally its parent directory changed (`SHCNE_UPDATEDIR`).
pub fn notify_update_dir(path: impl AsRef<Path>) {
    let path = path.as_ref();
    let wide = to_wide_null(path);
    unsafe {
        SHChangeNotify(
            SHCNE_UPDATEDIR,
            SHCNF_PATHW | SHCNF_FLUSHNOWAIT,
            Some(wide.as_ptr().cast()),
            None,
        );
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let parent_wide = to_wide_null(parent);
            unsafe {
                SHChangeNotify(
                    SHCNE_UPDATEDIR,
                    SHCNF_PATHW | SHCNF_FLUSHNOWAIT,
                    Some(parent_wide.as_ptr().cast()),
                    None,
                );
            }
        }
    }
}

/// Notifies Explorer that shell file associations / extensions changed (`SHCNE_ASSOCCHANGED`).
pub fn notify_assoc_changed() {
    unsafe {
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
    }
}

/// Converts a Rust `&str` into a NUL-terminated UTF-16 buffer.
pub(crate) fn str_to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Converts a NUL-terminated `PCWSTR` into an owned `String` (empty if null).
pub(crate) unsafe fn pcwstr_to_string(ptr: PCWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    ptr.to_string().unwrap_or_default()
}
