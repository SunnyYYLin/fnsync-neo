#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::ffi::c_void;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::json;
use tauri::{Emitter, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, HANDLE, HWND,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_ALL,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::Common::ITEMIDLIST;
use windows::Win32::UI::Shell::{
    FileOpenDialog, IFileOpenDialog, IShellItem, SHCreateItemFromParsingName, ShellExecuteW,
    FOS_FORCEFILESYSTEM, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOWNORMAL,
};

const DEFAULT_DAEMON_URL: &str = "http://127.0.0.1:18765";
const SINGLE_INSTANCE_MUTEX_NAME: &str = "Local\\FnSyncArm64GuiSingleInstance";
const MAIN_WINDOW_TITLE: &str = "飞牛同步";
const OAUTH_WINDOW_LABEL: &str = "oauth";
const OAUTH_WINDOW_TITLE: &str = "飞牛 NAS 登录授权";

struct DaemonUrlState(String);

struct OauthSubmitFlag(Arc<AtomicBool>);

struct SingleInstanceGuard(HANDLE);

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Parses `--daemon-url <url>` or `--daemon-url=<url>` from CLI arguments,
/// falling back to `http://127.0.0.1:18765` and trimming trailing `/`.
pub fn parse_daemon_url_from_args<I, S>(args: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter().skip(1);
    let mut raw: Option<String> = None;
    while let Some(arg) = iter.next() {
        let s = arg.as_ref();
        if s == "--daemon-url" {
            if let Some(val) = iter.next() {
                raw = Some(val.as_ref().to_string());
            }
        } else if let Some(val) = s.strip_prefix("--daemon-url=") {
            raw = Some(val.to_string());
        }
    }
    let chosen = raw
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty());
    chosen.unwrap_or_else(|| DEFAULT_DAEMON_URL.to_string())
}

/// Validates that a URL uses `http://` or `https://` and has a non-empty host.
pub fn validate_http_url(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("URL must not be empty".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL contains invalid whitespace or control characters".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("https://") {
        r
    } else {
        return Err("Only http:// and https:// URLs are allowed".to_string());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("URL must contain a valid host".to_string());
    }
    Ok(trimmed.to_string())
}

fn acquire_single_instance_or_activate() -> Option<SingleInstanceGuard> {
    let mutex_name = to_wide_null(SINGLE_INSTANCE_MUTEX_NAME);
    let handle = unsafe { CreateMutexW(None, false, PCWSTR(mutex_name.as_ptr())) }.ok()?;
    let already_exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    if already_exists {
        unsafe {
            let _ = CloseHandle(handle);
        }
        let title_w = to_wide_null(MAIN_WINDOW_TITLE);
        if let Ok(hwnd) = unsafe { FindWindowW(PCWSTR::null(), PCWSTR(title_w.as_ptr())) } {
            if !hwnd.0.is_null() {
                unsafe {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                    let _ = SetForegroundWindow(hwnd);
                }
            }
        }
        return None;
    }
    Some(SingleInstanceGuard(handle))
}

fn shell_execute_open(file: &str, params: Option<&str>) -> Result<(), String> {
    let verb_w = to_wide_null("open");
    let file_w = to_wide_null(file);
    let params_w = params.map(to_wide_null);
    let params_ptr = params_w
        .as_ref()
        .map_or(PCWSTR::null(), |v| PCWSTR(v.as_ptr()));
    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(file_w.as_ptr()),
            params_ptr,
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res.0 as isize) <= 32 {
        return Err(format!(
            "ShellExecuteW failed with code {}",
            res.0 as isize
        ));
    }
    Ok(())
}

fn pick_folder_com(initial_dir: Option<String>) -> Result<Option<String>, String> {
    struct ComInit(bool);
    impl Drop for ComInit {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        if hr.is_err() {
            return Err(format!("CoInitializeEx failed: {hr:?}"));
        }
        let _com = ComInit(true);

        let dialog: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_ALL)
            .map_err(|e| format!("CoCreateInstance(FileOpenDialog) failed: {e}"))?;

        let opts = dialog
            .GetOptions()
            .map_err(|e| format!("GetOptions failed: {e}"))?;
        dialog
            .SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST)
            .map_err(|e| format!("SetOptions failed: {e}"))?;

        let title_w = to_wide_null("选择本地同步文件夹");
        let _ = dialog.SetTitle(PCWSTR(title_w.as_ptr()));

        if let Some(dir) = initial_dir {
            let trimmed = dir.trim();
            if !trimmed.is_empty() && Path::new(trimmed).is_dir() {
                let dir_w = to_wide_null(trimmed);
                if let Ok(item) = SHCreateItemFromParsingName::<_, _, IShellItem>(
                    PCWSTR(dir_w.as_ptr()),
                    None,
                ) {
                    let _ = dialog.SetFolder(&item);
                }
            }
        }

        match dialog.Show(HWND::default()) {
            Ok(()) => {}
            Err(e) if e.code() == windows::core::HRESULT::from_win32(ERROR_CANCELLED.0) => {
                return Ok(None);
            }
            Err(e) => return Err(format!("FileOpenDialog::Show failed: {e}")),
        }

        let item = dialog
            .GetResult()
            .map_err(|e| format!("GetResult failed: {e}"))?;
        let raw_pwstr: PWSTR = item
            .GetDisplayName(SIGDN_FILESYSPATH)
            .map_err(|e| format!("GetDisplayName failed: {e}"))?;

        if raw_pwstr.0.is_null() {
            return Ok(None);
        }
        let selected = raw_pwstr
            .to_string()
            .map_err(|e| format!("Invalid UTF-16 path: {e}"));
        CoTaskMemFree(Some(raw_pwstr.0 as *const c_void));
        let _unused: Option<*const ITEMIDLIST> = None;
        selected.map(Some)
    }
}

#[tauri::command]
fn get_daemon_url(state: tauri::State<'_, DaemonUrlState>) -> String {
    state.0.clone()
}

#[tauri::command]
async fn pick_local_folder(initial_dir: Option<String>) -> Result<Option<String>, String> {
    let handle = std::thread::spawn(move || pick_folder_com(initial_dir));
    handle
        .join()
        .map_err(|_| "Folder picker thread panicked".to_string())?
}

#[tauri::command]
fn reveal_in_explorer(path: String) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("Path must not be empty".to_string());
    }
    let p = Path::new(trimmed);
    if p.is_dir() {
        shell_execute_open(trimmed, None)
    } else {
        let param = format!("/select,\"{}\"", trimmed.replace('"', ""));
        shell_execute_open("explorer.exe", Some(&param))
    }
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    let validated = validate_http_url(&url)?;
    shell_execute_open(&validated, None)
}

#[tauri::command]
fn open_oauth_window(app: tauri::AppHandle, url: String) -> Result<(), String> {
    let validated = validate_http_url(&url)?;
    let parsed_url: tauri::Url = validated
        .parse()
        .map_err(|e| format!("Invalid OAuth URL: {e}"))?;

    if let Some(existing) = app.get_webview_window(OAUTH_WINDOW_LABEL) {
        let _ = existing.close();
    }

    let flag = app.state::<OauthSubmitFlag>().0.clone();
    flag.store(false, Ordering::SeqCst);

    let oauth_win = WebviewWindowBuilder::new(
        &app,
        OAUTH_WINDOW_LABEL,
        WebviewUrl::External(parsed_url),
    )
    .title(OAUTH_WINDOW_TITLE)
    .inner_size(800.0, 600.0)
    .decorations(true)
    .center()
    .build()
    .map_err(|e| format!("Failed to open OAuth window: {e}"))?;

    let app_handle = app.clone();
    oauth_win.on_window_event(move |event| {
        if let WindowEvent::CloseRequested { .. } = event {
            if !flag.swap(true, Ordering::SeqCst) {
                if let Some(main_win) = app_handle.get_webview_window("main") {
                    let _ = main_win.emit(
                        "oauth-result",
                        json!({ "code": 1, "msg": "window_closed", "data": null }),
                    );
                }
            }
        }
    });

    Ok(())
}

#[tauri::command]
fn submit_oauth_result(app: tauri::AppHandle, data: serde_json::Value) -> Result<(), String> {
    let flag = app.state::<OauthSubmitFlag>().0.clone();
    flag.store(true, Ordering::SeqCst);

    if let Some(main_win) = app.get_webview_window("main") {
        let _ = main_win.emit("oauth-result", data);
    }
    if let Some(oauth_win) = app.get_webview_window(OAUTH_WINDOW_LABEL) {
        let _ = oauth_win.close();
    }
    Ok(())
}

#[tauri::command]
fn close_oauth_window(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(oauth_win) = app.get_webview_window(OAUTH_WINDOW_LABEL) {
        let _ = oauth_win.close();
    }
    Ok(())
}

#[tauri::command]
fn window_minimize(window: tauri::WebviewWindow) -> Result<(), String> {
    window.minimize().map_err(|e| e.to_string())
}

#[tauri::command]
fn window_toggle_maximize(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.is_maximized().map_err(|e| e.to_string())? {
        window.unmaximize().map_err(|e| e.to_string())
    } else {
        window.maximize().map_err(|e| e.to_string())
    }
}

#[tauri::command]
fn window_is_maximized(window: tauri::WebviewWindow) -> Result<bool, String> {
    window.is_maximized().map_err(|e| e.to_string())
}

#[tauri::command]
fn window_close(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(oauth_win) = app.get_webview_window(OAUTH_WINDOW_LABEL) {
        let _ = oauth_win.close();
    }
    if let Some(main_win) = app.get_webview_window("main") {
        let _ = main_win.close();
    }
    app.exit(0);
    Ok(())
}

fn main() {
    let _single_instance = match acquire_single_instance_or_activate() {
        Some(guard) => guard,
        None => std::process::exit(0),
    };

    let daemon_url = parse_daemon_url_from_args(std::env::args());

    tauri::Builder::default()
        .manage(DaemonUrlState(daemon_url))
        .manage(OauthSubmitFlag(Arc::new(AtomicBool::new(false))))
        .setup(|app| {
            if let Some(main_win) = app.get_webview_window("main") {
                let app_handle = app.handle().clone();
                main_win.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { .. } = event {
                        if let Some(oauth_win) = app_handle.get_webview_window(OAUTH_WINDOW_LABEL) {
                            let _ = oauth_win.close();
                        }
                        app_handle.exit(0);
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_daemon_url,
            pick_local_folder,
            reveal_in_explorer,
            open_external_url,
            open_oauth_window,
            submit_oauth_result,
            close_oauth_window,
            window_minimize,
            window_toggle_maximize,
            window_is_maximized,
            window_close,
        ])
        .run(tauri::generate_context!())
        .expect("error while running fnsync-gui");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_daemon_url_defaults_and_trims() {
        assert_eq!(
            parse_daemon_url_from_args(["fnsync-gui.exe"]),
            "http://127.0.0.1:18765"
        );
        assert_eq!(
            parse_daemon_url_from_args(["fnsync-gui.exe", "--daemon-url", "http://127.0.0.1:19999/"]),
            "http://127.0.0.1:19999"
        );
        assert_eq!(
            parse_daemon_url_from_args(["fnsync-gui.exe", "--daemon-url=http://127.0.0.1:20000///"]),
            "http://127.0.0.1:20000"
        );
        assert_eq!(
            parse_daemon_url_from_args(["fnsync-gui.exe", "--daemon-url", "   "]),
            "http://127.0.0.1:18765"
        );
    }

    #[test]
    fn validate_http_url_accepts_http_and_https_only() {
        assert_eq!(
            validate_http_url("https://nas.example.com:5667/login").unwrap(),
            "https://nas.example.com:5667/login"
        );
        assert_eq!(
            validate_http_url("  http://127.0.0.1:18765/  ").unwrap(),
            "http://127.0.0.1:18765/"
        );
        assert!(validate_http_url("").is_err());
        assert!(validate_http_url("file:///C:/Windows/System32/calc.exe").is_err());
        assert!(validate_http_url("javascript:alert(1)").is_err());
        assert!(validate_http_url("ms-msdt:/id").is_err());
        assert!(validate_http_url("https://").is_err());
        assert!(validate_http_url("https://nas.example.com /bad").is_err());
    }
}
