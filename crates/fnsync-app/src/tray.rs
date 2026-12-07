//! Pure Win32 `Shell_NotifyIconW` system tray icon and hidden message window.
//!
//! Runs directly on the main thread using blocking `GetMessageW` (0% idle CPU, zero extra
//! helper threads, zero WebView2).

use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicIsize, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Instant;

use fnsync_core::SyncEngine;
use fnsync_proto::models::{SyncTotalStatus, TaskStatus};
use tokio::sync::Notify;
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{BOOL, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject, HBITMAP};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Threading::CREATE_NO_WINDOW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowW, GetCursorPos,
    GetMessageW, GetSystemMetrics, GetWindowLongPtrW, KillTimer, LoadImageW, PostMessageW,
    PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SetForegroundWindow, SetTimer,
    SetWindowLongPtrW, ShowWindow, TrackPopupMenu, TranslateMessage, CREATESTRUCTW, GWLP_USERDATA,
    HICON, ICONINFO, IMAGE_ICON, LR_LOADFROMFILE, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG,
    SM_CXSMICON, SM_CYSMICON, SW_RESTORE, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON,
    WINDOW_EX_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_CREATE, WM_DESTROY,
    WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WM_TIMER, WNDCLASSEXW,
    WS_OVERLAPPEDWINDOW,
};

use crate::web::{open_url_in_browser, status_label};

const TRAY_ICON_ID: u32 = 1;
const WM_APP_TRAY: u32 = WM_APP + 1;
const WM_APP_UPDATE_STATUS: u32 = WM_APP + 2;
const WM_APP_EXIT: u32 = WM_APP + 3;

const TIMER_SINGLE_CLICK: usize = 1;
const SINGLE_CLICK_DELAY_MS: u32 = 220;
const BAR_WINDOW_TITLE: &str = "飞牛同步状态";

const IDM_STATUS_HEADER: usize = 1000;
const IDM_OPEN_DASHBOARD: usize = 1001;
const IDM_TOGGLE_PAUSE: usize = 1002;
const IDM_EXIT: usize = 1003;
const IDM_RESCAN_ALL: usize = 1004;
const IDM_OPEN_GUI: usize = 1005;

fn find_gui_exe() -> Option<std::path::PathBuf> {
    let exe_path = std::env::current_exe().ok()?;
    let exe_dir = exe_path.parent()?;
    let gui_exe = exe_dir.join("fnsync-gui.exe");
    gui_exe.is_file().then_some(gui_exe)
}

fn spawn_gui_exe(gui_exe: &std::path::Path, args: &[&str]) -> Result<(), String> {
    std::process::Command::new(gui_exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW.0)
        .spawn()
        .map(|_child| ())
        .map_err(|e| format!("failed to launch {}: {e}", gui_exe.display()))
}

fn close_bar_popup_if_open() -> bool {
    let title_w = to_wide_null(BAR_WINDOW_TITLE);
    if let Ok(bar_hwnd) = unsafe { FindWindowW(PCWSTR::null(), PCWSTR(title_w.as_ptr())) } {
        if !bar_hwnd.0.is_null() {
            unsafe {
                let _ = PostMessageW(bar_hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
            }
            return true;
        }
    }
    false
}

/// Toggles the `fnsync-gui` tray flyout bar near `(x, y)`, or falls back to the Web Dashboard.
pub fn toggle_bar_popup(dashboard_url: &str, x: i32, y: i32) -> Result<(), String> {
    if close_bar_popup_if_open() {
        return Ok(());
    }

    if let Some(gui_exe) = find_gui_exe() {
        let ax = x.to_string();
        let ay = y.to_string();
        return spawn_gui_exe(
            &gui_exe,
            &[
                "--mode",
                "bar",
                "--daemon-url",
                dashboard_url,
                "--anchor-x",
                &ax,
                "--anchor-y",
                &ay,
            ],
        );
    }

    open_url_in_browser(dashboard_url)
}

/// Brings an already-open `fnsync-gui` window to the foreground, launches `<exe_dir>\fnsync-gui.exe`
/// if present, or falls back to opening the Web Dashboard in the default browser.
pub fn open_gui_or_dashboard(dashboard_url: &str) -> Result<(), String> {
    let title_w = to_wide_null("飞牛同步");
    if let Ok(hwnd) = unsafe { FindWindowW(PCWSTR::null(), PCWSTR(title_w.as_ptr())) } {
        if !hwnd.0.is_null() {
            unsafe {
                let _ = ShowWindow(hwnd, SW_RESTORE);
                let _ = SetForegroundWindow(hwnd);
            }
            return Ok(());
        }
    }

    if let Some(gui_exe) = find_gui_exe() {
        return spawn_gui_exe(&gui_exe, &["--mode", "main", "--daemon-url", dashboard_url]);
    }

    open_url_in_browser(dashboard_url)
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum TrayBadge {
    Ok = 0,
    Syncing = 1,
    Paused = 2,
    Error = 3,
}

impl TrayBadge {
    fn from_total_status(s: SyncTotalStatus) -> Self {
        match s {
            SyncTotalStatus::Syncing | SyncTotalStatus::Connecting => Self::Syncing,
            SyncTotalStatus::Paused => Self::Paused,
            SyncTotalStatus::AccountError
            | SyncTotalStatus::SyncFailed
            | SyncTotalStatus::StatusError
            | SyncTotalStatus::PermissionError => Self::Error,
            SyncTotalStatus::NoTask | SyncTotalStatus::Completed => Self::Ok,
        }
    }

    fn bgra(self) -> [u8; 4] {
        // BGRA little-endian bytes
        match self {
            Self::Ok => [0x5e, 0xc5, 0x22, 0xff],      // #22c55e green
            Self::Syncing => [0xf6, 0x82, 0x3b, 0xff], // #3b82f6 blue
            Self::Paused => [0x0b, 0x9e, 0xf5, 0xff],  // #f59e0b amber
            Self::Error => [0x44, 0x44, 0xef, 0xff],   // #ef4444 red
        }
    }
}

struct TrayContext {
    engine: Arc<SyncEngine>,
    runtime: tokio::runtime::Handle,
    dashboard_url: String,
    shutdown_notify: Arc<Notify>,
    current_status: AtomicU8,
    paused_all: AtomicBool,
    last_click_x: AtomicI32,
    last_click_y: AtomicI32,
    started_at: Instant,
    last_dblclk_ms: AtomicU64,
    taskbar_created_msg: u32,
    icons: [HICON; 4],
}

impl TrayContext {
    fn now_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64 + 1
    }
    fn sync_status(&self) -> SyncTotalStatus {
        let raw = self.current_status.load(Ordering::Acquire) as i32;
        SyncTotalStatus::try_from(raw).unwrap_or(SyncTotalStatus::NoTask)
    }

    fn current_icon(&self) -> HICON {
        let badge = TrayBadge::from_total_status(self.sync_status()) as usize;
        self.icons[badge]
    }

    fn tooltip_text(&self) -> String {
        format!("FnSync ARM64 — {}", status_label(self.sync_status()))
    }

    fn refresh_snapshot(&self) {
        let (total, paused) = self.runtime.block_on(async {
            let summary = self.engine.get_global_status().await;
            let total = SyncTotalStatus::from_global_status(&summary);
            let paused = summary.task_count > 0 && summary.paused_count == summary.task_count;
            (total, paused)
        });
        self.current_status.store(total as i32 as u8, Ordering::Release);
        self.paused_all.store(paused, Ordering::Release);
    }

    fn toggle_pause_all(&self) {
        let should_resume = self.paused_all.load(Ordering::Acquire);
        let engine = Arc::clone(&self.engine);
        self.runtime.spawn(async move {
            if let Ok(tasks) = engine.store().get_all_tasks() {
                for task in tasks {
                    if should_resume && task.status == TaskStatus::Paused.as_i32() {
                        let _ = engine.resume_task(task.id).await;
                    } else if !should_resume && task.status != TaskStatus::Paused.as_i32() {
                        let _ = engine.pause_task(task.id).await;
                    }
                }
            }
        });
    }

    fn rescan_all(&self) {
        let engine = Arc::clone(&self.engine);
        self.runtime.spawn(async move {
            if let Ok(tasks) = engine.store().get_all_tasks() {
                for task in tasks {
                    if task.status != TaskStatus::Paused.as_i32() {
                        if let Err(e) = engine.reload_task(task.id).await {
                            tracing::warn!(task_id = task.id, "tray reload_task failed: {e}");
                        }
                    }
                }
            }
        });
    }
}

impl Drop for TrayContext {
    fn drop(&mut self) {
        for icon in self.icons {
            if !icon.is_invalid() {
                unsafe {
                    let _ = DestroyIcon(icon);
                }
            }
        }
    }
}

/// Dynamically enables Per-Monitor V2 DPI awareness when `SetProcessDpiAwarenessContext` is available.
fn enable_per_monitor_v2_dpi_awareness() {
    const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: *mut core::ffi::c_void =
        -4isize as *mut core::ffi::c_void;
    type SetProcessDpiAwarenessContextFn =
        unsafe extern "system" fn(*mut core::ffi::c_void) -> BOOL;

    let user32_w = to_wide_null("user32.dll");
    let Ok(user32) = (unsafe { GetModuleHandleW(PCWSTR(user32_w.as_ptr())) }) else {
        return;
    };
    let Some(proc_addr) = (unsafe {
        GetProcAddress(
            user32,
            PCSTR(c"SetProcessDpiAwarenessContext".as_ptr().cast()),
        )
    }) else {
        return;
    };
    let set_dpi: SetProcessDpiAwarenessContextFn = unsafe { std::mem::transmute(proc_addr) };
    let _ = unsafe { set_dpi(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
}

/// Runs the Win32 tray message loop on the calling thread until Exit or `shutdown_notify`.
pub fn run_tray_loop(
    engine: Arc<SyncEngine>,
    runtime: tokio::runtime::Handle,
    dashboard_url: String,
    shutdown_notify: Arc<Notify>,
) -> Result<(), String> {
    enable_per_monitor_v2_dpi_awareness();
    let ok_icon = match load_provider_icon() {
        Some(icon) => icon,
        None => create_badge_icon(TrayBadge::Ok)?,
    };
    let icons = [
        ok_icon,
        create_badge_icon(TrayBadge::Syncing)?,
        create_badge_icon(TrayBadge::Paused)?,
        create_badge_icon(TrayBadge::Error)?,
    ];

    let taskbar_created_msg = unsafe {
        RegisterWindowMessageW(PCWSTR(to_wide_null("TaskbarCreated").as_ptr()))
    };

    let ctx = Box::new(TrayContext {
        engine: Arc::clone(&engine),
        runtime: runtime.clone(),
        dashboard_url,
        shutdown_notify: Arc::clone(&shutdown_notify),
        current_status: AtomicU8::new(SyncTotalStatus::NoTask as u8),
        paused_all: AtomicBool::new(false),
        last_click_x: AtomicI32::new(0),
        last_click_y: AtomicI32::new(0),
        started_at: Instant::now(),
        last_dblclk_ms: AtomicU64::new(0),
        taskbar_created_msg,
        icons,
    });
    ctx.refresh_snapshot();

    let hinstance = unsafe { GetModuleHandleW(None) }
        .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
    let class_name = to_wide_null("FnSyncArm64TrayWindow");

    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(tray_wnd_proc),
        hInstance: hinstance.into(),
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };
    let atom = unsafe { RegisterClassExW(&wc) };
    if atom == 0 {
        return Err("RegisterClassExW failed".to_string());
    }

    let ctx_ptr = Box::into_raw(ctx);
    let title_w = to_wide_null("FnSync ARM64");
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            0,
            0,
            None,
            None,
            hinstance,
            Some(ctx_ptr.cast()),
        )
    }
    .map_err(|e| {
        unsafe { drop(Box::from_raw(ctx_ptr)) };
        format!("CreateWindowExW failed: {e}")
    })?;

    let hwnd_raw = Arc::new(AtomicIsize::new(hwnd.0 as isize));
    let bridge_shutdown = Arc::clone(&shutdown_notify);
    let bridge_hwnd = Arc::clone(&hwnd_raw);
    let mut rx = engine.subscribe_events();
    let updater_task = runtime.spawn(async move {
        loop {
            tokio::select! {
                _ = bridge_shutdown.notified() => {
                    let raw = bridge_hwnd.load(Ordering::Acquire);
                    if raw != 0 {
                        let h = HWND(raw as *mut core::ffi::c_void);
                        unsafe {
                            let _ = PostMessageW(h, WM_APP_EXIT, WPARAM(0), LPARAM(0));
                        }
                    }
                    break;
                }
                ev = rx.recv() => {
                    match ev {
                        Ok(fnsync_core::EngineEvent::GlobalStatusUpdated { .. })
                        | Ok(fnsync_core::EngineEvent::TaskStatusChanged { .. })
                        | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            let raw = bridge_hwnd.load(Ordering::Acquire);
                            if raw != 0 {
                                let h = HWND(raw as *mut core::ffi::c_void);
                                unsafe {
                                    let _ = PostMessageW(h, WM_APP_UPDATE_STATUS, WPARAM(0), LPARAM(0));
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let mut msg = MSG::default();
    while unsafe { GetMessageW(&mut msg, None, 0, 0) }.as_bool() {
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    hwnd_raw.store(0, Ordering::Release);
    updater_task.abort();
    shutdown_notify.notify_waiters();

    unsafe {
        drop(Box::from_raw(ctx_ptr));
    }
    Ok(())
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = &*(lparam.0 as *const CREATESTRUCTW);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
        if let Some(ctx) = get_ctx(hwnd) {
            let _ = shell_notify_add_or_modify(hwnd, NIM_ADD, ctx.current_icon(), &ctx.tooltip_text());
        }
        return LRESULT(0);
    }

    let Some(ctx) = get_ctx(hwnd) else {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    };

    if ctx.taskbar_created_msg != 0 && msg == ctx.taskbar_created_msg {
        let _ = shell_notify_add_or_modify(hwnd, NIM_ADD, ctx.current_icon(), &ctx.tooltip_text());
        return LRESULT(0);
    }

    match msg {
        WM_APP_UPDATE_STATUS => {
            ctx.refresh_snapshot();
            let _ = shell_notify_add_or_modify(
                hwnd,
                NIM_MODIFY,
                ctx.current_icon(),
                &ctx.tooltip_text(),
            );
            LRESULT(0)
        }
        WM_APP_EXIT => {
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_APP_TRAY => {
            let ev = (lparam.0 & 0xFFFF) as u32;
            match ev {
                WM_LBUTTONUP => {
                    let last_dbl = ctx.last_dblclk_ms.load(Ordering::Acquire);
                    if last_dbl != 0 && ctx.now_ms().saturating_sub(last_dbl) <= 250 {
                        // Ignore trailing WM_LBUTTONUP emitted immediately after WM_LBUTTONDBLCLK.
                        ctx.last_dblclk_ms.store(0, Ordering::Release);
                    } else {
                        let mut pt = POINT::default();
                        let _ = GetCursorPos(&mut pt);
                        ctx.last_click_x.store(pt.x, Ordering::Release);
                        ctx.last_click_y.store(pt.y, Ordering::Release);
                        let _ = SetTimer(hwnd, TIMER_SINGLE_CLICK, SINGLE_CLICK_DELAY_MS, None);
                    }
                }
                WM_LBUTTONDBLCLK => {
                    let _ = KillTimer(hwnd, TIMER_SINGLE_CLICK);
                    ctx.last_dblclk_ms.store(ctx.now_ms(), Ordering::Release);
                    let _ = close_bar_popup_if_open();
                    if let Err(e) = open_gui_or_dashboard(&ctx.dashboard_url) {
                        tracing::warn!("failed to open GUI or dashboard: {e}");
                    }
                }
                WM_RBUTTONUP | WM_CONTEXTMENU => {
                    let _ = KillTimer(hwnd, TIMER_SINGLE_CLICK);
                    show_tray_context_menu(hwnd, ctx);
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == TIMER_SINGLE_CLICK {
                let _ = KillTimer(hwnd, TIMER_SINGLE_CLICK);
                let x = ctx.last_click_x.load(Ordering::Acquire);
                let y = ctx.last_click_y.load(Ordering::Acquire);
                if let Err(e) = toggle_bar_popup(&ctx.dashboard_url, x, y) {
                    tracing::warn!("failed to toggle bar popup: {e}");
                }
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let cmd = wparam.0 & 0xFFFF;
            match cmd {
                IDM_OPEN_GUI => {
                    if let Err(e) = open_gui_or_dashboard(&ctx.dashboard_url) {
                        tracing::warn!("failed to open GUI or dashboard: {e}");
                    }
                }
                IDM_OPEN_DASHBOARD => {
                    if let Err(e) = open_url_in_browser(&ctx.dashboard_url) {
                        tracing::warn!("failed to open dashboard: {e}");
                    }
                }
                IDM_RESCAN_ALL => {
                    ctx.rescan_all();
                }
                IDM_TOGGLE_PAUSE => {
                    ctx.toggle_pause_all();
                }
                IDM_EXIT => {
                    ctx.shutdown_notify.notify_waiters();
                    let _ = DestroyWindow(hwnd);
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            let _ = shell_notify_delete(hwnd);
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn get_ctx<'a>(hwnd: HWND) -> Option<&'a TrayContext> {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const TrayContext;
    if ptr.is_null() {
        None
    } else {
        Some(&*ptr)
    }
}

unsafe fn show_tray_context_menu(hwnd: HWND, ctx: &TrayContext) {
    let Ok(menu) = CreatePopupMenu() else {
        return;
    };
    let status_text = to_wide_null(&format!(
        "飞牛同步 ARM64 — {}",
        status_label(ctx.sync_status())
    ));
    let open_gui_text = to_wide_null("打开主界面");
    let open_dashboard_text = to_wide_null("打开 Web 控制台");
    let rescan_text = to_wide_null("立即同步");
    let toggle_text = to_wide_null(if ctx.paused_all.load(Ordering::Acquire) {
        "恢复全部同步"
    } else {
        "暂停全部同步"
    });
    let exit_text = to_wide_null("退出");

    let _ = AppendMenuW(
        menu,
        MF_STRING | MF_GRAYED,
        IDM_STATUS_HEADER,
        PCWSTR(status_text.as_ptr()),
    );
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(menu, MF_STRING, IDM_OPEN_GUI, PCWSTR(open_gui_text.as_ptr()));
    let _ = AppendMenuW(
        menu,
        MF_STRING,
        IDM_OPEN_DASHBOARD,
        PCWSTR(open_dashboard_text.as_ptr()),
    );
    let _ = AppendMenuW(menu, MF_STRING, IDM_RESCAN_ALL, PCWSTR(rescan_text.as_ptr()));
    let _ = AppendMenuW(menu, MF_STRING, IDM_TOGGLE_PAUSE, PCWSTR(toggle_text.as_ptr()));
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(menu, MF_STRING, IDM_EXIT, PCWSTR(exit_text.as_ptr()));

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let _ = TrackPopupMenu(
        menu,
        TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN,
        pt.x,
        pt.y,
        0,
        hwnd,
        None,
    );
    let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
    let _ = DestroyMenu(menu);
}

fn shell_notify_add_or_modify(
    hwnd: HWND,
    action: windows::Win32::UI::Shell::NOTIFY_ICON_MESSAGE,
    icon: HICON,
    tip: &str,
) -> bool {
    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_ICON_ID,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP,
        uCallbackMessage: WM_APP_TRAY,
        hIcon: icon,
        ..Default::default()
    };
    let wide_tip: Vec<u16> = tip.encode_utf16().collect();
    let copy_len = wide_tip.len().min(nid.szTip.len().saturating_sub(1));
    nid.szTip[..copy_len].copy_from_slice(&wide_tip[..copy_len]);
    nid.szTip[copy_len] = 0;

    let ok = unsafe { Shell_NotifyIconW(action, &nid) }.as_bool();
    if action == NIM_ADD {
        if ok {
            tracing::info!("system tray icon registered");
        } else {
            tracing::warn!(
                "Shell_NotifyIconW(NIM_ADD) failed (no interactive taskbar on current desktop?)"
            );
        }
    }
    ok
}

fn shell_notify_delete(hwnd: HWND) -> bool {
    let nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_ICON_ID,
        ..Default::default()
    };
    unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) }.as_bool()
}

fn load_provider_icon() -> Option<HICON> {
    let exe_path = std::env::current_exe().ok()?;
    let exe_dir = exe_path.parent()?;
    let icon_path = exe_dir.join("assets").join("provider.ico");
    if !icon_path.is_file() {
        return None;
    }

    let path_w: Vec<u16> = icon_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let cx_raw = unsafe { GetSystemMetrics(SM_CXSMICON) };
    let cy_raw = unsafe { GetSystemMetrics(SM_CYSMICON) };
    let cx = if cx_raw > 0 { cx_raw } else { 32 };
    let cy = if cy_raw > 0 { cy_raw } else { 32 };

    let handle = unsafe {
        LoadImageW(
            None,
            PCWSTR(path_w.as_ptr()),
            IMAGE_ICON,
            cx,
            cy,
            LR_LOADFROMFILE,
        )
    }
    .ok()?;
    if handle.is_invalid() {
        return None;
    }
    Some(HICON(handle.0))
}

fn create_badge_icon(badge: TrayBadge) -> Result<HICON, String> {
    const W: usize = 32;
    const H: usize = 32;
    let color = badge.bgra();
    let mut pixels = vec![0u8; W * H * 4];
    let mask_stride = W.div_ceil(16) * 2;
    let mut mask_bits = vec![0xFFu8; mask_stride * H];

    for y in 0..H {
        for x in 0..W {
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * W + x) * 4;
            if dist <= 13.0 {
                // Crisp outer ring + bright core
                if dist >= 10.4 {
                    pixels[idx..idx + 4].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
                } else {
                    pixels[idx..idx + 4].copy_from_slice(&color);
                }
            }
            if pixels[idx + 3] > 0 {
                mask_bits[y * mask_stride + (x / 8)] &= !(1u8 << (7 - (x % 8)));
            }
        }
    }

    let color_bmp: HBITMAP = unsafe {
        CreateBitmap(
            W as i32,
            H as i32,
            1,
            32,
            Some(pixels.as_ptr().cast()),
        )
    };
    if color_bmp.is_invalid() {
        return Err("CreateBitmap(color) failed".to_string());
    }

    let mask_bmp: HBITMAP = unsafe {
        CreateBitmap(
            W as i32,
            H as i32,
            1,
            1,
            Some(mask_bits.as_ptr().cast()),
        )
    };
    if mask_bmp.is_invalid() {
        unsafe {
            let _ = DeleteObject(color_bmp);
        }
        return Err("CreateBitmap(mask) failed".to_string());
    }

    let ii = ICONINFO {
        fIcon: BOOL(1),
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask_bmp,
        hbmColor: color_bmp,
    };
    let icon = unsafe { CreateIconIndirect(&ii) };
    unsafe {
        let _ = DeleteObject(color_bmp);
        let _ = DeleteObject(mask_bmp);
    }
    icon.map_err(|e| format!("CreateIconIndirect failed: {e}"))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_badge_icon_creates_valid_icons_for_all_variants() {
        for badge in [
            TrayBadge::Ok,
            TrayBadge::Syncing,
            TrayBadge::Paused,
            TrayBadge::Error,
        ] {
            let icon = create_badge_icon(badge).expect("create_badge_icon should succeed");
            assert!(!icon.is_invalid(), "HICON should be valid");
            unsafe {
                DestroyIcon(icon).expect("DestroyIcon should succeed");
            }
        }
    }
}
