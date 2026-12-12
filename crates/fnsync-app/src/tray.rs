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
use windows::Win32::Foundation::{BOOL, HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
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
    GetMessageW, GetSystemMetrics, GetWindowLongPtrW, IsWindow, KillTimer, LoadImageW,
    PostMessageW, PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SetForegroundWindow,
    SetTimer, SetWindowLongPtrW, ShowWindow, TrackPopupMenu, TranslateMessage, UnregisterClassW,
    CREATESTRUCTW, GWLP_USERDATA, HICON, ICONINFO, IMAGE_ICON, LR_LOADFROMFILE, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, MSG, SM_CXSMICON, SM_CYSMICON, SW_RESTORE, TPM_BOTTOMALIGN,
    TPM_LEFTALIGN, TPM_RIGHTBUTTON, WINDOW_EX_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU,
    WM_CREATE, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NCDESTROY, WM_NULL, WM_RBUTTONUP,
    WM_TIMER, WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
};

use crate::web::{open_url_in_browser, status_label};

const TRAY_ICON_ID: u32 = 1;
const WM_APP_TRAY: u32 = WM_APP + 1;
const WM_APP_UPDATE_STATUS: u32 = WM_APP + 2;
const WM_APP_EXIT: u32 = WM_APP + 3;

const TIMER_SINGLE_CLICK: usize = 1;
const TIMER_TRAY_ANIM: usize = 2;
const SINGLE_CLICK_DELAY_MS: u32 = 220;
const TRAY_ANIM_INTERVAL_MS: u32 = 180;
const TRAY_ANIM_FRAME_COUNT: usize = 4;
const MAIN_WINDOW_TITLE: &str = "飞牛同步";
const BAR_WINDOW_TITLE: &str = "飞牛同步状态";
const TRAY_WINDOW_CLASS: &str = "FnSyncArm64TrayWindow";
const TRAY_WINDOW_TITLE: &str = "FnSync ARM64";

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
    let title_w = to_wide_null(MAIN_WINDOW_TITLE);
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
            SyncTotalStatus::Paused | SyncTotalStatus::LockedWaiting => Self::Paused,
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

fn is_syncing_status(s: SyncTotalStatus) -> bool {
    matches!(s, SyncTotalStatus::Syncing | SyncTotalStatus::Connecting)
}

fn hicon_from_raw(raw: isize) -> HICON {
    HICON(raw as *mut core::ffi::c_void)
}

fn destroy_hicons(icons: &[HICON]) {
    for &icon in icons {
        if !icon.is_invalid() {
            unsafe {
                let _ = DestroyIcon(icon);
            }
        }
    }
}

struct TraySnapshot {
    current_status: AtomicU8,
    paused_all: AtomicBool,
}

impl TraySnapshot {
    fn new(total: SyncTotalStatus, paused: bool) -> Self {
        Self {
            current_status: AtomicU8::new(total as i32 as u8),
            paused_all: AtomicBool::new(paused),
        }
    }

    fn store(&self, total: SyncTotalStatus, paused: bool) {
        self.current_status
            .store(total as i32 as u8, Ordering::Release);
        self.paused_all.store(paused, Ordering::Release);
    }

    fn sync_status(&self) -> SyncTotalStatus {
        let raw = self.current_status.load(Ordering::Acquire) as i32;
        SyncTotalStatus::try_from(raw).unwrap_or(SyncTotalStatus::NoTask)
    }

    fn paused_all(&self) -> bool {
        self.paused_all.load(Ordering::Acquire)
    }
}

async fn fetch_tray_snapshot(engine: &SyncEngine) -> (SyncTotalStatus, bool) {
    let summary = engine.get_global_status().await;
    let total = SyncTotalStatus::from_global_status(&summary);
    let paused = summary.task_count > 0 && summary.paused_count == summary.task_count;
    (total, paused)
}

struct RegisteredClassGuard {
    class_name: Vec<u16>,
    hinstance: HINSTANCE,
}

impl Drop for RegisteredClassGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = UnregisterClassW(PCWSTR(self.class_name.as_ptr()), self.hinstance);
        }
    }
}

struct TrayContext {
    engine: Arc<SyncEngine>,
    runtime: tokio::runtime::Handle,
    dashboard_url: String,
    shutdown_notify: Arc<Notify>,
    snapshot: Arc<TraySnapshot>,
    syncing_active: AtomicBool,
    anim_frame: AtomicU8,
    last_click_x: AtomicI32,
    last_click_y: AtomicI32,
    started_at: Instant,
    last_dblclk_ms: AtomicU64,
    taskbar_created_msg: u32,
    icons: [AtomicIsize; 4],
    anim_icons: [AtomicIsize; TRAY_ANIM_FRAME_COUNT],
}

impl TrayContext {
    fn now_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64 + 1
    }

    fn sync_status(&self) -> SyncTotalStatus {
        self.snapshot.sync_status()
    }

    fn current_icon(&self) -> HICON {
        let badge = TrayBadge::from_total_status(self.sync_status()) as usize;
        hicon_from_raw(self.icons[badge].load(Ordering::Acquire))
    }

    fn anim_icon(&self, frame_idx: usize) -> HICON {
        let idx = frame_idx % TRAY_ANIM_FRAME_COUNT;
        hicon_from_raw(self.anim_icons[idx].load(Ordering::Acquire))
    }

    fn active_display_icon(&self) -> HICON {
        if self.syncing_active.load(Ordering::Acquire) {
            self.anim_icon(self.anim_frame.load(Ordering::Acquire) as usize)
        } else {
            self.current_icon()
        }
    }

    fn destroy_all_icons(&self) {
        for slot in self.icons.iter().chain(self.anim_icons.iter()) {
            let raw = slot.swap(0, Ordering::AcqRel);
            if raw != 0 {
                destroy_hicons(&[hicon_from_raw(raw)]);
            }
        }
    }

    fn tooltip_text(&self) -> String {
        format!("{TRAY_WINDOW_TITLE} — {}", status_label(self.sync_status()))
    }

    fn toggle_pause_all(&self) {
        let should_resume = self.snapshot.paused_all();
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
        self.destroy_all_icons();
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

fn load_badge_icons() -> Result<[HICON; 4], String> {
    let mut created = Vec::with_capacity(4);
    let res = (|| {
        let ok_icon = match load_provider_icon() {
            Some(icon) => icon,
            None => create_badge_icon(TrayBadge::Ok)?,
        };
        created.push(ok_icon);
        for badge in [TrayBadge::Syncing, TrayBadge::Paused, TrayBadge::Error] {
            created.push(create_badge_icon(badge)?);
        }
        Ok([created[0], created[1], created[2], created[3]])
    })();
    if res.is_err() {
        destroy_hicons(&created);
    }
    res
}

/// Runs the Win32 tray message loop on the calling thread until Exit or `shutdown_notify`.
pub fn run_tray_loop(
    engine: Arc<SyncEngine>,
    runtime: tokio::runtime::Handle,
    dashboard_url: String,
    shutdown_notify: Arc<Notify>,
) -> Result<(), String> {
    enable_per_monitor_v2_dpi_awareness();
    let icons = load_badge_icons()?;
    let anim_icons = match load_sync_anim_frames() {
        Ok(frames) => frames,
        Err(e) => {
            destroy_hicons(&icons);
            return Err(e);
        }
    };

    let taskbar_created_msg = unsafe {
        RegisterWindowMessageW(PCWSTR(to_wide_null("TaskbarCreated").as_ptr()))
    };

    let (init_total, init_paused) = runtime.block_on(fetch_tray_snapshot(&engine));
    let snapshot = Arc::new(TraySnapshot::new(init_total, init_paused));

    let ctx = Box::new(TrayContext {
        engine: Arc::clone(&engine),
        runtime: runtime.clone(),
        dashboard_url,
        shutdown_notify: Arc::clone(&shutdown_notify),
        snapshot: Arc::clone(&snapshot),
        syncing_active: AtomicBool::new(false),
        anim_frame: AtomicU8::new(0),
        last_click_x: AtomicI32::new(0),
        last_click_y: AtomicI32::new(0),
        started_at: Instant::now(),
        last_dblclk_ms: AtomicU64::new(0),
        taskbar_created_msg,
        icons: icons.map(|ic| AtomicIsize::new(ic.0 as isize)),
        anim_icons: anim_icons.map(|ic| AtomicIsize::new(ic.0 as isize)),
    });

    let hmodule = unsafe { GetModuleHandleW(None) }
        .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
    let hinstance: HINSTANCE = hmodule.into();
    let class_name = to_wide_null(TRAY_WINDOW_CLASS);

    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(tray_wnd_proc),
        hInstance: hinstance,
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };
    let atom = unsafe { RegisterClassExW(&wc) };
    if atom == 0 {
        return Err("RegisterClassExW failed".to_string());
    }
    let class_guard = RegisteredClassGuard {
        class_name: class_name.clone(),
        hinstance,
    };

    let ctx_ptr = Box::into_raw(ctx);
    let title_w = to_wide_null(TRAY_WINDOW_TITLE);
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
                    let updated = match ev {
                        Ok(fnsync_core::EngineEvent::GlobalStatusUpdated { total_status, summary }) => {
                            let paused = summary.task_count > 0 && summary.paused_count == summary.task_count;
                            snapshot.store(total_status, paused);
                            true
                        }
                        Ok(fnsync_core::EngineEvent::TaskStatusChanged { .. })
                        | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            let (total, paused) = fetch_tray_snapshot(&engine).await;
                            snapshot.store(total, paused);
                            true
                        }
                        Ok(_) => false,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    if updated {
                        let raw = bridge_hwnd.load(Ordering::Acquire);
                        if raw != 0 {
                            let h = HWND(raw as *mut core::ffi::c_void);
                            unsafe {
                                let _ = PostMessageW(h, WM_APP_UPDATE_STATUS, WPARAM(0), LPARAM(0));
                            }
                        }
                    }
                }
            }
        }
    });

    let mut msg = MSG::default();
    while unsafe { GetMessageW(&mut msg, None, 0, 0) }.0 > 0 {
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    hwnd_raw.store(0, Ordering::Release);
    updater_task.abort();
    shutdown_notify.notify_waiters();

    if unsafe { IsWindow(hwnd) }.as_bool() {
        let _ = unsafe { DestroyWindow(hwnd) };
    }

    unsafe {
        drop(Box::from_raw(ctx_ptr));
    }
    drop(class_guard);
    Ok(())
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tray_wnd_proc_inner(hwnd, msg, wparam, lparam)
        })) {
            Ok(res) => res,
            Err(_) => {
                tracing::error!(msg, "panic inside tray_wnd_proc safely contained");
                LRESULT(0)
            }
        }
    }))
    .unwrap_or(LRESULT(0))
}

unsafe fn tray_wnd_proc_inner(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = &*(lparam.0 as *const CREATESTRUCTW);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
        if let Some(ctx) = get_ctx(hwnd) {
            if is_syncing_status(ctx.sync_status()) {
                ctx.syncing_active.store(true, Ordering::Release);
                ctx.anim_frame.store(0, Ordering::Release);
                let _ = shell_notify_add_or_modify(
                    hwnd,
                    NIM_ADD,
                    ctx.anim_icon(0),
                    &ctx.tooltip_text(),
                );
                let _ = SetTimer(hwnd, TIMER_TRAY_ANIM, TRAY_ANIM_INTERVAL_MS, None);
                tracing::info!("tray sync animation started");
            } else {
                let _ = shell_notify_add_or_modify(
                    hwnd,
                    NIM_ADD,
                    ctx.current_icon(),
                    &ctx.tooltip_text(),
                );
            }
        }
        return LRESULT(0);
    }

    if msg == WM_NCDESTROY {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    let Some(ctx) = get_ctx(hwnd) else {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    };

    if ctx.taskbar_created_msg != 0 && msg == ctx.taskbar_created_msg {
        let _ = shell_notify_add_or_modify(
            hwnd,
            NIM_ADD,
            ctx.active_display_icon(),
            &ctx.tooltip_text(),
        );
        return LRESULT(0);
    }

    match msg {
        WM_APP_UPDATE_STATUS => {
            let should_animate = is_syncing_status(ctx.sync_status());
            let was_active = ctx.syncing_active.swap(should_animate, Ordering::AcqRel);
            let icon = match (was_active, should_animate) {
                (false, true) => {
                    ctx.anim_frame.store(0, Ordering::Release);
                    let _ = SetTimer(hwnd, TIMER_TRAY_ANIM, TRAY_ANIM_INTERVAL_MS, None);
                    tracing::info!("tray sync animation started");
                    ctx.anim_icon(0)
                }
                (true, true) => ctx.anim_icon(ctx.anim_frame.load(Ordering::Acquire) as usize),
                (true, false) => {
                    let _ = KillTimer(hwnd, TIMER_TRAY_ANIM);
                    tracing::info!("tray sync animation stopped");
                    ctx.current_icon()
                }
                (false, false) => ctx.current_icon(),
            };
            let _ = shell_notify_add_or_modify(hwnd, NIM_MODIFY, icon, &ctx.tooltip_text());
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
            } else if wparam.0 == TIMER_TRAY_ANIM && ctx.syncing_active.load(Ordering::Acquire) {
                let next_frame =
                    (ctx.anim_frame.load(Ordering::Acquire) as usize + 1) % TRAY_ANIM_FRAME_COUNT;
                ctx.anim_frame.store(next_frame as u8, Ordering::Release);
                let _ = shell_notify_add_or_modify(
                    hwnd,
                    NIM_MODIFY,
                    ctx.anim_icon(next_frame),
                    &ctx.tooltip_text(),
                );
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
            let _ = KillTimer(hwnd, TIMER_SINGLE_CLICK);
            let _ = KillTimer(hwnd, TIMER_TRAY_ANIM);
            ctx.syncing_active.store(false, Ordering::Release);
            let _ = shell_notify_delete(hwnd);
            ctx.destroy_all_icons();
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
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
    let toggle_text = to_wide_null(if ctx.snapshot.paused_all() {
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

fn load_asset_icon(file_name: &str) -> Option<HICON> {
    let exe_path = std::env::current_exe().ok()?;
    let exe_dir = exe_path.parent()?;
    let icon_path = exe_dir.join("assets").join(file_name);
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

fn load_provider_icon() -> Option<HICON> {
    load_asset_icon("provider.ico")
}

fn load_sync_anim_frames() -> Result<[HICON; TRAY_ANIM_FRAME_COUNT], String> {
    let mut loaded: Vec<HICON> = Vec::with_capacity(TRAY_ANIM_FRAME_COUNT);
    for idx in 0..TRAY_ANIM_FRAME_COUNT {
        if let Some(icon) = load_asset_icon(&format!("tray_anim_{idx}.ico")) {
            loaded.push(icon);
        } else {
            // Fall back as a complete 4-frame set so animation remains visually consistent.
            destroy_hicons(&loaded);
            let mut frames = [HICON::default(); TRAY_ANIM_FRAME_COUNT];
            for (f_idx, slot) in frames.iter_mut().enumerate() {
                match create_sync_anim_frame(f_idx) {
                    Ok(icon) => *slot = icon,
                    Err(e) => {
                        destroy_hicons(&frames[..f_idx]);
                        return Err(e);
                    }
                }
            }
            return Ok(frames);
        }
    }
    Ok([loaded[0], loaded[1], loaded[2], loaded[3]])
}

fn render_sync_anim_pixels(frame_idx: usize) -> Vec<u8> {
    const W: usize = 32;
    const H: usize = 32;
    let mut pixels = vec![0u8; W * H * 4];
    let frame = frame_idx % TRAY_ANIM_FRAME_COUNT;
    let start_angle = (frame as f32) * std::f32::consts::FRAC_PI_2 - std::f32::consts::FRAC_PI_2;
    let active_arc_span = std::f32::consts::PI * 1.15;

    for y in 0..H {
        for x in 0..W {
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * W + x) * 4;
            if (12.0..=13.5).contains(&dist) || (5.5..7.0).contains(&dist) {
                pixels[idx..idx + 4].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
            } else if (7.0..12.0).contains(&dist) {
                let theta = dy.atan2(dx);
                let diff = (theta - start_angle).rem_euclid(std::f32::consts::TAU);
                if diff <= active_arc_span {
                    // FnSync blue (#3b82f6 in BGRA) for the rotating arc
                    pixels[idx..idx + 4].copy_from_slice(&[0xf6, 0x82, 0x3b, 0xff]);
                } else {
                    // Subtle slate track (#b0bcc8 in BGRA)
                    pixels[idx..idx + 4].copy_from_slice(&[0xc8, 0xbc, 0xb0, 0xff]);
                }
            }
        }
    }
    pixels
}

fn create_sync_anim_frame(frame_idx: usize) -> Result<HICON, String> {
    let pixels = render_sync_anim_pixels(frame_idx);
    create_argb_icon_from_pixels(32, 32, &pixels)
}

fn create_badge_icon(badge: TrayBadge) -> Result<HICON, String> {
    const W: usize = 32;
    const H: usize = 32;
    let color = badge.bgra();
    let mut pixels = vec![0u8; W * H * 4];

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
        }
    }

    create_argb_icon_from_pixels(W, H, &pixels)
}

fn create_argb_icon_from_pixels(w: usize, h: usize, pixels: &[u8]) -> Result<HICON, String> {
    let mask_stride = w.div_ceil(16) * 2;
    let mut mask_bits = vec![0xFFu8; mask_stride * h];
    for y in 0..h {
        for x in 0..w {
            let idx = (y * w + x) * 4;
            if pixels[idx + 3] > 0 {
                mask_bits[y * mask_stride + (x / 8)] &= !(1u8 << (7 - (x % 8)));
            }
        }
    }

    let color_bmp: HBITMAP = unsafe {
        CreateBitmap(
            w as i32,
            h as i32,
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
            w as i32,
            h as i32,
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

    #[test]
    fn create_sync_anim_frame_returns_distinct_valid_icons() {
        let mut icons = Vec::with_capacity(TRAY_ANIM_FRAME_COUNT);
        let mut handles = std::collections::HashSet::new();
        let mut bitmaps = std::collections::HashSet::new();
        for idx in 0..TRAY_ANIM_FRAME_COUNT {
            let pixels = render_sync_anim_pixels(idx);
            assert!(
                bitmaps.insert(pixels),
                "frame {idx} pixel buffer should be distinct"
            );
            let icon = create_sync_anim_frame(idx).expect("create_sync_anim_frame should succeed");
            assert!(!icon.is_invalid(), "frame {idx} HICON should be valid");
            assert!(
                handles.insert(icon.0 as isize),
                "frame {idx} HICON handle should be distinct"
            );
            icons.push(icon);
        }
        for icon in icons {
            unsafe {
                DestroyIcon(icon).expect("DestroyIcon should succeed");
            }
        }
    }
}
