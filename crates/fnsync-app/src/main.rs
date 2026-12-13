//! Windows ARM64/x64 `fnsync-app.exe` entry point.
//!
//! Enforces strict power and memory discipline:
//! - `tokio` multi-thread runtime capped at `worker_threads(2)` and `max_blocking_threads(4)`.
//! - Blocking Win32 `Shell_NotifyIconW` tray loop on the main thread (0% idle CPU).
//! - On-demand `axum` web dashboard opened in the system browser via `ShellExecuteW` only when requested.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use fnsync_app::app::AppInstance;
use fnsync_app::config::{CliArgs, RuntimeConfig, DEFAULT_PRODUCTION_PORT};
use fnsync_app::logging::init_logging;
use fnsync_app::tray::{open_gui_or_dashboard, run_tray_loop};
use fnsync_app::web::open_url_in_browser;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows::Win32::System::Console::{
    AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
};
use windows::Win32::System::Threading::CreateMutexW;

struct SingleInstanceGuard(HANDLE);

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn normalize_data_dir_key(data_dir: &Path) -> String {
    let resolved = std::fs::canonicalize(data_dir).unwrap_or_else(|_| {
        if data_dir.is_relative() {
            std::env::current_dir()
                .map(|cwd| cwd.join(data_dir))
                .unwrap_or_else(|_| data_dir.to_path_buf())
        } else {
            data_dir.to_path_buf()
        }
    });
    let raw = resolved.to_string_lossy().replace('/', "\\");
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn acquire_data_dir_mutex(data_dir: &Path) -> Result<Option<SingleInstanceGuard>, String> {
    let key = normalize_data_dir_key(data_dir);
    let mutex_name = format!("Local\\FnSyncApp_Instance_{:016x}", fnv1a_64(key.as_bytes()));
    let wide: Vec<u16> = mutex_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe { CreateMutexW(None, false, PCWSTR(wide.as_ptr())) }
        .map_err(|e| format!("CreateMutexW({mutex_name}) failed: {e}"))?;
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Ok(None);
    }
    Ok(Some(SingleInstanceGuard(handle)))
}

fn attach_parent_console_if_needed() {
    unsafe {
        let out = GetStdHandle(STD_OUTPUT_HANDLE);
        let has_handle = out.is_ok_and(|h| h != HANDLE::default() && !h.is_invalid());
        if !has_handle {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn main() {
    attach_parent_console_if_needed();

    let cli = match CliArgs::from_env() {
        Ok(c) => c,
        Err(err) => {
            let _ = writeln!(
                std::io::stderr().lock(),
                "error: {err}\n\n{}",
                CliArgs::usage()
            );
            std::process::exit(2);
        }
    };

    if cli.help {
        let _ = writeln!(std::io::stdout().lock(), "{}", CliArgs::usage());
        return;
    }

    let config = RuntimeConfig::from_cli(cli);

    let _instance_guard = if !config.isolated {
        match acquire_data_dir_mutex(&config.data_dir) {
            Ok(Some(guard)) => Some(guard),
            Ok(None) => {
                if !config.no_tray {
                    let port = if config.port != 0 {
                        config.port
                    } else {
                        DEFAULT_PRODUCTION_PORT
                    };
                    let url = format!("http://127.0.0.1:{port}/");
                    let _ = open_gui_or_dashboard(&url);
                }
                return;
            }
            Err(err) => {
                let _ = writeln!(std::io::stderr().lock(), "warning: {err}");
                None
            }
        }
    } else {
        None
    };

    init_logging(Some(&config.log_path()));

    std::panic::set_hook(Box::new(|info| {
        let current = std::thread::current();
        let thread_name = current.name().unwrap_or("unnamed");
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown>".to_string());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_string()
        };
        let bt = std::backtrace::Backtrace::force_capture();
        tracing::error!(
            thread = thread_name,
            location = %location,
            payload = %payload,
            backtrace = %bt,
            "unhandled panic captured"
        );
    }));

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let _ = writeln!(
                std::io::stderr().lock(),
                "failed to build tokio runtime: {err}"
            );
            std::process::exit(1);
        }
    };

    let handle = runtime.handle().clone();
    let app = match runtime.block_on(AppInstance::start(config.clone(), handle.clone())) {
        Ok(app) => app,
        Err(err) => {
            tracing::error!("failed to start fnsync-app: {err}");
            let _ = writeln!(std::io::stderr().lock(), "failed to start fnsync-app: {err}");
            std::process::exit(1);
        }
    };

    if config.open_browser {
        if let Err(err) = open_url_in_browser(&app.dashboard_url()) {
            tracing::warn!("failed to open browser on startup: {err}");
        }
    }

    // Install Ctrl+C / termination watcher so headless or tray mode shuts down cleanly.
    let shutdown_for_signal = Arc::clone(&app.shutdown_notify);
    runtime.spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            shutdown_for_signal.notify_waiters();
        }
    });

    if config.no_tray {
        runtime.block_on(app.shutdown_notify.notified());
    } else if let Err(err) = run_tray_loop(
        Arc::clone(&app.engine),
        handle,
        app.dashboard_url(),
        Arc::clone(&app.shutdown_notify),
    ) {
        tracing::error!("tray loop exited with error: {err}");
        app.shutdown_notify.notify_waiters();
    }

    if let Err(err) = runtime.block_on(app.shutdown()) {
        tracing::error!("shutdown error: {err}");
        std::process::exit(1);
    }
}
