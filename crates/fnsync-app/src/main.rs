//! Native ARM64 `fnsync-app.exe` entry point.
//!
//! Enforces strict power and memory discipline:
//! - `tokio` multi-thread runtime capped at `worker_threads(2)` and `max_blocking_threads(4)`.
//! - Blocking Win32 `Shell_NotifyIconW` tray loop on the main thread (0% idle CPU).
//! - On-demand `axum` web dashboard opened in the system browser via `ShellExecuteW` only when requested.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;

use fnsync_app::app::AppInstance;
use fnsync_app::config::{CliArgs, RuntimeConfig};
use fnsync_app::logging::init_logging;
use fnsync_app::tray::run_tray_loop;
use fnsync_app::web::open_url_in_browser;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Console::{
    AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
};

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
            eprintln!("error: {err}\n\n{}", CliArgs::usage());
            std::process::exit(2);
        }
    };

    if cli.help {
        println!("{}", CliArgs::usage());
        return;
    }

    let config = RuntimeConfig::from_cli(cli);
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
            eprintln!("failed to build tokio runtime: {err}");
            std::process::exit(1);
        }
    };

    let handle = runtime.handle().clone();
    let app = match runtime.block_on(AppInstance::start(config.clone(), handle.clone())) {
        Ok(app) => app,
        Err(err) => {
            eprintln!("failed to start fnsync-app: {err}");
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
