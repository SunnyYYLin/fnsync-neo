//! `fnsync-app` library modules: CLI config, logging, autostart, CFAPI<->Core bridge,
//! local `axum` Web Dashboard, Win32 system tray, and application lifecycle.

pub mod app;
pub mod autostart;
pub mod bridge;
pub mod config;
pub mod logging;
pub mod tray;
pub mod web;
