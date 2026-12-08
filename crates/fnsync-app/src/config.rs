//! CLI argument parsing and isolated/production runtime configuration for `fnsync-app`.

use std::path::PathBuf;

use fnsync_proto::CONTEXT_MENU_PIPE_NAME;

/// Default HTTP dashboard port used in production mode when `--port` is omitted.
pub const DEFAULT_PRODUCTION_PORT: u16 = 18765;

/// Parsed CLI options for `fnsync-app.exe`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CliArgs {
    /// Custom data directory (`--data-dir <path>`).
    pub data_dir: Option<PathBuf>,
    /// Local HTTP dashboard port (`--port <u16>`, `0` = ephemeral).
    pub port: u16,
    /// Whether `--port` was explicitly provided on the command line.
    pub port_specified: bool,
    /// Custom named pipe path or name (`--pipe-name <name>`).
    pub pipe_name: Option<String>,
    /// Isolated mode (`--isolated`): temp/custom data dir, custom pipe, no registry/SyncRoot/autostart side effects.
    pub isolated: bool,
    /// Headless mode (`--no-tray`): disables Win32 system tray icon and message loop.
    pub no_tray: bool,
    /// Enable Windows user Run-key autostart (`--autostart`, ignored in `--isolated` mode).
    pub autostart: bool,
    /// Open the local web dashboard in the default browser on startup (`--open`).
    pub open_browser: bool,
    /// Explicit fallback SyncRoot AUMID override (`--aumid <val>`).
    pub explicit_aumid: Option<String>,
    /// Explicit SyncRoot ID prefix override (`--sync-root-prefix <val>`).
    pub sync_root_prefix: Option<String>,
    /// Print CLI help and exit (`--help` / `-h`).
    pub help: bool,
}

impl CliArgs {
    /// Parses command-line arguments from `std::env::args()`.
    pub fn from_env() -> Result<Self, String> {
        Self::parse(std::env::args().skip(1))
    }

    /// Parses an arbitrary iterator of CLI arguments (testable without process args).
    pub fn parse<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut out = Self::default();
        let mut iter = args.into_iter().map(Into::into);

        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--help" | "-h" => out.help = true,
                "--isolated" => out.isolated = true,
                "--no-tray" => out.no_tray = true,
                "--autostart" => out.autostart = true,
                "--open" => out.open_browser = true,
                "--data-dir" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--data-dir requires a path argument".to_string())?;
                    out.data_dir = Some(PathBuf::from(val));
                }
                "--port" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--port requires a u16 argument".to_string())?;
                    out.port = val
                        .parse::<u16>()
                        .map_err(|e| format!("invalid --port '{val}': {e}"))?;
                    out.port_specified = true;
                }
                "--pipe-name" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--pipe-name requires a name argument".to_string())?;
                    out.pipe_name = Some(val);
                }
                "--aumid" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--aumid requires an AUMID argument".to_string())?;
                    out.explicit_aumid = Some(val);
                }
                "--sync-root-prefix" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--sync-root-prefix requires a prefix argument".to_string())?;
                    out.sync_root_prefix = Some(val);
                }
                other if other.starts_with("--data-dir=") => {
                    out.data_dir = Some(PathBuf::from(&other["--data-dir=".len()..]));
                }
                other if other.starts_with("--port=") => {
                    let raw = &other["--port=".len()..];
                    out.port = raw
                        .parse::<u16>()
                        .map_err(|e| format!("invalid --port '{raw}': {e}"))?;
                    out.port_specified = true;
                }
                other if other.starts_with("--pipe-name=") => {
                    out.pipe_name = Some(other["--pipe-name=".len()..].to_string());
                }
                other if other.starts_with("--aumid=") => {
                    out.explicit_aumid = Some(other["--aumid=".len()..].to_string());
                }
                other if other.starts_with("--sync-root-prefix=") => {
                    out.sync_root_prefix = Some(other["--sync-root-prefix=".len()..].to_string());
                }
                unknown => {
                    return Err(format!("unknown CLI argument: {unknown}"));
                }
            }
        }

        Ok(out)
    }

    /// Returns CLI usage text.
    pub fn usage() -> &'static str {
        "fnsync-app.exe [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --data-dir <path>           Directory for fnsync_state.sqlite and runtime logs\n\
           --port <u16>                Local dashboard HTTP port (0 = ephemeral; default 18765, or 0 under --isolated)\n\
           --pipe-name <name>          Context menu pipe name or \\\\.\\pipe\\... path\n\
           --aumid <val>               Explicit fallback SyncRoot AUMID override\n\
           --sync-root-prefix <val>    Explicit SyncRoot ID prefix override\n\
           --isolated                  Isolated mode (temp data dir, isolated pipe, no SyncRoot/registry side effects)\n\
           --no-tray                   Disable Win32 system tray icon\n\
           --autostart                 Register HKCU Run autostart (ignored under --isolated)\n\
           --open                      Open web dashboard in system browser at startup\n\
           -h, --help                  Show this help message"
    }
}

/// Resolved runtime configuration derived from [`CliArgs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Directory storing `fnsync_state.sqlite` and `fnsync.log`.
    pub data_dir: PathBuf,
    /// Requested HTTP bind port (`0` = ephemeral).
    pub port: u16,
    /// Full Windows named pipe path (`\\.\pipe\...`).
    pub pipe_name: String,
    /// Whether isolated mode is active.
    pub isolated: bool,
    /// Whether Win32 tray UI is disabled.
    pub no_tray: bool,
    /// Whether `--autostart` was requested (only applied if `!isolated`).
    pub autostart: bool,
    /// Whether to launch the browser on startup.
    pub open_browser: bool,
    /// Optional explicit fallback SyncRoot AUMID override.
    pub explicit_aumid: Option<String>,
    /// Optional SyncRoot ID prefix override.
    pub sync_root_prefix: Option<String>,
}

impl RuntimeConfig {
    /// Resolves defaults and path normalization from [`CliArgs`].
    pub fn from_cli(cli: CliArgs) -> Self {
        let pid = std::process::id();
        let data_dir = match cli.data_dir {
            Some(dir) => dir,
            None if cli.isolated => std::env::temp_dir().join(format!("fnsync-isolated-{pid}")),
            None => default_production_data_dir(),
        };

        let pipe_name = match cli.pipe_name {
            Some(ref name) => normalize_pipe_name(name),
            None if cli.isolated => format!(r"\\.\pipe\FnSyncContextMenu_isolated_{pid}"),
            None => CONTEXT_MENU_PIPE_NAME.to_string(),
        };

        let port = if cli.port_specified {
            cli.port
        } else if cli.isolated {
            0
        } else {
            DEFAULT_PRODUCTION_PORT
        };

        Self {
            data_dir,
            port,
            pipe_name,
            isolated: cli.isolated,
            no_tray: cli.no_tray,
            autostart: cli.autostart && !cli.isolated,
            open_browser: cli.open_browser,
            explicit_aumid: cli.explicit_aumid,
            sync_root_prefix: cli.sync_root_prefix,
        }
    }

    /// Returns the path to the unified WAL SQLite database (`fnsync_state.sqlite`).
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("fnsync_state.sqlite")
    }

    /// Returns the path to the lightweight text log file.
    pub fn log_path(&self) -> PathBuf {
        self.data_dir.join("fnsync.log")
    }
}

/// Normalizes a pipe name so bare names become `\\.\pipe\<name>`.
pub fn normalize_pipe_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with(r"\\.\pipe\") || trimmed.starts_with(r"\\?\pipe\") {
        trimmed.to_string()
    } else {
        format!(r"\\.\pipe\{}", trimmed.trim_start_matches('\\'))
    }
}

fn default_production_data_dir() -> PathBuf {
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("FnSync");
    }
    if let Some(roaming) = std::env::var_os("APPDATA") {
        return PathBuf::from(roaming).join("FnSync");
    }
    std::env::temp_dir().join("FnSync")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_config_port_defaults_and_overrides() {
        let prod_default = RuntimeConfig::from_cli(CliArgs::parse::<[&str; 0], &str>([]).unwrap());
        assert_eq!(prod_default.port, DEFAULT_PRODUCTION_PORT);
        assert!(!prod_default.isolated);

        let prod_ephemeral =
            RuntimeConfig::from_cli(CliArgs::parse(["--port", "0"]).unwrap());
        assert_eq!(prod_ephemeral.port, 0);

        let prod_custom =
            RuntimeConfig::from_cli(CliArgs::parse(["--port=19001"]).unwrap());
        assert_eq!(prod_custom.port, 19001);

        let iso_default =
            RuntimeConfig::from_cli(CliArgs::parse(["--isolated"]).unwrap());
        assert_eq!(iso_default.port, 0);
        assert!(iso_default.isolated);

        let iso_custom =
            RuntimeConfig::from_cli(CliArgs::parse(["--isolated", "--port", "20001"]).unwrap());
        assert_eq!(iso_custom.port, 20001);
        assert!(iso_custom.isolated);
    }
}
