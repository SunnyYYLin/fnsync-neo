//! Console CLI debugging utility for `fnsync-app.exe` and Windows Cloud Files state.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use fnsync_cfapi::pipe_server::send_pipe_request;
use fnsync_cfapi::placeholder::{get_placeholder_info, is_placeholder};
use fnsync_cfapi::CldApi;
use fnsync_proto::models::{
    CfInSyncState, CfPinState, MenuCommand, PipeMessage, PipeResponse, PlaceholderIdentity,
};
use serde::Serialize;

const DEFAULT_HTTP_PORT: u16 = 18765;
const DEFAULT_PIPE_NAME: &str = "FnSyncContextMenu_Arm64Test";
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, PartialEq, Eq)]
struct CliConfig {
    port: u16,
    pipe_name: String,
    command: Command,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TaskAction {
    Pause,
    Resume,
    Rescan,
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MenuAction {
    Ping,
    Query,
    Command(MenuCommand),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Command {
    Status,
    Accounts,
    Tasks,
    Task {
        action: TaskAction,
        id: i64,
    },
    LsNas {
        acc_id: i64,
        path: String,
    },
    LsLocal {
        path: String,
    },
    Logs {
        limit: Option<u64>,
    },
    CfState {
        path: PathBuf,
    },
    Menu {
        action: MenuAction,
        paths: Vec<String>,
    },
    Help,
}

#[derive(Debug, Serialize)]
struct CfStateReport {
    path: String,
    exists: bool,
    is_placeholder: bool,
    hydrated: Option<bool>,
    pin_state: Option<String>,
    in_sync_state: Option<String>,
    file_id: Option<i64>,
    identity: Option<PlaceholderIdentity>,
}

#[derive(Debug, PartialEq, Eq)]
struct HttpResponse {
    status: u16,
    reason: String,
    body: Vec<u8>,
}

fn usage() -> &'static str {
    "fnsync-ctl.exe [GLOBAL OPTIONS] <SUBCOMMAND>\n\
     \n\
     GLOBAL OPTIONS:\n\
       --port <u16>    Local fnsync-app HTTP port (default: 18765)\n\
       --pipe <name>   Context menu pipe name or \\\\.\\pipe\\... path (default: FnSyncContextMenu_Arm64Test)\n\
       -h, --help      Show this help message\n\
     \n\
     SUBCOMMANDS:\n\
       status                                         GET /api/status\n\
       accounts                                       GET /api/accounts\n\
       tasks                                          GET /api/tasks\n\
       task <pause|resume|rescan|delete> <id>         Manage a sync task\n\
       ls-nas <acc_id> [path]                         List NAS directory entries\n\
       ls-local [path]                                List local directory entries\n\
       logs [limit]                                   Query sync logs\n\
       cf-state <path>                                Inspect local CFAPI placeholder state\n\
       menu <ping|query|download|free_space|always_stay_local|cancel_always_stay_local> [path...]\n\
                                                      Send Named Pipe IPC request\n\
       help                                           Show this help message"
}

fn normalize_pipe_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--pipe requires a non-empty pipe name".to_string());
    }
    if trimmed.starts_with(r"\\.\pipe\") || trimmed.starts_with(r"\\?\pipe\") {
        Ok(trimmed.to_string())
    } else {
        Ok(format!(r"\\.\pipe\{}", trimmed.trim_start_matches('\\')))
    }
}

fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn parse_cli<I, S>(args: I) -> Result<CliConfig, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut port = DEFAULT_HTTP_PORT;
    let mut pipe_raw = DEFAULT_PIPE_NAME.to_string();
    let mut positional: Vec<String> = Vec::new();
    let mut after_double_dash = false;
    let mut help_flag = false;

    let mut iter = args.into_iter().map(Into::into);
    while let Some(arg) = iter.next() {
        if after_double_dash {
            positional.push(arg);
            continue;
        }
        match arg.as_str() {
            "--" => after_double_dash = true,
            "-h" | "--help" => {
                help_flag = true;
            }
            "--port" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--port requires a u16 value".to_string())?;
                port = val
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --port '{val}': {e}"))?;
            }
            other if other.starts_with("--port=") => {
                let val = &other["--port=".len()..];
                port = val
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --port '{val}': {e}"))?;
            }
            "--pipe" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--pipe requires a name value".to_string())?;
                if val.trim().is_empty() {
                    return Err("--pipe requires a non-empty pipe name".to_string());
                }
                pipe_raw = val;
            }
            other if other.starts_with("--pipe=") => {
                let val = &other["--pipe=".len()..];
                if val.trim().is_empty() {
                    return Err("--pipe requires a non-empty pipe name".to_string());
                }
                pipe_raw = val.to_string();
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option: {other}"));
            }
            _ => positional.push(arg),
        }
    }

    let pipe_name = normalize_pipe_name(&pipe_raw)?;

    if help_flag {
        return Ok(CliConfig {
            port,
            pipe_name,
            command: Command::Help,
        });
    }

    let Some(subcmd) = positional.first().map(String::as_str) else {
        return Err("missing subcommand (run with --help for usage)".to_string());
    };
    let rest = &positional[1..];

    let command = match subcmd {
        "help" => {
            if !rest.is_empty() {
                return Err("help does not take extra arguments".to_string());
            }
            Command::Help
        }
        "status" => {
            ensure_no_extra_args("status", rest)?;
            Command::Status
        }
        "accounts" => {
            ensure_no_extra_args("accounts", rest)?;
            Command::Accounts
        }
        "tasks" => {
            ensure_no_extra_args("tasks", rest)?;
            Command::Tasks
        }
        "task" => parse_task_subcommand(rest)?,
        "ls-nas" => parse_ls_nas_subcommand(rest)?,
        "ls-local" => parse_ls_local_subcommand(rest)?,
        "logs" => parse_logs_subcommand(rest)?,
        "cf-state" => parse_cf_state_subcommand(rest)?,
        "menu" => parse_menu_subcommand(rest)?,
        unknown => return Err(format!("unknown subcommand: {unknown}")),
    };

    Ok(CliConfig {
        port,
        pipe_name,
        command,
    })
}

fn ensure_no_extra_args(cmd: &str, rest: &[String]) -> Result<(), String> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(format!("{cmd} takes no positional arguments"))
    }
}

fn parse_task_subcommand(rest: &[String]) -> Result<Command, String> {
    if rest.len() != 2 {
        return Err("usage: task <pause|resume|rescan|delete> <id>".to_string());
    }
    let action = match rest[0].as_str() {
        "pause" => TaskAction::Pause,
        "resume" => TaskAction::Resume,
        "rescan" | "reload" => TaskAction::Rescan,
        "delete" => TaskAction::Delete,
        other => {
            return Err(format!(
                "invalid task action '{other}'; expected pause, resume, rescan, or delete"
            ));
        }
    };
    let id = rest[1]
        .parse::<i64>()
        .map_err(|e| format!("invalid task id '{}': {e}", rest[1]))?;
    if id <= 0 {
        return Err(format!("task id must be positive, got {id}"));
    }
    Ok(Command::Task { action, id })
}

fn parse_ls_nas_subcommand(rest: &[String]) -> Result<Command, String> {
    if rest.is_empty() || rest.len() > 2 {
        return Err("usage: ls-nas <acc_id> [path]".to_string());
    }
    let acc_id = rest[0]
        .parse::<i64>()
        .map_err(|e| format!("invalid acc_id '{}': {e}", rest[0]))?;
    if acc_id <= 0 {
        return Err(format!("acc_id must be positive, got {acc_id}"));
    }
    let path = rest.get(1).cloned().unwrap_or_default();
    Ok(Command::LsNas { acc_id, path })
}

fn parse_ls_local_subcommand(rest: &[String]) -> Result<Command, String> {
    if rest.len() > 1 {
        return Err("usage: ls-local [path]".to_string());
    }
    let path = rest.first().cloned().unwrap_or_default();
    Ok(Command::LsLocal { path })
}

fn parse_logs_subcommand(rest: &[String]) -> Result<Command, String> {
    if rest.len() > 1 {
        return Err("usage: logs [limit]".to_string());
    }
    let limit = match rest.first() {
        Some(raw) => {
            let n = raw
                .parse::<u64>()
                .map_err(|e| format!("invalid logs limit '{raw}': {e}"))?;
            if n == 0 {
                return Err("logs limit must be >= 1".to_string());
            }
            Some(n)
        }
        None => None,
    };
    Ok(Command::Logs { limit })
}

fn parse_cf_state_subcommand(rest: &[String]) -> Result<Command, String> {
    if rest.len() != 1 || rest[0].trim().is_empty() {
        return Err("usage: cf-state <path>".to_string());
    }
    Ok(Command::CfState {
        path: PathBuf::from(&rest[0]),
    })
}

fn parse_menu_subcommand(rest: &[String]) -> Result<Command, String> {
    let Some(raw_action) = rest.first().map(String::as_str) else {
        return Err(
            "usage: menu <ping|query|download|free_space|always_stay_local|cancel_always_stay_local> [path...]"
                .to_string(),
        );
    };
    let action = match raw_action {
        "ping" => MenuAction::Ping,
        "query" => MenuAction::Query,
        "download" => MenuAction::Command(MenuCommand::Download),
        "free_space" => MenuAction::Command(MenuCommand::FreeSpace),
        "always_stay_local" => MenuAction::Command(MenuCommand::AlwaysStayLocal),
        "cancel_always_stay_local" => MenuAction::Command(MenuCommand::CancelAlwaysStayLocal),
        other => return Err(format!("unknown menu action: {other}")),
    };
    let paths = rest[1..].to_vec();
    match action {
        MenuAction::Ping => {
            if !paths.is_empty() {
                return Err("menu ping does not accept file paths".to_string());
            }
        }
        MenuAction::Query | MenuAction::Command(_) => {
            if paths.is_empty() {
                return Err(format!("menu {raw_action} requires at least one path"));
            }
        }
    }
    Ok(Command::Menu { action, paths })
}

fn build_http_request_target(cmd: &Command) -> Option<(&'static str, String)> {
    match cmd {
        Command::Status => Some(("GET", "/api/status".to_string())),
        Command::Accounts => Some(("GET", "/api/accounts".to_string())),
        Command::Tasks => Some(("GET", "/api/tasks".to_string())),
        Command::Task { action, id } => match action {
            TaskAction::Pause => Some(("POST", format!("/api/tasks/{id}/pause"))),
            TaskAction::Resume => Some(("POST", format!("/api/tasks/{id}/resume"))),
            TaskAction::Rescan => Some(("POST", format!("/api/tasks/{id}/rescan"))),
            TaskAction::Delete => Some(("DELETE", format!("/api/tasks/{id}"))),
        },
        Command::LsNas { acc_id, path } => Some((
            "GET",
            format!(
                "/api/nas/ls?nas_acc_id={acc_id}&path={}",
                percent_encode(path)
            ),
        )),
        Command::LsLocal { path } => {
            Some(("GET", format!("/api/local/ls?path={}", percent_encode(path))))
        }
        Command::Logs { limit } => {
            let target = match limit {
                Some(n) => format!("/api/logs?limit={n}&page_size={n}"),
                None => "/api/logs".to_string(),
            };
            Some(("GET", target))
        }
        Command::CfState { .. } | Command::Menu { .. } | Command::Help => None,
    }
}

fn http_request(port: u16, method: &str, target: &str) -> Result<HttpResponse, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, HTTP_CONNECT_TIMEOUT)
        .map_err(|e| format!("failed to connect to http://127.0.0.1:{port}: {e}"))?;
    stream
        .set_read_timeout(Some(HTTP_READ_TIMEOUT))
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(HTTP_WRITE_TIMEOUT))
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    let extra_header = if method == "POST" {
        "Content-Length: 0\r\n"
    } else {
        ""
    };
    let req = format!(
        "{method} {target} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Connection: close\r\n\
         Accept: application/json\r\n\
         {extra_header}\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed to send HTTP request to 127.0.0.1:{port}: {e}"))?;

    read_http_response(stream)
}

fn read_http_response<R: Read>(reader: R) -> Result<HttpResponse, String> {
    let mut buf_reader = BufReader::new(reader);
    let mut header_bytes = Vec::new();
    loop {
        let prev_len = header_bytes.len();
        let n = buf_reader
            .read_until(b'\n', &mut header_bytes)
            .map_err(|e| format!("failed to read HTTP response headers: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF while reading HTTP response headers".to_string());
        }
        if header_bytes.len() > MAX_HTTP_HEADER_BYTES {
            return Err("HTTP response headers exceed maximum size".to_string());
        }
        let line = &header_bytes[prev_len..];
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }

    let header_str = String::from_utf8_lossy(&header_bytes);
    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP status line".to_string())?
        .trim_end_matches('\r');

    let mut parts = status_line.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| format!("malformed HTTP status line: {status_line}"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(format!("unsupported HTTP version in status line: {status_line}"));
    }
    let status_str = parts
        .next()
        .ok_or_else(|| format!("missing status code in HTTP status line: {status_line}"))?;
    let status = status_str
        .parse::<u16>()
        .map_err(|e| format!("invalid HTTP status code '{status_str}': {e}"))?;
    let reason = parts.next().unwrap_or("").to_string();

    let mut headers = HashMap::new();
    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let val = value.trim().to_string();
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    let body = if status == 204 || status == 304 {
        Vec::new()
    } else if is_chunked {
        read_chunked_body(&mut buf_reader)?
    } else if let Some(cl_str) = headers.get("content-length") {
        let len = cl_str
            .trim()
            .parse::<usize>()
            .map_err(|e| format!("invalid Content-Length '{cl_str}': {e}"))?;
        let mut body = vec![0u8; len];
        buf_reader
            .read_exact(&mut body)
            .map_err(|e| format!("failed to read {len}-byte HTTP body: {e}"))?;
        body
    } else {
        let mut body = Vec::new();
        buf_reader
            .read_to_end(&mut body)
            .map_err(|e| format!("failed to read HTTP body until EOF: {e}"))?;
        body
    };

    Ok(HttpResponse {
        status,
        reason,
        body,
    })
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| format!("failed to read HTTP chunk size: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF in HTTP chunked body".to_string());
        }
        let hex_part = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|e| format!("invalid HTTP chunk size '{hex_part}': {e}"))?;

        if chunk_len == 0 {
            // Drain optional trailer headers until terminating empty line or EOF.
            loop {
                let mut trailer = String::new();
                let t = reader
                    .read_line(&mut trailer)
                    .map_err(|e| format!("failed to read HTTP chunk trailers: {e}"))?;
                if t == 0 || trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            break;
        }

        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..start + chunk_len])
            .map_err(|e| format!("failed to read HTTP chunk payload ({chunk_len} bytes): {e}"))?;

        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("failed to read HTTP chunk CRLF: {e}"))?;
        if &crlf != b"\r\n" {
            return Err("malformed HTTP chunk terminator (expected CRLF)".to_string());
        }
    }
    Ok(out)
}

fn format_body_for_display(body: &[u8]) -> String {
    if body.is_empty() {
        return String::new();
    }
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(val) => serde_json::to_string_pretty(&val)
            .unwrap_or_else(|_| String::from_utf8_lossy(body).into_owned()),
        Err(_) => String::from_utf8_lossy(body).into_owned(),
    }
}

fn normalize_fs_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let bytes = raw.as_bytes();
    let is_drive_root = bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if !is_drive_root && raw.len() > 1 {
        let trimmed = raw.trim_end_matches(['\\', '/']);
        if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
            return PathBuf::from(format!("{trimmed}\\"));
        }
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    path.to_path_buf()
}

fn inspect_cf_state(path: &Path) -> Result<CfStateReport, String> {
    let norm_path = normalize_fs_path(path);
    let path_str = norm_path.to_string_lossy().into_owned();
    let exists = norm_path.exists();
    if !exists {
        return Ok(CfStateReport {
            path: path_str,
            exists: false,
            is_placeholder: false,
            hydrated: None,
            pin_state: None,
            in_sync_state: None,
            file_id: None,
            identity: None,
        });
    }

    let cldapi = CldApi::global().map_err(|e| format!("failed to load cldapi.dll: {e}"))?;
    let is_ph = is_placeholder(&cldapi, &norm_path)
        .map_err(|e| format!("is_placeholder failed for '{path_str}': {e}"))?;
    if !is_ph {
        return Ok(CfStateReport {
            path: path_str,
            exists: true,
            is_placeholder: false,
            hydrated: None,
            pin_state: None,
            in_sync_state: None,
            file_id: None,
            identity: None,
        });
    }

    let info = get_placeholder_info(&cldapi, &norm_path)
        .map_err(|e| format!("get_placeholder_info failed for '{path_str}': {e}"))?;
    let hydrated = Some(info.is_hydrated());
    let pin_state = Some(pin_state_label(info.pin_state).to_string());
    let in_sync_state = Some(in_sync_state_label(info.in_sync_state).to_string());
    let file_id = Some(info.file_id);
    let identity = info.parse_identity().ok();

    Ok(CfStateReport {
        path: path_str,
        exists: true,
        is_placeholder: true,
        hydrated,
        pin_state,
        in_sync_state,
        file_id,
        identity,
    })
}

const fn pin_state_label(state: CfPinState) -> &'static str {
    match state {
        CfPinState::Unspecified => "Unspecified",
        CfPinState::Pinned => "Pinned",
        CfPinState::Unpinned => "Unpinned",
        CfPinState::Excluded => "Excluded",
        CfPinState::Inherit => "Inherit",
    }
}

const fn in_sync_state_label(state: CfInSyncState) -> &'static str {
    match state {
        CfInSyncState::NotInSync => "NotInSync",
        CfInSyncState::InSync => "InSync",
    }
}

fn run_menu_command(pipe_name: &str, action: &MenuAction, paths: &[String]) -> Result<(), String> {
    let msg = match action {
        MenuAction::Ping => PipeMessage::Ping,
        MenuAction::Query => PipeMessage::QueryMenuStates {
            files: paths.to_vec(),
        },
        MenuAction::Command(cmd) => PipeMessage::invoke(*cmd, paths.to_vec()),
    };

    let resp = send_pipe_request(pipe_name, &msg)
        .map_err(|e| format!("pipe request to '{pipe_name}' failed: {e}"))?;
    let pretty =
        serde_json::to_string_pretty(&resp).map_err(|e| format!("JSON serialize error: {e}"))?;
    println!("{pretty}");

    if let PipeResponse::Error(err_msg) = resp {
        return Err(format!("pipe server returned error: {err_msg}"));
    }
    Ok(())
}

fn execute_http_command(port: u16, cmd: &Command) -> Result<(), String> {
    let Some((method, target)) = build_http_request_target(cmd) else {
        return Err("internal error: non-HTTP command passed to execute_http_command".to_string());
    };

    let mut resp = http_request(port, method, &target)?;

    // `fnsync-app`'s web server exposes `/api/tasks/:id/reload` for task rescan/reload.
    // Try `/rescan` first per CLI contract, and transparently fall back to `/reload` when
    // the server returns an empty 404 route-miss.
    if let Command::Task {
        action: TaskAction::Rescan,
        id,
    } = cmd
    {
        if resp.status == 404 && resp.body.is_empty() {
            let fallback_target = format!("/api/tasks/{id}/reload");
            resp = http_request(port, "POST", &fallback_target)?;
        }
    }

    let formatted = format_body_for_display(&resp.body);
    if (200..300).contains(&resp.status) {
        if !formatted.is_empty() {
            println!("{formatted}");
        }
        Ok(())
    } else {
        if !formatted.is_empty() {
            eprintln!("{formatted}");
        }
        Err(format!("HTTP {} {}", resp.status, resp.reason).trim_end().to_string())
    }
}

fn run(cfg: CliConfig) -> Result<(), String> {
    match &cfg.command {
        Command::Help => {
            println!("{}", usage());
            Ok(())
        }
        Command::CfState { path } => {
            let report = inspect_cf_state(path)?;
            let pretty = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("JSON serialize error: {e}"))?;
            println!("{pretty}");
            Ok(())
        }
        Command::Menu { action, paths } => run_menu_command(&cfg.pipe_name, action, paths),
        _ => execute_http_command(cfg.port, &cfg.command),
    }
}

fn main() -> ExitCode {
    let cfg = match parse_cli(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(err) => {
            let _ = writeln!(io::stderr(), "Error: {err}\n\n{}", usage());
            return ExitCode::from(2);
        }
    };

    match run(cfg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "Error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn percent_encode_preserves_unreserved_and_encodes_special_and_utf8() {
        assert_eq!(percent_encode("abcXYZ09-_.~"), "abcXYZ09-_.~");
        assert_eq!(percent_encode("/vol1/1000/my docs"), "%2Fvol1%2F1000%2Fmy%20docs");
        assert_eq!(
            percent_encode(r"C:\Users\Test\a&b=1#2%"),
            "C%3A%5CUsers%5CTest%5Ca%26b%3D1%232%25"
        );
        assert_eq!(percent_encode("同步"), "%E5%90%8C%E6%AD%A5");
    }

    #[test]
    fn cli_parses_defaults_and_global_options() {
        let cfg = parse_cli(["status"]).expect("status should parse");
        assert_eq!(cfg.port, 18765);
        assert_eq!(cfg.pipe_name, r"\\.\pipe\FnSyncContextMenu_Arm64Test");
        assert_eq!(cfg.command, Command::Status);

        let cfg2 = parse_cli([
            "--port",
            "9090",
            "--pipe",
            "CustomPipe",
            "accounts",
        ])
        .expect("global options should parse");
        assert_eq!(cfg2.port, 9090);
        assert_eq!(cfg2.pipe_name, r"\\.\pipe\CustomPipe");
        assert_eq!(cfg2.command, Command::Accounts);

        let cfg3 = parse_cli([
            "tasks",
            "--port=1234",
            r"--pipe=\\.\pipe\AlreadyPrefixed",
        ])
        .expect("equals-syntax options after subcommand should parse");
        assert_eq!(cfg3.port, 1234);
        assert_eq!(cfg3.pipe_name, r"\\.\pipe\AlreadyPrefixed");
        assert_eq!(cfg3.command, Command::Tasks);
    }

    #[test]
    fn cli_parses_all_subcommands_and_http_targets() {
        let task_pause = parse_cli(["task", "pause", "42"]).unwrap();
        assert_eq!(
            build_http_request_target(&task_pause.command),
            Some(("POST", "/api/tasks/42/pause".to_string()))
        );

        let task_del = parse_cli(["task", "delete", "7"]).unwrap();
        assert_eq!(
            build_http_request_target(&task_del.command),
            Some(("DELETE", "/api/tasks/7".to_string()))
        );

        let ls_nas = parse_cli(["ls-nas", "3", "/vol1/My Docs"]).unwrap();
        assert_eq!(
            build_http_request_target(&ls_nas.command),
            Some((
                "GET",
                "/api/nas/ls?nas_acc_id=3&path=%2Fvol1%2FMy%20Docs".to_string()
            ))
        );

        let ls_local_default = parse_cli(["ls-local"]).unwrap();
        assert_eq!(
            build_http_request_target(&ls_local_default.command),
            Some(("GET", "/api/local/ls?path=".to_string()))
        );

        let ls_local = parse_cli(["ls-local", r"C:\Sync Root"]).unwrap();
        assert_eq!(
            build_http_request_target(&ls_local.command),
            Some(("GET", "/api/local/ls?path=C%3A%5CSync%20Root".to_string()))
        );

        let logs_default = parse_cli(["logs"]).unwrap();
        assert_eq!(
            build_http_request_target(&logs_default.command),
            Some(("GET", "/api/logs".to_string()))
        );

        let logs_limit = parse_cli(["logs", "25"]).unwrap();
        assert_eq!(
            build_http_request_target(&logs_limit.command),
            Some(("GET", "/api/logs?limit=25&page_size=25".to_string()))
        );

        let cf = parse_cli(["cf-state", r"C:\Sync\file.txt"]).unwrap();
        assert_eq!(
            cf.command,
            Command::CfState {
                path: PathBuf::from(r"C:\Sync\file.txt")
            }
        );

        let ping = parse_cli(["menu", "ping"]).unwrap();
        assert_eq!(
            ping.command,
            Command::Menu {
                action: MenuAction::Ping,
                paths: vec![]
            }
        );

        let query = parse_cli(["menu", "query", r"C:\Sync\a.txt", r"C:\Sync\b.txt"]).unwrap();
        assert_eq!(
            query.command,
            Command::Menu {
                action: MenuAction::Query,
                paths: vec![r"C:\Sync\a.txt".to_string(), r"C:\Sync\b.txt".to_string()]
            }
        );

        let cancel = parse_cli(["menu", "cancel_always_stay_local", r"C:\Sync\a.txt"]).unwrap();
        assert_eq!(
            cancel.command,
            Command::Menu {
                action: MenuAction::Command(MenuCommand::CancelAlwaysStayLocal),
                paths: vec![r"C:\Sync\a.txt".to_string()]
            }
        );

        assert_eq!(parse_cli(["-h"]).unwrap().command, Command::Help);
        assert_eq!(parse_cli(["--help"]).unwrap().command, Command::Help);
        assert_eq!(parse_cli(["help"]).unwrap().command, Command::Help);
    }

    #[test]
    fn cli_rejects_invalid_args() {
        assert!(parse_cli::<[&str; 0], &str>([]).is_err());
        assert!(parse_cli(["--port", "not_a_number", "status"]).is_err());
        assert!(parse_cli(["--pipe", "   ", "status"]).is_err());
        assert!(parse_cli(["--unknown", "status"]).is_err());
        assert!(parse_cli(["unknown-cmd"]).is_err());
        assert!(parse_cli(["status", "extra"]).is_err());
        assert!(parse_cli(["task", "bogus", "1"]).is_err());
        assert!(parse_cli(["task", "pause", "0"]).is_err());
        assert!(parse_cli(["ls-nas", "0"]).is_err());
        assert!(parse_cli(["logs", "0"]).is_err());
        assert!(parse_cli(["cf-state"]).is_err());
        assert!(parse_cli(["menu"]).is_err());
        assert!(parse_cli(["menu", "ping", r"C:\extra"]).is_err());
        assert!(parse_cli(["menu", "download"]).is_err());
    }

    #[test]
    fn http_parser_handles_content_length_chunked_and_eof() {
        let raw_cl = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let resp_cl = read_http_response(Cursor::new(raw_cl)).unwrap();
        assert_eq!(resp_cl.status, 200);
        assert_eq!(resp_cl.body, br#"{"ok":true}"#);

        let raw_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n{\"ok\":\r\n5\r\ntrue}\r\n0\r\n\r\n";
        let resp_chunked = read_http_response(Cursor::new(raw_chunked)).unwrap();
        assert_eq!(resp_chunked.status, 200);
        assert_eq!(resp_chunked.body, br#"{"ok":true}"#);

        let raw_close = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n[1,2,3]";
        let resp_close = read_http_response(Cursor::new(raw_close)).unwrap();
        assert_eq!(resp_close.status, 200);
        assert_eq!(resp_close.body, b"[1,2,3]");
    }
}
