//! Multi-client Windows Named Pipe IPC server (`\\.\pipe\FnSyncContextMenu`, `04` §5 & `02` §2).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fnsync_proto::{
    PipeMessage, PipeResponse, CONTEXT_MENU_PIPE_NAME, PIPE_CHUNK_SIZE, PIPE_MAX_MESSAGE_BYTES,
    PIPE_WAIT_TIMEOUT_MS,
};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError,
    HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, SetNamedPipeHandleState,
    WaitNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_TYPE_MESSAGE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, INFINITE,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::cldapi::Win32Handle;
use crate::error::{CfError, CfResult};
use crate::shell_notify::str_to_wide_null;
use crate::traits::CfMenuDelegate;

const PIPE_BUFFER_SIZE: u32 = 4096;
const PIPE_MAX_INSTANCES: u32 = 255;
const DEFAULT_LISTEN_BACKLOG: usize = 8;

/// Configuration for [`PipeServer`].
#[derive(Clone, Debug)]
pub struct PipeServerConfig {
    /// Windows named pipe path (defaults to [`CONTEXT_MENU_PIPE_NAME`] = `\\.\pipe\FnSyncContextMenu`).
    pub pipe_name: String,
    /// Maximum concurrent pipe instances (`255`).
    pub max_instances: u32,
    /// Number of simultaneously pre-armed listening pipe instances (`8`).
    pub listen_backlog: usize,
    /// Pipe outbound/inbound kernel buffer size (`4096`).
    pub buffer_size: u32,
}

impl Default for PipeServerConfig {
    fn default() -> Self {
        Self {
            pipe_name: CONTEXT_MENU_PIPE_NAME.to_string(),
            max_instances: PIPE_MAX_INSTANCES,
            listen_backlog: DEFAULT_LISTEN_BACKLOG,
            buffer_size: PIPE_BUFFER_SIZE,
        }
    }
}

impl PipeServerConfig {
    /// Creates a config targeting a custom pipe name (e.g. `\\.\pipe\FnSyncContextMenu_test_<pid>`).
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            ..Self::default()
        }
    }
}

/// Running multi-client named-pipe IPC server handle (`04` §5.1).
///
/// Uses an `OVERLAPPED` listening pool so multiple Explorer/COM clients can connect concurrently
/// without `ERROR_PIPE_BUSY` races. Dropping [`PipeServer`] signals the shutdown event and joins
/// the accept loop.
pub struct PipeServer {
    pipe_name: String,
    shutdown: Arc<AtomicBool>,
    shutdown_event: Arc<Win32Handle>,
    accept_thread: Option<JoinHandle<()>>,
}

impl PipeServer {
    /// Spawns a multi-client Windows Named Pipe server delegating requests to `delegate`.
    ///
    /// Pre-arms `listen_backlog` pipe instances synchronously so callers can connect immediately
    /// after `PipeServer::start` returns.
    pub fn start(config: PipeServerConfig, delegate: Arc<dyn CfMenuDelegate>) -> CfResult<Self> {
        let backlog = config.listen_backlog.clamp(1, 32);
        let mut slots = Vec::with_capacity(backlog);
        for _ in 0..backlog {
            slots.push(ListenSlot::new(&config)?);
        }

        let shutdown_ev = create_manual_event()?;
        let shutdown_event = Arc::new(shutdown_ev);
        let shutdown = Arc::new(AtomicBool::new(false));
        let pipe_name = config.pipe_name.clone();

        let accept_shutdown = Arc::clone(&shutdown);
        let accept_event = Arc::clone(&shutdown_event);
        let accept_thread = thread::Builder::new()
            .name("fnsync-pipe-accept".to_string())
            .spawn(move || {
                run_accept_loop(config, slots, delegate, accept_shutdown, accept_event);
            })?;

        Ok(Self {
            pipe_name,
            shutdown,
            shutdown_event,
            accept_thread: Some(accept_thread),
        })
    }

    /// Returns the pipe path this server is listening on.
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Signals graceful shutdown and waits for the accept loop to exit.
    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if !self.shutdown.swap(true, Ordering::AcqRel) {
            unsafe {
                let _ = SetEvent(self.shutdown_event.raw());
            }
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn create_manual_event() -> CfResult<Win32Handle> {
    let h = unsafe { CreateEventW(None, true, false, None) }
        .map_err(|e| CfError::from_windows_error("CreateEventW", e))?;
    Win32Handle::from_raw(h).ok_or_else(|| CfError::last_os_error("CreateEventW"))
}

fn create_overlapped_pipe_instance(config: &PipeServerConfig) -> CfResult<Win32Handle> {
    let wide = str_to_wide_null(&config.pipe_name);
    let open_mode = FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0 | FILE_FLAG_OVERLAPPED.0);
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(wide.as_ptr()),
            open_mode,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            config.max_instances,
            config.buffer_size,
            config.buffer_size,
            0,
            None,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.0.is_null() {
        return Err(CfError::last_os_error("CreateNamedPipeW"));
    }
    Win32Handle::from_raw(handle).ok_or_else(|| CfError::last_os_error("CreateNamedPipeW"))
}

struct ListenSlot {
    pipe: Win32Handle,
    event: Win32Handle,
    overlapped: Box<OVERLAPPED>,
    pending: bool,
}

// `Box<OVERLAPPED>` has a stable heap address and `ListenSlot` is exclusively owned by the accept thread.
unsafe impl Send for ListenSlot {}

impl ListenSlot {
    fn new(config: &PipeServerConfig) -> CfResult<Self> {
        let pipe = create_overlapped_pipe_instance(config)?;
        let event = create_manual_event()?;
        let mut slot = Self {
            pipe,
            event,
            overlapped: Box::new(OVERLAPPED::default()),
            pending: false,
        };
        slot.arm()?;
        Ok(slot)
    }

    fn arm(&mut self) -> CfResult<()> {
        unsafe {
            let _ = ResetEvent(self.event.raw());
        }
        *self.overlapped = OVERLAPPED {
            hEvent: self.event.raw(),
            ..Default::default()
        };
        let res = unsafe { ConnectNamedPipe(self.pipe.raw(), Some(&mut *self.overlapped)) };
        match res {
            Ok(()) => {
                self.pending = false;
                unsafe {
                    let _ = SetEvent(self.event.raw());
                }
                Ok(())
            }
            Err(err) => {
                let last = unsafe { GetLastError() };
                if last == ERROR_IO_PENDING {
                    self.pending = true;
                    Ok(())
                } else if last == ERROR_PIPE_CONNECTED {
                    self.pending = false;
                    unsafe {
                        let _ = SetEvent(self.event.raw());
                    }
                    Ok(())
                } else {
                    Err(CfError::from_windows_error("ConnectNamedPipe", err))
                }
            }
        }
    }

    fn take_connected_and_rearm(&mut self, config: &PipeServerConfig) -> CfResult<Win32Handle> {
        if self.pending {
            let mut dummy = 0u32;
            unsafe { GetOverlappedResult(self.pipe.raw(), &*self.overlapped, &mut dummy, true) }
                .map_err(|e| CfError::from_windows_error("GetOverlappedResult(Connect)", e))?;
            self.pending = false;
        }
        let replacement = create_overlapped_pipe_instance(config)?;
        let connected = std::mem::replace(&mut self.pipe, replacement);
        self.arm()?;
        Ok(connected)
    }

    fn cancel_pending(&self) {
        if self.pending {
            unsafe {
                let _ = CancelIoEx(self.pipe.raw(), Some(&*self.overlapped));
            }
        }
    }
}

fn run_accept_loop(
    config: PipeServerConfig,
    mut slots: Vec<ListenSlot>,
    delegate: Arc<dyn CfMenuDelegate>,
    shutdown: Arc<AtomicBool>,
    shutdown_event: Arc<Win32Handle>,
) {
    while !shutdown.load(Ordering::Acquire) {
        let mut wait_handles = Vec::with_capacity(slots.len() + 1);
        wait_handles.push(shutdown_event.raw());
        for slot in &slots {
            wait_handles.push(slot.event.raw());
        }

        let wait_res = unsafe { WaitForMultipleObjects(&wait_handles, false, INFINITE) };
        if shutdown.load(Ordering::Acquire) {
            break;
        }

        let idx = wait_res.0.wrapping_sub(WAIT_OBJECT_0.0) as usize;
        if idx == 0 {
            break;
        }
        let slot_idx = idx - 1;
        if slot_idx >= slots.len() {
            break;
        }

        match slots[slot_idx].take_connected_and_rearm(&config) {
            Ok(client_pipe) => {
                let client_delegate = Arc::clone(&delegate);
                let _ = thread::Builder::new()
                    .name("fnsync-pipe-client".to_string())
                    .spawn(move || {
                        handle_client(client_pipe, &*client_delegate);
                    });
            }
            Err(_) => {
                // If re-arming failed, try replacing slot cleanly; exit only if shutdown set.
                if let Ok(fresh) = ListenSlot::new(&config) {
                    slots[slot_idx] = fresh;
                }
            }
        }
    }

    for slot in &slots {
        slot.cancel_pending();
    }
}

fn handle_client(pipe: Win32Handle, delegate: &dyn CfMenuDelegate) {
    let response = match read_pipe_message_overlapped(pipe.raw()) {
        Ok(req_bytes) => {
            if req_bytes.is_empty() {
                unsafe {
                    let _ = DisconnectNamedPipe(pipe.raw());
                }
                return;
            }
            dispatch_request(&req_bytes, delegate)
        }
        Err(err) => PipeResponse::Error(err.to_string()),
    };

    if let Ok(resp_bytes) = response.to_json_bytes() {
        let _ = write_pipe_message_overlapped(pipe.raw(), &resp_bytes);
    }

    unsafe {
        let _ = FlushFileBuffers(pipe.raw());
        let _ = DisconnectNamedPipe(pipe.raw());
    }
}

/// Dispatches a raw JSON [`PipeMessage`] payload against `delegate` (`04` §5.2-§5.3).
pub fn dispatch_request(req_bytes: &[u8], delegate: &dyn CfMenuDelegate) -> PipeResponse {
    let msg = match PipeMessage::from_json_bytes(req_bytes) {
        Ok(m) => m,
        Err(err) => return PipeResponse::Error(format!("Invalid IPC JSON: {err}")),
    };

    match msg {
        PipeMessage::Ping => PipeResponse::Pong,
        PipeMessage::QueryMenuStates { files } => match delegate.query_menu_states(&files) {
            Ok(states) => PipeResponse::MenuStates(states),
            Err(err) => PipeResponse::Error(err.to_string()),
        },
        PipeMessage::Invoke { command, files } => match delegate.invoke(&command, &files) {
            Ok(()) => PipeResponse::Ok,
            Err(err) => PipeResponse::Error(err.to_string()),
        },
    }
}

fn read_pipe_message_overlapped(handle: HANDLE) -> CfResult<Vec<u8>> {
    let ev = create_manual_event()?;
    let mut accumulated = Vec::new();
    let mut chunk = vec![0u8; PIPE_CHUNK_SIZE];

    loop {
        unsafe {
            let _ = ResetEvent(ev.raw());
        }
        let mut ov = OVERLAPPED {
            hEvent: ev.raw(),
            ..Default::default()
        };
        let mut bytes_read = 0u32;
        let res = unsafe { ReadFile(handle, Some(&mut chunk), Some(&mut bytes_read), Some(&mut ov)) };
        let final_res = match res {
            Ok(()) => {
                let mut transferred = bytes_read;
                if transferred == 0 {
                    let _ = unsafe { GetOverlappedResult(handle, &ov, &mut transferred, true) };
                }
                Ok(transferred)
            }
            Err(err) => {
                let last = unsafe { GetLastError() };
                if last == ERROR_IO_PENDING {
                    let mut transferred = 0u32;
                    match unsafe { GetOverlappedResult(handle, &ov, &mut transferred, true) } {
                        Ok(()) => Ok(transferred),
                        Err(e) => Err((e, transferred)),
                    }
                } else {
                    let transferred = if bytes_read > 0 {
                        bytes_read
                    } else {
                        ov.InternalHigh as u32
                    };
                    Err((err, transferred))
                }
            }
        };

        match final_res {
            Ok(n) => {
                if accumulated.len() + n as usize > PIPE_MAX_MESSAGE_BYTES {
                    return Err(CfError::MessageTooLarge {
                        size: accumulated.len() + n as usize,
                        max: PIPE_MAX_MESSAGE_BYTES,
                    });
                }
                accumulated.extend_from_slice(&chunk[..n as usize]);
                break;
            }
            Err((err, n)) => {
                let last = unsafe { GetLastError() };
                if last == ERROR_MORE_DATA || err.code() == ERROR_MORE_DATA.to_hresult() {
                    if accumulated.len() + n as usize > PIPE_MAX_MESSAGE_BYTES {
                        return Err(CfError::MessageTooLarge {
                            size: accumulated.len() + n as usize,
                            max: PIPE_MAX_MESSAGE_BYTES,
                        });
                    }
                    accumulated.extend_from_slice(&chunk[..n as usize]);
                    continue;
                }
                if accumulated.is_empty() && n == 0 {
                    return Ok(Vec::new());
                }
                return Err(CfError::from_windows_error("ReadFile(pipe)", err));
            }
        }
    }

    Ok(accumulated)
}

fn write_pipe_message_overlapped(handle: HANDLE, bytes: &[u8]) -> CfResult<()> {
    let ev = create_manual_event()?;
    let mut ov = OVERLAPPED {
        hEvent: ev.raw(),
        ..Default::default()
    };
    let mut written = 0u32;
    let res = unsafe { WriteFile(handle, Some(bytes), Some(&mut written), Some(&mut ov)) };
    let total_written = match res {
        Ok(()) => written,
        Err(err) => {
            let last = unsafe { GetLastError() };
            if last == ERROR_IO_PENDING {
                let mut transferred = 0u32;
                unsafe { GetOverlappedResult(handle, &ov, &mut transferred, true) }
                    .map_err(|e| CfError::from_windows_error("GetOverlappedResult(Write)", e))?;
                transferred
            } else {
                return Err(CfError::from_windows_error("WriteFile(pipe)", err));
            }
        }
    };
    if total_written as usize != bytes.len() {
        return Err(CfError::InvalidArgument(format!(
            "short pipe write: {total_written}/{} bytes",
            bytes.len()
        )));
    }
    Ok(())
}

fn read_pipe_message_sync(handle: HANDLE) -> CfResult<Vec<u8>> {
    let mut accumulated = Vec::new();
    let mut chunk = vec![0u8; PIPE_CHUNK_SIZE];

    loop {
        let mut bytes_read = 0u32;
        let res = unsafe { ReadFile(handle, Some(&mut chunk), Some(&mut bytes_read), None) };
        match res {
            Ok(()) => {
                if accumulated.len() + bytes_read as usize > PIPE_MAX_MESSAGE_BYTES {
                    return Err(CfError::MessageTooLarge {
                        size: accumulated.len() + bytes_read as usize,
                        max: PIPE_MAX_MESSAGE_BYTES,
                    });
                }
                accumulated.extend_from_slice(&chunk[..bytes_read as usize]);
                break;
            }
            Err(err) => {
                let last = unsafe { GetLastError() };
                if last == ERROR_MORE_DATA {
                    if accumulated.len() + bytes_read as usize > PIPE_MAX_MESSAGE_BYTES {
                        return Err(CfError::MessageTooLarge {
                            size: accumulated.len() + bytes_read as usize,
                            max: PIPE_MAX_MESSAGE_BYTES,
                        });
                    }
                    accumulated.extend_from_slice(&chunk[..bytes_read as usize]);
                    continue;
                }
                return Err(CfError::from_windows_error("ReadFile(pipe client)", err));
            }
        }
    }

    Ok(accumulated)
}

fn write_pipe_message_sync(handle: HANDLE, bytes: &[u8]) -> CfResult<()> {
    let mut written = 0u32;
    unsafe { WriteFile(handle, Some(bytes), Some(&mut written), None) }
        .map_err(|e| CfError::from_windows_error("WriteFile(pipe client)", e))?;
    if written as usize != bytes.len() {
        return Err(CfError::InvalidArgument(format!(
            "short pipe write: {written}/{} bytes",
            bytes.len()
        )));
    }
    Ok(())
}

/// Synchronous named-pipe client matching `trim_ext.dll` / `trim_menu_ext.dll` framing (`02` §2.1),
/// with standard Win32 `ERROR_PIPE_BUSY` -> `WaitNamedPipeW` retry handling under bursty load.
pub fn send_pipe_request(pipe_name: &str, msg: &PipeMessage) -> CfResult<PipeResponse> {
    let req_bytes = msg.to_json_bytes()?;
    let wide = str_to_wide_null(pipe_name);
    let deadline = Instant::now() + Duration::from_millis(PIPE_WAIT_TIMEOUT_MS as u64);

    let guard = loop {
        let remaining_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .clamp(1, PIPE_WAIT_TIMEOUT_MS as u128) as u32;

        let handle_res = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                HANDLE::default(),
            )
        };

        match handle_res {
            Ok(h) => {
                break Win32Handle::from_raw(h)
                    .ok_or_else(|| CfError::last_os_error("CreateFileW(pipe client)"))?;
            }
            Err(err) => {
                let last = unsafe { GetLastError() };
                if (last == ERROR_PIPE_BUSY || err.code() == ERROR_PIPE_BUSY.to_hresult())
                    && Instant::now() < deadline
                {
                    let _ = unsafe { WaitNamedPipeW(PCWSTR(wide.as_ptr()), remaining_ms) };
                    continue;
                }
                if Instant::now() < deadline {
                    let waited = unsafe { WaitNamedPipeW(PCWSTR(wide.as_ptr()), remaining_ms) };
                    if waited.as_bool() {
                        continue;
                    }
                }
                return Err(CfError::from_windows_error("CreateFileW(pipe client)", err));
            }
        }
    };

    let mode = PIPE_READMODE_MESSAGE;
    unsafe { SetNamedPipeHandleState(guard.raw(), Some(&mode), None, None) }
        .map_err(|e| CfError::from_windows_error("SetNamedPipeHandleState", e))?;

    write_pipe_message_sync(guard.raw(), &req_bytes)?;
    let resp_bytes = read_pipe_message_sync(guard.raw())?;
    Ok(PipeResponse::from_json_bytes(&resp_bytes)?)
}
