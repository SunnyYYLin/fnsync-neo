use std::ffi::c_void;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_MORE_DATA, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Pipes::{
    SetNamedPipeHandleState, WaitNamedPipeW, PIPE_READMODE_MESSAGE,
};

pub const PIPE_NAME: &str = r"\\.\pipe\FnSyncContextMenu";
pub const PIPE_NAME_TEST: &str = r"\\.\pipe\FnSyncContextMenu_Arm64Test";
pub const WAIT_TIMEOUT_MS: u32 = 5_000;
pub const READ_CHUNK_SIZE: usize = 64 * 1024;
pub const MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;
pub const CACHE_TTL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum IpcRequest {
    Ping,
    QueryMenuStates { files: Vec<String> },
    Invoke { command: String, files: Vec<String> },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MenuStates {
    pub has_running_task: bool,
    pub download: bool,
    pub free_space: bool,
    pub always_stay_local: bool,
    pub cancel_stay_local: bool,
}

impl MenuStates {
    pub fn any_enabled(&self) -> bool {
        !self.has_running_task
            && (self.download
                || self.free_space
                || self.always_stay_local
                || self.cancel_stay_local)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum IpcResponse {
    Ok,
    Pong,
    MenuStates(MenuStates),
    Error(String),
}

struct CacheEntry {
    key: u64,
    expires_at: Instant,
    states: MenuStates,
}

static MENU_STATES_CACHE: Mutex<Option<CacheEntry>> = Mutex::new(None);

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Computes SipHash-1-3 (matching Rust's `core::hash::SipHasher13` with `"somepseudorandomlygeneratedbytes"` / `"uespemosarenegylmodnarodsetybdet"` constants)
/// over `[files.len() as u64, file_0, 0xff, file_1, 0xff, ...]`.
pub fn siphash13_files_key(files: &[String]) -> u64 {
    let mut s = SipHash13::new(0, 0);
    s.write(&(files.len() as u64).to_le_bytes());
    for f in files {
        s.write(f.as_bytes());
        s.write(&[0xff]);
    }
    s.finish()
}

/// Computes a SipHash-1-3 cache key scoped by both `pipe_name` and `files`.
pub fn siphash13_pipe_files_key(pipe_name: &str, files: &[String]) -> u64 {
    let mut s = SipHash13::new(0, 0);
    s.write(&(pipe_name.len() as u64).to_le_bytes());
    s.write(pipe_name.as_bytes());
    s.write(&[0xfe]);
    s.write(&(files.len() as u64).to_le_bytes());
    for f in files {
        s.write(f.as_bytes());
        s.write(&[0xff]);
    }
    s.finish()
}

struct SipHash13 {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    ntail: usize,
    tail: u64,
    len: usize,
}

impl SipHash13 {
    fn new(k0: u64, k1: u64) -> Self {
        Self {
            v0: 0x736f_6d65_7073_6575 ^ k0,
            v1: 0x646f_7261_6e64_6f6d ^ k1,
            v2: 0x6c79_6765_6e65_7261 ^ k0,
            v3: 0x7465_6462_7974_6573 ^ k1,
            ntail: 0,
            tail: 0,
            len: 0,
        }
    }

    #[inline]
    fn compress(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13);
        self.v1 ^= self.v0;
        self.v0 = self.v0.rotate_left(32);
        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16);
        self.v3 ^= self.v2;
        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21);
        self.v3 ^= self.v0;
        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17);
        self.v1 ^= self.v2;
        self.v2 = self.v2.rotate_left(32);
    }

    fn write(&mut self, data: &[u8]) {
        self.len = self.len.wrapping_add(data.len());
        let mut i = 0;
        if self.ntail > 0 {
            while i < data.len() && self.ntail < 8 {
                self.tail |= (data[i] as u64) << (8 * self.ntail);
                self.ntail += 1;
                i += 1;
            }
            if self.ntail == 8 {
                self.v3 ^= self.tail;
                self.compress();
                self.v0 ^= self.tail;
                self.tail = 0;
                self.ntail = 0;
            }
        }
        while i + 8 <= data.len() {
            let m = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
            self.v3 ^= m;
            self.compress();
            self.v0 ^= m;
            i += 8;
        }
        while i < data.len() {
            self.tail |= (data[i] as u64) << (8 * self.ntail);
            self.ntail += 1;
            i += 1;
        }
    }

    fn finish(mut self) -> u64 {
        let b = ((self.len as u64) & 0xff) << 56;
        let last = b | self.tail;
        self.v3 ^= last;
        self.compress();
        self.v0 ^= last;
        self.v2 ^= 0xff;
        for _ in 0..3 {
            self.compress();
        }
        self.v0 ^ self.v1 ^ self.v2 ^ self.v3
    }
}

pub fn invalidate_cache() {
    if let Ok(mut guard) = MENU_STATES_CACHE.lock() {
        *guard = None;
    }
}

pub fn query_menu_states_cached(files: &[String]) -> Option<MenuStates> {
    query_menu_states_cached_on(PIPE_NAME, files)
}

pub fn query_menu_states_cached_on(pipe_name: &str, files: &[String]) -> Option<MenuStates> {
    if files.is_empty() {
        return None;
    }
    let key = siphash13_pipe_files_key(pipe_name, files);
    let now = Instant::now();
    if let Ok(guard) = MENU_STATES_CACHE.lock() {
        if let Some(entry) = guard.as_ref() {
            if entry.key == key && now < entry.expires_at {
                return Some(entry.states.clone());
            }
        }
    }

    let req = IpcRequest::QueryMenuStates {
        files: files.to_vec(),
    };
    let resp = send_pipe_request_on(pipe_name, &req)?;
    if let IpcResponse::MenuStates(states) = resp {
        if let Ok(mut guard) = MENU_STATES_CACHE.lock() {
            *guard = Some(CacheEntry {
                key,
                expires_at: Instant::now() + CACHE_TTL,
                states: states.clone(),
            });
        }
        Some(states)
    } else {
        None
    }
}

pub fn invoke_command(command: &str, files: &[String]) -> bool {
    invoke_command_on(PIPE_NAME, command, files)
}

pub fn invoke_command_on(pipe_name: &str, command: &str, files: &[String]) -> bool {
    invalidate_cache();
    let req = IpcRequest::Invoke {
        command: command.to_string(),
        files: files.to_vec(),
    };
    matches!(
        send_pipe_request_on(pipe_name, &req),
        Some(IpcResponse::Ok | IpcResponse::Pong)
    )
}

pub fn send_pipe_request(request: &IpcRequest) -> Option<IpcResponse> {
    send_pipe_request_on(PIPE_NAME, request)
}

pub fn send_pipe_request_on(pipe_name: &str, request: &IpcRequest) -> Option<IpcResponse> {
    let payload = serde_json::to_vec(request).ok()?;
    let wide_pipe: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();

    if !unsafe { WaitNamedPipeW(PCWSTR(wide_pipe.as_ptr()), WAIT_TIMEOUT_MS) }.as_bool() {
        // Still attempt CreateFileW once only if pipe was immediately created? Standard pattern: WaitNamedPipeW failed -> return None.
        return None;
    }

    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide_pipe.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            Default::default(),
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .ok()?;
    let owned = OwnedHandle(handle);

    let mode = PIPE_READMODE_MESSAGE;
    unsafe {
        SetNamedPipeHandleState(owned.0, Some(&mode), None, None).ok()?;
    }

    let mut written = 0u32;
    unsafe {
        WriteFile(owned.0, Some(&payload), Some(&mut written), None).ok()?;
    }
    if written as usize != payload.len() {
        return None;
    }

    let mut resp_bytes = Vec::new();
    let mut chunk = vec![0u8; READ_CHUNK_SIZE];
    loop {
        let mut bytes_read = 0u32;
        let res = unsafe {
            ReadFile(
                owned.0,
                Some(&mut chunk),
                Some(&mut bytes_read),
                None,
            )
        };
        if bytes_read > 0 {
            if resp_bytes.len().saturating_add(bytes_read as usize) > MAX_MESSAGE_SIZE {
                return None;
            }
            resp_bytes.extend_from_slice(&chunk[..bytes_read as usize]);
        }

        match res {
            Ok(()) => break,
            Err(_) => {
                let err = unsafe { GetLastError() };
                if err == ERROR_MORE_DATA {
                    continue;
                }
                return None;
            }
        }
    }

    let _keep_ptr: *const c_void = std::ptr::null();
    serde_json::from_slice(&resp_bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_wire_format_matches_protocol() {
        let ping = serde_json::to_string(&IpcRequest::Ping).unwrap();
        assert_eq!(ping, r#""Ping""#);

        let query = serde_json::to_string(&IpcRequest::QueryMenuStates {
            files: vec![r"C:\Sync\a.txt".to_string()],
        })
        .unwrap();
        assert_eq!(
            query,
            r#"{"QueryMenuStates":{"files":["C:\\Sync\\a.txt"]}}"#
        );

        let invoke = serde_json::to_string(&IpcRequest::Invoke {
            command: "cancel_always_stay_local".to_string(),
            files: vec![r"C:\Sync\a.txt".to_string()],
        })
        .unwrap();
        assert_eq!(
            invoke,
            r#"{"Invoke":{"command":"cancel_always_stay_local","files":["C:\\Sync\\a.txt"]}}"#
        );
    }

    #[test]
    fn response_deserialization_handles_asymmetric_cancel_field() {
        let raw = r#"{"MenuStates":{"has_running_task":false,"download":true,"free_space":true,"always_stay_local":true,"cancel_stay_local":true}}"#;
        let parsed: IpcResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(
            parsed,
            IpcResponse::MenuStates(MenuStates {
                has_running_task: false,
                download: true,
                free_space: true,
                always_stay_local: true,
                cancel_stay_local: true,
            })
        );

        assert_eq!(serde_json::from_str::<IpcResponse>(r#""Ok""#).unwrap(), IpcResponse::Ok);
        assert_eq!(serde_json::from_str::<IpcResponse>(r#""Pong""#).unwrap(), IpcResponse::Pong);
        assert_eq!(
            serde_json::from_str::<IpcResponse>(r#"{"Error":"boom"}"#).unwrap(),
            IpcResponse::Error("boom".to_string())
        );
    }

    #[test]
    fn siphash13_key_is_deterministic_and_sensitive_to_order_and_count() {
        let a = vec!["C:\\a".to_string(), "C:\\b".to_string()];
        let b = vec!["C:\\a".to_string(), "C:\\b".to_string()];
        let c = vec!["C:\\b".to_string(), "C:\\a".to_string()];
        let d = vec!["C:\\a\\x".to_string()];
        assert_eq!(siphash13_files_key(&a), siphash13_files_key(&b));
        assert_ne!(siphash13_files_key(&a), siphash13_files_key(&c));
        assert_ne!(siphash13_files_key(&a), siphash13_files_key(&d));
        assert_ne!(
            siphash13_pipe_files_key(PIPE_NAME, &a),
            siphash13_pipe_files_key(PIPE_NAME_TEST, &a)
        );
    }

    #[test]
    fn menu_states_any_enabled_respects_running_task() {
        let s = MenuStates {
            has_running_task: true,
            download: true,
            free_space: true,
            always_stay_local: true,
            cancel_stay_local: true,
        };
        assert!(!s.any_enabled());

        let s2 = MenuStates {
            has_running_task: false,
            download: false,
            free_space: false,
            always_stay_local: false,
            cancel_stay_local: true,
        };
        assert!(s2.any_enabled());
    }
}
