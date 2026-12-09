//! On-demand hydration `DemandWriter` (`04` §4.2) and Shell `IPropertyStore` progress
//! reporting (`04` §4.3).

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use fnsync_proto::{
    DEMAND_WRITER_FLUSH_BYTES, DEMAND_WRITER_RING_BYTES, HYDRATION_RETRY_DELAYS_MS,
    PKEY_TRANSFER_PROGRESS_PID,
};
use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::{HANDLE, NTSTATUS};
use windows::Win32::Storage::CloudFilters::{
    CF_CONNECTION_KEY, CF_OPERATION_INFO, CF_OPERATION_PARAMETERS, CF_OPERATION_PARAMETERS_0,
    CF_OPERATION_PARAMETERS_0_6, CF_OPERATION_TRANSFER_DATA_FLAG_NONE, CF_OPERATION_TYPE_TRANSFER_DATA,
};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::UI::Shell::PropertiesSystem::{
    IPropertyStore, SHGetPropertyStoreFromParsingName, GETPROPERTYSTOREFLAGS, GPS_READWRITE,
    GPS_VOLATILEPROPERTIESONLY, PROPERTYKEY,
};
use windows_core::{HRESULT, PROPVARIANT};

use crate::cldapi::{ensure_min_windows_version, CldApi};
use crate::error::{CfError, CfResult};
use crate::placeholder::to_win32_path_string;
use crate::shell_notify::str_to_wide_null;

/// Default batched flush size (`256 KiB` = 64 × 4 KiB) used in production [`DemandWriter::new`].
pub const DEMAND_WRITER_DEFAULT_MAX_FLUSH_BYTES: usize = 256 * 1024;

/// `HRESULT` values that trigger `DemandWriter` exponential backoff (`04` §4.2).
pub const RETRYABLE_TRANSFER_HRS: [i32; 3] = [
    0x8007_0020_u32 as i32, // ERROR_SHARING_VIOLATION
    0x8007_0021_u32 as i32, // ERROR_LOCK_VIOLATION
    0x8007_01AA_u32 as i32, // ERROR_CLOUD_FILE_REQUEST_CANCELED
];

/// `PKEY_StorageProviderTransferProgress` (`{e77e90df-6271-4f5b-834f-2dd1f245dda4}`, `pid = 4`).
pub const PKEY_STORAGE_PROVIDER_TRANSFER_PROGRESS: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0xe77e90df_6271_4f5b_834f_2dd1f245dda4),
    pid: PKEY_TRANSFER_PROGRESS_PID,
};

/// Returns `true` if `hr` is one of the 3 transient HRESULTs retried by `DemandWriter`.
pub const fn is_retryable_transfer_hr(hr: i32) -> bool {
    hr == RETRYABLE_TRANSFER_HRS[0] || hr == RETRYABLE_TRANSFER_HRS[1] || hr == RETRYABLE_TRANSFER_HRS[2]
}

/// Sink trait abstracting `CfExecute(CF_OPERATION_TYPE_TRANSFER_DATA)` for unit testing.
pub trait TransferSink: Send + Sync {
    /// Transfers `data` at `offset` (or sends a completion/failure status if `completion_status != 0`).
    fn transfer_data(&self, offset: i64, data: &[u8], completion_status: i32) -> Result<(), i32>;

    /// Fails/completes the remaining `[offset, offset + length)` range with `completion_status != 0`
    /// and a null buffer.
    fn fail_range(&self, offset: i64, _length: i64, completion_status: i32) -> Result<(), i32> {
        self.transfer_data(offset, &[], completion_status)
    }
}

impl<T: TransferSink + ?Sized> TransferSink for Arc<T> {
    fn transfer_data(&self, offset: i64, data: &[u8], completion_status: i32) -> Result<(), i32> {
        (**self).transfer_data(offset, data, completion_status)
    }

    fn fail_range(&self, offset: i64, length: i64, completion_status: i32) -> Result<(), i32> {
        (**self).fail_range(offset, length, completion_status)
    }
}

/// Production [`TransferSink`] backed by `CldApi::execute(CF_OPERATION_TYPE_TRANSFER_DATA)`.
pub struct CfTransferSink {
    cldapi: Arc<CldApi>,
    connection_key: CF_CONNECTION_KEY,
    transfer_key: i64,
    request_key: i64,
}

impl CfTransferSink {
    /// Creates a new [`CfTransferSink`] bound to a specific CFAPI `FETCH_DATA` request.
    pub const fn new(
        cldapi: Arc<CldApi>,
        connection_key: CF_CONNECTION_KEY,
        transfer_key: i64,
        request_key: i64,
    ) -> Self {
        Self {
            cldapi,
            connection_key,
            transfer_key,
            request_key,
        }
    }

    fn execute_transfer(
        &self,
        offset: i64,
        buffer: *const c_void,
        length: i64,
        completion_status: i32,
    ) -> Result<(), i32> {
        let op_info = CF_OPERATION_INFO {
            StructSize: std::mem::size_of::<CF_OPERATION_INFO>() as u32,
            Type: CF_OPERATION_TYPE_TRANSFER_DATA,
            ConnectionKey: self.connection_key,
            TransferKey: self.transfer_key,
            CorrelationVector: std::ptr::null(),
            SyncStatus: std::ptr::null(),
            RequestKey: self.request_key,
        };
        let mut op_params = CF_OPERATION_PARAMETERS {
            ParamSize: (std::mem::offset_of!(CF_OPERATION_PARAMETERS, Anonymous)
                + std::mem::size_of::<CF_OPERATION_PARAMETERS_0_6>()) as u32,
            Anonymous: CF_OPERATION_PARAMETERS_0 {
                TransferData: CF_OPERATION_PARAMETERS_0_6 {
                    Flags: CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
                    CompletionStatus: NTSTATUS(completion_status),
                    Buffer: buffer,
                    Offset: offset,
                    Length: length,
                },
            },
        };
        unsafe { self.cldapi.execute(&op_info, &mut op_params) }.map_err(|hr| hr.0)
    }
}

impl TransferSink for CfTransferSink {
    fn transfer_data(&self, offset: i64, data: &[u8], completion_status: i32) -> Result<(), i32> {
        let buf_ptr: *const c_void = if data.is_empty() {
            std::ptr::null()
        } else {
            data.as_ptr().cast()
        };
        self.execute_transfer(offset, buf_ptr, data.len() as i64, completion_status)
    }

    fn fail_range(&self, offset: i64, length: i64, completion_status: i32) -> Result<(), i32> {
        self.execute_transfer(offset, std::ptr::null(), length, completion_status)
    }
}

/// Progress reporting hook for file hydration (`04` §4.3).
pub trait ProgressReporter: Send + Sync {
    /// Updates `[completed, total]` transfer progress on the target placeholder.
    fn report_progress(&self, completed: u64, total: u64) -> CfResult<()>;

    /// Clears transfer progress (`[0, 0]`) when hydration finishes or aborts.
    fn clear_progress(&self) -> CfResult<()> {
        self.report_progress(0, 0)
    }
}

impl<T: ProgressReporter + ?Sized> ProgressReporter for Arc<T> {
    fn report_progress(&self, completed: u64, total: u64) -> CfResult<()> {
        (**self).report_progress(completed, total)
    }

    fn clear_progress(&self) -> CfResult<()> {
        (**self).clear_progress()
    }
}

type FnInitPropVariantFromUInt64Vector = unsafe extern "system" fn(
    prgn: *const u64,
    c_elems: u32,
    ppropvar: *mut PROPVARIANT,
) -> HRESULT;

fn load_init_propvar_u64_vector() -> CfResult<FnInitPropVariantFromUInt64Vector> {
    static FN: OnceLock<Result<usize, String>> = OnceLock::new();
    let res = FN.get_or_init(|| {
        let dll = str_to_wide_null("propsys.dll");
        let module = unsafe { LoadLibraryW(PCWSTR(dll.as_ptr())) }
            .map_err(|e| format!("LoadLibraryW(propsys.dll) failed: {e}"))?;
        let proc_addr = unsafe {
            GetProcAddress(module, windows::core::s!("InitPropVariantFromUInt64Vector"))
        }
        .ok_or_else(|| "missing propsys.dll!InitPropVariantFromUInt64Vector".to_string())?;
        // Keep propsys.dll loaded for process lifetime via leaked HMODULE.
        let _ = module;
        Ok(proc_addr as usize)
    });
    match res {
        Ok(addr) => Ok(unsafe { std::mem::transmute::<usize, FnInitPropVariantFromUInt64Vector>(*addr) }),
        Err(msg) => Err(CfError::CldApiLoadFailed(msg.clone())),
    }
}

/// `GPS_READWRITE | GPS_VOLATILEPROPERTIESONLY` (`0x1002`): opens only the in-memory volatile
/// Shell property store so `IPropertyStore::Commit` never invokes persistent in-file handlers
/// (e.g. Office OLE2 `.xls`/`.doc`) or modifies file bytes / `LastWriteTime` on disk.
pub const TRANSFER_PROGRESS_GPS_FLAGS: GETPROPERTYSTOREFLAGS =
    GETPROPERTYSTOREFLAGS(GPS_READWRITE.0 | GPS_VOLATILEPROPERTIESONLY.0);

/// Reports Explorer progress via `IPropertyStore` + `PKEY_StorageProviderTransferProgress` (`04` §4.3).
pub struct ShellProgressReporter {
    path: PathBuf,
}

impl ShellProgressReporter {
    /// Creates a reporter targeting `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Writes `[completed, total]` to `PKEY_StorageProviderTransferProgress`
    /// (`GPS_READWRITE | GPS_VOLATILEPROPERTIESONLY = 0x1002`).
    pub fn set_transfer_progress(path: &Path, completed: u64, total: u64) -> CfResult<()> {
        let init_fn = load_init_propvar_u64_vector()?;
        let wide_path = str_to_wide_null(&to_win32_path_string(path));

        let com_hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let need_uninit = com_hr.is_ok();
        struct ComGuard(bool);
        impl Drop for ComGuard {
            fn drop(&mut self) {
                if self.0 {
                    unsafe { CoUninitialize() };
                }
            }
        }
        let _guard = ComGuard(need_uninit);

        let store: IPropertyStore = unsafe {
            SHGetPropertyStoreFromParsingName(
                PCWSTR(wide_path.as_ptr()),
                None,
                TRANSFER_PROGRESS_GPS_FLAGS,
            )
        }
        .map_err(|e| CfError::from_windows_error("SHGetPropertyStoreFromParsingName", e))?;

        let values = [completed, total];
        let mut propvar = PROPVARIANT::default();
        let hr = unsafe { init_fn(values.as_ptr(), 2, &mut propvar) };
        if hr.is_err() {
            return Err(CfError::from_hresult("InitPropVariantFromUInt64Vector", hr));
        }

        unsafe {
            store
                .SetValue(&PKEY_STORAGE_PROVIDER_TRANSFER_PROGRESS, &propvar)
                .map_err(|e| CfError::from_windows_error("IPropertyStore::SetValue", e))?;
            store
                .Commit()
                .map_err(|e| CfError::from_windows_error("IPropertyStore::Commit", e))?;
        }
        Ok(())
    }
}

impl ProgressReporter for ShellProgressReporter {
    fn report_progress(&self, completed: u64, total: u64) -> CfResult<()> {
        Self::set_transfer_progress(&self.path, completed, total)
    }
}

/// Circular 1 MiB ring buffer backing [`DemandWriter`] (`04` §4.2).
struct RingBuffer {
    buf: Vec<u8>,
    head: usize,
    tail: usize,
    len: usize,
}

impl RingBuffer {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: vec![0u8; capacity],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    #[inline]
    fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn free_space(&self) -> usize {
        self.buf.len() - self.len
    }

    fn push(&mut self, data: &[u8]) -> usize {
        let to_write = data.len().min(self.free_space());
        if to_write == 0 {
            return 0;
        }
        let cap = self.buf.len();
        let first = to_write.min(cap - self.tail);
        self.buf[self.tail..self.tail + first].copy_from_slice(&data[..first]);
        let second = to_write - first;
        if second > 0 {
            self.buf[..second].copy_from_slice(&data[first..to_write]);
        }
        self.tail = (self.tail + to_write) % cap;
        self.len += to_write;
        to_write
    }

    fn pop_into(&mut self, out: &mut [u8]) -> usize {
        let to_read = out.len().min(self.len);
        if to_read == 0 {
            return 0;
        }
        let cap = self.buf.len();
        let first = to_read.min(cap - self.head);
        out[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        let second = to_read - first;
        if second > 0 {
            out[first..to_read].copy_from_slice(&self.buf[..second]);
        }
        self.head = (self.head + to_read) % cap;
        self.len -= to_read;
        to_read
    }
}

/// Sleeper callback used by [`DemandWriter`] backoff retries.
pub type SleepFn = Box<dyn FnMut(Duration) + Send>;

/// Buffered on-demand CFAPI hydration writer (`04` §4.2).
///
/// Allocates a **1 MiB (`0x10_0000`)** ring buffer, flushes aligned **4 KiB (`0x1000`)** chunks
/// via `CfExecute(CF_OPERATION_TYPE_TRANSFER_DATA)`, retries transient errors (`0x80070020`,
/// `0x80070021`, `0x800701AA`) up to 11 attempts with `[200..5000] ms` backoff, reports Shell
/// `IPropertyStore` progress, and supports cooperative cancellation.
pub struct DemandWriter {
    ring: RingBuffer,
    chunk_buf: Vec<u8>,
    max_flush_bytes: usize,
    sink: Box<dyn TransferSink>,
    progress: Option<Box<dyn ProgressReporter>>,
    progress_interval: Duration,
    last_progress_at: Option<Instant>,
    cancel_token: Arc<AtomicBool>,
    bytes_written: Arc<AtomicU64>,
    total_size: u64,
    start_offset: i64,
    finished: bool,
    sleeper: SleepFn,
}

impl DemandWriter {
    /// Creates a production [`DemandWriter`] backed by `CfExecute` and optional [`ShellProgressReporter`].
    ///
    /// Enforces Windows >= 10.0.16299 via `RtlGetVersion` (`04` §1.2).
    pub fn new(
        cldapi: Arc<CldApi>,
        connection_key: CF_CONNECTION_KEY,
        transfer_key: i64,
        request_key: i64,
        total_size: u64,
        progress_path: Option<PathBuf>,
    ) -> CfResult<Self> {
        let sink = CfTransferSink::new(cldapi, connection_key, transfer_key, request_key);
        let progress = progress_path.map(|p| Box::new(ShellProgressReporter::new(p)) as Box<dyn ProgressReporter>);
        let mut writer = Self::with_sink(Box::new(sink), progress, total_size, 0)?;
        writer.set_max_flush_bytes(DEMAND_WRITER_DEFAULT_MAX_FLUSH_BYTES);
        writer.progress_interval = Duration::from_millis(200);
        Ok(writer)
    }

    /// Creates a [`DemandWriter`] with a custom [`TransferSink`] and [`ProgressReporter`].
    pub fn with_sink(
        sink: Box<dyn TransferSink>,
        progress: Option<Box<dyn ProgressReporter>>,
        total_size: u64,
        start_offset: i64,
    ) -> CfResult<Self> {
        ensure_min_windows_version()?;
        Ok(Self {
            ring: RingBuffer::with_capacity(DEMAND_WRITER_RING_BYTES),
            chunk_buf: vec![0u8; DEMAND_WRITER_FLUSH_BYTES],
            max_flush_bytes: DEMAND_WRITER_FLUSH_BYTES,
            sink,
            progress,
            progress_interval: Duration::ZERO,
            last_progress_at: None,
            cancel_token: Arc::new(AtomicBool::new(false)),
            bytes_written: Arc::new(AtomicU64::new(0)),
            total_size,
            start_offset,
            finished: false,
            sleeper: Box::new(std::thread::sleep),
        })
    }

    /// Configures maximum aligned flush chunk size per `CfExecute` call (clamped to 4 KiB..1 MiB).
    pub fn set_max_flush_bytes(&mut self, bytes: usize) {
        let aligned = (bytes.clamp(DEMAND_WRITER_FLUSH_BYTES, DEMAND_WRITER_RING_BYTES)
            / DEMAND_WRITER_FLUSH_BYTES)
            * DEMAND_WRITER_FLUSH_BYTES;
        self.max_flush_bytes = aligned;
        if self.chunk_buf.len() < aligned {
            self.chunk_buf.resize(aligned, 0);
        }
    }

    /// Replaces the backoff sleep function (for deterministic unit tests).
    pub fn set_sleeper(&mut self, sleeper: SleepFn) {
        self.sleeper = sleeper;
    }

    /// Attaches an external cooperative cancellation flag.
    pub fn set_cancel_token(&mut self, token: Arc<AtomicBool>) {
        self.cancel_token = token;
    }

    /// Returns a handle to the cooperative cancellation flag.
    pub fn cancel_token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel_token)
    }

    /// Requests cancellation of any in-flight or upcoming transfer chunk.
    pub fn cancel(&self) {
        self.cancel_token.store(true, Ordering::Release);
    }

    /// Returns `true` if cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancel_token.load(Ordering::Acquire)
    }

    /// Returns total bytes successfully committed to the [`TransferSink`] so far.
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written.load(Ordering::Acquire)
    }

    /// Returns the ring buffer capacity in bytes (1 MiB).
    pub fn ring_capacity(&self) -> usize {
        self.ring.capacity()
    }

    /// Returns the number of buffered bytes currently waiting in the ring buffer.
    pub fn buffered_len(&self) -> usize {
        self.ring.len()
    }

    /// Writes `data` into the 1 MiB ring buffer, flushing 4 KiB aligned chunks to `CfExecute`.
    pub fn write(&mut self, data: &[u8]) -> CfResult<()> {
        if self.finished {
            return Err(CfError::InvalidArgument(
                "DemandWriter::write called after finish".to_string(),
            ));
        }
        let mut offset = 0usize;
        while offset < data.len() {
            if self.is_cancelled() {
                return Err(CfError::Cancelled);
            }
            let pushed = self.ring.push(&data[offset..]);
            offset += pushed;
            self.flush_rb()?;
            if pushed == 0 && self.ring.free_space() == 0 {
                // Should never happen because flush_rb drains 4 KiB chunks when len >= 4 KiB.
                return Err(CfError::InvalidArgument(
                    "ring buffer full after flush_rb".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Flushes all full 4 KiB-aligned (`0x1000`) chunks currently queued in the ring buffer,
    /// batching up to `max_flush_bytes` per `CfExecute` syscall without allocating.
    pub fn flush_rb(&mut self) -> CfResult<()> {
        while self.ring.len() >= DEMAND_WRITER_FLUSH_BYTES {
            let aligned = (self.ring.len() / DEMAND_WRITER_FLUSH_BYTES) * DEMAND_WRITER_FLUSH_BYTES;
            let to_flush = aligned.min(self.max_flush_bytes);
            let mut buf = std::mem::take(&mut self.chunk_buf);
            if buf.len() < to_flush {
                buf.resize(to_flush, 0);
            }
            let n = self.ring.pop_into(&mut buf[..to_flush]);
            debug_assert_eq!(n, to_flush);
            let res = self.do_write(&buf[..n], 0);
            self.chunk_buf = buf;
            res?;
        }
        Ok(())
    }

    /// Flushes all remaining bytes (including a `< 4 KiB` tail chunk) and clears Shell progress.
    pub fn finish(&mut self) -> CfResult<()> {
        if self.finished {
            return Ok(());
        }
        self.flush_rb()?;
        let rem = self.ring.len();
        if rem > 0 {
            let mut tail = vec![0u8; rem];
            let read = self.ring.pop_into(&mut tail);
            self.do_write(&tail[..read], 0)?;
        } else if self.bytes_written() == 0 {
            // Ensure zero-byte placeholders receive a 0-length STATUS_SUCCESS completion.
            self.do_write(&[], 0)?;
        }
        self.finished = true;
        if let Some(ref reporter) = self.progress {
            let _ = reporter.clear_progress();
        }
        Ok(())
    }

    /// Notifies CFAPI of a failed transfer using `ntstatus` (e.g., `STATUS_UNSUCCESSFUL`) and clears progress.
    pub fn fail(&mut self, ntstatus: i32) {
        if self.finished {
            return;
        }
        self.finished = true;
        let written = self.bytes_written();
        let offset = self.start_offset + written as i64;
        let remaining = self.total_size.saturating_sub(written) as i64;
        let _ = self.sink.fail_range(offset, remaining, ntstatus);
        if let Some(ref reporter) = self.progress {
            let _ = reporter.clear_progress();
        }
    }

    fn do_write(&mut self, data: &[u8], completion_status: i32) -> CfResult<()> {
        let current_offset = self.start_offset + self.bytes_written.load(Ordering::Acquire) as i64;
        let max_attempts = HYDRATION_RETRY_DELAYS_MS.len() + 1; // 11 attempts

        for attempt in 0..max_attempts {
            if self.is_cancelled() {
                return Err(CfError::Cancelled);
            }
            match self.sink.transfer_data(current_offset, data, completion_status) {
                Ok(()) => {
                    let new_total = self
                        .bytes_written
                        .fetch_add(data.len() as u64, Ordering::AcqRel)
                        + data.len() as u64;
                    if let Some(ref reporter) = self.progress {
                        if self.total_size > 0 {
                            let due = self.progress_interval.is_zero()
                                || new_total >= self.total_size
                                || self.last_progress_at.is_none_or(|prev| {
                                    prev.elapsed() >= self.progress_interval
                                });
                            if due {
                                self.last_progress_at = Some(Instant::now());
                                let _ = reporter
                                    .report_progress(new_total.min(self.total_size), self.total_size);
                            }
                        }
                    }
                    return Ok(());
                }
                Err(hr) => {
                    if !is_retryable_transfer_hr(hr) {
                        return Err(CfError::from_hresult("CfExecute(TRANSFER_DATA)", HRESULT(hr)));
                    }
                    let Some(&delay_ms) = HYDRATION_RETRY_DELAYS_MS.get(attempt) else {
                        return Err(CfError::RetryExhausted {
                            attempts: max_attempts,
                            last_hr: hr,
                        });
                    };
                    (self.sleeper)(Duration::from_millis(delay_ms));
                }
            }
        }
        unreachable!()
    }
}

/// Convenience helper for raw handle safety when caller owns a `HANDLE`.
#[allow(dead_code)]
pub(crate) fn _is_valid_handle(handle: HANDLE) -> bool {
    !handle.is_invalid() && !handle.0.is_null()
}

const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001_u32 as i32;

impl Drop for DemandWriter {
    fn drop(&mut self) {
        if !self.finished {
            self.fail(STATUS_UNSUCCESSFUL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_progress_gps_flags_matches_volatile_readwrite() {
        assert_eq!(TRANSFER_PROGRESS_GPS_FLAGS.0, 0x1002);
    }

    #[test]
    fn set_transfer_progress_never_mutates_file_content_or_mtime() {
        let unique = format!(
            "fnsync_cfapi_volatile_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample.xls");

        let mut content = vec![0u8; 512];
        content[..8].copy_from_slice(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1");
        std::fs::write(&path, &content).unwrap();

        let meta_before = std::fs::metadata(&path).unwrap();
        let mtime_before = meta_before.modified().unwrap();
        let len_before = meta_before.len();

        let _ = ShellProgressReporter::set_transfer_progress(&path, 128, 512);
        let _ = ShellProgressReporter::set_transfer_progress(&path, 0, 0);

        let meta_after = std::fs::metadata(&path).unwrap();
        assert_eq!(meta_after.len(), len_before);
        assert_eq!(meta_after.modified().unwrap(), mtime_before);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
