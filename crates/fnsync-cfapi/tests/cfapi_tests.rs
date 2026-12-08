use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use fnsync_cfapi::{
    build_callback_table, build_cf_sync_registration, dispatch_request, ensure_min_windows_version,
    fn_sync_provider_guid, is_retryable_transfer_hr, send_pipe_request, CfError, CfInSyncState,
    CfMenuCommand, CfMenuDelegate, CfPinAction, CfPinState, CfPlaceholderInfo, CfResult, CldApi,
    DemandWriter, MenuCommand, MenuStates, PipeMessage, PipeResponse, PipeServer,
    PipeServerConfig, PlaceholderIdentity, ProgressReporter, SyncRootConfig, TransferSink,
    CLDAPI_EXPORT_NAMES, RETRYABLE_TRANSFER_HRS,
};
use fnsync_proto::{
    DEMAND_WRITER_FLUSH_BYTES, DEMAND_WRITER_RING_BYTES, HYDRATION_RETRY_DELAYS_MS,
    PROVIDER_ID_BYTES, SYNC_ROOT_CONTEXT, SYNC_ROOT_IN_SYNC_POLICY,
};
use windows::Win32::Storage::CloudFilters::{
    CF_CALLBACK_TYPE_CANCEL_FETCH_DATA, CF_CALLBACK_TYPE_FETCH_DATA, CF_CALLBACK_TYPE_NONE,
    CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE, CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE_COMPLETION,
    CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION, CF_HYDRATION_POLICY_FULL,
    CF_PLACEHOLDER_STANDARD_INFO, CF_POPULATION_POLICY_FULL,
};

#[test]
fn cldapi_loads_all_17_symbols_on_arm64_host() {
    let api = CldApi::load().expect("cldapi.dll should load on Windows 11 ARM64");
    assert_eq!(api.resolved_symbol_names().len(), 17);
    assert_eq!(api.resolved_symbol_names(), &CLDAPI_EXPORT_NAMES);

    let global = CldApi::global().expect("CldApi::global should succeed");
    assert_eq!(global.resolved_symbol_names().len(), 17);

    let (major, _minor, build) =
        ensure_min_windows_version().expect("Windows version should be >= 10.0.16299");
    assert!(major >= 10);
    assert!(major > 10 || build >= 16_299);
}

#[test]
fn placeholder_identity_and_standard_info_round_trip() {
    let id = PlaceholderIdentity::new(42, "550e8400-e29b-41d4-a716-446655440000");
    let json_bytes = id.to_json_bytes().expect("serialize PlaceholderIdentity");
    let json_str = std::str::from_utf8(&json_bytes).expect("valid utf8");
    assert_eq!(
        json_str,
        r#"{"task_id":42,"node_id":"550e8400-e29b-41d4-a716-446655440000"}"#
    );
    let parsed = PlaceholderIdentity::from_json_bytes(&json_bytes).expect("parse object");
    assert_eq!(parsed, id);

    // Legacy 2-tuple array compatibility (04 §4.1)
    let legacy = br#"[42,"550e8400-e29b-41d4-a716-446655440000"]"#;
    let parsed_legacy = PlaceholderIdentity::from_json_bytes(legacy).expect("parse tuple");
    assert_eq!(parsed_legacy, id);

    // Synthetic CF_PLACEHOLDER_STANDARD_INFO buffer parsing
    let header_len = std::mem::offset_of!(CF_PLACEHOLDER_STANDARD_INFO, FileIdentity);
    let mut raw = vec![0u8; header_len + json_bytes.len()];
    let std_info = CF_PLACEHOLDER_STANDARD_INFO {
        OnDiskDataSize: 1024,
        ValidatedDataSize: 1024,
        ModifiedDataSize: 0,
        PinState: windows::Win32::Storage::CloudFilters::CF_PIN_STATE(1),
        InSyncState: windows::Win32::Storage::CloudFilters::CF_IN_SYNC_STATE(1),
        FileId: 999,
        SyncRootFileId: 1,
        FileIdentityLength: json_bytes.len() as u32,
        ..Default::default()
    };
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&std_info as *const CF_PLACEHOLDER_STANDARD_INFO).cast::<u8>(),
            raw.as_mut_ptr(),
            header_len,
        );
    }
    raw[header_len..].copy_from_slice(&json_bytes);

    let parsed_info = CfPlaceholderInfo::from_raw_buffer(&raw).expect("parse raw placeholder info");
    assert_eq!(parsed_info.pin_state, CfPinState::Pinned);
    assert_eq!(parsed_info.in_sync_state, CfInSyncState::InSync);
    assert!(parsed_info.is_hydrated());
    assert_eq!(parsed_info.parse_identity().unwrap(), id);
}

#[test]
fn cf_pin_action_mapping_table_matches_spec() {
    assert_eq!(CfPinAction::Pinned.action_index(), 0);
    assert_eq!(CfPinAction::Pinned.to_pin_state(), CfPinState::Pinned);
    assert!(!CfPinAction::Pinned.notifies_shell_item());

    assert_eq!(CfPinAction::Unpinned.action_index(), 1);
    assert_eq!(CfPinAction::Unpinned.to_pin_state(), CfPinState::Unpinned);

    assert_eq!(CfPinAction::Unspecified.action_index(), 2);
    assert_eq!(CfPinAction::Unspecified.to_pin_state(), CfPinState::Unspecified);
    assert!(CfPinAction::Unspecified.notifies_shell_item());

    assert_eq!(CfPinAction::Excluded.action_index(), 3);
    assert_eq!(CfPinAction::Excluded.to_pin_state(), CfPinState::Excluded);

    assert_eq!(CfPinAction::Inherit.action_index(), 4);
    assert_eq!(CfPinAction::Inherit.to_pin_state(), CfPinState::Inherit);
}

struct MockSink {
    chunks: Mutex<Vec<(i64, Vec<u8>, i32)>>,
    fail_plan: Mutex<Vec<Result<(), i32>>>,
    attempts: AtomicUsize,
}

impl MockSink {
    fn recording() -> Arc<Self> {
        Arc::new(Self {
            chunks: Mutex::new(Vec::new()),
            fail_plan: Mutex::new(Vec::new()),
            attempts: AtomicUsize::new(0),
        })
    }

    fn with_plan(plan: Vec<Result<(), i32>>) -> Arc<Self> {
        Arc::new(Self {
            chunks: Mutex::new(Vec::new()),
            fail_plan: Mutex::new(plan),
            attempts: AtomicUsize::new(0),
        })
    }
}

impl TransferSink for MockSink {
    fn transfer_data(&self, offset: i64, data: &[u8], completion_status: i32) -> Result<(), i32> {
        let idx = self.attempts.fetch_add(1, Ordering::AcqRel);
        let plan = self.fail_plan.lock().unwrap();
        if let Some(Err(hr)) = plan.get(idx) {
            return Err(*hr);
        }
        drop(plan);
        self.chunks
            .lock()
            .unwrap()
            .push((offset, data.to_vec(), completion_status));
        Ok(())
    }
}

struct MockProgress {
    updates: Mutex<Vec<(u64, u64)>>,
}

impl MockProgress {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            updates: Mutex::new(Vec::new()),
        })
    }
}

impl ProgressReporter for MockProgress {
    fn report_progress(&self, completed: u64, total: u64) -> CfResult<()> {
        self.updates.lock().unwrap().push((completed, total));
        Ok(())
    }
}

#[test]
fn demand_writer_ring_buffer_4kib_chunking_and_wraparound() {
    let sink = MockSink::recording();
    let progress = MockProgress::new();

    // 1.5 MiB payload exercises ring-buffer wraparound across the 1 MiB ring buffer.
    let total_len: usize = (1024 * 1024) + (512 * 1024) + 123;
    let payload: Vec<u8> = (0..total_len).map(|i| (i % 251) as u8).collect();

    let mut writer = DemandWriter::with_sink(
        Box::new(Arc::clone(&sink)),
        Some(Box::new(Arc::clone(&progress))),
        total_len as u64,
        0,
    )
    .expect("DemandWriter::with_sink");
    assert_eq!(writer.ring_capacity(), DEMAND_WRITER_RING_BYTES);

    // Feed irregular sizes (1000, 7000, 300_000, remainder)
    writer.write(&payload[..1_000]).unwrap();
    assert_eq!(writer.buffered_len(), 1_000);
    assert_eq!(sink.chunks.lock().unwrap().len(), 0);

    writer.write(&payload[1_000..8_000]).unwrap();
    // 8000 bytes -> 1 chunk of 4096 flushed, 3904 bytes buffered
    assert_eq!(writer.buffered_len(), 8_000 - DEMAND_WRITER_FLUSH_BYTES);
    assert_eq!(sink.chunks.lock().unwrap().len(), 1);

    writer.write(&payload[8_000..]).unwrap();
    assert_eq!(writer.buffered_len(), total_len % DEMAND_WRITER_FLUSH_BYTES);

    writer.finish().unwrap();
    assert_eq!(writer.buffered_len(), 0);
    assert_eq!(writer.bytes_written(), total_len as u64);

    let chunks = sink.chunks.lock().unwrap();
    let mut reassembled = Vec::with_capacity(total_len);
    let mut expected_offset = 0i64;
    for (idx, (offset, bytes, status)) in chunks.iter().enumerate() {
        assert_eq!(*offset, expected_offset);
        assert_eq!(*status, 0);
        if idx + 1 < chunks.len() {
            assert_eq!(bytes.len(), DEMAND_WRITER_FLUSH_BYTES);
        } else {
            assert_eq!(bytes.len(), total_len % DEMAND_WRITER_FLUSH_BYTES);
        }
        expected_offset += bytes.len() as i64;
        reassembled.extend_from_slice(bytes);
    }
    assert_eq!(reassembled, payload);

    // Final progress update must be [0, 0] clear
    let updates = progress.updates.lock().unwrap();
    assert!(updates.len() >= 2);
    assert_eq!(updates.last().copied(), Some((0, 0)));
}

#[test]
fn demand_writer_11_attempt_backoff_schedule_and_cancellation() {
    assert!(is_retryable_transfer_hr(RETRYABLE_TRANSFER_HRS[0]));
    assert!(is_retryable_transfer_hr(RETRYABLE_TRANSFER_HRS[1]));
    assert!(is_retryable_transfer_hr(RETRYABLE_TRANSFER_HRS[2]));
    assert!(!is_retryable_transfer_hr(0x8007_0005_u32 as i32));

    // Succeed on the 11th attempt (index 10) after 10 transient failures.
    let mut plan: Vec<Result<(), i32>> = vec![
        Err(0x8007_0020_u32 as i32),
        Err(0x8007_0021_u32 as i32),
        Err(0x8007_01AA_u32 as i32),
        Err(0x8007_0020_u32 as i32),
        Err(0x8007_0021_u32 as i32),
        Err(0x8007_01AA_u32 as i32),
        Err(0x8007_0020_u32 as i32),
        Err(0x8007_0021_u32 as i32),
        Err(0x8007_01AA_u32 as i32),
        Err(0x8007_0020_u32 as i32),
        Ok(()),
    ];
    let sink = MockSink::with_plan(plan.clone());
    let recorded_sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
    let sleeper_log = Arc::clone(&recorded_sleeps);

    let mut writer = DemandWriter::with_sink(Box::new(Arc::clone(&sink)), None, 512, 0).unwrap();
    writer.set_sleeper(Box::new(move |d| {
        sleeper_log.lock().unwrap().push(d.as_millis() as u64);
    }));
    writer.write(&[7u8; 512]).unwrap();
    writer.finish().unwrap();
    assert_eq!(sink.attempts.load(Ordering::Acquire), 11);
    assert_eq!(
        recorded_sleeps.lock().unwrap().as_slice(),
        &HYDRATION_RETRY_DELAYS_MS
    );

    // Exhaust all 11 attempts
    plan[10] = Err(0x8007_0020_u32 as i32);
    let sink_exhaust = MockSink::with_plan(plan);
    let mut writer_exhaust =
        DemandWriter::with_sink(Box::new(Arc::clone(&sink_exhaust)), None, 512, 0).unwrap();
    writer_exhaust.set_sleeper(Box::new(|_| {}));
    writer_exhaust.write(&[1u8; 512]).unwrap();
    let err = writer_exhaust.finish().unwrap_err();
    assert!(matches!(
        err,
        CfError::RetryExhausted {
            attempts: 11,
            last_hr
        } if last_hr == 0x8007_0020_u32 as i32
    ));

    // Cooperative cancellation aborts write immediately
    let sink_cancel = MockSink::recording();
    let mut writer_cancel =
        DemandWriter::with_sink(Box::new(Arc::clone(&sink_cancel)), None, 4096, 0).unwrap();
    let token = writer_cancel.cancel_token();
    token.store(true, Ordering::Release);
    assert!(matches!(writer_cancel.write(&[1u8; 16]), Err(CfError::Cancelled)));

    // Non-retryable error (E_ACCESSDENIED = 0x80070005) fails on attempt 1 with 0 sleeps
    let sink_fatal = MockSink::with_plan(vec![Err(0x8007_0005_u32 as i32)]);
    let fatal_sleeps = Arc::new(AtomicUsize::new(0));
    let fatal_sleeps_clone = Arc::clone(&fatal_sleeps);
    let mut writer_fatal =
        DemandWriter::with_sink(Box::new(Arc::clone(&sink_fatal)), None, 128, 0).unwrap();
    writer_fatal.set_sleeper(Box::new(move |_| {
        fatal_sleeps_clone.fetch_add(1, Ordering::AcqRel);
    }));
    writer_fatal.write(&[9u8; 128]).unwrap();
    let fatal_err = writer_fatal.finish().unwrap_err();
    assert_eq!(fatal_err.as_hresult(), Some(0x8007_0005_u32 as i32));
    assert_eq!(sink_fatal.attempts.load(Ordering::Acquire), 1);
    assert_eq!(fatal_sleeps.load(Ordering::Acquire), 0);

    // Zero-byte placeholder emits a single 0-length completion chunk
    let sink_empty = MockSink::recording();
    let mut writer_empty =
        DemandWriter::with_sink(Box::new(Arc::clone(&sink_empty)), None, 0, 0).unwrap();
    writer_empty.finish().unwrap();
    let empty_chunks = sink_empty.chunks.lock().unwrap();
    assert_eq!(empty_chunks.len(), 1);
    assert_eq!(empty_chunks[0], (0, Vec::new(), 0));
}

#[test]
fn registrar_and_connector_constants_match_re_spec() {
    let guid = fn_sync_provider_guid();
    assert_eq!(
        unsafe { std::mem::transmute::<windows::core::GUID, [u8; 16]>(guid) },
        PROVIDER_ID_BYTES
    );

    let temp_dir = std::env::temp_dir();
    let mut cfg = SyncRootConfig::new("FnSyncTest!Unit", "FnSync Test", &temp_dir);
    cfg.package_family_prefix = "com.fn-sync-test.re".into();
    cfg.fallback_aumid = "com.fn-sync-test.re_test!TrimSyncTest".into();
    cfg.explorer_clsid = Some("{aaaaaaaa-0000-0000-0000-000000000099}".into());
    cfg.validate().expect("temp_dir should validate");

    let spec = build_cf_sync_registration(&cfg);
    let reg = spec.registration();
    assert_eq!(reg.ProviderId, guid);
    assert_eq!(reg.SyncRootIdentityLength, SYNC_ROOT_CONTEXT.len() as u32);
    assert_eq!(spec.in_sync_policy(), SYNC_ROOT_IN_SYNC_POLICY);
    assert_eq!(spec.policies.Hydration.Primary, CF_HYDRATION_POLICY_FULL);
    assert_eq!(spec.policies.Population.Primary, CF_POPULATION_POLICY_FULL);
    assert_eq!(spec.policies.InSync.0, SYNC_ROOT_IN_SYNC_POLICY);

    // Invalid configs fail cleanly
    let mut bad = SyncRootConfig::new("", "Name", &temp_dir);
    assert!(matches!(bad.validate(), Err(CfError::InvalidArgument(_))));
    bad.sync_root_id = "id".into();
    bad.display_name = "".into();
    assert!(matches!(bad.validate(), Err(CfError::InvalidArgument(_))));
    bad.display_name = "Name".into();
    bad.sync_root_path = PathBuf::from("relative/path");
    assert!(matches!(bad.validate(), Err(CfError::InvalidArgument(_))));

    // Exact 5 callbacks + sentinel
    let table = build_callback_table();
    assert_eq!(table[0].Type, CF_CALLBACK_TYPE_FETCH_DATA);
    assert_eq!(table[1].Type, CF_CALLBACK_TYPE_CANCEL_FETCH_DATA);
    assert_eq!(table[2].Type, CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION);
    assert_eq!(table[3].Type, CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE);
    assert_eq!(table[4].Type, CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE_COMPLETION);
    assert_eq!(table[5].Type, CF_CALLBACK_TYPE_NONE);
    assert!(table[5].Callback.is_none());
}

struct TestMenuDelegate {
    invocations: Mutex<Vec<(String, Vec<String>)>>,
}

impl TestMenuDelegate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            invocations: Mutex::new(Vec::new()),
        })
    }
}

impl CfMenuDelegate for TestMenuDelegate {
    fn query_menu_states(&self, files: &[String]) -> CfResult<MenuStates> {
        let has_files = !files.is_empty();
        Ok(MenuStates {
            has_running_task: false,
            download: has_files,
            free_space: has_files,
            always_stay_local: has_files,
            cancel_stay_local: false,
        })
    }

    fn invoke(&self, command: &str, files: &[String]) -> CfResult<()> {
        let parsed: CfMenuCommand = command.parse()?;
        self.invocations
            .lock()
            .unwrap()
            .push((parsed.as_str().to_string(), files.to_vec()));
        Ok(())
    }
}

#[test]
fn named_pipe_server_round_trip_and_multiclient_stress() {
    let pipe_name = format!(r"\\.\pipe\FnSyncContextMenu_test_{}", std::process::id());
    let delegate = TestMenuDelegate::new();
    let server = PipeServer::start(
        PipeServerConfig::new(&pipe_name),
        Arc::clone(&delegate) as Arc<dyn CfMenuDelegate>,
    )
    .expect("start test pipe server");

    // 1. Ping -> Pong
    let pong = send_pipe_request(&pipe_name, &PipeMessage::Ping).expect("Ping RPC");
    assert_eq!(pong, PipeResponse::Pong);

    // 2. QueryMenuStates -> MenuStates with exact `cancel_stay_local` field name
    let states_resp = send_pipe_request(
        &pipe_name,
        &PipeMessage::QueryMenuStates {
            files: vec![r"D:\FnSync\test.bin".to_string()],
        },
    )
    .expect("QueryMenuStates RPC");
    assert_eq!(
        states_resp,
        PipeResponse::MenuStates(MenuStates {
            has_running_task: false,
            download: true,
            free_space: true,
            always_stay_local: true,
            cancel_stay_local: false,
        })
    );
    let wire_json = String::from_utf8(states_resp.to_json_bytes().unwrap()).unwrap();
    assert!(wire_json.contains("cancel_stay_local"));
    assert!(!wire_json.contains("cancel_always_stay_local"));

    // 3. Invoke all 13 CfMenuCommand variants (including core 4 MenuCommand variants)
    for cmd in CfMenuCommand::ALL {
        let resp = send_pipe_request(
            &pipe_name,
            &PipeMessage::Invoke {
                command: cmd.as_str().to_string(),
                files: vec![r"D:\FnSync\a.txt".to_string()],
            },
        )
        .expect("Invoke RPC");
        assert_eq!(resp, PipeResponse::Ok);
    }
    assert_eq!(
        MenuCommand::CancelAlwaysStayLocal.as_str(),
        CfMenuCommand::CancelAlwaysStayLocal.as_str()
    );

    // 4. Unknown command -> Error("Unknown command: foo")
    let err_resp = send_pipe_request(
        &pipe_name,
        &PipeMessage::Invoke {
            command: "foo".to_string(),
            files: vec![r"D:\FnSync\a.txt".to_string()],
        },
    )
    .expect("Unknown command RPC");
    assert_eq!(err_resp, PipeResponse::Error("Unknown command: foo".to_string()));

    // 5. Large message (> 64 KiB) exercises ERROR_MORE_DATA chunked reading
    let large_files: Vec<String> = (0..2500)
        .map(|i| format!(r"D:\FnSync\folder\subfolder\item_{i:04}.bin"))
        .collect();
    let req = PipeMessage::QueryMenuStates {
        files: large_files.clone(),
    };
    assert!(req.to_json_bytes().unwrap().len() > 64 * 1024);
    let large_resp = send_pipe_request(&pipe_name, &req).expect("large QueryMenuStates");
    assert_eq!(
        large_resp,
        PipeResponse::MenuStates(MenuStates {
            has_running_task: false,
            download: true,
            free_space: true,
            always_stay_local: true,
            cancel_stay_local: false,
        })
    );

    // 6. Multi-client concurrent bursts
    let mut handles = Vec::new();
    for t in 0..8 {
        let p = pipe_name.clone();
        handles.push(thread::spawn(move || {
            for j in 0..4 {
                let r = send_pipe_request(
                    &p,
                    &PipeMessage::Invoke {
                        command: "sync_now".to_string(),
                        files: vec![format!("file_{t}_{j}")],
                    },
                )
                .unwrap();
                assert_eq!(r, PipeResponse::Ok);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(delegate.invocations.lock().unwrap().len(), 13 + 32);

    // Direct dispatch check
    assert_eq!(
        dispatch_request(br#""Ping""#, delegate.as_ref()),
        PipeResponse::Pong
    );

    // Clean shutdown
    server.stop();
    thread::sleep(Duration::from_millis(20));
}

#[test]
fn placeholder_info_from_raw_buffer_handles_60_to_63_byte_headers_safely() {
    let header_len = std::mem::offset_of!(CF_PLACEHOLDER_STANDARD_INFO, FileIdentity);
    assert_eq!(header_len, 60);

    let std_info = CF_PLACEHOLDER_STANDARD_INFO {
        OnDiskDataSize: 4096,
        ValidatedDataSize: 4096,
        ModifiedDataSize: 0,
        PinState: windows::Win32::Storage::CloudFilters::CF_PIN_STATE(1),
        InSyncState: windows::Win32::Storage::CloudFilters::CF_IN_SYNC_STATE(1),
        FileId: 12345,
        SyncRootFileId: 67890,
        FileIdentityLength: 0,
        ..Default::default()
    };

    for buf_len in 60..=63 {
        let mut raw = vec![0u8; buf_len];
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&std_info as *const CF_PLACEHOLDER_STANDARD_INFO).cast::<u8>(),
                raw.as_mut_ptr(),
                header_len,
            );
        }
        let parsed = CfPlaceholderInfo::from_raw_buffer(&raw)
            .expect("60..=63 byte header without OOB read should parse cleanly");
        assert_eq!(parsed.on_disk_data_size, 4096);
        assert_eq!(parsed.file_id, 12345);
        assert_eq!(parsed.sync_root_file_id, 67890);
        assert_eq!(parsed.pin_state, CfPinState::Pinned);
        assert_eq!(parsed.in_sync_state, CfInSyncState::InSync);
        assert!(parsed.file_identity.is_empty());
    }

    let too_short = vec![0u8; header_len - 1];
    assert!(matches!(
        CfPlaceholderInfo::from_raw_buffer(&too_short),
        Err(CfError::InvalidArgument(_))
    ));
}

#[test]
fn cf_sync_registration_spec_constructs_valid_pointers_on_demand() {
    let temp_dir = std::env::temp_dir();
    let mut cfg = SyncRootConfig::new("FnSyncTest!Spec", "FnSync Spec", &temp_dir);
    cfg.provider_name = "FnSyncProvider".to_string();
    cfg.version = "2.1.0".to_string();
    cfg.context = b"ctx-payload".to_vec();

    let spec = build_cf_sync_registration(&cfg);
    let reg = spec.registration();
    unsafe {
        assert_eq!(reg.ProviderName.to_string().unwrap(), "FnSyncProvider");
        assert_eq!(reg.ProviderVersion.to_string().unwrap(), "2.1.0");
        assert_eq!(reg.SyncRootIdentityLength, b"ctx-payload".len() as u32);
        let ctx_slice = std::slice::from_raw_parts(
            reg.SyncRootIdentity.cast::<u8>(),
            reg.SyncRootIdentityLength as usize,
        );
        assert_eq!(ctx_slice, b"ctx-payload");
    }

    // Moving `spec` must keep `registration()` pointing to valid owned buffers.
    let moved_spec = spec;
    let moved_reg = moved_spec.registration();
    unsafe {
        assert_eq!(moved_reg.ProviderName.to_string().unwrap(), "FnSyncProvider");
    }

    cfg.context.clear();
    let empty_spec = build_cf_sync_registration(&cfg);
    let empty_reg = empty_spec.registration();
    assert!(empty_reg.SyncRootIdentity.is_null());
    assert_eq!(empty_reg.SyncRootIdentityLength, 0);
}

#[test]
fn demand_writer_fail_is_idempotent_and_drop_fails_unfinished_writer() {
    let sink = MockSink::recording();
    let progress = MockProgress::new();
    {
        let mut writer = DemandWriter::with_sink(
            Box::new(Arc::clone(&sink)),
            Some(Box::new(Arc::clone(&progress))),
            1024,
            0,
        )
        .unwrap();
        writer.fail(0xC000_0001_u32 as i32);
        writer.fail(0xC000_0001_u32 as i32);
    }
    assert_eq!(sink.chunks.lock().unwrap().len(), 1);
    assert_eq!(progress.updates.lock().unwrap().len(), 1);

    // Dropping without calling `finish` or `fail` emits one failure completion.
    let drop_sink = MockSink::recording();
    {
        let _writer = DemandWriter::with_sink(
            Box::new(Arc::clone(&drop_sink)),
            None,
            512,
            0,
        )
        .unwrap();
    }
    let drop_chunks = drop_sink.chunks.lock().unwrap();
    assert_eq!(drop_chunks.len(), 1);
    assert_eq!(drop_chunks[0].2, 0xC000_0001_u32 as i32);
}

#[test]
fn demand_writer_batched_4kib_aligned_flush_and_zero_loss() {
    let sink = MockSink::recording();
    let total_len: usize = (200 * 1024) + 123;
    let payload: Vec<u8> = (0..total_len).map(|i| (i % 251) as u8).collect();

    let mut writer = DemandWriter::with_sink(
        Box::new(Arc::clone(&sink)),
        None,
        total_len as u64,
        0,
    )
    .unwrap();
    writer.set_max_flush_bytes(64 * 1024);

    // Feed 100 KiB twice + 123 bytes -> expect 4 KiB-aligned batched flushes <= 64 KiB
    writer.write(&payload[..100 * 1024]).unwrap();
    writer.write(&payload[100 * 1024..200 * 1024]).unwrap();
    writer.write(&payload[200 * 1024..]).unwrap();
    writer.finish().unwrap();

    assert_eq!(writer.bytes_written(), total_len as u64);
    let chunks = sink.chunks.lock().unwrap();
    assert!(
        chunks.len() <= 8,
        "expected batched 64 KiB-capped flushes (<= 8), got {}",
        chunks.len()
    );
    let mut reassembled = Vec::with_capacity(total_len);
    let mut expected_offset = 0i64;
    for (idx, (offset, bytes, status)) in chunks.iter().enumerate() {
        assert_eq!(*offset, expected_offset);
        assert_eq!(*status, 0);
        if idx + 1 < chunks.len() {
            assert_eq!(bytes.len() % DEMAND_WRITER_FLUSH_BYTES, 0);
            assert!(bytes.len() <= 64 * 1024);
        } else {
            assert_eq!(bytes.len(), total_len % DEMAND_WRITER_FLUSH_BYTES);
        }
        expected_offset += bytes.len() as i64;
        reassembled.extend_from_slice(bytes);
    }
    assert_eq!(reassembled, payload);
}
