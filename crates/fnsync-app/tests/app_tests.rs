use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use fnsync_app::app::AppInstance;
use fnsync_app::bridge::CloudFilesBridge;
use fnsync_app::config::{CliArgs, RuntimeConfig};
use fnsync_cfapi::hydration::{DemandWriter, TransferSink};
use fnsync_cfapi::pipe_server::send_pipe_request;
use fnsync_cfapi::traits::{
    CfMenuDelegate, CfSyncDelegate, DehydrateContext, FetchDataContext, RenameCompletionContext,
};
use fnsync_core::{FileNodeRecord, Store, SyncEngine, SyncEngineConfig};
use fnsync_proto::auth::verify_hmac_signed;
use fnsync_proto::event_ws::AeadCtx;
use fnsync_proto::http_sync::{decode_sync_path, SyncRoute};
use fnsync_proto::models::{
    FileStatus, FilterRule, MenuStates, NodeData, NodeType, PipeMessage, PipeResponse,
    PlaceholderIdentity, SyncMode, TaskStatus, ROOT_NODE_ID,
};
use fnsync_proto::pb::{
    msg_ctl_action, travel_node, ws_message, MsgHandshakePerm, MsgHandshakeResp, MsgServerPubKey,
    TravelDirAttr, TravelFileAttr, TravelNode, WatchResp, WsMessage,
};
use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use rsa::pkcs8::EncodePublicKey;
use rsa::RsaPrivateKey;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsRawMessage;

#[derive(Default)]
struct MockTransferSink {
    chunks: Mutex<Vec<(i64, Vec<u8>, i32)>>,
}

impl MockTransferSink {
    fn assembled_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (offset, data, status) in self.chunks.lock().unwrap().iter() {
            if *status != 0 || data.is_empty() {
                continue;
            }
            let start = *offset as usize;
            let end = start + data.len();
            if end > out.len() {
                out.resize(end, 0);
            }
            out[start..end].copy_from_slice(data);
        }
        out
    }
}

impl TransferSink for MockTransferSink {
    fn transfer_data(&self, offset: i64, data: &[u8], completion_status: i32) -> Result<(), i32> {
        self.chunks
            .lock()
            .unwrap()
            .push((offset, data.to_vec(), completion_status));
        Ok(())
    }
}

fn unique_pipe(suffix: &str) -> String {
    format!(
        r"\\.\pipe\FnSyncContextMenu_test_{}_{}",
        std::process::id(),
        suffix
    )
}

#[test]
fn cli_and_isolated_config_never_touch_production_paths() {
    let cli = CliArgs::parse([
        "--isolated",
        "--data-dir",
        r"C:\Temp\fn_test",
        "--port",
        "0",
        "--pipe-name",
        "CustomTestPipe",
        "--aumid",
        "Test.Aumid!App",
        "--sync-root-prefix=FnSyncArm64Test",
        "--no-tray",
        "--autostart",
    ])
    .unwrap();

    assert!(cli.isolated);
    assert!(cli.no_tray);
    assert!(cli.autostart);
    assert_eq!(cli.port, 0);
    assert_eq!(cli.explicit_aumid.as_deref(), Some("Test.Aumid!App"));
    assert_eq!(cli.sync_root_prefix.as_deref(), Some("FnSyncArm64Test"));

    let cfg = RuntimeConfig::from_cli(cli);
    assert!(cfg.isolated);
    // `--isolated` strictly suppresses autostart registry writes.
    assert!(!cfg.autostart);
    assert_eq!(cfg.data_dir, PathBuf::from(r"C:\Temp\fn_test"));
    assert_eq!(cfg.pipe_name, r"\\.\pipe\CustomTestPipe");
    assert_eq!(cfg.explicit_aumid.as_deref(), Some("Test.Aumid!App"));
    assert_eq!(cfg.sync_root_prefix.as_deref(), Some("FnSyncArm64Test"));

    let cli_eq = CliArgs::parse(["--aumid=Other!App", "--sync-root-prefix", "AltPrefix"]).unwrap();
    assert_eq!(cli_eq.explicit_aumid.as_deref(), Some("Other!App"));
    assert_eq!(cli_eq.sync_root_prefix.as_deref(), Some("AltPrefix"));
    assert!(CliArgs::usage().contains("--aumid"));
    assert!(CliArgs::usage().contains("--sync-root-prefix"));

    let default_isolated = RuntimeConfig::from_cli(CliArgs {
        isolated: true,
        ..Default::default()
    });
    let data_str = default_isolated.data_dir.to_string_lossy();
    assert!(!data_str.contains("飞牛同步"));
    assert!(!data_str.contains("com.fn-sync-client.app"));
    assert_ne!(default_isolated.pipe_name, r"\\.\pipe\FnSyncContextMenu");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolated_startup_wal_lifecycle_and_shutdown() {
    let dir = TempDir::new().unwrap();
    let pipe = unique_pipe("wal_life");
    let cfg = RuntimeConfig {
        data_dir: dir.path().to_path_buf(),
        port: 0,
        pipe_name: pipe.clone(),
        isolated: true,
        no_tray: true,
        autostart: false,
        open_browser: false,
        explicit_aumid: None,
        sync_root_prefix: None,
    };

    let app = AppInstance::start(cfg, tokio::runtime::Handle::current())
        .await
        .unwrap();

    // Single-DB WAL mode verified
    assert_eq!(app.store.journal_mode().unwrap(), "wal");
    assert!(dir.path().join("fnsync_state.sqlite").exists());
    assert!(!dir.path().join("database.sqlite").exists());
    assert!(!dir.path().join("log.sqlite").exists());
    assert!(!dir.path().join("base_versions.sqlite").exists());

    // Pipe server responds Pong on isolated pipe
    let pong = tokio::task::spawn_blocking(move || send_pipe_request(&pipe, &PipeMessage::Ping))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pong, PipeResponse::Pong);

    app.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_store_lookup_dehydrate_and_pipe_menu_round_trip() {
    let dir = TempDir::new().unwrap();
    let sync_root = dir.path().join("SyncFolder");
    std::fs::create_dir_all(sync_root.join("docs")).unwrap();
    let file_path = sync_root.join("docs").join("report.txt");
    std::fs::write(&file_path, b"hello").unwrap();

    let pipe = unique_pipe("menu_bridge");
    let cfg = RuntimeConfig {
        data_dir: dir.path().to_path_buf(),
        port: 0,
        pipe_name: pipe.clone(),
        isolated: true,
        no_tray: true,
        autostart: false,
        open_browser: false,
        explicit_aumid: None,
        sync_root_prefix: None,
    };

    let app = AppInstance::start(cfg, tokio::runtime::Handle::current())
        .await
        .unwrap();

    let acc_id = app
        .store
        .insert_nas_account(&fnsync_core::NasAccountCreate {
            nas_id: "nas-test-1".into(),
            uid: 1000,
            nas_name: "TestNAS".into(),
            address: "10.0.0.5:5667".into(),
            conn_type: "ip".into(),
            username: "sunny".into(),
            secret_data: String::new(),
            long_token: "lt".into(),
            token: "tok".into(),
            failed_code: 0,
            pub_key: String::new(),
            secret: B64_STANDARD.encode([0x11u8; 32]),
            si: "si".into(),
            computer_name: "ARM64".into(),
            fnos_version: "1.2.5".into(),
            cookie: String::new(),
        })
        .unwrap();

    let task_id = app
        .store
        .create_task(&fnsync_proto::models::TaskEntryCreate {
            name: "DocsTask".into(),
            address: "10.0.0.5:5667".into(),
            conn_type: "ip".into(),
            uuid: "u-1".into(),
            identifier: "tieren.SyncFile-sunny-10.0.0.5:5667".into(),
            mode: SyncMode::Bisynchronous,
            nas_path: "/vol1/1000/Docs".into(),
            pc_path: sync_root.to_string_lossy().into_owned(),
            status: TaskStatus::Paused.as_i32(),
            nas_acc_id: acc_id,
            is_init_sync: 0,
            filter_rule: FilterRule::default().to_db(),
            open_cloud: true,
            open_mirror: false,
        })
        .unwrap();

    // Insert file_nodes hierarchy: root -> docs -> report.txt
    let dir_node = FileNodeRecord::from_node(NodeData {
        id: "node-dir-docs".into(),
        parent_id: Some(ROOT_NODE_ID.into()),
        name: "docs".into(),
        node_type: NodeType::Dir,
        task_id,
        status: FileStatus::Completed,
        version: Some(1),
        local_modified_time: Some(1700000000),
        nas_modified_time: Some(1700000000),
        file_index: None,
        created_at: 1700000000,
        update_at: 1700000000,
        file_size: None,
        hash: None,
        pinned: false,
    });
    let mut file_node = FileNodeRecord::from_node(NodeData {
        id: "node-file-report".into(),
        parent_id: Some("node-dir-docs".into()),
        name: "report.txt".into(),
        node_type: NodeType::File,
        task_id,
        status: FileStatus::Completed,
        version: Some(3),
        local_modified_time: Some(1700000000),
        nas_modified_time: Some(1700000000),
        file_index: Some(4242),
        created_at: 1700000000,
        update_at: 1700000000,
        file_size: Some(5),
        hash: None,
        pinned: false,
    });
    file_node.hydrated = true;
    app.store
        .upsert_file_nodes_batch(&[dir_node, file_node])
        .unwrap();

    // Verify Store lookup via PlaceholderIdentity even when raw_path is empty
    let identity = PlaceholderIdentity::new(task_id as u64, "node-file-report");
    let (resolved_tid, resolved_path) = app
        .bridge
        .resolve_task_and_path(Some(&identity), "")
        .unwrap();
    assert_eq!(resolved_tid, task_id);
    assert_eq!(resolved_path, file_path);
    assert!(app
        .bridge
        .lookup_file_node(task_id, Some(&identity), &file_path)
        .unwrap()
        .is_some());

    // CfSyncDelegate::on_dehydrate marks hydrated=false in Store
    app.bridge
        .on_dehydrate(DehydrateContext {
            normalized_path: file_path.to_string_lossy().into_owned(),
            file_identity: identity.to_json_bytes().unwrap(),
            parsed_identity: Some(identity.clone()),
            reason: 1,
            flags: 0,
        })
        .unwrap();
    let updated_node = app
        .store
        .get_file_node(task_id, "node-file-report")
        .unwrap()
        .unwrap();
    assert!(!updated_node.hydrated);

    // PipeServer QueryMenuStates over isolated pipe
    let pipe_q = pipe.clone();
    let file_str = file_path.to_string_lossy().into_owned();
    let states_resp = tokio::task::spawn_blocking(move || {
        send_pipe_request(
            &pipe_q,
            &PipeMessage::QueryMenuStates {
                files: vec![file_str],
            },
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(states_resp, PipeResponse::MenuStates(MenuStates::default()));

    // Verify CfMenuDelegate direct query & pause_sync command
    assert_eq!(
        app.bridge.query_menu_states(&[file_path.to_string_lossy().into_owned()]).unwrap(),
        MenuStates::default()
    );

    app.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_fetch_data_and_rename_round_trip_with_mock_sync_server() {
    let dir = TempDir::new().unwrap();
    let sync_root = dir.path().join("CloudRoot");
    std::fs::create_dir_all(&sync_root).unwrap();

    // Mock unified HTTP (/sync/*) + WS (/sync/event/register) server on one TCP port
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nas_addr = listener.local_addr().unwrap();
    let payload_bytes: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
    let payload_for_srv = payload_bytes.clone();
    let renamed_paths: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let renamed_clone = Arc::clone(&renamed_paths);
    let shared_post: Arc<Mutex<Option<Arc<AeadCtx>>>> = Arc::new(Mutex::new(None));
    let shared_post_clone = Arc::clone(&shared_post);

    let srv_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let payload = payload_for_srv.clone();
            let renamed = Arc::clone(&renamed_clone);
            let post_slot = Arc::clone(&shared_post_clone);
            tokio::spawn(async move {
                let mut peek_buf = [0u8; 4096];
                let Ok(n) = stream.peek(&mut peek_buf).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&peek_buf[..n]);
                if head.contains("Upgrade: websocket") || head.contains("upgrade: websocket") {
                    let mut client_pub_opt: Option<Vec<u8>> = None;
                    let mut ws = tokio_tungstenite::accept_hdr_async(
                        stream,
                        |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                         mut resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                            let pre = AeadCtx::pre_ecdh();
                            if let Some(x_client) = req.headers().get("x-client").and_then(|v| v.to_str().ok()) {
                                client_pub_opt = pre.decrypt_b64(x_client).ok();
                            }
                            resp.headers_mut()
                                .insert("x-ws-wire-format", "protobuf".parse().unwrap());
                            resp.headers_mut()
                                .insert("x-server-version", "0.21.0".parse().unwrap());
                            Ok(resp)
                        },
                    )
                    .await
                    .unwrap();
                    let pre = AeadCtx::pre_ecdh();
                    let c_pub = client_pub_opt.expect("x-client header");
                    let (srv_sec, srv_pub) = AeadCtx::generate_static_keypair();
                    let enc_srv_pub = pre.encrypt(&srv_pub).unwrap();
                    let sp = WsMessage::from_action(ws_message::Action::ServerPubKey(
                        MsgServerPubKey {
                            pubkey: enc_srv_pub,
                        },
                    ))
                    .encode_to_vec();
                    let _ = ws.send(WsRawMessage::Binary(sp)).await;
                    let post = Arc::new(AeadCtx::from_ecdh_static(&srv_sec, &c_pub).unwrap());
                    *post_slot.lock().unwrap() = Some(Arc::clone(&post));
                    let _ = ws.next().await; // HandshakeReq
                    for act in [
                        ws_message::Action::HandshakeResp(MsgHandshakeResp {
                            nasid: "nas-m".into(),
                        }),
                        ws_message::Action::HandshakePerm(MsgHandshakePerm { has_exists: false }),
                    ] {
                        let enc = post.encrypt_ws_message(&WsMessage::from_action(act)).unwrap();
                        let _ = ws.send(WsRawMessage::Binary(enc)).await;
                    }
                    while let Some(Ok(WsRawMessage::Binary(bin))) = ws.next().await {
                        let m = post.decrypt_ws_message(&bin).unwrap();
                        if let Some(ws_message::Action::CtlAction(ctl)) = m.action {
                            if matches!(ctl.action, Some(msg_ctl_action::Action::AddWatch(_))) {
                                let enc = post
                                    .encrypt_ws_message(&WsMessage::ctl_action(
                                        ctl.req_id,
                                        msg_ctl_action::Action::WatchResp(WatchResp { resp: None }),
                                    ))
                                    .unwrap();
                                let _ = ws.send(WsRawMessage::Binary(enc)).await;
                            }
                        }
                    }
                    return;
                }

                // Plain HTTP /sync/* handler
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let Ok(r) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if r == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..r]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header_str = String::from_utf8_lossy(&req_buf[..pos]).to_string();
                        let mut lines = header_str.lines();
                        let req_line = lines.next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let _method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        let mut headers = HashMap::new();
                        for l in lines {
                            if let Some((k, v)) = l.split_once(':') {
                                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                            }
                        }

                        // Drain request body if Content-Length is present so Windows loopback doesn't RST.
                        let content_len = headers
                            .get("content-length")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(0);
                        let body_start = pos + 4;
                        while req_buf.len() < body_start + content_len {
                            let Ok(r) = stream.read(&mut tmp).await else {
                                break;
                            };
                            if r == 0 {
                                break;
                            }
                            req_buf.extend_from_slice(&tmp[..r]);
                        }

                        if path == SyncRoute::Travel.path() {
                            let empty_tree = TravelDirAttr {
                                path: "/vol1/1000/Sync".into(),
                                ct: Some(1),
                                mt: Some(1),
                                deleted: false,
                                dirs: vec![TravelNode {
                                    node: Some(travel_node::Node::F(TravelFileAttr {
                                        path: "/vol1/1000/Sync/doc.bin".into(),
                                        ct: Some(1),
                                        mt: Some(1),
                                        sz: Some(payload.len() as u64),
                                        chksum: vec![],
                                        deleted: false,
                                    })),
                                }],
                            };
                            let node = TravelNode {
                                node: Some(travel_node::Node::D(empty_tree)),
                            };
                            let post = post_slot
                                .lock()
                                .unwrap()
                                .as_ref()
                                .expect("post aead initialized")
                                .clone();
                            let body = post.encrypt(&node.encode_to_vec()).unwrap();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.write_all(&body).await;
                        } else if path == SyncRoute::GenDiff.path() || path == SyncRoute::Upload.path() {
                            let resp = format!(
                                "HTTP/1.1 409 Conflict\r\nx-result: nodiff\r\nx-version: 7\r\nx-origin-len: {}\r\nx-content-len: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                payload.len(),
                                payload.len(),
                                payload.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.write_all(&payload).await;
                        } else if path == SyncRoute::Rename.path() {
                            let old_p = headers
                                .get("x-src")
                                .and_then(|v| decode_sync_path(v).ok())
                                .unwrap_or_default();
                            let new_p = headers
                                .get("x-dst")
                                .and_then(|v| decode_sync_path(v).ok())
                                .unwrap_or_default();
                            renamed.lock().unwrap().push((old_p, new_p));
                            let resp = "HTTP/1.1 200 OK\r\nx-version: 8\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = stream.write_all(resp.as_bytes()).await;
                        } else {
                            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                        break;
                    }
                }
            });
        }
    });

    let store = Store::open(dir.path().join("fnsync_state.sqlite")).unwrap();
    let acc_id = store
        .insert_nas_account(&fnsync_core::NasAccountCreate {
            nas_id: "nas-m".into(),
            uid: 1000,
            nas_name: "MockNAS".into(),
            address: nas_addr.to_string(),
            conn_type: "ip".into(),
            username: "alice".into(),
            secret_data: String::new(),
            long_token: "lt".into(),
            token: "tok".into(),
            failed_code: 0,
            pub_key: String::new(),
            secret: B64_STANDARD.encode([0x22u8; 32]),
            si: "si".into(),
            computer_name: "PC".into(),
            fnos_version: "1.2.5".into(),
            cookie: String::new(),
        })
        .unwrap();

    let task_id = store
        .create_task(&fnsync_proto::models::TaskEntryCreate {
            name: "MockTask".into(),
            address: nas_addr.to_string(),
            conn_type: "ip".into(),
            uuid: "u-mock".into(),
            identifier: "tieren.SyncFile-alice-mock".into(),
            mode: SyncMode::Bisynchronous,
            nas_path: "/vol1/1000/Sync".into(),
            pc_path: sync_root.to_string_lossy().into_owned(),
            status: TaskStatus::Init.as_i32(),
            nas_acc_id: acc_id,
            is_init_sync: 0,
            filter_rule: FilterRule::default().to_db(),
            open_cloud: false,
            open_mirror: false,
        })
        .unwrap();

    let bridge = Arc::new(
        CloudFilesBridge::new(store.clone(), tokio::runtime::Handle::current(), true).unwrap(),
    );
    let engine = Arc::new(SyncEngine::new(
        store.clone(),
        bridge.clone(),
        SyncEngineConfig {
            use_tls: false,
            danger_accept_invalid_certs: true,
            ..Default::default()
        },
    ));
    bridge.attach_engine(&engine);
    engine.start_task(task_id).await.unwrap();

    let doc_path = sync_root.join("doc.bin");
    let sink = Arc::new(MockTransferSink::default());
    let mut writer =
        DemandWriter::with_sink(Box::new(Arc::clone(&sink)), None, payload_bytes.len() as u64, 0)
            .unwrap();

    bridge
        .on_fetch_data(
            FetchDataContext {
                connection_key: 1,
                transfer_key: 2,
                request_key: 3,
                normalized_path: doc_path.to_string_lossy().into_owned(),
                file_identity: Vec::new(),
                parsed_identity: None,
                required_file_offset: 0,
                required_length: payload_bytes.len() as i64,
                optional_file_offset: 0,
                optional_length: 0,
                file_size: payload_bytes.len() as i64,
                fetch_flags: 0,
                process_id: 0,
                process_image_path: None,
            },
            &mut writer,
        )
        .unwrap();

    assert_eq!(sink.assembled_bytes(), payload_bytes);

    // Verify CfSyncDelegate::on_rename_completion delegates cleanly
    let renamed_local = sync_root.join("doc_renamed.bin");
    bridge
        .on_rename_completion(RenameCompletionContext {
            source_path: doc_path.to_string_lossy().into_owned(),
            target_path: renamed_local.to_string_lossy().into_owned(),
            file_identity: Vec::new(),
            parsed_identity: None,
            is_directory: false,
            flags: 0,
        })
        .unwrap();
    {
        let calls = renamed_paths.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].0.ends_with("doc.bin"));
        assert!(calls[0].1.ends_with("doc_renamed.bin"));
    }

    engine.shutdown().await.unwrap();
    srv_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn axum_api_endpoints_and_sse_round_trip() {
    // Mock NAS `/websocket?type=main` server for /api/login & /api/nas/ls
    let priv_key = RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap();
    let pub_pem = priv_key
        .to_public_key()
        .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
        .unwrap();
    let sec_b64 = B64_STANDARD.encode([0x55u8; 32]);

    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = ws_listener.accept().await {
            let pk = priv_key.clone();
            let pem = pub_pem.clone();
            let sb = sec_b64.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(WsRawMessage::Text(txt))) = ws.next().await {
                    let json_str = if txt.trim_start().starts_with('{') {
                        txt
                    } else {
                        verify_hmac_signed(&sb, &txt).unwrap()
                    };
                    let v: Value = serde_json::from_str(&json_str).unwrap();
                    let req = v.get("req").and_then(|r| r.as_str()).unwrap_or("");
                    let reqid = v
                        .get("reqid")
                        .and_then(|r| r.as_str())
                        .unwrap_or("")
                        .to_string();

                    let reply = match req {
                        "util.crypto.getRSAPub" => serde_json::json!({
                            "errno": 0,
                            "pub": pem,
                            "si": "si-test",
                            "reqid": reqid,
                        }),
                        "encrypted" => {
                            assert!(
                                v.get("reqid").is_none(),
                                "outer encrypted envelope must not carry reqid"
                            );
                            let enc_key = B64_STANDARD
                                .decode(v["rsa"].as_str().unwrap())
                                .unwrap();
                            let key_bytes = pk.decrypt(rsa::Pkcs1v15Encrypt, &enc_key).unwrap();
                            let iv_arr: [u8; 16] = B64_STANDARD
                                .decode(v["iv"].as_str().unwrap())
                                .unwrap()
                                .try_into()
                                .unwrap();
                            let crypto = fnsync_proto::AuthCrypto::from_parts(
                                String::from_utf8(key_bytes).unwrap(),
                                iv_arr,
                            )
                            .unwrap();
                            let inner: Value = serde_json::from_str(
                                &crypto.aes_cbc_decrypt(v["aes"].as_str().unwrap()).unwrap(),
                            )
                            .unwrap();
                            let raw_secret = B64_STANDARD.decode(&sb).unwrap();
                            let enc_sec = crypto.aes_cbc_encrypt(&raw_secret).unwrap();
                            serde_json::json!({
                                "errno": 0,
                                "secret": enc_sec,
                                "token": "tok-1",
                                "longToken": "lt-1",
                                "uid": 1000,
                                "reqid": inner["reqid"],
                            })
                        }
                        "appcgi.sysinfo.getHostName" => serde_json::json!({
                            "errno": 0,
                            "hostName": "EasyTierNAS",
                            "uid": 1000,
                            "trimVersion": "1.2.8",
                            "reqid": reqid,
                        }),
                        "appcgi.sysinfo.getMachineId" => serde_json::json!({
                            "errno": 0,
                            "machineId": "mach-easytier-1",
                            "reqid": reqid,
                        }),
                        "stor.getUserStorage" => serde_json::json!({
                            "errno": 0,
                            "stor": [{ "storId": 1, "name": "Vol1", "path": "/vol1/1000" }],
                            "reqid": reqid,
                        }),
                        "file.lsDir" => serde_json::json!({
                            "errno": 0,
                            "files": [{ "name": "Documents", "path": "/vol1/1000/Documents", "isDir": true }],
                            "reqid": reqid,
                        }),
                        "file.ls" => serde_json::json!({
                            "errno": 0,
                            "files": [{ "name": "Sub", "path": "/vol1/1000/Documents/Sub", "isDir": true, "size": 0 }],
                            "reqid": reqid,
                        }),
                        "file.mkdir" => serde_json::json!({ "errno": 0, "reqid": reqid }),
                        _ => serde_json::json!({ "errno": 0, "reqid": reqid }),
                    };
                    let _ = ws.send(WsRawMessage::Text(reply.to_string())).await;
                }
            });
        }
    });

    let dir = TempDir::new().unwrap();
    let pc_dir = dir.path().join("LocalSync");
    std::fs::create_dir_all(&pc_dir).unwrap();

    let app = AppInstance::start(
        RuntimeConfig {
            data_dir: dir.path().to_path_buf(),
            port: 0,
            pipe_name: unique_pipe("axum_api"),
            isolated: true,
            no_tray: true,
            autostart: false,
            open_browser: false,
            explicit_aumid: None,
            sync_root_prefix: None,
        },
        tokio::runtime::Handle::current(),
    )
    .await
    .unwrap();

    let base = app.dashboard_url().trim_end_matches('/').to_string();
    let http = reqwest::Client::new();

    // 1. Embedded UI HTML & health
    let html = http.get(format!("{base}/")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("FnSync ARM64"));
    let health: Value = http
        .get(format!("{base}/api/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["isolated"], true);

    // 2. Reject fnid, succeed Direct-IP login
    let bad_login = http
        .post(format!("{base}/api/login"))
        .json(&serde_json::json!({
            "address": "myfnid",
            "username": "a",
            "password": "b",
            "conn_type": "fnid"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_login.status(), 400);

    let login_resp: Value = http
        .post(format!("{base}/api/login"))
        .json(&serde_json::json!({
            "address": ws_addr.to_string(),
            "username": "sunny",
            "password": "pw",
            "conn_type": "ip",
            "use_tls": false,
            "danger_accept_invalid_certs": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(login_resp["ok"], true);
    let acc_id = login_resp["account"]["id"].as_i64().unwrap();
    assert_eq!(login_resp["account"]["nas_name"], "EasyTierNAS");

    // 3. NAS storage picker
    let ls_root: Value = http
        .get(format!("{base}/api/nas/ls?nas_acc_id={acc_id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!ls_root["items"].as_array().unwrap().is_empty());

    let ls_sub: Value = http
        .get(format!("{base}/api/nas/ls?nas_acc_id={acc_id}&path=/vol1/1000/Documents"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ls_sub["items"][0]["name"], "Sub");

    // 4. Task CRUD + Pause/Resume + Selective folder sync
    let created: Value = http
        .post(format!("{base}/api/tasks"))
        .json(&serde_json::json!({
            "name": "MySync",
            "nas_acc_id": acc_id,
            "mode": "bisynchronous",
            "nas_path": "/vol1/1000/Documents",
            "pc_path": pc_dir.to_string_lossy(),
            "open_cloud": true,
            "paused": true,
            "excluded_folders": ["tmp_cache"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let task_id = created["task"]["id"].as_i64().unwrap();

    let tasks: Vec<Value> = http
        .get(format!("{base}/api/tasks"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0]["excluded_folders"][0], "tmp_cache");

    let updated: Value = http
        .put(format!("{base}/api/tasks/{task_id}"))
        .json(&serde_json::json!({
            "name": "MySyncRenamed",
            "mode": "downloadonly",
            "open_cloud": true,
            "excluded_folders": ["build"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated["task"]["name"], "MySyncRenamed");
    // `downloadonly` forces `open_cloud` to false (0)
    assert_eq!(updated["task"]["open_cloud"], 0);

    let folders: Vec<String> = http
        .get(format!("{base}/api/tasks/{task_id}/folders"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(folders, vec!["build"]);

    // 5. SSE /api/events delivers initial status frame
    {
        let sse_resp = http.get(format!("{base}/api/events")).send().await.unwrap();
        assert_eq!(sse_resp.status(), 200);
        let mut stream = sse_resp.bytes_stream();
        let first_chunk = tokio::time::timeout(Duration::from_secs(3), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&first_chunk);
        assert!(text.contains("event: status"));
    }

    // 6. Settings + Logs
    let settings: Value = http
        .put(format!("{base}/api/settings"))
        .json(&serde_json::json!({
            "upload_limit_kbps": 1024,
            "download_limit_kbps": 2048,
            "autostart": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(settings["upload_limit_kbps"], 1024);
    assert_eq!(settings["download_limit_kbps"], 2048);
    // Isolated mode keeps autostart false!
    assert_eq!(settings["autostart"], false);

    let logs_resp: Value = http
        .get(format!("{base}/api/logs?page=1&page_size=20"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(logs_resp["total"].is_u64());

    // 7. Logout fails while task exists, succeeds after deleting task
    let logout_conflict = http
        .post(format!("{base}/api/logout"))
        .json(&serde_json::json!({ "nas_acc_id": acc_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(logout_conflict.status(), 409);

    let del = http
        .delete(format!("{base}/api/tasks/{task_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), 200);

    let logout_ok = http
        .post(format!("{base}/api/logout"))
        .json(&serde_json::json!({ "nas_acc_id": acc_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(logout_ok.status(), 200);

    app.shutdown().await.unwrap();
    ws_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_sync_root_identity_override_applies_prefix_and_aumid() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path().join("fnsync_state.sqlite")).unwrap();
    let task = fnsync_proto::models::Task {
        id: 7,
        nas_acc_id: 1,
        name: "MyDocs".to_string(),
        address: "127.0.0.1:5666".to_string(),
        conn_type: "ip".to_string(),
        uuid: "task-uuid-7".to_string(),
        identifier: "orig.SyncFile-u1-addr".to_string(),
        mode: SyncMode::Bisynchronous,
        nas_path: "/vol1/1000/MyDocs".to_string(),
        pc_path: dir.path().join("MyDocs").to_string_lossy().into_owned(),
        status: TaskStatus::Init.as_i32(),
        is_init_sync: 0,
        created_at: 0,
        updated_at: 0,
        open_cloud: 1,
        open_mirror: 0,
    };

    let default_bridge =
        CloudFilesBridge::new(store.clone(), tokio::runtime::Handle::current(), true).unwrap();
    let default_cfg = default_bridge.build_sync_root_config(&task);
    assert_eq!(default_cfg.sync_root_id, "orig.SyncFile-u1-addr!Task-7");
    assert_eq!(default_cfg.display_name, "MyDocs");
    assert_eq!(default_cfg.explicit_aumid, None);

    let override_bridge = CloudFilesBridge::new(store, tokio::runtime::Handle::current(), true)
        .unwrap()
        .with_sync_root_identity(
            Some("FnSyncTest_123!App".to_string()),
            Some("FnSyncArm64Test".to_string()),
        );
    let override_cfg = override_bridge.build_sync_root_config(&task);
    assert_eq!(override_cfg.sync_root_id, "FnSyncArm64Test!Task-7");
    assert_eq!(override_cfg.display_name, "飞牛同步 (ARM64) - MyDocs");
    assert_eq!(
        override_cfg.explicit_aumid.as_deref(),
        Some("FnSyncTest_123!App")
    );
}
