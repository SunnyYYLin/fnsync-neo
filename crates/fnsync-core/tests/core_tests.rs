use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use fast_rsync::{diff as rsync_diff, Signature};
use fnsync_core::{
    build_conflict_path, encode_folder_settings_dat, ensure_acl_server_version,
    normalize_direct_address, three_way_diff, upload_file, BandwidthControl, BaseVersionRecord,
    CloudFilesHook, CoreError, CoreResult, DownloadOptions, EchoSuppressor, EventWsClient,
    EventWsConfig, EventWsIncoming, FileNodeRecord, FilterDecision, FilterEngine, FilterReason,
    FsWatcher, FsWatcherConfig, LocalEntryMeta, LocalFsEvent, MemoryHydrationSink, NasAccountCreate,
    NasClient, NasClientConfig, NullableNodeField, PathTaskState, PlaceholderCreateRequest,
    PlaceholderState, PlaceholderUpdateRequest, RateLimiter, RemoteEntryMeta, SharedSyncSession,
    StatusTracker, Store, SyncClient, SyncClientConfig, SyncEngine, SyncEngineConfig,
    ThreeWayAction, UploadOptions, UploadOutcome,
};
use fnsync_proto::auth::{hmac_sign_json, verify_hmac_signed};
use fnsync_proto::event_ws::AeadCtx;
use fnsync_proto::http_sync::{
    compute_x_checksum, decode_sync_path, parse_sync_auth_bearer, rsync_signature_options,
    SyncRoute, TravelType,
};
use fnsync_proto::models::{
    ActionCode, CfInSyncState, CfPinAction, CfPinState, ConnType, ExtendedLog, FileStatus,
    FilterRule, GetLogsParams, LogEntry, MenuCommand, NodeData, NodeType, PlaceholderIdentity,
    SyncMode, SyncTotalStatus, Task, TaskEntryCreate, TaskEntryUpdate, TaskFilterRuleDb,
    TaskStatus, ROOT_NODE_ID,
};
use fnsync_proto::pb::{
    msg_ctl_action, pb_file_event, travel_node, ws_message, CtlAddWatch, CtlRefreshTokenResp,
    FileEventCreate, MsgHandshakePerm, MsgHandshakeResp, MsgNasEvent, MsgServerPubKey,
    PbFileEvent, ServerSettings, SyncDirection, TravelDirAttr, TravelFileAttr, TravelNode,
    WatchResp, WsMessage,
};
use futures_util::{SinkExt, StreamExt};
use prost::Message;
use rusqlite::Connection;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsRawMessage;

fn default_task_create(nas_acc_id: i64, pc_path: &str, nas_path: &str, open_cloud: bool) -> TaskEntryCreate {
    TaskEntryCreate {
        name: "SyncDocs".to_string(),
        address: "192.168.1.10:5667".to_string(),
        conn_type: "ip".to_string(),
        uuid: "task-uuid-1".to_string(),
        identifier: "tieren.SyncFile-alice-192.168.1.10:5667".to_string(),
        mode: SyncMode::Bisynchronous,
        nas_path: nas_path.to_string(),
        pc_path: pc_path.to_string(),
        status: TaskStatus::Idle.as_i32(),
        nas_acc_id,
        is_init_sync: 0,
        filter_rule: FilterRule::default().to_db(),
        open_cloud,
        open_mirror: false,
    }
}

fn default_nas_account() -> NasAccountCreate {
    NasAccountCreate {
        nas_id: "machine-001".to_string(),
        uid: 1000,
        nas_name: "FnNas".to_string(),
        address: "192.168.1.10:5667".to_string(),
        conn_type: "ip".to_string(),
        username: "alice".to_string(),
        secret_data: String::new(),
        long_token: "lt-1".to_string(),
        token: "tok-1".to_string(),
        failed_code: 0,
        pub_key: "pem".to_string(),
        secret: B64_STANDARD.encode([0x42u8; 32]),
        si: "si-1".to_string(),
        computer_name: "ARM64-PC".to_string(),
        fnos_version: "1.2.1".to_string(),
        cookie: String::new(),
    }
}

#[test]
fn sqlite_wal_schema_crud_and_atomic_commit() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("fnsync_state.sqlite");
    let store = Store::open(&db_path).unwrap();

    assert_eq!(store.journal_mode().unwrap(), "wal");
    assert_eq!(store.schema_version().unwrap(), fnsync_core::CURRENT_SCHEMA_VERSION);

    // Verify exact table & column existence including CFAPI columns on `file_nodes`.
    let raw = Connection::open(&db_path).unwrap();
    let mut stmt = raw.prepare("PRAGMA table_info(file_nodes)").unwrap();
    let cols: HashSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    for expected in [
        "task_id",
        "node_id",
        "parent_id",
        "name",
        "node_type",
        "status",
        "version",
        "content_version",
        "local_modified_at",
        "nas_modified_at",
        "file_index",
        "file_size",
        "file_hash",
        "pinned",
        "cf_pin_state",
        "cf_in_sync",
        "hydrated",
        "sync_status",
        "created_at",
        "updated_at",
    ] {
        assert!(cols.contains(expected), "missing column {expected} in file_nodes");
    }

    // system_table CRUD
    store.set_setting("language", "zh").unwrap();
    store
        .set_setting("global_upload_speed_limit", "512")
        .unwrap();
    assert_eq!(store.get_setting("language").unwrap().as_deref(), Some("zh"));
    assert_eq!(store.get_all_settings().unwrap().len(), 2);

    // nas_accounts + constraint check
    let acc_id = store.insert_nas_account(&default_nas_account()).unwrap();
    assert_eq!(store.get_nas_account_by_nas_id("machine-001").unwrap().unwrap().id, acc_id);

    let next_tid = store.get_next_task_id().unwrap();
    let task_id = store
        .create_task(&default_task_create(acc_id, "C:\\Sync\\Docs", "/vol1/1000/Docs", true))
        .unwrap();
    assert_eq!(task_id, next_tid);

    // Deleting NAS account with active task must fail with `exists_task_failed`.
    let err = store.delete_nas_account(acc_id).unwrap_err();
    assert!(matches!(err, CoreError::Constraint(ref s) if s == "exists_task_failed"));

    // Update conn type cascades to task.
    store
        .update_nas_conn_type(acc_id, "host", "nas.local:5667")
        .unwrap();
    let t = store.get_task(task_id).unwrap().unwrap();
    assert_eq!(t.address, "nas.local:5667");
    assert_eq!(t.conn_type, "host");

    // Update task & filter rule.
    store
        .update_task(
            task_id,
            &TaskEntryUpdate {
                name: "RenamedDocs".to_string(),
                mode: SyncMode::Bisynchronous,
                filter_rule: TaskFilterRuleDb {
                    ignore_dotfiles: 0,
                    enable_ignore_ext: 1,
                    ignore_extensions: "log,bak".to_string(),
                    enable_size_lower: 1,
                    size_lower_bound: "100".to_string(),
                    enable_size_upper: 0,
                    size_upper_bound: "1048576".to_string(),
                },
                open_cloud: Some(true),
                open_mirror: None,
            },
        )
        .unwrap();
    assert_eq!(store.get_task(task_id).unwrap().unwrap().name, "RenamedDocs");
    assert_eq!(
        store
            .get_filter_rule_by_task_id(task_id)
            .unwrap()
            .unwrap()
            .ignore_extensions,
        "log,bak"
    );

    // file_nodes batch + path resolution + file_index/hash lookups + null field check.
    let dir_id = "11111111-1111-1111-1111-111111111111".to_string();
    let file_id = "22222222-2222-2222-2222-222222222222".to_string();
    let dir_rec = FileNodeRecord::from_node(NodeData {
        id: dir_id.clone(),
        parent_id: Some(ROOT_NODE_ID.to_string()),
        name: "sub".to_string(),
        node_type: NodeType::Dir,
        task_id,
        status: FileStatus::Completed,
        version: Some(1),
        local_modified_time: Some(100),
        nas_modified_time: Some(100),
        file_index: Some(1001),
        created_at: 100,
        update_at: 100,
        file_size: None,
        hash: None,
        pinned: false,
    });
    let mut file_rec = FileNodeRecord::from_node(NodeData {
        id: file_id.clone(),
        parent_id: Some(dir_id.clone()),
        name: "notes.txt".to_string(),
        node_type: NodeType::File,
        task_id,
        status: FileStatus::Completed,
        version: Some(7),
        local_modified_time: Some(200),
        nas_modified_time: Some(200),
        file_index: None,
        created_at: 150,
        update_at: 200,
        file_size: Some(42),
        hash: Some("deadbeef".to_string()),
        pinned: true,
    });
    file_rec.hydrated = true;
    file_rec.cf_in_sync = 1;
    file_rec.cf_pin_state = 1;

    store.upsert_file_nodes_batch(&[dir_rec, file_rec]).unwrap();
    assert_eq!(
        store.resolve_node_path(task_id, &file_id).unwrap().as_deref(),
        Some("sub/notes.txt")
    );
    assert_eq!(
        store
            .get_node_by_rel_path(task_id, "sub\\notes.txt")
            .unwrap()
            .unwrap()
            .node
            .id,
        file_id
    );
    assert_eq!(
        store.find_node_by_file_index(task_id, 1001).unwrap().unwrap().node.id,
        dir_id
    );
    assert_eq!(store.find_nodes_by_hash(task_id, "deadbeef").unwrap().len(), 1);
    assert_eq!(
        store
            .get_nodes_with_null_field(task_id, NullableNodeField::FileIndex, false)
            .unwrap()
            .len(),
        1
    );

    // atomic_commit_file_sync + rename_base_version_prefix
    let bv = BaseVersionRecord {
        local_root: "C:/Sync/Docs".to_string(),
        remote_root: "/vol1/1000/Docs".to_string(),
        local_path: "C:/Sync/Docs/sub/notes.txt".to_string(),
        remote_path: "sub/notes.txt".to_string(),
        server_version: 7,
        content_version: 2,
        local_size: Some(42),
        local_mtime: Some(200),
        updated_at: 200,
    };
    store
        .atomic_commit_file_sync(
            None,
            Some(&bv),
            None,
            Some(&LogEntry {
                task_id,
                action_code: ActionCode::Upload as i32,
                is_dir: 0,
                name: "notes.txt".to_string(),
                path: "sub/notes.txt".to_string(),
                status: 1,
                failed_code: 0,
                failed_text: None,
                sync_folder: "RenamedDocs".to_string(),
                payload: None,
            }),
        )
        .unwrap();

    let renamed = store
        .rename_base_version_prefix(
            "C:/Sync/Docs",
            "/vol1/1000/Docs",
            "sub",
            "archive",
            "C:/Sync/Docs/sub",
            "C:/Sync/Docs/archive",
        )
        .unwrap();
    assert_eq!(renamed, 1);
    assert!(store
        .get_base_version("C:/Sync/Docs", "/vol1/1000/Docs", "archive/notes.txt")
        .unwrap()
        .is_some());

    // logs query + retention
    let q = store
        .query_logs(&GetLogsParams {
            page: 1,
            page_size: Some(10),
            keyword: "notes".to_string(),
            task_id: Some(task_id),
            status: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(q.total, 1);
    assert_eq!(store.get_logs_by_size(5).unwrap().len(), 1);
    store.insert_log_at(&LogEntry {
        task_id,
        action_code: ActionCode::Delete as i32,
        is_dir: 0,
        name: "old.txt".to_string(),
        path: "old.txt".to_string(),
        status: 1,
        failed_code: 0,
        failed_text: None,
        sync_folder: "RenamedDocs".to_string(),
        payload: None,
    }, 1_000).unwrap();
    let pruned = store.prune_logs_by_retention(30, 1).unwrap();
    assert!(pruned >= 1);

    // folder_filters
    store
        .set_folder_filters(task_id, &["Archive/2020".to_string(), "\\Temp\\".to_string()])
        .unwrap();
    assert_eq!(
        store.get_folder_filters(task_id).unwrap(),
        vec!["Archive/2020".to_string(), "Temp".to_string()]
    );

    // Delete task cascades and allows deleting account
    store.delete_task(task_id).unwrap();
    assert!(store.get_file_node(task_id, &file_id).unwrap().is_none());
    store.delete_nas_account(acc_id).unwrap();

    store.force_vacuum().unwrap();
    store.checkpoint_wal().unwrap();
}

#[test]
fn migrate_legacy_databases_and_folder_settings_dat() {
    let dir = TempDir::new().unwrap();
    let legacy_db = dir.path().join("database.sqlite");
    let legacy_log = dir.path().join("log.sqlite");
    let legacy_bv = dir.path().join("base_versions.sqlite");

    // Legacy database.sqlite WITHOUT `cookie` and `open_cloud` columns to test schema upgrade compat.
    {
        let c = Connection::open(&legacy_db).unwrap();
        c.execute_batch(
            "CREATE TABLE system_table (key VARCHAR PRIMARY KEY, value VARCHAR NOT NULL);
             INSERT INTO system_table VALUES ('language', 'en');
             CREATE TABLE nas_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, nas_id TEXT NOT NULL, uid INTEGER NOT NULL,
                nas_name TEXT NOT NULL, address TEXT NOT NULL, username TEXT NOT NULL, conn_type TEXT NOT NULL,
                secret_data TEXT NOT NULL DEFAULT '', long_token TEXT NOT NULL DEFAULT '', token TEXT NOT NULL DEFAULT '',
                failed_code INTEGER NOT NULL DEFAULT 0, pub_key TEXT NOT NULL, secret TEXT NOT NULL, si TEXT NOT NULL,
                computer_name TEXT DEFAULT '', fnos_version TEXT DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
             );
             INSERT INTO nas_accounts (id, nas_id, uid, nas_name, address, username, conn_type, pub_key, secret, si, created_at, updated_at)
             VALUES (1, 'nas-legacy', 1001, 'OldNAS', '10.0.0.5:5667', 'bob', 'ip', 'pk', 'sec', 'si', 1000, 1000);
             CREATE TABLE tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT, nas_acc_id INTEGER NOT NULL, name TEXT NOT NULL,
                address TEXT NOT NULL, conn_type TEXT NOT NULL, uuid TEXT NOT NULL, identifier TEXT NOT NULL,
                mode TEXT NOT NULL, nas_path TEXT NOT NULL, pc_path TEXT NOT NULL, status INTEGER NOT NULL,
                is_init_sync INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
             );
             INSERT INTO tasks (id, nas_acc_id, name, address, conn_type, uuid, identifier, mode, nas_path, pc_path, status, is_init_sync, created_at, updated_at)
             VALUES (7, 1, 'Photos', '10.0.0.5:5667', 'ip', 'u7', 'id7', 'bisynchronous', '/vol1/1001/Photos', 'D:\\Photos', 4, 1, 1000, 1000);
             CREATE TABLE task_filter_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, ignore_dotfiles INTEGER NOT NULL,
                enable_ignore_ext INTEGER NOT NULL, ignore_extensions TEXT, enable_size_lower INTEGER NOT NULL,
                size_lower_bound INTEGER, enable_size_upper INTEGER NOT NULL, size_upper_bound INTEGER,
                created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
             );
             INSERT INTO task_filter_rules VALUES (1, 7, 1, 1, 'tmp', 0, 10240, 0, 10737418240, 1000, 1000);",
        )
        .unwrap();
    }

    {
        let c = Connection::open(&legacy_log).unwrap();
        c.execute_batch(
            "CREATE TABLE logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, is_dir INTEGER NOT NULL,
                name TEXT NOT NULL, path TEXT NOT NULL, sync_folder TEXT NOT NULL, action_code INTEGER NOT NULL,
                status INTEGER NOT NULL, failed_code INTEGER NOT NULL DEFAULT 0, failed_text TEXT, payload TEXT,
                created_at INTEGER NOT NULL
             );
             INSERT INTO logs (task_id, is_dir, name, path, sync_folder, action_code, status, created_at)
             VALUES (7, 0, 'img.jpg', '2024/img.jpg', 'Photos', 2, 1, 5000);",
        )
        .unwrap();
    }

    {
        let c = Connection::open(&legacy_bv).unwrap();
        c.execute_batch(
            "CREATE TABLE file_base_versions (
                local_root TEXT NOT NULL, remote_root TEXT NOT NULL, local_path TEXT NOT NULL,
                remote_path TEXT NOT NULL, server_version INTEGER NOT NULL, content_version INTEGER NOT NULL DEFAULT 0,
                local_size INTEGER, local_mtime INTEGER, updated_at INTEGER NOT NULL,
                PRIMARY KEY (local_root, remote_root, remote_path)
             );
             INSERT INTO file_base_versions VALUES ('D:/Photos', '/vol1/1001/Photos', 'D:/Photos/2024/img.jpg', '2024/img.jpg', 3, 1, 999, 1700000000, 1700000000);",
        )
        .unwrap();
    }

    let dat_bytes = encode_folder_settings_dat(&["Raw/2019".to_string(), "Cache".to_string()]);
    std::fs::write(dir.path().join("7_folder_settings.dat"), dat_bytes).unwrap();

    let unified = Store::open(dir.path().join("unified.sqlite")).unwrap();
    let report = unified
        .migrate_legacy_databases(
            Some(&legacy_db),
            Some(&legacy_log),
            Some(&legacy_bv),
            Some(dir.path()),
        )
        .unwrap();

    assert_eq!(report.system_entries, 1);
    assert_eq!(report.nas_accounts, 1);
    assert_eq!(report.tasks, 1);
    assert_eq!(report.filter_rules, 1);
    assert_eq!(report.logs, 1);
    assert_eq!(report.base_versions, 1);
    assert_eq!(report.folder_filters, 2);

    assert_eq!(unified.get_task(7).unwrap().unwrap().name, "Photos");
    assert_eq!(
        unified.get_folder_filters(7).unwrap(),
        vec!["Cache".to_string(), "Raw/2019".to_string()]
    );
    assert!(unified
        .get_file_node(7, ROOT_NODE_ID)
        .unwrap()
        .is_some());
}

#[test]
fn filter_engine_and_conflict_naming() {
    let rule = FilterRule {
        ignore_dotfiles: true,
        enable_ignore_ext: true,
        ignore_extensions: vec![".LNK".into(), "pst".into(), "~#0".into()],
        enable_size_lower: true,
        size_lower_bound: 100,
        enable_size_upper: true,
        size_upper_bound: 10_000,
    };
    let engine = FilterEngine::new(rule, vec!["Archive/2023".into(), "Private".into()])
        .unwrap()
        .with_custom_regexes(vec![r".*\.secret$".into()])
        .unwrap();

    assert_eq!(
        engine.evaluate("docs/report.pdf", false, Some(500), false),
        FilterDecision::Allow
    );
    assert_eq!(
        engine.evaluate("docs/report.pdf", false, Some(500), true),
        FilterDecision::Ignore(FilterReason::Symlink)
    );
    assert_eq!(
        engine.evaluate(".git/config", false, Some(500), false),
        FilterDecision::Ignore(FilterReason::Dotfile)
    );
    assert_eq!(
        engine.evaluate("desktop.LNK", false, Some(500), false),
        FilterDecision::Ignore(FilterReason::Extension("lnk".into()))
    );
    // `tmp` / `temp` are always filtered
    assert!(engine.evaluate("notes.tmp", false, Some(500), false).is_ignored());
    assert!(engine.evaluate("notes.temp", false, Some(500), false).is_ignored());
    assert_eq!(
        engine.evaluate("tiny.txt", false, Some(10), false),
        FilterDecision::Ignore(FilterReason::BelowSizeLowerBound { size: 10, min: 100 })
    );
    assert_eq!(
        engine.evaluate("huge.bin", false, Some(20_000), false),
        FilterDecision::Ignore(FilterReason::AboveSizeUpperBound {
            size: 20_000,
            max: 10_000
        })
    );
    assert_eq!(
        engine.evaluate("Archive/2023/q1.xlsx", false, Some(500), false),
        FilterDecision::Ignore(FilterReason::SelectiveFolder("Archive/2023".into()))
    );
    assert_eq!(
        engine.evaluate("Archive/2024/q1.xlsx", false, Some(500), false),
        FilterDecision::Allow
    );
    assert_eq!(
        engine.evaluate("Downloads/site.download/part.bin", false, Some(500), false),
        FilterDecision::Ignore(FilterReason::SafariDownloadPackage)
    );
    assert_eq!(
        engine.evaluate("keys.secret", false, Some(500), false),
        FilterDecision::Ignore(FilterReason::CustomRegex(r".*\.secret$".into()))
    );

    let conflict = build_conflict_path("docs/budget.xlsx", "ARM64", 1_700_000_000);
    assert!(conflict.starts_with("docs/budget (Conflicted Copy ARM64 1700000000).xlsx"));
    // Conflict copies are preserved locally without being re-uploaded
    assert_eq!(
        engine.evaluate(&conflict, false, Some(500), false),
        FilterDecision::Ignore(FilterReason::TempOrConflictFile)
    );

    let default_engine = FilterEngine::new(FilterRule::default(), Vec::new()).unwrap();
    assert_eq!(
        default_engine.evaluate("re-fnsync.png", false, Some(469_504), false),
        FilterDecision::Allow
    );
    assert_eq!(
        default_engine.evaluate(".re-fnsync.png.fnsync_tmp", false, Some(469_504), false),
        FilterDecision::Ignore(FilterReason::TempOrConflictFile)
    );
    assert_eq!(
        default_engine.evaluate("upload.fnpart", false, Some(1024), false),
        FilterDecision::Ignore(FilterReason::TempOrConflictFile)
    );
}

#[test]
fn three_way_diff_covers_sync_modes_and_placeholders() {
    let base = BaseVersionRecord {
        local_root: "C:/Sync".into(),
        remote_root: "/vol1/Sync".into(),
        local_path: "C:/Sync/a.txt".into(),
        remote_path: "a.txt".into(),
        server_version: 5,
        content_version: 1,
        local_size: Some(100),
        local_mtime: Some(1000),
        updated_at: 1000,
    };

    let unchanged_local = LocalEntryMeta {
        is_dir: false,
        size: 100,
        mtime_secs: 1000,
        is_dehydrated_placeholder: false,
    };
    let changed_local = LocalEntryMeta {
        is_dir: false,
        size: 200,
        mtime_secs: 2000,
        is_dehydrated_placeholder: false,
    };
    let dehydrated_local = LocalEntryMeta {
        is_dir: false,
        size: 100,
        mtime_secs: 1000,
        is_dehydrated_placeholder: true,
    };
    let changed_remote = RemoteEntryMeta {
        is_dir: false,
        size: 300,
        mtime_secs: 3000,
        version: Some(6),
        deleted: false,
    };

    assert_eq!(
        three_way_diff(Some(&base), Some(&unchanged_local), Some(&changed_remote), SyncMode::Bisynchronous, false),
        ThreeWayAction::Download
    );
    assert_eq!(
        three_way_diff(Some(&base), Some(&changed_local), Some(&changed_remote), SyncMode::Bisynchronous, false),
        ThreeWayAction::ConflictKeepBoth
    );
    assert_eq!(
        three_way_diff(Some(&base), Some(&dehydrated_local), Some(&changed_remote), SyncMode::Bisynchronous, false),
        ThreeWayAction::Download
    );
    assert_eq!(
        three_way_diff(Some(&base), None, Some(&changed_remote), SyncMode::Bisynchronous, false),
        ThreeWayAction::DeleteRemote
    );
    assert_eq!(
        three_way_diff(Some(&base), None, Some(&changed_remote), SyncMode::Bisynchronous, true),
        ThreeWayAction::Download
    );
    assert_eq!(
        three_way_diff(Some(&base), Some(&unchanged_local), None, SyncMode::DownloadOnly, false),
        ThreeWayAction::Noop
    );
    assert_eq!(
        three_way_diff(Some(&base), None, Some(&changed_remote), SyncMode::UploadOnly, false),
        ThreeWayAction::Noop
    );
}

#[tokio::test]
async fn rate_limiter_and_path_dedup_work_without_polling() {
    let limiter = RateLimiter::from_kbps(64);
    assert_eq!(limiter.limit_bytes_per_sec(), Some(64 * 1024));
    limiter.set_kbps(-1);
    assert_eq!(limiter.limit_bytes_per_sec(), None);
    limiter.acquire(1024 * 1024).await; // instant when unlimited

    let ps = PathTaskState::default();
    let g1 = ps.try_acquire(1, "docs\\a.txt").await;
    assert!(g1.is_some());
    assert!(ps.try_acquire(1, "docs/a.txt").await.is_none());
    drop(g1);
    assert!(ps.try_acquire(1, "docs/a.txt").await.is_some());

    let tracker = StatusTracker::new();
    tracker.init_task_status(1, TaskStatus::Syncing).await;
    tracker.increment_processing(1, 1024).await;
    assert_eq!(tracker.sync_total_status().await, SyncTotalStatus::Syncing);
    tracker
        .upsert_extended_log(
            "k1",
            ExtendedLog {
                name: "a.txt".into(),
                path: "a.txt".into(),
                is_dir: 0,
                file_size: Some(1024),
                progress: Some(0.5),
                status: 2,
                created_at: 1,
                failed_code: 0,
                action_code: ActionCode::Upload as i32,
            },
        )
        .await;
    assert_eq!(tracker.get_extended_logs().await.len(), 1);
    tracker.complete_item(1, 1024, true).await;
    assert_eq!(tracker.sync_total_status().await, SyncTotalStatus::Completed);
}

#[tokio::test]
async fn mock_http_all_8_routes_and_fast_rsync_roundtrip() {
    // Prepare server-side ECDH secret matching client SharedSyncSession.
    let (client_sec, client_pub) = AeadCtx::generate_ephemeral_keypair();
    let (server_sec, server_pub) = AeadCtx::generate_static_keypair();
    let client_aead = Arc::new(AeadCtx::from_ecdh_ephemeral(client_sec, &server_pub).unwrap());
    let server_aead = Arc::new(AeadCtx::from_ecdh_static(&server_sec, &client_pub).unwrap());

    let initial_remote = b"Hello FnSync ARM64! ".repeat(200); // 4000 bytes
    let server_files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new({
        let mut m = HashMap::new();
        m.insert("docs/big.bin".to_string(), initial_remote.clone());
        m
    }));
    let seen_routes: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let stale_once: Arc<Mutex<bool>> = Arc::new(Mutex::new(true));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let files_srv = Arc::clone(&server_files);
    let routes_srv = Arc::clone(&seen_routes);
    let stale_srv = Arc::clone(&stale_once);
    let aead_srv = Arc::clone(&server_aead);

    let srv_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let files_srv = Arc::clone(&files_srv);
            let routes_srv = Arc::clone(&routes_srv);
            let stale_srv = Arc::clone(&stale_srv);
            let aead_srv = Arc::clone(&aead_srv);
            tokio::spawn(async move {
                loop {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = head_str.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let _method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("").to_string();

                    let mut hdrs: HashMap<String, String> = HashMap::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let content_len: usize = hdrs
                        .get("content-length")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        let n = match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[header_end..header_end + content_len].to_vec();

                    // Verify Authorization: Bearer decryption with shared ECDH AEAD context
                    let auth = hdrs.get("authorization").expect("missing authorization header");
                    let x_file_b64 = hdrs.get("x-file").expect("missing x-file");
                    let (_nonce, _tm, dec_x_file) =
                        parse_sync_auth_bearer(&aead_srv, auth).expect("bearer decrypt failed");
                    assert_eq!(&dec_x_file, x_file_b64);

                    let rel_path = decode_sync_path(x_file_b64).unwrap();
                    routes_srv.lock().unwrap().push(path.clone());

                    let mut extra_hdrs: Vec<(String, String)> = Vec::new();
                    let mut status_code = "200 OK";
                    let resp_body: Vec<u8> = match path.as_str() {
                        "/sync/gensign" => {
                            let expected_magic = SyncRoute::GenSign.magic().to_string();
                            assert_eq!(hdrs.get("x-magic").unwrap(), &expected_magic);
                            let data = files_srv.lock().unwrap().get(&rel_path).cloned().unwrap_or_default();
                            let sig = Signature::calculate(&data, rsync_signature_options(data.len() as u64));
                            sig.serialized().to_vec()
                        }
                        "/sync/genapply" => {
                            assert_eq!(hdrs.get("x-magic").unwrap(), &SyncRoute::GenApply.magic().to_string());
                            let mut st = stale_srv.lock().unwrap();
                            if *st && rel_path == "docs/stale.txt" {
                                *st = false;
                                extra_hdrs.push(("x-result".into(), "UploadConflictStaleRenamedPath".into()));
                                Vec::new()
                            } else {
                                let need_rsync = hdrs.get("x-need-rsync").map(|s| s == "true").unwrap_or(false);
                                let mut map = files_srv.lock().unwrap();
                                if need_rsync {
                                    let base = map.get(&rel_path).cloned().unwrap_or_default();
                                    let mut applied = Vec::new();
                                    fast_rsync::apply(&base, &body, &mut applied).unwrap();
                                    map.insert(rel_path.clone(), applied);
                                } else {
                                    map.insert(rel_path.clone(), body.clone());
                                }
                                extra_hdrs.push(("x-version".into(), "8".into()));
                                Vec::new()
                            }
                        }
                        "/sync/gendiff" => {
                            assert_eq!(hdrs.get("x-magic").unwrap(), &SyncRoute::GenDiff.magic().to_string());
                            let server_data = files_srv.lock().unwrap().get(&rel_path).cloned().unwrap_or_default();
                            if body.is_empty() {
                                status_code = "409 Conflict";
                                extra_hdrs.push(("x-result".into(), "nodiff".into()));
                                extra_hdrs.push(("x-origin-len".into(), server_data.len().to_string()));
                                extra_hdrs.push(("x-content-len".into(), server_data.len().to_string()));
                                extra_hdrs.push(("x-version".into(), "9".into()));
                                extra_hdrs.push(("x-fmtime".into(), "1700000123".into()));
                                if let Some(rng) = hdrs.get("range") {
                                    if let Some(start) = rng.strip_prefix("bytes=").and_then(|s| s.strip_suffix('-')).and_then(|s| s.parse::<usize>().ok()) {
                                        if start > 0 && start <= server_data.len() {
                                            status_code = "206 Partial Content";
                                            extra_hdrs.push(("x-content-offset".into(), start.to_string()));
                                            server_data[start..].to_vec()
                                        } else {
                                            server_data
                                        }
                                    } else {
                                        server_data
                                    }
                                } else {
                                    server_data
                                }
                            } else {
                                let sig = Signature::deserialize(body).unwrap();
                                let indexed = sig.index();
                                let mut delta = Vec::new();
                                rsync_diff(&indexed, &server_data, &mut delta).unwrap();
                                extra_hdrs.push(("x-version".into(), "9".into()));
                                extra_hdrs.push(("x-fmtime".into(), "1700000123".into()));
                                delta
                            }
                        }
                        "/sync/upload" => {
                            assert_eq!(hdrs.get("x-magic").unwrap(), &SyncRoute::Upload.magic().to_string());
                            extra_hdrs.push(("x-need-rsync".into(), "true".into()));
                            extra_hdrs.push(("x-path-generation".into(), "0".into()));
                            Vec::new()
                        }
                        "/sync/delete" => {
                            assert_eq!(hdrs.get("x-magic").unwrap(), &SyncRoute::Delete.magic().to_string());
                            files_srv.lock().unwrap().remove(&rel_path);
                            Vec::new()
                        }
                        "/sync/gendir" => {
                            assert_eq!(hdrs.get("x-magic").unwrap(), &SyncRoute::GenDir.magic().to_string());
                            Vec::new()
                        }
                        "/sync/rename" => {
                            assert_eq!(hdrs.get("x-magic").unwrap(), &SyncRoute::Rename.magic().to_string());
                            let src = decode_sync_path(hdrs.get("x-src").unwrap()).unwrap();
                            let dst = decode_sync_path(hdrs.get("x-dst").unwrap()).unwrap();
                            let mut map = files_srv.lock().unwrap();
                            if let Some(v) = map.remove(&src) {
                                map.insert(dst, v);
                            }
                            Vec::new()
                        }
                        "/sync/travel" => {
                            assert_eq!(hdrs.get("x-magic").unwrap(), &SyncRoute::Travel.magic().to_string());
                            let tree = TravelDirAttr {
                                dirs: vec![TravelNode {
                                    node: Some(travel_node::Node::F(TravelFileAttr {
                                        ct: Some(100),
                                        mt: Some(200),
                                        sz: Some(4000),
                                        path: "/vol1/1000/Sync/docs/big.bin".into(),
                                        chksum: b"abcd".to_vec(),
                                        deleted: false,
                                    })),
                                }],
                                ct: Some(100),
                                mt: Some(200),
                                path: "/vol1/1000/Sync".into(),
                                deleted: false,
                            };
                            let node = TravelNode {
                                node: Some(travel_node::Node::D(tree)),
                            };
                            aead_srv.encrypt(&node.encode_to_vec()).unwrap()
                        }
                        _ => {
                            status_code = "404 Not Found";
                            Vec::new()
                        }
                    };

                    let mut raw_resp = format!(
                        "HTTP/1.1 {status_code}\r\nContent-Length: {}\r\n",
                        resp_body.len()
                    );
                    for (k, v) in extra_hdrs {
                        raw_resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    raw_resp.push_str("\r\n");
                    if stream.write_all(raw_resp.as_bytes()).await.is_err() {
                        return;
                    }
                    if !resp_body.is_empty() && stream.write_all(&resp_body).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let session = SharedSyncSession::new(
        client_aead,
        "token-abc",
        ServerSettings::default_fallback(),
        Some("0.21.0".into()),
    );
    let client = SyncClient::new(
        SyncClientConfig {
            address: addr.to_string(),
            tls: false,
            danger_accept_invalid_certs: false,
            watch_root: "/vol1/1000/Sync".into(),
            conn_id: "conn-1".into(),
            ops_hash: 99,
            uid: 1000,
            sync_mode: SyncMode::Bisynchronous,
            session_id: Some("sess-1".into()),
            request_timeout: Duration::from_secs(10),
        },
        session,
        BandwidthControl::default(),
    )
    .unwrap();

    // 1. fast_rsync Uploader round-trip (`POST /sync/gensign` -> `diff` -> `POST /sync/genapply`)
    let tmp = TempDir::new().unwrap();
    let local_big = tmp.path().join("big.bin");
    let mut modified = initial_remote.clone();
    modified[500..520].copy_from_slice(b"PATCHED_DELTA_BYTES!");
    tokio::fs::write(&local_big, &modified).await.unwrap();

    let up_res = upload_file(
        &client,
        &local_big,
        "docs/big.bin",
        UploadOptions {
            sync_base_version: Some(5),
            use_rsync: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        up_res,
        UploadOutcome::Uploaded {
            server_version: Some(8),
            used_rsync: true,
            ..
        }
    ));
    assert_eq!(server_files.lock().unwrap().get("docs/big.bin").unwrap(), &modified);

    // 2. Stale rename retry once after 1s
    let stale_file = tmp.path().join("stale.txt");
    tokio::fs::write(&stale_file, b"retry-body").await.unwrap();
    let stale_res = upload_file(&client, &stale_file, "docs/stale.txt", UploadOptions::default())
        .await
        .unwrap();
    assert!(matches!(stale_res, UploadOutcome::Uploaded { .. }));

    // 3. fast_rsync Downloader round-trip (`POST /sync/gendiff` -> `fast_rsync::apply`)
    let dl_target = tmp.path().join("dl_big.bin");
    tokio::fs::write(&dl_target, &initial_remote).await.unwrap();
    let dl_res = fnsync_core::download_to_file(
        &client,
        "docs/big.bin",
        &dl_target,
        DownloadOptions {
            use_rsync_if_local_exists: true,
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    assert!(dl_res.used_rsync);
    assert_eq!(tokio::fs::read(&dl_target).await.unwrap(), modified);

    // 4. Streaming hydration via `GET /sync/upload` (including partial range offset) into `MemoryHydrationSink`
    let mut mem_sink = MemoryHydrationSink::default();
    let hyd = fnsync_core::hydrate_to_sink(
        &client,
        "docs/big.bin",
        modified.len() as u64,
        None,
        0,
        &mut mem_sink,
        None,
    )
    .await
    .unwrap();
    assert!(mem_sink.finished);
    assert_eq!(hyd.bytes_written, modified.len() as u64);
    assert_eq!(mem_sink.buffer, modified);

    // 5. Upload precheck, GenDir, Rename, Delete, Travel
    client
        .upload_precheck("docs/big.bin", modified.len() as u64, None)
        .await
        .unwrap();
    client.gen_dir("docs/new_dir").await.unwrap();
    client.rename("docs/stale.txt", "docs/moved.txt", Some(8)).await.unwrap();
    assert!(server_files.lock().unwrap().contains_key("docs/moved.txt"));
    assert!(fnsync_core::delete_remote(&client, "docs/moved.txt", 10, Some(8)).await.unwrap());
    let flat = fnsync_core::travel_tree_flat(
        &client,
        "/vol1/1000/Sync",
        TravelType::Normal,
        true,
        &fnsync_proto::pb::FilterRule::default(),
    )
    .await
    .unwrap();
    assert_eq!(flat.len(), 1);

    // @team ACL version check
    assert!(ensure_acl_server_version(Some("0.20.8")).is_err());
    assert!(ensure_acl_server_version(Some("0.20.9")).is_ok());

    let routes = seen_routes.lock().unwrap().clone();
    for expected in [
        "/sync/gensign",
        "/sync/genapply",
        "/sync/gendiff",
        "/sync/upload",
        "/sync/gendir",
        "/sync/rename",
        "/sync/delete",
        "/sync/travel",
    ] {
        assert!(routes.contains(&expected.to_string()), "route {expected} not hit");
    }

    // Verify x-checksum matches helper
    assert_eq!(compute_x_checksum(5, "a").len(), 32);

    srv_handle.abort();
}

#[tokio::test]
async fn mock_nas_client_auth_and_event_ws_handshake() {
    use rsa::pkcs8::EncodePublicKey;
    use rsa::RsaPrivateKey;

    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pub_pem = priv_key
        .to_public_key()
        .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
        .unwrap();
    let login_secret_b64 = B64_STANDARD.encode([0x5Au8; 32]);

    // 1. Mock HTTP probe (`/fn-sync/`, `/sync/comm`) + `/websocket?type=main` RPC server
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let priv_arc = Arc::new(priv_key);
    let pub_arc = Arc::new(pub_pem);
    let sec_arc = Arc::new(login_secret_b64.clone());

    let main_srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let priv_k = Arc::clone(&priv_arc);
            let pub_p = Arc::clone(&pub_arc);
            let sec_b64 = Arc::clone(&sec_arc);

            tokio::spawn(async move {
                let mut peek = [0u8; 256];
                let n = stream.peek(&mut peek).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&peek[..n]);
                if head.contains("GET /fn-sync/") || head.contains("GET /sync/comm") {
                    let mut s = stream;
                    let mut dump = [0u8; 1024];
                    let _ = s.read(&mut dump).await;
                    let body = if head.contains("/sync/comm") { "fnOS" } else { "ok" };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    return;
                }

                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                while let Some(Ok(WsRawMessage::Text(txt))) = ws.next().await {
                    let body_str = if txt.trim_start().starts_with('{') {
                        txt.to_string()
                    } else {
                        verify_hmac_signed(&sec_b64, &txt).unwrap()
                    };
                    let val: serde_json::Value = serde_json::from_str(&body_str).unwrap();
                    let req = val.get("req").and_then(|v| v.as_str()).unwrap_or("");
                    let reqid = val.get("reqid").and_then(|v| v.as_str()).unwrap_or("").to_string();

                    let reply = match req {
                        "util.crypto.getRSAPub" => serde_json::json!({
                            "pub": *pub_p,
                            "si": "session-si-1",
                            "errno": 0,
                            "reqid": reqid,
                        }),
                        "encrypted" => {
                            assert!(
                                val.get("reqid").is_none(),
                                "outer encrypted envelope must not carry reqid"
                            );
                            let rsa_b64 = val["rsa"].as_str().unwrap();
                            let iv_b64 = val["iv"].as_str().unwrap();
                            let aes_b64 = val["aes"].as_str().unwrap();
                            let enc_key = B64_STANDARD.decode(rsa_b64).unwrap();
                            let key_bytes = priv_k.decrypt(rsa::Pkcs1v15Encrypt, &enc_key).unwrap();
                            let iv_vec = B64_STANDARD.decode(iv_b64).unwrap();
                            let iv_arr: [u8; 16] = iv_vec.try_into().unwrap();
                            let crypto = fnsync_proto::AuthCrypto::from_parts(
                                String::from_utf8(key_bytes).unwrap(),
                                iv_arr,
                            )
                            .unwrap();
                            let inner_json = crypto.aes_cbc_decrypt(aes_b64).unwrap();
                            let inner: serde_json::Value = serde_json::from_str(&inner_json).unwrap();
                            let raw_secret = B64_STANDARD.decode(sec_b64.as_str()).unwrap();
                            match inner["req"].as_str().unwrap() {
                                "user.login" => {
                                    assert_eq!(inner["user"], "alice");
                                    assert_eq!(inner["password"], "pw123");
                                    serde_json::json!({
                                        "errno": 0,
                                        "isBindTwofaSecret": true,
                                        "isTrustedDevice": false,
                                        "accessToken": "2fa-access-tok",
                                        "hostName": "MyFnNas",
                                        "reqid": inner["reqid"],
                                    })
                                }
                                "user.2fa.loginVerify" => {
                                    assert_eq!(inner["accessToken"], "2fa-access-tok");
                                    assert_eq!(inner["code"], "654321");
                                    let enc_secret = crypto.aes_cbc_encrypt(&raw_secret).unwrap();
                                    serde_json::json!({
                                        "errno": 0,
                                        "secret": enc_secret,
                                        "token": "tok-initial",
                                        "longToken": "lt-initial",
                                        "uid": 1000,
                                        "reqid": inner["reqid"],
                                    })
                                }
                                other => panic!("unexpected encrypted inner req: {other}"),
                            }
                        }
                        "user.tokenLogin" => {
                            let signed = hmac_sign_json(
                                &sec_b64,
                                &serde_json::json!({
                                    "errno": 0,
                                    "token": "tok-refreshed",
                                    "longToken": "lt-refreshed",
                                    "reqid": reqid,
                                }),
                            )
                            .unwrap();
                            let _ = ws.send(WsRawMessage::Text(signed)).await;
                            continue;
                        }
                        "appcgi.sysinfo.getHostName" => serde_json::json!({
                            "errno": 0,
                            "data": {
                                "hostName": "MyFnNas",
                                "uid": 1000,
                                "trimVersion": "1.2.5"
                            },
                            "reqid": reqid,
                        }),
                        "appcgi.sysinfo.getMachineId" => serde_json::json!({
                            "errno": 0,
                            "machineId": "mach-xyz",
                            "reqid": reqid,
                        }),
                        _ => serde_json::json!({ "errno": 0, "reqid": reqid }),
                    };
                    let _ = ws.send(WsRawMessage::Text(reply.to_string())).await;
                }
            });
        }
    });

    // Reject FN Connect in Direct-IP mode.
    assert!(matches!(
        NasClient::new(NasClientConfig {
            conn_type: ConnType::FnId,
            address: "myfnid".into(),
            tls: true,
            danger_accept_invalid_certs: false,
            request_timeout: Duration::from_secs(5),
            keepalive_interval: Duration::from_secs(30),
        }),
        Err(CoreError::UnsupportedFnConnect)
    ));
    assert_eq!(normalize_direct_address("https://192.168.1.5/", true).unwrap(), "192.168.1.5:5667");
    assert_eq!(
        fnsync_core::resolve_direct_target("http://10.1.2.3", true).unwrap(),
        ("10.1.2.3:5666".into(), false, true)
    );
    assert_eq!(
        fnsync_core::resolve_direct_target("10.1.2.3:5666", true).unwrap(),
        ("10.1.2.3:5666".into(), false, false)
    );

    let client = NasClient::new(NasClientConfig::direct_ip(addr.to_string(), false)).unwrap();
    client.probe_sync_server().await.unwrap();
    assert_eq!(client.query_os_edition().await.unwrap(), "fnOS");
    let challenge = match client.login_password("alice", "pw123").await.unwrap() {
        fnsync_core::LoginOutcome::TwoFactorRequired(c) => c,
        fnsync_core::LoginOutcome::Success(_) => panic!("expected 2FA challenge"),
    };
    let login = client.verify_login_2fa(&challenge, "654321", true).await.unwrap();
    assert_eq!(login.decrypted_secret, login_secret_b64);
    assert_eq!(login.resp.token, "tok-initial");
    let info = client.fetch_nas_info(Some(&login.decrypted_secret)).await.unwrap();
    assert_eq!(info.machine_id, "mach-xyz");
    assert_eq!(info.host_name, "MyFnNas");
    let refreshed = client
        .token_login(&login.si, &login.resp.long_token, &login.decrypted_secret)
        .await
        .unwrap();
    assert_eq!(refreshed.token, "tok-refreshed");
    client.close().await;
    main_srv.abort();

    // 2. Mock `/sync/event/register` encrypted WebSocket test
    let ev_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ev_addr = ev_listener.local_addr().unwrap();

    let ev_srv = tokio::spawn(async move {
        let (stream, _) = ev_listener.accept().await.unwrap();
        let mut client_pub_opt: Option<Vec<u8>> = None;
        let mut ws = tokio_tungstenite::accept_hdr_async(
            stream,
            |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
             mut resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                let pre = AeadCtx::pre_ecdh();
                let x_client = req.headers().get("x-client").unwrap().to_str().unwrap();
                let x_sign = req.headers().get("x-sign").unwrap().to_str().unwrap();
                assert!(pre.decrypt_b64(x_sign).is_ok());
                client_pub_opt = Some(pre.decrypt_b64(x_client).unwrap());
                assert_eq!(
                    req.headers().get("x-ws-wire-format").unwrap().to_str().unwrap(),
                    "protobuf"
                );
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
        let srv_pub_frame = WsMessage::from_action(ws_message::Action::ServerPubKey(
            MsgServerPubKey {
                pubkey: enc_srv_pub,
            },
        ))
        .encode_to_vec();
        ws.send(WsRawMessage::Binary(srv_pub_frame)).await.unwrap();

        let post = AeadCtx::from_ecdh_static(&srv_sec, &c_pub).unwrap();
        let hs_frame = ws.next().await.unwrap().unwrap();
        let hs_msg = post.decrypt_ws_message(&hs_frame.into_data()).unwrap();
        assert!(matches!(hs_msg.action, Some(ws_message::Action::HandshakeReq(_))));

        let hs_resp = post
            .encrypt_ws_message(&WsMessage::from_action(ws_message::Action::HandshakeResp(
                MsgHandshakeResp {
                    nasid: "nas-ev-1".into(),
                },
            )))
            .unwrap();
        ws.send(WsRawMessage::Binary(hs_resp)).await.unwrap();
        let hs_perm = post
            .encrypt_ws_message(&WsMessage::from_action(ws_message::Action::HandshakePerm(
                MsgHandshakePerm { has_exists: false },
            )))
            .unwrap();
        ws.send(WsRawMessage::Binary(hs_perm)).await.unwrap();

        // Push a MsgNasEvent to client and handle CtlAddWatch / CtlRefreshToken
        let nas_ev = post
            .encrypt_ws_message(&WsMessage::from_action(ws_message::Action::NasEvent(
                MsgNasEvent {
                    ops_hash: 42,
                    events: vec![PbFileEvent {
                        event: Some(pb_file_event::Event::Create(FileEventCreate {
                            is_dir: false,
                            path: "/vol1/1000/Sync/hello.txt".into(),
                            fmtime: Some(1700000000),
                            file_size: Some(12),
                        })),
                    }],
                },
            )))
            .unwrap();
        ws.send(WsRawMessage::Binary(nas_ev)).await.unwrap();

        while let Some(Ok(WsRawMessage::Binary(bin))) = ws.next().await {
            let m = post.decrypt_ws_message(&bin).unwrap();
            if let Some(ws_message::Action::CtlAction(ctl)) = m.action {
                let resp_act = match ctl.action.unwrap() {
                    msg_ctl_action::Action::AddWatch(_) => {
                        msg_ctl_action::Action::WatchResp(WatchResp { resp: None })
                    }
                    msg_ctl_action::Action::RefreshToken(_) => {
                        msg_ctl_action::Action::RefreshTokenResp(CtlRefreshTokenResp {
                            success: true,
                        })
                    }
                    _ => continue,
                };
                let enc = post
                    .encrypt_ws_message(&WsMessage::ctl_action(ctl.req_id, resp_act))
                    .unwrap();
                ws.send(WsRawMessage::Binary(enc)).await.unwrap();
            } else if let Some(ws_message::Action::Ping(_)) = m.action {
                let enc = post.encrypt_ws_message(&WsMessage::pong()).unwrap();
                ws.send(WsRawMessage::Binary(enc)).await.unwrap();
            }
        }
    });

    let (ev_client, mut ev_rx) = EventWsClient::connect(EventWsConfig::new(
        ev_addr.to_string(),
        false,
        "sess-ev",
        "conn-ev",
    ))
    .await
    .unwrap();
    assert_eq!(ev_client.handshake().nas_id, "nas-ev-1");

    let watch_resp = ev_client
        .add_watch(CtlAddWatch {
            ops_hash: 42,
            path: "/vol1/1000/Sync".into(),
            filter_rule: None,
            uid: 1000,
            sync_direction: SyncDirection::Both as i32,
            token: "tok".into(),
        })
        .await
        .unwrap();
    assert!(watch_resp.is_ok());

    let rt_resp = ev_client.refresh_token("tok-new").await.unwrap();
    assert!(rt_resp.success);

    let incoming = tokio::time::timeout(Duration::from_secs(3), ev_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(incoming, EventWsIncoming::NasEvent(ref ev) if ev.events.len() == 1));
    ev_client.shutdown().await;
    ev_srv.abort();
}

struct MockCloudFilesHook {
    states: Mutex<HashMap<PathBuf, PlaceholderState>>,
    actions: Mutex<Vec<String>>,
    newly_registered: AtomicBool,
}

impl MockCloudFilesHook {
    fn new() -> Self {
        Self {
            states: Mutex::new(HashMap::new()),
            actions: Mutex::new(Vec::new()),
            newly_registered: AtomicBool::new(false),
        }
    }

    fn with_newly_registered(newly_registered: bool) -> Self {
        Self {
            states: Mutex::new(HashMap::new()),
            actions: Mutex::new(Vec::new()),
            newly_registered: AtomicBool::new(newly_registered),
        }
    }
}

#[async_trait]
impl CloudFilesHook for MockCloudFilesHook {
    async fn register_sync_root(&self, task: &Task) -> CoreResult<bool> {
        self.actions.lock().unwrap().push(format!("register:{}", task.id));
        Ok(self.newly_registered.load(Ordering::Relaxed))
    }
    async fn unregister_sync_root(&self, task: &Task) -> CoreResult<()> {
        self.actions.lock().unwrap().push(format!("unregister:{}", task.id));
        Ok(())
    }
    async fn connect_sync_root(&self, task: &Task) -> CoreResult<()> {
        self.actions.lock().unwrap().push(format!("connect:{}", task.id));
        Ok(())
    }
    async fn disconnect_sync_root(&self, task_id: i64) -> CoreResult<()> {
        self.actions.lock().unwrap().push(format!("disconnect:{task_id}"));
        Ok(())
    }
    async fn create_placeholder(&self, req: PlaceholderCreateRequest) -> CoreResult<Option<u64>> {
        self.states.lock().unwrap().insert(
            req.local_path,
            PlaceholderState {
                is_placeholder: true,
                identity: Some(PlaceholderIdentity::new(req.task_id as u64, req.node_id)),
                pin_state: CfPinState::Unspecified,
                in_sync_state: CfInSyncState::InSync,
                hydrated: false,
                file_index: Some(99),
            },
        );
        Ok(Some(99))
    }
    async fn update_placeholder(&self, _req: PlaceholderUpdateRequest) -> CoreResult<()> {
        Ok(())
    }
    async fn mark_in_sync(&self, path: &Path) -> CoreResult<()> {
        if let Some(st) = self.states.lock().unwrap().get_mut(path) {
            st.in_sync_state = CfInSyncState::InSync;
        }
        Ok(())
    }
    async fn set_pin_state(&self, path: &Path, action: CfPinAction, recurse: bool) -> CoreResult<()> {
        {
            let mut guard = self.states.lock().unwrap();
            if recurse {
                for (p, st) in guard.iter_mut() {
                    if p == path || p.starts_with(path) {
                        st.pin_state = action.to_pin_state();
                    }
                }
            } else if let Some(st) = guard.get_mut(path) {
                st.pin_state = action.to_pin_state();
            }
        }
        self.actions.lock().unwrap().push(format!("pin:{action:?}"));
        Ok(())
    }
    async fn dehydrate_placeholder(&self, path: &Path) -> CoreResult<()> {
        if let Some(st) = self.states.lock().unwrap().get_mut(path) {
            st.hydrated = false;
        }
        self.actions.lock().unwrap().push("dehydrate".into());
        Ok(())
    }
    async fn hydrate_placeholder(&self, path: &Path) -> CoreResult<()> {
        if let Some(st) = self.states.lock().unwrap().get_mut(path) {
            st.hydrated = true;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.actions.lock().unwrap().push(format!("hydrate:{name}"));
        Ok(())
    }
    async fn get_placeholder_state(&self, path: &Path) -> CoreResult<Option<PlaceholderState>> {
        Ok(self.states.lock().unwrap().get(path).cloned())
    }
    async fn notify_shell_update(&self, _path: &Path, _is_dir: bool) -> CoreResult<()> {
        Ok(())
    }
    async fn update_transfer_progress(&self, _path: &Path, _c: u64, _t: u64) -> CoreResult<()> {
        Ok(())
    }
}

#[tokio::test]
async fn sync_engine_cfapi_menu_hooks_and_fs_watcher() {
    let dir = TempDir::new().unwrap();
    let sync_root = dir.path().join("SyncRoot");
    std::fs::create_dir_all(&sync_root).unwrap();
    let sample_file = sync_root.join("report.pdf");
    std::fs::write(&sample_file, b"placeholder").unwrap();

    let store = Store::open_in_memory().unwrap();
    let acc_id = store.insert_nas_account(&default_nas_account()).unwrap();
    let task_id = store
        .create_task(&default_task_create(
            acc_id,
            &sync_root.to_string_lossy(),
            "/vol1/1000/Sync",
            true,
        ))
        .unwrap();

    let hook = Arc::new(MockCloudFilesHook::new());
    hook.create_placeholder(PlaceholderCreateRequest {
        task_id,
        sync_root: sync_root.clone(),
        rel_path: "report.pdf".into(),
        local_path: sample_file.clone(),
        node_id: "node-1".into(),
        node_type: NodeType::File,
        file_size: 100,
        created_at_secs: 1,
        modified_at_secs: 1,
        mark_in_sync: true,
    })
    .await
    .unwrap();

    let engine = SyncEngine::new(store, hook.clone(), SyncEngineConfig::default());
    let file_str = sample_file.to_string_lossy().into_owned();

    // Unhydrated + Unspecified => download & always_stay_local enabled
    let st1 = engine
        .query_menu_states(std::slice::from_ref(&file_str))
        .await
        .unwrap();
    assert!(st1.download);
    assert!(!st1.free_space);
    assert!(st1.always_stay_local);
    assert!(!st1.cancel_stay_local);

    // Pin => cancel_stay_local enabled
    engine
        .invoke_menu_command(MenuCommand::AlwaysStayLocal, std::slice::from_ref(&file_str))
        .await
        .unwrap();
    let st2 = engine
        .query_menu_states(std::slice::from_ref(&file_str))
        .await
        .unwrap();
    assert!(st2.cancel_stay_local);
    assert!(!st2.always_stay_local);

    // Cancel pin + FreeSpace
    engine
        .invoke_menu_command(MenuCommand::FreeSpace, std::slice::from_ref(&file_str))
        .await
        .unwrap();
    let actions = hook.actions.lock().unwrap().clone();
    assert!(actions.iter().any(|a| a == "dehydrate"));

    // FsWatcher real file creation + echo suppression test
    let filter = Arc::new(FilterEngine::new(FilterRule::default(), Vec::new()).unwrap());
    let (watcher, mut rx) = FsWatcher::start(
        sync_root.clone(),
        filter,
        FsWatcherConfig {
            debounce_window: Duration::from_millis(80),
            echo_ttl: Duration::from_secs(2),
        },
    )
    .unwrap();
    let echo: EchoSuppressor = watcher.echo_suppressor();
    echo.suppress("suppressed.txt");
    std::fs::write(sync_root.join("suppressed.txt"), b"ignore-echo").unwrap();
    std::fs::write(sync_root.join("real_upload.txt"), b"hello-world").unwrap();

    let batch = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(batch.iter().any(|e| matches!(
        e,
        LocalFsEvent::Create { rel_path, .. } | LocalFsEvent::Modify { rel_path } if rel_path == "real_upload.txt"
    )));
    assert!(!batch.iter().any(|e| match e {
        LocalFsEvent::Create { rel_path, .. } | LocalFsEvent::Modify { rel_path } => rel_path == "suppressed.txt",
        _ => false,
    }));
    watcher.shutdown().await;
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn event_ws_del_watch_then_immediate_shutdown_never_hangs() {
    use fnsync_proto::pb::CtlDelWatch;

    let ev_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ev_addr = ev_listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = ev_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut client_pub_opt: Option<Vec<u8>> = None;
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(
                    stream,
                    |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                     resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                        let pre = AeadCtx::pre_ecdh();
                        if let Some(x_client) = req.headers().get("x-client").and_then(|v| v.to_str().ok()) {
                            client_pub_opt = pre.decrypt_b64(x_client).ok();
                        }
                        Ok(resp)
                    },
                )
                .await
                else {
                    return;
                };
                let pre = AeadCtx::pre_ecdh();
                let Some(c_pub) = client_pub_opt else {
                    return;
                };
                let (srv_sec, srv_pub) = AeadCtx::generate_static_keypair();
                let enc_srv_pub = pre.encrypt(&srv_pub).unwrap();
                let srv_pub_frame = WsMessage::from_action(ws_message::Action::ServerPubKey(
                    MsgServerPubKey {
                        pubkey: enc_srv_pub,
                    },
                ))
                .encode_to_vec();
                let _ = ws.send(WsRawMessage::Binary(srv_pub_frame)).await;

                let post = AeadCtx::from_ecdh_static(&srv_sec, &c_pub).unwrap();
                let Some(Ok(WsRawMessage::Binary(_))) = ws.next().await else {
                    return;
                };
                let hs_resp = post
                    .encrypt_ws_message(&WsMessage::from_action(ws_message::Action::HandshakeResp(
                        MsgHandshakeResp {
                            nasid: "nas-stress".into(),
                        },
                    )))
                    .unwrap();
                let _ = ws.send(WsRawMessage::Binary(hs_resp)).await;
                while let Some(Ok(_)) = ws.next().await {}
            });
        }
    });

    for _ in 0..25 {
        let (ev_client, _rx) = EventWsClient::connect(EventWsConfig::new(
            ev_addr.to_string(),
            false,
            "sess-stress",
            "conn-stress",
        ))
        .await
        .unwrap();
        ev_client
            .del_watch(CtlDelWatch {
                path: "/vol1/1000/Sync".into(),
                ops_hash: 42,
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), ev_client.shutdown())
            .await
            .expect("EventWsClient::shutdown hung after del_watch");
    }

    srv.abort();
}

#[tokio::test]
async fn freshly_registered_sync_root_clears_stale_base_versions() {
    let dir = TempDir::new().unwrap();
    let sync_root = dir.path().join("Pictures");
    std::fs::create_dir_all(&sync_root).unwrap();

    let store = Store::open_in_memory().unwrap();
    let acc_id = store.insert_nas_account(&default_nas_account()).unwrap();
    let nas_root = "/vol2/1000/sync/Pictures";
    let task_id = store
        .create_task(&default_task_create(
            acc_id,
            &sync_root.to_string_lossy(),
            nas_root,
            true,
        ))
        .unwrap();

    let rel_path = "Xiaomi13/DCIM/Camera/IMG_001.jpg";
    store
        .upsert_base_version(&BaseVersionRecord {
            local_root: sync_root.to_string_lossy().into_owned(),
            remote_root: nas_root.to_string(),
            local_path: sync_root.join("Xiaomi13\\DCIM\\Camera\\IMG_001.jpg").to_string_lossy().into_owned(),
            remote_path: rel_path.to_string(),
            server_version: 100,
            content_version: 1,
            local_size: Some(12345),
            local_mtime: Some(100),
            updated_at: 100,
        })
        .unwrap();

    let hook = Arc::new(MockCloudFilesHook::with_newly_registered(true));
    let engine = SyncEngine::new(store.clone(), hook, SyncEngineConfig::default());
    let _ = engine.start_task(task_id).await;

    let cleared_base = store
        .get_base_version(&sync_root.to_string_lossy(), nas_root, rel_path)
        .unwrap();
    assert!(cleared_base.is_none(), "stale base_version must be cleared on fresh SyncRoot registration");

    let remote = RemoteEntryMeta {
        is_dir: false,
        size: 12345,
        mtime_secs: 100,
        version: Some(100),
        deleted: false,
    };
    let action = three_way_diff(cleared_base.as_ref(), None, Some(&remote), SyncMode::Bisynchronous, false);
    assert_eq!(action, ThreeWayAction::Download);

    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn already_registered_sync_root_preserves_base_versions() {
    let dir = TempDir::new().unwrap();
    let sync_root = dir.path().join("Pictures");
    std::fs::create_dir_all(&sync_root).unwrap();

    let store = Store::open_in_memory().unwrap();
    let acc_id = store.insert_nas_account(&default_nas_account()).unwrap();
    let nas_root = "/vol2/1000/sync/Pictures";
    let task_id = store
        .create_task(&default_task_create(
            acc_id,
            &sync_root.to_string_lossy(),
            nas_root,
            true,
        ))
        .unwrap();

    let rel_path = "Xiaomi13/DCIM/Camera/IMG_001.jpg";
    store
        .upsert_base_version(&BaseVersionRecord {
            local_root: sync_root.to_string_lossy().into_owned(),
            remote_root: nas_root.to_string(),
            local_path: sync_root.join("Xiaomi13\\DCIM\\Camera\\IMG_001.jpg").to_string_lossy().into_owned(),
            remote_path: rel_path.to_string(),
            server_version: 100,
            content_version: 1,
            local_size: Some(12345),
            local_mtime: Some(100),
            updated_at: 100,
        })
        .unwrap();

    let hook = Arc::new(MockCloudFilesHook::with_newly_registered(false));
    let engine = SyncEngine::new(store.clone(), hook, SyncEngineConfig::default());
    let _ = engine.start_task(task_id).await;

    let preserved_base = store
        .get_base_version(&sync_root.to_string_lossy(), nas_root, rel_path)
        .unwrap();
    assert!(preserved_base.is_some(), "existing SyncRoot registration must preserve normal base versions");

    let remote = RemoteEntryMeta {
        is_dir: false,
        size: 12345,
        mtime_secs: 100,
        version: Some(100),
        deleted: false,
    };
    let action = three_way_diff(preserved_base.as_ref(), None, Some(&remote), SyncMode::Bisynchronous, false);
    assert_eq!(action, ThreeWayAction::DeleteRemote);

    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn pinned_dehydrated_placeholder_hydrates_on_modify_and_menu() {
    let dir = TempDir::new().unwrap();
    let sync_root = dir.path().join("OnlineDocs");
    let profiles_dir = sync_root.join("Profiles");
    let nested_dir = profiles_dir.join("nested");
    std::fs::create_dir_all(&nested_dir).unwrap();
    let file_a = profiles_dir.join("a.ps1");
    let file_b = nested_dir.join("b.txt");
    std::fs::write(&file_a, b"placeholder-a").unwrap();
    std::fs::write(&file_b, b"placeholder-b").unwrap();

    let store = Store::open_in_memory().unwrap();
    let acc_id = store.insert_nas_account(&default_nas_account()).unwrap();
    let task_id = store
        .create_task(&default_task_create(
            acc_id,
            &sync_root.to_string_lossy(),
            "/vol2/1000/sync/Documents",
            true,
        ))
        .unwrap();

    let hook = Arc::new(MockCloudFilesHook::new());
    for (idx, (rel, path)) in [
        ("Profiles/a.ps1", file_a.clone()),
        ("Profiles/nested/b.txt", file_b.clone()),
    ]
    .into_iter()
    .enumerate()
    {
        hook.create_placeholder(PlaceholderCreateRequest {
            task_id,
            sync_root: sync_root.clone(),
            rel_path: rel.into(),
            local_path: path,
            node_id: format!("node-{idx}"),
            node_type: NodeType::File,
            file_size: 13,
            created_at_secs: 1,
            modified_at_secs: 1,
            mark_in_sync: true,
        })
        .await
        .unwrap();
    }

    let engine = SyncEngine::new(store.clone(), hook.clone(), SyncEngineConfig::default());
    let dir_str = profiles_dir.to_string_lossy().into_owned();
    engine
        .invoke_menu_command(MenuCommand::AlwaysStayLocal, std::slice::from_ref(&dir_str))
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let a_ok = hook
            .get_placeholder_state(&file_a)
            .await
            .unwrap()
            .is_some_and(|s| s.hydrated && s.pin_state == CfPinState::Pinned);
        let b_ok = hook
            .get_placeholder_state(&file_b)
            .await
            .unwrap()
            .is_some_and(|s| s.hydrated && s.pin_state == CfPinState::Pinned);
        if a_ok && b_ok {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for AlwaysStayLocal directory hydration"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let actions = hook.actions.lock().unwrap().clone();
    assert!(actions.iter().any(|a| a == "hydrate:a.ps1"));
    assert!(actions.iter().any(|a| a == "hydrate:b.txt"));
    let logs = store
        .query_logs(&GetLogsParams {
            page: 1,
            page_size: Some(20),
            start_time: String::new(),
            end_time: String::new(),
            keyword: String::new(),
            action_code: None,
            is_dir: None,
            task_id: Some(task_id),
            status: None,
        })
        .unwrap();
    assert_eq!(logs.total, 0);

    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn unpinned_hydrated_placeholder_dehydrates_on_free_space_dir() {
    let dir = TempDir::new().unwrap();
    let sync_root = dir.path().join("OnlineDocs");
    let profiles_dir = sync_root.join("Profiles");
    let nested_dir = profiles_dir.join("nested");
    std::fs::create_dir_all(&nested_dir).unwrap();
    let file_a = profiles_dir.join("a.ps1");
    let file_b = nested_dir.join("b.txt");
    std::fs::write(&file_a, b"hydrated-a").unwrap();
    std::fs::write(&file_b, b"hydrated-b").unwrap();

    let store = Store::open_in_memory().unwrap();
    let acc_id = store.insert_nas_account(&default_nas_account()).unwrap();
    let task_id = store
        .create_task(&default_task_create(
            acc_id,
            &sync_root.to_string_lossy(),
            "/vol2/1000/sync/Documents",
            true,
        ))
        .unwrap();

    let hook = Arc::new(MockCloudFilesHook::new());
    for (idx, (rel, path)) in [
        ("Profiles/a.ps1", file_a.clone()),
        ("Profiles/nested/b.txt", file_b.clone()),
    ]
    .into_iter()
    .enumerate()
    {
        hook.create_placeholder(PlaceholderCreateRequest {
            task_id,
            sync_root: sync_root.clone(),
            rel_path: rel.into(),
            local_path: path.clone(),
            node_id: format!("node-fs-{idx}"),
            node_type: NodeType::File,
            file_size: 10,
            created_at_secs: 1,
            modified_at_secs: 1,
            mark_in_sync: true,
        })
        .await
        .unwrap();
        hook.hydrate_placeholder(&path).await.unwrap();
        hook.set_pin_state(&path, CfPinAction::Pinned, false)
            .await
            .unwrap();
    }

    let engine = SyncEngine::new(store, hook.clone(), SyncEngineConfig::default());
    let dir_str = profiles_dir.to_string_lossy().into_owned();
    engine
        .invoke_menu_command(MenuCommand::FreeSpace, std::slice::from_ref(&dir_str))
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let a_ok = hook
            .get_placeholder_state(&file_a)
            .await
            .unwrap()
            .is_some_and(|s| !s.hydrated && s.pin_state == CfPinState::Unspecified);
        let b_ok = hook
            .get_placeholder_state(&file_b)
            .await
            .unwrap()
            .is_some_and(|s| !s.hydrated && s.pin_state == CfPinState::Unspecified);
        if a_ok && b_ok {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for FreeSpace directory dehydration"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let actions = hook.actions.lock().unwrap().clone();
    assert!(actions.iter().any(|a| a == "dehydrate"));
    engine.shutdown().await.unwrap();
}
