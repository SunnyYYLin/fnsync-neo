//! `fnsync-core`: Lightweight, low-power Windows ARM64/x64 sync engine for FnSync Neo (Direct-IP mode).
//!
//! Provides:
//! - [`store`]: Unified single-DB WAL SQLite persistence (`fnsync_state.sqlite`), replacing
//!   `database.sqlite` + `log.sqlite` + `base_versions.sqlite` + RocksDB + `_folder_settings.dat`.
//! - [`nas_client`] & [`event_ws`]: Direct-IP NAS HTTP/HTTPS + `/websocket?type=main` RPC client
//!   and AEAD-encrypted `/sync/event/register` WebSocket client.
//! - [`sync_client`] & [`transfer`]: All 8 `/sync/*` HTTP routes, `fast_rsync` delta transfers,
//!   and `tokio` token-bucket bandwidth throttling.
//! - [`filter`], [`watcher`], [`scheduler`], [`engine`], [`hooks`]: Filter rules, event-driven
//!   filesystem watcher (`ReadDirectoryChangesW`), actor scheduler, 3-way diff, and decoupled
//!   [`CloudFilesHook`] / [`HydrationSink`] traits for `fnsync-cfapi` integration.

#![warn(missing_docs)]

pub mod engine;
pub mod error;
pub mod event_ws;
pub mod filter;
pub mod hooks;
pub mod nas_client;
pub mod scheduler;
pub mod store;
pub mod sync_client;
pub mod transfer;
pub mod watcher;

pub use engine::{SyncEngine, SyncEngineConfig};
pub use error::{CoreError, CoreResult};
pub use event_ws::{EventWsClient, EventWsConfig, EventWsHandshake, EventWsIncoming, SharedSyncSession};
pub use filter::{
    build_conflict_path, build_folder_filter_regex, normalize_rel_path, FilterDecision,
    FilterEngine, FilterReason,
};
pub use hooks::{
    CloudFilesHook, HydrationSink, MemoryHydrationSink, NoopCloudFilesHook,
    PlaceholderCreateRequest, PlaceholderState, PlaceholderUpdateRequest,
};
pub use nas_client::{
    normalize_direct_address, resolve_direct_target, LoginOutcome, LoginSuccess, NasClient,
    NasClientConfig, TwoFactorChallenge,
};
pub use scheduler::{
    three_way_diff, EngineEvent, LocalEntryMeta, NetworkRecovery, PathTaskGuard, PathTaskState,
    PerTaskTracker, RemoteEntryMeta, StatusTracker, TaskDispatcher, TaskRunState, TaskStateActor,
    ThreeWayAction,
};
pub use store::{
    decode_folder_settings_dat, encode_folder_settings_dat, settings_to_map, BaseVersionRecord,
    FileNodeRecord, MigrationReport, NasAccountCreate, NullableNodeField, Store,
    CURRENT_SCHEMA_VERSION,
};
pub use sync_client::{
    ensure_acl_server_version, BandwidthControl, DownloadStreamResponse, GenApplyRequest,
    GenDiffResponse, GenSignResponse, RateLimiter, SyncClient, SyncClientConfig,
    SyncResponseMeta, TrafficMeter,
};
pub use transfer::{
    delete_remote, download_to_file, ensure_remote_dir_chain, hydrate_to_sink, rename_remote,
    travel_folder_layer, travel_tree_flat, upload_file, DownloadOptions, DownloadOutcome,
    RemoteTreeEntry, UploadOptions, UploadOutcome,
};
pub use watcher::{EchoSuppressor, FsWatcher, FsWatcherConfig, LocalFsEvent};
