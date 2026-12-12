//! `fnsync-proto`: Wire protocol, protobuf definitions, NAS authentication crypto,
//! `/sync/event/register` AEAD framing, `/sync/*` HTTP helpers, and shared domain models
//! for FnSync (Direct-IP mode).

#![warn(missing_docs)]

pub mod auth;
pub mod error;
pub mod event_ws;
pub mod http_sync;
pub mod models;
pub mod pb;

pub use auth::{
    gen_reqid, gen_reqid_with, hmac_sign, hmac_sign_json, parse_rsa_public_key_pem,
    verify_hmac_signed, AppCenterAppInfo, AuthCrypto, EncryptedParamsReq, FilePathRpcReq,
    GetRsaPubReq, GetRsaPubResp, GetUserStorageReq, NasInfo, OauthResultData, OauthResultEvent,
    SimpleNasRpcReq, SysInfoHostNameResp, SysInfoMachineIdResp, SysInfoTrimVersionResp,
    UserLoginReq, UserLoginResp, UserTokenLoginReq, UserTokenLoginResp, WsPingReq, WsPongResp,
};
pub use error::ProtoError;
pub use event_ws::{
    gensign, gensign_event_register, gensign_with, random_gensign_nonce, AeadCtx, JsonV1WsAction,
    WsUpgradeHeaders, AEAD_MIN_FRAME_LEN, EVENT_MODE_PULL_V1, EVENT_REGISTER_PATH,
    GENSIGN_HMAC_KEY, GENSIGN_NONCE_MAX, GENSIGN_NONCE_MIN, GENSIGN_PREFIX, PRE_ECDH_PSK,
    SESSION_MODE_DETACHED_V1, WS_WIRE_FORMAT_PROTOBUF,
};
pub use http_sync::{
    build_common_sync_headers, build_sync_auth_bearer, build_sync_auth_plaintext, build_ws_url,
    compute_md5_hex, compute_ops_hash, compute_ops_hash_normalized, compute_x_checksum,
    decode_sync_path, encode_sync_path, filetime_to_unix_secs, normalize_slashes,
    parse_sync_auth_bearer, rsync_block_size, rsync_signature_options, unix_secs_to_filetime,
    CommonSyncHeadersParams, SyncRoute, TravelType, ACL_MIN_SERVER_VERSION, CLIENT_APP_VERSION,
    CLIENT_SDK_VERSION, FILETIME_TICKS_PER_SEC, FILETIME_UNIX_EPOCH_DIFF, RSYNC_CRYPTO_HASH_SIZE,
    RSYNC_DELTA_MAGIC, RSYNC_LARGE_BLOCK_SIZE, RSYNC_SMALL_BLOCK_SIZE,
    RSYNC_SMALL_FILE_THRESHOLD, SYNC_COMM_PATH, SYNC_MAGIC_BE_TABLE,
    TEAM_FOLDER_MIN_TRIM_VERSION,
};
pub use models::{
    nas_errno, sync_error_code, ActionCode, AddrType, CfInSyncState, CfPinAction, CfPinState,
    ChildExistence, ConnType, ExtendedLog, FileStatus, FilterRule, FolderLayerInfo, GetLogsParams,
    GlobalTasksStatus, LockedFile, LogEntry, LogRow, MenuCommand, MenuStates, NasAccount,
    NasConnectionConfig, NodeData, NodeType, OauthConnectionConfig, PipeMessage, PipeResponse,
    PlaceholderIdentity, QueryLogsResponse, SyncMode, SyncPrefer, SyncTotalStatus,
    SystemTableEntry, Task, TaskEntryCreate,
    TaskEntryUpdate, TaskFilterRuleDb, TaskStatus, TrafficStat, BUILTIN_SAFARI_DOWNLOAD_REGEX,
    BUILTIN_TEMP_FILE_REGEX, CF_CONNECT_FLAGS, CONTEXT_MENU_PIPE_NAME, DEFAULT_FILTER_SIZE_LOWER,
    DEFAULT_FILTER_SIZE_UPPER, DEMAND_WRITER_FLUSH_BYTES, DEMAND_WRITER_RING_BYTES, FALLBACK_AUMID,
    FILTER_EXT_EMPTY_SENTINEL, HYDRATION_RETRY_DELAYS_MS, MAX_FILTER_SIZE_BYTES,
    MENU_CACHE_TTL_NS, PIPE_CHUNK_SIZE, PIPE_MAX_MESSAGE_BYTES, PIPE_WAIT_TIMEOUT_MS,
    PKEY_TRANSFER_PROGRESS_FMTID, PKEY_TRANSFER_PROGRESS_PID, PROVIDER_ICON_REL_PATH,
    PROVIDER_ID_BYTES, PROVIDER_ID_STR, PROVIDER_VERSION, ROOT_NODE_ID, SYNC_ROOT_CONTEXT,
    SYNC_ROOT_IN_SYNC_POLICY,
};
pub use pb::{
    msg_ctl_action, pb_file_event, travel_node, watch_resp, ws_message, CtlAddWatch, CtlCustomMsg,
    CtlCustomResp, CtlDelWatch, CtlFilterRuleChange, CtlRefreshToken, CtlRefreshTokenResp,
    EmptyMsg, FileEventCreate, FileEventModify, FileEventRemove, FileEventRename, MsgClientPubKey,
    MsgClose, MsgCtlAction, MsgHandshakePerm, MsgHandshakeResp, MsgNasEvent, MsgServerPubKey,
    PbFileEvent, ServerSettings, SyncDirection, TravelDirAttr, TravelFileAttr, TravelNode,
    WatchResp, WsMessage,
};
