//! `fnsync.proto` wire schema implemented with `prost`.
//!
//! All message tags, wire types, `oneof` layouts, and `DecodeError` structures are
//! derived from `docs/03-auth-and-sync-protocol.md` §4 (verified against `fn-sync-client.exe`
//! `prost::Message::merge_field` and oneof dispatch tables).

use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use prost::Message;
use serde::{Deserialize, Serialize};

use crate::error::ProtoError;
use crate::models::SyncMode;

/// Empty marker message shared by `handshake_req`, `ping`, `pong`, and `WatchResp` markers.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Message, Serialize, Deserialize)]
pub struct EmptyMsg {}

/// Top-level WebSocket frame message exchanged over `/sync/event/register`.
#[derive(Clone, PartialEq, Message)]
pub struct WsMessage {
    /// Dispatched WebSocket action payload (`tags 1..=10`).
    #[prost(oneof = "ws_message::Action", tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10")]
    pub action: Option<ws_message::Action>,
}

/// Nested `oneof` variants for [`WsMessage`].
pub mod ws_message {
    use super::*;

    /// WebSocket action variant (`WsMessage.action`).
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Action {
        /// Client ephemeral X25519 public key (tag 1).
        #[prost(message, tag = "1")]
        ClientPubKey(MsgClientPubKey),
        /// Server ephemeral X25519 public key (tag 2, decrypted with pre-ECDH static PSK).
        #[prost(message, tag = "2")]
        ServerPubKey(MsgServerPubKey),
        /// Client handshake request (tag 3).
        #[prost(message, tag = "3")]
        HandshakeReq(EmptyMsg),
        /// Server handshake response containing `nasid` (tag 4).
        #[prost(message, tag = "4")]
        HandshakeResp(MsgHandshakeResp),
        /// Server handshake permission / existing-session indicator (tag 5).
        #[prost(message, tag = "5")]
        HandshakePerm(MsgHandshakePerm),
        /// Control request or response (tag 6).
        #[prost(message, tag = "6")]
        CtlAction(MsgCtlAction),
        /// Real-time NAS filesystem event batch (tag 7).
        #[prost(message, tag = "7")]
        NasEvent(MsgNasEvent),
        /// WebSocket application-level ping (tag 8).
        #[prost(message, tag = "8")]
        Ping(EmptyMsg),
        /// WebSocket application-level pong (tag 9).
        #[prost(message, tag = "9")]
        Pong(EmptyMsg),
        /// Connection close notification carrying `connid` (tag 10).
        #[prost(message, tag = "10")]
        Close(MsgClose),
    }
}

impl WsMessage {
    /// Wraps a `ws_message::Action` variant into a [`WsMessage`].
    pub fn from_action(action: ws_message::Action) -> Self {
        Self {
            action: Some(action),
        }
    }

    /// Constructs a `handshake_req` frame (`tag 3`).
    pub fn handshake_req() -> Self {
        Self::from_action(ws_message::Action::HandshakeReq(EmptyMsg {}))
    }

    /// Constructs a `ping` frame (`tag 8`).
    pub fn ping() -> Self {
        Self::from_action(ws_message::Action::Ping(EmptyMsg {}))
    }

    /// Constructs a `pong` frame (`tag 9`).
    pub fn pong() -> Self {
        Self::from_action(ws_message::Action::Pong(EmptyMsg {}))
    }

    /// Constructs a `client_pub_key` frame (`tag 1`).
    pub fn client_pub_key(pubkey: Vec<u8>) -> Self {
        Self::from_action(ws_message::Action::ClientPubKey(MsgClientPubKey { pubkey }))
    }

    /// Constructs a `ctl_action` frame (`tag 6`).
    pub fn ctl_action(req_id: u64, action: msg_ctl_action::Action) -> Self {
        Self::from_action(ws_message::Action::CtlAction(MsgCtlAction {
            req_id,
            action: Some(action),
        }))
    }
}

/// Client X25519 public key (`WsMessage` tag 1).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct MsgClientPubKey {
    /// Raw 32-byte X25519 public key.
    #[prost(bytes = "vec", tag = "1")]
    pub pubkey: Vec<u8>,
}

/// Server X25519 public key (`WsMessage` tag 2).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct MsgServerPubKey {
    /// Raw 32-byte X25519 public key.
    #[prost(bytes = "vec", tag = "1")]
    pub pubkey: Vec<u8>,
}

/// Handshake response identifying the NAS (`WsMessage` tag 4).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct MsgHandshakeResp {
    /// NAS machine/server identifier.
    #[prost(string, tag = "1")]
    pub nasid: String,
}

/// Handshake permission check response (`WsMessage` tag 5).
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct MsgHandshakePerm {
    /// Whether the watch/session already exists on the server.
    #[prost(bool, tag = "1")]
    pub has_exists: bool,
}

/// Close notification (`WsMessage` tag 10).
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct MsgClose {
    /// Numeric connection ID being closed.
    #[prost(uint64, tag = "1")]
    pub connid: u64,
}

/// Control action envelope (`WsMessage` tag 6).
#[derive(Clone, PartialEq, Message)]
pub struct MsgCtlAction {
    /// Monotonic control request correlation ID.
    #[prost(uint64, tag = "1")]
    pub req_id: u64,
    /// Control request or response payload (`tags 2..=9`).
    #[prost(oneof = "msg_ctl_action::Action", tags = "2, 3, 4, 5, 6, 7, 8, 9")]
    pub action: Option<msg_ctl_action::Action>,
}

/// Nested `oneof` variants for [`MsgCtlAction`].
pub mod msg_ctl_action {
    use super::*;

    /// Control action payload (`MsgCtlAction.action`).
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Action {
        /// Push refreshed NAS auth token to active sync session (tag 2).
        #[prost(message, tag = "2")]
        RefreshToken(CtlRefreshToken),
        /// Response to `RefreshToken` (tag 3).
        #[prost(message, tag = "3")]
        RefreshTokenResp(CtlRefreshTokenResp),
        /// Register a remote watch root (tag 4).
        #[prost(message, tag = "4")]
        AddWatch(CtlAddWatch),
        /// Response to `AddWatch` (tag 5).
        #[prost(message, tag = "5")]
        WatchResp(WatchResp),
        /// Remove a remote watch root (tag 6).
        #[prost(message, tag = "6")]
        DelWatch(CtlDelWatch),
        /// Opaque custom control message (tag 7).
        #[prost(message, tag = "7")]
        CustomMsg(CtlCustomMsg),
        /// Opaque custom control response (tag 8).
        #[prost(message, tag = "8")]
        CustomResp(CtlCustomResp),
        /// Update filter rules on an existing watch root (tag 9).
        #[prost(message, tag = "9")]
        FilterRuleChange(CtlFilterRuleChange),
    }
}

/// Refresh-token request (`MsgCtlAction` tag 2).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CtlRefreshToken {
    /// New NAS session token string.
    #[prost(string, tag = "1")]
    pub token: String,
}

/// Refresh-token response (`MsgCtlAction` tag 3).
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct CtlRefreshTokenResp {
    /// Whether the server accepted the refreshed token.
    #[prost(bool, tag = "1")]
    pub success: bool,
}

/// Sync direction enum for [`CtlAddWatch`] (`tag 5`).
///
/// # Verification Notes (`docs/03-auth-and-sync-protocol.md` §4 & §5.2)
/// - In `fn-sync-client.exe` `.rdata` (`0x142C5289B`), the three variant names `"UpOnly"`,
///   `"DownOnly"`, and `"Both"` appear contiguously (`"UpOnlyDownOnlyBoth"`).
/// - In `tasks::file_list` (`0x140dd1a23..0x140dd1dc7`), `"uploadonly"` maps to `1` and
///   `"bisynchronous"` maps to `3` (with `"downloadonly"` matched at `0x140dd1a48`, `2`
///   inferred between `1` and `3`).
/// - Because proto3 requires a `0` default variant and the exact `CtlAddWatch` wire ordinal
///   (`0/1/2` vs `1/2/3`) has not yet been runtime-confirmed against a live NAS, [`Self::Unspecified`]
///   is `0`, and [`Self::UpOnly`], [`Self::DownOnly`], and [`Self::Both`] use `1`, `2`, `3`
///   matching `tasks::file_list`. [`CtlAddWatch::sync_direction`] stores the raw `i32` so callers
///   can also inspect or supply `0/1/2` if required during live NAS testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum SyncDirection {
    /// Proto3 default / unspecified (`0`).
    Unspecified = 0,
    /// Upload only (`1`, matching `tasks::file_list` `"uploadonly"`).
    UpOnly = 1,
    /// Download only (`2`, inferred between `UpOnly=1` and `Both=3` for `"downloadonly"`).
    DownOnly = 2,
    /// Bidirectional sync (`3`, matching `tasks::file_list` `"bisynchronous"`).
    Both = 3,
}

impl SyncDirection {
    /// Converts a [`SyncMode`] using the `tasks::file_list` observed numbering (`1/2/3`).
    pub const fn from_sync_mode(mode: SyncMode) -> Self {
        match mode {
            SyncMode::UploadOnly => Self::UpOnly,
            SyncMode::DownloadOnly => Self::DownOnly,
            SyncMode::Bisynchronous => Self::Both,
        }
    }

    /// Converts a [`SyncMode`] to the 0-based `UpOnly=0, DownOnly=1, Both=2` encoding
    /// in case a server endpoint expects 0-based proto enum ordinals.
    pub const fn to_zero_based_i32(mode: SyncMode) -> i32 {
        match mode {
            SyncMode::UploadOnly => 0,
            SyncMode::DownloadOnly => 1,
            SyncMode::Bisynchronous => 2,
        }
    }
}

/// Wire filter rule (`CtlAddWatch.filter_rule`, `CtlFilterRuleChange.filter_rule`, and `POST /sync/travel`).
///
/// Note: `POST /sync/travel` may serialize this struct either as Protobuf (tags `1..=5`) or JSON
/// depending on server/callsite mode (`03` §5.1 / §6.4).
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
#[serde(default)]
pub struct FilterRule {
    /// When `true`, only directories are returned/synced.
    #[prost(bool, tag = "1")]
    pub only_dir: bool,
    /// Ignore dotfiles (leading `.`).
    #[prost(bool, tag = "2")]
    pub ignore_dotfiles: bool,
    /// Lowercase file extensions (without leading `.`) to exclude.
    #[prost(string, repeated, tag = "3")]
    pub ignore_extensions: Vec<String>,
    /// Minimum allowed file size in bytes (files smaller than this are filtered).
    #[prost(uint64, optional, tag = "4")]
    pub size_lower_bound: Option<u64>,
    /// Maximum allowed file size in bytes (files larger than this are filtered).
    #[prost(uint64, optional, tag = "5")]
    pub size_upper_bound: Option<u64>,
}

/// Register a remote watch root (`MsgCtlAction` tag 4).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CtlAddWatch {
    /// SipHash-2-4 `u64` hash of watch root `path`.
    #[prost(uint64, tag = "1")]
    pub ops_hash: u64,
    /// Normalized remote watch root path.
    #[prost(string, tag = "2")]
    pub path: String,
    /// Active filter rule for this watch root.
    #[prost(message, optional, tag = "3")]
    pub filter_rule: Option<FilterRule>,
    /// NAS user ID.
    #[prost(uint64, tag = "4")]
    pub uid: u64,
    /// Sync direction ([`SyncDirection`]).
    #[prost(enumeration = "SyncDirection", tag = "5")]
    pub sync_direction: i32,
    /// Session auth token.
    #[prost(string, tag = "6")]
    pub token: String,
}

/// Watch registration response (`MsgCtlAction` tag 5).
///
/// Note: `WatchResp::resp` being `None` indicates success (no error variant set),
/// while `Some(...)` reports an error condition (`Error`, `PemDenied`, `NoAclSupport`,
/// `NoAcl`, or `PathNotExists`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct WatchResp {
    /// Error variant if watch setup failed; `None` when watch succeeded.
    #[prost(oneof = "watch_resp::Resp", tags = "1, 2, 3, 4, 5")]
    pub resp: Option<watch_resp::Resp>,
}

/// Nested `oneof` variants for [`WatchResp`].
pub mod watch_resp {
    use super::*;

    /// Watch response error variant (`WatchResp.resp`).
    #[derive(Clone, PartialEq, Eq, prost::Oneof)]
    pub enum Resp {
        /// Generic error message (`Error(String)`, tag 1).
        #[prost(string, tag = "1")]
        Error(String),
        /// Permission denied (`PemDenied`, tag 2).
        #[prost(message, tag = "2")]
        PemDenied(EmptyMsg),
        /// Server volume does not support ACL (`NoAclSupport`, tag 3).
        #[prost(message, tag = "3")]
        NoAclSupport(EmptyMsg),
        /// No ACL configured / available (`Noacl`, tag 4).
        #[prost(message, tag = "4")]
        NoAcl(EmptyMsg),
        /// Watch root path does not exist on NAS (`PathNotExists`, tag 5).
        #[prost(message, tag = "5")]
        PathNotExists(EmptyMsg),
    }
}

impl WatchResp {
    /// Returns `true` when no error variant is present (`resp.is_none()`).
    pub fn is_ok(&self) -> bool {
        self.resp.is_none()
    }
}

/// Unregister a remote watch root (`MsgCtlAction` tag 6).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CtlDelWatch {
    /// Watch root path to remove.
    #[prost(string, tag = "1")]
    pub path: String,
    /// SipHash-2-4 `u64` hash of watch root `path`.
    #[prost(uint64, tag = "2")]
    pub ops_hash: u64,
}

/// Custom opaque control message (`MsgCtlAction` tag 7).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CtlCustomMsg {
    /// Opaque payload bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
}

/// Custom opaque control response (`MsgCtlAction` tag 8).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CtlCustomResp {
    /// Opaque payload bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
}

/// Update filter rules on a watched root (`MsgCtlAction` tag 9).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CtlFilterRuleChange {
    /// SipHash-2-4 `u64` hash of watch root `path`.
    #[prost(uint64, tag = "1")]
    pub ops_hash: u64,
    /// Watch root path.
    #[prost(string, tag = "2")]
    pub path: String,
    /// Updated filter rule.
    #[prost(message, optional, tag = "3")]
    pub filter_rule: Option<FilterRule>,
    /// NAS user ID.
    #[prost(uint64, tag = "4")]
    pub uid: u64,
}

/// Batch of NAS filesystem notifications (`WsMessage` tag 7).
#[derive(Clone, PartialEq, Message)]
pub struct MsgNasEvent {
    /// SipHash-2-4 `u64` hash of the watched root.
    #[prost(uint64, tag = "1")]
    pub ops_hash: u64,
    /// Ordered file/directory events.
    #[prost(message, repeated, tag = "2")]
    pub events: Vec<PbFileEvent>,
}

/// Single NAS filesystem event (`MsgNasEvent.events`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct PbFileEvent {
    /// File event payload (`tags 1..=4`).
    #[prost(oneof = "pb_file_event::Event", tags = "1, 2, 3, 4")]
    pub event: Option<pb_file_event::Event>,
}

/// Nested `oneof` variants for [`PbFileEvent`].
pub mod pb_file_event {
    use super::*;

    /// File event variant (`PbFileEvent.event`).
    #[derive(Clone, PartialEq, Eq, prost::Oneof)]
    pub enum Event {
        /// File or directory created (tag 1).
        #[prost(message, tag = "1")]
        Create(FileEventCreate),
        /// File modified (tag 2).
        #[prost(message, tag = "2")]
        Modify(FileEventModify),
        /// File or directory removed (tag 3).
        #[prost(message, tag = "3")]
        Remove(FileEventRemove),
        /// File or directory renamed/moved (tag 4).
        #[prost(message, tag = "4")]
        Rename(FileEventRename),
    }
}

/// File or directory creation notification (`PbFileEvent` tag 1).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FileEventCreate {
    /// `true` if the created entry is a directory.
    #[prost(bool, tag = "1")]
    pub is_dir: bool,
    /// Remote path.
    #[prost(string, tag = "2")]
    pub path: String,
    /// Modification time (Unix seconds inferred).
    #[prost(uint64, optional, tag = "3")]
    pub fmtime: Option<u64>,
    /// File size in bytes.
    #[prost(uint64, optional, tag = "4")]
    pub file_size: Option<u64>,
}

/// File modification notification (`PbFileEvent` tag 2).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FileEventModify {
    /// Remote path.
    #[prost(string, tag = "1")]
    pub path: String,
    /// Modification time (Unix seconds inferred).
    #[prost(uint64, optional, tag = "2")]
    pub fmtime: Option<u64>,
    /// File size in bytes.
    #[prost(uint64, optional, tag = "3")]
    pub file_size: Option<u64>,
    /// Whether the client may remap a modify event (e.g. missing base -> create).
    #[prost(bool, optional, tag = "4")]
    pub allow_change_action: Option<bool>,
}

/// File or directory removal notification (`PbFileEvent` tag 3).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FileEventRemove {
    /// Remote path.
    #[prost(string, tag = "1")]
    pub path: String,
    /// Event timestamp (Unix seconds inferred).
    #[prost(uint64, optional, tag = "2")]
    pub fmtime: Option<u64>,
}

/// File or directory rename/move notification (`PbFileEvent` tag 4).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FileEventRename {
    /// Previous remote path.
    #[prost(string, tag = "1")]
    pub src_path: String,
    /// New remote path.
    #[prost(string, tag = "2")]
    pub dst_path: String,
    /// Event timestamp (Unix seconds inferred).
    #[prost(uint64, optional, tag = "3")]
    pub fmtime: Option<u64>,
}

/// Directory node returned by `POST /sync/travel` (tags verified from `FUN_1417793b0`).
#[derive(Clone, PartialEq, Message)]
pub struct TravelDirAttr {
    /// Directory path (tag 1).
    #[prost(string, tag = "1")]
    pub path: String,
    /// Child entries (files and subdirectories, tag 2).
    #[prost(message, repeated, tag = "2")]
    pub dirs: Vec<TravelNode>,
    /// Creation timestamp (Unix seconds inferred, tag 3).
    #[prost(uint64, optional, tag = "3")]
    pub ct: Option<u64>,
    /// Modification timestamp (Unix seconds inferred, tag 4).
    #[prost(uint64, optional, tag = "4")]
    pub mt: Option<u64>,
    /// Tombstone flag (tag 5).
    #[prost(bool, tag = "5")]
    pub deleted: bool,
}

/// Tree node inside [`TravelDirAttr::dirs`].
#[derive(Clone, PartialEq, Message)]
pub struct TravelNode {
    /// File or directory variant (`tags 1..=2`).
    #[prost(oneof = "travel_node::Node", tags = "1, 2")]
    pub node: Option<travel_node::Node>,
}

/// Nested `oneof` variants for [`TravelNode`].
pub mod travel_node {
    use super::*;

    /// File or directory entry (`TravelNode.node`).
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Node {
        /// File attribute entry (tag 1).
        #[prost(message, tag = "1")]
        F(TravelFileAttr),
        /// Directory attribute entry (tag 2).
        #[prost(message, tag = "2")]
        D(TravelDirAttr),
    }
}

/// File node returned inside [`TravelNode`].
#[derive(Clone, PartialEq, Eq, Message)]
pub struct TravelFileAttr {
    /// Creation timestamp (Unix seconds inferred).
    #[prost(uint64, optional, tag = "1")]
    pub ct: Option<u64>,
    /// Modification timestamp (Unix seconds inferred).
    #[prost(uint64, optional, tag = "2")]
    pub mt: Option<u64>,
    /// File size in bytes.
    #[prost(uint64, optional, tag = "3")]
    pub sz: Option<u64>,
    /// File path.
    #[prost(string, tag = "4")]
    pub path: String,
    /// Server-provided checksum bytes (exact raw-bytes vs ASCII-hex format is unverified).
    #[prost(bytes = "vec", tag = "5")]
    pub chksum: Vec<u8>,
    /// Tombstone flag.
    #[prost(bool, tag = "6")]
    pub deleted: bool,
}

/// Server settings decoded from Base64 HTTP response header `x-server-settings`.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct ServerSettings {
    /// Protocol schema version (client fallback: `1`).
    #[prost(uint32, tag = "1")]
    pub schema_version: u32,
    /// Whether missing-base modify events should default to create (client fallback: `None`).
    #[prost(bool, optional, tag = "2")]
    pub modify_missing_as_create_default: Option<bool>,
    /// Whether server supports token keepalive (`0.2.6`).
    #[prost(bool, optional, tag = "3")]
    pub server_token_keepalive: Option<bool>,
    /// Whether server supports `POST /sync/event/pull` cursor mode (`0.2.6`).
    #[prost(bool, optional, tag = "4")]
    pub event_pull: Option<bool>,
    /// Whether server supports detached WebSocket sessions (`0.2.6`).
    #[prost(bool, optional, tag = "5")]
    pub session_detached: Option<bool>,
}

impl ServerSettings {
    /// Client fallback when `x-server-settings` header is absent (`03` §4 / §5.3).
    pub const fn default_fallback() -> Self {
        Self {
            schema_version: 1,
            modify_missing_as_create_default: None,
            server_token_keepalive: None,
            event_pull: None,
            session_detached: None,
        }
    }

    /// Decodes a Base64-encoded `x-server-settings` header value.
    pub fn decode_header(b64_value: &str) -> Result<Self, ProtoError> {
        let raw = B64_STANDARD.decode(b64_value.trim())?;
        Ok(Self::decode(raw.as_slice())?)
    }

    /// Encodes this [`ServerSettings`] to a Standard Base64 string.
    pub fn encode_header(&self) -> String {
        B64_STANDARD.encode(self.encode_to_vec())
    }
}
