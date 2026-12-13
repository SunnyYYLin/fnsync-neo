# 03 — Direct NAS Connection, Authentication Cryptography, and `fnsync-rs` Wire Protocol

Reverse-engineered from `C:\Users\Sunny\AppData\Local\飞牛同步\fn-sync-client.exe` (x64 Rust Tauri v2, PE size 59,955,824 bytes, image base `0x140000000`) via static PE analysis, `dumpbin /DISASM` disassembly, `.pdata`/`.rdata` cross-reference extraction, and cross-checking against [01-frontend-and-db.md](file:///C:/Users/Sunny/Projects/RE/docs/01-frontend-and-db.md).

> **Scope note (EasyTier direct-IP mode ONLY):** Per project scope, `libtrimcon.dll` / FN Connect relay internals are excluded. Where relay branching appears in the client (`Cookie: mode=relay`, `/trimcon`), it is noted only to contrast with direct-IP transport. Unverified symbols, constants, or enum ordinals are explicitly marked **`unknown`**.

---

## 1. Direct NAS Connection, Discovery & Endpoints

### 1.1 Discovery & Address Normalization (`ip` / `host` Direct Modes)

From [01-frontend-and-db.md](file:///C:/Users/Sunny/Projects/RE/docs/01-frontend-and-db.md#L633-L644) and `apps\desktop\src-tauri\src\connect\`:

- **LAN mDNS discovery:** Queries `_trim._tcp.local.` (`plugin:mdns|browse_many`), parses `https[=:](\d+)` from TXT record `fn_txt` (default port `5667`), forming `address = "<ip>:<port>"`.
- **Direct IP / Host port & scheme:** IPv4/IPv6 inputs default to port `:5667` (HTTPS/WSS) if omitted (`connType = "ip"`). In `fnsync-rs`, transport URL builders switch on a `tls` boolean between `http://` / `ws://` and `https://` / `wss://` (`0x1406d3339` vs `0x1406d345d`, `0x140f4e017` vs `0x140f4e21a`). HTTP fallback port `5666` is not hardcoded as a 32-bit immediate in Rust `.text` connect modules; automatic scheme/port downgrade rules outside frontend normalization are **`unknown`** (server capability & TLS probe in `check_fn_sync_server` uses strict TLS).
- **Pre-flight HTTP check (`check_fn_sync_server` @ `0x140e4b7a0`):**
  - `GET <scheme>://<address>/fn-sync/` (or `/trimcon/...` when relay)
  - `Cookie: mode=relay` added only when relay/proxy mode is selected (omitted/empty for direct IP)
  - Timeout: `30s` (`0x1e`), strict TLS certificate validation (`danger_accept_invalid_certs = false`).

### 1.2 Endpoints Summary

| Purpose | Method / Transport | Path | Notes |
| --- | --- | --- | --- |
| Sync server probe | `GET` | `/fn-sync/` | `30s` timeout, strict TLS (`0x140e4b7a0`) |
| NAS OS edition query | `GET` | `/sync/comm` | Header `x-comm-action: Lw==` (`Base64("/")`) |
| Main NAS WebSocket RPC | `WS` / `WSS` | `/websocket?type=main` | Used for RSA pubkey fetch, login, token login, sysinfo, storage/file RPCs (`0x14043491b`, `0x140e0c3b1`) |
| Sync event WebSocket | `WS` / `WSS` | `/sync/event/register` | Protobuf `WsMessage` / `json-v1` control & NAS file change notifications |
| Sync data & tree HTTP API | `GET` / `POST` / `DELETE` | `/sync/<route>` | 8 routes in `chanel.rs` (Section 5.1) |

---

## 2. Authentication & Cryptography (`encryption/encrypt.rs`, `connect/*`)

> **Important crate clarification:** `Cargo` strings in the binary show `aes-0.8.4`, `rsa-0.9.8` (`pkcs1v15.rs`), `sha2`, `hmac`, and `cfb-0.7.3`. Disassembly confirms **`cfb-0.7.3` is the Compound File Binary (OLE) crate, NOT AES-CFB**. All parameter encryption/decryption uses **AES-256-CBC with PKCS#7 padding** and **RSA PKCS#1 v1.5** (not OAEP).

### 2.1 Process-Wide Cryptographic State (`encryption/encrypt.rs`)

Implemented with `std::sync::OnceLock` globals initialized once per process:

1. **`KEY_STR` (`0x14252da10` -> `0x1408319f0`, static `0x143701028`):**
   - `32`-character random alphanumeric string (`0x20` bytes) sampled uniformly from the 62-char alphabet at `0x1426b2752`:
     ```text
     0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ
     ```
   - `get_aes_key()` (`0x14252d8d0`) takes `KEY_STR.as_bytes()[..min(len, 32)]` -> **32 raw ASCII bytes = 256-bit AES key**.
2. **`IV_BYTES` (`0x14252dcc0`, static `0x143700ff0`):**
   - `16`-byte (`0x10`) buffer populated via `OsRng::fill_bytes` (`0x1418b9e30`).
3. **`IV_B64` (`0x14252db90`, static `0x143700fd0`):**
   - Standard Base64 encoding (`0x140897960`, alphabet `A-Za-z0-9+/`, `=` padding) of `IV_BYTES`.

### 2.2 Primitives

- **`encrypt_params(rsa_pub_key, json_value)` (`0x140ab2180`, caller `0x140e0398e`):**
  1. Serializes `json_value` to compact JSON UTF-8 (`0x140ab14b0`).
  2. Applies PKCS#7 padding (`block_size = 16`, pad byte `16 - (len % 16)` at `0x140ab23d1..0x140ab2406`).
  3. Encrypts with **AES-256-CBC** (`0x140fed5f0` / `0x140fed860`) using `(KEY_STR.as_bytes(), IV_BYTES)`, then Base64-encodes ciphertext (`0x140897960`).
  4. Encrypts `KEY_STR.as_bytes()` with **RSA PKCS#1 v1.5** (`0x140fee8e0`, server public key from `util.crypto.getRSAPub`, max modulus `4096` bits checked at `0x140fee958`), then Base64-encodes ciphertext (`0x140897960`).
  5. Serializes (`0x1401b8680`, key table `0x1425d9233`) into the JSON wrapper:
     ```json
     {
       "req": "encrypted",
       "iv": "<IV_B64>",
       "rsa": "<Base64(RSA_PKCS1v15(pub_pem, KEY_STR))>",
       "aes": "<Base64(AES_256_CBC_PKCS7(KEY_STR, IV_BYTES, inner_json))>"
     }
     ```
- **`aes_cbc_decrypt(b64_ciphertext)` (`0x140ab1960`, caller `0x140e040c0`):**
  1. Standard Base64-decodes input (`0x140897960` decoder? / decode helper at `0x140897960`? Actually `0x140ab1960` calls `0x140897960`/`0x140fed340` — note `0x140fed340` is `cbc::Decryptor<Aes256>`).
  2. Decrypts with **AES-256-CBC** using `(KEY_STR.as_bytes(), IV_BYTES)` and strips PKCS#7 padding (`0x140ab1d47..0x140ab1d82`), yielding UTF-8 plaintext (used to decrypt the `"secret"` returned by login).
- **`hmac_sign(secret_b64, message)` (`0x140ab2d00`, callers `0x140438840`, `0x140448193`, `0x140e116e2`, `0x140e1f6ee`, `0x140e2661d`):**
  1. Standard Base64-decodes `secret_b64` (`0x140897790` at `0x140ab2e37`).
  2. Computes **HMAC-SHA256** (`ipad = 0x36`, `opad = 0x5C`, `sha2::Sha256` at `0x1418150a0`, `64`-byte block via `0x140189330`) over `message` (`json_str`).
  3. Standard Base64-encodes the `32`-byte (`0x20`) digest (`0x140897960` at `0x140ab33f4`).
  4. Formats with Rust `fmt` bytecode `0xC0, 0xC0, 0x00` (`"{}{}"` at `0x1426ffba0`) — direct concatenation with **no delimiter**:
     ```text
     <Base64(HMAC-SHA256(Base64Decode(secret), json_str))><json_str>
     ```

### 2.3 WebSocket RPC Flow (`/websocket?type=main`)

#### `reqid` Generation (`gen_reqid`)
Observed in `0x140aff760` (and frontend `genReqId()`): `28` lowercase hex characters formatted as:
```text
<epoch_seconds_8_hex><16_zero_or_counter_hex><seq_4_hex>
```
Exact internal layout of the middle 16 hex digits in Rust `0x140aff760`: **`unknown`** (frontend sends `epochSecondsHex.padStart(8, '0') + "0000000000000000" + seqHex.padStart(4, '0')`).

#### Step 1: Fetch RSA Public Key (`get_rsa_pub_key.rs` -> `0x140e23850`)
Request (plaintext JSON on `/websocket?type=main`):
```json
{
  "req": "util.crypto.getRSAPub",
  "reqid": "<reqid>"
}
```
Response JSON fields read (`0x142b272e0`):
- `"pub"`: PEM-encoded RSA public key string
- `"si"`: Session/key identifier string passed into login

#### Step 2a: Password Login (`login.rs` / `nas_client.rs` @ `0x140e02408..0x140e041b0`)
Inner JSON before `encrypt_params(pub, inner)`:
```json
{
  "req": "user.login",
  "reqid": "<reqid>",
  "si": "<si>",
  "deviceName": "PcSync",
  "deviceType": "PC",
  "user": "<username>",
  "password": "<password>",
  "stay": true
}
```
Wrapped and sent as `{"req":"encrypted","iv":...,"rsa":...,"aes":...}` (`0x140e0398e` -> `0x1401b8680`).

Response handling (`0x140e03f99..0x140e044a0`, `0x140446350`):
- Checks `"errno"`: failure if `errno == 0x20000` (`131072` -> `"login_failed"`). (Other specific `errno` values on `user.login`: **`unknown`**.)
- Extracts `"secret"` -> decrypted via `aes_cbc_decrypt` (`0x140ab1960`).
- Extracts `"token"` and `"longToken"` (persisted to `nas_accounts.token`, `nas_accounts.long_token`, `nas_accounts.secret`, `nas_accounts.si`, `nas_accounts.pub_key` — see `nas_account.rs` SQLite schema in [01-frontend-and-db.md](file:///C:/Users/Sunny/Projects/RE/docs/01-frontend-and-db.md)).
- On OAuth login (`oauth-result` from `openOauthWindow`), frontend delivers `{ machineId, uid, user, token, longToken, secret, cookie }` directly to `connect_nas_by_auth`.

#### Step 2b: Token Renewal / Session Login (`user.tokenLogin` @ `0x140447954`, `0x140e24d6b`)
Used when renewing expired tokens or re-authenticating with a stored `long_token`:
```json
{
  "req": "user.tokenLogin",
  "reqid": "<reqid>",
  "si": "<si>",
  "token": "<long_token>",
  "deviceName": "PcSync",
  "deviceType": "PC"
}
```
Signed via `hmac_sign(secret, json_str)` (`0x140448193` -> `0x140ab2d00`) producing `<hmac_b64><json_str>`, then sent on `/websocket?type=main`.
- Returns refreshed `"token"` (and `"longToken"` checked via `0x140446350`).
- Updates `nas_accounts.token`, pushes `CtlRefreshToken { token }` (`MsgCtlAction` tag `2`) over `/sync/event/register` to the sync engine (`"Update task_runtime token successfully"`).
- Exact token TTL/expiration duration on NAS server: **`unknown`** (renewal is reactive on `"errno"` / HTTP `401` / `userLoginExpired`).

#### Step 3: NAS Metadata & Heartbeat RPCs (`/websocket?type=main`)
- **System info (`nas_info.rs`, `0x140e04b32`):**
  - `{"req": "appcgi.sysinfo.getHostName", "reqid": "<reqid>"}` -> `"hostName"`, `"uid"`, `"trimVersion"` (`0x142b273ca`)
  - `{"req": "appcgi.sysinfo.getMachineId", "reqid": "<reqid>"}` -> `"machineId"` (`0x142b274ae`)
  - `{"req": "appcgi.sysinfo.getTrimVersion", "reqid": "<reqid>"}` (frontend; team folders require `>= "1.2.0"`)
- **Storage & directory browsing (frontend RPCs):** `stor.getUserStorage`, `file.lsDir`, `file.ls`, `file.team.lsDir`, `file.mkdir`.
- **Keepalive (`0x14042fc45`, `0x1426014f0`, `0x142601210`):** Client sends `{"req":"ping"}` (plus `reqid` if applicable); server responds with `"res":"pong"`. Exact heartbeat interval & timeout constants in `nas_client.rs` WS loop: **`unknown`** (`connection.responseTimeout` takes dynamic `timeout_secs`).

---

## 3. `/sync/event/register` Framing, Pre-ECDH PSK, ECDH & AEAD Transport

### 3.1 Upgrade Authentication, Pre-ECDH Static PSK & Key Exchange (`0x140f4dfed..0x140f4fc96`, `0x140fef3e0`, `0x141748280`, `0x141748580`, `0x141748b80`)

1. Client builds WebSocket URL `<ws|wss>://<host>:<port>/sync/event/register` (`0x140f4e017`, `0x140f4e21a`, switching on `tls` flag) and initializes an **initial `AeadCtx` (`0x141748280`)** using a hardcoded 32-byte obfuscated static pre-shared key decoded from `.rdata` (`0x142c545d8`):
   - **Pre-ECDH Static PSK (32 bytes):**
     ```text
     ASCII: Aef72m9S13^pOmz37PRh10INt2v0x#bn
     Hex:   41656637326d395331335e704f6d7a33375052683130494e743276307823626e
     ```
2. Client computes WS upgrade signature via **`gensign(session_id, "/sync/event/register")` (`0x140fef3e0`, `0x140f4e54d`)**:
   - Generates random `nonce: u64` in `[10000, 100000000)` (`0x2710..0x5F5E100`) and `timestamp_ms = SystemTime::now().as_millis()` (`u128`).
   - Formats HMAC input (`0x142b40f88`, `0x140fefd0d`):
     ```text
     Fb93ZNftshbftT9143nbFtf8Md_/sync/event/register_<nonce>_<timestamp_ms>_<session_id>
     ```
   - Computes lowercase hex HMAC-SHA256 (`0x140fefd41`, `0x140ff0298`) with hardcoded 26-byte key `zF01TfcmzRhmcs3qlzk4zh36nC`:
     ```text
     sig_hex = lowercase_hex(HMAC_SHA256("zF01TfcmzRhmcs3qlzk4zh36nC", hmac_input))
     ```
   - Formats plaintext token (`0x142b40f96`, `0x140ff033c`):
     ```text
     nonce=<nonce>&timestamp=<timestamp_ms>&sign=<sig_hex>
     ```
3. Client attaches HTTP Upgrade request headers (`0x140f4faf9..0x140f4fc96`):
   - `Cookie: mode=relay` *(added only in relay/proxy mode)*
   - `x-sessionid`: `<session_id>`
   - `x-sign`: `Base64(AEAD_PSK(sign_plain))` (`0x140f4e6fc` -> `0x141748c80`)
   - `x-connid`: connection identifier (`0x140f4fba8`)
   - `x-client`: `Base64(AEAD_PSK(client_pubkey))` (`0x140f4e8ed` -> `0x141748c90`, encrypting client's ephemeral **X25519** public key)
   - `x-ws-wire-format`: `"protobuf"` (`0x140f4fc1b`)
   - `x-client-version`: client version string (`0x140f4fc7b`)
   - Response checks `x-server-version`; if `x-ws-wire-format` is absent in handshake, client logs `"missing x-ws-wire-format header, treating websocket peer as legacy json-v1 server"` and falls back to `JsonV1WsAction` (`0x14172d160`, table `0x142c5416c`, variants `0..9`).
4. **Key rotation from Static PSK -> Ephemeral X25519 ECDH:**
   - Client sends `WsMessage { action: client_pub_key(MsgClientPubKey { pubkey }) }` (or delivers `client_pubkey` encrypted in `x-client` during handshake).
   - Server replies with `MsgServerPubKey { pubkey }`, which is **decrypted using the initial pre-ECDH static PSK `AeadCtx`** (`0x1406f11b7`).
   - `0x141748b80` (`curve25519-dalek` `4.1.3`) computes raw 32-byte X25519 shared secret; `0x141748580` copies those **raw 32 bytes verbatim** into a new `Arc<[u8; 32]>` as the **ChaCha20-Poly1305** (`chacha20poly1305` + `poly1305 0.8.0`) key (**no HKDF or SHA-256 KDF** is applied) and resets send/recv `AtomicU64` counters to `0`.
5. Client sends `HandShakeReq` (`WsMessage` tag `3`, empty message `0x141778e10`), and server replies with `MsgHandshakeResp` (`nasid`) / `MsgHandshakePerm` (`has_exists`).

### 3.2 Encrypted Frame & Header Format (`0x1417487e0` encrypt / `0x1417486c0` decrypt)

Both encrypted WebSocket binary payloads and AEAD-protected HTTP headers (`x-sign`, `x-client`, `Authorization: Bearer ...`) use **ChaCha20-Poly1305** with an **explicit 12-byte nonce prefix**:
- **Key:** 32-byte static PSK (pre-ECDH) or raw 32-byte X25519 shared secret (post-ECDH).
- **Nonce (12 bytes):** `[ 0x00, 0x00, 0x00, 0x00 || counter_u64_le ]` (4 zero bytes + 64-bit little-endian counter atomically incremented via `lock xadd` / `lock inc` in `AeadCtx`).
- **Wire payload (`0x1417487e0` / `0x1417486c0`):**
  ```text
  [ nonce (12 bytes) || ciphertext || Poly1305_tag (16 bytes) ]
  ```
  (`0x1417486c0` enforces input length `>= 12` bytes, slices `data[0..12]` as nonce and `data[12..]` as `ciphertext || tag`.) For HTTP headers (`0x141748c90`), this byte sequence is then **standard Base64**-encoded (`0x141745050`, alphabet `A-Za-z0-9+/`).

---

## 4. `fnsync.proto` Wire Schema (Verified from `prost::Message::merge_field`)

All field numbers, names, and wire decoders were extracted directly from the `25` `merge_field` functions calling `prost::DecodeError::new` (`0x14181e5f0`) and oneof `merge` functions (`0x14176af00`, `0x1417acef0`) between `0x1417721c0` and `0x14177a254`.

> Note on protobuf scalar widths: at runtime `prost` decodes `bool`, `int32`, `uint32`, `int64`, `uint64`, and `enum` via the same varint helper (`0x1417737f0`), and `sint*` was not observed (no zigzag helpers). Exact signedness (`int64` vs `uint64` / `uint32`) is marked where inferred; wire type (`varint` vs `string` vs `bytes` vs `message`) is 100% disassembly-verified.

```protobuf
syntax = "proto3";
package fnsync;

message EmptyMsg {} // merge_field @ 0x141778E10 (HandShakeReq, Ping, Pong)

message WsMessage {
  oneof action { // dispatch JT @ 0x14177221F
    MsgClientPubKey client_pub_key = 1;     // 0x141779E00
    MsgServerPubKey server_pub_key = 2;     // 0x141778F90
    EmptyMsg        handshake_req = 3;      // 0x141778E10 (HandShakeReq)
    MsgHandshakeResp handshake_resp = 4;    // 0x1417791A0
    MsgHandshakePerm handshake_perm = 5;    // 0x14177A010
    MsgCtlAction    ctl_action = 6;         // 0x141777F40
    MsgNasEvent     nas_event = 7;          // 0x1417749F0
    EmptyMsg        ping = 8;               // 0x141778E10
    EmptyMsg        pong = 9;               // 0x141778E10
    MsgClose        close = 10;             // 0x1417776E0
  }
}

message MsgClientPubKey {
  bytes pubkey = 1; // 0x141779E00 (wire=2, 0x141773460 bytes::merge)
}

message MsgServerPubKey {
  bytes pubkey = 1; // 0x141778F90 (wire=2, 0x141773460 bytes::merge)
}

message MsgHandshakeResp {
  string nasid = 1; // 0x1417791A0 (wire=2, 0x1417736B0 string::merge)
}

message MsgHandshakePerm {
  bool has_exists = 1; // 0x14177A010 (wire=0, varint)
}

message MsgClose {
  uint64 connid = 1; // 0x1417776E0 (wire=0, varint; int64/uint64)
}

message MsgCtlAction {
  uint64 req_id = 1; // 0x141777F40 (wire=0, varint)
  oneof action {     // JT @ 0x141777FAA (tags 2..9 -> idx 0..7)
    CtlRefreshToken     refresh_token = 2;       // 0x141773CC0
    CtlRefreshTokenResp refresh_token_resp = 3;  // 0x141774770
    CtlAddWatch         add_watch = 4;           // 0x141774110
    WatchResp           watch_resp = 5;          // 0x141776A60
    CtlDelWatch         del_watch = 6;           // 0x141776750
    CtlCustomMsg        custom_msg = 7;          // 0x141773ED0
    CtlCustomResp       custom_resp = 8;         // 0x141778BD0
    CtlFilterRuleChange filter_rule_change = 9;  // 0x141777230
  }
}

message CtlRefreshToken {
  string token = 1; // 0x141773CC0
}

message CtlRefreshTokenResp {
  bool success = 1; // 0x141774770
}

enum SyncDirection {
  // Variant names observed at 0x142C5289B ("UpOnlyDownOnlyBoth");
  // CtlAddWatch tag 5 encoder @ 0x14177190B reads i32 at [rdi+0x7C];
  // tasks::file_list (0x140dd1a23..0x140dd1dc7) writes u8 1 ("uploadonly") / 3 ("bisynchronous")
  // to [rbx+0x2C9], but exact CtlAddWatch proto wire numeric mapping (0/1/2 vs 1/2/3): unknown
  SYNC_DIRECTION_UNSPECIFIED = 0; // unknown exact proto names/numbers
}

message FilterRule { // 0x141777960 (JT @ 0x1417779B9)
  bool            only_dir = 1;           // wire=0
  bool            ignore_dotfiles = 2;    // wire=0
  repeated string ignore_extensions = 3;  // wire=2 (0x141773520 string::merge_repeated)
  optional uint64 size_lower_bound = 4;   // wire=0 (presence flag at [rdi])
  optional uint64 size_upper_bound = 5;   // wire=0 (presence flag at [rdi+10h])
}

// CtlAddWatch::merge_field @ 0x141774110 (JT @ 0x142C5D9A4) verified tags 1..6:
//   tag 1 -> ops_hash (u64)
//   tag 2 -> path (String)
//   tag 3 -> filter_rule (FilterRule)
//   tag 4 -> uid (u32/u64)
//   tag 5 -> sync_direction (SyncDirection)
//   tag 6 -> token (String)
message CtlAddWatch { // 0x141774110 (JT @ 0x142C5D9A4)
  uint64        ops_hash = 1;       // wire=0 (SipHash-2-4 u64 of watch root)
  string        path = 2;           // wire=2
  FilterRule    filter_rule = 3;    // wire=2 (0x141777960)
  uint64        uid = 4;            // wire=0
  SyncDirection sync_direction = 5; // wire=0
  string        token = 6;          // wire=2
}

// Dispatched by 0x1417DBA80 (sub edx, 1; cmp edx, 4; JT @ 0x142C541C8) and formatted by 0x14172DC00.
// Wire tags 1..5 & payload shapes (tag 1 = string, tags 2..5 = empty/marker) are disassembly-verified;
// snake_case proto field names below are inferred from Rust Display names (Error, PemDenied, NoAclSupport, Noacl, PathNotExists).
message WatchResp { // 0x141776A60
  oneof resp { // 0x1417DBA80 (JT @ 0x142C541C8)
    string   error           = 1; // Error(String) @ 0x14172DC31
    EmptyMsg pem_denied      = 2; // PemDenied     @ 0x14172DCAD (sentinel 0x8000000000000000)
    EmptyMsg no_acl_support  = 3; // NoAclSupport  @ 0x14172DC7B (sentinel 0x8000000000000001)
    EmptyMsg no_acl          = 4; // Noacl         @ 0x14172DC94 (sentinel 0x8000000000000002)
    EmptyMsg path_not_exists = 5; // PathNotExists @ 0x14172DC62 (sentinel 0x8000000000000003)
  }
}

message CtlDelWatch { // 0x141776750
  string path = 1;     // wire=2 (0x1417736B0)
  uint64 ops_hash = 2; // wire=0
}

message CtlCustomMsg { // 0x141773ED0
  bytes data = 1; // wire=2 (0x141773460)
}

message CtlCustomResp { // 0x141778BD0
  bytes data = 1; // wire=2 (0x141773460)
}

message CtlFilterRuleChange { // 0x141777230 (JT @ 0x141777289)
  uint64     ops_hash = 1;    // wire=0
  string     path = 2;        // wire=2
  FilterRule filter_rule = 3; // wire=2 (0x141777960)
  uint64     uid = 4;         // wire=0
}

message MsgNasEvent { // 0x1417749F0 (inlines PbFileEvent)
  uint64               ops_hash = 1; // wire=0
  repeated PbFileEvent events = 2;   // wire=2
}

message PbFileEvent { // oneof @ 0x14176AF00 (JT 0x142C5D068)
  oneof event {
    FileEventCreate create = 1; // 0x1417756C0
    FileEventModify modify = 2; // 0x141775160
    FileEventRemove remove = 3; // 0x141776EE0
    FileEventRename rename = 4; // 0x141776340
  }
}

message FileEventCreate { // 0x1417756C0 (JT @ 0x141775729)
  bool            is_dir = 1;    // wire=0
  string          path = 2;      // wire=2
  optional uint64 fmtime = 3;    // wire=0 (presence [rbx]; Unix seconds inferred from *0x989680 FILETIME writers)
  optional uint64 file_size = 4; // wire=0 (presence [rbx+10h])
}

message FileEventModify { // 0x141775160 (JT @ 0x1417751C9)
  string          path = 1;                // wire=2
  optional uint64 fmtime = 2;              // wire=0 (presence [rbx]; Unix seconds inferred)
  optional uint64 file_size = 3;           // wire=0 (presence [rbx+10h])
  optional bool   allow_change_action = 4; // wire=0 (presence [rbx+38h])
}

message FileEventRemove { // 0x141776EE0
  string          path = 1;   // wire=2
  optional uint64 fmtime = 2; // wire=0 (presence [rbx]; Unix seconds inferred)
}

message FileEventRename { // 0x141776340
  string          src_path = 1; // wire=2
  string          dst_path = 2; // wire=2
  optional uint64 fmtime = 3;   // wire=0 (presence [rbx]; Unix seconds inferred)
}

// Returned inside HTTP POST /sync/travel response
message TravelDirAttr { // 0x1417793B0 (JT @ 0x142C5DA4C)
  repeated TravelNode dirs = 1;    // wire=2 (children)
  optional uint64     ct = 2;      // wire=0 (ctime; presence [rbx]; Unix seconds inferred)
  optional uint64     mt = 3;      // wire=0 (mtime; presence [rbx+10h]; Unix seconds inferred)
  string              path = 4;    // wire=2
  bool                deleted = 5; // wire=0
}

message TravelNode { // 0x141772F90 -> oneof @ 0x1417ACEF0
  oneof node {
    TravelFileAttr f = 1; // 0x141775C20
    TravelDirAttr  d = 2; // 0x1417793B0
  }
}

message TravelFileAttr { // 0x141775C20 (JT @ 0x141775C8F)
  optional uint64 ct = 1;      // wire=0 (presence [rbx]; Unix seconds inferred)
  optional uint64 mt = 2;      // wire=0 (presence [rbx+10h]; Unix seconds inferred)
  optional uint64 sz = 3;      // wire=0 (presence [rbx+20h])
  string          path = 4;    // wire=2
  bytes           chksum = 5;  // wire=2 (0x141773460; exact input/raw-vs-hex encoding: unknown)
  bool            deleted = 6; // wire=0
}

message ServerSettings { // 0x141772C20, decoded from header x-server-settings (Base64)
  uint32        schema_version = 1;                 // fallback: 1
  optional bool modify_missing_as_create_default = 2; // fallback: None (0x141736970)
}
```

---

## 5. HTTP Sync Protocol (`fnsync-rs` `chanel.rs`, `uploader`, `downloader`, `travel`, `rename`, `deleter`)

### 5.1 All 8 HTTP Routes (`chanel::do_send` @ `0x1406d31d0`, JT @ `0x142624b48`)

URL built as `<http|https>://<host>:<port>/sync/<route>` (`0x1406d3339` / `0x1406d345d`, controlled by `tls` flag) from the packed `.rdata` route string table at `0x142c4ea48` (`gendiffgensigngenapplyuploaddeletegendirrenametravel`). `http::Method` enum verified against `0x141963e10` / `0x142d2e274` (`0=OPTIONS, 1=GET, 2=POST, 3=PUT, 4=DELETE, 5=HEAD, ...`). **No `/sync/download` route exists** anywhere in `.rdata`/`.data`: full-file downloads use `GET /sync/upload` (`case 3`), while `downloader` (`0x1406b9e48`) uses `POST /sync/gendiff` (`req_disc = 3` -> `case 0`, streaming response chunks via `0x1406b89d6` -> `0x1409f5fc0`). Each route pairs with a fixed `x-magic` decimal `u32` loaded from the 32-byte `.rdata` big-endian table at `0x14261d170`:

| Case | Method | Path | `x-magic` (`.rdata` BE `u32`) | Extra Request Headers | Role |
| --- | --- | --- | --- | --- | --- |
| `0` | `POST` | `/sync/gendiff` | `37766` (`0x00009386`) | `range: bytes={}-`, `x-diffmd5` | Server computes `fast_rsync` diff against client signature (also `downloader` step via `req_disc = 3`) |
| `1` | `POST` | `/sync/gensign` | `563334` (`0x00089886`) | *(common headers)* | Server generates `fast_rsync` `Signature` for remote file (`uploader` step) |
| `2` | `POST` | `/sync/genapply` | `30869` (`0x00007895`) | `x-sync-base-version`, `x-checksum`, `x-bodylen`, `x-offset`, `x-fmtime`, `x-file-ct`, `x-path-generation`, `x-need-rsync` (`"true"`/`"false"`) | Client uploads full file or `fast_rsync` delta body to apply on NAS |
| `3` | `GET` | `/sync/upload` | `137510` (`0x00021926`) | `x-filesize`, optional `x-base-version` | Client downloads full file (or byte range) from NAS ("server upload -> client"; replaces `/sync/download`) |
| `4` | `DELETE` | `/sync/delete` | `362308` (`0x00058744`) | `x-filesize`, optional `x-base-version` | Delete remote file/directory |
| `5` | `GET` | `/sync/gendir` | `399668` (`0x00061934`) | *(common headers)* | **Create remote directory** (`0x140381e9c`, `"Create nas dir failed: "`); checks HTTP `2xx` (`3`) only and parses no response body |
| `6` | `POST` | `/sync/rename` | `3225959` (`0x00313967`) | `x-src`, `x-dst`, optional `x-base-version` | Rename/move remote file/directory |
| `7` | `POST` | `/sync/travel` | `465302` (`0x00071996`) | `x-bodylen`, `x-travel-type` (`"normal"` \| `"shallow"`), `x-check-acl` (`"true"`/`"false"`) | Remote tree traversal; request body is serialized `FilterRule` (`0x141737270`: protobuf `0x1417709c0` tags `1..5` if `r8b == 0`, else JSON `{only_dir, ignore_dotfiles, ignore_extensions, size_lower_bound, size_upper_bound}`); response is `TravelDirAttr` protobuf |

*(Note: `GET /sync/comm` with `x-comm-action: Lw==` sits outside `chanel.rs` in `query_nas_os_edition`.)*

### 5.2 Common Request Headers (`chanel::common_headers` @ `0x1406d1c60..0x1406d2940`)

Every `/sync/*` request built by `chanel` attaches:

| Header | Value / Source | Notes |
| --- | --- | --- |
| `x-file` | `StandardBase64(normalize_slashes(remote_rel_path))` (`\` -> `/` via `0x141737500`, then `0x140897960` with `A-Za-z0-9+/`) | Logs `"ops remote path: {} not a valid utf8"` on non-UTF8 |
| `x-watch-root` | `StandardBase64(normalize_slashes(watch_root))` (`0x1406d2208` -> `0x141737500`, `0x1406d2340` -> `0x140897960`) | Matches `CtlAddWatch.path` |
| `x-connid` | Connection ID string (`0x1406d1fe5`) | From active sync connection state |
| `x-trace-id` | Decimal string of `u16` trace ID (`0x1406d201c` -> `0x140f0d5e0`) | Per-request correlation |
| `x-ops-hash` | SipHash-2-4 `u64` (`0x141729250`) | Hash of watch root path |
| `x-uid` | Decimal string of `u32` user ID (`0x1406d20a7` -> `0x140f0d1a0`) | From `[client+0x130]` / `nas_accounts.uid` |
| `x-sync-mode` | Decimal string of `u8` at `*([req+0x2e0]) + 0x138` (`0x1406d2126` -> `0x140f0d3c0`) | `tasks::file_list` (`0x140dd1a23..0x140dd1dc7`) maps `"uploadonly"`->`1` and `"bisynchronous"`->`3` at `[rbx+0x2c9]` (with `"downloadonly"` matched at `0x140dd1a48`); exact downstream linkage to `[client+0x138]` and `"downloadonly"` value: **`unknown`** |
| `x-nonce` | Decimal string of `u64` nonce (`[req+0x318]`, `0x1406d2165`) | Replay protection |
| `x-tm` | Millisecond Unix timestamp decimal string (`0x1406d2765`) | Also packed into `Authorization` plaintext |
| `x-magic` | Decimal string of `u32::from_be([req+0x324])` (`bswap eax` @ `0x1406d1f58` -> `0x140f0d1a0`) | Fixed 8-entry `.rdata` BE table at `0x14261d170` keyed by route `0..7` (`37766`, `563334`, `30869`, `137510`, `362308`, `399668`, `3225959`, `465302`); server-side check beyond route match: **`unknown`** |
| `x-user-token` | Session `token` string (`0x1406d278b`) | NAS auth token |
| `Authorization` | `Bearer <Base64(ChaCha20-Poly1305_ECDH(nonce_ctr, payload))>` (`0x1406d25f5..0x1406d28f5`, `0x141748c90`, `0x140f0b2a0`) | `payload = u64_be(x_nonce) [8B] \|\| u128_be(x_tm_ms) [16B] \|\| utf8(x_file_b64)`; encrypted with post-ECDH `AeadCtx` (`nonce[12B] \|\| ct \|\| tag[16B]`) then Standard Base64-encoded |
| `x-session` | Optional session identifier (`0x1406d713e`) | Used on session-bound `/sync/*` requests |
| `Cookie` | `mode=relay` | Included only in relay/proxy mode (`0x1406d1e5b`); omitted in direct-IP mode |

### 5.3 All Observed `x-*` Request & Response Headers

- **Request headers (`chanel.rs` & `uploader.rs`):**
  - `x-bodylen`: Payload byte length (`genapply`, `travel`).
  - `x-sync-base-version`: Expected server base version before applying delta/upload (`genapply`).
  - `x-base-version`: Optional expected base version (`upload`, `delete`, `rename`).
  - `x-checksum`: **32-char lowercase hex MD5** (`chksum_hash_md5::Md5` `0x14180fae0`, `0x1418106a0` -> `0x141f04c40`) over `file_size.to_be_bytes() || remote_path_utf8` (`uploader` `0x1406b707a..0x1406b718c`: `bswap r14` `[r13+0xf8]` via `0x1408b4cd0`, then raw UTF-8 `[r13+0xe8]` via `0x141ee64b0` -> `0x141f02770` / `0x1408b4fe0`; exact leading-`/` normalization of `[r13+0xe8]` and `TravelFileAttr.chksum` raw-bytes vs hex encoding remain **`unknown`**).
  - `x-file-ct`: File creation timestamp in **Unix seconds** (`u64` decimal string, `genapply`; `0x1406c983a` -> `0x1404ec5e0` extracts `secs: u64`, copied unscaled in `do_send` `0x1406d434e..0x1406d4366` -> `0x140f0cf80`).
  - `x-fmtime`: File modification timestamp in **Unix seconds** (`u64` decimal string on `genapply` via `0x1404ec5e0` -> `0x1406d434e`; `downloader` parses response `x-fmtime`/`x-fctime` via `u64::from_str` `0x1404ec020` at `0x1406ba065..0x1406ba137`, while `SetFileTime` `0x14171d74b` & CFAPI `FILETIME` writers `0x140df00d8`/`0x14041df4f` convert integer timestamps via `secs * 10_000_000 (0x989680) + 0x19DB1DED53E8000`, indicating Unix seconds across wire timestamps, though exact pass-through into `SetFileTime`/`FILETIME` from `Travel*Attr.{ct,mt}`/`FileEvent*.fmtime` was not traced register-by-register).
  - `x-filesize`: Expected file size (`upload`, `delete`).
  - `x-offset`: Byte offset for chunked/resumed upload/apply (`genapply`, `uploader`).
  - `x-diffmd5`: MD5 hash of delta payload (`gendiff`, `uploader`).
  - `x-need-rsync`: Boolean string `"true"` or `"false"` (`0x1406d6223` -> `0x140468bd0`, `uploader`).
  - `x-path-generation`: Path generation counter / epoch (`genapply`, `uploader`).
  - `x-sync-content-version`: Content version reported/checked during upload (`uploader`).
  - `x-src`, `x-dst`: **Standard Base64**-encoded source and destination paths (`0x1406d5f91` / `0x1406d6000` -> `0x140678100` -> `0x140897960`, `rename`).
  - `x-travel-type`: `"normal"` (if `[req+0x4c1] == 0`) or `"shallow"` (`0x1406d584e..0x1406d58b2`, `travel`).
  - `x-check-acl`: Boolean string `"true"` or `"false"` (`0x1406d58f0` -> `0x140468bd0`, `travel`). For team paths (`@team`), server version must satisfy `> 0.20.8` (`0x142c5d3b0`+ error `"team path access requires a known server version > 0.20.8 for ACL-safe access"`).
  - `range`: `"bytes={}-"` for resumable/offset diff fetch (`gendiff`).
- **Response headers (`downloader.rs`, `ServerSettings`, `chanel.rs`):**
  - `x-server-settings`: Base64-encoded protobuf `ServerSettings` (`0x141736970`, fallback `schema_version=1, modify_missing_as_create_default=None`).
  - `x-result`: String status (`"nodiff"`, `"succ down"`, `"PathNotExists"` observed in `0x142619ef8` & `0x142b3baea`; `"nochange"` / `"Server file no change"` in `uploader`).
  - `x-version`: Server file version after download/sync (`downloader`).
  - `x-fctime`: Server file creation timestamp (`downloader`, parsed as `u64` via `0x1404ec020`; Unix seconds inferred from `* 0x989680 + 0x19DB1DED53E8000` `SetFileTime`/`FILETIME` conversions).
  - `x-fmtime`: Server file modification timestamp (`downloader`, parsed as `u64` via `0x1404ec020`; Unix seconds inferred).
  - `x-content-offset`: Content byte offset in download stream (`downloader`).
  - `x-content-len`: Length of returned chunk/diff slice (`downloader`).
  - `x-origin-len`: Original full file length (`downloader`).

---

## 6. `fast_rsync` Signature / Delta & Sync Operation Flows

### 6.1 `fast_rsync` (`0.2.0`) Parameters (`0x141018420`, `0x141844780`, `0x140a52bb0`)

Verified from `Signature::calculate` caller `0x141018420` (`0x141018460..0x1410185ed`):
- **Block size (`block_size`):**
  - If `file_size <= 104,857,600` bytes (`100 MiB`, `cmp rbx, 0x6400001`): **`1024` bytes** (`0x400`)
  - If `file_size > 104,857,600` bytes: **`1,048,576` bytes** (`1 MiB`, `0x100000`)
- **Crypto hash size (`crypto_hash_size`):** **`16` bytes** (`0x10` = full `MD4_SIZE`, `mov dword ptr [rsp+20h], 10h` at `0x1410185d8`).
- **Delta magic:** `0x36027372` (`"rs\x026"`, verified at `0x140a52c2b` in `diff`).

### 6.2 Uploader Flow (`uploader.rs`, `0x1406c87d0..0x1406ce6fb`)

1. If remote base exists and rsync is applicable (`x-need-rsync`), client sends `POST /sync/gensign` to obtain remote file's `fast_rsync` signature (`Signature::deserialize`).
2. Client computes `fast_rsync::diff(&indexed_sig, &local_file)` (`0x14101ec46` -> `0x140a52bb0`).
3. Client uploads delta (or full body when full upload) via `POST /sync/genapply` with `x-sync-base-version`, `x-checksum`, `x-bodylen`, `x-offset`, `x-diffmd5`, `x-fmtime`, `x-file-ct`, `x-path-generation`, `x-sync-content-version`.
4. **Conflict & stale state handling (`0x142618def`, `0x14261a8d7..0x14261a999`):**
   - `"nochange"` / `"Server file no change"` -> treat as no-op/skip.
   - `"apply_conflict"` / `"conflict"` / `"UploadConflictStaleRenamedPath"`: if a stale rename/conflict occurs (`"stale upload after rename, retry once after 1s"`), retries once after `1s`; on real dual-side modification conflict (`"origin file rename to: ..."`), renames conflicted copy (exact conflict filename suffix pattern in `uploader.rs`: **`unknown`**).
   - Server errors: `UNAUTHORIZED` (`401` -> trigger `user.tokenLogin` / mark account error), `"Disk quota exceeded"`, `"No space left on device"`, `"File has exists"`, `502`.

### 6.3 Downloader Flow (`downloader.rs`, `0x1406b3c50..0x1406bc23b`)

1. When local base file exists and delta sync applies: client computes local `fast_rsync::Signature` (`block_size` 1 KiB / 1 MiB, `crypto_hash_size = 16`) and sends `POST /sync/gendiff` (with `range: bytes={}-`, `x-diffmd5`).
   - If `x-result == "nodiff"`: remote matches local; update metadata (`x-version`, `x-fmtime`, `x-fctime`) without rewriting data.
   - If `GET /sync/upload` is used (new file, full download, or hydration): downloads full/ranged bytes (`x-filesize`, `x-content-offset`, `x-content-len`, `x-origin-len`, `x-result == "succ down"`).
   - On diff response: applies delta via `fast_rsync::apply` (`0x1406b86e7..0x1406bb49e`) into target/staging file.
   - Handles HTTP `502` on `gendiff` (`"ed return 502"` at `0x142619edb`), `401` (`"process resp: 401"`), and `"server incomplete body"`.

### 6.4 Deleter, Rename, Travel & File-Notify (`fnotify`)

- **Deleter:** `DELETE /sync/delete` with `x-filesize` and optional `x-base-version`; handles `"remote file already absent"` (`0x1425fa021`) gracefully and `"Root no perm"` / `"No perm"`. In non-bisync modes (`uploadonly` / `downloadonly`), remote/local delete propagation is suppressed per direction rules (`0x1425f9ea9`).
- **Rename (`POST /sync/rename`):** Passes `x-src`, `x-dst`, optional `x-base-version`; handles conflict / `RenameFailed` (`0x1425ed0f6`).
- **Travel (`POST /sync/travel`):** Walks NAS tree with `x-travel-type` (`"normal"` vs `"shallow"`) and `x-check-acl` (`"true"` vs `"false"`). All 3 `travel` call sites (`0x1403fc1e1`, `0x140ed1143`, `0x140f599fc`) serialize a `FilterRule` body via `0x141737270` (`r8b == 0` -> Protobuf `0x1417709c0` tags `1..5`; `r8b != 0` -> JSON `{only_dir, ignore_dotfiles, ignore_extensions, size_lower_bound, size_upper_bound}`; exact runtime value of `r8b` passed from outer caller is **`unknown`**) and decode `TravelDirAttr` -> `TravelNode` (`TravelFileAttr` / `TravelDirAttr`). Note `GET /sync/gendir` (`0x140381e9c`) creates remote directories (`"Create nas dir failed: "`), checks HTTP `2xx` status only, and ignores any response body.
- **`fnotify`:** Receives `MsgNasEvent { ops_hash, events: [PbFileEvent] }` (`create` / `modify` / `remove` / `rename`) over `/sync/event/register` (AEAD-protected), feeds changes into the local sync task actor alongside `base_versions.sqlite` & RocksDB `file_index_task_<id>`.
