//! NAS authentication, parameter encryption, request signing, and `/websocket?type=main` RPC models.
//!
//! Matches `docs/03-auth-and-sync-protocol.md` §2 (`encryption/encrypt.rs`, `connect/*`).

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use aes::Aes256;
use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Encrypt, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::ProtoError;

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// 62-character alphanumeric alphabet used to sample `KEY_STR` (`03` §2.1).
pub const KEY_ALPHABET: &[u8; 62] =
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// Maximum supported RSA modulus size in bits (`0x140fee958`, `03` §2.2).
pub const MAX_RSA_MODULUS_BITS: usize = 4096;

/// Default device name sent on `user.login` / `user.tokenLogin`.
pub const DEFAULT_DEVICE_NAME: &str = "PcSync";
/// Default device type sent on `user.login` / `user.tokenLogin`.
pub const DEFAULT_DEVICE_TYPE: &str = "PC";
/// NAS `errno` indicating password login failed (`0x20000`).
pub const ERRNO_LOGIN_FAILED: i64 = 0x2_0000;
/// NAS `errno` indicating 2FA verification code failed (`135168`).
pub const ERRNO_2FA_CODE_ERROR: i64 = 135_168;
/// NAS `errno` indicating current IP is temporarily banned (`131089`).
pub const ERRNO_IP_BANNED: i64 = 131_089;
/// Default HTTPS/WSS port for direct NAS connections.
pub const DEFAULT_NAS_HTTPS_PORT: u16 = 5667;
/// Default HTTP/WS port for non-TLS NAS connections.
pub const DEFAULT_NAS_HTTP_PORT: u16 = 5666;
/// Pre-flight probe path (`GET /fn-sync/`).
pub const FN_SYNC_PROBE_PATH: &str = "/fn-sync/";
/// Main NAS JSON-RPC WebSocket path (`/websocket?type=main`).
pub const MAIN_WEBSOCKET_PATH: &str = "/websocket?type=main";
/// Header sent on `GET /sync/comm` (`x-comm-action: Lw==`).
pub const SYNC_COMM_ACTION_HEADER: (&str, &str) = ("x-comm-action", "Lw==");

static GLOBAL_AUTH_CRYPTO: OnceLock<AuthCrypto> = OnceLock::new();
static REQID_SEQ: AtomicU16 = AtomicU16::new(1);

/// Process-wide or explicit AES-256-CBC + RSA PKCS#1 v1.5 parameter encryption state.
#[derive(Clone, Debug)]
pub struct AuthCrypto {
    key_str: String,
    iv_bytes: [u8; 16],
    iv_b64: String,
}

impl AuthCrypto {
    /// Returns the lazily initialized process-wide [`AuthCrypto`] singleton (`OnceLock`).
    pub fn global() -> &'static Self {
        GLOBAL_AUTH_CRYPTO.get_or_init(Self::new)
    }

    /// Generates a fresh 32-character alphanumeric `KEY_STR` and 16-byte random IV via `OsRng`.
    pub fn new() -> Self {
        let mut key_bytes = [0u8; 32];
        // Rejection sampling to avoid modulo bias over the 62-char alphabet (248 = 4 * 62).
        for slot in &mut key_bytes {
            loop {
                let mut byte = [0u8; 1];
                OsRng.fill_bytes(&mut byte);
                if byte[0] < 248 {
                    *slot = KEY_ALPHABET[(byte[0] % 62) as usize];
                    break;
                }
            }
        }
        let key_str = String::from_utf8(key_bytes.to_vec())
            .expect("KEY_ALPHABET contains only valid ASCII");

        let mut iv_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut iv_bytes);
        let iv_b64 = B64_STANDARD.encode(iv_bytes);

        Self {
            key_str,
            iv_bytes,
            iv_b64,
        }
    }

    /// Constructs an [`AuthCrypto`] from an explicit key string and 16-byte IV (primarily for tests).
    pub fn from_parts(key_str: impl Into<String>, iv_bytes: [u8; 16]) -> Result<Self, ProtoError> {
        let key_str = key_str.into();
        if key_str.len() < 32 {
            return Err(ProtoError::InvalidAesKeyOrIv);
        }
        let iv_b64 = B64_STANDARD.encode(iv_bytes);
        Ok(Self {
            key_str,
            iv_bytes,
            iv_b64,
        })
    }

    /// Returns the 32-byte raw ASCII AES-256 key (`get_aes_key`).
    pub fn aes_key(&self) -> &[u8; 32] {
        self.key_str.as_bytes()[..32]
            .try_into()
            .expect("key_str is at least 32 bytes")
    }

    /// Returns the 32-character `KEY_STR`.
    pub fn key_str(&self) -> &str {
        &self.key_str
    }

    /// Returns the 16-byte IV.
    pub fn iv_bytes(&self) -> &[u8; 16] {
        &self.iv_bytes
    }

    /// Returns the Standard Base64-encoded IV (`"iv"` field in encrypted requests).
    pub fn iv_b64(&self) -> &str {
        &self.iv_b64
    }

    /// Encrypts plaintext bytes using AES-256-CBC with PKCS#7 padding and returns Standard Base64.
    pub fn aes_cbc_encrypt(&self, plaintext: &[u8]) -> Result<String, ProtoError> {
        let enc = Aes256CbcEnc::new_from_slices(self.aes_key(), &self.iv_bytes)
            .map_err(|_| ProtoError::InvalidAesKeyOrIv)?;
        let ciphertext = enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext);
        Ok(B64_STANDARD.encode(ciphertext))
    }

    /// Base64-decodes ciphertext and decrypts using AES-256-CBC with PKCS#7 unpadding.
    pub fn aes_cbc_decrypt_bytes(&self, b64_ciphertext: &str) -> Result<Vec<u8>, ProtoError> {
        let raw = B64_STANDARD.decode(b64_ciphertext.trim())?;
        let dec = Aes256CbcDec::new_from_slices(self.aes_key(), &self.iv_bytes)
            .map_err(|_| ProtoError::InvalidAesKeyOrIv)?;
        dec.decrypt_padded_vec_mut::<Pkcs7>(&raw)
            .map_err(|_| ProtoError::AesDecrypt)
    }

    /// Decrypts a Base64-encoded AES-256-CBC string (e.g. `"secret"` returned by `user.login`) to UTF-8.
    pub fn aes_cbc_decrypt(&self, b64_ciphertext: &str) -> Result<String, ProtoError> {
        let plain = self.aes_cbc_decrypt_bytes(b64_ciphertext)?;
        Ok(String::from_utf8(plain)?)
    }

    /// Decrypts the `"secret"` field returned by `user.login` / `user.2fa.loginVerify` as raw
    /// bytes and returns its Standard Base64 encoding (matching fnOS `CryptoJS.AES.decrypt(...).toString(Base64)`).
    pub fn aes_cbc_decrypt_secret(&self, b64_ciphertext: &str) -> Result<String, ProtoError> {
        let plain = self.aes_cbc_decrypt_bytes(b64_ciphertext)?;
        Ok(B64_STANDARD.encode(plain))
    }

    /// Wraps `KEY_STR` bytes with the server's RSA public key (PEM) using PKCS#1 v1.5 and Base64-encodes.
    pub fn rsa_wrap_key(&self, rsa_pub_pem: &str) -> Result<String, ProtoError> {
        let pub_key = parse_rsa_public_key_pem(rsa_pub_pem)?;
        let bits = pub_key.size() * 8;
        if bits > MAX_RSA_MODULUS_BITS {
            return Err(ProtoError::RsaKeyTooLarge {
                bits,
                max_bits: MAX_RSA_MODULUS_BITS,
            });
        }
        let encrypted = pub_key.encrypt(&mut OsRng, Pkcs1v15Encrypt, self.key_str.as_bytes())?;
        Ok(B64_STANDARD.encode(encrypted))
    }

    /// Encrypts a JSON-serializable request payload into `{"req":"encrypted","iv":...,"rsa":...,"aes":...}`.
    pub fn encrypt_params<T: Serialize>(
        &self,
        rsa_pub_pem: &str,
        payload: &T,
    ) -> Result<EncryptedParamsReq, ProtoError> {
        let json_bytes = serde_json::to_vec(payload)?;
        let aes_b64 = self.aes_cbc_encrypt(&json_bytes)?;
        let rsa_b64 = self.rsa_wrap_key(rsa_pub_pem)?;
        Ok(EncryptedParamsReq {
            req: "encrypted".to_string(),
            iv: self.iv_b64.clone(),
            rsa: rsa_b64,
            aes: aes_b64,
        })
    }
}

impl Default for AuthCrypto {
    fn default() -> Self {
        Self::new()
    }
}

/// Parses an RSA public key from either X.509 SPKI (`BEGIN PUBLIC KEY`) or PKCS#1 (`BEGIN RSA PUBLIC KEY`) PEM.
pub fn parse_rsa_public_key_pem(pem: &str) -> Result<RsaPublicKey, ProtoError> {
    RsaPublicKey::from_public_key_pem(pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
        .map_err(|e| ProtoError::RsaPemParse(e.to_string()))
}

/// Signs a JSON message with `Base64(HMAC-SHA256(Base64Decode(secret_b64), message)) || message`
/// (`03` §2.2 `hmac_sign`).
pub fn hmac_sign(secret_b64: &str, message: &str) -> Result<String, ProtoError> {
    let key = B64_STANDARD.decode(secret_b64.trim())?;
    let mut mac = HmacSha256::new_from_slice(&key).map_err(|_| ProtoError::HmacKey)?;
    mac.update(message.as_bytes());
    let sig_b64 = B64_STANDARD.encode(mac.finalize().into_bytes());
    Ok(format!("{sig_b64}{message}"))
}

/// Serializes `payload` to compact JSON and signs it via [`hmac_sign`].
pub fn hmac_sign_json<T: Serialize>(secret_b64: &str, payload: &T) -> Result<String, ProtoError> {
    let json = serde_json::to_string(payload)?;
    hmac_sign(secret_b64, &json)
}

/// Verifies and extracts the JSON body from a `<hmac_b64><json>` signed payload.
///
/// The HMAC-SHA256 Base64 prefix for a 32-byte digest is always 44 characters (`ceil(32/3)*4`).
pub fn verify_hmac_signed(secret_b64: &str, signed_payload: &str) -> Result<String, ProtoError> {
    const HMAC_B64_LEN: usize = 44;
    if signed_payload.len() <= HMAC_B64_LEN {
        return Err(ProtoError::HmacVerify("signed payload too short".into()));
    }
    if !signed_payload.is_char_boundary(HMAC_B64_LEN)
        || !signed_payload.as_bytes()[..HMAC_B64_LEN].is_ascii()
    {
        return Err(ProtoError::HmacVerify(
            "invalid HMAC signature prefix".into(),
        ));
    }
    let (sig_b64, body) = signed_payload.split_at(HMAC_B64_LEN);
    let key = B64_STANDARD.decode(secret_b64.trim())?;
    let sig_bytes = B64_STANDARD.decode(sig_b64)?;
    let mut mac = HmacSha256::new_from_slice(&key).map_err(|_| ProtoError::HmacKey)?;
    mac.update(body.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| ProtoError::HmacVerify("digest mismatch".into()))?;
    Ok(body.to_string())
}

/// Generates a 28-character lowercase hex `reqid`:
/// `<epoch_seconds_8_hex><16_zero_hex><seq_4_hex>` (`03` §2.3).
pub fn gen_reqid() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let seq = REQID_SEQ.fetch_add(1, Ordering::Relaxed);
    gen_reqid_with(secs, seq)
}

/// Deterministic `reqid` formatter for testing.
pub fn gen_reqid_with(epoch_secs: u32, seq: u16) -> String {
    format!("{epoch_secs:08x}0000000000000000{seq:04x}")
}

// ---------------------------------------------------------------------------
// `/websocket?type=main` JSON-RPC Request & Response Models (03 §2.3, 01 §7.3)
// ---------------------------------------------------------------------------

/// Outer encrypted RPC envelope produced by [`AuthCrypto::encrypt_params`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedParamsReq {
    /// Always `"encrypted"`.
    pub req: String,
    /// Standard Base64-encoded 16-byte AES-CBC IV.
    pub iv: String,
    /// Standard Base64-encoded RSA PKCS#1 v1.5 ciphertext of `KEY_STR`.
    pub rsa: String,
    /// Standard Base64-encoded AES-256-CBC PKCS#7 ciphertext of inner JSON.
    pub aes: String,
}

/// `util.crypto.getRSAPub` request (`03` §2.3 Step 1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetRsaPubReq {
    /// Method `"util.crypto.getRSAPub"`.
    pub req: String,
    /// Request correlation ID.
    pub reqid: String,
}

impl GetRsaPubReq {
    /// Creates a new `util.crypto.getRSAPub` request.
    pub fn new(reqid: impl Into<String>) -> Self {
        Self {
            req: "util.crypto.getRSAPub".to_string(),
            reqid: reqid.into(),
        }
    }
}

/// `util.crypto.getRSAPub` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetRsaPubResp {
    /// PEM-encoded RSA public key.
    #[serde(rename = "pub", default)]
    pub pub_key: String,
    /// Session/key identifier passed into `user.login` / `user.tokenLogin`.
    #[serde(default)]
    pub si: String,
    /// Optional NAS error code (`0` when present and OK).
    #[serde(default)]
    pub errno: i64,
    /// Echoed request ID.
    #[serde(default)]
    pub reqid: String,
}

/// Inner `user.login` payload before [`AuthCrypto::encrypt_params`] (`03` §2.3 Step 2a).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserLoginReq {
    /// Method `"user.login"`.
    pub req: String,
    /// Request correlation ID.
    pub reqid: String,
    /// `si` returned by `util.crypto.getRSAPub`.
    pub si: String,
    /// Device name (`"PcSync"`).
    pub device_name: String,
    /// Device type (`"PC"`).
    pub device_type: String,
    /// NAS username.
    pub user: String,
    /// NAS plaintext password (encrypted inside AES-256-CBC wrapper).
    pub password: String,
    /// Keep session persistent (`true`).
    pub stay: bool,
    /// Optional device identifier (`did`) used by trusted-device 2FA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did: Option<String>,
}

impl UserLoginReq {
    /// Creates a `user.login` request using default `"PcSync"` / `"PC"` device fields.
    pub fn new(
        reqid: impl Into<String>,
        si: impl Into<String>,
        user: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            req: "user.login".to_string(),
            reqid: reqid.into(),
            si: si.into(),
            device_name: DEFAULT_DEVICE_NAME.to_string(),
            device_type: DEFAULT_DEVICE_TYPE.to_string(),
            user: user.into(),
            password: password.into(),
            stay: true,
            did: None,
        }
    }

    /// Attaches a client device identifier (`did`) for 2FA trusted-device support.
    pub fn with_did(mut self, did: impl Into<String>) -> Self {
        self.did = Some(did.into());
        self
    }
}

/// `user.login` / `user.2fa.loginVerify` response (`03` §2.3 Step 2a).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserLoginResp {
    /// Error code (`0` = success, `0x20000` = `login_failed`).
    #[serde(default)]
    pub errno: i64,
    /// AES-256-CBC encrypted HMAC signing secret (decrypt via [`AuthCrypto::aes_cbc_decrypt_secret`]).
    #[serde(default)]
    pub secret: String,
    /// Active short-lived session token.
    #[serde(default)]
    pub token: String,
    /// Long-lived token used by `user.tokenLogin`.
    #[serde(default)]
    pub long_token: String,
    /// NAS user ID (when returned).
    #[serde(default)]
    pub uid: Option<u64>,
    /// Echoed request ID.
    #[serde(default)]
    pub reqid: String,
    /// Whether TOTP 2FA secret is bound on this account.
    #[serde(default)]
    pub is_bind_twofa_secret: bool,
    /// Whether 2FA is enforced by NAS policy.
    #[serde(default)]
    pub is_twofa_enforced: bool,
    /// Whether current `did` is already trusted.
    #[serde(default)]
    pub is_trusted_device: bool,
    /// Temporary 2FA challenge access token returned when 2FA is required.
    #[serde(default)]
    pub access_token: String,
    /// Optional NAS machine ID.
    #[serde(default)]
    pub machine_id: String,
    /// Optional NAS host name.
    #[serde(default)]
    pub host_name: String,
    /// Optional recovery email hint.
    #[serde(default)]
    pub secure_email: String,
}

/// Inner `user.2fa.loginVerify` payload before [`AuthCrypto::encrypt_params`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserLogin2faVerifyReq {
    /// Method `"user.2fa.loginVerify"`.
    pub req: String,
    /// Request correlation ID.
    pub reqid: String,
    /// `si` returned by `util.crypto.getRSAPub`.
    pub si: String,
    /// 6-digit TOTP or verification code.
    pub code: String,
    /// Whether to mark this device as trusted.
    pub is_trusted_device: bool,
    /// `accessToken` returned by `user.login`.
    pub access_token: String,
    /// Keep session (`1` = true, `0` = false).
    pub stay: i32,
    /// Device name (`"PcSync"`).
    pub device_name: String,
    /// Device type (`"PC"`).
    pub device_type: String,
    /// Client device identifier.
    pub did: String,
}

impl UserLogin2faVerifyReq {
    /// Creates a `user.2fa.loginVerify` request.
    pub fn new(
        reqid: impl Into<String>,
        si: impl Into<String>,
        access_token: impl Into<String>,
        code: impl Into<String>,
        is_trusted_device: bool,
        did: impl Into<String>,
    ) -> Self {
        Self {
            req: "user.2fa.loginVerify".to_string(),
            reqid: reqid.into(),
            si: si.into(),
            code: code.into(),
            is_trusted_device,
            access_token: access_token.into(),
            stay: 1,
            device_name: DEFAULT_DEVICE_NAME.to_string(),
            device_type: DEFAULT_DEVICE_TYPE.to_string(),
            did: did.into(),
        }
    }
}

/// `user.tokenLogin` request (`03` §2.3 Step 2b, signed via [`hmac_sign_json`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserTokenLoginReq {
    /// Method `"user.tokenLogin"`.
    pub req: String,
    /// Request correlation ID.
    pub reqid: String,
    /// Session identifier `si`.
    pub si: String,
    /// Stored `long_token`.
    pub token: String,
    /// Device name (`"PcSync"`).
    pub device_name: String,
    /// Device type (`"PC"`).
    pub device_type: String,
}

impl UserTokenLoginReq {
    /// Creates a `user.tokenLogin` request using default `"PcSync"` / `"PC"` device fields.
    pub fn new(
        reqid: impl Into<String>,
        si: impl Into<String>,
        long_token: impl Into<String>,
    ) -> Self {
        Self {
            req: "user.tokenLogin".to_string(),
            reqid: reqid.into(),
            si: si.into(),
            token: long_token.into(),
            device_name: DEFAULT_DEVICE_NAME.to_string(),
            device_type: DEFAULT_DEVICE_TYPE.to_string(),
        }
    }
}

/// `user.tokenLogin` response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserTokenLoginResp {
    /// Error code (`0` = success).
    #[serde(default)]
    pub errno: i64,
    /// Refreshed short-lived session token.
    #[serde(default)]
    pub token: String,
    /// Refreshed long-lived token (if rotated).
    #[serde(default)]
    pub long_token: String,
    /// Echoed request ID.
    #[serde(default)]
    pub reqid: String,
}

/// Keepalive request `{"req":"ping"}` on `/websocket?type=main`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsPingReq {
    /// Always `"ping"`.
    pub req: String,
    /// Optional request correlation ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reqid: Option<String>,
}

impl Default for WsPingReq {
    fn default() -> Self {
        Self {
            req: "ping".to_string(),
            reqid: None,
        }
    }
}

/// Keepalive response `{"res":"pong"}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsPongResp {
    /// Expected `"pong"`.
    #[serde(default)]
    pub res: String,
}

/// Generic `{"req": "<method>", "reqid": "<reqid>"}` request for simple sysinfo/dir RPCs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimpleNasRpcReq {
    /// RPC method name.
    pub req: String,
    /// Request correlation ID.
    pub reqid: String,
}

impl SimpleNasRpcReq {
    /// Builds `appcgi.sysinfo.getHostName`.
    pub fn get_host_name(reqid: impl Into<String>) -> Self {
        Self {
            req: "appcgi.sysinfo.getHostName".to_string(),
            reqid: reqid.into(),
        }
    }

    /// Builds `appcgi.sysinfo.getMachineId`.
    pub fn get_machine_id(reqid: impl Into<String>) -> Self {
        Self {
            req: "appcgi.sysinfo.getMachineId".to_string(),
            reqid: reqid.into(),
        }
    }

    /// Builds `appcgi.sysinfo.getTrimVersion`.
    pub fn get_trim_version(reqid: impl Into<String>) -> Self {
        Self {
            req: "appcgi.sysinfo.getTrimVersion".to_string(),
            reqid: reqid.into(),
        }
    }

    /// Builds `file.lsDir`.
    pub fn file_ls_dir(reqid: impl Into<String>) -> Self {
        Self {
            req: "file.lsDir".to_string(),
            reqid: reqid.into(),
        }
    }

    /// Builds `file.team.lsDir`.
    pub fn file_team_ls_dir(reqid: impl Into<String>) -> Self {
        Self {
            req: "file.team.lsDir".to_string(),
            reqid: reqid.into(),
        }
    }
}

/// `appcgi.sysinfo.getHostName` response (`03` §2.3 Step 3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SysInfoHostNameResp {
    /// Error code.
    #[serde(default)]
    pub errno: i64,
    /// NAS host name.
    #[serde(default)]
    pub host_name: String,
    /// Authenticated user ID.
    #[serde(default)]
    pub uid: u64,
    /// fnOS / trimOS version string.
    #[serde(default)]
    pub trim_version: String,
}

/// `appcgi.sysinfo.getMachineId` response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SysInfoMachineIdResp {
    /// Error code.
    #[serde(default)]
    pub errno: i64,
    /// Unique NAS hardware/machine ID (`nas_accounts.nas_id`).
    #[serde(default)]
    pub machine_id: String,
}

/// `appcgi.sysinfo.getTrimVersion` response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SysInfoTrimVersionResp {
    /// Error code.
    #[serde(default)]
    pub errno: i64,
    /// trimOS version string (team folders require `>= "1.2.0"`).
    #[serde(default)]
    pub trim_version: String,
}

/// Aggregated NAS system metadata discovered during login/handshake.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NasInfo {
    /// Unique NAS machine identifier (`nas_id`).
    pub machine_id: String,
    /// NAS hostname (`nas_name`).
    pub host_name: String,
    /// Authenticated user ID.
    pub uid: u64,
    /// fnOS / trimOS version (`fnos_version`).
    pub trim_version: String,
    /// Optional OS edition reported by `GET /sync/comm`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_edition: Option<String>,
}

/// `stor.getUserStorage` request (`01` §7.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetUserStorageReq {
    /// Always `"stor.getUserStorage"`.
    pub req: String,
    /// Request correlation ID.
    pub reqid: String,
    /// Include storage metadata.
    pub stor_info: bool,
    /// Include free/total space info.
    pub space_info: bool,
    /// Include user quota info.
    pub quota_info: bool,
}

impl GetUserStorageReq {
    /// Creates a standard `stor.getUserStorage` request with all info flags enabled.
    pub fn new(reqid: impl Into<String>) -> Self {
        Self {
            req: "stor.getUserStorage".to_string(),
            reqid: reqid.into(),
            stor_info: true,
            space_info: true,
            quota_info: true,
        }
    }
}

/// Path-based NAS file RPC (`file.ls` or `file.mkdir`, `01` §7.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePathRpcReq {
    /// Method (`"file.ls"` or `"file.mkdir"`).
    pub req: String,
    /// Request correlation ID.
    pub reqid: String,
    /// Target remote path.
    pub path: String,
}

impl FilePathRpcReq {
    /// Builds `file.ls`.
    pub fn file_ls(reqid: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            req: "file.ls".to_string(),
            reqid: reqid.into(),
            path: path.into(),
        }
    }

    /// Builds `file.mkdir`.
    pub fn file_mkdir(reqid: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            req: "file.mkdir".to_string(),
            reqid: reqid.into(),
            path: path.into(),
        }
    }
}

/// AppCenter application entry / sync service status metadata (`appcgi` / `appcenter`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppCenterAppInfo {
    /// Application identifier (e.g. `"trim.fn-sync"` or sync server app id).
    #[serde(default)]
    pub app_id: String,
    /// Application display name.
    #[serde(default)]
    pub name: String,
    /// Installed application version string.
    #[serde(default)]
    pub version: String,
    /// Service running state (`"running"`, `"stopped"`, etc.).
    #[serde(default)]
    pub state: String,
}

/// OAuth webview `"oauth-result"` payload (`01` §3.1, §7.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OauthResultData {
    /// NAS machine ID.
    pub machine_id: String,
    /// NAS user ID.
    pub uid: u64,
    /// NAS username.
    pub user: String,
    /// Session token.
    pub token: String,
    /// Long-lived renewal token.
    pub long_token: String,
    /// Base64 HMAC signing secret.
    pub secret: String,
    /// Optional relay/session cookie.
    #[serde(default)]
    pub cookie: Option<String>,
}

/// Envelope emitted via Tauri `"oauth-result"` event (`01` §3.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OauthResultEvent {
    /// `0` = success, `1` = user cancelled, other = error.
    pub code: i32,
    /// Status or error message.
    pub msg: String,
    /// Optional credential payload on `code == 0`.
    #[serde(default)]
    pub data: Option<OauthResultData>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_hmac_signed_rejects_multibyte_chinese_payload_without_panic() {
        let secret_b64 = B64_STANDARD.encode(b"0123456789abcdef0123456789abcdef");
        // 15 Chinese chars = 45 UTF-8 bytes; byte index 44 falls inside the 15th char.
        let chinese_payload = "中文测试负载数据验证不崩溃一二三四五六七";
        assert!(chinese_payload.len() > 44);
        assert!(!chinese_payload.is_char_boundary(44));

        let err = verify_hmac_signed(&secret_b64, chinese_payload)
            .expect_err("non-ASCII prefix splitting UTF-8 boundary must return Err, not panic");
        assert!(matches!(err, ProtoError::HmacVerify(_)));
    }
}
