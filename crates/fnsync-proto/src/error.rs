//! Error types for `fnsync-proto`.

use thiserror::Error;

/// Unified error type for `fnsync-proto` encoding, decoding, and cryptographic operations.
#[derive(Debug, Error)]
pub enum ProtoError {
    /// Base64 decoding failed.
    #[error("base64 decode failed: {0}")]
    Base64Decode(#[from] base64::DecodeError),

    /// UTF-8 conversion failed.
    #[error("invalid utf-8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),

    /// JSON serialization or deserialization failed.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Protobuf encoding failed.
    #[error("protobuf encode failed: {0}")]
    ProtoEncode(#[from] prost::EncodeError),

    /// Protobuf decoding failed.
    #[error("protobuf decode failed: {0}")]
    ProtoDecode(#[from] prost::DecodeError),

    /// AES-256-CBC key or IV length was invalid.
    #[error("invalid AES-256-CBC key/IV length")]
    InvalidAesKeyOrIv,

    /// AES-256-CBC encryption or PKCS#7 padding failed.
    #[error("AES-256-CBC encryption failed")]
    AesEncrypt,

    /// AES-256-CBC decryption or PKCS#7 unpadding failed.
    #[error("AES-256-CBC decryption or PKCS#7 unpadding failed")]
    AesDecrypt,

    /// RSA public key PEM parsing failed.
    #[error("RSA public key PEM parse failed: {0}")]
    RsaPemParse(String),

    /// RSA public key modulus exceeds the 4096-bit limit or is invalid.
    #[error("RSA modulus size {bits} bits exceeds maximum supported {max_bits} bits")]
    RsaKeyTooLarge {
        /// Key modulus size in bits.
        bits: usize,
        /// Maximum permitted modulus size in bits (4096).
        max_bits: usize,
    },

    /// RSA PKCS#1 v1.5 encryption failed.
    #[error("RSA PKCS#1 v1.5 encryption failed: {0}")]
    RsaEncrypt(#[from] rsa::Error),

    /// HMAC initialization failed.
    #[error("HMAC key error")]
    HmacKey,

    /// HMAC signature verification failed or signed payload format was invalid.
    #[error("HMAC signature verification failed: {0}")]
    HmacVerify(String),

    /// ChaCha20-Poly1305 AEAD frame was shorter than the 12-byte nonce prefix + 16-byte tag.
    #[error("AEAD frame too short: expected >= {min} bytes, got {actual} bytes")]
    AeadFrameTooShort {
        /// Minimum valid frame length (`12 + 16 = 28` bytes, or `12` nonce prefix).
        min: usize,
        /// Actual frame byte length.
        actual: usize,
    },

    /// ChaCha20-Poly1305 AEAD encryption failed.
    #[error("AEAD encryption failed")]
    AeadEncrypt,

    /// ChaCha20-Poly1305 AEAD decryption / authentication tag check failed.
    #[error("AEAD decryption failed")]
    AeadDecrypt,

    /// X25519 peer public key must be exactly 32 bytes.
    #[error("invalid X25519 public key length: expected 32 bytes, got {0}")]
    InvalidPublicKeyLength(usize),

    /// An integer or string enum value was unrecognized.
    #[error("invalid enum value for {kind}: {value}")]
    InvalidEnumValue {
        /// Enum name.
        kind: &'static str,
        /// Rejected value representation.
        value: String,
    },

    /// Filter rule validation failed.
    #[error("invalid filter rule: {0}")]
    InvalidFilterRule(String),

    /// Path validation or normalization error.
    #[error("invalid path: {0}")]
    InvalidPath(String),
}
