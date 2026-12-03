//! Device identities, X25519/AES-256-GCM tunnel crypto, auth, and HostStore.

pub mod auth;
pub mod cipher;
pub mod identity;
pub mod store;

use thiserror::Error;

pub use auth::AuthPolicy;
pub use cipher::SessionCipher;
pub use identity::{verify_signature, DeviceIdentity};
pub use store::{
    AuditEvent, DeviceRecord, HostStore, SETTING_TOTP_SECRET_BASE32,
    SETTING_UNATTENDED_PASSWORD_HASH,
};
pub use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

/// Errors produced by cryptographic identity, session cipher, auth policy, or `HostStore` operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Filesystem I/O failure while reading or persisting key material or databases.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Persisted key material was malformed or had an unexpected byte length.
    #[error("invalid key format: {0}")]
    InvalidKeyFormat(String),

    /// X25519 key agreement failed (for example, a non-contributory or identical peer key).
    #[error("key exchange failed: {0}")]
    KeyExchange(String),

    /// AES-256-GCM encryption failed or the monotonic nonce counter reached its limit.
    #[error("encryption failed: {0}")]
    EncryptionFailed(String),

    /// AES-256-GCM decryption or tag authentication failed.
    #[error("decryption failed: {0}")]
    DecryptionFailed(String),

    /// Packet authenticated cleanly but carried a replayed or out-of-order nonce counter.
    #[error(
        "replay or out-of-order nonce on channel {channel}: expected >= {expected_min}, received {received}"
    )]
    ReplayOrOutOfOrder {
        channel: u8,
        expected_min: u64,
        received: u64,
    },

    /// Password hash or TOTP configuration was invalid.
    #[error("authentication configuration error: {0}")]
    AuthConfig(String),

    /// SQLite persistence failure inside `HostStore`.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Database stored unknown or out-of-range [`core_protocol::PermissionFlags`] bits.
    #[error("invalid permission flags bitmask in store: {0:#x}")]
    InvalidPermissionBits(u32),

    /// Protocol-level validation failure (e.g., invalid `PeerId`).
    #[error("protocol error: {0}")]
    Protocol(#[from] core_protocol::ProtocolError),
}
