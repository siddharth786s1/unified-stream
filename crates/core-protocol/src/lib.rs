//! Core wire protocol, PeerId validation, and 1:1 session lock primitives.

pub mod frame;
pub mod peer_id;
pub mod session;

use thiserror::Error;

pub use frame::{
    AuthChallenge, AuthResponse, AuthResult, ChannelId, ControlEnvelope, ControlMessage,
    Disconnect, HostBusy, PeerIdConflict, PeerOffline, Ping, Pong, RegisterAck, RegisterHost,
    SessionAnswer, SessionOffer, StreamConfig, TriggerSas, WireHeader, WIRE_HEADER_LEN,
};
pub use peer_id::PeerId;
pub use session::{PermissionFlags, SessionError, SessionGuard, SessionLock};

/// Errors returned when validating peer identifiers or decoding wire frames.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    /// Peer ID did not match `"0021"` or `"0021-XXXXXX"`.
    #[error("invalid peer id '{0}': expected \"0021\" or \"0021-XXXXXX\"")]
    InvalidPeerId(String),

    /// Input buffer contained fewer than [`WIRE_HEADER_LEN`] bytes.
    #[error("truncated wire header: expected {expected} bytes, got {actual}")]
    TruncatedHeader { expected: usize, actual: usize },

    /// Channel byte did not match any [`ChannelId`] variant.
    #[error("invalid channel id: {0}")]
    InvalidChannel(u8),

    /// Prost control envelope could not be decoded or had no payload variant.
    #[error("invalid control message: {0}")]
    InvalidControlMessage(String),
}
