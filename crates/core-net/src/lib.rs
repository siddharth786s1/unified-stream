//! LAN mDNS, ICE/STUN hole punching, Reed-Solomon FEC, ARQ, and TLS relay transport.

pub mod arq;
pub mod fec;
pub mod ice;
pub mod lan;
pub mod relay_client;
pub mod transport;

use thiserror::Error;

pub use arq::{ArqPacket, ReliableQueue, ReliableReceiver};
pub use fec::{
    FecPacketizer, FecReassembler, FecShard, ReassembledFrame, FEC_SHARD_HEADER_LEN,
    MAX_SHARD_DATA_BYTES,
};
pub use lan::{DiscoveredPeer, HostLanListener, LanAdvertiser, LanDiscovery};
pub use transport::{ConnectOptions, HostSignalRunner, PeerConnection, TransportMode};

/// Errors produced by FEC packetization/reassembly, ARQ, or transport operations.
#[derive(Debug, Error)]
pub enum NetError {
    /// Wire header or control protocol validation error.
    #[error("protocol error: {0}")]
    Protocol(#[from] core_protocol::ProtocolError),

    /// Cryptographic identity, signature, key-exchange, or cipher error.
    #[error("crypto error: {0}")]
    Crypto(#[from] core_crypto::CryptoError),

    /// Operating system socket or stream I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Caller supplied invalid Reed-Solomon shard counts or an oversized frame payload.
    #[error("invalid FEC parameters: {0}")]
    InvalidFecParameters(String),

    /// Reed-Solomon encoder or decoder failed.
    #[error("FEC codec error: {0}")]
    Fec(String),

    /// Received packet was truncated, had trailing bytes, or violated header invariants.
    #[error("malformed network packet: {0}")]
    MalformedPacket(String),

    /// Signaling WebSocket or server response error.
    #[error("signaling error: {0}")]
    Signaling(String),

    /// Target peer is not currently registered/online on the signaling server.
    #[error("peer offline: {0}")]
    PeerOffline(String),

    /// Target host is currently occupied with another active session.
    #[error("host busy: {0}")]
    HostBusy(String),

    /// TLS configuration, certificate pinning, or WebSocket upgrade error.
    #[error("TLS error: {0}")]
    Tls(String),

    /// Connection, STUN, or UDP hole-punching operation timed out.
    #[error("timeout: {0}")]
    Timeout(String),

    /// Peer identity or X25519/Ed25519 handshake failed.
    #[error("handshake failed: {0}")]
    Handshake(String),

    /// LAN mDNS advertisement or discovery error.
    #[error("mDNS error: {0}")]
    Mdns(String),

    /// Active transport connection was closed.
    #[error("transport disconnected")]
    Disconnected,
}
