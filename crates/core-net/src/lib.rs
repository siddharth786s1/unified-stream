//! LAN mDNS, ICE/STUN hole punching, Reed-Solomon FEC, ARQ, and TLS relay transport.

pub mod arq;
pub mod fec;

use thiserror::Error;

pub use arq::{ArqPacket, ReliableQueue, ReliableReceiver};
pub use fec::{
    FecPacketizer, FecReassembler, FecShard, ReassembledFrame, FEC_SHARD_HEADER_LEN,
    MAX_SHARD_DATA_BYTES,
};

/// Errors produced by FEC packetization/reassembly, ARQ, or transport operations.
#[derive(Debug, Error)]
pub enum NetError {
    /// Wire header or control protocol validation error.
    #[error("protocol error: {0}")]
    Protocol(#[from] core_protocol::ProtocolError),

    /// Caller supplied invalid Reed-Solomon shard counts or an oversized frame payload.
    #[error("invalid FEC parameters: {0}")]
    InvalidFecParameters(String),

    /// Reed-Solomon encoder or decoder failed.
    #[error("FEC codec error: {0}")]
    Fec(String),

    /// Received packet was truncated, had trailing bytes, or violated header invariants.
    #[error("malformed network packet: {0}")]
    MalformedPacket(String),
}
