use bytes::{Buf, BufMut, BytesMut};
use prost::Message as _;
use serde::{Deserialize, Serialize};

use crate::ProtocolError;

/// Fixed byte length of a compact big-endian [`WireHeader`].
pub const WIRE_HEADER_LEN: usize = 10;

/// Multiplexed transport channels (no audio channel by product scope).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ChannelId {
    /// Highest-priority input events (mouse, keyboard, gamepad).
    Input = 0,
    /// Real-time video stream frames protected by Reed-Solomon FEC.
    Video = 1,
    /// Handshake, authentication, RTT telemetry, and session control.
    Control = 2,
    /// Auxiliary clipboard text synchronization.
    Clipboard = 3,
}

impl ChannelId {
    /// Returns the wire byte representation of this channel.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for ChannelId {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Input),
            1 => Ok(Self::Video),
            2 => Ok(Self::Control),
            3 => Ok(Self::Clipboard),
            other => Err(ProtocolError::InvalidChannel(other)),
        }
    }
}

impl From<ChannelId> for u8 {
    fn from(value: ChannelId) -> Self {
        value as u8
    }
}

/// Compact 10-byte big-endian wire header prepended to multiplexed payloads.
///
/// Layout: `[channel: u8, flags: u8, seq: u32 BE, payload_len: u32 BE]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireHeader {
    pub channel: ChannelId,
    pub flags: u8,
    pub seq: u32,
    pub payload_len: u32,
}

impl WireHeader {
    /// Serialized header size in bytes (`10`).
    pub const LEN: usize = WIRE_HEADER_LEN;

    /// Flag bit indicating an IDR/keyframe or high-importance frame.
    pub const FLAG_KEYFRAME: u8 = 1 << 0;

    /// Flag bit indicating reliable/ARQ delivery semantics.
    pub const FLAG_RELIABLE: u8 = 1 << 1;

    /// Constructs a new wire header.
    pub const fn new(channel: ChannelId, flags: u8, seq: u32, payload_len: u32) -> Self {
        Self {
            channel,
            flags,
            seq,
            payload_len,
        }
    }

    /// Encodes this header in 10-byte big-endian format into `buf`.
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.reserve(Self::LEN);
        buf.put_u8(self.channel.as_u8());
        buf.put_u8(self.flags);
        buf.put_u32(self.seq);
        buf.put_u32(self.payload_len);
    }

    /// Decodes a 10-byte big-endian header from `buf`, advancing `buf` only on success.
    pub fn decode(buf: &mut &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < Self::LEN {
            return Err(ProtocolError::TruncatedHeader {
                expected: Self::LEN,
                actual: buf.len(),
            });
        }
        let channel = ChannelId::try_from(buf[0])?;
        let flags = buf[1];
        let seq = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let payload_len = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
        buf.advance(Self::LEN);
        Ok(Self {
            channel,
            flags,
            seq,
            payload_len,
        })
    }
}

/// Host registration request sent to `signal-relay` signed with the host's Ed25519 key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct RegisterHost {
    #[prost(string, tag = "1")]
    pub peer_id: String,
    #[prost(bytes = "vec", tag = "2")]
    pub pubkey: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub signature: Vec<u8>,
    #[prost(string, tag = "4")]
    pub relay_region: String,
}

/// Client session initiation offer carrying ICE/STUN candidates and ephemeral X25519 key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct SessionOffer {
    #[prost(string, tag = "1")]
    pub target_peer_id: String,
    #[prost(bytes = "vec", tag = "2")]
    pub client_pubkey: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub ephemeral_x25519_pubkey: Vec<u8>,
    #[prost(string, repeated, tag = "4")]
    pub candidates: Vec<String>,
    #[prost(bytes = "vec", tag = "5")]
    pub signature: Vec<u8>,
    #[prost(uint64, tag = "6")]
    pub request_id: u64,
}

/// Host session answer carrying ICE/STUN candidates and ephemeral X25519 key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct SessionAnswer {
    #[prost(string, tag = "1")]
    pub host_peer_id: String,
    #[prost(bytes = "vec", tag = "2")]
    pub host_pubkey: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub ephemeral_x25519_pubkey: Vec<u8>,
    #[prost(string, repeated, tag = "4")]
    pub candidates: Vec<String>,
    #[prost(bytes = "vec", tag = "5")]
    pub signature: Vec<u8>,
    #[prost(uint64, tag = "6")]
    pub request_id: u64,
    #[prost(bytes = "vec", tag = "7")]
    pub client_pubkey: Vec<u8>,
}

/// Host authentication challenge sent inside the encrypted tunnel.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct AuthChallenge {
    #[prost(bytes = "vec", tag = "1")]
    pub nonce: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub requires_pin_or_password: bool,
    #[prost(bool, tag = "3")]
    pub requires_totp: bool,
}

/// Client authentication response sent inside the encrypted tunnel.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct AuthResponse {
    #[prost(string, tag = "1")]
    pub secret: String,
    #[prost(string, optional, tag = "2")]
    pub totp_code: Option<String>,
    #[prost(bytes = "vec", tag = "3")]
    pub signature: Vec<u8>,
}

/// Host authentication decision and negotiated permission bitmask.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct AuthResult {
    #[prost(bool, tag = "1")]
    pub accepted: bool,
    #[prost(uint32, tag = "2")]
    pub granted_permissions: u32,
    #[prost(string, tag = "3")]
    pub reason: String,
}

/// Rejection notice indicating the host already holds an active 1:1 session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct HostBusy {
    #[prost(string, tag = "1")]
    pub peer_id: String,
    #[prost(string, tag = "2")]
    pub reason: String,
    #[prost(uint64, tag = "3")]
    pub request_id: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub client_pubkey: Vec<u8>,
}

/// Server acknowledgement confirming a host Peer ID registration on `signal-relay`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct RegisterAck {
    #[prost(string, tag = "1")]
    pub peer_id: String,
}

/// Rejection returned by `signal-relay` when a requested Peer ID is already bound to
/// a different Ed25519 public key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct PeerIdConflict {
    #[prost(string, tag = "1")]
    pub requested_peer_id: String,
    #[prost(string, tag = "2")]
    pub suggested_peer_id: String,
}

/// Notice returned by `signal-relay` when the target Peer ID is not currently online.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct PeerOffline {
    #[prost(string, tag = "1")]
    pub peer_id: String,
    #[prost(uint64, tag = "2")]
    pub request_id: u64,
}

/// RTT probe ping payload.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct Ping {
    #[prost(uint64, tag = "1")]
    pub timestamp_us: u64,
}

/// RTT probe pong payload.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct Pong {
    #[prost(uint64, tag = "1")]
    pub timestamp_us: u64,
}

/// Graceful disconnect notification.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct Disconnect {
    #[prost(string, tag = "1")]
    pub reason: String,
}

/// Authorized remote request to invoke Windows `SendSAS` (`Ctrl+Alt+Del`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct TriggerSas {
    #[prost(bytes = "vec", tag = "1")]
    pub requested_by_pubkey: Vec<u8>,
}

/// Client-requested video codec and bitrate cap sent after authentication succeeds.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct StreamConfig {
    #[prost(string, tag = "1")]
    pub codec: String,
    #[prost(uint32, tag = "2")]
    pub max_bitrate_bps: u32,
}

/// Envelope for Prost serialization of [`ControlMessage`] variants.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct ControlEnvelope {
    #[prost(
        oneof = "ControlMessage",
        tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15"
    )]
    pub message: Option<ControlMessage>,
}

/// Control and signaling messages exchanged on `ChannelId::Control` or `signal-relay`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, prost::Oneof)]
pub enum ControlMessage {
    #[prost(message, tag = "1")]
    RegisterHost(RegisterHost),
    #[prost(message, tag = "2")]
    SessionOffer(SessionOffer),
    #[prost(message, tag = "3")]
    SessionAnswer(SessionAnswer),
    #[prost(message, tag = "4")]
    AuthChallenge(AuthChallenge),
    #[prost(message, tag = "5")]
    AuthResponse(AuthResponse),
    #[prost(message, tag = "6")]
    AuthResult(AuthResult),
    #[prost(message, tag = "7")]
    HostBusy(HostBusy),
    #[prost(message, tag = "8")]
    Ping(Ping),
    #[prost(message, tag = "9")]
    Pong(Pong),
    #[prost(message, tag = "10")]
    Disconnect(Disconnect),
    #[prost(message, tag = "11")]
    TriggerSas(TriggerSas),
    #[prost(message, tag = "12")]
    RegisterAck(RegisterAck),
    #[prost(message, tag = "13")]
    PeerIdConflict(PeerIdConflict),
    #[prost(message, tag = "14")]
    PeerOffline(PeerOffline),
    #[prost(message, tag = "15")]
    StreamConfig(StreamConfig),
}

impl ControlMessage {
    /// Encodes this control message into a Prost byte buffer.
    pub fn encode_prost(&self) -> Vec<u8> {
        ControlEnvelope {
            message: Some(self.clone()),
        }
        .encode_to_vec()
    }

    /// Decodes a Prost-encoded control message payload.
    pub fn decode_prost(buf: &[u8]) -> Result<Self, ProtocolError> {
        let envelope = ControlEnvelope::decode(buf)
            .map_err(|err| ProtocolError::InvalidControlMessage(err.to_string()))?;
        envelope.message.ok_or_else(|| {
            ProtocolError::InvalidControlMessage("missing control message payload".into())
        })
    }
}
