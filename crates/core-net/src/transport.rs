//! Multiplexed encrypted peer transport over LAN TCP, P2P UDP (with FEC + ARQ), and TLS relay.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use core_crypto::{
    verify_signature, DeviceIdentity, EphemeralSecret, SessionCipher, X25519PublicKey,
};
use core_protocol::{ChannelId, ControlMessage, PeerId, RegisterHost, SessionAnswer, SessionOffer};
use futures_util::{SinkExt, StreamExt};
use rand::RngExt;
use rustls::ClientConfig;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::arq::{ArqPacket, ReliableQueue, ReliableReceiver};
use crate::fec::{FecPacketizer, FecReassembler, FecShard};
use crate::ice::{gather_candidates, is_transient_udp_error, punch_udp};
use crate::relay_client::{
    connect_ws, recv_control, relay_url_from_signal, send_control, WsStream,
};
use crate::NetError;

const REGISTER_DOMAIN_PREFIX: &[u8] = b"unified-stream:register:v1:";
const OFFER_DOMAIN_PREFIX: &[u8] = b"unified-stream:offer:v1:";
const ANSWER_DOMAIN_PREFIX: &[u8] = b"unified-stream:answer:v1:";
const HANDSHAKE_DOMAIN_PREFIX: &[u8] = b"unified-stream:handshake:v1:";
const HANDSHAKE_MAGIC: &[u8; 4] = b"USH1";
const HANDSHAKE_LEN: usize = 4 + 32 + 32 + 16 + 64;
const UDP_HS_ACK_PREFIX: &[u8; 9] = b"US_HS_ACK";
const UDP_HS_ACK_LEN: usize = 9 + 16;

const PKT_VIDEO_FEC: u8 = 0x01;
const PKT_ARQ_DATA: u8 = 0x02;
const PKT_ARQ_ACK: u8 = 0x03;

const FEC_DATA_SHARDS: usize = 10;
const FEC_PARITY_SHARDS: usize = 2;
const FEC_MAX_INFLIGHT_FRAMES: usize = 32;
const ARQ_RTO: Duration = Duration::from_millis(25);
const ARQ_TICK: Duration = Duration::from_millis(10);

/// Active underlying transport mode for a [`PeerConnection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    /// Zero-server direct LAN TCP connection.
    LanDirect,
    /// NAT-traversed peer-to-peer UDP connection.
    P2pUdp,
    /// TLS 443 WebSocket relay failover connection.
    RelayTls,
}

/// Optional configuration for [`PeerConnection::connect_via_signal_with_options`] and
/// [`HostSignalRunner::accept_next_with_options`].
#[derive(Clone)]
pub struct ConnectOptions {
    /// When `true`, skips UDP candidate gathering and hole punching and fails over to relay.
    pub disable_udp: bool,
    /// Optional STUN server UDP address used to gather server-reflexive candidates.
    pub stun_addr: Option<SocketAddr>,
    /// Maximum duration to attempt UDP hole punching before failing over to relay.
    pub udp_punch_timeout: Duration,
    /// Optional custom `rustls` client configuration for `wss://` connections.
    pub tls_config: Option<Arc<ClientConfig>>,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            disable_udp: false,
            stun_addr: None,
            udp_punch_timeout: Duration::from_millis(2000),
            tls_config: None,
        }
    }
}

/// Authenticated, end-to-end encrypted peer connection multiplexing `Input`, `Video`, `Control`,
/// and `Clipboard` channels over LAN TCP, P2P UDP, or TLS relay.
pub struct PeerConnection {
    mode: TransportMode,
    remote_pubkey: [u8; 32],
    tx: mpsc::Sender<(ChannelId, Vec<u8>)>,
    rx: mpsc::Receiver<(ChannelId, Vec<u8>)>,
    _task: JoinHandle<()>,
}

impl PeerConnection {
    /// Connects to `target_peer` through `signal_url` using default [`ConnectOptions`].
    pub async fn connect_via_signal(
        signal_url: &str,
        pinned_server_key: &[u8; 32],
        target_peer: &PeerId,
        identity: &DeviceIdentity,
    ) -> Result<Self, NetError> {
        Self::connect_via_signal_with_options(
            signal_url,
            pinned_server_key,
            target_peer,
            identity,
            ConnectOptions::default(),
        )
        .await
    }

    /// Connects to `target_peer` through `signal_url` with custom [`ConnectOptions`].
    pub async fn connect_via_signal_with_options(
        signal_url: &str,
        pinned_server_key: &[u8; 32],
        target_peer: &PeerId,
        identity: &DeviceIdentity,
        options: ConnectOptions,
    ) -> Result<Self, NetError> {
        let mut ws = connect_ws(signal_url, pinned_server_key, options.tls_config.clone()).await?;

        let udp_socket = if options.disable_udp {
            None
        } else {
            Some(UdpSocket::bind("0.0.0.0:0").await?)
        };

        let candidates = match &udp_socket {
            Some(sock) => gather_candidates(sock, options.stun_addr).await?,
            None => Vec::new(),
        };

        let request_id: u64 = rand::rng().random();
        let client_pubkey = identity.pubkey_bytes();
        let dummy_x25519 = [0u8; 32];
        let offer_payload = offer_sign_payload(
            target_peer.as_str(),
            request_id,
            &client_pubkey,
            &dummy_x25519,
        );
        let signature = identity.sign(&offer_payload);

        let offer = SessionOffer {
            target_peer_id: target_peer.as_str().to_owned(),
            client_pubkey: client_pubkey.to_vec(),
            ephemeral_x25519_pubkey: dummy_x25519.to_vec(),
            candidates,
            signature: signature.to_vec(),
            request_id,
        };
        send_control(&mut ws, &ControlMessage::SessionOffer(offer)).await?;

        let answer = loop {
            match recv_control(&mut ws).await? {
                ControlMessage::SessionAnswer(ans) if ans.request_id == request_id => break ans,
                ControlMessage::PeerOffline(off) if off.request_id == request_id => {
                    return Err(NetError::PeerOffline(off.peer_id));
                }
                ControlMessage::HostBusy(busy) if busy.request_id == request_id => {
                    return Err(NetError::HostBusy(busy.peer_id));
                }
                ControlMessage::Disconnect(disc) => {
                    return Err(NetError::Signaling(disc.reason));
                }
                _ => continue,
            }
        };

        let host_pubkey = verify_answer_signature(&answer, &client_pubkey)?;
        let (session_token, relay_session_id) =
            derive_session_ids(request_id, &client_pubkey, &host_pubkey);

        if let Some(sock) = udp_socket {
            if !answer.candidates.is_empty() {
                if let Ok(peer_addr) = punch_udp(
                    &sock,
                    &answer.candidates,
                    &session_token,
                    options.udp_punch_timeout,
                )
                .await
                {
                    sock.connect(peer_addr).await?;
                    return Self::from_udp_initiator(sock, identity).await;
                }
            }
        }

        let relay_url = relay_url_from_signal(signal_url, &relay_session_id)?;
        let relay_ws = connect_ws(&relay_url, pinned_server_key, options.tls_config).await?;
        Self::from_ws_initiator(relay_ws, identity).await
    }

    /// Connects directly to a LAN host listening at `addr` without any signaling server.
    pub async fn connect_direct_lan(
        addr: SocketAddr,
        identity: &DeviceIdentity,
    ) -> Result<Self, NetError> {
        let mut stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);

        let local_x = EphemeralSecret::random();
        let local_x_pub = X25519PublicKey::from(&local_x).to_bytes();
        let client_nonce: [u8; 16] = rand::rng().random();
        let client_hello = encode_hello(identity, &local_x_pub, &client_nonce, None);
        write_tcp_frame(&mut stream, &client_hello).await?;

        let host_hello_bytes = read_tcp_frame(&mut stream).await?;
        let host_hello = decode_and_verify_hello(&host_hello_bytes, Some(&client_nonce))?;

        let transcript = build_transcript(
            &identity.pubkey_bytes(),
            &local_x_pub,
            &client_nonce,
            &host_hello.ed_pubkey,
            &host_hello.x_pubkey,
            &host_hello.nonce,
        );
        let cipher =
            SessionCipher::from_x25519_with_role(local_x, host_hello.x_pubkey, &transcript, true)?;

        Ok(spawn_tcp_connection(
            TransportMode::LanDirect,
            host_hello.ed_pubkey,
            stream,
            cipher,
        ))
    }

    /// Sends `payload` on `channel` (blocking/backpressured until queued for encryption & send).
    pub async fn send_channel(&self, channel: ChannelId, payload: &[u8]) -> Result<(), NetError> {
        self.tx
            .send((channel, payload.to_vec()))
            .await
            .map_err(|_| NetError::Disconnected)
    }

    /// Receives the next decrypted, reassembled/reordered `(ChannelId, payload)` from the peer.
    pub async fn recv_channel(&mut self) -> Result<(ChannelId, Vec<u8>), NetError> {
        self.rx.recv().await.ok_or(NetError::Disconnected)
    }

    /// Returns the active [`TransportMode`] (`LanDirect`, `P2pUdp`, or `RelayTls`).
    pub fn mode(&self) -> TransportMode {
        self.mode
    }

    /// Returns the authenticated 32-byte Ed25519 public key of the remote peer.
    pub fn remote_pubkey(&self) -> [u8; 32] {
        self.remote_pubkey
    }

    async fn from_udp_initiator(
        sock: UdpSocket,
        identity: &DeviceIdentity,
    ) -> Result<Self, NetError> {
        let local_x = EphemeralSecret::random();
        let local_x_pub = X25519PublicKey::from(&local_x).to_bytes();
        let client_nonce: [u8; 16] = rand::rng().random();
        let client_hello = encode_hello(identity, &local_x_pub, &client_nonce, None);

        let mut buf = [0u8; 2048];
        let mut interval = tokio::time::interval(Duration::from_millis(40));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);

        let host_hello = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(NetError::Timeout("UDP handshake timed out".into()));
            }
            tokio::select! {
                _ = interval.tick() => {
                    let _ = sock.send(&client_hello).await;
                }
                recv_res = tokio::time::timeout(remaining, sock.recv(&mut buf)) => {
                    match recv_res {
                        Ok(Ok(len)) if len == HANDSHAKE_LEN && &buf[..4] == HANDSHAKE_MAGIC => {
                            if let Ok(hello) = decode_and_verify_hello(&buf[..len], Some(&client_nonce)) {
                                break hello;
                            }
                        }
                        Ok(Ok(_)) => continue,
                        Ok(Err(err)) if is_transient_udp_error(&err) => continue,
                        Ok(Err(err)) => return Err(err.into()),
                        Err(_) => return Err(NetError::Timeout("UDP handshake timed out".into())),
                    }
                }
            }
        };

        let mut ack = [0u8; UDP_HS_ACK_LEN];
        ack[..9].copy_from_slice(UDP_HS_ACK_PREFIX);
        ack[9..].copy_from_slice(&host_hello.nonce);
        for _ in 0..3 {
            let _ = sock.send(&ack).await;
        }

        let transcript = build_transcript(
            &identity.pubkey_bytes(),
            &local_x_pub,
            &client_nonce,
            &host_hello.ed_pubkey,
            &host_hello.x_pubkey,
            &host_hello.nonce,
        );
        let cipher =
            SessionCipher::from_x25519_with_role(local_x, host_hello.x_pubkey, &transcript, true)?;

        Ok(spawn_udp_connection(
            host_hello.ed_pubkey,
            sock,
            cipher,
            VecDeque::new(),
        ))
    }

    async fn from_udp_responder(
        sock: UdpSocket,
        identity: &DeviceIdentity,
    ) -> Result<Self, NetError> {
        let mut buf = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);

        let client_hello = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(NetError::Timeout("UDP handshake timed out".into()));
            }
            match tokio::time::timeout(remaining, sock.recv(&mut buf)).await {
                Ok(Ok(len)) if len == HANDSHAKE_LEN && &buf[..4] == HANDSHAKE_MAGIC => {
                    if let Ok(hello) = decode_and_verify_hello(&buf[..len], None) {
                        break hello;
                    }
                }
                Ok(Ok(_)) => continue,
                Ok(Err(err)) if is_transient_udp_error(&err) => continue,
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => return Err(NetError::Timeout("UDP handshake timed out".into())),
            }
        };

        let local_x = EphemeralSecret::random();
        let local_x_pub = X25519PublicKey::from(&local_x).to_bytes();
        let host_nonce: [u8; 16] = rand::rng().random();
        let host_hello = encode_hello(
            identity,
            &local_x_pub,
            &host_nonce,
            Some(&client_hello.nonce),
        );
        let _ = sock.send(&host_hello).await;

        let mut initial_rx = VecDeque::new();
        let ack_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut resend_tick = tokio::time::interval(Duration::from_millis(40));
        loop {
            let remaining = ack_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(NetError::Timeout("UDP handshake ack timed out".into()));
            }
            tokio::select! {
                _ = resend_tick.tick() => {
                    let _ = sock.send(&host_hello).await;
                }
                recv_res = tokio::time::timeout(remaining, sock.recv(&mut buf)) => {
                    match recv_res {
                        Ok(Ok(len)) if len == UDP_HS_ACK_LEN && &buf[..9] == UDP_HS_ACK_PREFIX => {
                            if buf[9..UDP_HS_ACK_LEN] == host_nonce {
                                break;
                            }
                        }
                        Ok(Ok(len)) if len == HANDSHAKE_LEN && &buf[..4] == HANDSHAKE_MAGIC => {
                            let _ = sock.send(&host_hello).await;
                        }
                        Ok(Ok(len)) if len > 2 && matches!(buf[0], PKT_VIDEO_FEC | PKT_ARQ_DATA | PKT_ARQ_ACK) => {
                            initial_rx.push_back(buf[..len].to_vec());
                            break;
                        }
                        Ok(Ok(_)) => continue,
                        Ok(Err(err)) if is_transient_udp_error(&err) => continue,
                        Ok(Err(err)) => return Err(err.into()),
                        Err(_) => return Err(NetError::Timeout("UDP handshake ack timed out".into())),
                    }
                }
            }
        }

        let transcript = build_transcript(
            &client_hello.ed_pubkey,
            &client_hello.x_pubkey,
            &client_hello.nonce,
            &identity.pubkey_bytes(),
            &local_x_pub,
            &host_nonce,
        );
        let cipher = SessionCipher::from_x25519_with_role(
            local_x,
            client_hello.x_pubkey,
            &transcript,
            false,
        )?;

        Ok(spawn_udp_connection(
            client_hello.ed_pubkey,
            sock,
            cipher,
            initial_rx,
        ))
    }

    async fn from_ws_initiator(
        mut ws: WsStream,
        identity: &DeviceIdentity,
    ) -> Result<Self, NetError> {
        let local_x = EphemeralSecret::random();
        let local_x_pub = X25519PublicKey::from(&local_x).to_bytes();
        let client_nonce: [u8; 16] = rand::rng().random();
        let client_hello = encode_hello(identity, &local_x_pub, &client_nonce, None);
        ws.send(WsMessage::Binary(client_hello.into()))
            .await
            .map_err(|e| NetError::Signaling(format!("relay send failed: {e}")))?;

        let host_hello_bytes = read_ws_binary(&mut ws).await?;
        let host_hello = decode_and_verify_hello(&host_hello_bytes, Some(&client_nonce))?;

        let transcript = build_transcript(
            &identity.pubkey_bytes(),
            &local_x_pub,
            &client_nonce,
            &host_hello.ed_pubkey,
            &host_hello.x_pubkey,
            &host_hello.nonce,
        );
        let cipher =
            SessionCipher::from_x25519_with_role(local_x, host_hello.x_pubkey, &transcript, true)?;

        Ok(spawn_ws_connection(host_hello.ed_pubkey, ws, cipher))
    }

    async fn from_ws_responder(
        mut ws: WsStream,
        identity: &DeviceIdentity,
    ) -> Result<Self, NetError> {
        let client_hello_bytes = read_ws_binary(&mut ws).await?;
        let client_hello = decode_and_verify_hello(&client_hello_bytes, None)?;

        let local_x = EphemeralSecret::random();
        let local_x_pub = X25519PublicKey::from(&local_x).to_bytes();
        let host_nonce: [u8; 16] = rand::rng().random();
        let host_hello = encode_hello(
            identity,
            &local_x_pub,
            &host_nonce,
            Some(&client_hello.nonce),
        );
        ws.send(WsMessage::Binary(host_hello.into()))
            .await
            .map_err(|e| NetError::Signaling(format!("relay send failed: {e}")))?;

        let transcript = build_transcript(
            &client_hello.ed_pubkey,
            &client_hello.x_pubkey,
            &client_hello.nonce,
            &identity.pubkey_bytes(),
            &local_x_pub,
            &host_nonce,
        );
        let cipher = SessionCipher::from_x25519_with_role(
            local_x,
            client_hello.x_pubkey,
            &transcript,
            false,
        )?;

        Ok(spawn_ws_connection(client_hello.ed_pubkey, ws, cipher))
    }
}

pub(crate) async fn accept_lan_stream(
    mut stream: TcpStream,
    identity: &DeviceIdentity,
) -> Result<PeerConnection, NetError> {
    let client_hello_bytes = read_tcp_frame(&mut stream).await?;
    let client_hello = decode_and_verify_hello(&client_hello_bytes, None)?;

    let local_x = EphemeralSecret::random();
    let local_x_pub = X25519PublicKey::from(&local_x).to_bytes();
    let host_nonce: [u8; 16] = rand::rng().random();
    let host_hello = encode_hello(
        identity,
        &local_x_pub,
        &host_nonce,
        Some(&client_hello.nonce),
    );
    write_tcp_frame(&mut stream, &host_hello).await?;

    let transcript = build_transcript(
        &client_hello.ed_pubkey,
        &client_hello.x_pubkey,
        &client_hello.nonce,
        &identity.pubkey_bytes(),
        &local_x_pub,
        &host_nonce,
    );
    let cipher =
        SessionCipher::from_x25519_with_role(local_x, client_hello.x_pubkey, &transcript, false)?;

    Ok(spawn_tcp_connection(
        TransportMode::LanDirect,
        client_hello.ed_pubkey,
        stream,
        cipher,
    ))
}

/// Host-side signaling session runner registered on `signal-relay`.
pub struct HostSignalRunner {
    signal_url: String,
    pinned_server_key: [u8; 32],
    peer_id: PeerId,
    identity: DeviceIdentity,
    ws: WsStream,
}

impl HostSignalRunner {
    /// Connects to `signal_url`, registers `peer_id` with an Ed25519 signature, and awaits `RegisterAck`.
    pub async fn connect(
        signal_url: &str,
        pinned_server_key: &[u8; 32],
        peer_id: PeerId,
        identity: DeviceIdentity,
        relay_region: String,
    ) -> Result<Self, NetError> {
        let mut ws = connect_ws(signal_url, pinned_server_key, None).await?;
        let pubkey = identity.pubkey_bytes();
        let reg_payload = registration_payload(&peer_id, &pubkey);
        let signature = identity.sign(&reg_payload);

        let reg = RegisterHost {
            peer_id: peer_id.as_str().to_owned(),
            pubkey: pubkey.to_vec(),
            signature: signature.to_vec(),
            relay_region,
        };
        send_control(&mut ws, &ControlMessage::RegisterHost(reg)).await?;

        match recv_control(&mut ws).await? {
            ControlMessage::RegisterAck(ack) => {
                let confirmed = PeerId::parse(&ack.peer_id)?;
                Ok(Self {
                    signal_url: signal_url.to_owned(),
                    pinned_server_key: *pinned_server_key,
                    peer_id: confirmed,
                    identity,
                    ws,
                })
            }
            ControlMessage::PeerIdConflict(conflict) => Err(NetError::Signaling(format!(
                "peer_id conflict for '{}', suggested '{}'",
                conflict.requested_peer_id, conflict.suggested_peer_id
            ))),
            ControlMessage::Disconnect(disc) => Err(NetError::Signaling(disc.reason)),
            other => Err(NetError::Signaling(format!(
                "unexpected register reply: {other:?}"
            ))),
        }
    }

    /// Returns the registered [`PeerId`].
    pub fn peer_id(&self) -> &PeerId {
        &self.peer_id
    }

    /// Waits for the next incoming `SessionOffer` and accepts it using default [`ConnectOptions`].
    pub async fn accept_next(&mut self) -> Result<PeerConnection, NetError> {
        self.accept_next_with_options(ConnectOptions::default())
            .await
    }

    /// Waits for the next incoming `SessionOffer` and accepts it with custom [`ConnectOptions`].
    pub async fn accept_next_with_options(
        &mut self,
        options: ConnectOptions,
    ) -> Result<PeerConnection, NetError> {
        let offer = loop {
            match recv_control(&mut self.ws).await? {
                ControlMessage::SessionOffer(offer) => break offer,
                ControlMessage::Pong(_) => continue,
                ControlMessage::Disconnect(disc) => return Err(NetError::Signaling(disc.reason)),
                _ => continue,
            }
        };

        let client_pubkey = verify_offer_signature(&offer)?;

        let udp_socket = if options.disable_udp {
            None
        } else {
            Some(UdpSocket::bind("0.0.0.0:0").await?)
        };

        let candidates = match &udp_socket {
            Some(sock) => gather_candidates(sock, options.stun_addr).await?,
            None => Vec::new(),
        };

        let host_pubkey = self.identity.pubkey_bytes();
        let dummy_x25519 = [0u8; 32];
        let answer_payload = answer_sign_payload(
            self.peer_id.as_str(),
            offer.request_id,
            &host_pubkey,
            &client_pubkey,
            &dummy_x25519,
        );
        let signature = self.identity.sign(&answer_payload);

        let answer = SessionAnswer {
            host_peer_id: self.peer_id.as_str().to_owned(),
            host_pubkey: host_pubkey.to_vec(),
            ephemeral_x25519_pubkey: dummy_x25519.to_vec(),
            candidates,
            signature: signature.to_vec(),
            request_id: offer.request_id,
            client_pubkey: client_pubkey.to_vec(),
        };
        send_control(&mut self.ws, &ControlMessage::SessionAnswer(answer)).await?;

        let (session_token, relay_session_id) =
            derive_session_ids(offer.request_id, &client_pubkey, &host_pubkey);

        if let Some(sock) = udp_socket {
            if !offer.candidates.is_empty() {
                if let Ok(peer_addr) = punch_udp(
                    &sock,
                    &offer.candidates,
                    &session_token,
                    options.udp_punch_timeout,
                )
                .await
                {
                    sock.connect(peer_addr).await?;
                    return PeerConnection::from_udp_responder(sock, &self.identity).await;
                }
            }
        }

        let relay_url = relay_url_from_signal(&self.signal_url, &relay_session_id)?;
        let relay_ws = connect_ws(&relay_url, &self.pinned_server_key, options.tls_config).await?;
        PeerConnection::from_ws_responder(relay_ws, &self.identity).await
    }
}

struct VerifiedHello {
    ed_pubkey: [u8; 32],
    x_pubkey: [u8; 32],
    nonce: [u8; 16],
}

fn encode_hello(
    identity: &DeviceIdentity,
    x_pubkey: &[u8; 32],
    nonce: &[u8; 16],
    peer_nonce: Option<&[u8; 16]>,
) -> Vec<u8> {
    let ed_pubkey = identity.pubkey_bytes();
    let mut msg = Vec::with_capacity(HANDSHAKE_DOMAIN_PREFIX.len() + 32 + 32 + 16 + 16);
    msg.extend_from_slice(HANDSHAKE_DOMAIN_PREFIX);
    msg.extend_from_slice(&ed_pubkey);
    msg.extend_from_slice(x_pubkey);
    msg.extend_from_slice(nonce);
    if let Some(pn) = peer_nonce {
        msg.extend_from_slice(pn);
    }
    let sig = identity.sign(&msg);

    let mut out = Vec::with_capacity(HANDSHAKE_LEN);
    out.extend_from_slice(HANDSHAKE_MAGIC);
    out.extend_from_slice(&ed_pubkey);
    out.extend_from_slice(x_pubkey);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&sig);
    out
}

fn decode_and_verify_hello(
    bytes: &[u8],
    expected_peer_nonce: Option<&[u8; 16]>,
) -> Result<VerifiedHello, NetError> {
    if bytes.len() != HANDSHAKE_LEN || &bytes[..4] != HANDSHAKE_MAGIC {
        return Err(NetError::Handshake("invalid handshake hello frame".into()));
    }
    let ed_pubkey: [u8; 32] = bytes[4..36].try_into().unwrap();
    let x_pubkey: [u8; 32] = bytes[36..68].try_into().unwrap();
    let nonce: [u8; 16] = bytes[68..84].try_into().unwrap();
    let sig: [u8; 64] = bytes[84..148].try_into().unwrap();

    let mut msg = Vec::with_capacity(HANDSHAKE_DOMAIN_PREFIX.len() + 32 + 32 + 16 + 16);
    msg.extend_from_slice(HANDSHAKE_DOMAIN_PREFIX);
    msg.extend_from_slice(&ed_pubkey);
    msg.extend_from_slice(&x_pubkey);
    msg.extend_from_slice(&nonce);
    if let Some(pn) = expected_peer_nonce {
        msg.extend_from_slice(pn);
    }

    if !verify_signature(&ed_pubkey, &msg, &sig) {
        return Err(NetError::Handshake(
            "peer Ed25519 handshake signature verification failed".into(),
        ));
    }

    Ok(VerifiedHello {
        ed_pubkey,
        x_pubkey,
        nonce,
    })
}

fn build_transcript(
    client_ed: &[u8; 32],
    client_x: &[u8; 32],
    client_nonce: &[u8; 16],
    host_ed: &[u8; 32],
    host_x: &[u8; 32],
    host_nonce: &[u8; 16],
) -> Vec<u8> {
    let mut t = Vec::with_capacity(32 * 4 + 16 * 2);
    t.extend_from_slice(client_ed);
    t.extend_from_slice(client_x);
    t.extend_from_slice(client_nonce);
    t.extend_from_slice(host_ed);
    t.extend_from_slice(host_x);
    t.extend_from_slice(host_nonce);
    t
}

fn registration_payload(peer_id: &PeerId, pubkey: &[u8; 32]) -> Vec<u8> {
    let id_bytes = peer_id.as_str().as_bytes();
    let mut payload = Vec::with_capacity(REGISTER_DOMAIN_PREFIX.len() + id_bytes.len() + 1 + 32);
    payload.extend_from_slice(REGISTER_DOMAIN_PREFIX);
    payload.extend_from_slice(id_bytes);
    payload.push(b':');
    payload.extend_from_slice(pubkey);
    payload
}

fn offer_sign_payload(
    target_peer_id: &str,
    request_id: u64,
    client_pubkey: &[u8; 32],
    ephemeral_x25519: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(OFFER_DOMAIN_PREFIX);
    out.extend_from_slice(target_peer_id.as_bytes());
    out.extend_from_slice(&request_id.to_be_bytes());
    out.extend_from_slice(client_pubkey);
    out.extend_from_slice(ephemeral_x25519);
    out
}

fn answer_sign_payload(
    host_peer_id: &str,
    request_id: u64,
    host_pubkey: &[u8; 32],
    client_pubkey: &[u8; 32],
    ephemeral_x25519: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(ANSWER_DOMAIN_PREFIX);
    out.extend_from_slice(host_peer_id.as_bytes());
    out.extend_from_slice(&request_id.to_be_bytes());
    out.extend_from_slice(host_pubkey);
    out.extend_from_slice(client_pubkey);
    out.extend_from_slice(ephemeral_x25519);
    out
}

fn verify_offer_signature(offer: &SessionOffer) -> Result<[u8; 32], NetError> {
    let client_pubkey: [u8; 32] =
        offer.client_pubkey.as_slice().try_into().map_err(|_| {
            NetError::Handshake("invalid client pubkey length in SessionOffer".into())
        })?;
    let eph: [u8; 32] = offer
        .ephemeral_x25519_pubkey
        .as_slice()
        .try_into()
        .map_err(|_| NetError::Handshake("invalid x25519 pubkey length in SessionOffer".into()))?;
    let sig: [u8; 64] = offer
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| NetError::Handshake("invalid signature length in SessionOffer".into()))?;

    let payload = offer_sign_payload(
        &offer.target_peer_id,
        offer.request_id,
        &client_pubkey,
        &eph,
    );
    if !verify_signature(&client_pubkey, &payload, &sig) {
        return Err(NetError::Handshake(
            "SessionOffer Ed25519 signature verification failed".into(),
        ));
    }
    Ok(client_pubkey)
}

fn verify_answer_signature(
    answer: &SessionAnswer,
    expected_client_pubkey: &[u8; 32],
) -> Result<[u8; 32], NetError> {
    let host_pubkey: [u8; 32] =
        answer.host_pubkey.as_slice().try_into().map_err(|_| {
            NetError::Handshake("invalid host pubkey length in SessionAnswer".into())
        })?;
    let client_pubkey: [u8; 32] =
        answer.client_pubkey.as_slice().try_into().map_err(|_| {
            NetError::Handshake("invalid client pubkey length in SessionAnswer".into())
        })?;
    if &client_pubkey != expected_client_pubkey {
        return Err(NetError::Handshake(
            "SessionAnswer client_pubkey mismatch".into(),
        ));
    }
    let eph: [u8; 32] = answer
        .ephemeral_x25519_pubkey
        .as_slice()
        .try_into()
        .map_err(|_| NetError::Handshake("invalid x25519 pubkey length in SessionAnswer".into()))?;
    let sig: [u8; 64] = answer
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| NetError::Handshake("invalid signature length in SessionAnswer".into()))?;

    let payload = answer_sign_payload(
        &answer.host_peer_id,
        answer.request_id,
        &host_pubkey,
        &client_pubkey,
        &eph,
    );
    if !verify_signature(&host_pubkey, &payload, &sig) {
        return Err(NetError::Handshake(
            "SessionAnswer Ed25519 signature verification failed".into(),
        ));
    }
    Ok(host_pubkey)
}

fn derive_session_ids(
    request_id: u64,
    client_pubkey: &[u8; 32],
    host_pubkey: &[u8; 32],
) -> ([u8; 16], String) {
    let mut hasher = Sha256::new();
    hasher.update(b"unified-stream:session:v1:");
    hasher.update(request_id.to_be_bytes());
    hasher.update(client_pubkey);
    hasher.update(host_pubkey);
    let digest: [u8; 32] = hasher.finalize().into();

    let mut token = [0u8; 16];
    token.copy_from_slice(&digest[..16]);

    let mut session_id = String::with_capacity(32);
    for b in &digest[16..32] {
        use std::fmt::Write;
        let _ = write!(session_id, "{b:02x}");
    }
    (token, session_id)
}

async fn write_tcp_frame(stream: &mut TcpStream, data: &[u8]) -> Result<(), NetError> {
    let len = u32::try_from(data.len())
        .map_err(|_| NetError::MalformedPacket("TCP frame exceeds u32::MAX".into()))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_tcp_frame(stream: &mut TcpStream) -> Result<Vec<u8>, NetError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(NetError::MalformedPacket(format!(
            "TCP frame length {len} exceeds 16 MiB limit"
        )));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn read_ws_binary(ws: &mut WsStream) -> Result<Vec<u8>, NetError> {
    loop {
        match ws.next().await {
            Some(Ok(WsMessage::Binary(bytes))) => return Ok(bytes.to_vec()),
            Some(Ok(WsMessage::Ping(_))) | Some(Ok(WsMessage::Pong(_))) => continue,
            Some(Ok(WsMessage::Close(_))) | None => return Err(NetError::Disconnected),
            Some(Ok(_)) => continue,
            Some(Err(e)) => return Err(NetError::Signaling(format!("relay recv failed: {e}"))),
        }
    }
}

struct MuxState {
    cipher: SessionCipher,
    windowed_rx: bool,
    video_frame_id: u32,
    fec_rx: FecReassembler,
    arq_tx: [ReliableQueue; 4],
    arq_rx: [ReliableReceiver; 4],
}

impl MuxState {
    fn new(cipher: SessionCipher, windowed_rx: bool) -> Self {
        Self {
            cipher,
            windowed_rx,
            video_frame_id: 0,
            fec_rx: FecReassembler::new(FEC_MAX_INFLIGHT_FRAMES),
            arq_tx: [
                ReliableQueue::new(ARQ_RTO),
                ReliableQueue::new(ARQ_RTO),
                ReliableQueue::new(ARQ_RTO),
                ReliableQueue::new(ARQ_RTO),
            ],
            arq_rx: [
                ReliableReceiver::new(),
                ReliableReceiver::new(),
                ReliableReceiver::new(),
                ReliableReceiver::new(),
            ],
        }
    }

    fn encode_outbound(
        &mut self,
        channel: ChannelId,
        payload: Vec<u8>,
    ) -> Result<Vec<Vec<u8>>, NetError> {
        let mut packets = Vec::new();
        match channel {
            ChannelId::Video => {
                self.video_frame_id = self.video_frame_id.wrapping_add(1);
                let shards = FecPacketizer::try_split_frame(
                    self.video_frame_id,
                    false,
                    &payload,
                    FEC_DATA_SHARDS,
                    FEC_PARITY_SHARDS,
                )?;
                for shard in shards {
                    let pt = shard.try_encode()?;
                    packets.push(self.seal_packet(PKT_VIDEO_FEC, channel, &pt)?);
                }
            }
            ChannelId::Input | ChannelId::Control | ChannelId::Clipboard => {
                let idx = channel as usize;
                let seq = self.arq_tx[idx].enqueue(payload);
                if let Some(pkt) = self.arq_tx[idx].get(seq).cloned() {
                    let pt = pkt.encode();
                    packets.push(self.seal_packet(PKT_ARQ_DATA, channel, &pt)?);
                }
            }
        }
        Ok(packets)
    }

    fn poll_retransmits(&mut self) -> Result<Vec<Vec<u8>>, NetError> {
        let now = Instant::now();
        let mut out = Vec::new();
        for ch in [ChannelId::Input, ChannelId::Control, ChannelId::Clipboard] {
            let idx = ch as usize;
            let pkts = self.arq_tx[idx].poll_retransmits(now);
            for pkt in pkts {
                out.push(self.seal_packet(PKT_ARQ_DATA, ch, &pkt.encode())?);
            }
        }
        Ok(out)
    }

    fn handle_inbound(
        &mut self,
        raw: &[u8],
        app_tx: &mpsc::Sender<(ChannelId, Vec<u8>)>,
    ) -> Result<Option<Vec<u8>>, NetError> {
        if raw.len() < 2 {
            return Ok(None);
        }
        let pkt_type = raw[0];
        let Ok(channel) = ChannelId::try_from(raw[1]) else {
            return Ok(None);
        };
        let aad = &raw[..2];
        let ct = &raw[2..];
        let pt = if self.windowed_rx {
            self.cipher.decrypt_windowed(channel.as_u8(), aad, ct)
        } else {
            self.cipher.decrypt(channel.as_u8(), aad, ct)
        };
        let Ok(pt) = pt else {
            return Ok(None);
        };

        match pkt_type {
            PKT_VIDEO_FEC if channel == ChannelId::Video => {
                if let Ok(shard) = FecShard::decode(&pt) {
                    if let Some(frame) = self.fec_rx.push_shard(shard) {
                        let _ = app_tx.try_send((ChannelId::Video, frame.payload));
                    }
                }
                Ok(None)
            }
            PKT_ARQ_DATA if channel != ChannelId::Video => {
                if let Ok(pkt) = ArqPacket::decode(&pt) {
                    let idx = channel as usize;
                    let (delivered, ack_seq, sack_bitmap) = self.arq_rx[idx].on_packet(pkt);
                    for msg in delivered {
                        let _ = app_tx.try_send((channel, msg));
                    }
                    let mut ack_pt = [0u8; 12];
                    ack_pt[..4].copy_from_slice(&ack_seq.to_be_bytes());
                    ack_pt[4..12].copy_from_slice(&sack_bitmap.to_be_bytes());
                    return Ok(Some(self.seal_packet(PKT_ARQ_ACK, channel, &ack_pt)?));
                }
                Ok(None)
            }
            PKT_ARQ_ACK if channel != ChannelId::Video && pt.len() == 12 => {
                let ack_seq = u32::from_be_bytes(pt[..4].try_into().unwrap());
                let sack_bitmap = u64::from_be_bytes(pt[4..12].try_into().unwrap());
                self.arq_tx[channel as usize].on_ack(ack_seq, sack_bitmap);
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    fn seal_packet(
        &mut self,
        pkt_type: u8,
        channel: ChannelId,
        pt: &[u8],
    ) -> Result<Vec<u8>, NetError> {
        let aad = [pkt_type, channel.as_u8()];
        let sealed = self.cipher.encrypt(channel.as_u8(), &aad, pt)?;
        let mut out = Vec::with_capacity(2 + sealed.len());
        out.extend_from_slice(&aad);
        out.extend_from_slice(&sealed);
        Ok(out)
    }
}

fn spawn_udp_connection(
    remote_pubkey: [u8; 32],
    sock: UdpSocket,
    cipher: SessionCipher,
    mut initial_rx: VecDeque<Vec<u8>>,
) -> PeerConnection {
    let (out_tx, mut out_rx) = mpsc::channel::<(ChannelId, Vec<u8>)>(256);
    let (app_tx, app_rx) = mpsc::channel::<(ChannelId, Vec<u8>)>(256);

    let task = tokio::spawn(async move {
        let mut mux = MuxState::new(cipher, true);
        while let Some(pkt) = initial_rx.pop_front() {
            if let Ok(Some(ack)) = mux.handle_inbound(&pkt, &app_tx) {
                let _ = sock.send(&ack).await;
            }
        }

        let mut buf = [0u8; 2048];
        let mut tick = tokio::time::interval(ARQ_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                maybe_out = out_rx.recv() => {
                    let Some((ch, payload)) = maybe_out else { break };
                    if let Ok(pkts) = mux.encode_outbound(ch, payload) {
                        let total = pkts.len();
                        for (i, p) in pkts.into_iter().enumerate() {
                            let _ = sock.send(&p).await;
                            // Pace multi-shard FEC bursts so loopback/OS UDP receive buffers do not overflow.
                            if total > 8 && i % 8 == 7 {
                                tokio::time::sleep(Duration::from_micros(250)).await;
                            }
                        }
                    }
                }
                _ = tick.tick() => {
                    if let Ok(retransmits) = mux.poll_retransmits() {
                        for p in retransmits {
                            let _ = sock.send(&p).await;
                        }
                    }
                }
                recv_res = sock.recv(&mut buf) => {
                    match recv_res {
                        Ok(len) => {
                            if let Ok(Some(ack)) = mux.handle_inbound(&buf[..len], &app_tx) {
                                let _ = sock.send(&ack).await;
                            }
                        }
                        Err(err) if is_transient_udp_error(&err) => continue,
                        Err(_) => break,
                    }
                }
            }
        }
    });

    PeerConnection {
        mode: TransportMode::P2pUdp,
        remote_pubkey,
        tx: out_tx,
        rx: app_rx,
        _task: task,
    }
}

fn spawn_tcp_connection(
    mode: TransportMode,
    remote_pubkey: [u8; 32],
    mut stream: TcpStream,
    cipher: SessionCipher,
) -> PeerConnection {
    let (out_tx, mut out_rx) = mpsc::channel::<(ChannelId, Vec<u8>)>(256);
    let (app_tx, app_rx) = mpsc::channel::<(ChannelId, Vec<u8>)>(256);

    let task = tokio::spawn(async move {
        let mut mux = MuxState::new(cipher, false);
        let mut tick = tokio::time::interval(ARQ_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                maybe_out = out_rx.recv() => {
                    let Some((ch, payload)) = maybe_out else { break };
                    if let Ok(pkts) = mux.encode_outbound(ch, payload) {
                        for p in pkts {
                            if write_tcp_frame(&mut stream, &p).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                _ = tick.tick() => {
                    if let Ok(retransmits) = mux.poll_retransmits() {
                        for p in retransmits {
                            if write_tcp_frame(&mut stream, &p).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                frame_res = read_tcp_frame(&mut stream) => {
                    match frame_res {
                        Ok(frame) => {
                            if let Ok(Some(ack)) = mux.handle_inbound(&frame, &app_tx) {
                                if write_tcp_frame(&mut stream, &ack).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    PeerConnection {
        mode,
        remote_pubkey,
        tx: out_tx,
        rx: app_rx,
        _task: task,
    }
}

fn spawn_ws_connection(
    remote_pubkey: [u8; 32],
    mut ws: WsStream,
    cipher: SessionCipher,
) -> PeerConnection {
    let (out_tx, mut out_rx) = mpsc::channel::<(ChannelId, Vec<u8>)>(256);
    let (app_tx, app_rx) = mpsc::channel::<(ChannelId, Vec<u8>)>(256);

    let task = tokio::spawn(async move {
        let mut mux = MuxState::new(cipher, false);
        let mut tick = tokio::time::interval(ARQ_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                maybe_out = out_rx.recv() => {
                    let Some((ch, payload)) = maybe_out else { break };
                    if let Ok(pkts) = mux.encode_outbound(ch, payload) {
                        for p in pkts {
                            if ws.send(WsMessage::Binary(p.into())).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                _ = tick.tick() => {
                    if let Ok(retransmits) = mux.poll_retransmits() {
                        for p in retransmits {
                            if ws.send(WsMessage::Binary(p.into())).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                ws_res = ws.next() => {
                    match ws_res {
                        Some(Ok(WsMessage::Binary(bytes))) => {
                            if let Ok(Some(ack)) = mux.handle_inbound(&bytes, &app_tx) {
                                if ws.send(WsMessage::Binary(ack.into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Some(Ok(WsMessage::Ping(_))) | Some(Ok(WsMessage::Pong(_))) => continue,
                        Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => break,
                        Some(Ok(_)) => continue,
                    }
                }
            }
        }
    });

    PeerConnection {
        mode: TransportMode::RelayTls,
        remote_pubkey,
        tx: out_tx,
        rx: app_rx,
        _task: task,
    }
}
