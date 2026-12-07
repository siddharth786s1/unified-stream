//! ICE/STUN candidate gathering and parallel UDP hole punching.

use std::collections::HashSet;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use stun::message::{Getter, Message as StunMessage, BINDING_REQUEST, BINDING_SUCCESS};
use stun::xoraddr::XorMappedAddress;
use tokio::net::UdpSocket;

use crate::NetError;

const PUNCH_PING_PREFIX: &[u8; 13] = b"US_PUNCH_PING";
const PUNCH_PONG_PREFIX: &[u8; 13] = b"US_PUNCH_PONG";
const PUNCH_PACKET_LEN: usize = 13 + 16;

/// Returns `true` for transient Windows/POSIX UDP socket errors that should not abort a loop.
pub(crate) fn is_transient_udp_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionAborted
            | ErrorKind::WouldBlock
            | ErrorKind::TimedOut
            | ErrorKind::Interrupted
    )
}

/// Gathers local interface and optional STUN server-reflexive UDP candidates for `socket`.
pub async fn gather_candidates(
    socket: &UdpSocket,
    stun_addr: Option<SocketAddr>,
) -> Result<Vec<String>, NetError> {
    let local_addr = socket.local_addr()?;
    let port = local_addr.port();

    let mut seen = HashSet::new();
    let mut candidates = Vec::new();

    if local_addr.ip().is_unspecified() {
        if let Some(outbound_ip) = discover_outbound_ip() {
            let addr = SocketAddr::new(outbound_ip, port);
            if seen.insert(addr) {
                candidates.push(addr.to_string());
            }
        }
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        if seen.insert(loopback) {
            candidates.push(loopback.to_string());
        }
    } else if seen.insert(local_addr) {
        candidates.push(local_addr.to_string());
    }

    if let Some(stun_server) = stun_addr {
        if let Ok(reflexive) = query_stun_reflexive(socket, stun_server).await {
            if seen.insert(reflexive) {
                candidates.push(reflexive.to_string());
            }
        }
    }

    Ok(candidates)
}

fn discover_outbound_ip() -> Option<IpAddr> {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    probe.connect("8.8.8.8:80").ok()?;
    let ip = probe.local_addr().ok()?.ip();
    if ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

/// Sends an RFC 5389 STUN Binding Request on `socket` to `stun_server` and parses `XOR-MAPPED-ADDRESS`.
pub async fn query_stun_reflexive(
    socket: &UdpSocket,
    stun_server: SocketAddr,
) -> Result<SocketAddr, NetError> {
    let mut req = StunMessage::new();
    req.build(&[Box::new(BINDING_REQUEST)])
        .map_err(|e| NetError::Signaling(format!("STUN build failed: {e}")))?;
    let tx_id = req.transaction_id;

    let mut buf = [0u8; 2048];
    for _ in 0..2 {
        socket.send_to(&req.raw, stun_server).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
                Ok(Ok((len, _from))) => {
                    let mut resp = StunMessage::new();
                    resp.raw = buf[..len].to_vec();
                    if resp.decode().is_ok()
                        && resp.typ == BINDING_SUCCESS
                        && resp.transaction_id == tx_id
                    {
                        let mut xor_addr = XorMappedAddress::default();
                        if xor_addr.get_from(&resp).is_ok() {
                            return Ok(SocketAddr::new(xor_addr.ip, xor_addr.port));
                        }
                    }
                }
                Ok(Err(err)) if is_transient_udp_error(&err) => continue,
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => break,
            }
        }
    }

    Err(NetError::Timeout("STUN Binding Request timed out".into()))
}

/// Runs parallel UDP hole-punching probes against `remote_candidates` until bidirectional
/// connectivity is confirmed or `timeout` elapses.
pub async fn punch_udp(
    socket: &UdpSocket,
    remote_candidates: &[String],
    session_token: &[u8; 16],
    timeout: Duration,
) -> Result<SocketAddr, NetError> {
    let targets: Vec<SocketAddr> = remote_candidates
        .iter()
        .filter_map(|c| c.parse::<SocketAddr>().ok())
        .collect();
    if targets.is_empty() {
        return Err(NetError::Timeout(
            "no parseable remote UDP candidates".into(),
        ));
    }

    let mut ping_pkt = [0u8; PUNCH_PACKET_LEN];
    ping_pkt[..13].copy_from_slice(PUNCH_PING_PREFIX);
    ping_pkt[13..].copy_from_slice(session_token);

    let mut pong_pkt = [0u8; PUNCH_PACKET_LEN];
    pong_pkt[..13].copy_from_slice(PUNCH_PONG_PREFIX);
    pong_pkt[13..].copy_from_slice(session_token);

    let deadline = Instant::now() + timeout;
    let mut interval = tokio::time::interval(Duration::from_millis(40));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut buf = [0u8; 256];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(NetError::Timeout("UDP hole punching timed out".into()));
        }
        let remaining = deadline - now;

        tokio::select! {
            _ = interval.tick() => {
                for &target in &targets {
                    let _ = socket.send_to(&ping_pkt, target).await;
                }
            }
            recv_res = tokio::time::timeout(remaining, socket.recv_from(&mut buf)) => {
                match recv_res {
                    Ok(Ok((len, peer_addr))) if len == PUNCH_PACKET_LEN => {
                        if &buf[13..PUNCH_PACKET_LEN] != session_token {
                            continue;
                        }
                        if &buf[..13] == PUNCH_PING_PREFIX {
                            let _ = socket.send_to(&pong_pkt, peer_addr).await;
                        } else if &buf[..13] == PUNCH_PONG_PREFIX {
                            for i in 0..3 {
                                let _ = socket.send_to(&pong_pkt, peer_addr).await;
                                if i < 2 {
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                            }
                            return Ok(peer_addr);
                        }
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(err)) if is_transient_udp_error(&err) => continue,
                    Ok(Err(err)) => return Err(err.into()),
                    Err(_) => {
                        return Err(NetError::Timeout("UDP hole punching timed out".into()));
                    }
                }
            }
        }
    }
}
