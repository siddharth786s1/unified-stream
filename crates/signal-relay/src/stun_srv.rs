use std::net::SocketAddr;
use std::sync::Arc;

use stun::message::{Message, BINDING_REQUEST, BINDING_SUCCESS};
use stun::xoraddr::XorMappedAddress;
use tokio::net::UdpSocket;
use tokio::sync::watch;

/// Runs an RFC 5389 STUN Binding responder on `socket` until `shutdown` becomes `true`.
pub async fn run_stun_server(socket: Arc<UdpSocket>, mut shutdown: watch::Receiver<bool>) {
    let mut buf = [0u8; 2048];
    loop {
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            recv_res = socket.recv_from(&mut buf) => {
                match recv_res {
                    Ok((len, peer_addr)) => {
                        if let Some(response) = build_binding_response(&buf[..len], peer_addr) {
                            let _ = socket.send_to(&response, peer_addr).await;
                        }
                    }
                    Err(err) if is_transient_udp_error(&err) => continue,
                    Err(_) => break,
                }
            }
        }
    }
}

fn is_transient_udp_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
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

fn build_binding_response(packet: &[u8], peer_addr: SocketAddr) -> Option<Vec<u8>> {
    let mut req = Message::new();
    req.raw = packet.to_vec();
    if req.decode().is_err() || req.typ != BINDING_REQUEST {
        return None;
    }

    let xor_addr = XorMappedAddress {
        ip: peer_addr.ip(),
        port: peer_addr.port(),
    };

    let mut resp = Message::new();
    resp.build(&[
        Box::new(req.transaction_id),
        Box::new(BINDING_SUCCESS),
        Box::new(xor_addr),
    ])
    .ok()?;

    Some(resp.raw)
}
