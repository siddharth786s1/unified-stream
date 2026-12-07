use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use core_crypto::DeviceIdentity;
use core_protocol::{
    ControlMessage, HostBusy, PeerId, PeerIdConflict, PeerOffline, RegisterAck, RegisterHost,
    SessionAnswer, SessionOffer,
};
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use signal_relay::{registration_payload, NodeRegistry, RegistryError, SignalRelayServer};
use stun::message::{Getter, Message as StunMessage, BINDING_REQUEST, BINDING_SUCCESS};
use stun::xoraddr::XorMappedAddress;
use tokio::net::UdpSocket;
use tokio_rustls::{rustls as tokio_rustls_inner, TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::Message as WsMessage;

fn temp_db_path(name: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("signal_relay_test_{name}_{nanos}"));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir.join("registry.sqlite")
}

fn signed_register_host(identity: &DeviceIdentity, peer_id: &PeerId, region: &str) -> RegisterHost {
    let pubkey = identity.pubkey_bytes();
    let payload = registration_payload(peer_id, &pubkey);
    let sig = identity.sign(&payload);
    RegisterHost {
        peer_id: peer_id.as_str().to_owned(),
        pubkey: pubkey.to_vec(),
        signature: sig.to_vec(),
        relay_region: region.to_owned(),
    }
}

async fn recv_control_msg<S>(ws: &mut S) -> ControlMessage
where
    S: StreamExt<Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        let frame = ws
            .next()
            .await
            .expect("ws stream ended")
            .expect("ws read error");
        match frame {
            WsMessage::Binary(bytes) => {
                return ControlMessage::decode_prost(&bytes).expect("decode ControlMessage");
            }
            WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
            other => panic!("unexpected ws message: {other:?}"),
        }
    }
}

async fn send_control_msg<S>(ws: &mut S, msg: &ControlMessage)
where
    S: SinkExt<WsMessage> + Unpin,
    S::Error: std::fmt::Debug,
{
    ws.send(WsMessage::Binary(msg.encode_prost().into()))
        .await
        .expect("send ControlMessage");
}

#[test]
fn registry_enforces_0021_conflict_and_verifies_ed25519_signature() {
    let db_path = temp_db_path("registry_conflict");
    let registry = NodeRegistry::open(&db_path).expect("open registry");

    let host_a = DeviceIdentity::generate();
    let host_b = DeviceIdentity::generate();
    let default_id = PeerId::default_literal();

    // Host A claims "0021" with a valid signature -> succeeds.
    let sig_a = host_a.sign(&registration_payload(&default_id, &host_a.pubkey_bytes()));
    let registered_a = registry
        .register_signed(&default_id, host_a.pubkey_bytes(), sig_a)
        .expect("host A registers 0021");
    assert_eq!(registered_a, default_id);

    // Host B attempts to claim "0021" -> rejected with PeerIdConflict { suggested }.
    let sig_b = host_b.sign(&registration_payload(&default_id, &host_b.pubkey_bytes()));
    let err = registry
        .register_signed(&default_id, host_b.pubkey_bytes(), sig_b)
        .expect_err("host B must not hijack 0021");

    let expected_suggested = PeerId::from_pubkey(&host_b.pubkey_bytes());
    match err {
        RegistryError::PeerIdConflict { suggested } => {
            assert!(suggested.as_str().starts_with("0021-"));
            assert_eq!(suggested, expected_suggested);
        }
        other => panic!("expected PeerIdConflict, got {other:?}"),
    }

    // Host A's registration remains untouched.
    assert_eq!(
        registry.lookup_pubkey(&default_id).expect("lookup 0021"),
        Some(host_a.pubkey_bytes())
    );

    // Host B can register using its suggested fallback PeerId.
    let sig_b_fallback = host_b.sign(&registration_payload(
        &expected_suggested,
        &host_b.pubkey_bytes(),
    ));
    let registered_b = registry
        .register_signed(&expected_suggested, host_b.pubkey_bytes(), sig_b_fallback)
        .expect("host B registers fallback");
    assert_eq!(registered_b, expected_suggested);

    // Invalid Ed25519 signature is rejected cleanly.
    let host_c = DeviceIdentity::generate();
    let bad_id = PeerId::from_pubkey(&host_c.pubkey_bytes());
    let mut bad_sig = host_c.sign(&registration_payload(&bad_id, &host_c.pubkey_bytes()));
    bad_sig[0] ^= 0xff;
    let sig_err = registry
        .register_signed(&bad_id, host_c.pubkey_bytes(), bad_sig)
        .expect_err("bad signature must fail");
    assert!(matches!(sig_err, RegistryError::InvalidSignature));
}

#[tokio::test]
async fn ws_signaling_conflict_and_correlated_offer_answer_busy_offline() {
    let db_path = temp_db_path("ws_signaling");
    let server = SignalRelayServer::start(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        None,
        &db_path,
    )
    .await
    .expect("start server");

    let ws_url = format!("ws://{}/ws", server.ws_addr());

    let host_a = DeviceIdentity::generate();
    let host_b = DeviceIdentity::generate();
    let client = DeviceIdentity::generate();
    let default_id = PeerId::default_literal();

    // 1. Host A registers "0021" -> RegisterAck.
    let (mut ws_host_a, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("connect host A");
    send_control_msg(
        &mut ws_host_a,
        &ControlMessage::RegisterHost(signed_register_host(&host_a, &default_id, "us-east")),
    )
    .await;
    match recv_control_msg(&mut ws_host_a).await {
        ControlMessage::RegisterAck(RegisterAck { peer_id }) => {
            assert_eq!(peer_id, "0021");
        }
        other => panic!("expected RegisterAck, got {other:?}"),
    }

    // 2. Host B tries to register "0021" -> PeerIdConflict.
    let (mut ws_host_b, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("connect host B");
    send_control_msg(
        &mut ws_host_b,
        &ControlMessage::RegisterHost(signed_register_host(&host_b, &default_id, "eu-west")),
    )
    .await;
    match recv_control_msg(&mut ws_host_b).await {
        ControlMessage::PeerIdConflict(PeerIdConflict {
            requested_peer_id,
            suggested_peer_id,
        }) => {
            assert_eq!(requested_peer_id, "0021");
            assert_eq!(
                suggested_peer_id,
                PeerId::from_pubkey(&host_b.pubkey_bytes()).as_str()
            );
        }
        other => panic!("expected PeerIdConflict, got {other:?}"),
    }

    // 3. Client sends SessionOffer to "0021" -> Host A receives it and replies SessionAnswer.
    let (mut ws_client, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("connect client");
    let offer_1 = SessionOffer {
        target_peer_id: "0021".into(),
        client_pubkey: client.pubkey_bytes().to_vec(),
        ephemeral_x25519_pubkey: vec![7u8; 32],
        candidates: vec!["192.0.2.10:50000".into()],
        signature: vec![1u8; 64],
        request_id: 101,
    };
    send_control_msg(
        &mut ws_client,
        &ControlMessage::SessionOffer(offer_1.clone()),
    )
    .await;

    match recv_control_msg(&mut ws_host_a).await {
        ControlMessage::SessionOffer(received) => assert_eq!(received, offer_1),
        other => panic!("expected SessionOffer at host A, got {other:?}"),
    }

    let answer_1 = SessionAnswer {
        host_peer_id: "0021".into(),
        host_pubkey: host_a.pubkey_bytes().to_vec(),
        ephemeral_x25519_pubkey: vec![9u8; 32],
        candidates: vec!["198.51.100.2:60000".into()],
        signature: vec![2u8; 64],
        request_id: 101,
        client_pubkey: client.pubkey_bytes().to_vec(),
    };
    send_control_msg(
        &mut ws_host_a,
        &ControlMessage::SessionAnswer(answer_1.clone()),
    )
    .await;

    match recv_control_msg(&mut ws_client).await {
        ControlMessage::SessionAnswer(received) => assert_eq!(received, answer_1),
        other => panic!("expected SessionAnswer at client, got {other:?}"),
    }

    // 4. Client sends another SessionOffer -> Host A replies HostBusy -> routed back to client.
    let offer_2 = SessionOffer {
        request_id: 102,
        ..offer_1.clone()
    };
    send_control_msg(
        &mut ws_client,
        &ControlMessage::SessionOffer(offer_2.clone()),
    )
    .await;
    match recv_control_msg(&mut ws_host_a).await {
        ControlMessage::SessionOffer(received) => assert_eq!(received.request_id, 102),
        other => panic!("expected second SessionOffer at host A, got {other:?}"),
    }

    let busy = HostBusy {
        peer_id: "0021".into(),
        reason: "active 1:1 session".into(),
        request_id: 102,
        client_pubkey: client.pubkey_bytes().to_vec(),
    };
    send_control_msg(&mut ws_host_a, &ControlMessage::HostBusy(busy.clone())).await;
    match recv_control_msg(&mut ws_client).await {
        ControlMessage::HostBusy(received) => assert_eq!(received, busy),
        other => panic!("expected HostBusy at client, got {other:?}"),
    }

    // 5. Unregistered / wrong-host connection cannot hijack pending offer with spoofed HostBusy.
    let offer_3 = SessionOffer {
        request_id: 104,
        ..offer_1.clone()
    };
    send_control_msg(
        &mut ws_client,
        &ControlMessage::SessionOffer(offer_3.clone()),
    )
    .await;
    match recv_control_msg(&mut ws_host_a).await {
        ControlMessage::SessionOffer(received) => assert_eq!(received.request_id, 104),
        other => panic!("expected third SessionOffer at host A, got {other:?}"),
    }

    // Attacker (ws_host_b, which failed to register "0021") sends spoofed HostBusy.
    let spoofed_busy = HostBusy {
        peer_id: "0021".into(),
        reason: "spoofed hijack".into(),
        request_id: 104,
        client_pubkey: client.pubkey_bytes().to_vec(),
    };
    send_control_msg(&mut ws_host_b, &ControlMessage::HostBusy(spoofed_busy)).await;

    // Give relay a brief moment to process attacker's frame, then real host A replies SessionAnswer.
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let answer_3 = SessionAnswer {
        request_id: 104,
        ..answer_1
    };
    send_control_msg(
        &mut ws_host_a,
        &ControlMessage::SessionAnswer(answer_3.clone()),
    )
    .await;
    match recv_control_msg(&mut ws_client).await {
        ControlMessage::SessionAnswer(received) => assert_eq!(received, answer_3),
        other => panic!("expected SessionAnswer from real host A, got {other:?}"),
    }

    // 6. Client requests an offline peer -> PeerOffline.
    let offline_offer = SessionOffer {
        target_peer_id: "0021-ABCDEF".into(),
        request_id: 103,
        ..offer_1
    };
    send_control_msg(&mut ws_client, &ControlMessage::SessionOffer(offline_offer)).await;
    match recv_control_msg(&mut ws_client).await {
        ControlMessage::PeerOffline(PeerOffline {
            peer_id,
            request_id,
        }) => {
            assert_eq!(peer_id, "0021-ABCDEF");
            assert_eq!(request_id, 103);
        }
        other => panic!("expected PeerOffline, got {other:?}"),
    }

    server.shutdown().await;
}

#[tokio::test]
async fn binary_relay_forwards_opaque_bytes_verbatim() {
    let db_path = temp_db_path("binary_relay");
    let server = SignalRelayServer::start(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        None,
        &db_path,
    )
    .await
    .expect("start server");

    let relay_url = format!("ws://{}/relay/sess-token-0021", server.ws_addr());
    let (mut peer_a, _) = tokio_tungstenite::connect_async(&relay_url)
        .await
        .expect("connect relay peer A");
    let (mut peer_b, _) = tokio_tungstenite::connect_async(&relay_url)
        .await
        .expect("connect relay peer B");

    // Arbitrary opaque non-UTF-8 encrypted payload.
    let opaque_a_to_b: Vec<u8> = vec![0x00, 0xff, 0x80, 0xde, 0xad, 0xbe, 0xef, 0x13, 0x37, 0x01];
    let opaque_b_to_a: Vec<u8> = (0u8..=255).collect();

    peer_a
        .send(WsMessage::Binary(opaque_a_to_b.clone().into()))
        .await
        .expect("peer A send");
    peer_b
        .send(WsMessage::Binary(opaque_b_to_a.clone().into()))
        .await
        .expect("peer B send");

    let recv_at_b = peer_b
        .next()
        .await
        .expect("peer B stream")
        .expect("peer B frame");
    assert_eq!(recv_at_b, WsMessage::Binary(opaque_a_to_b.into()));

    let recv_at_a = peer_a
        .next()
        .await
        .expect("peer A stream")
        .expect("peer A frame");
    assert_eq!(recv_at_a, WsMessage::Binary(opaque_b_to_a.into()));

    server.shutdown().await;
}

#[tokio::test]
async fn stun_udp_responder_returns_xor_mapped_address() {
    let db_path = temp_db_path("stun_udp");
    let server = SignalRelayServer::start(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        None,
        &db_path,
    )
    .await
    .expect("start server");

    let client_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client udp");
    let local_addr: SocketAddr = client_udp.local_addr().expect("client local addr");

    let mut req = StunMessage::new();
    req.build(&[
        Box::new(stun::agent::TransactionId::default()),
        Box::new(BINDING_REQUEST),
    ])
    .expect("build stun binding request");

    client_udp
        .send_to(&req.raw, server.stun_addr())
        .await
        .expect("send stun request");

    let mut buf = [0u8; 1500];
    let (n, from) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client_udp.recv_from(&mut buf),
    )
    .await
    .expect("stun timeout")
    .expect("recv stun response");

    assert_eq!(from, server.stun_addr());

    let mut resp = StunMessage::new();
    resp.raw = buf[..n].to_vec();
    resp.decode().expect("decode stun response");
    assert_eq!(resp.typ, BINDING_SUCCESS);
    assert_eq!(resp.transaction_id, req.transaction_id);

    let mut xor_addr = XorMappedAddress::default();
    xor_addr.get_from(&resp).expect("XOR-MAPPED-ADDRESS");
    assert_eq!(SocketAddr::new(xor_addr.ip, xor_addr.port), local_addr);

    server.shutdown().await;
}

#[tokio::test]
async fn tls_wss_signaling_smoke_test() {
    #[allow(deprecated)]
    let _ = tokio_rustls_inner::crypto::ring::default_provider().install_default();

    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate self-signed cert");
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));

    let server_config = tokio_rustls_inner::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("build server TLS config");
    let tls_acceptor = TlsAcceptor::from(Arc::new(server_config));

    let db_path = temp_db_path("tls_smoke");
    let server = SignalRelayServer::start(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        Some(tls_acceptor),
        &db_path,
    )
    .await
    .expect("start TLS server");

    let mut roots = tokio_rustls_inner::RootCertStore::empty();
    roots.add(cert_der).expect("add self-signed cert");
    let client_config = tokio_rustls_inner::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));

    let tcp = tokio::net::TcpStream::connect(server.ws_addr())
        .await
        .expect("connect TCP");
    let tls_stream = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("TLS handshake");
    let (mut ws, _) = tokio_tungstenite::client_async("wss://localhost/ws", tls_stream)
        .await
        .expect("WSS handshake");

    let host = DeviceIdentity::generate();
    let default_id = PeerId::default_literal();
    send_control_msg(
        &mut ws,
        &ControlMessage::RegisterHost(signed_register_host(&host, &default_id, "tls-test")),
    )
    .await;

    match recv_control_msg(&mut ws).await {
        ControlMessage::RegisterAck(RegisterAck { peer_id }) => {
            assert_eq!(peer_id, "0021");
        }
        other => panic!("expected RegisterAck over WSS, got {other:?}"),
    }

    server.shutdown().await;
    let _ = Path::new(&db_path);
}
