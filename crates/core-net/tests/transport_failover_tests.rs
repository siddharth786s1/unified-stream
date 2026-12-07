use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use core_crypto::DeviceIdentity;
use core_net::{
    ConnectOptions, HostLanListener, HostSignalRunner, LanAdvertiser, LanDiscovery, PeerConnection,
    TransportMode,
};
use core_protocol::{ChannelId, PeerId};
use signal_relay::SignalRelayServer;

fn temp_db_path(name: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("core_net_test_{name}_{nanos}"));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir.join("registry.sqlite")
}

#[tokio::test]
async fn udp_blocked_fails_over_to_relay_tls_within_3s() {
    let db_path = temp_db_path("relay_failover");
    let server = SignalRelayServer::start(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        None,
        &db_path,
    )
    .await
    .expect("start signal-relay");

    let signal_url = format!("ws://{}/ws", server.ws_addr());
    let host_identity = DeviceIdentity::generate();
    let client_identity = DeviceIdentity::generate();
    let host_peer_id = PeerId::default_literal(); // "0021"

    let mut host_runner = HostSignalRunner::connect(
        &signal_url,
        &[0u8; 32],
        host_peer_id.clone(),
        host_identity.clone(),
        "local".to_owned(),
    )
    .await
    .expect("host register on signal-relay");

    let host_opts = ConnectOptions {
        disable_udp: false,
        stun_addr: Some(server.stun_addr()),
        udp_punch_timeout: Duration::from_millis(500),
        ..Default::default()
    };
    let host_task =
        tokio::spawn(async move { host_runner.accept_next_with_options(host_opts).await });

    let client_opts = ConnectOptions {
        disable_udp: true,
        stun_addr: Some(server.stun_addr()),
        udp_punch_timeout: Duration::from_millis(500),
        ..Default::default()
    };

    let start = Instant::now();
    let mut client_conn = PeerConnection::connect_via_signal_with_options(
        &signal_url,
        &[0u8; 32],
        &host_peer_id,
        &client_identity,
        client_opts,
    )
    .await
    .expect("client connect via relay failover");
    let elapsed = start.elapsed();

    let mut host_conn = host_task
        .await
        .expect("host task join")
        .expect("host accept via relay failover");

    assert!(
        elapsed < Duration::from_secs(3),
        "relay failover took {elapsed:?}, expected < 3s"
    );
    assert_eq!(client_conn.mode(), TransportMode::RelayTls);
    assert_eq!(host_conn.mode(), TransportMode::RelayTls);
    assert_eq!(client_conn.remote_pubkey(), host_identity.pubkey_bytes());
    assert_eq!(host_conn.remote_pubkey(), client_identity.pubkey_bytes());

    // Client -> Host Input
    let input_msg = b"mouse-move:120,340";
    client_conn
        .send_channel(ChannelId::Input, input_msg)
        .await
        .expect("send input");
    let (ch, rx_input) = tokio::time::timeout(Duration::from_secs(2), host_conn.recv_channel())
        .await
        .expect("recv input timeout")
        .expect("recv input");
    assert_eq!(ch, ChannelId::Input);
    assert_eq!(rx_input, input_msg);

    // Host -> Client Video
    let video_frame = vec![0xABu8; 16 * 1024];
    host_conn
        .send_channel(ChannelId::Video, &video_frame)
        .await
        .expect("send video");
    let (ch, rx_video) = tokio::time::timeout(Duration::from_secs(2), client_conn.recv_channel())
        .await
        .expect("recv video timeout")
        .expect("recv video");
    assert_eq!(ch, ChannelId::Video);
    assert_eq!(rx_video, video_frame);

    drop(client_conn);
    drop(host_conn);
    server.shutdown().await;
}

#[tokio::test]
async fn p2p_udp_loopback_via_stun_exchanges_video_fec_and_input_arq() {
    let db_path = temp_db_path("p2p_udp");
    let server = SignalRelayServer::start(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        None,
        &db_path,
    )
    .await
    .expect("start signal-relay");

    let signal_url = format!("ws://{}/ws", server.ws_addr());
    let host_identity = DeviceIdentity::generate();
    let client_identity = DeviceIdentity::generate();
    let host_peer_id = PeerId::default_literal();

    let mut host_runner = HostSignalRunner::connect(
        &signal_url,
        &[0u8; 32],
        host_peer_id.clone(),
        host_identity.clone(),
        "local".to_owned(),
    )
    .await
    .expect("host register");

    let opts = ConnectOptions {
        disable_udp: false,
        stun_addr: Some(server.stun_addr()),
        udp_punch_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let host_opts = opts.clone();
    let host_task =
        tokio::spawn(async move { host_runner.accept_next_with_options(host_opts).await });

    let mut client_conn = PeerConnection::connect_via_signal_with_options(
        &signal_url,
        &[0u8; 32],
        &host_peer_id,
        &client_identity,
        opts,
    )
    .await
    .expect("client connect p2p");

    let mut host_conn = host_task
        .await
        .expect("host task join")
        .expect("host accept p2p");

    assert_eq!(client_conn.mode(), TransportMode::P2pUdp);
    assert_eq!(host_conn.mode(), TransportMode::P2pUdp);

    // 64 KiB video frame through FEC over P2pUdp
    let video_frame: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
    host_conn
        .send_channel(ChannelId::Video, &video_frame)
        .await
        .expect("send 64KiB video");
    let (ch, rx_video) = tokio::time::timeout(Duration::from_secs(3), client_conn.recv_channel())
        .await
        .expect("recv video timeout")
        .expect("recv video");
    assert_eq!(ch, ChannelId::Video);
    assert_eq!(rx_video, video_frame);

    // Input over Selective-ARQ
    let input_msg = b"key-down:Return";
    client_conn
        .send_channel(ChannelId::Input, input_msg)
        .await
        .expect("send input");
    let (ch, rx_input) = tokio::time::timeout(Duration::from_secs(2), host_conn.recv_channel())
        .await
        .expect("recv input timeout")
        .expect("recv input");
    assert_eq!(ch, ChannelId::Input);
    assert_eq!(rx_input, input_msg);

    drop(client_conn);
    drop(host_conn);
    server.shutdown().await;
}

#[tokio::test]
async fn lan_direct_zero_server_and_mdns_smoke() {
    let host_identity = DeviceIdentity::generate();
    let client_identity = DeviceIdentity::generate();

    let listener = HostLanListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind lan listener");
    let addr = listener.local_addr().expect("lan local_addr");

    // Smoke-check mDNS advertiser & discovery lifecycle without failing on restricted multicast NICs.
    let advertiser = LanAdvertiser::advertise(&PeerId::default_literal(), addr.port())
        .expect("start mDNS advertiser");
    let discovery = LanDiscovery::new().expect("start mDNS discovery");
    let _ = discovery.discover(Duration::from_millis(100)).await;
    advertiser.shutdown();
    discovery.shutdown();

    let host_id_clone = host_identity.clone();
    let accept_task = tokio::spawn(async move { listener.accept(&host_id_clone).await });

    let client_conn = PeerConnection::connect_direct_lan(addr, &client_identity)
        .await
        .expect("connect direct lan");
    let mut host_conn = accept_task
        .await
        .expect("accept join")
        .expect("accept direct lan");

    assert_eq!(client_conn.mode(), TransportMode::LanDirect);
    assert_eq!(host_conn.mode(), TransportMode::LanDirect);
    assert_eq!(client_conn.remote_pubkey(), host_identity.pubkey_bytes());
    assert_eq!(host_conn.remote_pubkey(), client_identity.pubkey_bytes());

    client_conn
        .send_channel(ChannelId::Control, b"hello-lan")
        .await
        .expect("send control");
    let (ch, msg) = tokio::time::timeout(Duration::from_secs(2), host_conn.recv_channel())
        .await
        .expect("recv control timeout")
        .expect("recv control");
    assert_eq!(ch, ChannelId::Control);
    assert_eq!(msg, b"hello-lan");
}
