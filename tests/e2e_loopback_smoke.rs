//! End-to-end loopback smoke test:
//! `signal-relay` starts -> `host-service --console` registers `"0021"` ->
//! `client-core` resolves `"0021"` -> `X25519`/`AES-256-GCM` auth succeeds ->
//! 10 synthetic frames flow across `core-net` -> Host drops gracefully back to idle state.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use client_core::{
    ClientAuth, ClientCommand, ClientError, ClientSession, FrameDecoder, FramePresenter,
    StreamConfig,
};
use core_crypto::DeviceIdentity;
use core_media::{DecodedFrame, VideoCodec};
use core_protocol::PeerId;
use host_service::ipc_server::{send_ipc_request, IpcMessage, IpcResponse};
use rand::RngExt;
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use signal_relay::SignalRelayServer;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct SyntheticDecoder;

impl FrameDecoder for SyntheticDecoder {
    fn decode_frames(&mut self, data: &[u8]) -> Result<Vec<DecodedFrame>, ClientError> {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        Ok(vec![DecodedFrame {
            width: 64,
            height: 64,
            bgra: vec![0xAA; 64 * 64 * 4],
        }])
    }
}

struct CountingPresenter {
    frames: Arc<AtomicUsize>,
}

impl FramePresenter for CountingPresenter {
    fn present_bgra(&mut self, _width: u32, _height: u32, _bgra: &[u8]) -> Result<(), ClientError> {
        self.frames.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[allow(deprecated)]
fn generate_self_signed_tls() -> (TlsAcceptor, [u8; 32]) {
    let cert = generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .expect("generate self-signed cert");
    let cert_der: CertificateDer<'static> = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let pin: [u8; 32] = Sha256::digest(cert_der.as_ref()).into();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server tls config");

    (TlsAcceptor::from(Arc::new(server_cfg)), pin)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn ensure_bin(name: &str) -> PathBuf {
    let existing = target_bin(name);
    if existing.exists() {
        return existing;
    }

    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(env!("CARGO_MANIFEST_DIR"))
        .arg("build")
        .arg("--bin")
        .arg(name);
    if !cfg!(debug_assertions) {
        cmd.arg("--release");
    }
    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("failed to invoke cargo build --bin {name}: {e}"));
    assert!(
        status.success(),
        "cargo build --bin {name} failed with {status}"
    );

    let built = target_bin(name);
    assert!(
        built.exists(),
        "{name}.exe still not found at {} after cargo build",
        built.display()
    );
    built
}

fn target_bin(name: &str) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            let candidate = ancestor.join(format!("{name}.exe"));
            if candidate.exists() {
                return candidate;
            }
        }
    }
    let target_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target");
    for profile in ["debug", "release"] {
        let candidate = target_dir.join(profile).join(format!("{name}.exe"));
        if candidate.exists() {
            return candidate;
        }
    }
    target_dir.join("debug").join(format!("{name}.exe"))
}

#[tokio::test]
async fn e2e_loopback_smoke_signal_host_client_and_idle_cleanup() {
    let temp = tempfile::tempdir().expect("tempdir");
    let relay_db = temp.path().join("relay.db");
    let host_data_dir = temp.path().join("host-data");

    let (tls_acceptor, cert_pin) = generate_self_signed_tls();
    let ws_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let stun_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let relay = SignalRelayServer::start(ws_addr, stun_addr, Some(tls_acceptor), &relay_db)
        .await
        .expect("start signal-relay");

    let signal_url = format!("wss://127.0.0.1:{}/ws", relay.ws_addr().port());
    let pipe_token: u64 = rand::rng().random();
    let pipe_name = format!(r"\\.\pipe\UnifiedStreamSmoke-{pipe_token:016x}");
    let pin_code = "424242";

    let host_exe = ensure_bin("host-service");
    let _agent_exe = ensure_bin("host-agent");

    let child = Command::new(&host_exe)
        .arg("--console")
        .arg("--data-dir")
        .arg(&host_data_dir)
        .arg("--pipe")
        .arg(&pipe_name)
        .arg("--pin")
        .arg(pin_code)
        .arg("--signal-url")
        .arg(&signal_url)
        .arg("--pinned-key")
        .arg(hex_encode(&cert_pin))
        .arg("--peer-id")
        .arg("0021")
        .env("UNIFIED_STREAM_SYNTHETIC_VIDEO", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn host-service --console");
    let _host_guard = ChildGuard(child);

    // Wait for host-service IPC pipe to come up and report idle status.
    let mut ready = false;
    for _ in 0..50 {
        if let Ok(IpcResponse::Status { session_active, .. }) =
            send_ipc_request(&pipe_name, &IpcMessage::GetStatus).await
        {
            assert!(!session_active, "host must start idle");
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "host-service IPC pipe did not become ready in time");

    // Give HostSignalRunner a moment to complete RegisterHost("0021") -> RegisterAck.
    tokio::time::sleep(Duration::from_millis(250)).await;

    let frames_received = Arc::new(AtomicUsize::new(0));
    let presenter = CountingPresenter {
        frames: Arc::clone(&frames_received),
    };
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

    let cfg = StreamConfig {
        target_peer: PeerId::default_literal(),
        direct_addr: None,
        signal_url: signal_url.clone(),
        pinned_server_key: cert_pin,
        codec: VideoCodec::H264,
        max_bitrate_bps: 4_000_000,
        fullscreen: false,
    };
    let auth = ClientAuth {
        identity: DeviceIdentity::generate(),
        secret: pin_code.to_owned(),
        totp_code: None,
    };

    let frames_counter = Arc::clone(&frames_received);
    let disconnect_tx = cmd_tx.clone();
    let watcher = tokio::spawn(async move {
        for _ in 0..100 {
            if frames_counter.load(Ordering::SeqCst) >= 10 {
                let _ = disconnect_tx.send(ClientCommand::Disconnect);
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = disconnect_tx.send(ClientCommand::Disconnect);
    });

    let stats = ClientSession::connect_and_run_headless(
        &cfg,
        &auth,
        presenter,
        SyntheticDecoder,
        cmd_rx,
        |_| {},
    )
    .await
    .expect("client-core headless session");
    let _ = watcher.await;

    let count = frames_received.load(Ordering::SeqCst);
    assert!(
        count >= 10,
        "expected at least 10 synthetic frames across core-net, got {count} (stats={stats:?})"
    );

    // Verify host-service drops gracefully back to idle state (SessionLock released).
    let mut returned_idle = false;
    for _ in 0..40 {
        if let Ok(IpcResponse::Status { session_active, .. }) =
            send_ipc_request(&pipe_name, &IpcMessage::GetStatus).await
        {
            if !session_active {
                returned_idle = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        returned_idle,
        "host-service did not release SessionLock and return to idle"
    );

    relay.shutdown().await;
}
