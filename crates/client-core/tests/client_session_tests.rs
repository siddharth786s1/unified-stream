use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use client_core::controller_poll::{GamepadPoller, GamepadSource};
use client_core::session::{
    ClientAuth, ClientCommand, ClientError, ClientSession, FrameDecoder, FramePresenter,
    HotkeyTracker, SessionStats, StreamConfig,
};
use core_crypto::{verify_signature, DeviceIdentity};
use core_input::GamepadState;
use core_media::{DecodedFrame, VideoCodec};
use core_net::{HostLanListener, TransportMode};
use core_protocol::{
    AuthChallenge, AuthResult, ChannelId, ControlMessage, HostBusy, PeerId, PermissionFlags, Pong,
};
use rand::RngExt;
use tokio::sync::mpsc;

#[derive(Clone, Default)]
struct MockGamepadSource {
    next: Arc<Mutex<Option<GamepadState>>>,
}

impl GamepadSource for MockGamepadSource {
    fn poll_slot(&mut self, _user_index: u32) -> Option<GamepadState> {
        *self.next.lock().unwrap()
    }
}

struct MockDecoder;

impl FrameDecoder for MockDecoder {
    fn decode_frames(&mut self, data: &[u8]) -> Result<Vec<DecodedFrame>, ClientError> {
        if data == b"SYNTH_FRAME" {
            Ok(vec![DecodedFrame {
                width: 2,
                height: 2,
                bgra: vec![0xAA; 2 * 2 * 4],
            }])
        } else {
            Ok(Vec::new())
        }
    }
}

#[derive(Default, Clone)]
struct RecordingPresenter {
    frames: Arc<Mutex<Vec<(u32, u32, usize)>>>,
}

impl FramePresenter for RecordingPresenter {
    fn present_bgra(&mut self, width: u32, height: u32, bgra: &[u8]) -> Result<(), ClientError> {
        self.frames
            .lock()
            .unwrap()
            .push((width, height, bgra.len()));
        Ok(())
    }
}

fn base_config(direct_addr: Option<SocketAddr>) -> StreamConfig {
    StreamConfig {
        target_peer: PeerId::parse("0021-ABC123").unwrap(),
        direct_addr,
        signal_url: "wss://signal.example.com/ws".to_owned(),
        pinned_server_key: [0x11; 32],
        codec: VideoCodec::H264,
        max_bitrate_bps: 12_000_000,
        fullscreen: true,
    }
}

#[test]
fn stream_config_validation_rejects_zero_bitrate_and_allows_mdns_or_direct() {
    let mut cfg = base_config(None);
    cfg.max_bitrate_bps = 0;
    assert!(matches!(cfg.validate(), Err(ClientError::InvalidConfig(_))));

    let mut cfg2 = base_config(None);
    cfg2.signal_url = "   ".to_owned();
    assert!(cfg2.validate().is_ok());

    let mut cfg3 = base_config(Some("127.0.0.1:9000".parse().unwrap()));
    cfg3.signal_url.clear();
    assert!(cfg3.validate().is_ok());
}

#[test]
fn hotkey_tracker_detects_ctrl_alt_shift_q_only_when_all_modifiers_held() {
    let mut tracker = HotkeyTracker::default();
    assert!(!tracker.on_key_q(true));

    tracker.set_ctrl_left(true);
    tracker.set_alt_left(true);
    assert!(!tracker.on_key_q(true));

    tracker.set_shift_left(true);
    assert!(tracker.on_key_q(true));

    // Holding both left and right Ctrl, then releasing left Ctrl, keeps combo active.
    tracker.set_ctrl_right(true);
    tracker.set_ctrl_left(false);
    assert!(tracker.on_key_q(true));

    // Releasing Q or resetting on focus loss clears the combo.
    assert!(!tracker.on_key_q(false));
    tracker.reset();
    assert!(!tracker.on_key_q(true));
}

#[test]
fn gamepad_poller_emits_deltas_only_on_state_change_and_neutral_on_disconnect() {
    let shared = Arc::new(Mutex::new(Some(GamepadState::neutral())));
    let source = MockGamepadSource {
        next: Arc::clone(&shared),
    };
    let mut poller = GamepadPoller::new(Box::new(source), 0);

    // First poll emits initial state.
    assert_eq!(poller.poll_delta(), Some(GamepadState::neutral()));
    // Identical subsequent poll emits None.
    assert_eq!(poller.poll_delta(), None);

    let active = GamepadState {
        buttons: 0x1000,
        left_trigger: 128,
        right_trigger: 0,
        thumb_lx: 12000,
        thumb_ly: -5000,
        thumb_rx: 0,
        thumb_ry: 0,
    };
    *shared.lock().unwrap() = Some(active);
    assert_eq!(poller.poll_delta(), Some(active));
    assert_eq!(poller.poll_delta(), None);

    // Disconnecting after non-neutral emits neutral once, then None.
    *shared.lock().unwrap() = None;
    assert_eq!(poller.poll_delta(), Some(GamepadState::neutral()));
    assert_eq!(poller.poll_delta(), None);
}

#[tokio::test]
async fn client_session_handshake_stats_telemetry_and_clean_disconnect() {
    let host_identity = DeviceIdentity::generate();
    let client_identity = DeviceIdentity::generate();

    let listener = HostLanListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let host_task = tokio::spawn(async move {
        let mut conn = listener.accept(&host_identity).await.unwrap();
        let nonce: [u8; 32] = rand::rng().random();
        let challenge = ControlMessage::AuthChallenge(AuthChallenge {
            nonce: nonce.to_vec(),
            requires_pin_or_password: true,
            requires_totp: false,
        });
        conn.send_channel(ChannelId::Control, &challenge.encode_prost())
            .await
            .unwrap();

        let (ch, resp_bytes) = conn.recv_channel().await.unwrap();
        assert_eq!(ch, ChannelId::Control);
        let ControlMessage::AuthResponse(resp) = ControlMessage::decode_prost(&resp_bytes).unwrap()
        else {
            panic!("expected AuthResponse");
        };
        assert_eq!(resp.secret, "987654");
        let sig: [u8; 64] = resp.signature.as_slice().try_into().unwrap();
        assert!(verify_signature(&conn.remote_pubkey(), &nonce, &sig));

        let ok_res = ControlMessage::AuthResult(AuthResult {
            accepted: true,
            granted_permissions: (PermissionFlags::VIEW_SCREEN | PermissionFlags::MOUSE_KEYBOARD)
                .bits(),
            reason: "ok".to_owned(),
        });
        conn.send_channel(ChannelId::Control, &ok_res.encode_prost())
            .await
            .unwrap();

        // Send synthetic video frames.
        for _ in 0..3 {
            conn.send_channel(ChannelId::Video, b"SYNTH_FRAME")
                .await
                .unwrap();
        }

        // Answer Ping with Pong, verify StreamConfig, and observe Disconnect.
        let mut saw_disconnect = false;
        let mut saw_stream_config = false;
        while let Ok(Ok((ch, payload))) =
            tokio::time::timeout(Duration::from_secs(3), conn.recv_channel()).await
        {
            if ch == ChannelId::Control {
                if let Ok(msg) = ControlMessage::decode_prost(&payload) {
                    match msg {
                        ControlMessage::StreamConfig(sc) => {
                            assert_eq!(sc.codec, "h264");
                            assert_eq!(sc.max_bitrate_bps, 12_000_000);
                            saw_stream_config = true;
                        }
                        ControlMessage::Ping(p) => {
                            let pong = ControlMessage::Pong(Pong {
                                timestamp_us: p.timestamp_us,
                            });
                            let _ = conn
                                .send_channel(ChannelId::Control, &pong.encode_prost())
                                .await;
                        }
                        ControlMessage::Disconnect(_) => {
                            saw_disconnect = true;
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
        assert!(
            saw_stream_config,
            "host must receive ControlMessage::StreamConfig"
        );
        assert!(
            saw_disconnect,
            "host must receive ControlMessage::Disconnect"
        );
    });

    let cfg = base_config(Some(addr));
    let auth = ClientAuth {
        identity: client_identity,
        secret: "987654".to_owned(),
        totp_code: None,
    };

    let presenter = RecordingPresenter::default();
    let presented_frames = Arc::clone(&presenter.frames);
    let stats_log: Arc<Mutex<Vec<SessionStats>>> = Arc::new(Mutex::new(Vec::new()));
    let stats_log_cb = Arc::clone(&stats_log);

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

    let session_task = tokio::spawn(async move {
        ClientSession::connect_and_run_headless(
            &cfg,
            &auth,
            presenter,
            MockDecoder,
            cmd_rx,
            move |stats| {
                stats_log_cb.lock().unwrap().push(stats);
            },
        )
        .await
    });

    // Wait until at least 3 synthetic frames are presented and stats_tick reports fps > 0.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let frames_ok = presented_frames.lock().unwrap().len() >= 3;
            let stats_ok = stats_log.lock().unwrap().iter().any(|s| s.fps > 0.0);
            if frames_ok && stats_ok {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for synthetic frames and stats tick");

    cmd_tx.send(ClientCommand::Disconnect).unwrap();

    let final_stats = session_task.await.unwrap().unwrap();
    host_task.await.unwrap();

    assert_eq!(presented_frames.lock().unwrap().len(), 3);
    assert_eq!(final_stats.transport, TransportMode::LanDirect);
    assert!(final_stats.fps > 0.0);
    assert!(!stats_log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn client_session_reports_host_busy_and_auth_rejected() {
    let host_identity = DeviceIdentity::generate();
    let client_identity = DeviceIdentity::generate();

    let listener = HostLanListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let host_id = host_identity.clone();
    let busy_host = tokio::spawn(async move {
        let conn = listener.accept(&host_id).await.unwrap();
        let busy = ControlMessage::HostBusy(HostBusy {
            peer_id: "0021-ABC123".to_owned(),
            reason: "already in session".to_owned(),
            request_id: 0,
            client_pubkey: vec![],
        });
        conn.send_channel(ChannelId::Control, &busy.encode_prost())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    let cfg = base_config(Some(addr));
    let auth = ClientAuth {
        identity: client_identity,
        secret: "000000".to_owned(),
        totp_code: None,
    };
    let (_tx, rx) = mpsc::unbounded_channel();
    let err = ClientSession::connect_and_run_headless(
        &cfg,
        &auth,
        RecordingPresenter::default(),
        MockDecoder,
        rx,
        |_| {},
    )
    .await
    .unwrap_err();
    busy_host.await.unwrap();
    assert!(matches!(err, ClientError::HostBusy(_)));

    // Also verify AuthResult { accepted: false } maps to ClientError::AuthRejected.
    let listener2 = HostLanListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let host_id2 = DeviceIdentity::generate();
    let reject_host = tokio::spawn(async move {
        let mut conn = listener2.accept(&host_id2).await.unwrap();
        let nonce: [u8; 32] = rand::rng().random();
        let challenge = ControlMessage::AuthChallenge(AuthChallenge {
            nonce: nonce.to_vec(),
            requires_pin_or_password: true,
            requires_totp: false,
        });
        conn.send_channel(ChannelId::Control, &challenge.encode_prost())
            .await
            .unwrap();
        let _ = conn.recv_channel().await.unwrap();
        let rejected = ControlMessage::AuthResult(AuthResult {
            accepted: false,
            granted_permissions: 0,
            reason: "invalid pin".to_owned(),
        });
        conn.send_channel(ChannelId::Control, &rejected.encode_prost())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    let cfg2 = base_config(Some(addr2));
    let auth2 = ClientAuth {
        identity: DeviceIdentity::generate(),
        secret: "wrong".to_owned(),
        totp_code: None,
    };
    let (_tx2, rx2) = mpsc::unbounded_channel();
    let err2 = ClientSession::connect_and_run_headless(
        &cfg2,
        &auth2,
        RecordingPresenter::default(),
        MockDecoder,
        rx2,
        |_| {},
    )
    .await
    .unwrap_err();
    reject_host.await.unwrap();
    assert!(matches!(err2, ClientError::AuthRejected(_)));
}

#[tokio::test]
async fn client_session_cancels_during_auth_handshake_on_disconnect() {
    let host_identity = DeviceIdentity::generate();
    let client_identity = DeviceIdentity::generate();

    let listener = HostLanListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    // Host accepts connection but stalls before sending AuthChallenge.
    let stalled_host = tokio::spawn(async move {
        let mut conn = listener.accept(&host_identity).await.unwrap();
        let res = tokio::time::timeout(Duration::from_secs(2), conn.recv_channel()).await;
        if let Ok(Ok((ChannelId::Control, payload))) = res {
            if let Ok(ControlMessage::Disconnect(_)) = ControlMessage::decode_prost(&payload) {
                return true;
            }
        }
        false
    });

    let cfg = base_config(Some(addr));
    let auth = ClientAuth {
        identity: client_identity,
        secret: "123456".to_owned(),
        totp_code: None,
    };
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

    let session_task = tokio::spawn(async move {
        ClientSession::connect_and_run_headless(
            &cfg,
            &auth,
            RecordingPresenter::default(),
            MockDecoder,
            cmd_rx,
            |_| {},
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    cmd_tx.send(ClientCommand::Disconnect).unwrap();

    // Must cancel immediately (well under the 15s HANDSHAKE_TIMEOUT).
    let res = tokio::time::timeout(Duration::from_secs(2), session_task)
        .await
        .expect("connect_and_run_headless did not cancel promptly")
        .unwrap();
    assert!(res.is_ok());
    assert!(
        stalled_host.await.unwrap(),
        "host should receive flushed Disconnect on auth cancellation"
    );
}
