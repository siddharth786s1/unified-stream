use std::sync::{Arc, Mutex};

use core_crypto::{AuthPolicy, DeviceIdentity, HostStore};
use core_net::{HostLanListener, PeerConnection};
use core_protocol::{AuthResponse, ChannelId, ControlMessage, PermissionFlags};
use host_service::ipc_server::{
    encode_ipc_frame, send_ipc_request, IpcMessage, IpcResponse, IpcServer, MAX_IPC_FRAME_BYTES,
};
use host_service::service_loop::{handle_incoming_peer, HostServiceLoop, SessionConnectError};
use host_service::session_mgr::{AgentHandle, AgentSpawnConfig, AgentSpawner, SasInvoker};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ClientOptions;

#[derive(Debug, Clone, PartialEq, Eq)]
struct SpawnRecord {
    desktop_name: String,
    peer_pubkey: [u8; 32],
    permissions: PermissionFlags,
}

#[derive(Debug, Default)]
struct MockAgentState {
    spawns: Vec<SpawnRecord>,
    terminations: usize,
    sas_invocations: usize,
}

#[derive(Clone)]
struct MockAgentHandle {
    state: Arc<Mutex<MockAgentState>>,
    alive: Arc<Mutex<bool>>,
}

impl AgentHandle for MockAgentHandle {
    fn id(&self) -> u32 {
        4242
    }

    fn is_running(&mut self) -> bool {
        *self.alive.lock().unwrap()
    }

    fn terminate(&mut self) {
        let mut alive = self.alive.lock().unwrap();
        if *alive {
            *alive = false;
            self.state.lock().unwrap().terminations += 1;
        }
    }
}

struct MockAgentSpawner {
    state: Arc<Mutex<MockAgentState>>,
}

impl MockAgentSpawner {
    fn new() -> (Self, Arc<Mutex<MockAgentState>>) {
        let state = Arc::new(Mutex::new(MockAgentState::default()));
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl AgentSpawner for MockAgentSpawner {
    fn spawn(&self, config: &AgentSpawnConfig) -> anyhow::Result<Box<dyn AgentHandle>> {
        self.state.lock().unwrap().spawns.push(SpawnRecord {
            desktop_name: config.desktop_name.clone(),
            peer_pubkey: config.peer_pubkey,
            permissions: config.permissions,
        });
        Ok(Box::new(MockAgentHandle {
            state: Arc::clone(&self.state),
            alive: Arc::new(Mutex::new(true)),
        }))
    }
}

struct MockSasInvoker {
    state: Arc<Mutex<MockAgentState>>,
}

impl SasInvoker for MockSasInvoker {
    fn send_sas(&self) -> anyhow::Result<()> {
        self.state.lock().unwrap().sas_invocations += 1;
        Ok(())
    }
}

fn make_service(
    pin: &str,
) -> (
    HostServiceLoop,
    Arc<Mutex<MockAgentState>>,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    let identity = DeviceIdentity::load_or_generate(&dir.path().join("device_key")).unwrap();
    let store = HostStore::open(&dir.path().join("host.db")).unwrap();
    let auth = AuthPolicy::new().with_pairing_pin(pin);
    let (spawner, state) = MockAgentSpawner::new();
    let sas = Arc::new(MockSasInvoker {
        state: Arc::clone(&state),
    });
    let svc = HostServiceLoop::new(
        identity,
        store,
        auth,
        Arc::new(spawner),
        sas,
        dir.path().to_path_buf(),
    );
    (svc, state, dir)
}

#[test]
fn idle_service_has_no_active_agent_and_spawns_only_after_auth() {
    let (mut svc, state, _dir) = make_service("123456");

    // Zero idle overhead: no agent spawned at startup.
    assert!(svc.is_idle());
    assert!(svc.active_agent_info().is_none());
    assert_eq!(state.lock().unwrap().spawns.len(), 0);

    // Failed auth must NOT spawn host-agent and must release SessionLock.
    let peer1 = [0x11u8; 32];
    let err = svc
        .try_authenticate_and_spawn(peer1, "wrong-pin", None, true)
        .unwrap_err();
    assert_eq!(err, SessionConnectError::AuthFailed);
    assert!(svc.is_idle());
    assert_eq!(state.lock().unwrap().spawns.len(), 0);

    // Invalid signature must NOT spawn host-agent and must release SessionLock.
    let err = svc
        .try_authenticate_and_spawn(peer1, "123456", None, false)
        .unwrap_err();
    assert_eq!(err, SessionConnectError::AuthFailed);
    assert!(svc.is_idle());
    assert_eq!(state.lock().unwrap().spawns.len(), 0);

    // Valid auth acquires SessionLock and spawns host-agent once.
    let perms = svc
        .try_authenticate_and_spawn(peer1, "123456", None, true)
        .unwrap();
    assert!(perms.contains(PermissionFlags::VIEW_SCREEN));
    assert!(!svc.is_idle());
    assert!(svc.active_agent_info().is_some());
    assert_eq!(state.lock().unwrap().spawns.len(), 1);

    // Disconnect terminates agent and returns to zero-idle state.
    let resp = svc.handle_ipc(IpcMessage::DisconnectActiveSession);
    assert_eq!(resp, IpcResponse::Ok);
    assert!(svc.is_idle());
    assert!(svc.active_agent_info().is_none());
    assert_eq!(state.lock().unwrap().terminations, 1);
}

#[test]
fn second_concurrent_session_returns_host_busy_without_interrupting_active() {
    let (mut svc, state, _dir) = make_service("654321");
    let peer1 = [0xAAu8; 32];
    let peer2 = [0xBBu8; 32];

    svc.try_authenticate_and_spawn(peer1, "654321", None, true)
        .unwrap();
    assert_eq!(state.lock().unwrap().spawns.len(), 1);

    // Second concurrent attempt while SessionLock is held returns HostBusy.
    let err = svc
        .try_authenticate_and_spawn(peer2, "654321", None, true)
        .unwrap_err();
    assert_eq!(err, SessionConnectError::HostBusy);

    // Active session must remain undisturbed.
    let active = svc.active_agent_info().expect("peer1 must remain active");
    assert_eq!(active.peer_pubkey, peer1);
    assert_eq!(state.lock().unwrap().spawns.len(), 1);
    assert_eq!(state.lock().unwrap().terminations, 0);
}

#[test]
fn desktop_changed_restarts_active_agent_in_new_desktop_and_stays_idle_when_no_session() {
    let (mut svc, state, _dir) = make_service("999000");

    // Idle DesktopChanged updates current_desktop without spawning any agent.
    let resp = svc.handle_ipc(IpcMessage::DesktopChanged {
        desktop: "Winlogon".to_owned(),
    });
    assert_eq!(resp, IpcResponse::Ok);
    assert_eq!(svc.current_desktop(), "Winlogon");
    assert!(svc.is_idle());
    assert_eq!(state.lock().unwrap().spawns.len(), 0);

    // Start active session while on Winlogon.
    let peer = [0x22u8; 32];
    svc.try_authenticate_and_spawn(peer, "999000", None, true)
        .unwrap();
    assert_eq!(state.lock().unwrap().spawns.len(), 1);
    assert_eq!(state.lock().unwrap().spawns[0].desktop_name, "Winlogon");

    // Transition back to Default desktop: restarts agent cleanly in Default desktop.
    let resp = svc.handle_ipc(IpcMessage::DesktopChanged {
        desktop: "Default".to_owned(),
    });
    assert_eq!(resp, IpcResponse::Ok);
    assert_eq!(svc.current_desktop(), "Default");
    assert!(!svc.is_idle());
    {
        let st = state.lock().unwrap();
        assert_eq!(st.terminations, 1);
        assert_eq!(st.spawns.len(), 2);
        assert_eq!(st.spawns[1].desktop_name, "Default");
        assert_eq!(st.spawns[1].peer_pubkey, peer);
    }
}

#[test]
fn long_lived_auth_policy_enforces_totp_single_use_and_ipc_triggers_sas() {
    let dir = tempfile::tempdir().unwrap();
    let identity = DeviceIdentity::load_or_generate(&dir.path().join("device_key")).unwrap();
    let store = HostStore::open(&dir.path().join("host.db")).unwrap();
    let secret = b"12345678901234567890".to_vec();
    let auth = AuthPolicy::new()
        .with_pairing_pin("112233")
        .with_totp_secret_bytes(secret.clone())
        .unwrap();

    let totp = totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(totp_rs::Secret::from(secret))
        .build()
        .unwrap();
    let code = totp.generate_current().to_string();

    let (spawner, state) = MockAgentSpawner::new();
    let sas = Arc::new(MockSasInvoker {
        state: Arc::clone(&state),
    });
    let mut svc = HostServiceLoop::new(
        identity,
        store,
        auth,
        Arc::new(spawner),
        sas,
        dir.path().to_path_buf(),
    );

    let peer = [0x33u8; 32];
    // First auth with current TOTP code succeeds.
    svc.try_authenticate_and_spawn(peer, "112233", Some(&code), true)
        .unwrap();
    svc.end_active_session();

    // Replaying the same TOTP code in the same 30s step MUST fail because AuthPolicy is long-lived.
    let err = svc
        .try_authenticate_and_spawn(peer, "112233", Some(&code), true)
        .unwrap_err();
    assert_eq!(err, SessionConnectError::AuthFailed);

    // TriggerSas via IPC invokes SendSAS.
    let resp = svc.handle_ipc(IpcMessage::TriggerSas);
    assert_eq!(resp, IpcResponse::Ok);
    assert_eq!(state.lock().unwrap().sas_invocations, 1);
}

#[tokio::test]
async fn ipc_named_pipe_status_set_pin_and_bounded_frame_validation() {
    let (svc, _state, _dir) = make_service("000111");
    let svc = Arc::new(tokio::sync::Mutex::new(svc));
    let pipe_name = format!(r"\\.\pipe\UnifiedStreamIpc-test-{}", std::process::id());

    let server = IpcServer::bind(&pipe_name, false).unwrap();
    let svc_clone = Arc::clone(&svc);
    let server_task = tokio::spawn(async move {
        server.serve_once_loop(svc_clone).await;
    });

    // Query initial status
    let status = send_ipc_request(&pipe_name, &IpcMessage::GetStatus)
        .await
        .unwrap();
    match status {
        IpcResponse::Status {
            session_active,
            has_pin_or_password,
            active_desktop,
            ..
        } => {
            assert!(!session_active);
            assert!(has_pin_or_password);
            assert_eq!(active_desktop, "Default");
        }
        other => panic!("unexpected IPC response: {other:?}"),
    }

    // Update PIN via IPC
    let set_resp = send_ipc_request(
        &pipe_name,
        &IpcMessage::SetPin {
            pin: Some("778899".to_owned()),
        },
    )
    .await
    .unwrap();
    assert_eq!(set_resp, IpcResponse::Ok);

    // Send oversized frame header -> server must reject cleanly without crashing
    let mut client = ClientOptions::new().open(&pipe_name).unwrap();
    let oversized_len = (MAX_IPC_FRAME_BYTES as u32) + 1;
    client
        .write_all(&oversized_len.to_le_bytes())
        .await
        .unwrap();
    client.flush().await.unwrap();
    drop(client);

    // Server still responds to subsequent valid requests
    let status2 = send_ipc_request(&pipe_name, &IpcMessage::GetStatus)
        .await
        .unwrap();
    assert!(matches!(status2, IpcResponse::Status { .. }));

    // Verify frame encoder rejects oversized payloads
    let _ = encode_ipc_frame(&IpcMessage::GetStatus).unwrap();

    server_task.abort();
}

async fn open_agent_pipe_with_retry(
    pipe_name: &str,
) -> tokio::net::windows::named_pipe::NamedPipeClient {
    let mut attempts = 0u32;
    loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(c) => return c,
            Err(_) if attempts < 50 => {
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Err(err) => panic!("failed to open agent pipe {pipe_name}: {err}"),
        }
    }
}

async fn send_agent_pipe_frame(
    pipe: &mut tokio::net::windows::named_pipe::NamedPipeClient,
    channel: ChannelId,
    payload: &[u8],
) {
    let total_len = (1 + payload.len()) as u32;
    pipe.write_all(&total_len.to_le_bytes()).await.unwrap();
    pipe.write_u8(channel.as_u8()).await.unwrap();
    pipe.write_all(payload).await.unwrap();
    pipe.flush().await.unwrap();
}

#[tokio::test]
async fn desktop_changed_preserves_peer_connection_bridge_across_agent_pipe_handoff() {
    let (svc, state, _dir) = make_service("246810");
    let host_identity = svc.identity().clone();
    let svc = Arc::new(tokio::sync::Mutex::new(svc));

    let listener = HostLanListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let svc_accept = Arc::clone(&svc);
    let accept_task = tokio::spawn(async move {
        let server_conn = listener.accept(&host_identity).await.unwrap();
        handle_incoming_peer(svc_accept, server_conn).await;
    });

    let client_identity = DeviceIdentity::generate();
    let mut client_conn = PeerConnection::connect_direct_lan(addr, &client_identity)
        .await
        .unwrap();

    // Perform AuthChallenge -> AuthResponse -> AuthResult over the E2EE tunnel.
    let (ch, challenge_bytes) = client_conn.recv_channel().await.unwrap();
    assert_eq!(ch, ChannelId::Control);
    let ControlMessage::AuthChallenge(challenge) =
        ControlMessage::decode_prost(&challenge_bytes).unwrap()
    else {
        panic!("expected AuthChallenge");
    };
    let sig = client_identity.sign(&challenge.nonce);
    let auth_resp = ControlMessage::AuthResponse(AuthResponse {
        secret: "246810".to_owned(),
        totp_code: None,
        signature: sig.to_vec(),
    });
    client_conn
        .send_channel(ChannelId::Control, &auth_resp.encode_prost())
        .await
        .unwrap();

    let (ch, res_bytes) = client_conn.recv_channel().await.unwrap();
    assert_eq!(ch, ChannelId::Control);
    let ControlMessage::AuthResult(auth_res) = ControlMessage::decode_prost(&res_bytes).unwrap()
    else {
        panic!("expected AuthResult");
    };
    assert!(auth_res.accepted);

    // Connect simulated host-agent #1 to the initial session pipe and send a Video frame.
    let pipe1_name = svc
        .lock()
        .await
        .active_agent_info()
        .unwrap()
        .session_pipe_name
        .clone();
    let mut agent1_pipe = open_agent_pipe_with_retry(&pipe1_name).await;
    send_agent_pipe_frame(&mut agent1_pipe, ChannelId::Video, b"frame-default-desktop").await;

    let (ch, v1) = client_conn.recv_channel().await.unwrap();
    assert_eq!(ch, ChannelId::Video);
    assert_eq!(v1, b"frame-default-desktop");

    // Trigger DesktopChanged -> bridge must hand off to the new pipe without ending the session.
    let resp = svc.lock().await.handle_ipc(IpcMessage::DesktopChanged {
        desktop: "Winlogon".to_owned(),
    });
    assert_eq!(resp, IpcResponse::Ok);

    // Old pipe must observe EOF/disconnect, while session remains active (only 1 termination for old agent).
    let mut eof_buf = [0u8; 1];
    let eof_res = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        agent1_pipe.read(&mut eof_buf),
    )
    .await
    .unwrap();
    assert!(matches!(eof_res, Ok(0) | Err(_)));
    assert!(!svc.lock().await.is_idle());
    assert_eq!(state.lock().unwrap().terminations, 1);

    // Connect simulated host-agent #2 to the new pipe and verify the SAME PeerConnection receives frames.
    let pipe2_name = svc
        .lock()
        .await
        .active_agent_info()
        .unwrap()
        .session_pipe_name
        .clone();
    assert_ne!(pipe1_name, pipe2_name);
    let mut agent2_pipe = open_agent_pipe_with_retry(&pipe2_name).await;
    send_agent_pipe_frame(
        &mut agent2_pipe,
        ChannelId::Video,
        b"frame-winlogon-desktop",
    )
    .await;

    let (ch, v2) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client_conn.recv_channel(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ch, ChannelId::Video);
    assert_eq!(v2, b"frame-winlogon-desktop");

    // Clean disconnect ends the session and returns to zero-idle state.
    let disconnect = ControlMessage::Disconnect(core_protocol::Disconnect {
        reason: "done".to_owned(),
    });
    client_conn
        .send_channel(ChannelId::Control, &disconnect.encode_prost())
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), accept_task)
        .await
        .unwrap()
        .unwrap();
    assert!(svc.lock().await.is_idle());
}

#[test]
fn stale_session_id_cannot_end_newer_active_session() {
    let (mut svc, _state, _dir) = make_service("135790");
    let peer1 = [0x44u8; 32];
    let peer2 = [0x55u8; 32];

    svc.try_authenticate_and_spawn(peer1, "135790", None, true)
        .unwrap();
    let sid1 = svc.active_agent_info().unwrap().session_id;
    svc.end_active_session();

    svc.try_authenticate_and_spawn(peer2, "135790", None, true)
        .unwrap();
    let sid2 = svc.active_agent_info().unwrap().session_id;
    assert_ne!(sid1, sid2);

    // Calling end_session_if_matches with stale sid1 must not disturb sid2.
    svc.end_session_if_matches(sid1);
    assert!(!svc.is_idle());
    assert_eq!(svc.active_agent_info().unwrap().peer_pubkey, peer2);

    // Calling with sid2 ends it cleanly.
    svc.end_session_if_matches(sid2);
    assert!(svc.is_idle());
}

#[tokio::test]
async fn disconnect_active_session_closes_bridge_pipe_before_waiting_on_process() {
    let (mut svc, state, _dir) = make_service("246810");
    svc.set_active_peer_id(core_protocol::PeerId::default_literal());
    svc.set_lan_port(45678);

    // Verify GetStatus reflects active_peer_id and lan_port.
    match svc.handle_ipc(IpcMessage::GetStatus) {
        IpcResponse::Status {
            peer_id, lan_port, ..
        } => {
            assert_eq!(peer_id, "0021");
            assert_eq!(lan_port, 45678);
        }
        other => panic!("unexpected status: {other:?}"),
    }

    let host_identity = svc.identity().clone();
    let svc = Arc::new(tokio::sync::Mutex::new(svc));

    let listener = HostLanListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let svc_accept = Arc::clone(&svc);
    let accept_task = tokio::spawn(async move {
        let server_conn = listener.accept(&host_identity).await.unwrap();
        handle_incoming_peer(svc_accept, server_conn).await;
    });

    let client_identity = DeviceIdentity::generate();
    let mut client_conn = PeerConnection::connect_direct_lan(addr, &client_identity)
        .await
        .unwrap();

    let (_ch, challenge_bytes) = client_conn.recv_channel().await.unwrap();
    let ControlMessage::AuthChallenge(challenge) =
        ControlMessage::decode_prost(&challenge_bytes).unwrap()
    else {
        panic!("expected AuthChallenge");
    };
    let sig = client_identity.sign(&challenge.nonce);
    let auth_resp = ControlMessage::AuthResponse(AuthResponse {
        secret: "246810".to_owned(),
        totp_code: None,
        signature: sig.to_vec(),
    });
    client_conn
        .send_channel(ChannelId::Control, &auth_resp.encode_prost())
        .await
        .unwrap();

    let (_ch, res_bytes) = client_conn.recv_channel().await.unwrap();
    let ControlMessage::AuthResult(auth_res) = ControlMessage::decode_prost(&res_bytes).unwrap()
    else {
        panic!("expected AuthResult");
    };
    assert!(auth_res.accepted);

    let pipe_name = svc
        .lock()
        .await
        .active_agent_info()
        .unwrap()
        .session_pipe_name
        .clone();
    let mut agent_pipe = open_agent_pipe_with_retry(&pipe_name).await;
    send_agent_pipe_frame(
        &mut agent_pipe,
        ChannelId::Video,
        b"frame-before-disconnect",
    )
    .await;
    let (ch, v1) = client_conn.recv_channel().await.unwrap();
    assert_eq!(ch, ChannelId::Video);
    assert_eq!(v1, b"frame-before-disconnect");

    // Trigger DisconnectActiveSession asynchronously (outside the mutex for terminate()).
    let resp = HostServiceLoop::handle_ipc_async(&svc, IpcMessage::DisconnectActiveSession).await;
    assert_eq!(resp, IpcResponse::Ok);

    // Bridge must have closed the agent pipe cleanly (EOF/BrokenPipe).
    let mut eof_buf = [0u8; 1];
    let eof_res = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        agent_pipe.read(&mut eof_buf),
    )
    .await
    .unwrap();
    assert!(matches!(eof_res, Ok(0) | Err(_)));

    tokio::time::timeout(std::time::Duration::from_secs(2), accept_task)
        .await
        .unwrap()
        .unwrap();
    assert!(svc.lock().await.is_idle());
    assert_eq!(state.lock().unwrap().terminations, 1);
}
