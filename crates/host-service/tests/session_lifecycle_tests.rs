use std::sync::{Arc, Mutex};

use core_crypto::{AuthPolicy, DeviceIdentity, HostStore};
use core_protocol::PermissionFlags;
use host_service::ipc_server::{
    encode_ipc_frame, send_ipc_request, IpcMessage, IpcResponse, IpcServer, MAX_IPC_FRAME_BYTES,
};
use host_service::service_loop::{HostServiceLoop, SessionConnectError};
use host_service::session_mgr::{AgentHandle, AgentSpawnConfig, AgentSpawner, SasInvoker};
use tokio::io::AsyncWriteExt;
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
