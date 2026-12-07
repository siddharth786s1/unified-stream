//! Core `HostServiceLoop` owning `SessionLock`, `DeviceIdentity`, `HostStore`,
//! long-lived `AuthPolicy`, and on-demand `host-agent` lifecycle.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use core_crypto::{verify_signature, AuthPolicy, DeviceIdentity, HostStore};
use core_net::PeerConnection;
use core_protocol::{
    AuthChallenge, AuthResult, ChannelId, ControlMessage, HostBusy, PermissionFlags, SessionError,
    SessionGuard, SessionLock,
};
use rand::RngExt;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{watch, Mutex};

use crate::ipc_server::{create_restricted_pipe_server, IpcMessage, IpcResponse};
use crate::session_mgr::{AgentHandle, AgentSpawnConfig, AgentSpawner, SasInvoker};

/// Restrictive SDDL for the per-session agent pipe in service mode:
/// `LocalSystem` (`SY`), `Administrators` (`BA`), and `Interactive` user (`IU`).
const AGENT_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)";

/// Default permissions granted to a newly PIN-authenticated peer if not yet in `HostStore`.
const DEFAULT_PAIRED_PERMISSIONS: PermissionFlags = PermissionFlags::from_bits_truncate(
    PermissionFlags::VIEW_SCREEN.bits()
        | PermissionFlags::MOUSE_KEYBOARD.bits()
        | PermissionFlags::CLIPBOARD.bits(),
);

/// Maximum framed payload bridged over the per-session agent data pipe (8 MiB).
const MAX_AGENT_DATA_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Errors returned when attempting to authenticate and start a 1:1 host session.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SessionConnectError {
    #[error("host already has an active 1:1 session")]
    HostBusy,

    #[error("authentication failed")]
    AuthFailed,

    #[error("failed to spawn host-agent: {0}")]
    SpawnFailed(String),
}

/// Metadata and RAII guards for the currently active 1:1 session.
pub struct ActiveAgentSession {
    pub session_id: u64,
    pub guard: SessionGuard,
    pub handle: Box<dyn AgentHandle>,
    pub peer_pubkey: [u8; 32],
    pub permissions: PermissionFlags,
    pub desktop_name: String,
    pub session_pipe_name: String,
    pipe_handoff_tx: watch::Sender<String>,
}

/// State machine owned by `host-service` enforcing zero-idle overhead and 1:1 exclusivity.
pub struct HostServiceLoop {
    identity: DeviceIdentity,
    store: HostStore,
    auth_policy: AuthPolicy,
    session_lock: SessionLock,
    active_agent: Option<ActiveAgentSession>,
    current_desktop: String,
    spawner: Arc<dyn AgentSpawner>,
    sas_invoker: Arc<dyn SasInvoker>,
    agent_exe: PathBuf,
    session_seq: u64,
    restrict_pipes: bool,
}

impl HostServiceLoop {
    /// Creates a new idle [`HostServiceLoop`] (`active_agent == None`).
    pub fn new(
        identity: DeviceIdentity,
        store: HostStore,
        auth_policy: AuthPolicy,
        spawner: Arc<dyn AgentSpawner>,
        sas_invoker: Arc<dyn SasInvoker>,
        data_dir: PathBuf,
    ) -> Self {
        let agent_exe = resolve_agent_exe(&data_dir);
        Self {
            identity,
            store,
            auth_policy,
            session_lock: SessionLock::new(),
            active_agent: None,
            current_desktop: "Default".to_owned(),
            spawner,
            sas_invoker,
            agent_exe,
            session_seq: 0,
            restrict_pipes: false,
        }
    }

    /// Configures whether per-session agent Named Pipes apply service-mode SDDL restrictions.
    pub fn with_restricted_pipes(mut self, restrict: bool) -> Self {
        self.restrict_pipes = restrict;
        self
    }

    /// Returns `true` when no 1:1 session is active (`active_agent == None`).
    pub fn is_idle(&self) -> bool {
        self.active_agent.is_none() && !self.session_lock.is_locked()
    }

    /// Returns metadata for the active session, if any.
    pub fn active_agent_info(&self) -> Option<&ActiveAgentSession> {
        self.active_agent.as_ref()
    }

    /// Returns the currently tracked interactive desktop name (`"Default"` or `"Winlogon"`).
    pub fn current_desktop(&self) -> &str {
        &self.current_desktop
    }

    /// Returns a reference to the persistent `DeviceIdentity`.
    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    /// Returns `true` if a 1:1 session is currently locked.
    pub fn is_locked(&self) -> bool {
        self.session_lock.is_locked()
    }

    /// Attempts to claim the 1:1 `SessionLock`, verify credentials against the long-lived
    /// `AuthPolicy`, and spawn `host-agent` on success.
    pub fn try_authenticate_and_spawn(
        &mut self,
        peer_pubkey: [u8; 32],
        secret: &str,
        totp_code: Option<&str>,
        signature_valid: bool,
    ) -> Result<PermissionFlags, SessionConnectError> {
        let guard = self
            .session_lock
            .try_acquire(peer_pubkey)
            .map_err(|err| match err {
                SessionError::HostBusy => SessionConnectError::HostBusy,
            })?;

        if !signature_valid || !self.auth_policy.verify_pin_or_password(secret, totp_code) {
            let _ = self.store.record_audit_event(
                Some(&peer_pubkey),
                "auth_failed",
                "invalid credentials",
            );
            drop(guard);
            return Err(SessionConnectError::AuthFailed);
        }

        let permissions = match self.store.get_permissions(&peer_pubkey) {
            Ok(Some(perms)) => perms,
            _ => {
                let _ = self.store.upsert_device(
                    &peer_pubkey,
                    "Paired Peer",
                    DEFAULT_PAIRED_PERMISSIONS,
                );
                DEFAULT_PAIRED_PERMISSIONS
            }
        };

        let session_pipe_name = self.next_session_pipe_name();
        let spawn_cfg = AgentSpawnConfig {
            agent_exe: self.agent_exe.clone(),
            session_pipe_name: session_pipe_name.clone(),
            desktop_name: self.current_desktop.clone(),
            peer_pubkey,
            permissions,
        };

        let handle = self
            .spawner
            .spawn(&spawn_cfg)
            .map_err(|err| SessionConnectError::SpawnFailed(err.to_string()))?;

        let _ = self.store.record_audit_event(
            Some(&peer_pubkey),
            "session_started",
            &format!("desktop={}", self.current_desktop),
        );

        self.session_seq = self.session_seq.wrapping_add(1);
        let session_id = self.session_seq;
        let (pipe_handoff_tx, _) = watch::channel(session_pipe_name.clone());
        self.active_agent = Some(ActiveAgentSession {
            session_id,
            guard,
            handle,
            peer_pubkey,
            permissions,
            desktop_name: self.current_desktop.clone(),
            session_pipe_name,
            pipe_handoff_tx,
        });

        Ok(permissions)
    }

    /// Terminates any active `host-agent`, releases `SessionLock`, and returns to zero-idle state.
    pub fn end_active_session(&mut self) {
        if let Some(mut active) = self.active_agent.take() {
            active.handle.terminate();
            let _ = self.store.record_audit_event(
                Some(&active.peer_pubkey),
                "session_ended",
                "terminated",
            );
            drop(active.guard);
        }
    }

    /// Ends the active session only if its `session_id` matches, preventing stale tasks from
    /// tearing down a newer session.
    pub fn end_session_if_matches(&mut self, session_id: u64) {
        if self
            .active_agent
            .as_ref()
            .is_some_and(|a| a.session_id == session_id)
        {
            self.end_active_session();
        }
    }

    /// Polls whether the active `host-agent` process exited on its own and cleans up if so.
    pub fn poll_agent_exit(&mut self) -> bool {
        let exited = self
            .active_agent
            .as_mut()
            .is_some_and(|active| !active.handle.is_running());
        if exited {
            self.end_active_session();
        }
        exited
    }

    /// Invokes `SendSAS` (`Ctrl+Alt+Del`) if permitted by the active session's `POWER_UAC` flag,
    /// or when triggered locally over the admin-restricted IPC pipe.
    pub fn trigger_sas(&self, peer_pubkey: Option<&[u8; 32]>) -> Result<(), String> {
        if let Some(pk) = peer_pubkey {
            let allowed = self.active_agent.as_ref().is_some_and(|a| {
                &a.peer_pubkey == pk && a.permissions.contains(PermissionFlags::POWER_UAC)
            });
            if !allowed {
                return Err("peer lacks POWER_UAC permission for SendSAS".to_owned());
            }
        }
        self.sas_invoker
            .send_sas()
            .map_err(|e| format!("SendSAS failed: {e}"))?;
        let _ = self
            .store
            .record_audit_event(peer_pubkey, "trigger_sas", "SendSAS invoked");
        Ok(())
    }

    /// Handles a single [`IpcMessage`] from the `UnifiedStreamIpc` Named Pipe.
    pub fn handle_ipc(&mut self, msg: IpcMessage) -> IpcResponse {
        match msg {
            IpcMessage::GetStatus => IpcResponse::Status {
                peer_id: self.identity.peer_id().as_str().to_owned(),
                session_active: self.active_agent.is_some(),
                active_peer_pubkey: self.active_agent.as_ref().map(|a| a.peer_pubkey),
                active_desktop: self.current_desktop.clone(),
                has_pin_or_password: self.auth_policy.requires_pin_or_password(),
                totp_enabled: self.auth_policy.totp_enabled(),
            },
            IpcMessage::SetPin { pin } => {
                let cleared = pin.as_deref().is_none_or(str::is_empty);
                self.auth_policy.set_pairing_pin(pin);
                let _ = self.store.record_audit_event(
                    None,
                    "set_pin",
                    if cleared { "cleared" } else { "updated" },
                );
                IpcResponse::Ok
            }
            IpcMessage::TriggerSas => match self.trigger_sas(None) {
                Ok(()) => IpcResponse::Ok,
                Err(message) => IpcResponse::Error { message },
            },
            IpcMessage::DisconnectActiveSession => {
                self.end_active_session();
                IpcResponse::Ok
            }
            IpcMessage::DesktopChanged { desktop } => {
                let normalized = if desktop.trim().is_empty() {
                    "Default".to_owned()
                } else {
                    desktop
                };
                if normalized == self.current_desktop {
                    return IpcResponse::Ok;
                }
                self.current_desktop = normalized.clone();

                // If idle, preserve zero-idle overhead: do NOT spawn host-agent.
                let Some(mut prev) = self.active_agent.take() else {
                    return IpcResponse::Ok;
                };

                // Active session: cleanly restart host-agent in the new desktop context while
                // preserving the 1:1 SessionGuard. Notify the active bridge only after spawn succeeds.
                prev.handle.terminate();
                let next_pipe = self.next_session_pipe_name();
                let cfg = AgentSpawnConfig {
                    agent_exe: self.agent_exe.clone(),
                    session_pipe_name: next_pipe.clone(),
                    desktop_name: normalized.clone(),
                    peer_pubkey: prev.peer_pubkey,
                    permissions: prev.permissions,
                };
                match self.spawner.spawn(&cfg) {
                    Ok(handle) => {
                        let _ = prev.pipe_handoff_tx.send(next_pipe.clone());
                        let _ = self.store.record_audit_event(
                            Some(&prev.peer_pubkey),
                            "desktop_changed",
                            &format!("restarted agent in desktop={normalized}"),
                        );
                        self.active_agent = Some(ActiveAgentSession {
                            session_id: prev.session_id,
                            guard: prev.guard,
                            handle,
                            peer_pubkey: prev.peer_pubkey,
                            permissions: prev.permissions,
                            desktop_name: normalized,
                            session_pipe_name: next_pipe,
                            pipe_handoff_tx: prev.pipe_handoff_tx,
                        });
                        IpcResponse::Ok
                    }
                    Err(err) => {
                        drop(prev.pipe_handoff_tx);
                        drop(prev.guard);
                        IpcResponse::Error {
                            message: format!("failed to restart agent in {normalized}: {err}"),
                        }
                    }
                }
            }
        }
    }

    fn next_session_pipe_name(&mut self) -> String {
        let token: u128 = rand::rng().random();
        format!(r"\\.\pipe\UnifiedStreamAgent-{token:032x}")
    }
}

fn resolve_agent_exe(data_dir: &Path) -> PathBuf {
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join("host-agent.exe");
            if sibling.exists() {
                return sibling;
            }
        }
    }
    data_dir.join("host-agent.exe")
}

/// Handles an incoming `PeerConnection` from LAN or Signal:
/// 1. Rejects immediately with `HostBusy` if `SessionLock` is already held.
/// 2. Exchanges `AuthChallenge` / `AuthResponse` / `AuthResult` over `ChannelId::Control`.
/// 3. Spawns `host-agent` on success and bridges `Video`/`Input`/`Clipboard` over the session pipe.
pub async fn handle_incoming_peer(service: Arc<Mutex<HostServiceLoop>>, mut conn: PeerConnection) {
    let remote_pubkey = conn.remote_pubkey();
    let (is_locked, peer_id_str, req_pin, req_totp) = {
        let guard = service.lock().await;
        (
            guard.is_locked(),
            guard.identity().peer_id().as_str().to_owned(),
            guard.auth_policy.requires_pin_or_password(),
            guard.auth_policy.totp_enabled(),
        )
    };

    if is_locked {
        let busy = ControlMessage::HostBusy(HostBusy {
            peer_id: peer_id_str,
            reason: "host already has an active 1:1 session".to_owned(),
            request_id: 0,
            client_pubkey: remote_pubkey.to_vec(),
        });
        let _ = conn
            .send_channel(ChannelId::Control, &busy.encode_prost())
            .await;
        return;
    }

    let nonce: [u8; 32] = rand::rng().random();
    let challenge = ControlMessage::AuthChallenge(AuthChallenge {
        nonce: nonce.to_vec(),
        requires_pin_or_password: req_pin,
        requires_totp: req_totp,
    });
    if conn
        .send_channel(ChannelId::Control, &challenge.encode_prost())
        .await
        .is_err()
    {
        return;
    }

    let auth_msg = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match conn.recv_channel().await {
                Ok((ChannelId::Control, payload)) => {
                    if let Ok(msg) = ControlMessage::decode_prost(&payload) {
                        return Some(msg);
                    }
                }
                Ok(_) => continue,
                Err(_) => return None,
            }
        }
    })
    .await
    .ok()
    .flatten();

    let Some(ControlMessage::AuthResponse(resp)) = auth_msg else {
        return;
    };

    let sig_ok = <[u8; 64]>::try_from(resp.signature.as_slice())
        .map(|sig| verify_signature(&remote_pubkey, &nonce, &sig))
        .unwrap_or(false);

    let spawn_res = {
        let mut guard = service.lock().await;
        let res = guard.try_authenticate_and_spawn(
            remote_pubkey,
            &resp.secret,
            resp.totp_code.as_deref(),
            sig_ok,
        );
        let restrict_pipes = guard.restrict_pipes;
        let handoff = guard.active_agent_info().map(|a| {
            (
                a.session_id,
                a.session_pipe_name.clone(),
                a.pipe_handoff_tx.subscribe(),
            )
        });
        (res, restrict_pipes, handoff)
    };

    match spawn_res {
        (Ok(perms), restrict_pipes, Some((session_id, pipe_name, handoff_rx))) => {
            let result = ControlMessage::AuthResult(AuthResult {
                accepted: true,
                granted_permissions: perms.bits(),
                reason: "authenticated".to_owned(),
            });
            if conn
                .send_channel(ChannelId::Control, &result.encode_prost())
                .await
                .is_err()
            {
                service.lock().await.end_session_if_matches(session_id);
                return;
            }
            bridge_peer_to_agent(
                service,
                conn,
                remote_pubkey,
                session_id,
                pipe_name,
                handoff_rx,
                restrict_pipes,
            )
            .await;
        }
        (Err(err), _, _) => {
            let result = ControlMessage::AuthResult(AuthResult {
                accepted: false,
                granted_permissions: 0,
                reason: err.to_string(),
            });
            let _ = conn
                .send_channel(ChannelId::Control, &result.encode_prost())
                .await;
        }
        _ => {}
    }
}

async fn bridge_peer_to_agent(
    service: Arc<Mutex<HostServiceLoop>>,
    mut conn: PeerConnection,
    remote_pubkey: [u8; 32],
    session_id: u64,
    initial_pipe_name: String,
    mut handoff_rx: watch::Receiver<String>,
    restrict_pipes: bool,
) {
    let mut current_pipe = initial_pipe_name;
    let mut len_buf = [0u8; 4];
    let agent_sddl = restrict_pipes.then_some(AGENT_PIPE_SDDL);

    'outer: loop {
        let Ok(pipe) = create_restricted_pipe_server(&current_pipe, true, agent_sddl) else {
            break 'outer;
        };

        let connected = tokio::select! {
            res = tokio::time::timeout(Duration::from_secs(10), pipe.connect()) => {
                matches!(res, Ok(Ok(())))
            }
            changed = handoff_rx.changed() => {
                if changed.is_ok() {
                    current_pipe = handoff_rx.borrow_and_update().clone();
                    continue 'outer;
                }
                false
            }
        };
        if !connected {
            break 'outer;
        }

        let (mut pipe_rx, mut pipe_tx) = tokio::io::split(pipe);

        loop {
            tokio::select! {
                changed = handoff_rx.changed() => {
                    if changed.is_ok() {
                        current_pipe = handoff_rx.borrow_and_update().clone();
                        continue 'outer;
                    }
                    break 'outer;
                }
                peer_item = conn.recv_channel() => {
                    match peer_item {
                        Ok((ChannelId::Control, payload)) => {
                            if let Ok(msg) = ControlMessage::decode_prost(&payload) {
                                match msg {
                                    ControlMessage::Disconnect(_) => break 'outer,
                                    ControlMessage::TriggerSas(_) => {
                                        let guard = service.lock().await;
                                        let _ = guard.trigger_sas(Some(&remote_pubkey));
                                    }
                                    ControlMessage::Ping(p) => {
                                        let pong = ControlMessage::Pong(core_protocol::Pong {
                                            timestamp_us: p.timestamp_us,
                                        });
                                        let _ = conn.send_channel(ChannelId::Control, &pong.encode_prost()).await;
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Ok((ch, payload)) if payload.len() <= MAX_AGENT_DATA_FRAME_BYTES => {
                            let total_len = (1 + payload.len()) as u32;
                            if pipe_tx.write_all(&total_len.to_le_bytes()).await.is_err()
                                || pipe_tx.write_u8(ch.as_u8()).await.is_err()
                                || pipe_tx.write_all(&payload).await.is_err()
                            {
                                if handoff_rx.has_changed().unwrap_or(false) {
                                    current_pipe = handoff_rx.borrow_and_update().clone();
                                    continue 'outer;
                                }
                                break 'outer;
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break 'outer,
                    }
                }
                read_res = pipe_rx.read_exact(&mut len_buf) => {
                    if read_res.is_err() {
                        if handoff_rx.has_changed().unwrap_or(false) {
                            current_pipe = handoff_rx.borrow_and_update().clone();
                            continue 'outer;
                        }
                        break 'outer;
                    }
                    let frame_len = u32::from_le_bytes(len_buf) as usize;
                    if frame_len == 0 || frame_len > MAX_AGENT_DATA_FRAME_BYTES {
                        break 'outer;
                    }
                    let mut frame = vec![0u8; frame_len];
                    if pipe_rx.read_exact(&mut frame).await.is_err() {
                        if handoff_rx.has_changed().unwrap_or(false) {
                            current_pipe = handoff_rx.borrow_and_update().clone();
                            continue 'outer;
                        }
                        break 'outer;
                    }
                    if let Ok(ch) = ChannelId::try_from(frame[0]) {
                        if conn.send_channel(ch, &frame[1..]).await.is_err() {
                            break 'outer;
                        }
                    }
                }
            }
        }
    }

    service.lock().await.end_session_if_matches(session_id);
}
