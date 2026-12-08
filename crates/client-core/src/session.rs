//! Client streaming session, D3D11/winit window loop, raw mouse capture, and telemetry.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use core_crypto::DeviceIdentity;
use core_input::{ClipboardWatcher, InputEvent, MouseButton, ScanCode};
use core_media::{D3d11Presenter, DecodedFrame, MediaError, VideoCodec, VideoDecoder};
use core_net::{LanDiscovery, NetError, PeerConnection, TransportMode};
use core_protocol::{
    AuthResponse, ChannelId, ControlMessage, Disconnect, PeerId, PermissionFlags, Ping,
    ProtocolError, TriggerSas,
};
use thiserror::Error;
use tokio::sync::mpsc;
use windows::Win32::Foundation::{HWND, POINT, RECT};
use windows::Win32::Graphics::Gdi::ClientToScreen;
use windows::Win32::UI::WindowsAndMessaging::{GetClientRect, SetCursorPos};
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{DeviceEvent, DeviceId, ElementState, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, EventLoop, EventLoopProxy};
use winit::keyboard::{KeyCode, PhysicalKey};
use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use winit::window::{CursorGrabMode, Fullscreen, Window, WindowAttributes, WindowId};

use crate::controller_poll::spawn_gamepad_poller;

const STATS_INTERVAL: Duration = Duration::from_millis(500);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Configuration for a client streaming session.
#[derive(Debug, Clone)]
pub struct StreamConfig {
    pub target_peer: PeerId,
    pub direct_addr: Option<SocketAddr>,
    pub signal_url: String,
    pub pinned_server_key: [u8; 32],
    pub codec: VideoCodec,
    pub max_bitrate_bps: u32,
    pub fullscreen: bool,
}

impl StreamConfig {
    /// Validates configuration invariants before attempting a network connection.
    pub fn validate(&self) -> Result<(), ClientError> {
        if self.max_bitrate_bps == 0 {
            return Err(ClientError::InvalidConfig(
                "max_bitrate_bps must be greater than zero".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Client identity and credential material used during the E2EE auth handshake.
#[derive(Clone)]
pub struct ClientAuth {
    pub identity: DeviceIdentity,
    pub secret: String,
    pub totp_code: Option<String>,
}

/// Live session telemetry reported to the UI / HUD callback.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SessionStats {
    pub fps: f32,
    pub rtt_ms: f32,
    pub transport: TransportMode,
    pub fec_recovered: u64,
}

/// Commands sent from the UI/window event loop into the async session task.
#[derive(Debug, Clone)]
pub enum ClientCommand {
    Input(InputEvent),
    TriggerSas,
    Disconnect,
}

/// Errors produced by `client-core` session setup, handshake, decode, or presentation.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("invalid stream config: {0}")]
    InvalidConfig(String),

    #[error("network error: {0}")]
    Network(#[from] NetError),

    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    #[error("media error: {0}")]
    Media(#[from] MediaError),

    #[error("host busy: {0}")]
    HostBusy(String),

    #[error("authentication rejected: {0}")]
    AuthRejected(String),

    #[error("unexpected control message: {0}")]
    UnexpectedMessage(String),

    #[error("window error: {0}")]
    Window(String),
}

/// Abstract BGRA frame presenter so headless tests can run without a Win32 HWND.
pub trait FramePresenter: Send {
    fn present_bgra(&mut self, width: u32, height: u32, bgra: &[u8]) -> Result<(), ClientError>;
}

impl FramePresenter for D3d11Presenter {
    fn present_bgra(&mut self, width: u32, height: u32, bgra: &[u8]) -> Result<(), ClientError> {
        D3d11Presenter::present_bgra(self, width, height, bgra).map_err(ClientError::from)
    }
}

/// Abstract video decoder so headless tests can supply synthetic frames.
pub trait FrameDecoder {
    fn decode_frames(&mut self, data: &[u8]) -> Result<Vec<DecodedFrame>, ClientError>;
}

impl FrameDecoder for VideoDecoder {
    fn decode_frames(&mut self, data: &[u8]) -> Result<Vec<DecodedFrame>, ClientError> {
        VideoDecoder::decode_frames(self, data).map_err(ClientError::from)
    }
}

/// Tracks modifier state for the `Ctrl+Alt+Shift+Q` escape/disconnect hotkey.
#[derive(Debug, Default, Clone, Copy)]
pub struct HotkeyTracker {
    ctrl_left: bool,
    ctrl_right: bool,
    alt_left: bool,
    alt_right: bool,
    shift_left: bool,
    shift_right: bool,
}

impl HotkeyTracker {
    pub fn set_ctrl_left(&mut self, down: bool) {
        self.ctrl_left = down;
    }

    pub fn set_ctrl_right(&mut self, down: bool) {
        self.ctrl_right = down;
    }

    pub fn set_alt_left(&mut self, down: bool) {
        self.alt_left = down;
    }

    pub fn set_alt_right(&mut self, down: bool) {
        self.alt_right = down;
    }

    pub fn set_shift_left(&mut self, down: bool) {
        self.shift_left = down;
    }

    pub fn set_shift_right(&mut self, down: bool) {
        self.shift_right = down;
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Returns `true` when `Ctrl`, `Alt`, and `Shift` are all currently held.
    pub fn is_escape_combo(&self) -> bool {
        (self.ctrl_left || self.ctrl_right)
            && (self.alt_left || self.alt_right)
            && (self.shift_left || self.shift_right)
    }

    /// Returns `true` if pressing `Q` triggers the `Ctrl+Alt+Shift+Q` disconnect hotkey.
    pub fn on_key_q(&self, down: bool) -> bool {
        down && self.is_escape_combo()
    }
}

struct GamepadPollerGuard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for GamepadPollerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Client streaming session entrypoint and headless runner.
pub struct ClientSession;

impl ClientSession {
    /// Opens a `winit` window hosting [`D3d11Presenter`], captures raw mouse/keyboard/XInput,
    /// and runs the streaming session until `Ctrl+Alt+Shift+Q`, window close, or remote disconnect.
    pub fn connect_and_run(
        cfg: StreamConfig,
        auth: ClientAuth,
        on_stats: impl Fn(SessionStats) + Send + 'static,
    ) -> Result<(), ClientError> {
        cfg.validate()?;

        let mut builder = EventLoop::<SessionWake>::with_user_event();
        #[cfg(windows)]
        {
            use winit::platform::windows::EventLoopBuilderExtWindows;
            builder.with_any_thread(true);
        }
        let event_loop = builder
            .build()
            .map_err(|e| ClientError::Window(e.to_string()))?;
        let proxy = event_loop.create_proxy();

        let mut app = ClientApp {
            cfg,
            auth,
            on_stats: Some(Box::new(on_stats)),
            proxy,
            window: None,
            hwnd: 0,
            cmd_tx: None,
            session_thread: None,
            hotkeys: HotkeyTracker::default(),
            focused: false,
            cursor_locked: false,
            pressed_keys: HashSet::new(),
            pressed_buttons: HashSet::new(),
            result: Ok(()),
        };

        event_loop
            .run_app(&mut app)
            .map_err(|e| ClientError::Window(e.to_string()))?;

        if let Some(handle) = app.session_thread.take() {
            let _ = handle.join();
        }
        app.result
    }

    /// Connects to the host, completes the E2EE auth handshake, and runs the decode/present/input
    /// loop using caller-supplied `presenter` and `decoder` until `ClientCommand::Disconnect` or
    /// remote close.
    pub async fn connect_and_run_headless<F, P, D>(
        cfg: &StreamConfig,
        auth: &ClientAuth,
        mut presenter: P,
        mut decoder: D,
        mut cmd_rx: mpsc::UnboundedReceiver<ClientCommand>,
        mut on_stats: F,
    ) -> Result<SessionStats, ClientError>
    where
        F: FnMut(SessionStats),
        P: FramePresenter,
        D: FrameDecoder,
    {
        cfg.validate()?;

        let mut conn = tokio::select! {
            res = connect_peer(cfg, &auth.identity) => res?,
            () = wait_for_disconnect(&mut cmd_rx) => {
                return Ok(SessionStats {
                    fps: 0.0,
                    rtt_ms: 0.0,
                    transport: TransportMode::LanDirect,
                    fec_recovered: 0,
                });
            }
        };

        let permissions = tokio::select! {
            res = perform_auth_handshake(&mut conn, auth) => match res {
                Ok(perms) => perms,
                Err(err) => {
                    conn.close().await;
                    return Err(err);
                }
            },
            () = wait_for_disconnect(&mut cmd_rx) => {
                send_disconnect(&conn, "client requested disconnect").await;
                let transport = conn.mode();
                conn.close().await;
                return Ok(SessionStats {
                    fps: 0.0,
                    rtt_ms: 0.0,
                    transport,
                    fec_recovered: 0,
                });
            }
        };
        let transport = conn.mode();

        let stream_cfg = ControlMessage::StreamConfig(core_protocol::StreamConfig {
            codec: codec_wire_name(cfg.codec).to_owned(),
            max_bitrate_bps: cfg.max_bitrate_bps,
        });
        if let Err(err) = conn
            .send_channel(ChannelId::Control, &stream_cfg.encode_prost())
            .await
        {
            conn.close().await;
            return Err(ClientError::Network(err));
        }

        let mut clipboard = if permissions.contains(PermissionFlags::CLIPBOARD) {
            ClipboardWatcher::new().ok()
        } else {
            None
        };
        let mut clip_tick = tokio::time::interval(Duration::from_millis(250));
        clip_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let stop_gamepad = Arc::new(AtomicBool::new(false));
        let (gamepad_tx, mut gamepad_rx) = mpsc::unbounded_channel();
        let gamepad_guard = if permissions.contains(PermissionFlags::GAMEPAD) {
            Some(GamepadPollerGuard {
                stop: Arc::clone(&stop_gamepad),
                handle: Some(spawn_gamepad_poller(
                    0,
                    gamepad_tx,
                    Arc::clone(&stop_gamepad),
                )),
            })
        } else {
            drop(gamepad_tx);
            None
        };

        let session_start = Instant::now();
        let mut window_start = Instant::now();
        let mut frames_in_window: u64 = 0;
        let mut last_stats = SessionStats {
            fps: 0.0,
            rtt_ms: 0.0,
            transport,
            fec_recovered: 0,
        };

        let mut stats_tick = tokio::time::interval(STATS_INTERVAL);
        stats_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut exit_result: Result<(), ClientError> = Ok(());

        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ClientCommand::Disconnect) | None => {
                            send_disconnect(&conn, "client requested disconnect").await;
                            break;
                        }
                        Some(ClientCommand::Input(ev)) => {
                            if let Ok(bytes) = serde_json::to_vec(&ev) {
                                if let Err(err) = conn.send_channel(ChannelId::Input, &bytes).await {
                                    exit_result = Err(ClientError::Network(err));
                                    break;
                                }
                            }
                        }
                        Some(ClientCommand::TriggerSas) => {
                            let sas = ControlMessage::TriggerSas(TriggerSas {
                                requested_by_pubkey: auth.identity.pubkey_bytes().to_vec(),
                            });
                            if let Err(err) = conn.send_channel(ChannelId::Control, &sas.encode_prost()).await {
                                exit_result = Err(ClientError::Network(err));
                                break;
                            }
                        }
                    }
                }
                maybe_gp = gamepad_rx.recv(), if gamepad_guard.is_some() => {
                    if let Some(ev) = maybe_gp {
                        if let Ok(bytes) = serde_json::to_vec(&ev) {
                            if let Err(err) = conn.send_channel(ChannelId::Input, &bytes).await {
                                exit_result = Err(ClientError::Network(err));
                                break;
                            }
                        }
                    }
                }
                _ = clip_tick.tick(), if clipboard.is_some() => {
                    if let Some(text) = clipboard.as_mut().and_then(ClipboardWatcher::poll_text_change) {
                        if let Err(err) = conn.send_channel(ChannelId::Clipboard, text.as_bytes()).await {
                            exit_result = Err(ClientError::Network(err));
                            break;
                        }
                    }
                }
                _ = stats_tick.tick() => {
                    let ping = ControlMessage::Ping(Ping {
                        timestamp_us: session_start.elapsed().as_micros() as u64,
                    });
                    if conn.send_channel(ChannelId::Control, &ping.encode_prost()).await.is_err() {
                        break;
                    }
                    let elapsed = window_start.elapsed().as_secs_f32();
                    if elapsed > 0.0 {
                        last_stats.fps = frames_in_window as f32 / elapsed;
                    }
                    frames_in_window = 0;
                    window_start = Instant::now();
                    on_stats(last_stats);
                }
                pkt = conn.recv_channel() => {
                    match pkt {
                        Ok((ChannelId::Video, payload)) => {
                            let decoded = match decoder.decode_frames(&payload) {
                                Ok(frames) => frames,
                                Err(err) => {
                                    exit_result = Err(err);
                                    break;
                                }
                            };
                            for frame in decoded {
                                if let Err(err) = presenter.present_bgra(frame.width, frame.height, &frame.bgra) {
                                    exit_result = Err(err);
                                    break;
                                }
                                frames_in_window += 1;
                            }
                            if exit_result.is_err() {
                                break;
                            }
                        }
                        Ok((ChannelId::Control, payload)) => {
                            if let Ok(msg) = ControlMessage::decode_prost(&payload) {
                                match msg {
                                    ControlMessage::Pong(pong) => {
                                        let now_us = session_start.elapsed().as_micros() as u64;
                                        last_stats.rtt_ms = now_us.saturating_sub(pong.timestamp_us) as f32 / 1000.0;
                                        on_stats(last_stats);
                                    }
                                    ControlMessage::Disconnect(_) => {
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Ok((ChannelId::Clipboard, payload)) => {
                            if permissions.contains(PermissionFlags::CLIPBOARD) {
                                if let (Some(cb), Ok(text)) =
                                    (clipboard.as_mut(), std::str::from_utf8(&payload))
                                {
                                    let _ = cb.set_text(text);
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(NetError::Disconnected) => break,
                        Err(err) => {
                            exit_result = Err(ClientError::Network(err));
                            break;
                        }
                    }
                }
            }
        }

        drop(gamepad_rx);
        drop(gamepad_guard);
        conn.close().await;

        exit_result.map(|()| last_stats)
    }
}

fn codec_wire_name(codec: VideoCodec) -> &'static str {
    match codec {
        VideoCodec::H264 => "h264",
        VideoCodec::Hevc => "hevc",
    }
}

async fn connect_peer(
    cfg: &StreamConfig,
    identity: &DeviceIdentity,
) -> Result<PeerConnection, ClientError> {
    if let Some(addr) = cfg.direct_addr {
        return PeerConnection::connect_direct_lan(addr, identity)
            .await
            .map_err(ClientError::from);
    }
    if cfg.signal_url.trim().is_empty() {
        let discovery = LanDiscovery::new()?;
        let peers = discovery.discover(Duration::from_secs(2)).await?;
        let discovered = peers
            .into_iter()
            .find(|p| p.peer_id == cfg.target_peer)
            .ok_or_else(|| {
                ClientError::Network(NetError::Mdns(format!(
                    "peer {} not found on LAN via mDNS",
                    cfg.target_peer
                )))
            })?;
        let mut addrs = discovered.addrs;
        addrs.sort_by_key(|a| match a.ip() {
            std::net::IpAddr::V4(v4) if v4.is_loopback() => 0u8,
            std::net::IpAddr::V4(_) => 1u8,
            std::net::IpAddr::V6(_) => 2u8,
        });
        let mut last_err = None;
        for addr in addrs {
            match tokio::time::timeout(
                Duration::from_millis(1500),
                PeerConnection::connect_direct_lan(addr, identity),
            )
            .await
            {
                Ok(Ok(conn)) => return Ok(conn),
                Ok(Err(err)) => last_err = Some(err),
                Err(_) => {
                    last_err = Some(NetError::Timeout("direct LAN connect timed out".to_owned()))
                }
            }
        }
        return Err(ClientError::Network(last_err.unwrap_or_else(|| {
            NetError::Mdns(format!("no reachable LAN address for {}", cfg.target_peer))
        })));
    }
    PeerConnection::connect_via_signal(
        &cfg.signal_url,
        &cfg.pinned_server_key,
        &cfg.target_peer,
        identity,
    )
    .await
    .map_err(ClientError::from)
}

async fn wait_for_disconnect(cmd_rx: &mut mpsc::UnboundedReceiver<ClientCommand>) {
    while let Some(cmd) = cmd_rx.recv().await {
        if matches!(cmd, ClientCommand::Disconnect) {
            break;
        }
    }
}

async fn perform_auth_handshake(
    conn: &mut PeerConnection,
    auth: &ClientAuth,
) -> Result<PermissionFlags, ClientError> {
    let challenge = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            match conn.recv_channel().await {
                Ok((ChannelId::Control, payload)) => {
                    let msg = ControlMessage::decode_prost(&payload)?;
                    match msg {
                        ControlMessage::HostBusy(busy) => {
                            return Err(ClientError::HostBusy(busy.reason));
                        }
                        ControlMessage::AuthChallenge(ch) => return Ok(ch),
                        other => {
                            return Err(ClientError::UnexpectedMessage(format!(
                                "expected AuthChallenge, got {other:?}"
                            )));
                        }
                    }
                }
                Ok(_) => continue,
                Err(err) => return Err(ClientError::Network(err)),
            }
        }
    })
    .await
    .map_err(|_| ClientError::Network(NetError::Timeout("auth challenge timed out".into())))??;

    let signature = auth.identity.sign(&challenge.nonce);
    let response = ControlMessage::AuthResponse(AuthResponse {
        secret: auth.secret.clone(),
        totp_code: auth.totp_code.clone(),
        signature: signature.to_vec(),
    });
    conn.send_channel(ChannelId::Control, &response.encode_prost())
        .await?;

    let auth_res = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            match conn.recv_channel().await {
                Ok((ChannelId::Control, payload)) => {
                    let msg = ControlMessage::decode_prost(&payload)?;
                    match msg {
                        ControlMessage::AuthResult(res) => return Ok(res),
                        ControlMessage::HostBusy(busy) => {
                            return Err(ClientError::HostBusy(busy.reason));
                        }
                        other => {
                            return Err(ClientError::UnexpectedMessage(format!(
                                "expected AuthResult, got {other:?}"
                            )));
                        }
                    }
                }
                Ok(_) => continue,
                Err(err) => return Err(ClientError::Network(err)),
            }
        }
    })
    .await
    .map_err(|_| ClientError::Network(NetError::Timeout("auth result timed out".into())))??;

    if !auth_res.accepted {
        return Err(ClientError::AuthRejected(auth_res.reason));
    }

    Ok(PermissionFlags::from_bits_truncate(
        auth_res.granted_permissions,
    ))
}

async fn send_disconnect(conn: &PeerConnection, reason: &str) {
    let msg = ControlMessage::Disconnect(Disconnect {
        reason: reason.to_owned(),
    });
    let _ = conn
        .send_channel(ChannelId::Control, &msg.encode_prost())
        .await;
}

#[derive(Debug)]
enum SessionWake {
    Finished(Result<(), ClientError>),
}

struct ClientApp {
    cfg: StreamConfig,
    auth: ClientAuth,
    on_stats: Option<Box<dyn Fn(SessionStats) + Send + 'static>>,
    proxy: EventLoopProxy<SessionWake>,
    window: Option<Window>,
    hwnd: isize,
    cmd_tx: Option<mpsc::UnboundedSender<ClientCommand>>,
    session_thread: Option<std::thread::JoinHandle<()>>,
    hotkeys: HotkeyTracker,
    focused: bool,
    cursor_locked: bool,
    pressed_keys: HashSet<ScanCode>,
    pressed_buttons: HashSet<MouseButton>,
    result: Result<(), ClientError>,
}

impl ClientApp {
    fn trigger_disconnect(&mut self, event_loop: &ActiveEventLoop) {
        if let Some(tx) = &self.cmd_tx {
            let _ = tx.send(ClientCommand::Disconnect);
        }
        if let Some(window) = &self.window {
            unlock_cursor(window);
        }
        self.cursor_locked = false;
        event_loop.exit();
    }

    fn send_input(&self, ev: InputEvent) {
        if let Some(tx) = &self.cmd_tx {
            let _ = tx.send(ClientCommand::Input(ev));
        }
    }
}

impl ApplicationHandler<SessionWake> for ClientApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.window.is_some() {
            return;
        }

        let mut attrs = WindowAttributes::default()
            .with_title("Unified Stream")
            .with_inner_size(LogicalSize::new(1280.0, 720.0));
        if self.cfg.fullscreen {
            attrs = attrs
                .with_decorations(false)
                .with_fullscreen(Some(Fullscreen::Borderless(None)));
        }

        let window = match event_loop.create_window(attrs) {
            Ok(w) => w,
            Err(err) => {
                self.result = Err(ClientError::Window(err.to_string()));
                event_loop.exit();
                return;
            }
        };

        let hwnd = match extract_hwnd(&window) {
            Ok(h) => h,
            Err(err) => {
                self.result = Err(err);
                event_loop.exit();
                return;
            }
        };
        let size = window.inner_size();
        let presenter = match D3d11Presenter::new(hwnd, size.width.max(1), size.height.max(1)) {
            Ok(p) => p,
            Err(err) => {
                self.result = Err(err.into());
                event_loop.exit();
                return;
            }
        };

        lock_cursor(&window, hwnd);
        self.focused = true;
        self.cursor_locked = true;
        self.hwnd = hwnd;
        self.window = Some(window);

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        self.cmd_tx = Some(cmd_tx);

        let cfg = self.cfg.clone();
        let auth = self.auth.clone();
        let on_stats = self.on_stats.take().unwrap_or_else(|| Box::new(|_| {}));
        let proxy = self.proxy.clone();

        self.session_thread = Some(std::thread::spawn(move || {
            let outcome = match VideoDecoder::new(cfg.codec) {
                Ok(decoder) => match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt
                        .block_on(ClientSession::connect_and_run_headless(
                            &cfg,
                            auth_ref(&auth),
                            presenter,
                            decoder,
                            cmd_rx,
                            on_stats,
                        ))
                        .map(|_| ()),
                    Err(e) => Err(ClientError::Window(e.to_string())),
                },
                Err(e) => Err(ClientError::Media(e)),
            };
            let _ = proxy.send_event(SessionWake::Finished(outcome));
        }));
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: SessionWake) {
        match event {
            SessionWake::Finished(res) => {
                if let Err(err) = res {
                    self.result = Err(err);
                }
                if let Some(window) = &self.window {
                    unlock_cursor(window);
                }
                event_loop.exit();
            }
        }
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        match event {
            WindowEvent::CloseRequested => self.trigger_disconnect(event_loop),
            WindowEvent::Focused(focused) => {
                self.focused = focused;
                if !focused {
                    self.hotkeys.reset();
                    let keys: Vec<ScanCode> = self.pressed_keys.drain().collect();
                    for sc in keys {
                        self.send_input(InputEvent::KeyUp(sc));
                    }
                    let buttons: Vec<MouseButton> = self.pressed_buttons.drain().collect();
                    for btn in buttons {
                        self.send_input(InputEvent::MouseUp(btn));
                    }
                }
                if let Some(window) = &self.window {
                    if focused {
                        lock_cursor(window, self.hwnd);
                        self.cursor_locked = true;
                    } else {
                        unlock_cursor(window);
                        self.cursor_locked = false;
                    }
                }
            }
            WindowEvent::KeyboardInput { event, .. } => {
                if !self.focused {
                    return;
                }
                let down = event.state == ElementState::Pressed;
                if let PhysicalKey::Code(code) = event.physical_key {
                    match code {
                        KeyCode::ControlLeft => self.hotkeys.set_ctrl_left(down),
                        KeyCode::ControlRight => self.hotkeys.set_ctrl_right(down),
                        KeyCode::AltLeft => self.hotkeys.set_alt_left(down),
                        KeyCode::AltRight => self.hotkeys.set_alt_right(down),
                        KeyCode::ShiftLeft => self.hotkeys.set_shift_left(down),
                        KeyCode::ShiftRight => self.hotkeys.set_shift_right(down),
                        KeyCode::KeyQ if self.hotkeys.on_key_q(down) => {
                            self.trigger_disconnect(event_loop);
                            return;
                        }
                        _ => {}
                    }
                    if let Some(sc) = keycode_to_scancode(code) {
                        if down {
                            self.pressed_keys.insert(sc);
                        } else {
                            self.pressed_keys.remove(&sc);
                        }
                        let ev = if down {
                            InputEvent::KeyDown(sc)
                        } else {
                            InputEvent::KeyUp(sc)
                        };
                        self.send_input(ev);
                    }
                }
            }
            WindowEvent::MouseInput { state, button, .. } => {
                if !self.focused {
                    return;
                }
                if let Some(btn) = map_mouse_button(button) {
                    let ev = match state {
                        ElementState::Pressed => {
                            self.pressed_buttons.insert(btn);
                            InputEvent::MouseDown(btn)
                        }
                        ElementState::Released => {
                            self.pressed_buttons.remove(&btn);
                            InputEvent::MouseUp(btn)
                        }
                    };
                    self.send_input(ev);
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                if !self.focused {
                    return;
                }
                let (dx, dy) = match delta {
                    MouseScrollDelta::LineDelta(x, y) => {
                        ((x * 120.0).round() as i32, (y * 120.0).round() as i32)
                    }
                    MouseScrollDelta::PixelDelta(pos) => {
                        (pos.x.round() as i32, pos.y.round() as i32)
                    }
                };
                if dx != 0 || dy != 0 {
                    self.send_input(InputEvent::MouseWheel {
                        delta_x: dx,
                        delta_y: dy,
                    });
                }
            }
            _ => {}
        }
    }

    fn device_event(
        &mut self,
        _event_loop: &ActiveEventLoop,
        _device_id: DeviceId,
        event: DeviceEvent,
    ) {
        if let DeviceEvent::MouseMotion { delta: (dx, dy) } = event {
            if self.focused && self.cursor_locked {
                let ix = dx.round() as i32;
                let iy = dy.round() as i32;
                if ix != 0 || iy != 0 {
                    self.send_input(InputEvent::MouseMoveRelative { dx: ix, dy: iy });
                    center_cursor_in_hwnd(self.hwnd);
                }
            }
        }
    }
}

fn auth_ref(auth: &ClientAuth) -> &ClientAuth {
    auth
}

fn extract_hwnd(window: &Window) -> Result<isize, ClientError> {
    let handle = window
        .window_handle()
        .map_err(|e| ClientError::Window(e.to_string()))?;
    match handle.as_raw() {
        RawWindowHandle::Win32(win32) => Ok(win32.hwnd.get()),
        other => Err(ClientError::Window(format!(
            "unsupported window handle: {other:?}"
        ))),
    }
}

fn lock_cursor(window: &Window, hwnd: isize) {
    window.set_cursor_visible(false);
    let _ = window
        .set_cursor_grab(CursorGrabMode::Locked)
        .or_else(|_| window.set_cursor_grab(CursorGrabMode::Confined));
    center_cursor_in_hwnd(hwnd);
}

fn unlock_cursor(window: &Window) {
    let _ = window.set_cursor_grab(CursorGrabMode::None);
    window.set_cursor_visible(true);
}

fn center_cursor_in_hwnd(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let hwnd = HWND(hwnd as *mut std::ffi::c_void);
    let mut rect = RECT::default();
    // SAFETY: `hwnd` is a valid Win32 window handle and `rect` is stack-allocated.
    unsafe {
        if GetClientRect(hwnd, &mut rect).is_ok() {
            let mut center = POINT {
                x: (rect.left + rect.right) / 2,
                y: (rect.top + rect.bottom) / 2,
            };
            if ClientToScreen(hwnd, &mut center).as_bool() {
                let _ = SetCursorPos(center.x, center.y);
            }
        }
    }
}

fn map_mouse_button(button: winit::event::MouseButton) -> Option<MouseButton> {
    match button {
        winit::event::MouseButton::Left => Some(MouseButton::Left),
        winit::event::MouseButton::Right => Some(MouseButton::Right),
        winit::event::MouseButton::Middle => Some(MouseButton::Middle),
        winit::event::MouseButton::Back => Some(MouseButton::X1),
        winit::event::MouseButton::Forward => Some(MouseButton::X2),
        winit::event::MouseButton::Other(_) => None,
    }
}

fn keycode_to_scancode(code: KeyCode) -> Option<ScanCode> {
    let sc = match code {
        KeyCode::Escape => 0x01,
        KeyCode::Digit1 => 0x02,
        KeyCode::Digit2 => 0x03,
        KeyCode::Digit3 => 0x04,
        KeyCode::Digit4 => 0x05,
        KeyCode::Digit5 => 0x06,
        KeyCode::Digit6 => 0x07,
        KeyCode::Digit7 => 0x08,
        KeyCode::Digit8 => 0x09,
        KeyCode::Digit9 => 0x0A,
        KeyCode::Digit0 => 0x0B,
        KeyCode::Minus => 0x0C,
        KeyCode::Equal => 0x0D,
        KeyCode::Backspace => 0x0E,
        KeyCode::Tab => 0x0F,
        KeyCode::KeyQ => 0x10,
        KeyCode::KeyW => 0x11,
        KeyCode::KeyE => 0x12,
        KeyCode::KeyR => 0x13,
        KeyCode::KeyT => 0x14,
        KeyCode::KeyY => 0x15,
        KeyCode::KeyU => 0x16,
        KeyCode::KeyI => 0x17,
        KeyCode::KeyO => 0x18,
        KeyCode::KeyP => 0x19,
        KeyCode::BracketLeft => 0x1A,
        KeyCode::BracketRight => 0x1B,
        KeyCode::Enter => 0x1C,
        KeyCode::ControlLeft => 0x1D,
        KeyCode::KeyA => 0x1E,
        KeyCode::KeyS => 0x1F,
        KeyCode::KeyD => 0x20,
        KeyCode::KeyF => 0x21,
        KeyCode::KeyG => 0x22,
        KeyCode::KeyH => 0x23,
        KeyCode::KeyJ => 0x24,
        KeyCode::KeyK => 0x25,
        KeyCode::KeyL => 0x26,
        KeyCode::Semicolon => 0x27,
        KeyCode::Quote => 0x28,
        KeyCode::Backquote => 0x29,
        KeyCode::ShiftLeft => 0x2A,
        KeyCode::Backslash => 0x2B,
        KeyCode::KeyZ => 0x2C,
        KeyCode::KeyX => 0x2D,
        KeyCode::KeyC => 0x2E,
        KeyCode::KeyV => 0x2F,
        KeyCode::KeyB => 0x30,
        KeyCode::KeyN => 0x31,
        KeyCode::KeyM => 0x32,
        KeyCode::Comma => 0x33,
        KeyCode::Period => 0x34,
        KeyCode::Slash => 0x35,
        KeyCode::ShiftRight => 0x36,
        KeyCode::AltLeft => 0x38,
        KeyCode::Space => 0x39,
        KeyCode::CapsLock => 0x3A,
        KeyCode::F1 => 0x3B,
        KeyCode::F2 => 0x3C,
        KeyCode::F3 => 0x3D,
        KeyCode::F4 => 0x3E,
        KeyCode::F5 => 0x3F,
        KeyCode::F6 => 0x40,
        KeyCode::F7 => 0x41,
        KeyCode::F8 => 0x42,
        KeyCode::F9 => 0x43,
        KeyCode::F10 => 0x44,
        KeyCode::F11 => 0x57,
        KeyCode::F12 => 0x58,
        KeyCode::ControlRight => 0xE01D,
        KeyCode::AltRight => 0xE038,
        KeyCode::Home => 0xE047,
        KeyCode::ArrowUp => 0xE048,
        KeyCode::PageUp => 0xE049,
        KeyCode::ArrowLeft => 0xE04B,
        KeyCode::ArrowRight => 0xE04D,
        KeyCode::End => 0xE04F,
        KeyCode::ArrowDown => 0xE050,
        KeyCode::PageDown => 0xE051,
        KeyCode::Insert => 0xE052,
        KeyCode::Delete => 0xE053,
        _ => return None,
    };
    Some(ScanCode(sc))
}
