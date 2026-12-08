//! Tauri v2 unified Host/Client/Tray backend for Unified Stream.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use client_core::{ClientAuth, ClientSession, SessionStats, StreamConfig};
use core_crypto::DeviceIdentity;
use core_media::VideoCodec;
use core_protocol::PeerId;
use host_service::ipc_server::{send_ipc_request, IpcMessage, IpcResponse, DEFAULT_IPC_PIPE_NAME};
use serde::{Deserialize, Serialize};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

const TRAY_ID: &str = "unified-stream-tray";
const MENU_SHOW: &str = "show";
const MENU_DISCONNECT: &str = "disconnect";
const MENU_QUIT: &str = "quit";

#[derive(Default)]
struct AppState {
    active_child: Arc<Mutex<Option<Child>>>,
}

/// Host status DTO returned to the React frontend.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostStatusDto {
    pub service_running: bool,
    pub peer_id: String,
    pub session_active: bool,
    pub active_peer_label: Option<String>,
    pub active_desktop: String,
    pub has_pin_or_password: bool,
    pub totp_enabled: bool,
}

impl Default for HostStatusDto {
    fn default() -> Self {
        Self {
            service_running: false,
            peer_id: "0021".to_owned(),
            session_active: false,
            active_peer_label: None,
            active_desktop: "Default".to_owned(),
            has_pin_or_password: false,
            totp_enabled: false,
        }
    }
}

/// Connection parameters submitted from the Client tab.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectRequestDto {
    pub peer_id: String,
    pub secret: String,
    pub totp_code: String,
    pub direct_addr: String,
    pub signal_url: String,
    pub pinned_key_hex: String,
    pub codec: String,
    pub bitrate_mbps: u32,
    pub fullscreen: bool,
}

/// Live client session stats emitted to the React frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientStatsDto {
    pub connected: bool,
    pub target_peer: Option<String>,
    pub fps: f32,
    pub rtt_ms: f32,
    pub transport: String,
    pub fec_recovered: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum StreamChildEvent {
    Stats(ClientStatsDto),
    Error { error: String },
}

fn format_tray_tooltip(status: &HostStatusDto) -> String {
    if status.session_active {
        let peer = status.active_peer_label.as_deref().unwrap_or("Peer");
        format!("Unified Stream — Streaming to {peer}")
    } else if status.service_running {
        format!("Unified Stream — Idle (0% capture) [{}]", status.peer_id)
    } else {
        "Unified Stream — Host Service Offline".to_owned()
    }
}

fn update_tray_tooltip(app: &AppHandle, status: &HostStatusDto) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(&format_tray_tooltip(status)));
    }
}

async fn query_host_status() -> HostStatusDto {
    match send_ipc_request(DEFAULT_IPC_PIPE_NAME, &IpcMessage::GetStatus).await {
        Ok(IpcResponse::Status {
            peer_id,
            lan_port: _,
            session_active,
            active_peer_pubkey,
            active_desktop,
            has_pin_or_password,
            totp_enabled,
        }) => {
            let active_peer_label =
                active_peer_pubkey.map(|pk| PeerId::from_pubkey(&pk).to_string());
            HostStatusDto {
                service_running: true,
                peer_id,
                session_active,
                active_peer_label,
                active_desktop,
                has_pin_or_password,
                totp_enabled,
            }
        }
        _ => HostStatusDto::default(),
    }
}

#[tauri::command]
async fn get_host_status(app: AppHandle) -> Result<HostStatusDto, String> {
    let status = query_host_status().await;
    update_tray_tooltip(&app, &status);
    Ok(status)
}

#[tauri::command]
async fn set_host_pin(pin: Option<String>) -> Result<(), String> {
    let normalized = pin.and_then(|s| {
        let trimmed = s.trim().to_owned();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    });
    match send_ipc_request(
        DEFAULT_IPC_PIPE_NAME,
        &IpcMessage::SetPin { pin: normalized },
    )
    .await
    {
        Ok(IpcResponse::Ok) => Ok(()),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(other) => Err(format!("unexpected IPC response: {other:?}")),
        Err(err) => Err(err.to_string()),
    }
}

#[tauri::command]
async fn disconnect_host_session(app: AppHandle) -> Result<(), String> {
    let res = send_ipc_request(DEFAULT_IPC_PIPE_NAME, &IpcMessage::DisconnectActiveSession).await;
    let status = query_host_status().await;
    update_tray_tooltip(&app, &status);
    match res {
        Ok(IpcResponse::Ok) => Ok(()),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(other) => Err(format!("unexpected IPC response: {other:?}")),
        Err(err) => Err(err.to_string()),
    }
}

#[tauri::command]
async fn trigger_host_sas() -> Result<(), String> {
    match send_ipc_request(DEFAULT_IPC_PIPE_NAME, &IpcMessage::TriggerSas).await {
        Ok(IpcResponse::Ok) => Ok(()),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(other) => Err(format!("unexpected IPC response: {other:?}")),
        Err(err) => Err(err.to_string()),
    }
}

fn terminate_active_client(active_child: &Mutex<Option<Child>>) {
    let mut guard = active_child
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(mut child) = guard.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[tauri::command]
async fn disconnect_client(state: State<'_, AppState>) -> Result<(), String> {
    let active_child = Arc::clone(&state.active_child);
    tokio::task::spawn_blocking(move || terminate_active_client(&active_child))
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn connect_to_peer(
    app: AppHandle,
    state: State<'_, AppState>,
    req: ConnectRequestDto,
) -> Result<(), String> {
    let _cfg = build_stream_config(&req)?;
    let _identity = load_client_identity()?;

    {
        let mut guard = state
            .active_child
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(child) = guard.as_mut() {
            match child.try_wait() {
                Ok(None) => {
                    return Err("a client streaming session is already active".to_owned());
                }
                _ => {
                    *guard = None;
                }
            }
        }

        let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
        let mut child = Command::new(exe)
            .arg("--stream-session")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn stream session child: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            let payload = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
            if let Err(err) = stdin.write_all(&payload).and_then(|()| stdin.flush()) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed to send session config to child: {err}"));
            }
        }

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "child stdout unavailable".to_owned())?;
        *guard = Some(child);

        let active_child_arc = Arc::clone(&state.active_child);
        let app_handle = app.clone();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(ev) = serde_json::from_str::<StreamChildEvent>(&line) {
                    match ev {
                        StreamChildEvent::Stats(dto) => {
                            let _ = app_handle.emit("client-stats", dto);
                        }
                        StreamChildEvent::Error { error } => {
                            let _ = app_handle.emit("client-error", error);
                        }
                    }
                }
            }

            {
                let mut child_guard = active_child_arc
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(mut c) = child_guard.take() {
                    let _ = c.wait();
                }
            }

            let _ = app_handle.emit(
                "client-stats",
                ClientStatsDto {
                    connected: false,
                    target_peer: None,
                    fps: 0.0,
                    rtt_ms: 0.0,
                    transport: "Disconnected".to_owned(),
                    fec_recovered: 0,
                },
            );
        });
    }

    Ok(())
}

/// Entrypoint for `desktop-ui.exe --stream-session` child process.
///
/// Reads serialized [`ConnectRequestDto`] from stdin (so secrets never appear on CLI args),
/// runs [`ClientSession::connect_and_run`] on this child process's main thread, and streams
/// [`StreamChildEvent`] JSON lines on stdout back to the parent Tauri process.
pub fn run_stream_session_child() -> i32 {
    let mut input_bytes = Vec::new();
    if let Err(err) = std::io::stdin().read_to_end(&mut input_bytes) {
        emit_child_error(&format!("failed to read session config: {err}"));
        return 1;
    }
    let req: ConnectRequestDto = match serde_json::from_slice(&input_bytes) {
        Ok(r) => r,
        Err(err) => {
            emit_child_error(&format!("invalid session config: {err}"));
            return 1;
        }
    };
    let cfg = match build_stream_config(&req) {
        Ok(c) => c,
        Err(err) => {
            emit_child_error(&err);
            return 1;
        }
    };
    let identity = match load_client_identity() {
        Ok(id) => id,
        Err(err) => {
            emit_child_error(&err);
            return 1;
        }
    };
    let auth = ClientAuth {
        identity,
        secret: req.secret,
        totp_code: (!req.totp_code.trim().is_empty()).then(|| req.totp_code.trim().to_owned()),
    };
    let target_label = cfg.target_peer.to_string();

    let res = ClientSession::connect_and_run(cfg, auth, move |stats: SessionStats| {
        let ev = StreamChildEvent::Stats(ClientStatsDto {
            connected: true,
            target_peer: Some(target_label.clone()),
            fps: stats.fps,
            rtt_ms: stats.rtt_ms,
            transport: format!("{:?}", stats.transport),
            fec_recovered: stats.fec_recovered,
        });
        emit_child_event(&ev);
    });

    if let Err(err) = res {
        emit_child_error(&err.to_string());
        return 1;
    }
    0
}

fn emit_child_error(msg: &str) {
    if let Some(base) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
        let log_dir = base.join("UnifiedStream");
        let _ = std::fs::create_dir_all(&log_dir);
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_dir.join("client-session.log"))
        {
            let _ = writeln!(file, "{msg}");
        }
    }
    emit_child_event(&StreamChildEvent::Error {
        error: msg.to_owned(),
    });
}

fn emit_child_event(ev: &StreamChildEvent) {
    if let Ok(line) = serde_json::to_string(ev) {
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        let _ = writeln!(lock, "{line}");
        let _ = lock.flush();
    }
}

fn parse_direct_addr(raw: &str) -> Result<SocketAddr, String> {
    use std::net::ToSocketAddrs;

    let trimmed = raw.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, 9800));
    }
    let with_port = if trimmed.contains(':') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}:9800")
    };
    let mut resolved = with_port
        .to_socket_addrs()
        .map_err(|e| format!("invalid direct LAN address '{trimmed}': {e}"))?;
    // Prefer IPv4 loopback/LAN addresses first so `localhost:9800` matches `0.0.0.0:9800`.
    let mut addrs: Vec<SocketAddr> = resolved.by_ref().collect();
    addrs.sort_by_key(|a| u8::from(!a.is_ipv4()));
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| format!("could not resolve direct LAN address '{trimmed}'"))
}

fn build_stream_config(req: &ConnectRequestDto) -> Result<StreamConfig, String> {
    let target_peer = PeerId::parse(req.peer_id.trim()).map_err(|e| e.to_string())?;
    let direct_addr = if req.direct_addr.trim().is_empty() {
        None
    } else {
        Some(parse_direct_addr(&req.direct_addr)?)
    };
    let pinned_server_key = if req.pinned_key_hex.trim().is_empty() {
        [0u8; 32]
    } else {
        decode_hex_32(req.pinned_key_hex.trim())
            .ok_or_else(|| "pinned server key must be 64 hex characters".to_owned())?
    };
    let codec = parse_codec(&req.codec)?;
    let max_bitrate_bps = req.bitrate_mbps.max(1).saturating_mul(1_000_000);

    let cfg = StreamConfig {
        target_peer,
        direct_addr,
        signal_url: req.signal_url.trim().to_owned(),
        pinned_server_key,
        codec,
        max_bitrate_bps,
        fullscreen: req.fullscreen,
    };
    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
}

fn parse_codec(raw: &str) -> Result<VideoCodec, String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "H264" | "AVC" => Ok(VideoCodec::H264),
        "HEVC" | "H265" => Ok(VideoCodec::Hevc),
        other => Err(format!("unsupported video codec: {other}")),
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn load_client_identity() -> Result<DeviceIdentity, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let key_path = base.join("UnifiedStream").join("client_device_key");
    DeviceIdentity::load_or_generate(&key_path).map_err(|e| e.to_string())
}

fn create_tray_icon_image() -> Image<'static> {
    // 16x16 solid blue-cyan badge RGBA icon so the tray icon is always visible.
    let mut rgba = Vec::with_capacity(16 * 16 * 4);
    for y in 0..16 {
        for x in 0..16 {
            let border = x == 0 || y == 0 || x == 15 || y == 15;
            if border {
                rgba.extend_from_slice(&[14, 165, 233, 255]);
            } else {
                rgba.extend_from_slice(&[37, 99, 235, 255]);
            }
        }
    }
    Image::new_owned(rgba, 16, 16)
}

/// Launches the Tauri v2 application with an always-visible system tray icon.
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .setup(|app| {
            let show_item =
                MenuItem::with_id(app, MENU_SHOW, "Show Unified Stream", true, None::<&str>)?;
            let disconnect_item = MenuItem::with_id(
                app,
                MENU_DISCONNECT,
                "Disconnect Host Session",
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(app, MENU_QUIT, "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &disconnect_item, &quit_item])?;

            let _tray = TrayIconBuilder::with_id(TRAY_ID)
                .icon(create_tray_icon_image())
                .tooltip("Unified Stream — Idle (0% capture)")
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    MENU_SHOW => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    MENU_DISCONNECT => {
                        let app_handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let _ = send_ipc_request(
                                DEFAULT_IPC_PIPE_NAME,
                                &IpcMessage::DisconnectActiveSession,
                            )
                            .await;
                            let status = query_host_status().await;
                            update_tray_tooltip(&app_handle, &status);
                        });
                    }
                    MENU_QUIT => {
                        let state = app.state::<AppState>();
                        terminate_active_client(&state.active_child);
                        app.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;

            let poll_app = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(2));
                loop {
                    ticker.tick().await;
                    let status = query_host_status().await;
                    update_tray_tooltip(&poll_app, &status);
                    let _ = poll_app.emit("host-status", &status);
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_host_status,
            set_host_pin,
            disconnect_host_session,
            trigger_host_sas,
            connect_to_peer,
            disconnect_client,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Unified Stream desktop UI");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_tooltip_reflects_idle_and_streaming_states() {
        let idle = HostStatusDto {
            service_running: true,
            peer_id: "0021".to_owned(),
            session_active: false,
            ..Default::default()
        };
        assert_eq!(
            format_tray_tooltip(&idle),
            "Unified Stream — Idle (0% capture) [0021]"
        );

        let streaming = HostStatusDto {
            service_running: true,
            peer_id: "0021".to_owned(),
            session_active: true,
            active_peer_label: Some("0021-ABCDEF".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            format_tray_tooltip(&streaming),
            "Unified Stream — Streaming to 0021-ABCDEF"
        );
    }

    #[test]
    fn stream_config_builder_validates_peer_id_and_codec() {
        let req = ConnectRequestDto {
            peer_id: "0021".to_owned(),
            secret: "123456".to_owned(),
            totp_code: String::new(),
            direct_addr: "127.0.0.1:9443".to_owned(),
            signal_url: String::new(),
            pinned_key_hex: String::new(),
            codec: "HEVC".to_owned(),
            bitrate_mbps: 25,
            fullscreen: true,
        };
        let cfg = build_stream_config(&req).expect("valid config");
        assert_eq!(cfg.target_peer.as_str(), "0021");
        assert_eq!(cfg.codec, VideoCodec::Hevc);
        assert_eq!(cfg.max_bitrate_bps, 25_000_000);
        assert!(cfg.fullscreen);
    }

    #[test]
    fn direct_addr_accepts_localhost_and_bare_ip() {
        let localhost = parse_direct_addr("localhost:9800").expect("localhost:9800");
        assert_eq!(localhost.port(), 9800);
        assert!(localhost.is_ipv4());

        let bare_ip = parse_direct_addr("127.0.0.1").expect("bare ip");
        assert_eq!(bare_ip, "127.0.0.1:9800".parse::<SocketAddr>().unwrap());
    }
}
