//! `host-service` (`UnifiedStreamHost`) Windows Service & `--console` dev runner.

use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use core_crypto::{AuthPolicy, DeviceIdentity, HostStore};
use core_net::{HostLanListener, HostSignalRunner, LanAdvertiser};
use core_protocol::PeerId;
use host_service::ipc_server::{IpcMessage, IpcServer, DEFAULT_IPC_PIPE_NAME};
use host_service::service_loop::{handle_incoming_peer, HostServiceLoop};
use host_service::session_mgr::{
    default_data_dir, detect_input_desktop, ensure_secure_data_dir, Win32SasInvoker,
    WindowsAgentSpawner,
};
use tokio::sync::{mpsc, Mutex};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

const SERVICE_NAME: &str = "UnifiedStreamHost";

#[derive(Debug, Clone)]
struct CliConfig {
    console: bool,
    data_dir: PathBuf,
    pipe_name: String,
    lan_port: u16,
    pin: Option<String>,
    signal_url: Option<String>,
    pinned_key: [u8; 32],
    peer_id: Option<String>,
}

impl CliConfig {
    fn from_args() -> Self {
        let mut args = std::env::args().skip(1);
        let mut console = false;
        let mut data_dir = default_data_dir();
        let mut pipe_name = DEFAULT_IPC_PIPE_NAME.to_owned();
        let mut lan_port = 0u16;
        let mut pin = None;
        let mut signal_url = None;
        let mut pinned_key = [0u8; 32];
        let mut peer_id = None;

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--console" => console = true,
                "--data-dir" => {
                    if let Some(val) = args.next() {
                        data_dir = PathBuf::from(val);
                    }
                }
                "--pipe" => {
                    if let Some(val) = args.next() {
                        pipe_name = val;
                    }
                }
                "--lan-port" => {
                    if let Some(val) = args.next() {
                        if let Ok(port) = val.parse::<u16>() {
                            lan_port = port;
                        }
                    }
                }
                "--pin" => {
                    pin = args.next();
                }
                "--signal-url" => {
                    signal_url = args.next();
                }
                "--pinned-key" => {
                    if let Some(hex) = args.next() {
                        if let Some(decoded) = decode_hex_32(&hex) {
                            pinned_key = decoded;
                        }
                    }
                }
                "--peer-id" => {
                    peer_id = args.next();
                }
                _ => {}
            }
        }

        Self {
            console,
            data_dir,
            pipe_name,
            lan_port,
            pin,
            signal_url,
            pinned_key,
            peer_id,
        }
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

define_windows_service!(ffi_service_main, windows_service_main);

fn windows_service_main(_arguments: Vec<OsString>) {
    let cfg = CliConfig::from_args();
    if let Err(err) = run_as_windows_service(cfg) {
        eprintln!("UnifiedStreamHost service error: {err:#}");
    }
}

fn run_as_windows_service(cfg: CliConfig) -> Result<()> {
    let (event_tx, event_rx) = mpsc::unbounded_channel::<ServiceEvent>();
    let tx_handler = event_tx.clone();

    let status_handle =
        service_control_handler::register(
            SERVICE_NAME,
            move |control_event| match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = tx_handler.send(ServiceEvent::Stop);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::SessionChange(_) => {
                    let _ = tx_handler.send(ServiceEvent::DesktopCheck);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            },
        )?;

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP
            | ServiceControlAccept::SHUTDOWN
            | ServiceControlAccept::SESSION_CHANGE,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    let rt = tokio::runtime::Runtime::new()?;
    let run_res = rt.block_on(run_service_runtime(cfg, false, event_rx));

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: if run_res.is_ok() {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(1)
        },
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    run_res
}

#[derive(Debug, Clone, Copy)]
enum ServiceEvent {
    Stop,
    DesktopCheck,
}

async fn run_service_runtime(
    cfg: CliConfig,
    console_mode: bool,
    mut event_rx: mpsc::UnboundedReceiver<ServiceEvent>,
) -> Result<()> {
    ensure_secure_data_dir(&cfg.data_dir, !console_mode)?;

    let identity = DeviceIdentity::load_or_generate(&cfg.data_dir.join("device_key"))?;
    let store = HostStore::open(&cfg.data_dir.join("host.db"))?;
    let auth_policy: AuthPolicy = store.load_auth_policy(cfg.pin)?;
    let requested_peer = cfg
        .peer_id
        .as_deref()
        .and_then(|s| PeerId::parse(s).ok())
        .unwrap_or_else(PeerId::default_literal);

    let lan_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.lan_port);
    let lan_listener = HostLanListener::bind(lan_addr).await?;
    let bound_lan_port = lan_listener.local_addr()?.port();

    let spawner = Arc::new(WindowsAgentSpawner::new(console_mode));
    let sas = Arc::new(Win32SasInvoker);
    let mut svc_loop = HostServiceLoop::new(
        identity.clone(),
        store,
        auth_policy,
        spawner,
        sas,
        cfg.data_dir.clone(),
    )
    .with_restricted_pipes(!console_mode)
    .with_active_peer_id(requested_peer.clone());
    svc_loop.set_lan_port(bound_lan_port);
    let service = Arc::new(Mutex::new(svc_loop));

    let lan_advertiser = Arc::new(std::sync::Mutex::new(
        LanAdvertiser::advertise(&requested_peer, bound_lan_port).ok(),
    ));

    let ipc_server = IpcServer::bind(&cfg.pipe_name, !console_mode)?;
    let ipc_svc = Arc::clone(&service);
    let ipc_task = tokio::spawn(async move {
        ipc_server.serve_once_loop(ipc_svc).await;
    });

    let lan_svc = Arc::clone(&service);
    let lan_identity = identity.clone();
    let lan_task = tokio::spawn(async move {
        loop {
            match lan_listener.accept(&lan_identity).await {
                Ok(conn) => {
                    let svc = Arc::clone(&lan_svc);
                    tokio::spawn(async move {
                        handle_incoming_peer(svc, conn).await;
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    });

    let signal_task = cfg.signal_url.clone().map(|signal_url| {
        let sig_svc = Arc::clone(&service);
        let sig_identity = identity.clone();
        let sig_advertiser = Arc::clone(&lan_advertiser);
        let pinned_key = cfg.pinned_key;
        let initial_peer = requested_peer.clone();
        tokio::spawn(async move {
            let mut active_peer_id = initial_peer;
            let mut backoff_ms: u64 = 250;
            loop {
                let runner_res = HostSignalRunner::connect(
                    &signal_url,
                    &pinned_key,
                    active_peer_id.clone(),
                    sig_identity.clone(),
                    "default".to_owned(),
                )
                .await;
                let mut runner = match runner_res {
                    Ok(r) => {
                        backoff_ms = 250;
                        let confirmed = r.peer_id().clone();
                        sig_svc.lock().await.set_active_peer_id(confirmed.clone());
                        if confirmed != active_peer_id {
                            active_peer_id = confirmed.clone();
                            if let Ok(mut adv) = sig_advertiser.lock() {
                                *adv = LanAdvertiser::advertise(&confirmed, bound_lan_port).ok();
                            }
                        }
                        r
                    }
                    Err(core_net::NetError::Signaling(ref msg))
                        if msg.contains("peer_id conflict") =>
                    {
                        active_peer_id = sig_identity.peer_id();
                        sig_svc
                            .lock()
                            .await
                            .set_active_peer_id(active_peer_id.clone());
                        if let Ok(mut adv) = sig_advertiser.lock() {
                            *adv = LanAdvertiser::advertise(&active_peer_id, bound_lan_port).ok();
                        }
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(5000);
                        continue;
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(5000);
                        continue;
                    }
                };
                while let Ok(conn) = runner.accept_next().await {
                    backoff_ms = 250;
                    let svc = Arc::clone(&sig_svc);
                    tokio::spawn(async move {
                        handle_incoming_peer(svc, conn).await;
                    });
                }
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(5000);
            }
        })
    });

    let mut poll_tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            ev = event_rx.recv() => {
                match ev {
                    Some(ServiceEvent::Stop) | None => break,
                    Some(ServiceEvent::DesktopCheck) => {
                        let desktop = detect_input_desktop();
                        let _ = HostServiceLoop::handle_ipc_async(
                            &service,
                            IpcMessage::DesktopChanged { desktop },
                        )
                        .await;
                    }
                }
            }
            _ = poll_tick.tick() => {
                let desktop = detect_input_desktop();
                let changed = {
                    let mut guard = service.lock().await;
                    guard.poll_agent_exit();
                    guard.current_desktop() != desktop
                };
                if changed {
                    let _ = HostServiceLoop::handle_ipc_async(
                        &service,
                        IpcMessage::DesktopChanged { desktop },
                    )
                    .await;
                }
            }
        }
    }

    ipc_task.abort();
    lan_task.abort();
    if let Some(sig_task) = signal_task {
        sig_task.abort();
    }
    if let Ok(mut adv) = lan_advertiser.lock() {
        *adv = None;
    }
    service.lock().await.end_active_session();
    Ok(())
}

fn main() -> Result<()> {
    let cfg = CliConfig::from_args();
    if cfg.console {
        let (tx, rx) = mpsc::unbounded_channel();
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(async move {
            let ctrl_tx = tx.clone();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = ctrl_tx.send(ServiceEvent::Stop);
            });
            run_service_runtime(cfg, true, rx).await
        })
    } else {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .map_err(|e| anyhow::anyhow!("service_dispatcher::start failed: {e}"))
    }
}
