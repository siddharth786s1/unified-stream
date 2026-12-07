use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message as WsMessage, WebSocket};
use axum::extract::{Path as AxumPath, State, WebSocketUpgrade};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use core_protocol::{
    ControlMessage, Disconnect, PeerId, PeerIdConflict, PeerOffline, Pong, RegisterAck,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use hyper_util::service::TowerToHyperService;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::registry::{NodeRegistry, RegistryError};
use crate::stun_srv::run_stun_server;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

struct PeerChannel {
    conn_id: u64,
    tx: mpsc::Sender<Vec<u8>>,
}

struct PendingOffer {
    conn_id: u64,
    target_peer_id: PeerId,
    tx: mpsc::Sender<Vec<u8>>,
}

enum RelayRoom {
    Waiting {
        peer1_tx: mpsc::Sender<Vec<u8>>,
        peer2_rx: mpsc::Receiver<Vec<u8>>,
    },
    Paired,
}

struct RelayState {
    registry: NodeRegistry,
    online_hosts: RwLock<HashMap<PeerId, PeerChannel>>,
    pending_offers: RwLock<HashMap<(u64, Vec<u8>), PendingOffer>>,
    relay_rooms: Mutex<HashMap<String, RelayRoom>>,
    shutdown: watch::Receiver<bool>,
}

/// Self-hosted signaling, STUN UDP, and TLS/WebSocket opaque binary relay server.
pub struct SignalRelayServer;

/// Handle to a running [`SignalRelayServer`] exposing bound addresses and clean shutdown.
pub struct RunningServer {
    ws_addr: SocketAddr,
    stun_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    ws_task: JoinHandle<()>,
    stun_task: JoinHandle<()>,
}

impl RunningServer {
    /// Returns the actual bound TCP address for WebSocket signaling and binary relay.
    pub fn ws_addr(&self) -> SocketAddr {
        self.ws_addr
    }

    /// Returns the actual bound UDP address for the STUN Binding responder.
    pub fn stun_addr(&self) -> SocketAddr {
        self.stun_addr
    }

    /// Signals both the WebSocket/TLS server and STUN UDP responder to stop and awaits completion.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.ws_task.await;
        let _ = self.stun_task.await;
    }
}

impl SignalRelayServer {
    /// Starts the signaling/relay server on `ws_addr` (optionally wrapped in `tls`) and the STUN
    /// UDP responder on `stun_addr`, backed by the SQLite registry at `db_path`.
    pub async fn start(
        ws_addr: SocketAddr,
        stun_addr: SocketAddr,
        tls: Option<TlsAcceptor>,
        db_path: &Path,
    ) -> Result<RunningServer, anyhow::Error> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let registry = NodeRegistry::open(db_path)?;
        let state = Arc::new(RelayState {
            registry,
            online_hosts: RwLock::new(HashMap::new()),
            pending_offers: RwLock::new(HashMap::new()),
            relay_rooms: Mutex::new(HashMap::new()),
            shutdown: shutdown_rx.clone(),
        });

        let tcp_listener = TcpListener::bind(ws_addr).await?;
        let bound_ws_addr = tcp_listener.local_addr()?;

        let udp_socket = Arc::new(UdpSocket::bind(stun_addr).await?);
        let bound_stun_addr = udp_socket.local_addr()?;

        let stun_task = tokio::spawn(run_stun_server(udp_socket, shutdown_rx.clone()));

        let app = Router::new()
            .route("/ws", get(ws_signaling_handler))
            .route("/relay/{session_id}", get(ws_relay_handler))
            .with_state(state);

        let ws_task = match tls {
            None => tokio::spawn(run_plain_http(tcp_listener, app, shutdown_rx)),
            Some(acceptor) => tokio::spawn(run_tls_http(tcp_listener, app, acceptor, shutdown_rx)),
        };

        Ok(RunningServer {
            ws_addr: bound_ws_addr,
            stun_addr: bound_stun_addr,
            shutdown_tx,
            ws_task,
            stun_task,
        })
    }
}

async fn run_plain_http(listener: TcpListener, app: Router, mut shutdown: watch::Receiver<bool>) {
    let _ = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
}

async fn run_tls_http(
    listener: TcpListener,
    app: Router,
    acceptor: TlsAcceptor,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                let Ok((stream, _remote)) = accept_res else {
                    break;
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                let mut conn_shutdown = shutdown.clone();
                tokio::spawn(async move {
                    if *conn_shutdown.borrow() {
                        return;
                    }
                    let tls_stream = tokio::select! {
                        biased;
                        _ = conn_shutdown.changed() => return,
                        accept_res = tokio::time::timeout(
                            Duration::from_secs(10),
                            acceptor.accept(stream),
                        ) => match accept_res {
                            Ok(Ok(tls_stream)) => tls_stream,
                            _ => return,
                        },
                    };
                    let io = TokioIo::new(tls_stream);
                    let service = TowerToHyperService::new(app);
                    let _ = ConnBuilder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, service)
                        .await;
                });
            }
        }
    }
}

async fn ws_signaling_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<RelayState>>,
) -> Response {
    ws.on_upgrade(move |socket| handle_signaling_ws(socket, state))
}

async fn handle_signaling_ws(mut socket: WebSocket, state: Arc<RelayState>) {
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(128);
    let mut registered_peer: Option<PeerId> = None;
    let mut shutdown = state.shutdown.clone();

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            maybe_out = rx.recv() => {
                let Some(out_bytes) = maybe_out else {
                    break;
                };
                if socket.send(WsMessage::Binary(out_bytes.into())).await.is_err() {
                    break;
                }
            }
            maybe_in = socket.recv() => {
                match maybe_in {
                    Some(Ok(WsMessage::Binary(bytes))) => {
                        let Ok(msg) = ControlMessage::decode_prost(&bytes) else {
                            continue;
                        };
                        handle_control_message(
                            msg,
                            conn_id,
                            &tx,
                            &state,
                            &mut registered_peer,
                        ).await;
                    }
                    Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }

    if let Some(peer_id) = registered_peer {
        let mut hosts = state.online_hosts.write().await;
        if let Some(entry) = hosts.get(&peer_id) {
            if entry.conn_id == conn_id {
                hosts.remove(&peer_id);
            }
        }
    }

    let mut offers = state.pending_offers.write().await;
    offers.retain(|_, entry| entry.conn_id != conn_id);
}

async fn handle_control_message(
    msg: ControlMessage,
    conn_id: u64,
    tx: &mpsc::Sender<Vec<u8>>,
    state: &Arc<RelayState>,
    registered_peer: &mut Option<PeerId>,
) {
    match msg {
        ControlMessage::RegisterHost(reg) => {
            let reply = match parse_and_register(&state.registry, &reg) {
                Ok(peer_id) => {
                    state.online_hosts.write().await.insert(
                        peer_id.clone(),
                        PeerChannel {
                            conn_id,
                            tx: tx.clone(),
                        },
                    );
                    *registered_peer = Some(peer_id.clone());
                    ControlMessage::RegisterAck(RegisterAck {
                        peer_id: peer_id.as_str().to_owned(),
                    })
                }
                Err(RegistryError::PeerIdConflict { suggested }) => {
                    ControlMessage::PeerIdConflict(PeerIdConflict {
                        requested_peer_id: reg.peer_id,
                        suggested_peer_id: suggested.as_str().to_owned(),
                    })
                }
                Err(err) => ControlMessage::Disconnect(Disconnect {
                    reason: err.to_string(),
                }),
            };
            let _ = tx.send(reply.encode_prost()).await;
        }
        ControlMessage::SessionOffer(offer) => {
            let target_peer = PeerId::parse(&offer.target_peer_id).ok();
            let host_tx = match target_peer {
                Some(ref peer_id) => state
                    .online_hosts
                    .read()
                    .await
                    .get(peer_id)
                    .map(|entry| entry.tx.clone()),
                None => None,
            };

            let (Some(target_peer), Some(host_tx)) = (target_peer, host_tx) else {
                let offline = ControlMessage::PeerOffline(PeerOffline {
                    peer_id: offer.target_peer_id,
                    request_id: offer.request_id,
                });
                let _ = tx.send(offline.encode_prost()).await;
                return;
            };

            let correlation_key = (offer.request_id, offer.client_pubkey.clone());
            state.pending_offers.write().await.insert(
                correlation_key.clone(),
                PendingOffer {
                    conn_id,
                    target_peer_id: target_peer,
                    tx: tx.clone(),
                },
            );

            let encoded = ControlMessage::SessionOffer(offer.clone()).encode_prost();
            if host_tx.send(encoded).await.is_err() {
                state.pending_offers.write().await.remove(&correlation_key);
                let offline = ControlMessage::PeerOffline(PeerOffline {
                    peer_id: offer.target_peer_id,
                    request_id: offer.request_id,
                });
                let _ = tx.send(offline.encode_prost()).await;
            }
        }
        ControlMessage::SessionAnswer(answer) => {
            let key = (answer.request_id, answer.client_pubkey.clone());
            forward_host_reply(
                key,
                registered_peer.as_ref(),
                ControlMessage::SessionAnswer(answer).encode_prost(),
                state,
            )
            .await;
        }
        ControlMessage::HostBusy(busy) => {
            let key = (busy.request_id, busy.client_pubkey.clone());
            forward_host_reply(
                key,
                registered_peer.as_ref(),
                ControlMessage::HostBusy(busy).encode_prost(),
                state,
            )
            .await;
        }
        ControlMessage::Ping(ping) => {
            if let Some(peer_id) = registered_peer.as_ref() {
                let _ = state.registry.touch_heartbeat(peer_id);
            }
            let pong = ControlMessage::Pong(Pong {
                timestamp_us: ping.timestamp_us,
            });
            let _ = tx.send(pong.encode_prost()).await;
        }
        _ => {}
    }
}

async fn forward_host_reply(
    key: (u64, Vec<u8>),
    sender_peer: Option<&PeerId>,
    encoded: Vec<u8>,
    state: &Arc<RelayState>,
) {
    let Some(sender_peer) = sender_peer else {
        return;
    };
    let client_tx = {
        let mut offers = state.pending_offers.write().await;
        match offers.get(&key) {
            Some(entry) if &entry.target_peer_id == sender_peer => {
                offers.remove(&key).map(|removed| removed.tx)
            }
            _ => None,
        }
    };
    if let Some(client_tx) = client_tx {
        let _ = client_tx.send(encoded).await;
    }
}

fn parse_and_register(
    registry: &NodeRegistry,
    reg: &core_protocol::RegisterHost,
) -> Result<PeerId, RegistryError> {
    let peer_id = PeerId::parse(&reg.peer_id)?;
    let pubkey: [u8; 32] = reg
        .pubkey
        .as_slice()
        .try_into()
        .map_err(|_| RegistryError::InvalidSignature)?;
    let sig: [u8; 64] = reg
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| RegistryError::InvalidSignature)?;
    registry.register_signed_with_region(&peer_id, pubkey, sig, &reg.relay_region)
}

async fn ws_relay_handler(
    ws: WebSocketUpgrade,
    AxumPath(session_id): AxumPath<String>,
    State(state): State<Arc<RelayState>>,
) -> Response {
    let pairing = {
        let mut rooms = state.relay_rooms.lock().await;
        match rooms.remove(&session_id) {
            None => {
                let (peer1_tx, peer1_rx) = mpsc::channel::<Vec<u8>>(256);
                let (peer2_tx, peer2_rx) = mpsc::channel::<Vec<u8>>(256);
                rooms.insert(
                    session_id.clone(),
                    RelayRoom::Waiting { peer1_tx, peer2_rx },
                );
                Ok((peer2_tx, peer1_rx))
            }
            Some(RelayRoom::Waiting { peer1_tx, peer2_rx }) => {
                rooms.insert(session_id.clone(), RelayRoom::Paired);
                Ok((peer1_tx, peer2_rx))
            }
            Some(RelayRoom::Paired) => {
                rooms.insert(session_id.clone(), RelayRoom::Paired);
                Err(StatusCode::CONFLICT)
            }
        }
    };

    match pairing {
        Ok((outbound, inbound)) => ws.on_upgrade(move |socket| {
            handle_relay_ws(socket, session_id, state, outbound, inbound)
        }),
        Err(status) => (status, "relay session already paired").into_response(),
    }
}

async fn handle_relay_ws(
    mut socket: WebSocket,
    session_id: String,
    state: Arc<RelayState>,
    outbound: mpsc::Sender<Vec<u8>>,
    mut inbound: mpsc::Receiver<Vec<u8>>,
) {
    let mut shutdown = state.shutdown.clone();
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            maybe_out = inbound.recv() => {
                let Some(bytes) = maybe_out else {
                    break;
                };
                if socket.send(WsMessage::Binary(bytes.into())).await.is_err() {
                    break;
                }
            }
            maybe_in = socket.recv() => {
                match maybe_in {
                    Some(Ok(WsMessage::Binary(bytes))) => {
                        if outbound.send(bytes.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }

    state.relay_rooms.lock().await.remove(&session_id);
}
