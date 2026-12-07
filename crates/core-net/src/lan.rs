//! LAN mDNS service advertisement/discovery and zero-server direct TCP transport listener.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use core_crypto::DeviceIdentity;
use core_protocol::PeerId;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::net::TcpListener;

use crate::transport::{accept_lan_stream, PeerConnection};
use crate::NetError;

/// mDNS service type advertised by LAN hosts.
pub const MDNS_SERVICE_TYPE: &str = "_unifiedstream._tcp.local.";

/// Peer discovered on the local network via mDNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    pub peer_id: PeerId,
    pub addrs: Vec<SocketAddr>,
}

/// Advertises a host's `PeerId` and LAN TCP port over mDNS (`_unifiedstream._tcp.local.`).
pub struct LanAdvertiser {
    daemon: ServiceDaemon,
    fullname: String,
}

impl LanAdvertiser {
    /// Starts advertising `peer_id` on `port` over LAN mDNS.
    pub fn advertise(peer_id: &PeerId, port: u16) -> Result<Self, NetError> {
        let daemon = ServiceDaemon::new().map_err(|e| NetError::Mdns(e.to_string()))?;
        let host_name = format!("{}.local.", peer_id.as_str());
        let properties = [("peer_id", peer_id.as_str())];
        let service_info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            peer_id.as_str(),
            &host_name,
            "",
            port,
            &properties[..],
        )
        .map_err(|e| NetError::Mdns(e.to_string()))?
        .enable_addr_auto();

        let fullname = service_info.get_fullname().to_owned();
        daemon
            .register(service_info)
            .map_err(|e| NetError::Mdns(e.to_string()))?;

        Ok(Self { daemon, fullname })
    }

    /// Unregisters the mDNS service and shuts down the daemon.
    pub fn shutdown(self) {
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
    }
}

/// Discovers LAN hosts advertising `_unifiedstream._tcp.local.` via mDNS.
pub struct LanDiscovery {
    daemon: ServiceDaemon,
}

impl LanDiscovery {
    /// Creates a new mDNS discovery daemon.
    pub fn new() -> Result<Self, NetError> {
        let daemon = ServiceDaemon::new().map_err(|e| NetError::Mdns(e.to_string()))?;
        Ok(Self { daemon })
    }

    /// Browses the LAN for up to `timeout` and returns all resolved [`DiscoveredPeer`] entries.
    pub async fn discover(&self, timeout: Duration) -> Result<Vec<DiscoveredPeer>, NetError> {
        let rx = self
            .daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| NetError::Mdns(e.to_string()))?;

        let found = tokio::task::spawn_blocking(move || {
            let mut peers = Vec::new();
            let deadline = std::time::Instant::now() + timeout;
            while let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) {
                match rx.recv_timeout(remaining) {
                    Ok(ServiceEvent::ServiceResolved(info)) => {
                        let peer_id_str = info
                            .get_property_val_str("peer_id")
                            .map(str::to_owned)
                            .unwrap_or_else(|| {
                                info.get_fullname()
                                    .split('.')
                                    .next()
                                    .unwrap_or_default()
                                    .to_owned()
                            });
                        if let Ok(peer_id) = PeerId::parse(&peer_id_str) {
                            let port = info.get_port();
                            let addrs: Vec<SocketAddr> = info
                                .get_addresses()
                                .iter()
                                .map(|scoped_ip| {
                                    let ip: IpAddr = scoped_ip.to_ip_addr();
                                    SocketAddr::new(ip, port)
                                })
                                .collect();
                            if !addrs.is_empty() {
                                peers.push(DiscoveredPeer { peer_id, addrs });
                            }
                        }
                    }
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
            peers
        })
        .await
        .map_err(|e| NetError::Mdns(e.to_string()))?;

        let _ = self.daemon.stop_browse(MDNS_SERVICE_TYPE);
        Ok(found)
    }

    /// Shuts down the mDNS discovery daemon.
    pub fn shutdown(self) {
        let _ = self.daemon.shutdown();
    }
}

/// Zero-server TCP listener for direct LAN [`PeerConnection`] acceptance.
pub struct HostLanListener {
    listener: TcpListener,
}

impl HostLanListener {
    /// Binds a direct LAN TCP listener on `addr`.
    pub async fn bind(addr: SocketAddr) -> Result<Self, NetError> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self { listener })
    }

    /// Returns the actual bound local socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, NetError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accepts one incoming direct LAN connection and completes the `X25519` + `Ed25519` handshake.
    pub async fn accept(&self, identity: &DeviceIdentity) -> Result<PeerConnection, NetError> {
        let (stream, _peer_addr) = self.listener.accept().await?;
        let _ = stream.set_nodelay(true);
        accept_lan_stream(stream, identity).await
    }
}
