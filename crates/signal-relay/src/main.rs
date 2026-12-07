use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use signal_relay::SignalRelayServer;
use tokio_rustls::TlsAcceptor;

struct CliConfig {
    ws_addr: SocketAddr,
    stun_addr: SocketAddr,
    db_path: PathBuf,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
}

impl CliConfig {
    fn from_args() -> Result<Self> {
        let mut ws_addr: SocketAddr = "0.0.0.0:443".parse()?;
        let mut stun_addr: SocketAddr = "0.0.0.0:3478".parse()?;
        let mut db_path = PathBuf::from("signal-relay.sqlite");
        let mut tls_cert: Option<PathBuf> = None;
        let mut tls_key: Option<PathBuf> = None;

        let mut args = std::env::args().skip(1);
        while let Some(flag) = args.next() {
            match flag.as_str() {
                "--ws-addr" => {
                    let val = args.next().context("missing value for --ws-addr")?;
                    ws_addr = val.parse().context("invalid --ws-addr")?;
                }
                "--stun-addr" => {
                    let val = args.next().context("missing value for --stun-addr")?;
                    stun_addr = val.parse().context("invalid --stun-addr")?;
                }
                "--db" => {
                    let val = args.next().context("missing value for --db")?;
                    db_path = PathBuf::from(val);
                }
                "--tls-cert" => {
                    let val = args.next().context("missing value for --tls-cert")?;
                    tls_cert = Some(PathBuf::from(val));
                }
                "--tls-key" => {
                    let val = args.next().context("missing value for --tls-key")?;
                    tls_key = Some(PathBuf::from(val));
                }
                other => bail!("unknown argument: {other}"),
            }
        }

        Ok(Self {
            ws_addr,
            stun_addr,
            db_path,
            tls_cert,
            tls_key,
        })
    }
}

fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor> {
    let cert_file = File::open(cert_path)
        .with_context(|| format!("failed to open TLS cert {}", cert_path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("failed to parse PEM certificates")?;
    if certs.is_empty() {
        bail!("no certificates found in {}", cert_path.display());
    }

    let key_file = File::open(key_path)
        .with_context(|| format!("failed to open TLS key {}", key_path.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("failed to parse PEM private key")?
        .context("no private key found in key file")?;

    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("invalid TLS certificate or private key")?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[tokio::main]
async fn main() -> Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cfg = CliConfig::from_args()?;
    let tls = match (cfg.tls_cert.as_deref(), cfg.tls_key.as_deref()) {
        (Some(cert), Some(key)) => Some(load_tls_acceptor(cert, key)?),
        (None, None) => None,
        _ => bail!("both --tls-cert and --tls-key must be provided together"),
    };

    let running = SignalRelayServer::start(cfg.ws_addr, cfg.stun_addr, tls, &cfg.db_path).await?;
    eprintln!(
        "signal-relay listening: ws={}, stun={}",
        running.ws_addr(),
        running.stun_addr()
    );

    tokio::signal::ctrl_c().await?;
    running.shutdown().await;
    Ok(())
}
