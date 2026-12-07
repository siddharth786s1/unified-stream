//! WebSocket signaling and TLS 443 binary relay client.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use core_protocol::ControlMessage;
use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{client_async, WebSocketStream};

use crate::NetError;

/// Transport stream backing a signaling or relay WebSocket (`ws://` or `wss://`).
pub enum RelayIoStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for RelayIoStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RelayIoStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Async WebSocket stream over plain TCP or `rustls` TLS.
pub type WsStream = WebSocketStream<RelayIoStream>;

/// Connects to a signaling (`/ws`) or binary relay (`/relay/{session_id}`) WebSocket endpoint.
///
/// When `url` uses `wss://` and `pinned_server_key` is non-zero, the server's leaf certificate
/// SHA-256 digest is pinned against `pinned_server_key`.
pub async fn connect_ws(
    url: &str,
    pinned_server_key: &[u8; 32],
    custom_tls: Option<Arc<ClientConfig>>,
) -> Result<WsStream, NetError> {
    let (is_tls, host, port) = parse_ws_target(url)?;
    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    let _ = tcp.set_nodelay(true);

    let io = if is_tls {
        let cfg = match custom_tls {
            Some(c) => c,
            None => build_tls_config(pinned_server_key)?,
        };
        let connector = TlsConnector::from(cfg);
        let server_name = ServerName::try_from(host)
            .map_err(|e| NetError::Tls(format!("invalid TLS server name: {e}")))?;
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| NetError::Tls(format!("TLS handshake failed: {e}")))?;
        RelayIoStream::Tls(Box::new(tls_stream))
    } else {
        RelayIoStream::Plain(tcp)
    };

    let (ws, _resp) = client_async(url, io)
        .await
        .map_err(|e| NetError::Signaling(format!("WebSocket handshake to {url} failed: {e}")))?;
    Ok(ws)
}

fn parse_ws_target(url: &str) -> Result<(bool, String, u16), NetError> {
    let (is_tls, rest, default_port) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r, 443u16)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r, 80u16)
    } else {
        return Err(NetError::Signaling(format!(
            "unsupported WebSocket URL scheme: {url}"
        )));
    };

    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(bracket_end) = authority.strip_prefix('[').and_then(|s| s.find(']')) {
        let host = &authority[1..=bracket_end];
        let after = &authority[bracket_end + 2..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| NetError::Signaling(format!("invalid port in URL: {url}")))?
        } else {
            default_port
        };
        return Ok((is_tls, host.to_owned(), port));
    }

    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| NetError::Signaling(format!("invalid port in URL: {url}")))?;
        Ok((is_tls, host.to_owned(), port))
    } else {
        Ok((is_tls, authority.to_owned(), default_port))
    }
}

/// Sends a Prost-encoded [`ControlMessage`] as a binary WebSocket frame.
pub async fn send_control(ws: &mut WsStream, msg: &ControlMessage) -> Result<(), NetError> {
    let bytes = msg.encode_prost();
    ws.send(WsMessage::Binary(bytes.into()))
        .await
        .map_err(|e| NetError::Signaling(format!("WebSocket send failed: {e}")))
}

/// Receives and decodes the next Prost [`ControlMessage`] from `ws`.
pub async fn recv_control(ws: &mut WsStream) -> Result<ControlMessage, NetError> {
    loop {
        match ws.next().await {
            Some(Ok(WsMessage::Binary(bytes))) => {
                return Ok(ControlMessage::decode_prost(&bytes)?);
            }
            Some(Ok(WsMessage::Ping(_))) | Some(Ok(WsMessage::Pong(_))) => continue,
            Some(Ok(WsMessage::Close(_))) | None => return Err(NetError::Disconnected),
            Some(Ok(other)) => {
                return Err(NetError::Signaling(format!(
                    "unexpected WebSocket frame on signaling channel: {other:?}"
                )));
            }
            Some(Err(e)) => return Err(NetError::Signaling(format!("WebSocket recv failed: {e}"))),
        }
    }
}

/// Derives the `/relay/{session_id}` WebSocket URL from a `/ws` signaling URL.
pub fn relay_url_from_signal(signal_url: &str, session_id: &str) -> Result<String, NetError> {
    let base = signal_url.trim_end_matches('/');
    let prefix = base.strip_suffix("/ws").unwrap_or(base);
    Ok(format!("{prefix}/relay/{session_id}"))
}

fn build_tls_config(pinned_server_key: &[u8; 32]) -> Result<Arc<ClientConfig>, NetError> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    if *pinned_server_key != [0u8; 32] {
        let verifier = Arc::new(PinnedCertVerifier {
            expected_sha256: *pinned_server_key,
            provider: provider.clone(),
        });
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        return Ok(Arc::new(cfg));
    }

    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| NetError::Tls(e.to_string()))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if digest == self.expected_sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::General(
                "server certificate SHA-256 did not match pinned key".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
