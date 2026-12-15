//! Pure-Rust TLS handshake probe capturing negotiated protocol and leaf certificate metadata.

use std::sync::Arc;
use std::time::Duration;

use caliper_core::{Certificate, TlsInfo};
use chrono::DateTime;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ProtocolVersion, RootCertStore};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Performs a single read-only TLS handshake against an `https://` target to extract
/// the negotiated TLS protocol version, leaf certificate issuer, and expiration timestamp.
pub async fn probe_tls(url: &Url, connect_timeout: Duration) -> Option<TlsInfo> {
    if url.scheme() != "https" {
        return None;
    }
    let host = url.host_str()?;
    let port = url.port_or_known_default().unwrap_or(443);

    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let server_name = ServerName::try_from(host.to_string()).ok()?;
    let tcp = timeout(connect_timeout, TcpStream::connect((host, port)))
        .await
        .ok()?
        .ok()?;
    let tls_stream = timeout(connect_timeout, connector.connect(server_name, tcp))
        .await
        .ok()?
        .ok()?;

    let (_, conn) = tls_stream.get_ref();
    let protocol = match conn.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => "TLSv1.3".to_string(),
        Some(ProtocolVersion::TLSv1_2) => "TLSv1.2".to_string(),
        Some(ProtocolVersion::TLSv1_1) => "TLSv1.1".to_string(),
        Some(ProtocolVersion::TLSv1_0) => "TLSv1.0".to_string(),
        Some(other) => format!("{other:?}"),
        None => "Unknown".to_string(),
    };

    let chain: Vec<_> = conn
        .peer_certificates()?
        .iter()
        .map_while(|der| read_certificate(der.as_ref()))
        .collect();
    let leaf = chain.first()?;

    Some(TlsInfo {
        protocol,
        certificate_issuer: leaf.issuer.clone(),
        certificate_expires_at: leaf.expires_at,
        chain,
    })
}

/// Reads the parts of a certificate that matter to people.
pub fn read_certificate(der: &[u8]) -> Option<Certificate> {
    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    let expires = certificate.validity().not_after.timestamp();
    Some(Certificate {
        subject: certificate.subject().to_string(),
        issuer: certificate.issuer().to_string(),
        expires_at: DateTime::from_timestamp(expires, 0)?,
    })
}
