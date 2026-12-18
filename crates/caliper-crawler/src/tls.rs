//! Pure-Rust TLS handshake probe capturing negotiated protocol and leaf certificate metadata.

use std::net::SocketAddr;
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
///
/// The address is looked up once. The ordinary handshake runs side by side
/// with the questions about old versions and weak suites (see
/// [`crate::legacy_tls`]), so the probe takes about as long as the slowest
/// of them instead of all of them in turn.
pub async fn probe_tls(url: &Url, connect_timeout: Duration) -> Option<TlsInfo> {
    if url.scheme() != "https" {
        return None;
    }
    let host = url.host_str()?;
    let port = url.port_or_known_default().unwrap_or(443);
    let addresses = resolve(host, port, connect_timeout).await;
    if addresses.is_empty() {
        return None;
    }

    // Servers that ignore old hellos would otherwise hold the scan up.
    let patience = connect_timeout.min(Duration::from_secs(5));
    let (handshake, legacy) = tokio::join!(
        handshake(host, &addresses, connect_timeout),
        crate::legacy_tls::probe(host, &addresses, patience),
    );
    let (protocol, chain) = handshake?;
    let leaf = chain.first()?;
    Some(TlsInfo {
        protocol,
        certificate_issuer: leaf.issuer.clone(),
        certificate_expires_at: leaf.expires_at,
        chain,
        legacy_protocols: legacy.protocols,
        weak_ciphers: legacy.weak_ciphers,
    })
}

/// Addresses tried for one host, so a dead one doesn't hold the probe up.
const MAX_ADDRESSES: usize = 4;

/// The addresses `host` resolves to, in the resolver's order (often IPv6
/// first), from one lookup. Empty if it didn't resolve.
pub(crate) async fn resolve(host: &str, port: u16, patience: Duration) -> Vec<SocketAddr> {
    let Ok(Ok(found)) = timeout(patience, tokio::net::lookup_host((host, port))).await else {
        return Vec::new();
    };
    let mut addresses: Vec<SocketAddr> = Vec::new();
    for address in found {
        if !addresses.contains(&address) && addresses.len() < MAX_ADDRESSES {
            addresses.push(address);
        }
    }
    addresses
}

/// A connection to the first of `addresses` that accepts one. Each gets its
/// own `patience`, so an unreachable IPv6 address on a dual-stack network
/// falls back to IPv4 instead of failing the whole probe.
pub(crate) async fn connect(addresses: &[SocketAddr], patience: Duration) -> Option<TcpStream> {
    for address in addresses {
        if let Ok(Ok(stream)) = timeout(patience, TcpStream::connect(address)).await {
            return Some(stream);
        }
    }
    None
}

/// An ordinary, verified rustls handshake: the version agreed and the
/// certificates sent.
async fn handshake(
    host: &str,
    addresses: &[SocketAddr],
    connect_timeout: Duration,
) -> Option<(String, Vec<Certificate>)> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let server_name = ServerName::try_from(host.to_string()).ok()?;
    let tcp = connect(addresses, connect_timeout).await?;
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
    Some((protocol, chain))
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

/// Reads the certificate that `host` presents, whether or not it is valid,
/// so that an expired or untrusted one can be described. Only a handshake
/// is made: nothing is sent over the connection.
pub async fn peek_certificate(
    host: &str,
    port: u16,
    patience: Duration,
) -> Result<Certificate, String> {
    let name = ServerName::try_from(host.to_owned()).map_err(|_| "not a host name".to_owned())?;
    let connector = TlsConnector::from(ANY_CERTIFICATE.clone());
    let tcp = timeout(patience, TcpStream::connect((host, port)))
        .await
        .map_err(|_| "no answer".to_owned())?
        .map_err(|error| error.to_string())?;
    let stream = timeout(patience, connector.connect(name, tcp))
        .await
        .map_err(|_| "no answer to the handshake".to_owned())?
        .map_err(|error| error.to_string())?;
    let (_, connection) = stream.get_ref();
    connection
        .peer_certificates()
        .and_then(|chain| read_certificate(chain.first()?.as_ref()))
        .ok_or_else(|| "no readable certificate".to_owned())
}

static ANY_CERTIFICATE: std::sync::LazyLock<Arc<ClientConfig>> = std::sync::LazyLock::new(|| {
    let builder = ClientConfig::builder();
    let provider = builder.crypto_provider().clone();
    let config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    Arc::new(config)
});

/// Accepts every certificate, so that it can be read. Signatures are still
/// checked, and nothing secret is ever sent over these connections.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, certificate, signature, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, certificate, signature, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
