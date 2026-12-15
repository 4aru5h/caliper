//! Reads what an open port says about itself.

use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use caliper_core::{Certificate, Service};
use caliper_crawler::tls::read_certificate;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::{Dial, Dialer, PATIENT, Port, Probe};

const PATIENCE: Duration = Duration::from_secs(3);
const MAX_PAGE_BYTES: u64 = 64 * 1024;

pub async fn inspect<D: Dial>(
    dialer: &Dialer<D>,
    mut stream: TcpStream,
    address: Ipv4Addr,
    port: Port,
) -> Service {
    let mut service = Service {
        port: port.number,
        name: port.name.to_owned(),
        banner: None,
        title: None,
        certificate: None,
        asks_for_login: false,
        inspected: false,
    };
    match port.probe {
        Probe::Quiet => service.inspected = true,
        Probe::Greeting => {
            let greeting = greeting(&mut stream).await;
            service.banner = greeting.and_then(|bytes| readable(port.number, &bytes));
            service.inspected = service.banner.is_some();
        }
        Probe::Http | Probe::Https => {
            let mut first = Some(stream);
            let mut path = "/".to_owned();
            // Many devices send the front page on to their login page.
            for _ in 0..2 {
                service.inspected = false;
                let stream = match first.take() {
                    Some(stream) => Ok(stream),
                    None => dialer.connect(address, port.number, PATIENT).await,
                };
                let Ok(mut stream) = stream else { break };
                let page = if port.probe == Probe::Https {
                    let Some((mut secure, certificate)) = secure(stream, address).await else {
                        break;
                    };
                    service.certificate = certificate;
                    fetch(&mut secure, address, &path).await
                } else {
                    fetch(&mut stream, address, &path).await
                };
                let Some(page) = page else { break };
                service.inspected = true;
                service.banner = page.server.or(service.banner.take());
                service.title = page.title;
                service.asks_for_login = page.asks_for_login;
                match page.moved_to {
                    Some(next) => path = next,
                    None => break,
                }
            }
        }
    }
    service
}

async fn greeting(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buffer = vec![0; 512];
    let length = timeout(PATIENCE, stream.read(&mut buffer))
        .await
        .ok()?
        .ok()?;
    buffer.truncate(length);
    (length > 0).then_some(buffer)
}

/// The greeting as text. It can hold anything, as it comes from the device.
fn readable(port: u16, greeting: &[u8]) -> Option<String> {
    // MySQL's starts with its length and protocol number 10, and its version
    // is followed by a zero. A refusal has 255 there, then a binary code.
    let text = if port == 3306 {
        if greeting.get(4) != Some(&0x0a) {
            return None;
        }
        greeting.get(5..)?.split(|byte| *byte == 0).next()?
    } else {
        greeting
    };
    let text: String = String::from_utf8_lossy(text)
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !c.is_control() && *c != char::REPLACEMENT_CHARACTER)
        .take(200)
        .collect();
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

struct Page {
    server: Option<String>,
    title: Option<String>,
    asks_for_login: bool,
    /// Another path on the same port.
    moved_to: Option<String>,
}

async fn fetch(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    address: Ipv4Addr,
    path: &str,
) -> Option<Page> {
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {address}\r\nUser-Agent: CaliperSecurityAudit\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
    );
    let mut response = Vec::new();
    let exchange = async {
        stream.write_all(request.as_bytes()).await?;
        stream.take(MAX_PAGE_BYTES).read_to_end(&mut response).await
    };
    // Some devices never close the connection, or close it rudely. What has
    // arrived by then is enough.
    let _ = timeout(PATIENCE, exchange).await;
    parse(&String::from_utf8_lossy(&response))
}

fn parse(response: &str) -> Option<Page> {
    if !response.starts_with("HTTP/") {
        return None;
    }
    let (head, body) = response
        .split_once("\r\n\r\n")
        .or_else(|| response.split_once("\n\n"))
        .unwrap_or((response, ""));
    let mut lines = head.lines();
    let status = lines.next()?.split(' ').nth(1)?;
    let header = |name: &str| {
        head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then_some(value.trim())
        })
    };
    let short = |text: &str| text.chars().take(200).collect::<String>();

    // Offsets in this match the original, as only ASCII letters change.
    let lower = body.to_ascii_lowercase();
    let title = lower.find("<title").and_then(|start| {
        let start = start + lower[start..].find('>')? + 1;
        let end = start + lower[start..].find("</title")?;
        let title = body[start..end].split_whitespace().collect::<Vec<_>>();
        Some(short(&title.join(" "))).filter(|title| !title.is_empty())
    });
    let has_password_field = ["type=\"password\"", "type='password'", "type=password"]
        .iter()
        .any(|field| lower.contains(field));
    let moved_to = header("location")
        .filter(|_| status.starts_with('3'))
        // Only paths, so that the next request goes to the same device.
        .filter(|path| path.starts_with('/') && !path.starts_with("//"))
        .filter(|path| path.len() < 500 && path.bytes().all(|byte| byte.is_ascii_graphic()))
        .map(str::to_owned);

    Some(Page {
        server: header("server").map(short),
        title,
        asks_for_login: has_password_field
            || (status == "401" && header("www-authenticate").is_some()),
        moved_to,
    })
}

type SecureStream = tokio_rustls::client::TlsStream<TcpStream>;

/// Sets up encryption and reads the certificate, whatever its state.
async fn secure(
    stream: TcpStream,
    address: Ipv4Addr,
) -> Option<(SecureStream, Option<Certificate>)> {
    let name = ServerName::IpAddress(std::net::IpAddr::V4(address).into());
    let connector = TlsConnector::from(ANY_CERTIFICATE.clone());
    let stream = timeout(PATIENCE, connector.connect(name, stream))
        .await
        .ok()?
        .ok()?;
    let certificate = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| read_certificate(chain.first()?.as_ref()));
    Some((stream, certificate))
}

static ANY_CERTIFICATE: LazyLock<Arc<ClientConfig>> = LazyLock::new(|| {
    let builder = ClientConfig::builder();
    let provider = builder.crypto_provider().clone();
    let config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Inspector(provider)))
        .with_no_client_auth();
    Arc::new(config)
});

/// Accepts every certificate.
///
/// Office devices rarely have one that can be verified, and the point is to
/// look at it. Nothing secret is sent over these connections.
#[derive(Debug)]
struct Inspector(Arc<CryptoProvider>);

impl ServerCertVerifier for Inspector {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        verify_tls12_signature(message, certificate, signature, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signature, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_are_read_without_trusting_them() {
        let page = parse("HTTP/1.1 200 OK\r\nServer: X\r\n\r\n<TITLE>\n Router\n Login </TITLE><input TYPE='password'>").unwrap();
        assert_eq!(page.server.as_deref(), Some("X"));
        assert_eq!(page.title.as_deref(), Some("Router Login"));
        assert!(page.asks_for_login);
        assert!(
            parse("HTTP/1.0 401 No\r\nWWW-Authenticate: Basic\r\n\r\n")
                .unwrap()
                .asks_for_login
        );
        // Titles with letters whose length changes when lowercased.
        let odd = parse("HTTP/1.1 200 OK\r\n\r\n\u{130}\u{130}<title>\u{130}x</title>").unwrap();
        assert_eq!(odd.title.as_deref(), Some("\u{130}x"));
        for odd in ["", "SSH-2.0-x", "HTTP/1.1", "HTTP/1.1 200 OK\r\n\r\n<title"] {
            assert!(parse(odd).is_none_or(|page| page.title.is_none()), "{odd}");
        }
    }

    #[test]
    fn only_paths_on_the_same_device_are_followed() {
        let moved = |to: &str| {
            let response = format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\n\r\n");
            parse(&response).unwrap().moved_to
        };
        assert_eq!(moved("/login.html").as_deref(), Some("/login.html"));
        for elsewhere in ["http://8.8.8.8/", "//8.8.8.8/", "login", "/a b", "/\u{1}"] {
            assert_eq!(moved(elsewhere), None, "{elsewhere}");
        }
    }

    #[test]
    fn greetings_become_plain_text() {
        assert_eq!(
            readable(22, b"SSH-2.0-OpenSSH_9.6\r\n").unwrap(),
            "SSH-2.0-OpenSSH_9.6"
        );
        assert_eq!(
            readable(3306, b"J\0\0\0\x0a5.7.44\0rest").unwrap(),
            "5.7.44"
        );
        assert_eq!(readable(23, b"\xff\xfd\x18\xff\xfd\x20"), None);
        assert_eq!(readable(3306, b"J\0"), None);
        let refused = b"\x17\0\0\0\xff\x6a\x04Host '10.0.0.9' is not allowed";
        assert_eq!(readable(3306, refused), None);
    }
}
