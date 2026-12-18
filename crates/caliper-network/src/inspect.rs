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
        Probe::Smb => {
            service.banner = smb_security(&mut stream).await;
            service.inspected = service.banner.is_some();
        }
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
                service.banner = page.product.or(page.server).or(service.banner.take());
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
    /// A database that describes itself on its front page, such as
    /// `Elasticsearch 7.10.2`, which it does only without a password.
    product: Option<String>,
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

    let product = status
        .starts_with('2')
        .then(|| self_description(body))
        .flatten();
    Some(Page {
        product,
        server: header("server").map(short),
        title,
        asks_for_login: has_password_field
            || (status == "401" && header("www-authenticate").is_some()),
        moved_to,
    })
}

/// What a search database's or document store's front page says it is.
fn self_description(body: &str) -> Option<String> {
    let value = |name: &str| {
        let at = body.find(&format!("\"{name}\""))?;
        let rest = body[at..]
            .split_once(':')?
            .1
            .trim_start()
            .strip_prefix('"')?;
        let end = rest.find('"')?;
        let value = &rest[..end];
        (value.len() < 40
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
        .then(|| value.to_owned())
    };
    if body.contains("You Know, for Search") {
        let version = value("number").map(|v| format!(" {v}")).unwrap_or_default();
        return Some(format!(
            "Elasticsearch{version} (answers without a password)"
        ));
    }
    if body.contains("\"couchdb\"") && body.contains("Welcome") {
        let version = value("version")
            .map(|v| format!(" {v}"))
            .unwrap_or_default();
        return Some(format!("CouchDB{version} (answers without a password)"));
    }
    if body.contains("\"tagline\"") && body.contains("OpenSearch") {
        let version = value("number").map(|v| format!(" {v}")).unwrap_or_default();
        return Some(format!("OpenSearch{version} (answers without a password)"));
    }
    None
}

/// An SMB2 NEGOTIATE request offering SMB 2.0.2 to 3.0.2: the first message
/// of every Windows file sharing connection. It asks which version the
/// server speaks and whether it requires signing, and logs in to nothing.
pub fn smb_negotiate() -> Vec<u8> {
    let mut smb = Vec::with_capacity(108);
    // SMB2 header, 64 bytes.
    smb.extend_from_slice(&[0xfe, b'S', b'M', b'B']);
    smb.extend_from_slice(&64u16.to_le_bytes()); // structure size
    smb.extend_from_slice(&[0; 2]); // credit charge
    smb.extend_from_slice(&[0; 4]); // status
    smb.extend_from_slice(&[0; 2]); // command: NEGOTIATE
    smb.extend_from_slice(&1u16.to_le_bytes()); // credits requested
    smb.extend_from_slice(&[0; 4]); // flags
    smb.extend_from_slice(&[0; 4]); // next command
    smb.extend_from_slice(&[0; 8]); // message ID
    smb.extend_from_slice(&[0; 4]); // process ID
    smb.extend_from_slice(&[0; 4]); // tree ID
    smb.extend_from_slice(&[0; 8]); // session ID
    smb.extend_from_slice(&[0; 16]); // signature
    // NEGOTIATE request.
    let dialects: [u16; 4] = [0x0202, 0x0210, 0x0300, 0x0302];
    smb.extend_from_slice(&36u16.to_le_bytes());
    smb.extend_from_slice(&(dialects.len() as u16).to_le_bytes());
    smb.extend_from_slice(&1u16.to_le_bytes()); // signing enabled
    smb.extend_from_slice(&[0; 2]);
    smb.extend_from_slice(&[0; 4]); // capabilities
    smb.extend_from_slice(b"CaliperAuditGuid"); // client GUID, 16 bytes
    smb.extend_from_slice(&[0; 8]);
    for dialect in dialects {
        smb.extend_from_slice(&dialect.to_le_bytes());
    }
    // NetBIOS session header: zero, then a 3-byte length.
    let mut message = vec![0];
    message.extend_from_slice(&(smb.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&smb);
    message
}

/// The version and signing rule in a NEGOTIATE response, as a banner.
pub fn smb_banner(response: &[u8]) -> Option<String> {
    if response.get(4..8)? != [0xfe, b'S', b'M', b'B'] {
        return None;
    }
    // A failed status means no answer to judge.
    if response.get(12..16)? != [0, 0, 0, 0] {
        return None;
    }
    // A NEGOTIATE response's body always declares a size of 65.
    if response.get(68..70)? != [65, 0] {
        return None;
    }
    let mode = u16::from_le_bytes([*response.get(70)?, *response.get(71)?]);
    let dialect = u16::from_le_bytes([*response.get(72)?, *response.get(73)?]);
    let version = match dialect {
        0x0202 => "2.0.2",
        0x0210 => "2.1",
        0x0300 => "3.0",
        0x0302 => "3.0.2",
        0x0311 => "3.1.1",
        _ => "2 or later",
    };
    let signing = if mode & 0x02 != 0 {
        "signing required"
    } else {
        "signing not required"
    };
    Some(format!("SMB {version}, {signing}"))
}

async fn smb_security(stream: &mut TcpStream) -> Option<String> {
    let mut response = vec![0u8; 512];
    let exchange = async {
        stream.write_all(&smb_negotiate()).await?;
        stream.read(&mut response).await
    };
    let length = timeout(PATIENCE, exchange).await.ok()?.ok()?;
    response.truncate(length);
    smb_banner(&response)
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

    #[test]
    fn asks_file_sharing_about_signing_only() {
        let request = smb_negotiate();
        let length = u32::from_be_bytes([0, request[1], request[2], request[3]]) as usize;
        assert_eq!(length, request.len() - 4);
        assert_eq!(&request[4..8], b"\xfeSMB");
        assert_eq!(&request[16..18], &[0, 0], "NEGOTIATE, nothing else");

        let response = |mode: u16, dialect: u16, status: u8| {
            let mut bytes = vec![0, 0, 0, 0x80];
            bytes.extend_from_slice(b"\xfeSMB");
            bytes.extend_from_slice(&[64, 0, 0, 0, status, 0, 0, 0]);
            bytes.resize(68, 0);
            bytes.extend_from_slice(&65u16.to_le_bytes());
            bytes.extend_from_slice(&mode.to_le_bytes());
            bytes.extend_from_slice(&dialect.to_le_bytes());
            bytes
        };
        assert_eq!(
            smb_banner(&response(1, 0x0302, 0)).as_deref(),
            Some("SMB 3.0.2, signing not required")
        );
        assert_eq!(
            smb_banner(&response(3, 0x0210, 0)).as_deref(),
            Some("SMB 2.1, signing required")
        );
        assert_eq!(smb_banner(&response(1, 0x0302, 0x22)), None, "an error");
        let mut other = response(1, 0x0302, 0);
        other[68] = 9;
        assert_eq!(smb_banner(&other), None, "not a NEGOTIATE response");
        assert_eq!(smb_banner(b"\x83\0\0\x01\x8f"), None);
    }

    #[test]
    fn recognizes_databases_that_answer_without_a_password() {
        let elastic = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n{\n  \"name\" : \"node-1\",\n  \"version\" : {\n    \"number\" : \"7.10.2\"\n  },\n  \"tagline\" : \"You Know, for Search\"\n}";
        let page = parse(elastic).unwrap();
        assert_eq!(
            page.product.as_deref(),
            Some("Elasticsearch 7.10.2 (answers without a password)")
        );
        let couch = "HTTP/1.1 200 OK\r\n\r\n{\"couchdb\":\"Welcome\",\"version\":\"3.3.2\"}";
        assert_eq!(
            parse(couch).unwrap().product.as_deref(),
            Some("CouchDB 3.3.2 (answers without a password)")
        );
        let locked = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\n\r\n{\"tagline\":\"You Know, for Search\"}";
        let page = parse(locked).unwrap();
        assert!(page.product.is_none() && page.asks_for_login);
    }
}
