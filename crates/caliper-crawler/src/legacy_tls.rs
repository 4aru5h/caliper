//! Asks a server whether it still accepts old TLS versions and weak
//! ciphers, which `rustls` rightly refuses to speak.
//!
//! Each question is one hand-built ClientHello, as any old browser sends.
//! Only the server's first answer is read, and the connection is closed
//! before any key is agreed, so nothing is ever encrypted or sent after it.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const TLS_1_0: [u8; 2] = [0x03, 0x01];
const TLS_1_1: [u8; 2] = [0x03, 0x02];
const TLS_1_2: [u8; 2] = [0x03, 0x03];

/// Ordinary suites that a TLS 1.0 or 1.1 server would choose from.
const COMMON_SUITES: &[u16] = &[
    0xc02f, 0xc030, 0xc02b, 0xc02c, 0xc013, 0xc014, 0xc009, 0xc00a, 0x009c, 0x009d, 0x002f, 0x0035,
    0x000a,
];

/// Suites that are broken or give no real protection, by name.
pub const WEAK_SUITES: &[(u16, &str)] = &[
    (0x0005, "RC4-SHA"),
    (0x0004, "RC4-MD5"),
    (0xc011, "ECDHE-RSA-RC4-SHA"),
    (0xc007, "ECDHE-ECDSA-RC4-SHA"),
    (0x000a, "DES-CBC3-SHA (3DES)"),
    (0xc012, "ECDHE-RSA-DES-CBC3-SHA (3DES)"),
    (0xc008, "ECDHE-ECDSA-DES-CBC3-SHA (3DES)"),
    (0x0016, "EDH-RSA-DES-CBC3-SHA (3DES)"),
    (0x0009, "DES-CBC-SHA"),
    (0x0003, "EXP-RC4-MD5 (export)"),
    (0x0006, "EXP-RC2-CBC-MD5 (export)"),
    (0x0008, "EXP-DES-CBC-SHA (export)"),
    (0x0014, "EXP-EDH-RSA-DES-CBC-SHA (export)"),
    (0x0001, "NULL-MD5 (no encryption)"),
    (0x0002, "NULL-SHA (no encryption)"),
    (0x003b, "NULL-SHA256 (no encryption)"),
    (0x0018, "ADH-RC4-MD5 (anonymous)"),
    (0x0034, "ADH-AES128-SHA (anonymous)"),
];

/// What the server accepted.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Legacy {
    /// Such as `TLSv1.0`.
    pub protocols: Vec<String>,
    /// The weak suites it chose, by name.
    pub weak_ciphers: Vec<String>,
}

/// Asks `host`, at `address`, three questions at once: TLS 1.0, TLS 1.1,
/// and TLS 1.2 offering only weak suites. Only a server that chose a weak
/// suite is asked again, one question at a time, without the one it chose,
/// at most a few times.
pub async fn probe(host: &str, addresses: &[SocketAddr], patience: Duration) -> Legacy {
    let mut legacy = Legacy::default();
    let mut offered: Vec<u16> = WEAK_SUITES.iter().map(|(id, _)| *id).collect();
    let (tls_1_0, tls_1_1, mut weak) = tokio::join!(
        ask(host, addresses, TLS_1_0, COMMON_SUITES, patience),
        ask(host, addresses, TLS_1_1, COMMON_SUITES, patience),
        ask(host, addresses, TLS_1_2, &offered, patience),
    );
    for (answer, version, name) in [(tls_1_0, TLS_1_0, "TLSv1.0"), (tls_1_1, TLS_1_1, "TLSv1.1")] {
        if let Some((chosen_version, _)) = answer
            && chosen_version == version
        {
            legacy.protocols.push(name.to_owned());
        }
    }
    for attempt in 0..4 {
        if attempt > 0 {
            weak = ask(host, addresses, TLS_1_2, &offered, patience).await;
        }
        let Some((_, suite)) = weak else {
            break;
        };
        // A server may only choose a suite it was offered.
        let Some((_, name)) = WEAK_SUITES
            .iter()
            .find(|(id, _)| *id == suite && offered.contains(id))
        else {
            break;
        };
        legacy.weak_ciphers.push((*name).to_owned());
        offered.retain(|id| *id != suite);
        if offered.is_empty() {
            break;
        }
    }
    legacy
}

/// The version and suite in the server's ServerHello, if it sent one.
async fn ask(
    host: &str,
    addresses: &[SocketAddr],
    version: [u8; 2],
    suites: &[u16],
    patience: Duration,
) -> Option<([u8; 2], u16)> {
    let hello = client_hello(host, version, suites);
    let mut stream = crate::tls::connect(addresses, patience).await?;
    timeout(patience, stream.write_all(&hello))
        .await
        .ok()?
        .ok()?;
    let mut answer = Vec::with_capacity(512);
    let mut buffer = [0u8; 512];
    // The ServerHello comes first: its suite is within the first 78 bytes.
    // An alert is shorter, and anything else isn't TLS.
    loop {
        // A server that goes quiet after its hello has still answered.
        let Ok(Ok(read)) = timeout(patience, stream.read(&mut buffer)).await else {
            break;
        };
        if read == 0 {
            break;
        }
        answer.extend_from_slice(&buffer[..read]);
        if server_hello(&answer).is_some()
            || answer.len() >= 80
            || (answer.len() >= 7 && answer[0] != 0x16)
        {
            break;
        }
    }
    drop(stream);
    server_hello(&answer)
}

/// A ClientHello for `version`, offering `suites`, with the extensions that
/// servers need to answer: the host name, curves and signature algorithms.
pub fn client_hello(host: &str, version: [u8; 2], suites: &[u16]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&version);
    // Not secret: the connection ends before any key is made from it.
    body.extend((0..32u8).map(|i| i.wrapping_mul(37).wrapping_add(11)));
    body.push(0); // no session
    let suites_len = u16::try_from(suites.len() * 2).unwrap_or(0);
    body.extend_from_slice(&suites_len.to_be_bytes());
    for suite in suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // no compression

    let mut extensions = Vec::new();
    if host.parse::<std::net::IpAddr>().is_err() && host.len() < 250 {
        let name = host.as_bytes();
        let name_len = name.len() as u16;
        extension(&mut extensions, 0x0000, &{
            let mut data = Vec::new();
            data.extend_from_slice(&(name_len + 3).to_be_bytes());
            data.push(0);
            data.extend_from_slice(&name_len.to_be_bytes());
            data.extend_from_slice(name);
            data
        });
    }
    // x25519, secp256r1, secp384r1.
    extension(&mut extensions, 0x000a, &[0, 6, 0, 0x1d, 0, 0x17, 0, 0x18]);
    // Uncompressed points.
    extension(&mut extensions, 0x000b, &[1, 0]);
    if version == TLS_1_2 {
        // RSA and ECDSA with SHA-256, SHA-384 and SHA-1.
        extension(
            &mut extensions,
            0x000d,
            &[0, 12, 4, 1, 5, 1, 2, 1, 4, 3, 5, 3, 2, 3],
        );
    }
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = vec![1];
    let len = body.len() as u32;
    handshake.extend_from_slice(&len.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16];
    // Old servers expect the record layer to say TLS 1.0.
    record.extend_from_slice(&TLS_1_0);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// Reads the version and suite from a ServerHello. An alert, or anything
/// else, is `None`.
pub fn server_hello(answer: &[u8]) -> Option<([u8; 2], u16)> {
    // Record: type, version, length. Then the handshake: type, length.
    if answer.first() != Some(&0x16) || answer.get(5) != Some(&0x02) {
        return None;
    }
    let version = [*answer.get(9)?, *answer.get(10)?];
    // 32 random bytes, then the session ID.
    let session_len = *answer.get(43)? as usize;
    let at = 44 + session_len;
    let suite = u16::from_be_bytes([*answer.get(at)?, *answer.get(at + 1)?]);
    Some((version, suite))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A ServerHello for `version` and `suite`, as a server would send it.
    fn hello(version: [u8; 2], suite: u16) -> Vec<u8> {
        let mut body = version.to_vec();
        body.extend([7u8; 32]);
        body.push(0);
        body.extend(suite.to_be_bytes());
        body.push(0);
        let mut handshake = vec![2, 0, 0, body.len() as u8];
        handshake.extend(body);
        let mut record = vec![0x16, 3, 1, 0, handshake.len() as u8];
        record.extend(handshake);
        record
    }

    #[test]
    fn builds_a_hello_and_reads_the_answer() {
        let message = client_hello("shop.example", TLS_1_0, &[0x002f]);
        assert_eq!(&message[..3], &[0x16, 3, 1]);
        assert_eq!(message[5], 1, "a ClientHello");
        assert_eq!(&message[9..11], &TLS_1_0);
        let declared = u16::from_be_bytes([message[3], message[4]]) as usize;
        assert_eq!(declared, message.len() - 5);
        assert!(message.windows(12).any(|w| w == b"shop.example"));

        assert_eq!(
            server_hello(&hello(TLS_1_1, 0x002f)),
            Some((TLS_1_1, 0x002f))
        );
        // A protocol_version alert.
        assert_eq!(server_hello(&[0x15, 3, 1, 0, 2, 2, 70]), None);
        assert_eq!(server_hello(&[]), None);
    }

    /// A server that accepts TLS 1.0 and chooses 3DES when it is offered,
    /// but refuses TLS 1.1 and the other weak suites.
    async fn old_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 2048];
                    let read = stream.read(&mut buffer).await.unwrap_or(0);
                    let message = &buffer[..read];
                    let version = [message[9], message[10]];
                    let suites_len = u16::from_be_bytes([message[44], message[45]]) as usize;
                    let offers_3des = message[46..46 + suites_len]
                        .chunks(2)
                        .any(|suite| suite == [0x00, 0x0a]);
                    let answer = match version {
                        TLS_1_0 => hello(TLS_1_0, 0x002f),
                        TLS_1_2 if offers_3des => hello(TLS_1_2, 0x000a),
                        _ => vec![0x15, 3, 1, 0, 2, 2, 70],
                    };
                    let _ = stream.write_all(&answer).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn a_short_hello_counts_even_if_the_server_stays_silent_after_it() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0u8; 2048];
            let _ = stream.read(&mut buffer).await;
            stream.write_all(&hello(TLS_1_0, 0x002f)).await.unwrap();
            // Keeps the connection open without sending more.
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let started = std::time::Instant::now();
        let answer = ask(
            "127.0.0.1",
            &[local(port)],
            TLS_1_0,
            COMMON_SUITES,
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(answer, Some((TLS_1_0, 0x002f)));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "no wait for more"
        );
    }

    #[tokio::test]
    async fn finds_old_versions_and_weak_suites() {
        let port = old_server().await;
        let legacy = probe("127.0.0.1", &[local(port)], Duration::from_secs(2)).await;
        assert_eq!(legacy.protocols, ["TLSv1.0"]);
        assert_eq!(legacy.weak_ciphers, ["DES-CBC3-SHA (3DES)"]);
    }

    /// A port nothing listens on, which refuses connections at once.
    async fn closed_port() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        address
    }

    /// On a dual-stack network the first address (often IPv6) can be dead.
    /// The probe falls back to the next one from the same lookup.
    #[tokio::test]
    async fn a_dead_first_address_falls_back_to_the_next() {
        let dead = closed_port().await;
        let port = old_server().await;
        let legacy = probe("127.0.0.1", &[dead, local(port)], Duration::from_secs(2)).await;
        assert_eq!(legacy.protocols, ["TLSv1.0"]);
        assert_eq!(legacy.weak_ciphers, ["DES-CBC3-SHA (3DES)"]);
        assert!(
            crate::tls::connect(&[dead], Duration::from_secs(2))
                .await
                .is_none()
        );
        assert!(
            crate::tls::connect(&[], Duration::from_secs(2))
                .await
                .is_none()
        );
    }

    fn local(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// A server that answers nothing for a while: the three first questions
    /// wait side by side, so the probe takes one wait, not three.
    #[tokio::test]
    async fn the_first_three_questions_are_asked_at_once() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = connections.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 2048];
                    let _ = stream.read(&mut buffer).await;
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    let _ = stream.write_all(&[0x15, 3, 1, 0, 2, 2, 70]).await;
                });
            }
        });
        let started = std::time::Instant::now();
        let legacy = probe("127.0.0.1", &[local(port)], Duration::from_secs(2)).await;
        let took = started.elapsed();
        assert_eq!(legacy, Legacy::default());
        assert_eq!(
            connections.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "no weak suite was chosen, so nothing is asked again"
        );
        assert!(took < Duration::from_millis(1100), "took {took:?}");
    }
}
