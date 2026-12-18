use std::collections::HashMap;
use std::sync::Mutex as StdMutex;
use std::time::Instant;

use caliper_core::{Finding, Location};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;

/// Records every connection, and how many there were at once. Those to a
/// known port go to a service on this computer, and the others to nothing.
#[derive(Default)]
struct Watcher {
    /// Where to send connections for a port, or `None` to refuse them.
    services: HashMap<u16, Option<SocketAddrV4>>,
    seen: StdMutex<Vec<SocketAddrV4>>,
    active: StdMutex<HashMap<Ipv4Addr, usize>>,
    most: StdMutex<(usize, usize)>,
    slow: bool,
}

impl Dial for Arc<Watcher> {
    async fn dial(&self, address: SocketAddrV4) -> io::Result<TcpStream> {
        self.seen.lock().unwrap().push(address);
        if self.slow {
            {
                let mut active = self.active.lock().unwrap();
                *active.entry(*address.ip()).or_default() += 1;
                let mut most = self.most.lock().unwrap();
                most.0 = most.0.max(active.values().sum());
                most.1 = most.1.max(active[address.ip()]);
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
            *self.active.lock().unwrap().get_mut(address.ip()).unwrap() -= 1;
        }
        match self.services.get(&address.port()) {
            Some(Some(real)) => TcpStream::connect(real).await,
            Some(None) => Err(ErrorKind::ConnectionRefused.into()),
            None => Err(ErrorKind::TimedOut.into()),
        }
    }
}

async fn run_with(range: &str, watcher: &Arc<Watcher>) -> (NetworkRange, NetworkSnapshot) {
    let range: NetworkRange = range.parse().unwrap();
    let ports: Arc<[Port]> = PORTS.into();
    let jobs = range.addresses().map(|a| (a, ports.clone())).collect();
    let scan = run(range, jobs, watcher.clone(), &mut |_| {}).await;
    (range, scan)
}

/// A service that says `greeting`, then records what it is sent.
async fn service(
    greeting: &'static str,
    reply: &'static str,
) -> (SocketAddrV4, Arc<StdMutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let received = Arc::new(StdMutex::new(Vec::new()));
    let log = received.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let _ = stream.write_all(greeting.as_bytes()).await;
                let mut buffer = [0; 1024];
                while let Ok(length @ 1..) = stream.read(&mut buffer).await {
                    log.lock().unwrap().extend_from_slice(&buffer[..length]);
                    if !reply.is_empty() {
                        let _ = stream.write_all(reply.as_bytes()).await;
                        break;
                    }
                }
            });
        }
    });
    (address, received)
}

#[tokio::test]
async fn addresses_outside_the_range_are_never_contacted() {
    for (range, expected) in [
        ("192.168.7.9", vec![[192, 168, 7, 9]]),
        ("10.1.2.4/30", vec![[10, 1, 2, 5], [10, 1, 2, 6]]),
        ("8.8.8.8", vec![[8, 8, 8, 8]]),
    ] {
        let watcher = Arc::new(Watcher::default());
        let (_, scan) = run_with(range, &watcher).await;
        let seen: BTreeSet<_> = watcher
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|a| *a.ip())
            .collect();
        let expected: BTreeSet<_> = expected.into_iter().map(Ipv4Addr::from).collect();
        assert_eq!(seen, expected, "{range}");
        assert_eq!(scan.devices, []);
    }
}

#[tokio::test]
async fn the_dialer_refuses_addresses_outside_the_range() {
    let watcher = Arc::new(Watcher::default());
    let range = "192.168.1.0/24".parse().unwrap();
    let dialer = Dialer {
        range,
        dial: watcher.clone(),
    };
    for outside in [[192, 168, 2, 1], [8, 8, 8, 8], [192, 168, 0, 255]] {
        let error = dialer
            .connect(outside.into(), 80, PATIENT)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }
    assert_eq!(watcher.seen.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn a_device_cannot_send_the_scan_elsewhere() {
    let elsewhere = "HTTP/1.1 302 Found\r\nLocation: http://8.8.8.8/\r\n\r\n";
    let (web, _) = service("", elsewhere).await;
    let mut watcher = Watcher::default();
    watcher.services.insert(80, Some(web));
    let watcher = Arc::new(watcher);
    run_with("192.168.1.1", &watcher).await;
    let seen = watcher.seen.lock().unwrap();
    assert!(seen.iter().all(|a| a.ip().octets() == [192, 168, 1, 1]));
    assert_eq!(seen.iter().filter(|a| a.port() == 80).count(), 1);
}

#[test]
fn rechecks_leave_out_what_is_not_allowed() {
    let range: NetworkRange = "192.168.1.0/24".parse().unwrap();
    let inside = Ipv4Addr::new(192, 168, 1, 5);
    let outside = Ipv4Addr::new(192, 168, 2, 5);
    let jobs = jobs_for(
        range,
        [(inside, 23), (inside, 23), (inside, 4444), (outside, 23)],
    );
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].0, inside);
    let ports: Vec<_> = jobs[0].1.iter().map(|port| port.number).collect();
    assert_eq!(ports, [23]);
}

#[tokio::test]
async fn connections_stay_within_the_limits() {
    let watcher = Arc::new(Watcher {
        slow: true,
        ..Watcher::default()
    });
    let mut last = None;
    let range: NetworkRange = "10.0.0.0/22".parse().unwrap();
    let ports: Arc<[Port]> = PORTS.into();
    let jobs: Vec<_> = range.addresses().map(|a| (a, ports.clone())).collect();
    let count = jobs.len();
    run(range, jobs, watcher.clone(), &mut |progress| {
        last = Some(progress)
    })
    .await;
    let (total, per_device) = *watcher.most.lock().unwrap();
    assert!(total <= 64 && total > 32, "{total} at once");
    assert_eq!(per_device, 2);
    assert_eq!(watcher.seen.lock().unwrap().len(), count * PORTS.len());
    assert_eq!(last.unwrap().addresses_done, count);
}

#[tokio::test]
async fn services_are_identified_and_judged() {
    const LOGIN: &str = "HTTP/1.1 200 OK\r\nServer: Apache/2.2.3\r\n\r\n<title>Router `x`</title><input type=password>";
    let (web, request) = service("", LOGIN).await;
    let (telnet, telnet_received) = service("login: ", "").await;
    let (silent, silent_received) = service("", "").await;
    let (smb, smb_received) = service("", "").await;
    let mut watcher = Watcher::default();
    watcher.services.extend([
        (80, Some(web)),
        (23, Some(telnet)),
        (3389, Some(silent)),
        (5432, Some(silent)),
        (9100, Some(silent)),
        (515, Some(silent)),
        (631, Some(silent)),
        (445, Some(smb)),
        (22, Some(silent)),
        (443, None),
    ]);
    let (range, scan) = run_with("192.168.1.1", &Arc::new(watcher)).await;

    assert_eq!(scan.devices.len(), 1);
    let services = &scan.devices[0].services;
    let ports: Vec<_> = services.iter().map(|service| service.port).collect();
    assert_eq!(ports, [22, 23, 80, 445, 515, 631, 3389, 5432, 9100]);
    assert!(!services[0].inspected, "SSH that says nothing");
    assert!(
        scan.coverage_warnings
            .iter()
            .any(|w| w.starts_with("2 services accepted")),
        "SSH and file sharing that say nothing: {:?}",
        scan.coverage_warnings
    );
    assert_eq!(services[1].banner.as_deref(), Some("login:"));
    assert_eq!(services[2].title.as_deref(), Some("Router `x`"));

    assert!(
        request
            .lock()
            .unwrap()
            .starts_with(b"GET / HTTP/1.0\r\nHost: 192.168.1.1\r\n")
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    // This one stands in for printers, a database and others.
    assert_eq!(*silent_received.lock().unwrap(), b"");
    assert_eq!(*telnet_received.lock().unwrap(), b"");
    // File sharing is asked only which versions it speaks.
    assert_eq!(
        *smb_received.lock().unwrap(),
        crate::inspect::smb_negotiate()
    );

    let findings = check(range, &scan);
    let ids: Vec<_> = findings.iter().map(|finding| finding.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "network.cleartext-login#telnet",
            "network.remote-access#rdp",
            "network.database",
            "network.plain-login",
            "network.outdated",
        ]
    );
    let port = Location::Port {
        address: Ipv4Addr::new(192, 168, 1, 1),
        port: 80,
    };
    assert_eq!(findings[3].evidence[0].location, port);
    assert!(findings[3].evidence[0].detail.contains("`Router 'x'`"));
    assert!(
        findings[4]
            .title
            .contains("Possibly Outdated Software; Confirm")
    );
    for finding in &findings {
        assert!(
            caliper_core::advice::plain(finding).is_some(),
            "{}",
            finding.id
        );
    }
}

#[test]
fn printers_are_never_sent_anything() {
    let printers: Vec<_> = PORTS.iter().filter(|port| port.name == "Printer").collect();
    assert_eq!(printers.len(), 3);
    assert!(printers.iter().all(|port| port.probe == Probe::Quiet));
    let unique: BTreeSet<_> = PORTS.iter().map(|port| port.number).collect();
    assert_eq!(unique.len(), PORTS.len());
}

#[test]
fn the_internet_makes_it_worse() {
    let scan = |ports: &[u16]| NetworkSnapshot {
        started_at: Utc::now(),
        finished_at: Utc::now(),
        addresses: 1,
        ports: vec![],
        devices: vec![Device {
            address: Ipv4Addr::new(8, 8, 8, 8),
            services: ports
                .iter()
                .map(|&port| Service {
                    port,
                    name: "x".into(),
                    banner: None,
                    title: None,
                    certificate: None,
                    asks_for_login: false,
                    inspected: true,
                })
                .collect(),
        }],
        coverage_warnings: vec![],
    };
    let judge = |range: &str, ports: &[u16]| check(range.parse().unwrap(), &scan(ports));
    assert_eq!(judge("192.168.1.0/24", &[445]), []);
    assert_eq!(judge("8.8.8.8", &[445, 139])[0].evidence.len(), 2);
    let score = |findings: Vec<Finding>| findings[0].score();
    for port in [23, 21, 3389, 5900, 3306] {
        assert!(
            score(judge("8.8.8.8", &[port])) > score(judge("10.0.0.0/24", &[port])),
            "{port}"
        );
    }
}

/// Uses real connections, to ports on this computer that are probably closed.
#[tokio::test]
async fn refusals_show_that_a_device_is_there() {
    let started = Instant::now();
    let range: NetworkRange = "127.0.0.1".parse().unwrap();
    let place = (Ipv4Addr::LOCALHOST, 11211);
    let scan = recheck(range, [place], &mut |_| {}).await;
    assert_eq!(scan.devices.len(), 1, "after {:?}", started.elapsed());
    assert_eq!(scan.ports, [11211]);
}
