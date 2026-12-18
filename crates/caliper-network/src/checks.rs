//! Judges what a scan found. Sends nothing.

use caliper_core::{Device, Evidence, Finding, Location, NetworkRange, NetworkSnapshot, Service};

use crate::{PORTS, Probe};

const DATABASES: &[u16] = &[3306, 5432, 1433, 1521, 27017, 6379, 9200, 5984, 11211];
const DEV_DASHBOARD_PORTS: &[u16] = &[3000, 5000, 8000, 8080, 8081, 8888, 9000, 9090];

/// Reports what is worth attention on a scanned network.
///
/// The same service is judged differently when the internet can reach it.
pub fn check(range: NetworkRange, scan: &NetworkSnapshot) -> Vec<Finding> {
    let public = range.is_public();
    let mut findings = vec![
        docker_api(scan, public),
        etcd(scan, public),
        telnet(scan, public),
        ftp(scan, public),
        cleartext_mail(scan, public),
        remote_access(scan, public, 3389, "rdp", "Remote Desktop"),
        remote_access(scan, public, 5900, "vnc", "VNC"),
        databases(scan, public),
        open_databases(scan, public),
        smb_signing(scan, public),
        plain_logins(scan, public),
        expired_certificates(scan),
        outdated(scan),
    ];
    if public {
        // Inside an office, sharing files, LDAP and dev web servers are often normal.
        findings.push(file_sharing(scan));
        findings.push(directory(scan));
        findings.push(exposed_dashboard(scan));
    }
    findings.retain(|finding| !finding.evidence.is_empty());
    findings
}

fn finding(check: &str, key: Option<&str>, title: String, vector: Option<&str>) -> Finding {
    Finding {
        cvss: vector.and_then(|vector| vector.parse().ok()),
        ..Finding::automated(check, key, title)
    }
}

/// Evidence for each service about which `observe` has something to say.
fn evidence(scan: &NetworkSnapshot, observe: impl Fn(&Service) -> Option<String>) -> Vec<Evidence> {
    let each = |device: &Device| {
        let address = device.address;
        let observed = device.services.iter().filter_map(|service| {
            let port = service.port;
            Some(Evidence::automated(
                Location::Port { address, port },
                observe(service)?,
            ))
        });
        observed.collect::<Vec<_>>()
    };
    scan.devices.iter().flat_map(each).collect()
}

/// Reports a service for being reachable at all.
fn open(scan: &NetworkSnapshot, ports: &[u16]) -> Vec<Evidence> {
    evidence(scan, |service| {
        ports
            .contains(&service.port)
            .then(|| match &service.banner {
                Some(banner) => {
                    format!("{} accepts connections: `{}`", service.name, quoted(banner))
                }
                None => format!("{} accepts connections", service.name),
            })
    })
}

fn is_encrypted(port: u16) -> bool {
    PORTS
        .iter()
        .any(|known| known.number == port && known.probe == Probe::Https)
}

fn quoted(text: &str) -> String {
    text.replace('`', "'")
}

fn docker_api(scan: &NetworkSnapshot, public: bool) -> Finding {
    let (title, vector) = if public {
        (
            "Unencrypted Docker API Is Open to the Internet",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        )
    } else {
        (
            "Unencrypted Docker API Is Reachable on the Network",
            "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        )
    };
    Finding {
        description: "Port 2375 is the unencrypted Docker daemon API, which normally requires no password. Anyone who can reach it can start containers with root access to the host.".into(),
        cwe: Some(306),
        evidence: open(scan, &[2375]),
        ..finding("network.docker-api", None, title.into(), Some(vector))
    }
}

fn etcd(scan: &NetworkSnapshot, public: bool) -> Finding {
    let (title, vector) = if public {
        (
            "etcd Cluster Store Is Open to the Internet",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        )
    } else {
        (
            "etcd Cluster Store Is Reachable on the Network",
            "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        )
    };
    Finding {
        description: "Port 2379 is used by etcd, which stores cluster configuration and secrets. The scan did not try to read keys, so confirm whether client certificates are required.".into(),
        cwe: Some(284),
        evidence: open(scan, &[2379]),
        ..finding("network.etcd", None, title.into(), Some(vector))
    }
}

fn cleartext_mail(scan: &NetworkSnapshot, public: bool) -> Finding {
    let vector = if public {
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
    } else {
        "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
    };
    Finding {
        description: "Unencrypted POP3 (110) or IMAP (143) accepts connections. Unless STARTTLS is strictly enforced, email passwords and messages can be read on the network.".into(),
        cwe: Some(319),
        evidence: open(scan, &[110, 143]),
        ..finding(
            "network.cleartext-mail",
            None,
            "Unencrypted Mail Retrieval Port Is Open".into(),
            Some(vector),
        )
    }
}

fn directory(scan: &NetworkSnapshot) -> Finding {
    Finding {
        description: "Unencrypted LDAP (port 389) is reachable from the internet. Directory services hold user accounts and organizational structure and should not be exposed publicly.".into(),
        cwe: Some(284),
        evidence: open(scan, &[389]),
        ..finding(
            "network.directory",
            None,
            "LDAP Directory Service Is Open to the Internet".into(),
            Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
        )
    }
}

fn exposed_dashboard(scan: &NetworkSnapshot) -> Finding {
    let found = evidence(scan, |service| {
        (DEV_DASHBOARD_PORTS.contains(&service.port) && service.inspected).then(|| {
            match &service.title {
                Some(title) => format!(
                    "HTTP service on port {} (`{}`)",
                    service.port,
                    quoted(title)
                ),
                None => format!("HTTP service on port {}", service.port),
            }
        })
    });
    Finding {
        description: "A web server is exposed to the internet on a common development, admin or metrics port without HTTPS. These ports often host internal panels, staging apps or unauthenticated metrics.".into(),
        cwe: Some(284),
        evidence: found,
        ..finding(
            "network.exposed-dashboard",
            None,
            "Development or Admin Web Port Is Open to the Internet".into(),
            Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
        )
    }
}

fn telnet(scan: &NetworkSnapshot, public: bool) -> Finding {
    let vector = if public {
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
    } else {
        "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
    };
    Finding {
        description: "Telnet sends everything without encryption, including passwords. Anyone who can watch the network can read them and take control of the device.".into(),
        cwe: Some(319),
        evidence: open(scan, &[23]),
        ..finding("network.cleartext-login", Some("telnet"), "Telnet Is Enabled".into(), Some(vector))
    }
}

fn ftp(scan: &NetworkSnapshot, public: bool) -> Finding {
    let vector = if public {
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
    } else {
        "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
    };
    Finding {
        description: "FTP normally sends passwords and files without encryption. Some servers can require encryption, which this scan doesn't test.".into(),
        cwe: Some(319),
        evidence: open(scan, &[21]),
        ..finding("network.cleartext-login", Some("ftp"), "FTP Is Enabled".into(), Some(vector))
    }
}

fn remote_access(
    scan: &NetworkSnapshot,
    public: bool,
    port: u16,
    key: &str,
    name: &str,
) -> Finding {
    let (title, description, vector) = if public {
        (
            format!("{name} Is Open to the Internet"),
            format!(
                "Anyone on the internet can reach the {name} login. Attackers constantly search for these and try stolen passwords, and this is a common way for ransomware to get in."
            ),
            Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        )
    } else {
        (
            format!("{name} Is Enabled"),
            format!(
                "{name} lets someone control these computers from elsewhere on the network. That may be intended, but an attacker who gets into one computer can use it to reach others."
            ),
            None,
        )
    };
    Finding {
        description,
        cwe: Some(284),
        evidence: open(scan, &[port]),
        ..finding("network.remote-access", Some(key), title, vector)
    }
}

fn databases(scan: &NetworkSnapshot, public: bool) -> Finding {
    let (title, vector) = if public {
        (
            "Database Is Open to the Internet",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        )
    } else {
        (
            "Database Can Be Reached From the Network",
            "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        )
    };
    Finding {
        description: "A database accepts connections from other devices. The scan did not try to sign in, so it can't say whether a password is required.".into(),
        cwe: Some(284),
        evidence: open(scan, DATABASES),
        ..finding("network.database", None, title.into(), Some(vector))
    }
}

/// Search databases and document stores that answered their front page
/// without asking for a password.
fn open_databases(scan: &NetworkSnapshot, public: bool) -> Finding {
    let (title, vector) = if public {
        (
            "Database Answers Anyone on the Internet Without a Password",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        )
    } else {
        (
            "Database Answers Without a Password",
            "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        )
    };
    let found = evidence(scan, |service| {
        let banner = service.banner.as_deref()?;
        banner
            .contains("answers without a password")
            .then(|| format!("{}: `{}`", service.name, quoted(banner)))
    });
    Finding {
        description: "A search database or document store answered without asking for a password. Anyone who can reach it can read, change or delete everything in it. Automated tools find these within hours and often wipe them and leave a ransom note.".into(),
        cwe: Some(306),
        evidence: found,
        ..finding("network.open-database", None, title.into(), Some(vector))
    }
}

/// Windows file sharing that doesn't require messages to be signed.
fn smb_signing(scan: &NetworkSnapshot, public: bool) -> Finding {
    let vector = if public {
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
    } else {
        "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
    };
    let found = evidence(scan, |service| {
        let banner = service.banner.as_deref()?;
        (service.port == 445 && banner.contains("signing not required"))
            .then(|| format!("Answered: `{}`", quoted(banner)))
    });
    Finding {
        description: "This computer's file sharing doesn't require messages to be signed. An attacker on the network can then pass a user's login on to it (an \"NTLM relay\") and act as that user, which is a common step in taking over an office network.".into(),
        cwe: Some(345),
        evidence: found,
        ..finding("network.smb-signing", None, "File Sharing Doesn't Require Signing".into(), Some(vector))
    }
}

fn file_sharing(scan: &NetworkSnapshot) -> Finding {
    Finding {
        description: "Windows file sharing can be reached from the internet. It is meant for use inside an office, and serious attacks such as WannaCry have spread through it.".into(),
        cwe: Some(284),
        evidence: open(scan, &[139, 445]),
        ..finding(
            "network.file-sharing",
            None,
            "Windows File Sharing Is Open to the Internet".into(),
            Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        )
    }
}

fn plain_logins(scan: &NetworkSnapshot, public: bool) -> Finding {
    let vector = if public {
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N"
    } else {
        "CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N"
    };
    let found = evidence(scan, |service| {
        (service.asks_for_login && !is_encrypted(service.port)).then(|| match &service.title {
            Some(title) => format!("Login page without HTTPS: `{}`", quoted(title)),
            None => "Login page without HTTPS".to_owned(),
        })
    });
    Finding {
        description: "A device asks for a password on a page without HTTPS, so anyone who can watch the network can read it.".into(),
        cwe: Some(319),
        evidence: found,
        ..finding("network.plain-login", None, "Login Page Without HTTPS".into(), Some(vector))
    }
}

fn expired_certificates(scan: &NetworkSnapshot) -> Finding {
    let found = evidence(scan, |service| {
        let certificate = service.certificate.as_ref()?;
        (certificate.expires_at <= scan.finished_at).then(|| {
            format!(
                "The certificate for `{}` expired on {}",
                quoted(&certificate.subject),
                certificate.expires_at.format("%-d %B %Y")
            )
        })
    });
    Finding {
        description: "A device presents a certificate that has expired. Browsers warn about it, which teaches people to ignore such warnings.".into(),
        cwe: Some(298),
        evidence: found,
        ..finding("network.certificate", Some("expired"), "Expired Certificate on a Device".into(), None)
    }
}

fn outdated(scan: &NetworkSnapshot) -> Finding {
    let found = evidence(scan, |service| {
        let banner = service.banner.as_deref()?;
        let reason = old_version(service.port, banner)?;
        Some(format!("`{}`. {reason}", quoted(banner)))
    });
    Finding {
        description: "A service reports a version that is possibly outdated; confirm it on the device. Many vendors fix security problems without changing the version number, so this alone doesn't show that anything is wrong.".into(),
        cwe: Some(1104),
        evidence: found,
        ..finding("network.outdated", None, "Possibly Outdated Software; Confirm".into(), None)
    }
}

/// Why a version looks old, if it does.
fn old_version(port: u16, banner: &str) -> Option<&'static str> {
    let version = |product: &str| {
        let start = banner.find(product)? + product.len();
        let mut numbers = banner[start..]
            .split(|c: char| !c.is_ascii_digit())
            .map(|number| number.parse::<u32>().ok());
        Some((numbers.next()??, numbers.next().flatten().unwrap_or(0)))
    };
    let older = |product: &str, limit: (u32, u32)| version(product).is_some_and(|it| it < limit);

    if older("OpenSSH_", (8, 0)) {
        Some("OpenSSH 8.0 was released in 2019")
    } else if older("Apache/", (2, 4)) {
        Some("Support for Apache 2.2 ended in 2017")
    } else if older("nginx/", (1, 20)) {
        Some("nginx 1.20 was released in 2021")
    } else if older("Microsoft-IIS/", (10, 0)) {
        Some("This version belongs to a Windows release that is no longer supported")
    } else if older("PHP/", (8, 0)) {
        Some("Support for PHP 7 ended in 2022")
    } else if port == 3306 && !banner.contains("MariaDB") && older("", (8, 0)) {
        Some("Support for MySQL 5.7 ended in 2023")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_numbers() {
        let old = |port, banner| old_version(port, banner).is_some();
        assert!(old(22, "SSH-2.0-OpenSSH_7.4"));
        assert!(!old(22, "SSH-2.0-OpenSSH_10.0"));
        assert!(!old(22, "SSH-2.0-dropbear_2019.78"));
        assert!(old(80, "Apache/2.2.15 (CentOS)"));
        assert!(!old(80, "Apache/2.4.1"));
        assert!(!old(80, "Apache"));
        assert!(old(80, "Apache/2.4.6 PHP/5.4.16"));
        assert!(old(80, "nginx/1.4.6") && !old(80, "nginx/1.26.1"));
        assert!(old(80, "Microsoft-IIS/8.5") && !old(80, "Microsoft-IIS/10.0"));
        assert!(old(3306, "5.7.44") && !old(3306, "8.0.40"));
        assert!(!old(3306, "5.5.5-10.6.12-MariaDB"));
        assert!(!old(80, "OpenSSH_99999999999999") && !old(80, "nginx/"));
    }

    #[test]
    fn flags_docker_api_cleartext_mail_and_public_dashboards() {
        let public: NetworkRange = "93.184.216.34".parse().unwrap();
        let scan = NetworkSnapshot {
            started_at: chrono::Utc::now(),
            finished_at: chrono::Utc::now(),
            addresses: 1,
            ports: vec![2375, 143, 389, 3000],
            devices: vec![Device {
                address: "93.184.216.34".parse().unwrap(),
                services: vec![
                    Service {
                        port: 2375,
                        name: "Docker API (unencrypted)".into(),
                        banner: None,
                        title: None,
                        certificate: None,
                        asks_for_login: false,
                        inspected: true,
                    },
                    Service {
                        port: 143,
                        name: "IMAP".into(),
                        banner: Some("* OK Dovecot ready.".into()),
                        title: None,
                        certificate: None,
                        asks_for_login: false,
                        inspected: true,
                    },
                    Service {
                        port: 389,
                        name: "LDAP".into(),
                        banner: None,
                        title: None,
                        certificate: None,
                        asks_for_login: false,
                        inspected: true,
                    },
                    Service {
                        port: 3000,
                        name: "HTTP (dev/app)".into(),
                        banner: None,
                        title: Some("Grafana".into()),
                        certificate: None,
                        asks_for_login: false,
                        inspected: true,
                    },
                ],
            }],
            coverage_warnings: vec![],
        };
        let findings = check(public, &scan);
        let ids: Vec<_> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"network.docker-api"), "{ids:?}");
        assert!(ids.contains(&"network.cleartext-mail"), "{ids:?}");
        assert!(ids.contains(&"network.directory"), "{ids:?}");
        assert!(ids.contains(&"network.exposed-dashboard"), "{ids:?}");
        let docker = findings
            .iter()
            .find(|f| f.id == "network.docker-api")
            .unwrap();
        assert_eq!(docker.score().to_string(), "9.8");
    }
}
