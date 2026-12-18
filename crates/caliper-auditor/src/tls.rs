//! TLS protocol and certificate validity posture checks.

use caliper_core::cvss::BaseVector;
use caliper_core::{Check, Evidence, Finding, ScanSnapshot, ScanTarget};
use chrono::Duration;

fn parse_cvss(vector: &str) -> Option<BaseVector> {
    vector.parse().ok()
}

/// Checks negotiated TLS protocol version, certificate expiry window, and handshake failure.
pub struct TlsPostureCheck;

impl Check for TlsPostureCheck {
    fn id(&self) -> &'static str {
        "tls.posture"
    }

    fn run(&self, target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let Some(ref tls) = scan.tls else {
            return Vec::new();
        };

        let mut findings = Vec::new();

        let mut legacy: Vec<&str> = tls.legacy_protocols.iter().map(String::as_str).collect();
        if matches!(tls.protocol.as_str(), "TLSv1.0" | "TLSv1.1")
            && !legacy.contains(&tls.protocol.as_str())
        {
            legacy.push(&tls.protocol);
        }
        if !legacy.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("legacy-protocol"),
                "Deprecated TLS Protocol Version Accepted",
            );
            f.description = format!(
                "The server still accepts {}, which are deprecated (RFC 8996) and open to known \
                 downgrade and padding-oracle attacks. Browsers stopped using them in 2020, so they \
                 serve only old or automated clients, and compliance standards such as PCI DSS \
                 forbid them.",
                legacy.join(" and ")
            );
            f.cwe = Some(327);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N");
            f.evidence = vec![Evidence::automated(
                target.base_url().clone(),
                format!("Accepted a handshake for {}", legacy.join(", ")),
            )];
            findings.push(f);
        }

        if !tls.weak_ciphers.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("weak-cipher"),
                "Weak TLS Cipher Suites Accepted",
            );
            f.description = "When a client offers only broken cipher suites, such as RC4, 3DES, \
                export-grade or unencrypted ones, the server agrees to use them. An attacker who can \
                influence the connection may be able to read traffic protected by them (for example \
                the SWEET32 attack on 3DES)."
                .into();
            f.cwe = Some(327);
            let broken = tls.weak_ciphers.iter().any(|name| {
                name.contains("export")
                    || name.contains("no encryption")
                    || name.contains("anonymous")
            });
            f.cvss = parse_cvss(if broken {
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
            } else {
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
            });
            f.evidence = vec![Evidence::automated(
                target.base_url().clone(),
                format!("Chose {}", tls.weak_ciphers.join(", ")),
            )];
            findings.push(f);
        }

        let remaining = tls.certificate_expires_at - scan.finished_at;
        if remaining <= Duration::zero() {
            let mut f =
                Finding::automated(self.id(), Some("cert-expired"), "TLS Certificate Expired");
            f.description = "The target's leaf TLS certificate is expired, causing browser \
                security warnings and preventing clients from verifying server identity."
                .into();
            f.cwe = Some(298);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N");
            f.evidence = vec![Evidence::automated(
                target.base_url().clone(),
                format!(
                    "Certificate issued by `{}` expired at {}",
                    tls.certificate_issuer,
                    tls.certificate_expires_at.to_rfc3339()
                ),
            )];
            findings.push(f);
        } else if remaining <= Duration::days(30) {
            let mut f = Finding::automated(
                self.id(),
                Some("cert-expiring-soon"),
                "TLS Certificate Expiring Within 30 Days",
            );
            f.description =
                "The target's leaf TLS certificate will expire within 30 days, risking \
                service disruption and browser security warnings if automated renewal fails."
                    .into();
            f.cwe = Some(298);
            f.cvss = None;
            f.evidence = vec![Evidence::automated(
                target.base_url().clone(),
                format!(
                    "Certificate issued by `{}` expires in {} days ({})",
                    tls.certificate_issuer,
                    remaining.num_days(),
                    tls.certificate_expires_at.to_rfc3339()
                ),
            )];
            findings.push(f);
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Authorization, TlsInfo};
    use chrono::Utc;
    use url::Url;

    fn target(url: &str) -> ScanTarget {
        ScanTarget::new(
            Url::parse(url).unwrap(),
            Authorization {
                confirmed_by: "Test".into(),
                confirmed_at: Utc::now(),
                reference: None,
            },
        )
        .unwrap()
    }

    #[test]
    fn does_not_emit_false_handshake_failure_when_tls_probe_is_absent() {
        let t = target("https://example.com/");
        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: Vec::new(),
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: None,
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };
        assert!(TlsPostureCheck.run(&t, &snap).is_empty());
    }

    #[test]
    fn does_not_report_handshake_failure_for_plain_http() {
        let t = target("http://plain.example/");
        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: Vec::new(),
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: None,
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };
        assert!(TlsPostureCheck.run(&t, &snap).is_empty());
    }

    #[test]
    fn flags_expiring_cert_within_14_days() {
        let now = Utc::now();
        let t = target("https://good.example/");
        let snap = ScanSnapshot {
            started_at: now,
            finished_at: now,
            pages: Vec::new(),
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: Some(TlsInfo {
                protocol: "TLSv1.3".into(),
                certificate_issuer: "CN=R3".into(),
                certificate_expires_at: now + Duration::days(7),
                chain: Vec::new(),
                legacy_protocols: Vec::new(),
                weak_ciphers: Vec::new(),
            }),
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };
        let findings = TlsPostureCheck.run(&t, &snap);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "tls.posture#cert-expiring-soon");
    }

    #[test]
    fn flags_old_protocols_and_weak_ciphers_the_server_accepts() {
        let now = Utc::now();
        let t = target("https://old.example/");
        let snap = ScanSnapshot {
            started_at: now,
            finished_at: now,
            pages: Vec::new(),
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: Some(TlsInfo {
                protocol: "TLSv1.3".into(),
                certificate_issuer: "CN=R3".into(),
                certificate_expires_at: now + Duration::days(80),
                chain: Vec::new(),
                legacy_protocols: vec!["TLSv1.0".into(), "TLSv1.1".into()],
                weak_ciphers: vec!["DES-CBC3-SHA (3DES)".into()],
            }),
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };
        let findings = TlsPostureCheck.run(&t, &snap);
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(
            ids,
            ["tls.posture#legacy-protocol", "tls.posture#weak-cipher"]
        );
        assert!(findings[0].evidence[0].detail.contains("TLSv1.0, TLSv1.1"));
    }
}
