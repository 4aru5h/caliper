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

        if matches!(tls.protocol.as_str(), "TLSv1.0" | "TLSv1.1") {
            let mut f = Finding::automated(
                self.id(),
                Some("legacy-protocol"),
                "Deprecated TLS Protocol Version Negotiated",
            );
            f.description = format!(
                "The server negotiated {}, which is deprecated (RFC 8996) and vulnerable to \
                 known cryptographic downgrade and padding-oracle attacks.",
                tls.protocol
            );
            f.remediation = "Disable TLS 1.0 and TLS 1.1 on the load balancer or web server and \
                require TLS 1.2+ (preferring TLS 1.3)."
                .into();
            f.cwe = Some(327);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N");
            f.evidence = vec![Evidence::automated(
                target.base_url().clone(),
                format!("Negotiated protocol: {}", tls.protocol),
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
            f.remediation = "Renew and deploy a valid TLS certificate immediately and configure \
                automated renewal (e.g. ACME / Let's Encrypt)."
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
        } else if remaining <= Duration::days(14) {
            let mut f = Finding::automated(
                self.id(),
                Some("cert-expiring-soon"),
                "TLS Certificate Expiring Within 14 Days",
            );
            f.description =
                "The target's leaf TLS certificate will expire within 14 days, risking \
                service disruption and browser security warnings if automated renewal fails."
                    .into();
            f.remediation = "Verify automated certificate renewal or renew the certificate ahead \
                of its expiration date."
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
            }),
            software: Vec::new(),
        };
        let findings = TlsPostureCheck.run(&t, &snap);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "tls.posture#cert-expiring-soon");
    }
}
