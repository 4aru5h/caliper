//! Public JavaScript bundle posture checks: exposed source maps and leaked secrets.

use std::sync::OnceLock;

use caliper_core::cvss::BaseVector;
use caliper_core::{Check, Evidence, Finding, ResourceKind, ScanSnapshot, ScanTarget, mask_secret};
use regex::Regex;

fn parse_cvss(vector: &str) -> Option<BaseVector> {
    vector.parse().ok()
}

/// Flags publicly accessible JavaScript/CSS source map files (`.map`).
/// Ignores SPA HTML fallback responses (`text/html` / `xhtml`).
pub struct SourceMapExposureCheck;

impl Check for SourceMapExposureCheck {
    fn id(&self) -> &'static str {
        "scripts.exposed-source-map"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let evidence: Vec<Evidence> = scan
            .pages
            .iter()
            .filter(|p| {
                p.kind == ResourceKind::SourceMap
                    && (200..300).contains(&p.status)
                    && !p.header("content-type").any(|ct| {
                        let lower = ct.to_ascii_lowercase();
                        lower.contains("text/html") || lower.contains("xhtml")
                    })
            })
            .map(|p| {
                Evidence::automated(
                    p.url.clone(),
                    format!("Source map publicly accessible (HTTP {})", p.status),
                )
            })
            .collect();

        if evidence.is_empty() {
            return Vec::new();
        }

        let mut f = Finding::automated(
            self.id(),
            None,
            "Production JavaScript Source Maps Publicly Accessible",
        );
        f.description = "Compiled frontend bundles reference `.map` source maps that are publicly \
            served in production, exposing original unminified source code, comments, and internal API routes."
            .into();
        f.remediation = "Disable public source map deployment in production builds or restrict \
            `.map` files to internal error-tracking tools (e.g., Sentry) only."
            .into();
        f.cwe = Some(540);
        f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N");
        f.evidence = evidence;
        vec![f]
    }
}

struct SecretRule {
    key: &'static str,
    label: &'static str,
    pattern: &'static str,
    cvss: Option<&'static str>,
    remediation: &'static str,
}

const DEFAULT_SECRET_REMEDIATION: &str = "Immediately rotate the exposed credential, move \
    secret-bearing calls to a server-side backend, and audit access logs for unauthorized use.";

const SECRET_RULES: &[SecretRule] = &[
    SecretRule {
        key: "aws-access-key",
        label: "AWS Access Key ID",
        pattern: r"\bAKIA[0-9A-Z]{16}\b",
        cvss: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
        remediation: DEFAULT_SECRET_REMEDIATION,
    },
    SecretRule {
        key: "stripe-live-secret",
        label: "Stripe Live Secret / Restricted Key",
        pattern: r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b",
        cvss: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
        remediation: DEFAULT_SECRET_REMEDIATION,
    },
    SecretRule {
        key: "github-pat",
        label: "GitHub Personal Access Token",
        pattern: r"\b(?:ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,})\b",
        cvss: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
        remediation: DEFAULT_SECRET_REMEDIATION,
    },
    SecretRule {
        key: "slack-token",
        label: "Slack API Token",
        pattern: r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b",
        cvss: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
        remediation: DEFAULT_SECRET_REMEDIATION,
    },
    SecretRule {
        key: "private-key-pem",
        label: "Embedded Private Key (PEM)",
        pattern: r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        cvss: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
        remediation: DEFAULT_SECRET_REMEDIATION,
    },
    SecretRule {
        key: "google-api-key",
        label: "Google Cloud / Firebase API Key",
        pattern: r"\bAIza[0-9A-Za-z_-]{35}\b",
        cvss: None,
        remediation: "Google/Firebase browser API keys are normally public by design, but verify \
            in Google Cloud Console that the key is restricted by HTTP referrer and limited to only \
            the specific APIs required.",
    },
];

fn compiled_rules() -> &'static Vec<(&'static SecretRule, Regex)> {
    static RULES: OnceLock<Vec<(&'static SecretRule, Regex)>> = OnceLock::new();
    RULES.get_or_init(|| {
        SECRET_RULES
            .iter()
            .filter_map(|rule| Regex::new(rule.pattern).ok().map(|re| (rule, re)))
            .collect()
    })
}

/// Scans crawled HTML documents and in-scope JS bundles for high-signal hardcoded secrets.
/// All matched tokens are masked via [`caliper_core::mask_secret`] before storing evidence.
pub struct HardcodedSecretCheck;

impl Check for HardcodedSecretCheck {
    fn id(&self) -> &'static str {
        "scripts.hardcoded-secret"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut findings = Vec::new();

        for (rule, regex) in compiled_rules() {
            let mut evidence = Vec::new();

            for page in scan.pages.iter().filter(|p| {
                matches!(p.kind, ResourceKind::Document | ResourceKind::Script)
                    && !p.body.is_empty()
            }) {
                for mat in regex.find_iter(&page.body).take(5) {
                    let masked = mask_secret(mat.as_str());
                    evidence.push(Evidence::automated(
                        page.url.clone(),
                        format!("Matched {} pattern: `{masked}`", rule.label),
                    ));
                }
            }

            if !evidence.is_empty() {
                let mut f = Finding::automated(
                    self.id(),
                    Some(rule.key),
                    format!("{} Present in Client-Side Asset", rule.label),
                );
                f.description = format!(
                    "A {} pattern was detected in a publicly served client-side HTML or JavaScript \
                     asset. Confirm whether this credential is intended to be public and properly \
                     scoped.",
                    rule.label
                );
                f.remediation = rule.remediation.into();
                f.cwe = Some(798);
                f.cvss = rule.cvss.and_then(parse_cvss);
                f.evidence = evidence;
                findings.push(f);
            }
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::cvss::Severity;
    use caliper_core::{Authorization, CrawledPage, Header};
    use chrono::Utc;
    use url::Url;

    #[test]
    fn detects_and_masks_secret_in_script_body_and_rates_google_key_info() {
        let target = ScanTarget::new(
            Url::parse("https://example.com/").unwrap(),
            Authorization {
                confirmed_by: "Aarush".into(),
                confirmed_at: Utc::now(),
                reference: None,
            },
        )
        .unwrap();

        let fake_aws = "AKIAIOSFODNN7EXAMPLE";
        let fake_google = "AIzaSyD-1234567890abcdefghijklmnopqrstu";
        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![CrawledPage {
                url: Url::parse("https://example.com/app.js").unwrap(),
                status: 200,
                kind: ResourceKind::Script,
                headers: Vec::new(),
                body: format!("const a = \"{fake_aws}\"; const g = \"{fake_google}\";"),
                title: None,
                forms: Vec::new(),
                subresources: Vec::new(),
            }],
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: None,
            software: Vec::new(),
        };

        let findings = HardcodedSecretCheck.run(&target, &snap);
        assert_eq!(findings.len(), 2);
        let aws = findings
            .iter()
            .find(|f| f.id == "scripts.hardcoded-secret#aws-access-key")
            .unwrap();
        assert!(!aws.evidence[0].detail.contains(fake_aws));
        assert!(aws.evidence[0].detail.contains("AKIA...[redacted]"));

        let google = findings
            .iter()
            .find(|f| f.id == "scripts.hardcoded-secret#google-api-key")
            .unwrap();
        assert_eq!(google.severity(), Severity::None);
    }

    #[test]
    fn ignores_html_fallback_for_source_maps() {
        let target = ScanTarget::new(
            Url::parse("https://example.com/").unwrap(),
            Authorization {
                confirmed_by: "Test".into(),
                confirmed_at: Utc::now(),
                reference: None,
            },
        )
        .unwrap();

        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![CrawledPage {
                url: Url::parse("https://example.com/app.js.map").unwrap(),
                status: 200,
                kind: ResourceKind::SourceMap,
                headers: vec![Header {
                    name: "content-type".into(),
                    value: "text/html; charset=utf-8".into(),
                }],
                body: String::new(),
                title: None,
                forms: Vec::new(),
                subresources: Vec::new(),
            }],
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: None,
            software: Vec::new(),
        };

        assert!(SourceMapExposureCheck.run(&target, &snap).is_empty());
    }
}
