//! Public JavaScript bundle posture checks: exposed source maps and leaked secrets.

use std::collections::BTreeSet;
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
        f.cwe = Some(540);
        f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N");
        f.evidence = evidence;
        vec![f]
    }
}

/// Read, change and delete everything the credential reaches.
const FULL: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
/// Read and change data, or act as the company.
const READ_WRITE: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N";
/// Read data and change a little.
const READ_SOME_WRITE: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N";
/// Send messages in the company's name, at its cost.
const SEND_AS: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N";
/// Forge messages that the company's systems trust.
const FORGE: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N";
/// Post messages into a chat channel.
const POST: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N";

/// How a match is shown in evidence.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shown {
    /// The first characters, through [`mask_secret`].
    Masked,
    /// A database address with its password replaced.
    Address,
}

struct SecretRule {
    key: &'static str,
    label: &'static str,
    pattern: &'static str,
    /// `None` for keys that are public by design.
    cvss: Option<&'static str>,
    /// The secret is the pattern's first matching group, found by the name
    /// around it. It must then look random, so that placeholders such as
    /// `your_secret_here` don't count.
    contextual: bool,
    shown: Shown,
}

const fn rule(
    key: &'static str,
    label: &'static str,
    pattern: &'static str,
    cvss: Option<&'static str>,
) -> SecretRule {
    SecretRule {
        key,
        label,
        pattern,
        cvss,
        contextual: false,
        shown: Shown::Masked,
    }
}

const fn by_name(
    key: &'static str,
    label: &'static str,
    pattern: &'static str,
    cvss: Option<&'static str>,
) -> SecretRule {
    SecretRule {
        contextual: true,
        ..rule(key, label, pattern, cvss)
    }
}

/// The most specific first: a value reported by one rule isn't reported
/// again by a later, more general one.
const SECRET_RULES: &[SecretRule] = &[
    rule(
        "aws-access-key",
        "AWS Access Key ID",
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        Some(READ_SOME_WRITE),
    ),
    by_name(
        "aws-secret-key",
        "AWS Secret Access Key",
        r#"(?i)aws.{0,20}?(?:secret|private).{0,20}?["'`\s:=]+["'`]([A-Za-z0-9/+=]{40})["'`]"#,
        Some(READ_WRITE),
    ),
    rule(
        "stripe-live-secret",
        "Stripe Live Secret / Restricted Key",
        r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b",
        Some(READ_WRITE),
    ),
    rule(
        "stripe-webhook-secret",
        "Stripe Webhook Signing Secret",
        r"\bwhsec_[A-Za-z0-9]{24,}\b",
        Some(FORGE),
    ),
    rule(
        "github-pat",
        "GitHub Access Token",
        r"\b(?:gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,})\b",
        Some(READ_WRITE),
    ),
    rule(
        "slack-token",
        "Slack API Token",
        r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b",
        Some(READ_SOME_WRITE),
    ),
    rule(
        "slack-webhook",
        "Slack Incoming Webhook",
        r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,}",
        Some(POST),
    ),
    rule(
        "private-key-pem",
        "Embedded Private Key (PEM)",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----",
        Some(READ_WRITE),
    ),
    rule(
        "razorpay-key-id",
        "Razorpay Live Key ID",
        r"\brzp_live_[A-Za-z0-9]{14}\b",
        None,
    ),
    by_name(
        "razorpay-secret",
        "Razorpay Live Key Secret",
        r#"(?i)(?:razorpay[\w-]{0,20}?(?:key[_-]?)?secret["'`\s:=]+["'`]|rzp_live_[A-Za-z0-9]{14}:)([A-Za-z0-9]{24})\b"#,
        Some(READ_WRITE),
    ),
    rule(
        "cashfree-secret",
        "Cashfree Client Secret",
        r"\bcfsk_ma_prod_[A-Za-z0-9_]{20,}\b",
        Some(READ_WRITE),
    ),
    by_name(
        "cashfree-secret",
        "Cashfree Client Secret",
        r#"(?i)cashfree[\w-]{0,20}?secret[\w-]{0,10}["'`\s:=]+["'`]([A-Za-z0-9_]{20,80})["'`]"#,
        Some(READ_WRITE),
    ),
    by_name(
        "msg91-auth-key",
        "MSG91 Auth Key",
        r#"(?i)(?:msg91[\w-]{0,20}?auth[_-]?key["'`\s:=]+["'`]|(?:api|control)\.msg91\.com[^"'`\s]{0,200}?[?&]authkey=)([A-Za-z0-9]{16,40})"#,
        Some(SEND_AS),
    ),
    rule(
        "brevo-api-key",
        "Brevo (Sendinblue) API Key",
        r"\bx(?:keysib|smtpsib)-[a-f0-9]{64}-[A-Za-z0-9]{16}\b",
        Some(READ_WRITE),
    ),
    rule(
        "zoho-oauth-token",
        "Zoho OAuth Token",
        r"\b1000\.[a-f0-9]{32}\.[a-f0-9]{32}\b",
        Some(READ_WRITE),
    ),
    by_name(
        "gupshup-api-key",
        "Gupshup API Key",
        r#"(?i)gupshup[\w-]{0,20}?(?:api[_-]?)?key["'`\s:=]+["'`]([a-z0-9]{32})["'`]"#,
        Some(SEND_AS),
    ),
    rule(
        "supabase-secret-key",
        "Supabase Secret Key",
        r"\bsb_secret_[A-Za-z0-9_-]{20,}\b",
        Some(FULL),
    ),
    SecretRule {
        shown: Shown::Address,
        ..rule(
            "database-url",
            "Database Address with a Password",
            r#"(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis)://[^\s:@/"'`]{1,64}:[^\s@/"'`]{3,128}@[^\s/"'`]{3,255}"#,
            Some(READ_WRITE),
        )
    },
    rule(
        "google-api-key",
        "Google Cloud / Firebase API Key",
        r"\bAIza[0-9A-Za-z_-]{35}\b",
        None,
    ),
    by_name(
        "possible-secret",
        "Possible Credential",
        r#"(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key|passwd|password)\b["'`]?\s*[:=]\s*["'`]([A-Za-z0-9_\-+/=.]{16,100})["'`]"#,
        None,
    ),
];

/// Bits of information per character, by Shannon's measure. Random keys of
/// letters and digits score about 4 or more, words and repeated characters
/// much less.
pub fn entropy(text: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut total = 0usize;
    for c in text.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    counts
        .values()
        .map(|&count| {
            let p = count as f64 / total as f64;
            -p * p.log2()
        })
        .sum()
}

/// Whether a value found by its name looks like a real secret rather than a
/// placeholder or an ordinary word.
fn looks_random(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let placeholder = [
        "example",
        "your",
        "xxxx",
        "placeholder",
        "dummy",
        "sample",
        "changeme",
        "secret",
        "insert",
        "undefined",
        "process.env",
    ]
    .iter()
    .any(|word| lower.contains(word));
    !placeholder && entropy(value) >= 3.5
}

/// A database address with its password replaced.
fn without_password(address: &str) -> String {
    let Some((scheme, rest)) = address.split_once("://") else {
        return "[redacted]".to_owned();
    };
    let Some((credentials, host)) = rest.rsplit_once('@') else {
        return "[redacted]".to_owned();
    };
    let user = credentials.split(':').next().unwrap_or_default();
    format!("{scheme}://{user}:[redacted]@{host}")
}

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
        let mut findings: Vec<Finding> = Vec::new();
        let mut reported: BTreeSet<String> = BTreeSet::new();
        let pages: Vec<_> = scan
            .pages
            .iter()
            .filter(|p| {
                matches!(p.kind, ResourceKind::Document | ResourceKind::Script)
                    && !p.body.is_empty()
            })
            .collect();

        for (rule, regex) in compiled_rules() {
            let mut evidence = Vec::new();
            for page in &pages {
                let mut found_here = 0;
                for capture in regex.captures_iter(&page.body) {
                    if found_here == 5 {
                        break;
                    }
                    let secret = capture
                        .iter()
                        .skip(1)
                        .flatten()
                        .next()
                        .or_else(|| capture.get(0))
                        .map_or("", |m| m.as_str());
                    let looks_like_secret = if rule.key == "possible-secret" {
                        looks_random(secret)
                            && entropy(secret) >= 3.8
                            && secret.bytes().any(|b| b.is_ascii_digit())
                    } else if rule.contextual {
                        looks_random(secret)
                    } else {
                        true
                    };
                    if secret.is_empty()
                        || !looks_like_secret
                        || !reported.insert(format!("{}\n{secret}", page.url))
                    {
                        continue;
                    }
                    found_here += 1;
                    let shown = match rule.shown {
                        Shown::Masked => mask_secret(secret),
                        Shown::Address => without_password(secret),
                    };
                    evidence.push(Evidence::automated(
                        page.url.clone(),
                        format!("Matched {} pattern: `{shown}`", rule.label),
                    ));
                }
            }
            if evidence.is_empty() {
                continue;
            }
            // Two patterns can find the same kind of secret.
            if let Some(known) = findings
                .iter_mut()
                .find(|finding| finding.id == format!("{}#{}", self.id(), rule.key))
            {
                known.evidence.extend(evidence);
                continue;
            }
            let mut f = Finding::automated(
                self.id(),
                Some(rule.key),
                format!("{} Present in Client-Side Asset", rule.label),
            );
            f.description = match rule.cvss {
                Some(_) => format!(
                    "A {} was found in a publicly served HTML page or JavaScript file. Anyone who \
                     visits the site can copy it, and use whatever it unlocks until it stops working.",
                    rule.label
                ),
                None if rule.key == "possible-secret" => "A value named like a password, key or \
                     token, and random enough to be one, was found in a publicly served HTML page or \
                     JavaScript file. A person should confirm whether it is a live credential."
                    .to_owned(),
                None => format!(
                    "A {} was found in a publicly served HTML page or JavaScript file. Keys of this \
                     kind are normally public by design, so this is noted for completeness.",
                    rule.label
                ),
            };
            f.cwe = Some(798);
            f.cvss = rule.cvss.and_then(parse_cvss);
            f.evidence = evidence;
            findings.push(f);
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
            discovered: Default::default(),
            cloud: Vec::new(),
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
            discovered: Default::default(),
            cloud: Vec::new(),
        };

        assert!(SourceMapExposureCheck.run(&target, &snap).is_empty());
    }
}

#[cfg(test)]
mod secret_tests {
    use super::*;
    use caliper_core::cvss::Severity;
    use caliper_core::{Authorization, CrawledPage};
    use chrono::Utc;
    use url::Url;

    fn findings(body: &str) -> Vec<Finding> {
        let target = ScanTarget::new(
            Url::parse("https://shop.example/").unwrap(),
            Authorization::now("Test", None).unwrap(),
        )
        .unwrap();
        let page = |path: &str| CrawledPage {
            url: Url::parse("https://shop.example/")
                .unwrap()
                .join(path)
                .unwrap(),
            status: 200,
            kind: ResourceKind::Script,
            headers: Vec::new(),
            body: body.into(),
            title: None,
            forms: Vec::new(),
            subresources: Vec::new(),
        };
        let scan = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![page("/a.js"), page("/b.js")],
            tls: None,
            cors_probed: true,
            coverage_warnings: Vec::new(),
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
        };
        HardcodedSecretCheck.run(&target, &scan)
    }

    fn keys(found: &[Finding]) -> Vec<&str> {
        found.iter().map(Finding::kind).collect()
    }

    #[test]
    fn finds_indian_payment_and_messaging_keys() {
        let brevo = format!("xkeysib-{}-{}", "a1".repeat(32), "Zx9Qw2Er4Ty6Ui8O");
        let body = format!(
            r#"const rzp = "rzp_live_Ab12Cd34Ef56Gh";
               const RAZORPAY_KEY_SECRET = "q8W2zT5yR1uI7oP3aS6dF9gH";
               fetch("https://api.msg91.com/api/v5/flow/?authkey=341234Ab9xQz7LmN2pR5sT8v");
               const mail = "{brevo}";
               const cf = "cfsk_ma_prod_9f8e7d6c5b4a39281706_ab12cd34";"#
        );
        let found = findings(&body);
        assert_eq!(
            keys(&found),
            [
                "scripts.hardcoded-secret#razorpay-key-id",
                "scripts.hardcoded-secret#razorpay-secret",
                "scripts.hardcoded-secret#cashfree-secret",
                "scripts.hardcoded-secret#msg91-auth-key",
                "scripts.hardcoded-secret#brevo-api-key",
            ]
        );
        assert_eq!(found[0].severity(), Severity::None, "key IDs are public");
        assert!(found[1].severity() >= Severity::High);
        assert_eq!(found[1].evidence.len(), 2, "one place per page");
        for finding in &found {
            for evidence in &finding.evidence {
                assert!(
                    evidence.detail.contains("[redacted]"),
                    "{}",
                    evidence.detail
                );
            }
        }
        assert!(
            found.iter().all(|f| f.remediation.is_empty()),
            "diagnosis only"
        );
    }

    #[test]
    fn database_addresses_lose_their_passwords() {
        let found = findings(
            r#"const db = "mongodb+srv://shop:Hunter2-Very-Secret@cluster0.ab1cd.mongodb.net/prod";"#,
        );
        assert_eq!(keys(&found), ["scripts.hardcoded-secret#database-url"]);
        let detail = &found[0].evidence[0].detail;
        assert!(detail.contains("mongodb+srv://shop:[redacted]@cluster0.ab1cd.mongodb.net"));
        assert!(!detail.contains("Hunter2"));
    }

    #[test]
    fn placeholders_and_plain_words_are_not_secrets() {
        let found = findings(
            r#"const RAZORPAY_KEY_SECRET = "your_razorpay_secret_here";
               config = {password: "aaaaaaaaaaaaaaaaaaaa", apiKey: "process.env.API_KEY_VALUE"};
               ui = {password: "InvalidPasswordFormat", api_key: "application/json"};
               x = {client_secret: "abcdabcdabcdabcdabcd"};"#,
        );
        assert!(found.is_empty(), "{:?}", keys(&found));
        let real = findings(r#"x = {client_secret: "Zq7Lp2Xv9Rt4Mn8Bk3Wd"};"#);
        assert_eq!(keys(&real), ["scripts.hardcoded-secret#possible-secret"]);
        assert_eq!(real[0].severity(), Severity::None);
    }

    #[test]
    fn a_value_is_reported_once_under_its_most_specific_name() {
        let found = findings(r#"firebase = {apiKey: "AIzaSyD-1234567890abcdefghijklmnopqrstu"};"#);
        assert_eq!(keys(&found), ["scripts.hardcoded-secret#google-api-key"]);
        assert!(entropy("aaaa") < 0.1);
        assert!(entropy("Zq7Lp2Xv9Rt4Mn8Bk3Wd") > 4.0);
    }
}
