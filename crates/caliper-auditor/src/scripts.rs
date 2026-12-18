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
        "openai-api-key",
        "OpenAI API Key",
        r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b",
        Some(READ_SOME_WRITE),
    ),
    rule(
        "anthropic-api-key",
        "Anthropic API Key",
        r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}\b",
        Some(READ_SOME_WRITE),
    ),
    // An identifier, useless without its secret, so noted only.
    rule(
        "twilio-api-key",
        "Twilio API Key SID",
        r"\bSK[0-9a-f]{32}\b",
        None,
    ),
    by_name(
        "twilio-auth-token",
        "Twilio Auth Token",
        r#"(?i)twilio[\w-]{0,20}?(?:auth[_-]?)?token["'`\s:=]+["'`]([a-f0-9]{32})["'`]"#,
        Some(SEND_AS),
    ),
    rule(
        "sendgrid-api-key",
        "SendGrid API Key",
        r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
        Some(SEND_AS),
    ),
    // `key-` and 32 hex digits is also a common cache or element key, so
    // the name must be near it.
    by_name(
        "mailgun-api-key",
        "Mailgun API Key",
        r#"(?i)mailgun[\s\S]{0,80}?\b(key-[0-9a-f]{32})\b"#,
        Some(SEND_AS),
    ),
    rule(
        "mailchimp-api-key",
        "Mailchimp API Key",
        r"\b[0-9a-f]{32}-us[0-9]{1,2}\b",
        Some(READ_WRITE),
    ),
    rule(
        "gitlab-token",
        "GitLab Access Token",
        r"\bglpat-[0-9A-Za-z_-]{20,}\b",
        Some(READ_WRITE),
    ),
    rule(
        "npm-token",
        "npm Access Token",
        r"\bnpm_[A-Za-z0-9]{36}\b",
        Some(READ_WRITE),
    ),
    rule(
        "shopify-token",
        "Shopify Access Token",
        r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b",
        Some(READ_WRITE),
    ),
    rule(
        "telegram-bot-token",
        "Telegram Bot Token",
        r"\b[0-9]{8,10}:AA[0-9A-Za-z_-]{33}\b",
        Some(SEND_AS),
    ),
    rule(
        "discord-webhook",
        "Discord Webhook",
        r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}",
        Some(POST),
    ),
    rule(
        "google-oauth-secret",
        "Google OAuth Client Secret",
        r"\bGOCSPX-[A-Za-z0-9_-]{28}\b",
        Some(READ_SOME_WRITE),
    ),
    rule(
        "gcp-service-account",
        "Google Cloud Service Account Key",
        r#""type"\s*:\s*"service_account"[\s\S]{0,400}?"private_key"\s*:"#,
        Some(FULL),
    ),
    rule(
        "azure-storage-key",
        "Azure Storage Connection String",
        r"DefaultEndpointsProtocol=https?;AccountName=[A-Za-z0-9]{3,24};AccountKey=[A-Za-z0-9+/=]{80,}",
        Some(READ_WRITE),
    ),
    rule(
        "huggingface-token",
        "Hugging Face Access Token",
        r"\bhf_[A-Za-z]{34}\b",
        Some(READ_SOME_WRITE),
    ),
    rule(
        "digitalocean-token",
        "DigitalOcean Access Token",
        r"\bdo[opr]_v1_[a-f0-9]{64}\b",
        Some(FULL),
    ),
    rule(
        "square-token",
        "Square Access Token",
        r"\bEAAA[A-Za-z0-9_-]{60}\b",
        Some(READ_WRITE),
    ),
    rule(
        "paypal-braintree-token",
        "PayPal Braintree Access Token",
        r"\baccess_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}\b",
        Some(READ_WRITE),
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
    // Added in v1.0 Wave 3.
    rule(
        "slack-webhook",
        "Slack Workflow Webhook",
        r"https://hooks\.slack\.com/(?:workflows|triggers)/T[A-Z0-9]{6,}/[A-Za-z0-9/]{20,}",
        Some(POST),
    ),
    rule(
        "teams-webhook",
        "Microsoft Teams Incoming Webhook",
        r"https://[a-z0-9-]+\.webhook\.office\.com/webhookb2/[0-9a-f-]{36}@[0-9a-f-]{36}/IncomingWebhook/[0-9a-f]{32}/[0-9a-f-]{36}(?:/[A-Za-z0-9_-]{20,})?",
        Some(POST),
    ),
    rule(
        "netlify-token",
        "Netlify Personal Access Token",
        r"\bnfp_[A-Za-z0-9]{36}\b",
        Some(READ_WRITE),
    ),
    by_name(
        "netlify-token",
        "Netlify Access Token",
        r#"(?i)netlify[_-]?(?:auth[_-]?|access[_-]?|api[_-]?)?token["'`]?\s*[:=]\s*["'`]([A-Za-z0-9_-]{40,64})["'`]"#,
        Some(READ_WRITE),
    ),
    by_name(
        "vercel-token",
        "Vercel Access Token",
        r#"(?i)vercel[_-]?(?:api[_-]?|access[_-]?|auth[_-]?)?token["'`]?\s*[:=]\s*["'`]([A-Za-z0-9]{24})["'`]"#,
        Some(READ_WRITE),
    ),
    by_name(
        "algolia-admin-key",
        "Algolia Admin API Key",
        r#"(?i)(?:algolia[_-]?admin[_-]?(?:api[_-]?)?key|adminApiKey|admin_api_key)["'`]?\s*[:=]\s*["'`]([a-f0-9]{32})["'`]"#,
        Some(READ_WRITE),
    ),
    by_name(
        "cloudflare-api-token",
        "Cloudflare API Token",
        r#"(?i)(?:cloudflare|\bcf)[_-]?(?:api[_-]?)?(?:token|key)["'`]?\s*[:=]\s*["'`]([A-Za-z0-9_-]{37,40})["'`]"#,
        Some(READ_WRITE),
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

/// Server data that frameworks ship to the browser to start the page:
/// Next.js `__NEXT_DATA__`, Nuxt `__NUXT__`, and the `__INITIAL_STATE__`,
/// `__PRELOADED_STATE__` and `__APOLLO_STATE__` stores of Redux, Vuex and
/// Apollo. Text from it, up to this many bytes, is read.
const MAX_STATE_BYTES: usize = 512 * 1024;

/// The start-up data in a page, with what names it.
fn hydration_blobs(body: &str) -> Vec<(&'static str, &str)> {
    let mut blobs = Vec::new();
    if let Some(at) = body.find("id=\"__NEXT_DATA__\"")
        && let Some(open) = body[at..].find('>')
    {
        let rest = &body[at + open + 1..];
        blobs.push(("__NEXT_DATA__", cut(rest)));
    }
    for name in [
        "__NUXT__",
        "__INITIAL_STATE__",
        "__PRELOADED_STATE__",
        "__APOLLO_STATE__",
    ] {
        let mut from = 0;
        while let Some(at) = body[from..].find(&format!("window.{name}")) {
            let start = from + at;
            let rest = &body[start..];
            if let Some(eq) = rest[..rest.len().min(80)].find('=') {
                blobs.push((name, cut(&rest[eq + 1..])));
            }
            from = start + name.len() + 7;
            if blobs.len() >= 8 {
                break;
            }
        }
    }
    blobs
}

/// `rest` up to the end of its script, at most [`MAX_STATE_BYTES`].
fn cut(rest: &str) -> &str {
    let mut end = rest
        .find("</script")
        .unwrap_or(rest.len())
        .min(MAX_STATE_BYTES);
    while !rest.is_char_boundary(end) {
        end -= 1;
    }
    &rest[..end]
}

fn hydration_patterns() -> &'static [(&'static str, Regex); 3] {
    static PATTERNS: OnceLock<[(&'static str, Regex); 3]> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let re = |text: &str| Regex::new(text).expect("valid pattern");
        [
            (
                "internal-address",
                re(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:internal|corp|intranet|lan)|localhost:\d{2,5})\b"),
            ),
            (
                "email",
                re(r#"(?i)["']?(?:e-?mail|email_?address|user_?email|customer_?email|contact_?email)["']?\s*:\s*["']([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,})["']"#),
            ),
            (
                "secret",
                re(r#"(?i)["']?([A-Za-z_]*(?:secret|password|passwd|private_?key|service_?role(?:_?key)?|database_?url|connection_?string|dsn)[A-Za-z_]*)["']?\s*:\s*["']([^"'\s]{8,300})["']"#),
            ),
        ]
    })
}

/// An address shown with its local part hidden, such as `r***@shop.example`.
fn masked_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first: String = local.chars().take(1).collect();
            format!("{first}***@{domain}")
        }
        None => "[redacted]".to_owned(),
    }
}

/// Server data shipped to every visitor that holds internal addresses,
/// people's email addresses, or values named like secrets.
pub struct HydrationLeakCheck;

impl Check for HydrationLeakCheck {
    fn id(&self) -> &'static str {
        "scripts.hydration-leak"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let [(_, internal), (_, email), (_, secret)] = hydration_patterns();
        let (mut addresses, mut emails, mut secrets) = (Vec::new(), Vec::new(), Vec::new());
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for page in scan
            .pages
            .iter()
            .filter(|page| page.kind == ResourceKind::Document && (200..300).contains(&page.status))
        {
            for (name, blob) in hydration_blobs(&page.body) {
                let hosts: BTreeSet<&str> = internal
                    .find_iter(blob)
                    .map(|m| m.as_str())
                    .take(5)
                    .collect();
                if !hosts.is_empty() && seen.insert(format!("a\n{}", page.url)) {
                    addresses.push(Evidence::automated(
                        page.url.clone(),
                        format!(
                            "`{name}` names internal addresses: {}",
                            hosts.into_iter().collect::<Vec<_>>().join(", ")
                        ),
                    ));
                }
                let people: BTreeSet<String> = email
                    .captures_iter(blob)
                    .map(|capture| capture[1].to_ascii_lowercase())
                    .collect();
                // A signed-in scan sees its own account's address.
                let enough = if scan.authenticated { 2 } else { 1 };
                if people.len() >= enough && seen.insert(format!("e\n{}", page.url)) {
                    let shown: Vec<String> =
                        people.iter().take(5).map(|e| masked_email(e)).collect();
                    emails.push(Evidence::automated(
                        page.url.clone(),
                        format!(
                            "`{name}` holds {} email address{}: {}",
                            people.len(),
                            if people.len() == 1 { "" } else { "es" },
                            shown.join(", ")
                        ),
                    ));
                }
                for capture in secret.captures_iter(blob).take(20) {
                    let (key, value) = (&capture[1], &capture[2]);
                    let address = value.contains("://") && value.contains('@');
                    let named_public = key.to_ascii_lowercase().contains("public");
                    if named_public
                        || !(address || looks_random(value))
                        || !seen.insert(format!("s\n{}\n{key}\n{value}", page.url))
                    {
                        continue;
                    }
                    let shown = match address {
                        true => without_password(value),
                        false => mask_secret(value),
                    };
                    secrets.push(Evidence::automated(
                        page.url.clone(),
                        format!("`{name}` sets `{key}` to `{shown}`"),
                    ));
                }
            }
        }
        let mut findings = Vec::new();
        let mut add = |key: &str,
                       title: &str,
                       description: &str,
                       vector: &str,
                       cwe: u32,
                       evidence: Vec<Evidence>| {
            if evidence.is_empty() {
                return;
            }
            let mut f = Finding::automated(self.id(), Some(key), title);
            f.description = description.to_owned();
            f.cwe = Some(cwe);
            f.cvss = parse_cvss(vector);
            f.evidence = evidence;
            findings.push(f);
        };
        add(
            "secret",
            "Server data sent to the browser holds secret values",
            "The data that the server sends to every visitor to start the page (such as Next.js `__NEXT_DATA__` or a Redux store) has values named like passwords, secret keys or database addresses, and they look real. Anyone can read them in the page's source.",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            200,
            secrets,
        );
        add(
            "email",
            "Server data sent to the browser holds people's email addresses",
            "The data that the server sends to start the page holds email addresses of customers or staff. Anyone who opens the page can collect them, for spam, phishing or to look them up in leaked password lists.",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            359,
            emails,
        );
        add(
            "internal-address",
            "Server data sent to the browser names internal servers",
            "The data that the server sends to start the page names private network addresses or internal host names. They map out systems behind the website for an attacker, though they can't be reached from the internet directly.",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            200,
            addresses,
        );
        findings
    }
}

/// What a JSON Web Token says about itself. It is decoded here only, never
/// sent anywhere, and its signature isn't checked.
struct Token {
    header: serde_json::Value,
    claims: serde_json::Value,
}

fn decode_token(token: &str) -> Option<Token> {
    use base64::Engine;
    let mut parts = token.split('.');
    let decode = |part: &str| -> Option<serde_json::Value> {
        let bytes = base64::prelude::BASE64_URL_SAFE_NO_PAD
            .decode(part.trim_end_matches('='))
            .ok()?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        value.is_object().then_some(value)
    };
    let header = decode(parts.next()?)?;
    let claims = decode(parts.next()?)?;
    header.get("alg")?;
    Some(Token { header, claims })
}

/// Claim values that give a token administrator or service powers.
fn privileged(claims: &serde_json::Value) -> Vec<String> {
    let mut found = Vec::new();
    let strong = |text: &str| {
        let lower = text.to_ascii_lowercase();
        [
            "admin",
            "service_role",
            "superuser",
            "root",
            "owner",
            "staff",
        ]
        .iter()
        .any(|word| {
            lower == *word
                || lower
                    .split([':', '_', '-', '.', ' ', '/'])
                    .any(|part| part == *word)
        })
    };
    for key in [
        "role",
        "roles",
        "scope",
        "scopes",
        "permissions",
        "groups",
        "user_role",
        "app_role",
    ] {
        let values: Vec<&str> = match &claims[key] {
            serde_json::Value::String(text) => text.split_whitespace().collect(),
            serde_json::Value::Array(items) => items.iter().filter_map(|v| v.as_str()).collect(),
            _ => Vec::new(),
        };
        for value in values
            .into_iter()
            .filter(|value| value.len() <= 40 && strong(value))
        {
            found.push(format!("{key}={value}"));
        }
    }
    for key in ["admin", "is_admin", "isAdmin", "superuser", "is_staff"] {
        if claims[key] == serde_json::Value::Bool(true) {
            found.push(format!("{key}=true"));
        }
    }
    found
}

/// JSON Web Tokens written into pages and scripts that are unsigned, never
/// expire, or carry administrator or service powers. Read by decoding
/// their base64 alone.
pub struct EmbeddedJwtCheck;

impl Check for EmbeddedJwtCheck {
    fn id(&self) -> &'static str {
        "scripts.jwt"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        static TOKEN: OnceLock<Regex> = OnceLock::new();
        let pattern = TOKEN.get_or_init(|| {
            Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
                .expect("valid")
        });
        let (mut unsigned, mut lasting, mut powerful) = (Vec::new(), Vec::new(), Vec::new());
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for page in scan.pages.iter().filter(|page| {
            matches!(page.kind, ResourceKind::Document | ResourceKind::Script)
                && (200..300).contains(&page.status)
        }) {
            for found in pattern.find_iter(&page.body).take(20) {
                let raw = found.as_str();
                if !seen.insert(format!("{}\n{raw}", page.url)) {
                    continue;
                }
                let Some(token) = decode_token(raw) else {
                    continue;
                };
                let alg = token.header["alg"].as_str().unwrap_or_default().to_owned();
                // Supabase service keys have their own check.
                let supabase = token.claims["iss"].as_str() == Some("supabase");
                let shown = mask_secret(raw);
                if alg.eq_ignore_ascii_case("none") {
                    unsigned.push(Evidence::automated(
                        page.url.clone(),
                        format!(
                            "Token `{shown}` says `\"alg\": \"{alg}\"`: it carries no signature"
                        ),
                    ));
                }
                if token.claims.get("exp").is_none() {
                    lasting.push(Evidence::automated(
                        page.url.clone(),
                        format!("Token `{shown}` ({alg}) has no `exp` claim, so it never expires"),
                    ));
                }
                let powers = privileged(&token.claims);
                // A signed-in scan sees its own account's token.
                if !powers.is_empty() && !supabase && !scan.authenticated {
                    powerful.push(Evidence::automated(
                        page.url.clone(),
                        format!("Token `{shown}` ({alg}) claims {}", powers.join(", ")),
                    ));
                }
            }
        }
        let mut findings = Vec::new();
        let mut add = |key: &str,
                       title: &str,
                       description: &str,
                       vector: &str,
                       cwe: u32,
                       evidence: Vec<Evidence>| {
            if evidence.is_empty() {
                return;
            }
            let mut f = Finding::automated(self.id(), Some(key), title);
            f.description = description.to_owned();
            f.cwe = Some(cwe);
            f.cvss = parse_cvss(vector);
            f.references = vec!["https://datatracker.ietf.org/doc/html/rfc8725".into()];
            f.evidence = evidence;
            findings.push(f);
        };
        add(
            "privileged-claims",
            "A token with administrator powers is published in the site's code",
            "A JSON Web Token written into a page or script claims administrator or service powers. If the site's back end accepts it, anyone who copies it from the source can act with those powers. Caliper only decoded the token to read its claims; it never used it.",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            798,
            powerful,
        );
        add(
            "alg-none",
            "An unsigned token (`alg: none`) is published in the site's code",
            "A JSON Web Token in a page or script says it uses no signature. If the back end that issued it accepts unsigned tokens, anyone can write one with any identity and powers they like. That can only be confirmed by hand; Caliper only decoded the token.",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
            347,
            unsigned,
        );
        add(
            "no-expiry",
            "A token that never expires is published in the site's code",
            "A JSON Web Token in a page or script has no expiry time. Whoever copies it can use it for as long as its signing key stays the same, which is often years.",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
            613,
            lasting,
        );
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
            authenticated: false,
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
            authenticated: false,
        };

        assert!(SourceMapExposureCheck.run(&target, &snap).is_empty());
    }
}

#[cfg(test)]
mod secret_tests {
    use super::*;
    use caliper_core::cvss::Severity;
    use caliper_core::{Authorization, CrawledPage, Header};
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
            authenticated: false,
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
    fn finds_common_saas_keys_in_pages_and_bundles() {
        // Split so that secret scanners on code hosts don't flag the fakes.
        let sendgrid = format!(
            "SG.{}.{}",
            "abcdefghijKLMNOPQRST12", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123456"
        );
        let openai = format!(
            "sk-proj-{}T3Blbk{}{}",
            "a1B2c3D4e5F6g7H8i9J0", "FJ", "z9Y8x7W6v5U4t3S2r1Q0"
        );
        let gitlab = format!("glpat-{}", "Ab3dEf6hIj9lMn2pQr5t");
        let telegram = format!("123456789:AA{}", "Hk3jLm9pQr2sTv5wXy8zAb1cDe4fGh7iJ");
        let service_account =
            r#"{"type": "service_account", "project_id": "shop", "private_key": "-----"}"#;
        let found = findings(&format!(
            "<!-- {sendgrid} --><script>var o=\"{openai}\";var g=\"{gitlab}\";var t=\"{telegram}\";</script>{service_account}"
        ));
        let keys = keys(&found);
        for key in [
            "scripts.hardcoded-secret#sendgrid-api-key",
            "scripts.hardcoded-secret#openai-api-key",
            "scripts.hardcoded-secret#gitlab-token",
            "scripts.hardcoded-secret#telegram-bot-token",
            "scripts.hardcoded-secret#gcp-service-account",
        ] {
            assert!(keys.contains(&key), "missing {key} in {keys:?}");
        }
        for finding in &found {
            for evidence in &finding.evidence {
                assert!(!evidence.detail.contains(&gitlab), "masked");
            }
        }
    }

    #[test]
    fn identifiers_and_lookalike_keys_are_not_live_secrets() {
        let cache = format!("key-{}", "0123456789abcdef0123456789abcdef");
        let found = findings(&format!(r#"cache.set("{cache}", v);"#));
        assert!(found.is_empty(), "{:?}", keys(&found));

        let mailgun = format!("key-{}", "9f8e7d6c5b4a39281706f5e4d3c2b1a0");
        let found = findings(&format!(r#"const MAILGUN_API_KEY = "{mailgun}";"#));
        assert_eq!(keys(&found), ["scripts.hardcoded-secret#mailgun-api-key"]);
        assert_eq!(
            found[0].severity(),
            Severity::High,
            "sends mail as the company"
        );

        let sid = format!("SK{}", "0123456789abcdef0123456789abcdef");
        let found = findings(&format!(r#"twilio = {{sid: "{sid}"}};"#));
        assert_eq!(keys(&found), ["scripts.hardcoded-secret#twilio-api-key"]);
        assert_eq!(found[0].severity(), Severity::None);
    }

    #[test]
    fn a_value_is_reported_once_under_its_most_specific_name() {
        let found = findings(r#"firebase = {apiKey: "AIzaSyD-1234567890abcdefghijklmnopqrstu"};"#);
        assert_eq!(keys(&found), ["scripts.hardcoded-secret#google-api-key"]);
        assert!(entropy("aaaa") < 0.1);
        assert!(entropy("Zq7Lp2Xv9Rt4Mn8Bk3Wd") > 4.0);
    }

    fn scan_of(pages: Vec<CrawledPage>) -> ScanSnapshot {
        ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages,
            tls: None,
            cors_probed: false,
            coverage_warnings: Vec::new(),
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        }
    }

    fn doc(path: &str, kind: ResourceKind, body: &str) -> CrawledPage {
        CrawledPage {
            url: Url::parse("https://shop.example/")
                .unwrap()
                .join(path)
                .unwrap(),
            status: 200,
            kind,
            headers: vec![Header {
                name: "content-type".into(),
                value: "text/html".into(),
            }],
            body: body.into(),
            title: None,
            forms: Vec::new(),
            subresources: Vec::new(),
        }
    }

    fn target() -> ScanTarget {
        ScanTarget::new(
            Url::parse("https://shop.example/").unwrap(),
            Authorization::now("Aarush", None).unwrap(),
        )
        .unwrap()
    }

    fn jwt(header: &str, claims: &str, signature: &str) -> String {
        use base64::Engine;
        let encode = |text: &str| base64::prelude::BASE64_URL_SAFE_NO_PAD.encode(text);
        format!("{}.{}.{signature}", encode(header), encode(claims))
    }

    #[test]
    fn server_start_up_data_leaks_are_found_and_masked() {
        let next = r#"<script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{"apiBase":"http://10.0.3.17:8080","db":{"databaseUrl":"postgres://app:Sup3rS3cretPw@db.internal:5432/shop"},"order":{"email":"ravi.kumar@gmail.com"},"publicKey":"pk_live_abcdefghijklmnop","stripeSecret":"rk_9f8e7d6c5b4a3f2e1d0c"}}}</script><script>var x=1;</script>"#;
        let nuxt = r#"<script>window.__INITIAL_STATE__={"config":{"password":"changeme-your-password"},"user":{"name":"A"}}</script>"#;
        let findings = HydrationLeakCheck.run(
            &target(),
            &scan_of(vec![
                doc("/", ResourceKind::Document, next),
                doc("/b", ResourceKind::Document, nuxt),
            ]),
        );
        let kinds: Vec<&str> = findings.iter().map(Finding::kind).collect();
        assert_eq!(
            kinds,
            [
                "scripts.hydration-leak#secret",
                "scripts.hydration-leak#email",
                "scripts.hydration-leak#internal-address",
            ]
        );
        let all: String = findings
            .iter()
            .flat_map(|f| f.evidence.iter().map(|e| e.detail.clone()))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            all.contains("postgres://app:[redacted]@db.internal:5432/shop"),
            "{all}"
        );
        assert!(all.contains("r***@gmail.com"), "{all}");
        assert!(
            all.contains("10.0.3.17") && all.contains("db.internal"),
            "{all}"
        );
        for hidden in [
            "Sup3rS3cretPw",
            "ravi.kumar",
            "9f8e7d6c5b4a3f2e1d0c",
            "pk_live_abcdefghijklmnop",
        ] {
            assert!(!all.contains(hidden), "{hidden} in {all}");
        }
        assert!(!all.contains("changeme"), "placeholders don't count");
        assert_eq!(
            findings[0].evidence.len(),
            2,
            "the address and stripeSecret"
        );
    }

    #[test]
    fn a_signed_in_scan_ignores_its_own_address_and_token_powers() {
        let page =
            r#"<script>window.__PRELOADED_STATE__={"me":{"email":"owner@shop.example"}}</script>"#;
        let admin = jwt(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"sub":"1","role":"admin","exp":1999999999}"#,
            "c2lnbmF0dXJlc2lnbmF0dXJl",
        );
        let mut scan = scan_of(vec![doc(
            "/",
            ResourceKind::Document,
            &format!("{page}<script>var t='{admin}'</script>"),
        )]);
        assert!(!HydrationLeakCheck.run(&target(), &scan).is_empty());
        assert!(!EmbeddedJwtCheck.run(&target(), &scan).is_empty());
        scan.authenticated = true;
        assert!(HydrationLeakCheck.run(&target(), &scan).is_empty());
        assert!(EmbeddedJwtCheck.run(&target(), &scan).is_empty());
    }

    #[test]
    fn embedded_tokens_are_decoded_but_never_shown_whole() {
        let unsigned = jwt(r#"{"alg":"none"}"#, r#"{"sub":"42","exp":1999999999}"#, "");
        let forever = jwt(
            r#"{"alg":"HS256"}"#,
            r#"{"sub":"guest","scope":"read"}"#,
            "abcDEF123_-xyz",
        );
        let service = jwt(
            r#"{"alg":"HS256"}"#,
            r#"{"iss":"api","roles":["user","platform:admin"],"exp":1999999999}"#,
            "sig_sig_sig_sig",
        );
        let supabase = jwt(
            r#"{"alg":"HS256"}"#,
            r#"{"iss":"supabase","role":"service_role","exp":1999999999}"#,
            "sig_sig_sig_sig",
        );
        let body = format!(
            "const a='{unsigned}',b=\"{forever}\";fetch(u,{{headers:{{Authorization:'Bearer {service}'}}}});k='{supabase}';var junk='eyJhbGciOi.eyJzdWIiOi.zzz';"
        );
        let findings = EmbeddedJwtCheck.run(
            &target(),
            &scan_of(vec![doc("/app.js", ResourceKind::Script, &body)]),
        );
        let kinds: Vec<&str> = findings.iter().map(Finding::kind).collect();
        assert_eq!(
            kinds,
            [
                "scripts.jwt#privileged-claims",
                "scripts.jwt#alg-none",
                "scripts.jwt#no-expiry"
            ]
        );
        assert_eq!(
            findings[0].evidence.len(),
            1,
            "the Supabase key has its own check"
        );
        assert!(
            findings[0].evidence[0]
                .detail
                .contains("roles=platform:admin")
        );
        assert_eq!(findings[2].evidence.len(), 1);
        for f in &findings {
            for e in &f.evidence {
                for token in [&unsigned, &forever, &service] {
                    assert!(!e.detail.contains(token.as_str()), "{}", e.detail);
                }
                assert!(
                    !e.detail.contains("guest"),
                    "claim values other than powers stay hidden"
                );
            }
        }
    }

    #[test]
    fn the_new_secret_rules_find_webhooks_and_platform_tokens() {
        let body = [
            "const teams='https://contoso.webhook.office.com/webhookb2/0f8fad5b-d9cb-469f-a165-70867728950e@72f988bf-86f1-41af-91ab-2d7cd011db47/IncomingWebhook/3b1c4f9a8e2d4c6b9a7f0e1d2c3b4a59/7c9e6679-7425-40de-944b-e07fc1f90ae7';",
            "const n='nfp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';",
            "const cfg={algoliaAdminKey:'9f3c2b1a7e6d5c4b3a291807f6e5d4c3'};",
            "CLOUDFLARE_API_TOKEN='Zq3xV9-k2LmN8pR4tY7wB1cD5fG0hJ6sA_eU3oI9';",
            "const VERCEL_TOKEN = 'aB3dE6gH9jK2mN5pQ8sT1vW4';",
            concat!(
                "const flow='https://hooks.slack.com/",
                "workflows/T0123ABCD/A04Q8K9P7L1/498512345678901234/Ab12Cd34Ef56Gh78Ij90Kl12';",
            ),
            "const algoliaSearchKey='9f3c2b1a7e6d5c4b3a291807f6e5d4c3';",
        ]
        .join("\n");
        let findings = HardcodedSecretCheck.run(
            &target(),
            &scan_of(vec![doc("/app.js", ResourceKind::Script, &body)]),
        );
        let kinds: Vec<&str> = findings.iter().map(Finding::kind).collect();
        for expected in [
            "scripts.hardcoded-secret#teams-webhook",
            "scripts.hardcoded-secret#netlify-token",
            "scripts.hardcoded-secret#algolia-admin-key",
            "scripts.hardcoded-secret#cloudflare-api-token",
            "scripts.hardcoded-secret#vercel-token",
            "scripts.hardcoded-secret#slack-webhook",
        ] {
            assert!(kinds.contains(&expected), "{expected} in {kinds:?}");
        }
        let algolia = findings
            .iter()
            .find(|f| f.kind() == "scripts.hardcoded-secret#algolia-admin-key")
            .unwrap();
        assert_eq!(algolia.evidence.len(), 1, "a search key isn't an admin key");
    }
}
