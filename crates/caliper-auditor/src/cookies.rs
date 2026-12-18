//! `Set-Cookie` security attribute posture checks (Secure, HttpOnly, SameSite).

use caliper_core::cvss::BaseVector;
use caliper_core::{Check, Evidence, Finding, ScanSnapshot, ScanTarget};

fn parse_cvss(vector: &str) -> Option<BaseVector> {
    vector.parse().ok()
}

/// Checks `Set-Cookie` headers for missing `Secure`, `HttpOnly`, or `SameSite` flags.
pub struct CookieFlagsCheck;

impl Check for CookieFlagsCheck {
    fn id(&self) -> &'static str {
        "cookies.flags"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut missing_secure = Vec::new();
        let mut missing_httponly = Vec::new();
        let mut missing_samesite = Vec::new();
        let mut broad_domain = Vec::new();

        for page in &scan.pages {
            for raw_cookie in page.header("set-cookie") {
                let parsed = parse_set_cookie(raw_cookie);
                if parsed.name.is_empty() || parsed.is_deletion {
                    continue;
                }

                if page.url.scheme() == "https" && !parsed.secure {
                    missing_secure.push(Evidence::automated(
                        page.url.clone(),
                        format!(
                            "Cookie `{}` set over HTTPS without `Secure` flag",
                            parsed.name
                        ),
                    ));
                }

                if !parsed.http_only && looks_sensitive(&parsed.name) {
                    missing_httponly.push(Evidence::automated(
                        page.url.clone(),
                        format!(
                            "Session/auth cookie `{}` set without `HttpOnly` flag",
                            parsed.name
                        ),
                    ));
                }

                // `Domain=` set to a parent sends the cookie to every
                // subdomain of it too, however forgotten.
                if looks_sensitive(&parsed.name)
                    && let (Some(domain), Some(host)) = (&parsed.domain, page.url.host_str())
                    && is_parent(domain, host)
                {
                    broad_domain.push(Evidence::automated(
                        page.url.clone(),
                        format!(
                            "Session/auth cookie `{}` is scoped to `Domain={domain}`, so every subdomain of {domain} receives it",
                            parsed.name
                        ),
                    ));
                }

                if parsed.same_site.is_none() {
                    missing_samesite.push(Evidence::automated(
                        page.url.clone(),
                        format!("Cookie `{}` set without `SameSite` attribute", parsed.name),
                    ));
                } else if parsed
                    .same_site
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case("none"))
                    && !parsed.secure
                {
                    missing_secure.push(Evidence::automated(
                        page.url.clone(),
                        format!(
                            "Cookie `{}` uses `SameSite=None` without required `Secure` flag",
                            parsed.name
                        ),
                    ));
                }
            }
        }

        let mut findings = Vec::new();

        if !missing_secure.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("missing-secure"),
                "Cookies Set Without Secure Flag",
            );
            f.description = "One or more cookies set over HTTPS omit the `Secure` attribute, \
                allowing the browser to transmit them over unencrypted HTTP connections."
                .into();
            f.cwe = Some(614);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N");
            f.evidence = missing_secure;
            findings.push(f);
        }

        if !missing_httponly.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("missing-httponly"),
                "Sensitive Cookies Set Without HttpOnly Flag",
            );
            f.description = "Session or authentication-related cookies omit the `HttpOnly` flag, \
                exposing them to theft via `document.cookie` if an XSS vulnerability exists."
                .into();
            f.cwe = Some(1004);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N");
            f.evidence = missing_httponly;
            findings.push(f);
        }

        if !missing_samesite.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("missing-samesite"),
                "Cookies Set Without SameSite Attribute",
            );
            f.description = "Cookies omit an explicit `SameSite` attribute (`Lax` or `Strict`), \
                weakening defense-in-depth against cross-site request forgery (CSRF)."
                .into();
            f.cwe = Some(1275);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N");
            f.evidence = missing_samesite;
            findings.push(f);
        }

        if !broad_domain.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("broad-domain"),
                "Session cookies are shared with every subdomain",
            );
            f.description = "Session or authentication cookies are set with a `Domain` attribute that names the parent domain. Browsers then send them to every subdomain as well, including forgotten test sites, marketing pages on other providers and any subdomain someone takes over. Whoever controls one of them can read the session and act as the signed-in user."
                .into();
            f.cwe = Some(1275);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N");
            f.references = vec![
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#domaindomain-value".into(),
            ];
            f.evidence = broad_domain;
            findings.push(f);
        }

        findings
    }
}

/// Whether `domain`, as a cookie's `Domain` gives it, is a parent of
/// `host` rather than the host itself.
fn is_parent(domain: &str, host: &str) -> bool {
    let domain = domain
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // Browsers refuse a single label such as `com`.
    domain.contains('.') && host.len() > domain.len() && host.ends_with(&format!(".{domain}"))
}

struct ParsedCookie {
    name: String,
    domain: Option<String>,
    secure: bool,
    http_only: bool,
    same_site: Option<String>,
    is_deletion: bool,
}

fn parse_set_cookie(raw: &str) -> ParsedCookie {
    let mut parts = raw.split(';');
    let first = parts.next().unwrap_or("").trim();
    let (name, value) = first
        .split_once('=')
        .map(|(n, v)| (n.trim().to_string(), v.trim()))
        .unwrap_or_else(|| (String::new(), ""));

    let mut secure = false;
    let mut http_only = false;
    let mut same_site = None;
    let mut domain = None;
    let mut is_deletion = value.is_empty() || value.eq_ignore_ascii_case("deleted");

    for attr in parts {
        let trimmed = attr.trim();
        if trimmed.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if trimmed.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("samesite") {
                same_site = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("domain") && !val.is_empty() {
                domain = Some(val.to_string());
            } else if (key.eq_ignore_ascii_case("max-age")
                && val.parse::<i64>().is_ok_and(|secs| secs <= 0))
                || (key.eq_ignore_ascii_case("expires") && val.contains("1970"))
            {
                is_deletion = true;
            }
        }
    }

    ParsedCookie {
        name,
        domain,
        secure,
        http_only,
        same_site,
        is_deletion,
    }
}

/// Whole-token hints for session/auth cookies that should carry `HttpOnly`.
/// Deliberately excludes `csrf`/`xsrf` (which JS must read in double-submit patterns).
const SENSITIVE_EXACT_NAMES: &[&str] = &[
    "phpsessid",
    "jsessionid",
    "asp.net_sessionid",
    "connect.sid",
    "sessionid",
    "session_id",
    "sid",
    "auth",
    "token",
    "jwt",
    "id_token",
    "access_token",
    "refresh_token",
];

const SENSITIVE_TOKENS: &[&str] = &[
    "session",
    "sess",
    "sid",
    "token",
    "auth",
    "jwt",
    "login",
    "sessionid",
];

fn looks_sensitive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    // Double-submit CSRF cookies (e.g. `XSRF-TOKEN`, `csrf_token`) must be readable by JS.
    if lower.contains("csrf") || lower.contains("xsrf") {
        return false;
    }
    if SENSITIVE_EXACT_NAMES.contains(&lower.as_str()) || lower.starts_with("aspsessionid") {
        return true;
    }
    // Split on delimiters (`_`, `-`, `.`) and camelCase boundaries so `authToken`,
    // `accessToken`, `sessionToken`, `connect.sid`, and `app_sid` match while
    // `residence` does not match `sid`.
    split_cookie_words(name)
        .iter()
        .any(|tok| SENSITIVE_TOKENS.contains(&tok.as_str()))
}

fn split_cookie_words(raw: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = raw.chars().collect();

    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            continue;
        }
        if ch.is_ascii_uppercase() && !current.is_empty() {
            let prev_lower = chars[idx - 1].is_ascii_lowercase() || chars[idx - 1].is_ascii_digit();
            let next_lower = chars.get(idx + 1).is_some_and(char::is_ascii_lowercase);
            if prev_lower || next_lower {
                words.push(std::mem::take(&mut current));
            }
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Authorization, CrawledPage, Header, ResourceKind};
    use chrono::Utc;
    use url::Url;

    #[test]
    fn flags_missing_cookie_attributes_without_leaking_values() {
        let target = ScanTarget::new(
            Url::parse("https://example.com/").unwrap(),
            Authorization {
                confirmed_by: "Aarush".into(),
                confirmed_at: Utc::now(),
                reference: None,
            },
        )
        .unwrap();

        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![CrawledPage {
                url: Url::parse("https://example.com/login").unwrap(),
                status: 200,
                kind: ResourceKind::Document,
                headers: vec![Header {
                    name: "set-cookie".into(),
                    value: "session_id=SUPER_SECRET_VALUE_12345; Path=/".into(),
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

        let findings = CookieFlagsCheck.run(&target, &snap);
        assert_eq!(findings.len(), 3);
        for f in &findings {
            for ev in &f.evidence {
                assert!(!ev.detail.contains("SUPER_SECRET_VALUE_12345"));
            }
        }
    }

    #[test]
    fn skips_deleted_csrf_and_non_sensitive_substring_cookies() {
        assert!(!looks_sensitive("XSRF-TOKEN"));
        assert!(!looks_sensitive("csrftoken"));
        assert!(!looks_sensitive("residence"));
        assert!(looks_sensitive("connect.sid"));
        assert!(looks_sensitive("app_session"));
        assert!(looks_sensitive("authToken"));
        assert!(looks_sensitive("accessToken"));
        assert!(looks_sensitive("sessionToken"));
        assert!(looks_sensitive("ASPSESSIONIDQSTQACBD"));

        let target = ScanTarget::new(
            Url::parse("https://example.com/").unwrap(),
            Authorization {
                confirmed_by: "Aarush".into(),
                confirmed_at: Utc::now(),
                reference: None,
            },
        )
        .unwrap();

        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![CrawledPage {
                url: Url::parse("https://example.com/logout").unwrap(),
                status: 200,
                kind: ResourceKind::Document,
                headers: vec![Header {
                    name: "set-cookie".into(),
                    value: "session_id=gone; Max-Age=0; Path=/".into(),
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

        assert!(CookieFlagsCheck.run(&target, &snap).is_empty());
    }

    #[test]
    fn session_cookies_scoped_to_the_parent_domain_are_flagged() {
        let target = ScanTarget::new(
            Url::parse("https://app.example.com/").unwrap(),
            Authorization::now("Aarush", None).unwrap(),
        )
        .unwrap();
        let cookie = |value: &str| Header {
            name: "Set-Cookie".into(),
            value: value.into(),
        };
        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![CrawledPage {
                url: Url::parse("https://app.example.com/login").unwrap(),
                status: 200,
                kind: ResourceKind::Document,
                headers: vec![
                    cookie(
                        "session=[redacted]; Domain=.example.com; Path=/; Secure; HttpOnly; SameSite=Lax",
                    ),
                    cookie("auth_token=x; domain=EXAMPLE.COM.; Secure; HttpOnly; SameSite=Lax"),
                    cookie("theme=dark; Domain=.example.com; Secure; SameSite=Lax"),
                    cookie("sid=y; Domain=app.example.com; Secure; HttpOnly; SameSite=Lax"),
                    cookie("jwt=z; Domain=.com; Secure; HttpOnly; SameSite=Lax"),
                    cookie("token=w; Domain=other-example.com; Secure; HttpOnly; SameSite=Lax"),
                ],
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
        let findings = CookieFlagsCheck.run(&target, &snap);
        let broad: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.kind() == "cookies.flags#broad-domain")
            .collect();
        assert_eq!(broad.len(), 1);
        let details: Vec<&str> = broad[0]
            .evidence
            .iter()
            .map(|e| e.detail.as_str())
            .collect();
        assert_eq!(details.len(), 2, "{details:?}");
        assert!(details[0].contains("`session`") && details[1].contains("`auth_token`"));
        assert!(is_parent(".example.com", "shop.example.com"));
        assert!(!is_parent("example.com", "example.com"));
        assert!(!is_parent("ample.com", "example.com"));
    }
}
