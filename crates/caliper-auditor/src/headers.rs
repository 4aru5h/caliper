//! HTTP transport, security headers, CSP quality, and server disclosure checks.

use std::collections::HashMap;

use caliper_core::cvss::BaseVector;
use caliper_core::{Check, CrawledPage, Evidence, Finding, ResourceKind, ScanSnapshot, ScanTarget};

fn parse_cvss(vector: &str) -> Option<BaseVector> {
    vector.parse().ok()
}

fn html_documents(scan: &ScanSnapshot) -> impl Iterator<Item = &CrawledPage> {
    scan.pages
        .iter()
        .filter(|p| p.kind == ResourceKind::Document && (200..300).contains(&p.status))
}

/// Flags targets served over unencrypted HTTP instead of HTTPS.
pub struct CleartextTransportCheck;

impl Check for CleartextTransportCheck {
    fn id(&self) -> &'static str {
        "transport.cleartext-http"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let evidence: Vec<Evidence> = html_documents(scan)
            .filter(|p| p.url.scheme() == "http")
            .map(|p| {
                Evidence::automated(
                    p.url.clone(),
                    format!("Page served over cleartext HTTP (status {})", p.status),
                )
            })
            .collect();

        if evidence.is_empty() {
            return Vec::new();
        }

        let mut f = Finding::automated(self.id(), None, "Application Served Over Unencrypted HTTP");
        f.description = "One or more pages were served over plaintext HTTP rather than HTTPS. \
            Traffic in transit can be intercepted or modified by an on-path attacker."
            .into();
        f.references = vec![
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_Transport_Layer_Security".into(),
        ];
        f.cwe = Some(319);
        f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N");
        f.evidence = evidence;
        vec![f]
    }
}

/// Checks for missing or weak `Strict-Transport-Security` (HSTS) on HTTPS documents.
pub struct HstsCheck;

impl Check for HstsCheck {
    fn id(&self) -> &'static str {
        "headers.hsts-missing"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut missing = Vec::new();
        let mut weak = Vec::new();

        for page in html_documents(scan).filter(|p| p.url.scheme() == "https") {
            match page.header("strict-transport-security").next() {
                None => missing.push(Evidence::automated(
                    page.url.clone(),
                    "Missing Strict-Transport-Security header",
                )),
                Some(val) => {
                    let max_age = parse_hsts_max_age(val);
                    if max_age.unwrap_or(0) < 15_768_000 {
                        weak.push(Evidence::automated(
                            page.url.clone(),
                            format!("Weak HSTS header (max-age < 6 months): `{val}`"),
                        ));
                    }
                }
            }
        }

        let mut findings = Vec::new();
        if !missing.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                None,
                "Missing HTTP Strict-Transport-Security (HSTS) Header",
            );
            f.description = "HTTPS responses do not include a Strict-Transport-Security header, \
                leaving returning visitors vulnerable to SSL-stripping downgrade attacks."
                .into();
            f.references = vec![
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security".into(),
            ];
            f.cwe = Some(523);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N");
            f.evidence = missing;
            findings.push(f);
        }

        if !weak.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("weak-max-age"),
                "Weak HTTP Strict-Transport-Security (HSTS) Max-Age",
            );
            f.description = "Strict-Transport-Security is present, but its `max-age` is shorter \
                than the recommended minimum of 6 months (15,768,000 seconds)."
                .into();
            f.cwe = Some(523);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N");
            f.evidence = weak;
            findings.push(f);
        }

        findings
    }
}

fn parse_hsts_max_age(header: &str) -> Option<u64> {
    for part in header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("max-age")
        {
            return v.trim().trim_matches('"').parse::<u64>().ok();
        }
    }
    None
}

/// Checks for missing or overly permissive `Content-Security-Policy` headers.
pub struct CspCheck;

impl Check for CspCheck {
    fn id(&self) -> &'static str {
        "headers.csp"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut missing = Vec::new();
        let mut weak = Vec::new();

        for page in html_documents(scan) {
            let csp_values: Vec<&str> = page.header("content-security-policy").collect();
            if csp_values.is_empty() {
                missing.push(Evidence::automated(
                    page.url.clone(),
                    "Missing Content-Security-Policy header",
                ));
                continue;
            }

            let joined = csp_values.join("; ");
            let directives = parse_csp_directives(&joined);
            let mut issues = Vec::new();

            // Determine the effective directive governing scripts: `script-src` falls back to `default-src`.
            let script_tokens = directives
                .get("script-src")
                .or_else(|| directives.get("default-src"));

            match script_tokens {
                None => {
                    issues.push(
                        "defines neither `script-src` nor `default-src` (scripts are unrestricted)",
                    );
                }
                Some(tokens) => {
                    let has_nonce_or_hash = tokens.iter().any(|t| {
                        t.starts_with("'nonce-")
                            || t.starts_with("'sha256-")
                            || t.starts_with("'sha384-")
                            || t.starts_with("'sha512-")
                    });
                    let has_strict_dynamic = tokens.iter().any(|t| t == "'strict-dynamic'");
                    if tokens.iter().any(|t| t == "'unsafe-inline'") && !has_nonce_or_hash {
                        issues.push("allows `'unsafe-inline'` in script execution");
                    }
                    if tokens.iter().any(|t| t == "'unsafe-eval'") {
                        issues.push("allows `'unsafe-eval'` in script execution");
                    }
                    if tokens.iter().any(|t| t == "*") && !has_strict_dynamic {
                        issues.push("permits wildcard `*` script source");
                    }
                    // With `'strict-dynamic'`, modern browsers ignore `https:` and `http:` fallbacks.
                    // `data:` and `blob:` are reported by `headers.csp-bypass`.
                    let has_broad_scheme = tokens
                        .iter()
                        .any(|t| !has_strict_dynamic && matches!(t.as_str(), "https:" | "http:"));
                    if has_broad_scheme {
                        issues.push("permits broad scheme-wide script source (`https:`/`http:`)");
                    }
                }
            }

            if !directives.contains_key("object-src") && !directives.contains_key("default-src") {
                issues.push("missing `default-src` and `object-src`");
            }

            if !issues.is_empty() {
                weak.push(Evidence::automated(
                    page.url.clone(),
                    format!("CSP {}: `{}`", issues.join(", "), truncate(&joined, 220)),
                ));
            }
        }

        let mut findings = Vec::new();
        if !missing.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("missing"),
                "Missing Content-Security-Policy (CSP) Header",
            );
            f.description = "Responses do not define a Content-Security-Policy header. Without CSP, \
                the browser has no defense-in-depth restriction against injected scripts or data exfiltration."
                .into();
            f.references = vec!["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP".into()];
            f.cwe = Some(693);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N");
            f.evidence = missing;
            findings.push(f);
        }

        if !weak.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("weak"),
                "Weak Content-Security-Policy (CSP) Directives",
            );
            f.description =
                "A Content-Security-Policy header is present, but its script policy is \
                missing or permits unsafe sources such as `'unsafe-inline'`, `'unsafe-eval'`, \
                wildcards (`*`), or broad schemes (`https:`/`http:`)."
                    .into();
            f.references = vec!["https://web.dev/articles/strict-csp".into()];
            f.cwe = Some(693);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N");
            f.evidence = weak;
            findings.push(f);
        }

        findings
    }
}

fn parse_csp_directives(csp: &str) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for raw in csp.split(';') {
        let mut parts = raw.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let key = name.to_ascii_lowercase();
        let tokens: Vec<String> = parts.map(str::to_ascii_lowercase).collect();
        // Per CSP spec, if a directive appears twice in one header, the first wins.
        map.entry(key).or_insert(tokens);
    }
    map
}

/// Script sources that let anyone serve a script the policy trusts: shared
/// cloud storage and hosting, where anyone can upload a file, and public
/// CDNs of npm packages, which carry old AngularJS and other libraries
/// known to run code written into the page. Matched as `*.<suffix>` or the
/// host itself.
const BYPASS_WILDCARDS: &[&str] = &[
    "googleapis.com",
    "storage.googleapis.com",
    "appspot.com",
    "firebaseapp.com",
    "web.app",
    "cloudfront.net",
    "amazonaws.com",
    "s3.amazonaws.com",
    "blob.core.windows.net",
    "azurewebsites.net",
    "azureedge.net",
    "herokuapp.com",
    "vercel.app",
    "netlify.app",
    "github.io",
    "pages.dev",
    "workers.dev",
];

/// Single hosts that serve any npm package or any GitHub file.
const BYPASS_HOSTS: &[&str] = &[
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "ajax.googleapis.com",
    "raw.githubusercontent.com",
    "storage.googleapis.com",
    "cdn.rawgit.com",
];

/// Why a script source lets anyone's scripts run, if it does.
fn bypass_source(token: &str) -> Option<&'static str> {
    let host = token
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split(['/', ':'])
        .next()
        .unwrap_or_default()
        .trim_end_matches('.');
    if let Some(suffix) = host.strip_prefix("*.") {
        return BYPASS_WILDCARDS
            .iter()
            .any(|known| suffix == *known || suffix.ends_with(&format!(".{known}")))
            .then_some("shared hosting or storage where anyone can upload a script");
    }
    if BYPASS_HOSTS.contains(&host) {
        return Some(
            "a public CDN that serves any package, including libraries that run code written into the page",
        );
    }
    None
}

/// Weaknesses of a script policy that let an attacker's script run despite
/// it: trusted hosts anyone can upload to, `data:` and `blob:` sources, and
/// the missing `base-uri` and `object-src` restrictions.
pub struct CspBypassCheck;

impl Check for CspBypassCheck {
    fn id(&self) -> &'static str {
        "headers.csp-bypass"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let (mut hosts, mut schemes, mut base, mut object) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for page in html_documents(scan) {
            let values: Vec<&str> = page.header("content-security-policy").collect();
            if values.is_empty() {
                continue;
            }
            let joined = values.join("; ");
            let directives = parse_csp_directives(&joined);
            if let Some(tokens) = directives
                .get("script-src")
                .or_else(|| directives.get("default-src"))
            {
                // With `'strict-dynamic'`, browsers ignore host and scheme sources.
                if !tokens.iter().any(|t| t == "'strict-dynamic'") {
                    let found: Vec<String> = tokens
                        .iter()
                        .filter_map(|token| Some(format!("`{token}` ({})", bypass_source(token)?)))
                        .collect();
                    if !found.is_empty() {
                        hosts.push(Evidence::automated(
                            page.url.clone(),
                            format!("Scripts are trusted from {}", found.join(", ")),
                        ));
                    }
                }
                let risky: Vec<&str> = tokens
                    .iter()
                    .map(String::as_str)
                    .filter(|t| matches!(*t, "data:" | "blob:"))
                    .collect();
                if !risky.is_empty() {
                    schemes.push(Evidence::automated(
                        page.url.clone(),
                        format!("The script policy allows `{}`", risky.join("` and `")),
                    ));
                }
            }
            // `base-uri` never falls back to `default-src`.
            if !directives.contains_key("base-uri") {
                base.push(Evidence::automated(
                    page.url.clone(),
                    "The policy has no `base-uri` directive",
                ));
            }
            let objects = directives
                .get("object-src")
                .or_else(|| directives.get("default-src"));
            if !objects.is_some_and(|tokens| tokens.len() == 1 && tokens[0] == "'none'") {
                object.push(Evidence::automated(
                    page.url.clone(),
                    "The policy doesn't set `object-src 'none'`",
                ));
            }
        }
        let mut findings = Vec::new();
        let mut add = |key: &str,
                       title: &str,
                       description: &str,
                       vector: Option<&str>,
                       evidence: Vec<Evidence>| {
            if evidence.is_empty() {
                return;
            }
            let mut f = Finding::automated(self.id(), Some(key), title);
            f.description = description.to_owned();
            f.references = vec!["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP".into()];
            f.cwe = Some(693);
            f.cvss = vector.and_then(parse_cvss);
            f.evidence = evidence;
            findings.push(f);
        };
        add(
            "bypass-host",
            "The script policy trusts hosts where anyone can publish scripts",
            "The Content-Security-Policy lets pages run scripts from shared cloud storage, shared hosting or public package CDNs. Anyone can publish a file there, so an attacker who can inject markup into a page can load their own script from such a host and the policy will allow it. The policy then gives little protection against cross-site scripting.",
            Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"),
            hosts,
        );
        add(
            "script-data-blob",
            "The script policy allows `data:` or `blob:` scripts",
            "The Content-Security-Policy lets pages run scripts from `data:` or `blob:` addresses. An attacker who can inject markup can put a whole script into such an address, so the policy doesn't stop injected scripts.",
            Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"),
            schemes,
        );
        add(
            "base-uri",
            "The Content-Security-Policy doesn't restrict `base-uri`",
            "The policy doesn't say which addresses a `<base>` tag may name. An attacker who can inject one tag can point every relative script address on the page at their own server, which can defeat a policy built on nonces.",
            Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
            base,
        );
        add(
            "object-src",
            "The Content-Security-Policy doesn't block plugins (`object-src 'none'`)",
            "The policy allows `<object>` and `<embed>` content. Browsers no longer run Flash, so the risk is small today, but such content can still load other documents that the script policy doesn't cover.",
            None,
            object,
        );
        findings
    }
}

/// Whether a page holds a password field.
fn has_password_form(page: &CrawledPage) -> bool {
    page.forms.iter().any(|form| {
        form.inputs
            .iter()
            .any(|input| input.kind.eq_ignore_ascii_case("password"))
    })
}

/// Signed-in and login pages that don't keep other sites from reading their
/// responses (`Cross-Origin-Resource-Policy`) or embedding cross-origin
/// content without consent (`Cross-Origin-Embedder-Policy`).
pub struct CrossOriginIsolationCheck;

impl Check for CrossOriginIsolationCheck {
    fn id(&self) -> &'static str {
        "headers.cross-origin-isolation"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let (mut corp, mut coep) = (Vec::new(), Vec::new());
        for page in html_documents(scan) {
            if !scan.authenticated && !has_password_form(page) {
                continue;
            }
            let why = match scan.authenticated {
                true => "Signed-in page",
                false => "Login page",
            };
            if page.header("cross-origin-resource-policy").next().is_none() {
                corp.push(Evidence::automated(
                    page.url.clone(),
                    format!("{why} without a Cross-Origin-Resource-Policy header"),
                ));
            }
            if page.header("cross-origin-embedder-policy").next().is_none() {
                coep.push(Evidence::automated(
                    page.url.clone(),
                    format!("{why} without a Cross-Origin-Embedder-Policy header"),
                ));
            }
        }
        let mut findings = Vec::new();
        if !corp.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("corp-missing"),
                "Sensitive pages don't set Cross-Origin-Resource-Policy",
            );
            f.description = "Pages that show account data or take passwords don't send `Cross-Origin-Resource-Policy`. Without it, another site a signed-in visitor opens can load these responses into its own page, and browser side channels such as Spectre can then leak their contents.".into();
            f.references = vec![
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy"
                    .into(),
            ];
            f.cwe = Some(693);
            f.cvss = scan
                .authenticated
                .then(|| parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"))
                .flatten();
            f.evidence = corp;
            findings.push(f);
        }
        if !coep.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("coep-missing"),
                "Sensitive pages don't set Cross-Origin-Embedder-Policy",
            );
            f.description = "Pages that show account data or take passwords don't send `Cross-Origin-Embedder-Policy`, so they can't be isolated from other sites' content in the browser. This is defence in depth rather than a weakness on its own.".into();
            f.references = vec![
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Embedder-Policy"
                    .into(),
            ];
            f.cwe = Some(693);
            f.cvss = None;
            f.evidence = coep;
            findings.push(f);
        }
        findings
    }
}

/// Methods a site advertises that change content or reflect requests:
/// `TRACE`, `PUT`, `DELETE` and the WebDAV methods. Only the `Allow` header
/// of one `OPTIONS` answer is read; no such request is ever sent.
pub struct HttpMethodsCheck;

const WRITE_METHODS: &[&str] = &[
    "PUT",
    "DELETE",
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
];

impl Check for HttpMethodsCheck {
    fn id(&self) -> &'static str {
        "headers.http-methods"
    }

    fn run(&self, target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let methods = &scan.discovered.allowed_methods;
        if !scan.discovered.methods_probed || methods.is_empty() {
            return Vec::new();
        }
        let listed = |wanted: &[&str]| -> Vec<&str> {
            methods
                .iter()
                .map(String::as_str)
                .filter(|method| wanted.contains(method))
                .collect()
        };
        let mut findings = Vec::new();
        let at = target.base_url().clone();
        let trace = listed(&["TRACE", "TRACK"]);
        if !trace.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("trace"),
                "The server advertises the TRACE method",
            );
            f.description = "The server says it accepts `TRACE`, which echoes a request back, headers included. In old browsers and through some proxies, this has let a script read cookies marked HttpOnly (cross-site tracing). Only the advertisement was read; TRACE wasn't sent.".into();
            f.references =
                vec!["https://owasp.org/www-community/attacks/Cross_Site_Tracing".into()];
            f.cwe = Some(16);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N");
            f.evidence = vec![Evidence::automated(
                at.clone(),
                format!("`OPTIONS` answered with methods {}", methods.join(", ")),
            )];
            findings.push(f);
        }
        let writes = listed(WRITE_METHODS);
        if !writes.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("write"),
                format!(
                    "The server advertises methods that change files ({})",
                    writes.join(", ")
                ),
            );
            f.description = "The server's answer to `OPTIONS` lists methods that create, change or delete content, such as `PUT`, `DELETE` or WebDAV's `PROPFIND`. On a website's front page, that often means WebDAV or a write-enabled default handler is switched on. Whether they work without a login wasn't tested, as Caliper never sends them; someone should confirm it by hand.".into();
            f.references = vec![
                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods".into(),
            ];
            f.cwe = Some(749);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N");
            f.evidence = vec![Evidence::automated(
                at,
                format!("`OPTIONS` answered with methods {}", methods.join(", ")),
            )];
            findings.push(f);
        }
        findings
    }
}

/// Checks for missing clickjacking protection (`X-Frame-Options` or restrictive CSP `frame-ancestors`).
pub struct ClickjackingCheck;

impl Check for ClickjackingCheck {
    fn id(&self) -> &'static str {
        "headers.clickjacking-protection-missing"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence = Vec::new();

        for page in html_documents(scan) {
            let has_xfo = page.header("x-frame-options").any(|v| {
                let u = v.trim().to_ascii_uppercase();
                u == "DENY" || u == "SAMEORIGIN"
            });
            let has_restrictive_frame_ancestors = page.header("content-security-policy").any(|v| {
                let directives = parse_csp_directives(v);
                directives.get("frame-ancestors").is_some_and(|tokens| {
                    !tokens.is_empty()
                        && !tokens
                            .iter()
                            .any(|t| t == "*" || t == "https:" || t == "http:")
                })
            });

            if !has_xfo && !has_restrictive_frame_ancestors {
                evidence.push(Evidence::automated(
                    page.url.clone(),
                    "Neither X-Frame-Options (DENY/SAMEORIGIN) nor a restrictive CSP frame-ancestors is set",
                ));
            }
        }

        if evidence.is_empty() {
            return Vec::new();
        }

        let mut f = Finding::automated(
            self.id(),
            None,
            "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
        );
        f.description = "Pages can be embedded inside third-party `<iframe>` elements, enabling \
            UI redressing (clickjacking) attacks against authenticated users."
            .into();
        f.cwe = Some(1021);
        f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N");
        f.evidence = evidence;
        vec![f]
    }
}

/// Checks for missing `X-Content-Type-Options: nosniff`.
pub struct ContentTypeOptionsCheck;

impl Check for ContentTypeOptionsCheck {
    fn id(&self) -> &'static str {
        "headers.xcto-missing"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let evidence: Vec<Evidence> = html_documents(scan)
            .filter(|page| {
                !page
                    .header("x-content-type-options")
                    .any(|v| v.trim().eq_ignore_ascii_case("nosniff"))
            })
            .map(|page| {
                Evidence::automated(
                    page.url.clone(),
                    "Missing `X-Content-Type-Options: nosniff` header",
                )
            })
            .collect();

        if evidence.is_empty() {
            return Vec::new();
        }

        let mut f = Finding::automated(
            self.id(),
            None,
            "Missing X-Content-Type-Options: nosniff Header",
        );
        f.description = "Responses omit `X-Content-Type-Options: nosniff`, allowing browsers to \
            MIME-sniff content types and potentially interpret non-executable files as scripts."
            .into();
        f.cwe = Some(693);
        f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N");
        f.evidence = evidence;
        vec![f]
    }
}

/// Checks for missing `Referrer-Policy` header.
pub struct ReferrerPolicyCheck;

impl Check for ReferrerPolicyCheck {
    fn id(&self) -> &'static str {
        "headers.referrer-policy-missing"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let evidence: Vec<Evidence> = html_documents(scan)
            .filter(|page| page.header("referrer-policy").next().is_none())
            .map(|page| Evidence::automated(page.url.clone(), "Missing Referrer-Policy header"))
            .collect();

        if evidence.is_empty() {
            return Vec::new();
        }

        let mut f = Finding::automated(self.id(), None, "Missing Referrer-Policy Header");
        f.description = "Responses do not specify a `Referrer-Policy` header. Sensitive path or \
            query parameters may leak to third-party origins via the `Referer` header."
            .into();
        f.cwe = Some(200);
        f.cvss = None;
        f.evidence = evidence;
        vec![f]
    }
}

/// Checks for missing `Permissions-Policy` header on HTML documents.
pub struct PermissionsPolicyCheck;

impl Check for PermissionsPolicyCheck {
    fn id(&self) -> &'static str {
        "headers.permissions-policy-missing"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence = Vec::new();
        for page in html_documents(scan) {
            if page.header("permissions-policy").next().is_none() {
                evidence.push(Evidence::automated(
                    page.url.clone(),
                    "Missing Permissions-Policy header",
                ));
            }
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut f = Finding::automated(self.id(), None, "Missing Permissions-Policy Header");
        f.description = "Responses do not include a `Permissions-Policy` header to restrict \
            powerful browser APIs such as geolocation, camera, microphone, or payment."
            .into();
        f.references = vec![
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy".into(),
        ];
        f.cwe = Some(693);
        f.cvss = None;
        f.evidence = evidence;
        vec![f]
    }
}

/// Checks for missing `Cross-Origin-Opener-Policy` header on HTML documents.
pub struct CoopCheck;

impl Check for CoopCheck {
    fn id(&self) -> &'static str {
        "headers.coop-missing"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence = Vec::new();
        for page in html_documents(scan) {
            if page.header("cross-origin-opener-policy").next().is_none() {
                evidence.push(Evidence::automated(
                    page.url.clone(),
                    "Missing Cross-Origin-Opener-Policy header",
                ));
            }
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut f = Finding::automated(
            self.id(),
            None,
            "Missing Cross-Origin-Opener-Policy (COOP) Header",
        );
        f.description = "Responses do not set `Cross-Origin-Opener-Policy`, leaving the browsing \
            context group shared with cross-origin tabs that open or are opened by this site."
            .into();
        f.references = vec![
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy"
                .into(),
        ];
        f.cwe = Some(693);
        f.cvss = None;
        f.evidence = evidence;
        vec![f]
    }
}

/// Checks that pages with password forms set `Cache-Control: no-store`.
pub struct SensitiveCacheControlCheck;

impl Check for SensitiveCacheControlCheck {
    fn id(&self) -> &'static str {
        "headers.cache-control-sensitive"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence = Vec::new();
        for page in html_documents(scan) {
            let has_password = page.forms.iter().any(|form| {
                form.inputs
                    .iter()
                    .any(|input| input.kind.eq_ignore_ascii_case("password"))
            });
            if !has_password {
                continue;
            }
            let has_no_store = page
                .header("cache-control")
                .any(|val| val.to_ascii_lowercase().contains("no-store"));
            if !has_no_store {
                let current = page
                    .header("cache-control")
                    .next()
                    .map(|v| format!("`cache-control: {}`", truncate(v, 80)))
                    .unwrap_or_else(|| "missing `Cache-Control` header".to_owned());
                evidence.push(Evidence::automated(
                    page.url.clone(),
                    format!("Page with password form lacks `no-store` ({current})"),
                ));
            }
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut f = Finding::automated(
            self.id(),
            None,
            "Login or Password Page Missing Cache-Control: no-store",
        );
        f.description = "Pages containing password fields do not send `Cache-Control: no-store`, \
            allowing browsers or shared proxies to store sensitive responses on disk."
            .into();
        f.cwe = Some(525);
        f.cvss = "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N".parse().ok();
        f.evidence = evidence;
        vec![f]
    }
}

/// Inspects captured `/robots.txt` for sensitive internal paths listed in `Disallow:`.
pub struct RobotsSensitivePathsCheck;

const SENSITIVE_ROBOTS_TOKENS: &[&str] = &[
    "/admin",
    "/wp-admin",
    "/backup",
    "/.env",
    "/.git",
    "/phpmyadmin",
    "/phpinfo",
    "/graphql",
    "/swagger",
    "/internal",
    "/debug",
    "/staging",
    "/private",
    "/config",
    "/secret",
];

impl Check for RobotsSensitivePathsCheck {
    fn id(&self) -> &'static str {
        "site.robots-sensitive-paths"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence = Vec::new();
        for page in &scan.pages {
            if page.kind != ResourceKind::Other
                || !page.url.path().eq_ignore_ascii_case("/robots.txt")
                || !(200..300).contains(&page.status)
            {
                continue;
            }
            for line in page.body.lines() {
                let trimmed = line.trim();
                if trimmed.len() <= 9 || !trimmed[..9].eq_ignore_ascii_case("disallow:") {
                    continue;
                }
                let path = trimmed[9..].split('#').next().unwrap_or_default().trim();
                let lower = path.to_ascii_lowercase();
                if SENSITIVE_ROBOTS_TOKENS
                    .iter()
                    .any(|tok| lower.contains(tok))
                {
                    evidence.push(Evidence::automated(
                        page.url.clone(),
                        format!("`robots.txt` disallows `{}`", truncate(path, 100)),
                    ));
                }
            }
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut f = Finding::automated(
            self.id(),
            None,
            "Sensitive Internal Paths Listed in robots.txt",
        );
        f.description =
            "`robots.txt` is public and does not block access. Listing administrative, \
            backup, or debug paths in `Disallow:` gives attackers a map of sensitive endpoints."
                .into();
        f.cwe = Some(200);
        f.cvss = None;
        f.evidence = evidence;
        vec![f]
    }
}

/// Checks for verbose `Server` or `X-Powered-By` technology version disclosure.
pub struct ServerDisclosureCheck;

impl Check for ServerDisclosureCheck {
    fn id(&self) -> &'static str {
        "headers.server-disclosure"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence = Vec::new();

        for page in html_documents(scan) {
            for hdr_name in ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"] {
                for val in page.header(hdr_name) {
                    if !val.trim().is_empty() {
                        evidence.push(Evidence::automated(
                            page.url.clone(),
                            format!("Discloses `{hdr_name}: {val}`"),
                        ));
                    }
                }
            }
            for val in page.header("server") {
                if val.contains('/') && val.chars().any(|c| c.is_ascii_digit()) {
                    evidence.push(Evidence::automated(
                        page.url.clone(),
                        format!("Discloses versioned `server: {val}`"),
                    ));
                }
            }
        }

        if evidence.is_empty() {
            return Vec::new();
        }

        let mut f = Finding::automated(
            self.id(),
            None,
            "Server & Framework Version Disclosure in HTTP Headers",
        );
        f.description = "HTTP response headers expose specific web server or framework versions, \
            helping attackers map the target to known version-specific vulnerabilities."
            .into();
        f.cwe = Some(200);
        f.cvss = None;
        f.evidence = evidence;
        vec![f]
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max).collect();
        format!("{cut}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Authorization, Header};
    use chrono::Utc;
    use url::Url;

    fn sample_target(url: &str) -> ScanTarget {
        ScanTarget::new(
            Url::parse(url).unwrap(),
            Authorization {
                confirmed_by: "Aarush".into(),
                confirmed_at: Utc::now(),
                reference: None,
            },
        )
        .unwrap()
    }

    fn page_with_headers(url: &str, headers: &[(&str, &str)]) -> CrawledPage {
        CrawledPage {
            url: Url::parse(url).unwrap(),
            status: 200,
            kind: ResourceKind::Document,
            headers: headers
                .iter()
                .map(|(k, v)| Header {
                    name: (*k).into(),
                    value: (*v).into(),
                })
                .collect(),
            body: String::new(),
            title: None,
            forms: Vec::new(),
            subresources: Vec::new(),
        }
    }

    #[test]
    fn hsts_check_flags_missing_and_weak() {
        let target = sample_target("https://example.com/");
        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![
                page_with_headers("https://example.com/", &[]),
                page_with_headers(
                    "https://example.com/weak",
                    &[("strict-transport-security", "max-age=3600")],
                ),
            ],
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: None,
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };

        let findings = HstsCheck.run(&target, &snap);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.cvss.is_some()));
    }

    #[test]
    fn csp_allows_style_unsafe_inline_and_nonce_override() {
        let target = sample_target("https://example.com/");
        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![page_with_headers(
                "https://example.com/",
                &[(
                    "content-security-policy",
                    "default-src 'self'; script-src 'nonce-abc123' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'",
                )],
            )],
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: None,
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };

        assert!(CspCheck.run(&target, &snap).is_empty());
    }

    #[test]
    fn csp_flags_missing_script_policy_and_https_scheme() {
        let target = sample_target("https://example.com/");
        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![
                page_with_headers(
                    "https://example.com/no-script",
                    &[(
                        "content-security-policy",
                        "img-src 'self'; object-src 'none'",
                    )],
                ),
                page_with_headers(
                    "https://example.com/scheme",
                    &[(
                        "content-security-policy",
                        "script-src https:; object-src 'none'",
                    )],
                ),
            ],
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: None,
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };

        let findings = CspCheck.run(&target, &snap);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence.len(), 2);
    }

    #[test]
    fn csp_allows_strict_dynamic_with_https_http_fallbacks() {
        let target = sample_target("https://example.com/");
        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![page_with_headers(
                "https://example.com/",
                &[(
                    "content-security-policy",
                    "script-src 'nonce-r4nd0m' 'unsafe-inline' 'strict-dynamic' https: http:; object-src 'none'; base-uri 'none'",
                )],
            )],
            tls: None,
            cors_probed: true,
            coverage_warnings: Vec::new(),
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };

        assert!(CspCheck.run(&target, &snap).is_empty());
    }

    #[test]
    fn clickjacking_does_not_accept_wildcard_frame_ancestors() {
        let target = sample_target("https://example.com/");
        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![page_with_headers(
                "https://example.com/",
                &[("content-security-policy", "frame-ancestors *")],
            )],
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: None,
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };

        let findings = ClickjackingCheck.run(&target, &snap);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn flags_permissions_policy_coop_sensitive_cache_and_robots_paths() {
        let target = sample_target("https://example.com/");
        let mut login = page_with_headers("https://example.com/login", &[]);
        login.forms.push(caliper_core::Form {
            action: Url::parse("https://example.com/login").unwrap(),
            method: "POST".into(),
            inputs: vec![caliper_core::FormInput {
                name: Some("pw".into()),
                kind: "password".into(),
                autocomplete: None,
            }],
        });
        let robots = CrawledPage {
            url: Url::parse("https://example.com/robots.txt").unwrap(),
            status: 200,
            kind: ResourceKind::Other,
            headers: vec![],
            body: "User-agent: *\nDisallow: /admin/panel\nDisallow: /public\n".into(),
            title: None,
            forms: vec![],
            subresources: vec![],
        };
        let snap = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![login, robots],
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: None,
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };

        assert_eq!(PermissionsPolicyCheck.run(&target, &snap).len(), 1);
        assert_eq!(CoopCheck.run(&target, &snap).len(), 1);
        assert_eq!(SensitiveCacheControlCheck.run(&target, &snap).len(), 1);
        let robots_findings = RobotsSensitivePathsCheck.run(&target, &snap);
        assert_eq!(robots_findings.len(), 1);
        assert_eq!(robots_findings[0].evidence.len(), 1);
        assert!(
            robots_findings[0].evidence[0]
                .detail
                .contains("/admin/panel")
        );
    }

    fn snapshot(pages: Vec<CrawledPage>) -> ScanSnapshot {
        ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages,
            tls: None,
            cors_probed: true,
            coverage_warnings: Vec::new(),
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        }
    }

    fn keys(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(Finding::kind).collect()
    }

    #[test]
    fn csp_bypass_hosts_schemes_and_missing_restrictions() {
        let target = sample_target("https://example.com/");
        let snap = snapshot(vec![
            page_with_headers(
                "https://example.com/a",
                &[(
                    "content-security-policy",
                    "default-src 'self'; script-src 'self' https://*.cloudfront.net *.googleapis.com cdn.jsdelivr.net https://d111.cloudfront.net fonts.googleapis.com blob:",
                )],
            ),
            page_with_headers(
                "https://example.com/strict",
                &[(
                    "content-security-policy",
                    "script-src 'nonce-abc' 'strict-dynamic' https://*.amazonaws.com; object-src 'none'; base-uri 'none'",
                )],
            ),
            page_with_headers(
                "https://example.com/data",
                &[(
                    "content-security-policy",
                    "script-src 'self' data:; object-src 'none'; base-uri 'self'",
                )],
            ),
        ]);
        let findings = CspBypassCheck.run(&target, &snap);
        assert_eq!(
            keys(&findings),
            [
                "headers.csp-bypass#bypass-host",
                "headers.csp-bypass#script-data-blob",
                "headers.csp-bypass#base-uri",
                "headers.csp-bypass#object-src",
            ]
        );
        let hosts = &findings[0].evidence;
        assert_eq!(hosts.len(), 1, "strict-dynamic ignores host sources");
        let detail = &hosts[0].detail;
        for flagged in [
            "`https://*.cloudfront.net`",
            "`*.googleapis.com`",
            "`cdn.jsdelivr.net`",
        ] {
            assert!(detail.contains(flagged), "{detail}");
        }
        for owned in ["d111.cloudfront.net", "fonts.googleapis.com"] {
            assert!(!detail.contains(owned), "{detail}");
        }
        assert_eq!(findings[1].evidence.len(), 2, "blob: and data:");
        assert_eq!(
            findings[2].evidence.len(),
            1,
            "only the first page lacks base-uri"
        );
        assert_eq!(findings[3].severity(), caliper_core::cvss::Severity::None);
        // `data:` is no longer reported twice.
        let weak = CspCheck.run(&target, &snap);
        assert!(weak.iter().all(|f| {
            f.evidence
                .iter()
                .all(|e| !e.detail.contains("data:") || e.detail.contains('`'))
        }));
        assert!(weak.iter().all(|f| f.evidence.iter().all(|e| {
            !e.detail
                .contains("broad scheme-wide script source (`https:`/`http:`/`data:`)")
        })));
    }

    #[test]
    fn cross_origin_isolation_only_for_signed_in_or_login_pages() {
        let target = sample_target("https://example.com/");
        let mut login = page_with_headers("https://example.com/login", &[]);
        login.forms.push(caliper_core::Form {
            action: Url::parse("https://example.com/login").unwrap(),
            method: "post".into(),
            inputs: vec![caliper_core::FormInput {
                name: Some("pw".into()),
                kind: "password".into(),
                autocomplete: None,
            }],
        });
        let plain = page_with_headers("https://example.com/about", &[]);
        let isolated = {
            let mut page = page_with_headers(
                "https://example.com/login2",
                &[
                    ("cross-origin-resource-policy", "same-origin"),
                    ("cross-origin-embedder-policy", "require-corp"),
                ],
            );
            page.forms = login.forms.clone();
            page
        };
        let snap = snapshot(vec![login, plain.clone(), isolated]);
        let findings = CrossOriginIsolationCheck.run(&target, &snap);
        assert_eq!(
            keys(&findings),
            [
                "headers.cross-origin-isolation#corp-missing",
                "headers.cross-origin-isolation#coep-missing"
            ]
        );
        assert_eq!(findings[0].evidence.len(), 1);
        assert_eq!(
            findings[0].severity(),
            caliper_core::cvss::Severity::None,
            "informational when not signed in"
        );

        let mut signed_in = snapshot(vec![plain]);
        assert!(
            CrossOriginIsolationCheck
                .run(&target, &signed_in)
                .is_empty()
        );
        signed_in.authenticated = true;
        let findings = CrossOriginIsolationCheck.run(&target, &signed_in);
        assert_eq!(findings[0].severity(), caliper_core::cvss::Severity::Low);
    }

    #[test]
    fn advertised_methods_are_reported_only_when_they_change_or_echo() {
        let target = sample_target("https://example.com/");
        let with = |methods: &[&str], probed: bool| {
            let mut snap = snapshot(Vec::new());
            snap.discovered.methods_probed = probed;
            snap.discovered.allowed_methods = methods.iter().map(|m| (*m).to_owned()).collect();
            snap
        };
        assert!(
            HttpMethodsCheck
                .run(&target, &with(&["GET", "HEAD", "OPTIONS", "POST"], true))
                .is_empty()
        );
        let findings = HttpMethodsCheck.run(
            &target,
            &with(&["GET", "HEAD", "TRACE", "PUT", "DELETE", "PROPFIND"], true),
        );
        assert_eq!(
            keys(&findings),
            ["headers.http-methods#trace", "headers.http-methods#write"]
        );
        assert!(findings[1].title.contains("PUT, DELETE, PROPFIND"));
        assert_eq!(
            findings[0].evidence[0].location.web().unwrap().as_str(),
            "https://example.com/"
        );
        assert!(
            HttpMethodsCheck
                .run(&target, &with(&["TRACE"], false))
                .is_empty()
        );
    }
}
