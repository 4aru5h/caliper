//! HTML form transport and CSRF hygiene checks.

use caliper_core::cvss::BaseVector;
use caliper_core::{Check, Evidence, Finding, ResourceKind, ScanSnapshot, ScanTarget};

fn parse_cvss(vector: &str) -> Option<BaseVector> {
    vector.parse().ok()
}

const CSRF_NAME_HINTS: &[&str] = &[
    "csrf",
    "xsrf",
    "_token",
    "authenticity_token",
    "__requestverificationtoken",
    "antiforgery",
    "nonce",
];

/// Checks HTML forms for insecure cleartext submission targets, password forms over GET,
/// and in-scope POST forms missing anti-CSRF tokens.
pub struct FormHygieneCheck;

impl Check for FormHygieneCheck {
    fn id(&self) -> &'static str {
        "forms.hygiene"
    }

    fn run(&self, target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut insecure_action = Vec::new();
        let mut password_over_get = Vec::new();
        let mut missing_csrf = Vec::new();

        for page in scan
            .pages
            .iter()
            .filter(|p| p.kind == ResourceKind::Document && (200..300).contains(&p.status))
        {
            for form in &page.forms {
                let has_password = form.inputs.iter().any(|i| i.kind == "password");
                let is_post = form.method.eq_ignore_ascii_case("POST");
                let is_get = form.method.eq_ignore_ascii_case("GET");

                if form.action.scheme() == "http" && (has_password || is_post) {
                    let kind_label = if has_password { "Password" } else { "POST" };
                    insecure_action.push(Evidence::automated(
                        page.url.clone(),
                        format!(
                            "{kind_label} form submits over plaintext HTTP to `{}`",
                            form.action
                        ),
                    ));
                }

                if has_password && is_get {
                    password_over_get.push(Evidence::automated(
                        page.url.clone(),
                        format!(
                            "Password form submits via HTTP GET to `{}` (exposes credentials in URL, logs, and browser history)",
                            form.action
                        ),
                    ));
                }

                // Only check CSRF tokens for forms posting to an in-scope origin (not third-party newsletter/SaaS forms).
                if is_post && !form.inputs.is_empty() && target.in_scope(&form.action) {
                    let has_csrf_input = form.inputs.iter().any(|i| {
                        i.kind == "hidden"
                            && i.name.as_deref().is_some_and(|n| {
                                let lower = n.to_ascii_lowercase();
                                CSRF_NAME_HINTS.iter().any(|h| lower.contains(h))
                            })
                    });
                    if !has_csrf_input {
                        missing_csrf.push(Evidence::automated(
                            page.url.clone(),
                            format!(
                                "POST form targeting `{}` has no recognizable hidden anti-CSRF token field",
                                form.action
                            ),
                        ));
                    }
                }
            }
        }

        let mut findings = Vec::new();

        if !insecure_action.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("insecure-action"),
                "Form Submits Sensitive Data Over Plaintext HTTP",
            );
            f.description = "A form (including credential or POST data) targets an unencrypted \
                `http://` endpoint, allowing on-path attackers to capture submitted payloads."
                .into();
            f.remediation = "Update the form `action` to an `https://` URL and enforce HTTPS \
                across the entire application."
                .into();
            f.cwe = Some(319);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N");
            f.evidence = insecure_action;
            findings.push(f);
        }

        if !password_over_get.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("password-over-get"),
                "Password Form Submits Credentials Using HTTP GET",
            );
            f.description = "A form containing a password input uses `method=\"GET\"`, placing \
                credentials directly in the URL query string where they are stored in browser \
                history, server access logs, proxy logs, and `Referer` headers."
                .into();
            f.remediation =
                "Change the form method to `POST` and submit exclusively over HTTPS.".into();
            f.cwe = Some(598);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N");
            f.evidence = password_over_get;
            findings.push(f);
        }

        if !missing_csrf.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("missing-csrf-token"),
                "POST Form Without Visible Anti-CSRF Token",
            );
            f.description = "One or more in-scope HTML POST forms do not include a recognizable \
                hidden anti-CSRF token. Verify whether state-changing requests are protected by \
                framework CSRF middleware, custom headers, or `SameSite` cookies."
                .into();
            f.remediation =
                "Include a per-session or per-request unpredictable synchronizer token \
                validated server-side on all state-changing requests, combined with `SameSite=Lax` \
                or `Strict` session cookies."
                    .into();
            f.cwe = Some(352);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N");
            f.evidence = missing_csrf;
            findings.push(f);
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Authorization, CrawledPage, Form, FormInput};
    use chrono::Utc;
    use url::Url;

    #[test]
    fn flags_password_get_and_skips_third_party_csrf() {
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
                url: Url::parse("https://example.com/").unwrap(),
                status: 200,
                kind: ResourceKind::Document,
                headers: Vec::new(),
                body: String::new(),
                title: None,
                forms: vec![
                    Form {
                        action: Url::parse("https://example.com/login").unwrap(),
                        method: "GET".into(),
                        inputs: vec![FormInput {
                            name: Some("pass".into()),
                            kind: "password".into(),
                            autocomplete: None,
                        }],
                    },
                    Form {
                        action: Url::parse("https://newsletter.vendor.test/subscribe").unwrap(),
                        method: "POST".into(),
                        inputs: vec![FormInput {
                            name: Some("email".into()),
                            kind: "email".into(),
                            autocomplete: None,
                        }],
                    },
                ],
                subresources: Vec::new(),
            }],
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: None,
            software: Vec::new(),
        };

        let findings = FormHygieneCheck.run(&target, &snap);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "forms.hygiene#password-over-get");
    }
}
