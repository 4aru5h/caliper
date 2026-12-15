//! Cross-Origin Resource Sharing (CORS) posture checks.

use caliper_core::cvss::BaseVector;
use caliper_core::{Check, Evidence, Finding, ScanSnapshot, ScanTarget};

/// Matches the passive synthetic `Origin` sent by `caliper-crawler`.
const CORS_PROBE_ORIGIN: &str = "https://caliper-cors-probe.invalid";

fn parse_cvss(vector: &str) -> Option<BaseVector> {
    vector.parse().ok()
}

/// Checks for dangerous CORS response headers: arbitrary `Origin` reflection,
/// trusted `null` origin, and misconfigured `*` + credentials.
pub struct CorsCheck;

impl Check for CorsCheck {
    fn id(&self) -> &'static str {
        "cors.misconfiguration"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut reflected_with_creds = Vec::new();
        let mut reflected_no_creds = Vec::new();
        let mut wildcard_creds = Vec::new();
        let mut null_origin = Vec::new();

        for page in &scan.pages {
            let acao = page
                .header("access-control-allow-origin")
                .next()
                .map(str::trim);
            let acac = page
                .header("access-control-allow-credentials")
                .any(|v| v.trim().eq_ignore_ascii_case("true"));

            match acao {
                Some(val) if val.eq_ignore_ascii_case(CORS_PROBE_ORIGIN) => {
                    if acac {
                        reflected_with_creds.push(Evidence::automated(
                            page.url.clone(),
                            format!(
                                "Reflected arbitrary `Origin: {CORS_PROBE_ORIGIN}` with `Access-Control-Allow-Credentials: true`"
                            ),
                        ));
                    } else {
                        reflected_no_creds.push(Evidence::automated(
                            page.url.clone(),
                            format!(
                                "Reflected arbitrary `Origin: {CORS_PROBE_ORIGIN}` in `Access-Control-Allow-Origin`"
                            ),
                        ));
                    }
                }
                Some("*") if acac => {
                    wildcard_creds.push(Evidence::automated(
                        page.url.clone(),
                        "Response sets `Access-Control-Allow-Origin: *` alongside `Access-Control-Allow-Credentials: true` (blocked by browsers, but indicates misconfigured CORS intent)",
                    ));
                }
                Some(val) if val.eq_ignore_ascii_case("null") => {
                    null_origin.push(Evidence::automated(
                        page.url.clone(),
                        format!(
                            "Response trusts `Access-Control-Allow-Origin: null` (credentials={acac})"
                        ),
                    ));
                }
                _ => {}
            }
        }

        let mut findings = Vec::new();

        if !reflected_with_creds.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("reflected-origin-credentials"),
                "CORS Policy Reflects Arbitrary Origins With Credentials",
            );
            f.description = "The server reflects untrusted `Origin` header values directly into \
                `Access-Control-Allow-Origin` while also setting `Access-Control-Allow-Credentials: true`. \
                Any third-party website can make authenticated cross-origin requests and read private responses."
                .into();
            f.remediation = "Validate incoming `Origin` headers against an explicit server-side \
                allowlist of trusted HTTPS origins instead of echoing arbitrary origins, and include `Vary: Origin`."
                .into();
            f.cwe = Some(942);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N");
            f.evidence = reflected_with_creds;
            findings.push(f);
        }

        if !reflected_no_creds.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("reflected-origin"),
                "CORS Policy Reflects Arbitrary Origins",
            );
            f.description = "The server echoes untrusted `Origin` values into `Access-Control-Allow-Origin`. \
                While `Access-Control-Allow-Credentials` was not set, reflecting arbitrary origins is \
                fragile and can expose IP-restricted or internal content."
                .into();
            f.remediation =
                "If responses are intentionally public, use `Access-Control-Allow-Origin: *` \
                explicitly; otherwise validate against a strict origin allowlist."
                    .into();
            f.cwe = Some(942);
            f.cvss = None;
            f.evidence = reflected_no_creds;
            findings.push(f);
        }

        if !wildcard_creds.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("wildcard-with-credentials"),
                "Misconfigured CORS Headers (Wildcard Origin With Credentials)",
            );
            f.description = "Responses combine `Access-Control-Allow-Origin: *` with \
                `Access-Control-Allow-Credentials: true`. Browsers reject this combination per the \
                Fetch specification, so it does not directly leak data, but it indicates broken CORS \
                configuration that is often fixed unsafely by reflecting `Origin`."
                .into();
            f.remediation =
                "Remove `Access-Control-Allow-Credentials: true` for public endpoints, \
                or replace `*` with a strict allowlist of trusted origins and `Vary: Origin`."
                    .into();
            f.cwe = Some(942);
            f.cvss = None;
            f.evidence = wildcard_creds;
            findings.push(f);
        }

        if !null_origin.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("null-origin"),
                "CORS Policy Trusts the `null` Origin",
            );
            f.description = "Responses allow `Access-Control-Allow-Origin: null`. Sandboxed iframes \
                and local files send `Origin: null`, allowing untrusted sites to read cross-origin data."
                .into();
            f.remediation =
                "Never allow `null` in `Access-Control-Allow-Origin`. Validate incoming \
                `Origin` headers against a strict allowlist of HTTPS origins."
                    .into();
            f.cwe = Some(942);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N");
            f.evidence = null_origin;
            findings.push(f);
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::cvss::Severity;
    use caliper_core::{Authorization, CrawledPage, Header, ResourceKind};
    use chrono::Utc;
    use url::Url;

    fn snap_with(headers: &[(&str, &str)]) -> (ScanTarget, ScanSnapshot) {
        let target = ScanTarget::new(
            Url::parse("https://api.example.com/").unwrap(),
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
                url: Url::parse("https://api.example.com/").unwrap(),
                status: 200,
                kind: ResourceKind::Other,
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
            }],
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: None,
            software: Vec::new(),
        };
        (target, snap)
    }

    #[test]
    fn wildcard_with_credentials_is_informational() {
        let (target, snap) = snap_with(&[
            ("access-control-allow-origin", "*"),
            ("access-control-allow-credentials", "true"),
        ]);
        let findings = CorsCheck.run(&target, &snap);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity(), Severity::None);
    }

    #[test]
    fn reflected_origin_with_credentials_is_high() {
        let (target, snap) = snap_with(&[
            ("access-control-allow-origin", CORS_PROBE_ORIGIN),
            ("access-control-allow-credentials", "true"),
        ]);
        let findings = CorsCheck.run(&target, &snap);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].id,
            "cors.misconfiguration#reflected-origin-credentials"
        );
        assert_eq!(findings[0].severity(), Severity::High);
    }
}
