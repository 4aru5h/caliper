//! Mixed-content and Subresource Integrity (SRI) checks.

use caliper_core::cvss::BaseVector;
use caliper_core::{Check, Evidence, Finding, ResourceKind, ScanSnapshot, ScanTarget};
use url::Url;

fn parse_cvss(vector: &str) -> Option<BaseVector> {
    vector.parse().ok()
}

/// Checks HTTPS pages for mixed-content (`http://`) subresources and out-of-scope
/// third-party scripts/stylesheets loaded without Subresource Integrity (`integrity="..."`).
pub struct SubresourceCheck;

impl Check for SubresourceCheck {
    fn id(&self) -> &'static str {
        "subresources.integrity"
    }

    fn run(&self, target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut mixed_content = Vec::new();
        let mut missing_sri = Vec::new();

        for page in scan
            .pages
            .iter()
            .filter(|p| p.kind == ResourceKind::Document && (200..300).contains(&p.status))
        {
            let page_is_https = page.url.scheme() == "https";
            let page_origin = page.url.origin();

            for sub in &page.subresources {
                if page_is_https && sub.url.scheme() == "http" {
                    mixed_content.push(Evidence::automated(
                        page.url.clone(),
                        format!("HTTPS page loads cleartext {:?} `{}`", sub.kind, sub.url),
                    ));
                }

                // Do not flag same-origin or explicitly in-scope origins (e.g. own CDN).
                let is_third_party = sub.url.origin() != page_origin && !target.in_scope(&sub.url);
                let sri_applicable =
                    matches!(sub.kind, ResourceKind::Script | ResourceKind::Stylesheet);
                let has_sri = sub
                    .integrity
                    .as_deref()
                    .is_some_and(|v| !v.trim().is_empty());

                if is_third_party
                    && sri_applicable
                    && !has_sri
                    && !is_dynamic_font_stylesheet(&sub.url, sub.kind)
                {
                    missing_sri.push(Evidence::automated(
                        page.url.clone(),
                        format!(
                            "Third-party {:?} `{}` loaded without `integrity` attribute",
                            sub.kind, sub.url
                        ),
                    ));
                }
            }
        }

        let mut findings = Vec::new();

        if !mixed_content.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("mixed-content"),
                "Mixed Content Loaded on HTTPS Pages",
            );
            f.description = "HTTPS pages reference subresources over plaintext `http://`. Active \
                mixed content (scripts/stylesheets) can be tampered with in transit to take over the page."
                .into();
            f.cwe = Some(319);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N");
            f.evidence = mixed_content;
            findings.push(f);
        }

        if !missing_sri.is_empty() {
            let mut f = Finding::automated(
                self.id(),
                Some("missing-sri"),
                "Third-Party Scripts or Stylesheets Loaded Without Subresource Integrity (SRI)",
            );
            f.description = "External scripts or stylesheets from third-party origins are loaded \
                without a cryptographic `integrity` hash. If the upstream CDN or vendor is compromised, \
                malicious code will execute in the application's origin."
                .into();
            f.cwe = Some(353);
            f.cvss = parse_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N");
            f.evidence = missing_sri;
            findings.push(f);
        }

        findings
    }
}

/// Google Fonts CSS varies by User-Agent, so a static SRI hash breaks browsers.
fn is_dynamic_font_stylesheet(url: &Url, kind: ResourceKind) -> bool {
    kind == ResourceKind::Stylesheet
        && url
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("fonts.googleapis.com"))
}

/// Scripts and styles loaded from another site whose domain no longer
/// exists, so that anyone could register it and serve their own code to
/// this site's visitors. Which domains don't exist is asked of DNS before
/// the checks run, see `ScanSnapshot::discovered`.
pub struct UnregisteredHostCheck;

impl Check for UnregisteredHostCheck {
    fn id(&self) -> &'static str {
        "subresources.unregistered-host"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let gone = &scan.discovered.unregistered_hosts;
        if gone.is_empty() {
            return Vec::new();
        }
        let mut evidence: Vec<Evidence> = Vec::new();
        let mut scripts = false;
        for page in scan
            .pages
            .iter()
            .filter(|p| p.kind == ResourceKind::Document)
        {
            for sub in &page.subresources {
                let Some(host) = sub.url.host_str() else {
                    continue;
                };
                let host = host.trim_end_matches('.').to_ascii_lowercase();
                if !gone.contains(&host)
                    || evidence
                        .iter()
                        .any(|e| e.location == sub.url.clone().into())
                {
                    continue;
                }
                scripts |= sub.kind == ResourceKind::Script;
                // The evidence is the resource itself, so that a recheck can
                // tell when pages stop loading it.
                evidence.push(Evidence::automated(
                    sub.url.clone(),
                    format!(
                        "Loaded as a {} by {}; DNS says `{host}`'s domain doesn't exist",
                        if sub.kind == ResourceKind::Script {
                            "script"
                        } else {
                            "style sheet"
                        },
                        page.url
                    ),
                ));
            }
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut f = Finding::automated(
            self.id(),
            None,
            "Pages load code from a domain that anyone can register",
        );
        f.description = "Pages load a script or style sheet from another site whose domain no longer \
            exists. Whoever registers it next can serve their own code to every visitor, with full \
            control of the page: they can read what visitors type, including passwords and card \
            details. Expired domains of old analytics, widget and CDN services are bought for exactly this."
            .into();
        f.cwe = Some(829);
        f.cvss = parse_cvss(if scripts {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"
        } else {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        });
        f.evidence = evidence;
        vec![f]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Authorization, CrawledPage, Subresource};
    use chrono::Utc;

    #[test]
    fn skips_in_scope_origins_and_google_fonts_for_sri() {
        let mut target = ScanTarget::new(
            Url::parse("https://example.com/").unwrap(),
            Authorization {
                confirmed_by: "Test".into(),
                confirmed_at: Utc::now(),
                reference: None,
            },
        )
        .unwrap();
        target
            .allow_origin(Url::parse("https://cdn.example.com/").unwrap())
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
                forms: Vec::new(),
                subresources: vec![
                    Subresource {
                        url: Url::parse("https://cdn.example.com/app.js").unwrap(),
                        kind: ResourceKind::Script,
                        integrity: None,
                    },
                    Subresource {
                        url: Url::parse("https://fonts.googleapis.com/css2?family=Inter").unwrap(),
                        kind: ResourceKind::Stylesheet,
                        integrity: None,
                    },
                    Subresource {
                        url: Url::parse("https://thirdparty.cdn.test/lib.js").unwrap(),
                        kind: ResourceKind::Script,
                        integrity: None,
                    },
                ],
            }],
            cors_probed: true,
            coverage_warnings: Vec::new(),
            tls: None,
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };

        let findings = SubresourceCheck.run(&target, &snap);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence.len(), 1);
        assert!(
            findings[0].evidence[0]
                .detail
                .contains("thirdparty.cdn.test")
        );
    }

    #[test]
    fn flags_scripts_from_domains_that_no_longer_exist() {
        use caliper_core::{Authorization, CrawledPage, Subresource};
        use chrono::Utc;
        let target = ScanTarget::new(
            Url::parse("https://shop.example/").unwrap(),
            Authorization::now("Test", None).unwrap(),
        )
        .unwrap();
        let sub = |url: &str, kind| Subresource {
            url: Url::parse(url).unwrap(),
            kind,
            integrity: None,
        };
        let page = CrawledPage {
            url: Url::parse("https://shop.example/").unwrap(),
            status: 200,
            kind: ResourceKind::Document,
            headers: Vec::new(),
            body: String::new(),
            title: None,
            forms: Vec::new(),
            subresources: vec![
                sub("https://cdn.old-widget.example/w.js", ResourceKind::Script),
                sub("https://cdn.jsdelivr.net/npm/a.js", ResourceKind::Script),
            ],
        };
        let mut scan = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![page],
            tls: None,
            cors_probed: false,
            coverage_warnings: Vec::new(),
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };
        assert!(UnregisteredHostCheck.run(&target, &scan).is_empty());
        scan.discovered.unregistered_hosts = vec!["cdn.old-widget.example".into()];
        let found = UnregisteredHostCheck.run(&target, &scan);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].evidence.len(), 1);
        assert_eq!(
            found[0].evidence[0].location,
            Url::parse("https://cdn.old-widget.example/w.js")
                .unwrap()
                .into()
        );
        assert_eq!(found[0].severity(), caliper_core::cvss::Severity::Critical);
    }
}
