//! Email addresses at the company's own domain that its pages publish.
//!
//! Publishing them is usually intended, so this is informational. It matters
//! with weak email protection: scammers then know whose name to use and whom
//! to write to. See the `invoice-spoofing` attack chain.

use std::sync::LazyLock;

use caliper_core::{Check, Evidence, Finding, ResourceKind, ScanSnapshot, ScanTarget};
use regex::Regex;

/// Addresses listed per page, and in all.
const MAX_SHOWN: usize = 10;

static ADDRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z0-9][a-z0-9._%+-]{0,63}@([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+)\b")
        .expect("valid pattern")
});

/// Second-level names under which companies register, such as `co.in`.
const SHARED_SECOND_LEVEL: &[&str] = &["co", "com", "net", "org", "ac", "gov", "edu", "nic"];

/// The part of a host name that a company registers, such as `example.co.in`
/// for `shop.example.co.in`.
pub fn registered_domain(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    let keep = match labels.as_slice() {
        [.., second, top] if top.len() == 2 && SHARED_SECOND_LEVEL.contains(second) => 3,
        _ => 2,
    };
    labels[labels.len().saturating_sub(keep)..].join(".")
}

/// Lists the addresses at the site's own domain.
pub struct EmailAddressCheck;

impl Check for EmailAddressCheck {
    fn id(&self) -> &'static str {
        "site.email-addresses"
    }

    fn run(&self, target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let Some(host) = target.base_url().host_str() else {
            return Vec::new();
        };
        // Addresses mean nothing for a site reached by its IP address.
        if host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
            return Vec::new();
        }
        let own = registered_domain(host);
        let mut all: Vec<String> = Vec::new();
        let mut evidence = Vec::new();
        let pages = scan.pages.iter().filter(|page| {
            page.kind == ResourceKind::Document && (200..300).contains(&page.status)
        });
        for page in pages {
            let mut here: Vec<String> = Vec::new();
            for capture in ADDRESS.captures_iter(&page.body) {
                let domain = capture[1].to_ascii_lowercase();
                if registered_domain(&domain) != own {
                    continue;
                }
                let address = capture[0].to_ascii_lowercase();
                if !here.contains(&address) && here.len() < MAX_SHOWN {
                    here.push(address.clone());
                }
                if !all.contains(&address) {
                    all.push(address);
                }
            }
            if !here.is_empty() {
                evidence.push(Evidence::automated(
                    page.url.clone(),
                    format!("Lists `{}`", here.join("`, `")),
                ));
            }
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut finding = Finding::automated(
            self.id(),
            None,
            format!(
                "The site publishes {} at {own}",
                if all.len() == 1 {
                    "1 email address".to_owned()
                } else {
                    format!("{} email addresses", all.len())
                }
            ),
        );
        finding.description = "The site's pages list email addresses at the company's own domain. This is usually intended. Together with weak email protection, it tells a scammer whose name to put on a fake invoice and whom to send it to.".into();
        finding.evidence = evidence;
        vec![finding]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Authorization, CrawledPage};
    use chrono::Utc;
    use url::Url;

    #[test]
    fn registered_domains_keep_shared_suffixes() {
        assert_eq!(registered_domain("shop.example.com"), "example.com");
        assert_eq!(registered_domain("shop.example.co.in"), "example.co.in");
        assert_eq!(registered_domain("4aru5h.in"), "4aru5h.in");
        assert_eq!(registered_domain("localhost"), "localhost");
    }

    #[test]
    fn lists_only_the_companys_own_addresses() {
        let target = ScanTarget::new(
            Url::parse("https://www.shop.co.in/").unwrap(),
            Authorization::now("Test", None).unwrap(),
        )
        .unwrap();
        let page = CrawledPage {
            url: Url::parse("https://www.shop.co.in/contact").unwrap(),
            status: 200,
            kind: ResourceKind::Document,
            headers: Vec::new(),
            body: r#"<a href="mailto:Accounts@shop.co.in">Accounts</a> ceo@shop.co.in
                     help@gmail.com logo@2x.png accounts@shop.co.in"#
                .into(),
            title: None,
            forms: Vec::new(),
            subresources: Vec::new(),
        };
        let scan = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![page],
            tls: None,
            cors_probed: true,
            coverage_warnings: Vec::new(),
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };
        let found = EmailAddressCheck.run(&target, &scan);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].title,
            "The site publishes 2 email addresses at shop.co.in"
        );
        assert_eq!(
            found[0].evidence[0].detail,
            "Lists `accounts@shop.co.in`, `ceo@shop.co.in`"
        );
        assert_eq!(found[0].cvss, None);
    }
}
