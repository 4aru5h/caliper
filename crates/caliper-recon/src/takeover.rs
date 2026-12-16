//! Subdomains that point to a hosting service where nobody holds that
//! address any more, so that anyone could sign up for it and serve their own
//! pages on the company's subdomain.
//!
//! The alias is found with DNS. Some services make an unclaimed address stop
//! existing in DNS, which proves it. Others show a page for unclaimed
//! addresses, which is seen only with `--check-takeovers`, by one `GET /` to
//! the subdomain. Nothing is ever claimed or created on the service.

use caliper_core::{DnsAnswer, DomainName, Evidence, Finding, Location, RecordKind, WebAnswer};

use crate::Answers;

/// How many subdomains' aliases are looked up.
pub const MAX_SUBDOMAINS: usize = 100;

/// Pointing at an address that anyone could claim lets them serve any page
/// on the company's subdomain, and read cookies scoped to the domain.
const TAKEOVER: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N";

/// How an unclaimed address on a service shows itself.
#[derive(Debug, Clone, Copy)]
pub enum Sign {
    /// The alias's target no longer exists in DNS.
    NoSuchName,
    /// The service's page for unclaimed addresses contains this text.
    Page(&'static str),
}

/// A hosting service where an alias can be left pointing at nothing.
#[derive(Debug, Clone, Copy)]
pub struct Service {
    pub name: &'static str,
    /// Ends of the alias's target that belong to the service.
    pub suffixes: &'static [&'static str],
    pub sign: Sign,
}

/// From the public list kept by the can-i-take-over-xyz project, limited to
/// services whose sign is reliable.
pub const SERVICES: &[Service] = &[
    Service {
        name: "GitHub Pages",
        suffixes: &[".github.io"],
        sign: Sign::Page("There isn't a GitHub Pages site here."),
    },
    Service {
        name: "Amazon S3",
        suffixes: &[".amazonaws.com"],
        sign: Sign::Page("NoSuchBucket"),
    },
    Service {
        name: "Heroku",
        suffixes: &[".herokuapp.com", ".herokudns.com"],
        sign: Sign::Page("no-such-app.html"),
    },
    Service {
        name: "Netlify",
        suffixes: &[".netlify.app", ".netlify.com"],
        sign: Sign::Page("Not Found - Request ID:"),
    },
    Service {
        name: "Shopify",
        suffixes: &[".myshopify.com"],
        sign: Sign::Page("Sorry, this shop is currently unavailable."),
    },
    Service {
        name: "Fastly",
        suffixes: &[".fastly.net"],
        sign: Sign::Page("Fastly error: unknown domain"),
    },
    Service {
        name: "Microsoft Azure",
        suffixes: &[
            ".azurewebsites.net",
            ".cloudapp.net",
            ".cloudapp.azure.com",
            ".trafficmanager.net",
            ".blob.core.windows.net",
            ".azureedge.net",
            ".azure-api.net",
            ".azurecontainer.io",
        ],
        sign: Sign::NoSuchName,
    },
];

/// The service an alias's target belongs to.
pub fn service_of(target: &str) -> Option<&'static Service> {
    let target = target.trim_end_matches('.').to_ascii_lowercase();
    SERVICES.iter().find(|service| {
        service
            .suffixes
            .iter()
            .any(|suffix| target.ends_with(suffix))
    })
}

/// The target of a CNAME answer, without its final dot.
pub fn alias_target(records: &[String]) -> Option<String> {
    let target = records
        .first()?
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!target.is_empty()).then_some(target)
}

fn seen(name: &str, kind: RecordKind, detail: String) -> Evidence {
    let name = name.to_owned();
    Evidence::automated(Location::Dns { name, kind }, detail)
}

/// Subdomains whose alias points at an unclaimed address.
pub fn check(
    domain: &DomainName,
    subdomains: &[String],
    answers: &Answers<'_>,
    web: &[WebAnswer],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for subdomain in subdomains.iter().take(MAX_SUBDOMAINS) {
        let Ok(records) = answers.records(subdomain, RecordKind::Cname) else {
            continue;
        };
        let Some(target) = alias_target(records) else {
            continue;
        };
        let Some(service) = service_of(&target) else {
            continue;
        };
        let alias = seen(
            subdomain,
            RecordKind::Cname,
            format!("Points to `{target}`, at {}", service.name),
        );
        let proof = match service.sign {
            Sign::NoSuchName => {
                let gone = answers.0.iter().any(|lookup| {
                    lookup.name == target
                        && lookup.kind == RecordKind::A
                        && lookup.answer == DnsAnswer::NoSuchName
                });
                if !gone {
                    continue;
                }
                seen(
                    &target,
                    RecordKind::A,
                    format!("`{target}` no longer exists at {}", service.name),
                )
            }
            Sign::Page(_) => {
                let shown = web.iter().find(|answer| {
                    answer.url.host_str() == Some(subdomain.as_str())
                        && answer.unclaimed.as_deref() == Some(service.name)
                });
                let Some(shown) = shown else {
                    continue;
                };
                Evidence::automated(
                    shown.url.clone(),
                    format!(
                        "Shows {}'s page for an address that nobody has claimed",
                        service.name
                    ),
                )
            }
        };
        let mut finding = Finding::automated(
            "dns.takeover",
            Some(subdomain),
            format!(
                "{subdomain} points to an unclaimed {} address",
                service.name
            ),
        );
        finding.description = format!(
            "The subdomain {subdomain} of {domain} is an alias for `{target}`, at {}, but nobody holds that address there any more. Anyone could sign up for it and serve their own pages at {subdomain}, such as a fake login or payment page, under the company's name. Caliper only looked; it claimed nothing.",
            service.name
        );
        finding.cwe = Some(350);
        finding.cvss = TAKEOVER.parse().ok();
        finding.references = vec!["https://github.com/EdOverflow/can-i-take-over-xyz".into()];
        finding.evidence = vec![alias, proof];
        findings.push(finding);
    }
    findings
}

/// The service whose unclaimed-address page `text` is, if any.
pub fn unclaimed_page(target: &str, text: &str) -> Option<&'static str> {
    let service = service_of(target)?;
    match service.sign {
        Sign::Page(sign) if text.contains(sign) => Some(service.name),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_hosting_services_by_their_addresses() {
        assert_eq!(service_of("shop.github.io.").unwrap().name, "GitHub Pages");
        assert_eq!(
            service_of("Old-App.AzureWebsites.net").unwrap().name,
            "Microsoft Azure"
        );
        assert!(service_of("github.io.evil.example").is_none());
        assert_eq!(
            alias_target(&["Shop.GitHub.io.".to_owned()]).as_deref(),
            Some("shop.github.io")
        );
        assert_eq!(
            unclaimed_page(
                "x.github.io",
                "<p>There isn't a GitHub Pages site here.</p>"
            ),
            Some("GitHub Pages")
        );
        assert_eq!(unclaimed_page("x.github.io", "<p>Welcome</p>"), None);
        assert_eq!(unclaimed_page("x.azurewebsites.net", "NoSuchBucket"), None);
    }
}
