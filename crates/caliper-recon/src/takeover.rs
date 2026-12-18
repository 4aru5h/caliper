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

/// A stale alias at a service that checks who owns a domain before serving
/// it: no takeover is likely, but the record points at nothing.
const DANGLING: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N";
/// A takeover that some accounts or regions of the service allow, so it
/// needs confirming by hand.
const POSSIBLE_TAKEOVER: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:H/A:N";

/// How an unclaimed address on a service shows itself.
#[derive(Debug, Clone, Copy)]
pub enum Sign {
    /// The alias's target no longer exists in DNS.
    NoSuchName,
    /// The service's page for unclaimed addresses contains this text.
    Page(&'static str),
}

/// How sure an unclaimed address is a takeover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    /// The public list records takeovers of unclaimed addresses here.
    Takeover,
    /// Takeovers work only in some cases, so a person should confirm it.
    NeedsReview,
    /// The service verifies domain ownership, so the alias is only stale.
    Dangling,
}

/// A hosting service where an alias can be left pointing at nothing.
#[derive(Debug, Clone, Copy)]
pub struct Service {
    pub name: &'static str,
    /// Ends of the alias's target that belong to the service.
    pub suffixes: &'static [&'static str],
    pub sign: Sign,
    pub confidence: Confidence,
}

const fn service(name: &'static str, suffixes: &'static [&'static str], sign: Sign) -> Service {
    Service {
        name,
        suffixes,
        sign,
        confidence: Confidence::Takeover,
    }
}

const fn review(name: &'static str, suffixes: &'static [&'static str], sign: Sign) -> Service {
    Service {
        confidence: Confidence::NeedsReview,
        ..service(name, suffixes, sign)
    }
}

const fn dangling(name: &'static str, suffixes: &'static [&'static str], sign: Sign) -> Service {
    Service {
        confidence: Confidence::Dangling,
        ..service(name, suffixes, sign)
    }
}

/// From the public list kept by the can-i-take-over-xyz project. The first
/// whose suffix matches is used, so narrower ones come first.
pub const SERVICES: &[Service] = &[
    service(
        "GitHub Pages",
        &[".github.io"],
        Sign::Page("There isn't a GitHub Pages site here."),
    ),
    service(
        "AWS Elastic Beanstalk",
        &[".elasticbeanstalk.com"],
        Sign::NoSuchName,
    ),
    dangling(
        "Amazon CloudFront",
        &[".cloudfront.net"],
        Sign::Page("The request could not be satisfied"),
    ),
    service("Amazon S3", &[".amazonaws.com"], Sign::Page("NoSuchBucket")),
    service(
        "Heroku",
        &[".herokuapp.com", ".herokudns.com"],
        Sign::Page("no-such-app.html"),
    ),
    service(
        "Netlify",
        &[".netlify.app", ".netlify.com"],
        Sign::Page("Not Found - Request ID:"),
    ),
    service(
        "Shopify",
        &[".myshopify.com"],
        Sign::Page("Sorry, this shop is currently unavailable."),
    ),
    service(
        "Fastly",
        &[".fastly.net"],
        Sign::Page("Fastly error: unknown domain"),
    ),
    service(
        "Microsoft Azure",
        &[
            ".azurewebsites.net",
            ".cloudapp.net",
            ".cloudapp.azure.com",
            ".trafficmanager.net",
            ".blob.core.windows.net",
            ".azureedge.net",
            ".azure-api.net",
            ".azurecontainer.io",
            ".azurefd.net",
            ".azurestaticapps.net",
        ],
        Sign::NoSuchName,
    ),
    service(
        "Bitbucket",
        &[".bitbucket.io"],
        Sign::Page("Repository not found"),
    ),
    service(
        "Ghost",
        &[".ghost.io"],
        Sign::Page("Failed to resolve DNS path for this host"),
    ),
    service(
        "Pantheon",
        &[".pantheonsite.io"],
        Sign::Page("404 error unknown site!"),
    ),
    service("Surge.sh", &[".surge.sh"], Sign::Page("project not found")),
    review(
        "Read the Docs",
        &[".readthedocs.io"],
        Sign::Page("unknown to Read the Docs"),
    ),
    service(
        "Help Scout",
        &[".helpscoutdocs.com"],
        Sign::Page("No settings were found for this company:"),
    ),
    service(
        "Helpjuice",
        &[".helpjuice.com"],
        Sign::Page("We could not find what you're looking for."),
    ),
    service(
        "Intercom",
        &[".custom.intercom.help"],
        Sign::Page("Uh oh. That page doesn't exist."),
    ),
    review(
        "Zendesk",
        &[".zendesk.com"],
        Sign::Page("Help Center Closed"),
    ),
    service(
        "UserVoice",
        &[".uservoice.com"],
        Sign::Page("This UserVoice subdomain is currently available!"),
    ),
    review(
        "Campaign Monitor",
        &[".createsend.com"],
        Sign::Page("Trying to access your account?"),
    ),
    review(
        "Tumblr",
        &["domains.tumblr.com"],
        Sign::Page("Whatever you were looking for doesn't currently exist at this address."),
    ),
    service(
        "WordPress.com",
        &[".wordpress.com"],
        Sign::Page("Do you want to register"),
    ),
    service(
        "Strikingly",
        &[".strikinglydns.com"],
        Sign::Page("But if you're looking to build your own website"),
    ),
    service(
        "Uberflip",
        &[".uberflip.com"],
        Sign::Page("The URL you've accessed does not provide a hub."),
    ),
    service(
        "Pingdom",
        &["stats.pingdom.com"],
        Sign::Page("Sorry, couldn't find the status page"),
    ),
    review(
        "UptimeRobot",
        &["stats.uptimerobot.com"],
        Sign::Page("page not found"),
    ),
    review(
        "ngrok",
        &[".ngrok.io", ".ngrok-free.app"],
        Sign::Page("ERR_NGROK_3200"),
    ),
    review(
        "Kinsta",
        &[".kinsta.cloud"],
        Sign::Page("No Site For Domain"),
    ),
    service(
        "LaunchRock",
        &[".launchrock.com"],
        Sign::Page("It looks like you may have taken a wrong turn somewhere."),
    ),
    service(
        "JetBrains YouTrack",
        &[".myjetbrains.com"],
        Sign::Page("is not a registered InCloud YouTrack"),
    ),
    service(
        "ReadMe",
        &[".readme.io"],
        Sign::Page("Project doesnt exist... yet!"),
    ),
    service(
        "SmartJobBoard",
        &[".smartjobboard.com"],
        Sign::Page("This job board website is either expired or its domain name is invalid."),
    ),
    service(
        "Agile CRM",
        &[".agilecrm.com"],
        Sign::Page("Sorry, this page is no longer available."),
    ),
    service(
        "Anima",
        &[".animaapp.io"],
        Sign::Page(
            "If this is your website and you've just created it, try refreshing in a minute",
        ),
    ),
    review(
        "Short.io",
        &["cname.short.io"],
        Sign::Page("Link does not exist"),
    ),
    review(
        "SurveySparrow",
        &[".surveysparrow.com"],
        Sign::Page("Account not found."),
    ),
    dangling(
        "Vercel",
        &[".vercel.app", ".vercel-dns.com", ".now.sh"],
        Sign::Page("DEPLOYMENT_NOT_FOUND"),
    ),
    dangling(
        "HubSpot",
        &[".hubspot.net", ".hs-sites.com"],
        Sign::Page("Domain not found"),
    ),
    dangling(
        "Webflow",
        &["proxy.webflow.com", "proxy-ssl.webflow.com", ".webflow.io"],
        Sign::Page("The page you are looking for doesn't exist or has been moved."),
    ),
    dangling("Fly.io", &[".fly.dev"], Sign::NoSuchName),
    dangling("Render", &[".onrender.com"], Sign::NoSuchName),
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
        let name = service.name;
        let (check, title, vector, description) = match service.confidence {
            Confidence::Takeover => (
                "dns.takeover",
                format!("{subdomain} points to an unclaimed {name} address"),
                TAKEOVER,
                format!(
                    "The subdomain {subdomain} of {domain} is an alias for `{target}`, at {name}, but nobody holds that address there any more. Anyone could sign up for it and serve their own pages at {subdomain}, such as a fake login or payment page, under the company's name. Caliper only looked; it claimed nothing."
                ),
            ),
            Confidence::NeedsReview => (
                "dns.takeover",
                format!("{subdomain} may be open to takeover at {name}"),
                POSSIBLE_TAKEOVER,
                format!(
                    "The subdomain {subdomain} of {domain} is an alias for `{target}`, at {name}, which shows its page for an address nobody holds. {name} allows such addresses to be claimed only in some cases, so a person should confirm whether anyone could take it over and serve their own pages there. Caliper only looked; it claimed nothing."
                ),
            ),
            Confidence::Dangling => (
                "dns.dangling",
                format!("{subdomain} points to an address nobody holds at {name}"),
                DANGLING,
                format!(
                    "The subdomain {subdomain} of {domain} is an alias for `{target}`, at {name}, but nothing is served there any more. {name} checks who owns a domain before serving it, so a takeover is unlikely, but the stale record shows a forgotten service and would become a risk if that check ever changes."
                ),
            ),
        };
        let mut finding = Finding::automated(check, Some(subdomain), title);
        finding.description = description;
        finding.cwe = Some(350);
        finding.cvss = vector.parse().ok();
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

    #[test]
    fn the_list_covers_many_services_and_never_repeats_a_suffix() {
        assert!(SERVICES.len() >= 35, "{}", SERVICES.len());
        let mut suffixes: Vec<&str> = SERVICES
            .iter()
            .flat_map(|s| s.suffixes.iter().copied())
            .collect();
        let count = suffixes.len();
        suffixes.sort_unstable();
        suffixes.dedup();
        assert_eq!(suffixes.len(), count);
        for service in SERVICES {
            if let Sign::Page(text) = service.sign {
                assert!(
                    text.len() >= 10,
                    "{}: a sign this short would match ordinary pages",
                    service.name
                );
            }
        }
        assert_eq!(
            service_of("env-1.us-east-1.elasticbeanstalk.com")
                .unwrap()
                .name,
            "AWS Elastic Beanstalk"
        );
        assert_eq!(
            service_of("d111.cloudfront.net").unwrap().confidence,
            Confidence::Dangling
        );
        assert_eq!(
            service_of("shop.myshopify.com").unwrap().confidence,
            Confidence::Takeover
        );
        assert_eq!(
            service_of("help.zendesk.com").unwrap().confidence,
            Confidence::NeedsReview
        );
        assert_eq!(
            unclaimed_page("docs.bitbucket.io", "<h1>Repository not found</h1>"),
            Some("Bitbucket")
        );
    }
}
