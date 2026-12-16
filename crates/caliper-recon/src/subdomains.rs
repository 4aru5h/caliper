//! What visiting the subdomains showed, with `--include-subdomains`:
//! forgotten test, old and admin sites, and certificates that have expired
//! or soon will.

use caliper_core::{DomainName, Evidence, Finding, WebAnswer};
use chrono::{DateTime, Duration, Utc};

/// Words that name sites which are often forgotten.
const FORGOTTEN: &[&str] = &[
    "staging",
    "stage",
    "stg",
    "dev",
    "develop",
    "development",
    "test",
    "testing",
    "qa",
    "uat",
    "old",
    "legacy",
    "backup",
    "bak",
    "admin",
    "administrator",
    "beta",
    "demo",
    "preprod",
    "sandbox",
    "internal",
    "temp",
    "tmp",
];

/// An expired certificate on a company's address.
const EXPIRED: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N";

/// The word in a subdomain that suggests it was forgotten, such as `dev` in
/// `dev2.shop.example.com`.
pub fn forgotten_word(subdomain: &str, domain: &DomainName) -> Option<&'static str> {
    let own = subdomain
        .strip_suffix(domain.as_str())?
        .trim_end_matches('.');
    own.split('.').find_map(|label| {
        FORGOTTEN.iter().copied().find(|word| {
            label == *word
                || label
                    .strip_prefix(word)
                    .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit() || c == '-'))
        })
    })
}

fn front_page(answer: &WebAnswer) -> bool {
    answer.url.path() == "/" && answer.answered()
}

/// Judges the subdomains that were visited.
pub fn check(domain: &DomainName, web: &[WebAnswer], now: DateTime<Utc>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut expired = Vec::new();
    let mut expiring = Vec::new();
    for answer in web.iter().filter(|answer| front_page(answer)) {
        let Some(host) = answer.url.host_str() else {
            continue;
        };
        if host == domain.as_str() || !domain.contains(host) {
            continue;
        }
        if let Some(certificate) = &answer.certificate {
            let when = certificate.expires_at.format("%-d %B %Y");
            if certificate.expires_at < now {
                expired.push(Evidence::automated(
                    answer.url.clone(),
                    format!("The certificate expired on {when}"),
                ));
            } else if certificate.expires_at < now + Duration::days(14) {
                expiring.push(Evidence::automated(
                    answer.url.clone(),
                    format!("The certificate expires on {when}"),
                ));
            }
        }
        let Some(word) = forgotten_word(host, domain) else {
            continue;
        };
        // Both addresses of a host answer; one finding is enough.
        let key = host.to_owned();
        if findings
            .iter()
            .any(|finding: &Finding| finding.id == format!("subdomains.forgotten#{key}"))
        {
            continue;
        }
        let mut detail = format!("Answered with HTTP {}", answer.status);
        if let Some(title) = &answer.title {
            detail.push_str(&format!(", titled \"{title}\""));
        }
        if let Some(server) = &answer.server {
            detail.push_str(&format!(", from `{server}`"));
        }
        let mut finding = Finding::automated(
            "subdomains.forgotten",
            Some(&key),
            format!("{host} is open to the internet"),
        );
        finding.description = format!(
            "{host} answers on the internet, and its name (`{word}`) suggests a test, old or administration site. Sites like this are often left without updates, use real data with weaker protection, or have logins meant only for staff. Confirm that it should be public."
        );
        finding.cwe = Some(1059);
        finding.evidence = vec![Evidence::automated(answer.url.clone(), detail)];
        findings.push(finding);
    }
    if !expired.is_empty() {
        let mut finding = Finding::automated(
            "subdomains.certificate",
            Some("expired"),
            "Subdomains have expired certificates",
        );
        finding.description = "These subdomains present a certificate that has expired. Visitors see a warning, and people who get used to clicking through warnings are easier to fool with a fake site.".into();
        finding.cwe = Some(298);
        finding.cvss = EXPIRED.parse().ok();
        finding.evidence = expired;
        findings.push(finding);
    }
    if !expiring.is_empty() {
        let mut finding = Finding::automated(
            "subdomains.certificate",
            Some("expiring-soon"),
            "Subdomains' certificates expire within two weeks",
        );
        finding.description = "These subdomains present a certificate that expires within 14 days. If it isn't renewed in time, visitors will see a warning instead of the site.".into();
        finding.evidence = expiring;
        findings.push(finding);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::Certificate;
    use url::Url;

    fn answer(url: &str, status: u16, expires: Option<DateTime<Utc>>) -> WebAnswer {
        WebAnswer {
            url: Url::parse(url).unwrap(),
            status,
            error: None,
            title: Some("Staging".into()),
            server: Some("nginx".into()),
            certificate: expires.map(|expires_at| Certificate {
                subject: "CN=x".into(),
                issuer: "CN=y".into(),
                expires_at,
            }),
            unclaimed: None,
            text: None,
        }
    }

    #[test]
    fn names_that_suggest_forgotten_sites() {
        let domain: DomainName = "shop.example".parse().unwrap();
        assert_eq!(forgotten_word("dev2.shop.example", &domain), Some("dev"));
        assert_eq!(
            forgotten_word("api.staging.shop.example", &domain),
            Some("staging")
        );
        assert_eq!(
            forgotten_word("old-site.shop.example", &domain),
            Some("old")
        );
        assert_eq!(forgotten_word("developers.shop.example", &domain), None);
        assert_eq!(forgotten_word("www.shop.example", &domain), None);
        assert_eq!(forgotten_word("dev.other.example", &domain), None);
    }

    #[test]
    fn reports_live_forgotten_sites_and_certificates() {
        let domain: DomainName = "shop.example".parse().unwrap();
        let now = Utc::now();
        let web = [
            answer(
                "https://dev.shop.example/",
                200,
                Some(now - Duration::days(3)),
            ),
            answer("http://dev.shop.example/", 301, None),
            answer(
                "https://www.shop.example/",
                200,
                Some(now + Duration::days(5)),
            ),
            answer("https://admin.shop.example/", 0, None),
            answer(
                "https://mta-sts.shop.example/.well-known/mta-sts.txt",
                200,
                None,
            ),
        ];
        let found = check(&domain, &web, now);
        let ids: Vec<_> = found.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "subdomains.forgotten#dev.shop.example",
                "subdomains.certificate#expired",
                "subdomains.certificate#expiring-soon",
            ]
        );
        assert!(found[0].evidence[0].detail.contains("titled \"Staging\""));
        assert_eq!(found[0].cvss, None);
        assert!(found[1].cvss.is_some());
    }
}
