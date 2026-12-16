//! A full audit: the website, its domain's email protection and DNS, and
//! optionally the ports of the server it runs on, under one authorization.

use caliper_core::DomainName;

use crate::jobs::{Job, NetworkRequest, ReconRequest};
use crate::scan::{ScanError, ScanRequest, parse_address};

/// What to audit. `website.authorized_by` covers every part.
#[derive(Debug, Clone, Default)]
pub struct AuditRequest {
    pub website: ScanRequest,
    /// Check the domain's email protection and DNS too.
    pub domain: bool,
    pub subdomains: bool,
    /// See [`ReconRequest`] for these three.
    pub check_takeovers: bool,
    pub include_subdomains: bool,
    pub lookalikes: bool,
    /// Check the open ports of the server the site resolves to.
    pub server_ports: bool,
    /// Also list the devices on this network, such as 192.168.1.0/24.
    pub network: Option<String>,
}

/// The scans that make up an audit, in the order to run them. Every part is
/// checked before anything runs, so a mistake is found before any request.
pub async fn plan(request: AuditRequest) -> Result<Vec<Job>, ScanError> {
    let url = parse_address(&request.website.url)?;
    let host = url.host_str().unwrap_or_default().to_owned();
    let common = |range: String| NetworkRequest {
        range,
        authorized_by: request.website.authorized_by.clone(),
        auth_ref: request.website.auth_ref.clone(),
        client: request.website.client.clone(),
        name: request.website.name.clone(),
        add_to_project: true,
    };

    let mut jobs = vec![Job::Website(Box::new(request.website.clone().prepare()?))];
    if request.domain
        && let Ok(domain) = host.parse::<DomainName>()
    {
        let recon = ReconRequest {
            domain: domain.to_string(),
            subdomains: request.subdomains,
            check_takeovers: request.check_takeovers,
            include_subdomains: request.include_subdomains,
            lookalikes: request.lookalikes,
            authorized_by: request.website.authorized_by.clone(),
            auth_ref: request.website.auth_ref.clone(),
            client: request.website.client.clone(),
            name: request.website.name.clone(),
            add_to_project: true,
            ..ReconRequest::default()
        };
        jobs.push(Job::Domain(recon.prepare()?));
    }
    let mut ranges = Vec::new();
    if request.server_ports {
        let port = url.port_or_known_default().unwrap_or(443);
        let addresses = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|error| ScanError::Resolve(format!("{host}: {error}")))?;
        let address = addresses
            .filter_map(|address| match address {
                std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
                std::net::SocketAddr::V6(_) => None,
            })
            .next()
            .ok_or_else(|| ScanError::Resolve(format!("{host} has no IPv4 address")))?;
        ranges.push(address.to_string());
    }
    if let Some(range) = request.network.as_deref().map(str::trim)
        && !range.is_empty()
        && !ranges.iter().any(|known| known == range)
    {
        ranges.push(range.to_owned());
    }
    for range in ranges {
        jobs.push(Job::Network(common(range).prepare()?));
    }
    Ok(jobs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(url: &str) -> AuditRequest {
        AuditRequest {
            website: ScanRequest {
                url: url.into(),
                authorized_by: "Owner".into(),
                ..ScanRequest::default()
            },
            domain: true,
            subdomains: false,
            server_ports: false,
            network: Some("192.168.1.0/24".into()),
            ..AuditRequest::default()
        }
    }

    #[tokio::test]
    async fn plans_every_part_under_one_authorization() {
        let jobs = plan(request("https://example.com")).await.unwrap();
        let kinds: Vec<_> = jobs
            .iter()
            .map(|job| match job {
                Job::Website(_) => "website",
                Job::Domain(_) => "domain",
                Job::Network(_) => "network",
                Job::Recheck(_) => "recheck",
            })
            .collect();
        assert_eq!(kinds, ["website", "domain", "network"]);
    }

    #[tokio::test]
    async fn an_address_has_no_domain_to_check() {
        let mut only_site = request("http://127.0.0.1:8080");
        only_site.network = None;
        assert_eq!(plan(only_site).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_mistake_in_any_part_stops_the_plan() {
        let mut wrong = request("https://example.com");
        wrong.network = Some("8.8.8.0/24".into());
        assert!(plan(wrong).await.is_err(), "public ranges are refused");
        let mut unauthorized = request("https://example.com");
        unauthorized.website.authorized_by = " ".into();
        assert!(plan(unauthorized).await.is_err());
    }
}
