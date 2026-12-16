use std::collections::BTreeSet;
use std::time::Duration;

use caliper_core::DomainName;
use reqwest::redirect::Policy;
use reqwest::{Client, ClientBuilder};
use serde::Deserialize;
use url::Url;

const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;

fn client_settings() -> ClientBuilder {
    Client::builder()
        .user_agent("Caliper")
        .timeout(Duration::from_secs(30))
        // A redirect could lead anywhere, including to the domain itself.
        .redirect(Policy::none())
}

/// Which public search of certificates a source is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    CrtSh,
    CertSpotter,
}

/// A public search of the certificates that have been issued: crt.sh, and
/// CertSpotter when crt.sh doesn't answer, as often happens.
pub struct CertificateLog {
    client: Client,
    sources: Vec<(Kind, Url)>,
}

impl CertificateLog {
    /// The search at crt.sh.
    pub fn new() -> Result<Self, reqwest::Error> {
        let client = client_settings().build()?;
        let address = |text: &str| Url::parse(text).expect("the address is valid");
        Ok(Self {
            client,
            sources: vec![
                (Kind::CrtSh, address("https://crt.sh/")),
                (
                    Kind::CertSpotter,
                    address("https://api.certspotter.com/v1/issuances"),
                ),
            ],
        })
    }

    #[cfg(test)]
    /// The same, but all traffic goes to `proxy`, so a test can see it.
    pub(crate) fn through(proxy: &str, address: &str) -> Self {
        let proxy = reqwest::Proxy::all(proxy).unwrap();
        Self {
            client: client_settings().proxy(proxy).build().unwrap(),
            sources: vec![(Kind::CrtSh, address.parse().unwrap())],
        }
    }

    #[cfg(test)]
    /// [`through`](Self::through), with CertSpotter at `backup` too.
    pub(crate) fn with_backup(proxy: &str, address: &str, backup: &str) -> Self {
        let mut log = Self::through(proxy, address);
        log.sources
            .push((Kind::CertSpotter, backup.parse().unwrap()));
        log
    }

    /// The names below `domain` in current certificates, and a sentence if
    /// the backup source was used; or a sentence that says why they are
    /// missing.
    pub(crate) async fn subdomains(
        &self,
        domain: &DomainName,
    ) -> Result<(Vec<String>, Option<String>), String> {
        let mut failure = None;
        for (index, (kind, address)) in self.sources.iter().enumerate() {
            let service = address.host_str().unwrap_or_default();
            if domain.contains(service) {
                return Err(format!(
                    "Subdomains were not looked up, as the public list of certificates is part of {domain}."
                ));
            }
            match self.ask(*kind, address, domain).await {
                Ok(names) if index == 0 => return Ok((names, None)),
                Ok(names) => {
                    let note = "The main public list of certificates didn't answer, so subdomains come from a second list, which may be shorter.";
                    return Ok((names, Some(note.to_owned())));
                }
                Err(reason) => failure = Some(reason),
            }
        }
        Err(failure.unwrap_or_else(|| {
            "Subdomains are missing, as no public list of certificates was asked.".to_owned()
        }))
    }

    async fn ask(
        &self,
        kind: Kind,
        base: &Url,
        domain: &DomainName,
    ) -> Result<Vec<String>, String> {
        let unavailable = || {
            "Subdomains are missing, as the public list of certificates didn't answer.".to_owned()
        };
        let mut address = base.clone();
        match kind {
            Kind::CrtSh => {
                address
                    .query_pairs_mut()
                    .append_pair("q", &format!("%.{domain}"))
                    .append_pair("exclude", "expired")
                    .append_pair("output", "json");
            }
            Kind::CertSpotter => {
                address
                    .query_pairs_mut()
                    .append_pair("domain", domain.as_str())
                    .append_pair("include_subdomains", "true")
                    .append_pair("expand", "dns_names");
            }
        }
        let response = self.client.get(address).send().await;
        let mut response = response
            .ok()
            .filter(|response| response.status().is_success())
            .ok_or_else(unavailable)?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(
                    "Subdomains are missing, as the public list of certificates was too long."
                        .to_owned(),
                );
            }
            body.extend_from_slice(&chunk);
        }
        let found = match kind {
            Kind::CrtSh => names(domain, &body),
            Kind::CertSpotter => spotted_names(domain, &body),
        };
        found.ok_or_else(unavailable)
    }
}

/// The names in CertSpotter's answer: a list of certificates, each with the
/// names it covers.
fn spotted_names(domain: &DomainName, json: &[u8]) -> Option<Vec<String>> {
    #[derive(Deserialize)]
    struct Issuance {
        #[serde(default)]
        dns_names: Vec<String>,
    }
    let issuances: Vec<Issuance> = serde_json::from_slice(json).ok()?;
    Some(clean(
        domain,
        issuances
            .iter()
            .flat_map(|issuance| issuance.dns_names.iter().map(String::as_str)),
    ))
}

fn names(domain: &DomainName, json: &[u8]) -> Option<Vec<String>> {
    #[derive(Deserialize)]
    struct Entry {
        /// One name per line.
        name_value: String,
    }
    let entries: Vec<Entry> = serde_json::from_slice(json).ok()?;
    Some(clean(
        domain,
        entries.iter().flat_map(|entry| entry.name_value.lines()),
    ))
}

/// The distinct names below `domain`, without wildcards and other text.
fn clean<'a>(domain: &DomainName, found: impl Iterator<Item = &'a str>) -> Vec<String> {
    let names: BTreeSet<String> = found
        .map(|name| name.trim().trim_start_matches("*.").to_ascii_lowercase())
        .filter(|name| name != domain.as_str() && domain.contains(name))
        // Certificates can also hold email addresses and other text.
        .filter(|name| {
            name.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        })
        .collect();
    names.into_iter().collect()
}
