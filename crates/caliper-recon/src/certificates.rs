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

/// A public search of the certificates that have been issued.
pub struct CertificateLog {
    client: Client,
    address: Url,
}

impl CertificateLog {
    /// The search at crt.sh.
    pub fn new() -> Result<Self, reqwest::Error> {
        let client = client_settings().build()?;
        let address = Url::parse("https://crt.sh/").expect("the address is valid");
        Ok(Self { client, address })
    }

    #[cfg(test)]
    /// The same, but all traffic goes to `proxy`, so a test can see it.
    pub(crate) fn through(proxy: &str, address: &str) -> Self {
        let proxy = reqwest::Proxy::all(proxy).unwrap();
        Self {
            client: client_settings().proxy(proxy).build().unwrap(),
            address: address.parse().unwrap(),
        }
    }

    /// The names below `domain` in current certificates, or a sentence that
    /// says why they are missing.
    pub(crate) async fn subdomains(&self, domain: &DomainName) -> Result<Vec<String>, String> {
        let service = self.address.host_str().unwrap_or_default();
        if domain.contains(service) {
            return Err(format!(
                "Subdomains were not looked up, as the public list of certificates is part of {domain}."
            ));
        }
        let unavailable = || {
            "Subdomains are missing, as the public list of certificates didn't answer.".to_owned()
        };
        let mut address = self.address.clone();
        address
            .query_pairs_mut()
            .append_pair("q", &format!("%.{domain}"))
            .append_pair("exclude", "expired")
            .append_pair("output", "json");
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
        names(domain, &body).ok_or_else(unavailable)
    }
}

fn names(domain: &DomainName, json: &[u8]) -> Option<Vec<String>> {
    #[derive(Deserialize)]
    struct Entry {
        /// One name per line.
        name_value: String,
    }
    let entries: Vec<Entry> = serde_json::from_slice(json).ok()?;
    let names: BTreeSet<String> = entries
        .iter()
        .flat_map(|entry| entry.name_value.lines())
        .map(|name| name.trim().trim_start_matches("*.").to_ascii_lowercase())
        .filter(|name| name != domain.as_str() && domain.contains(name))
        // Certificates can also hold email addresses and other text.
        .filter(|name| {
            name.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        })
        .collect();
    Some(names.into_iter().collect())
}
