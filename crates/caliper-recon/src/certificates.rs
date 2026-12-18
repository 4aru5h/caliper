use std::collections::BTreeSet;
use std::time::Duration;

use caliper_core::{CertificateSummary, DomainName};
use chrono::{DateTime, Duration as ChronoDuration, NaiveDateTime, Utc};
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

    /// The names below `domain` in current certificates, an optional issuer and
    /// wildcard summary, and a sentence if the backup source was used; or a
    /// sentence that says why they are missing.
    pub(crate) async fn subdomains(
        &self,
        domain: &DomainName,
    ) -> Result<(Vec<String>, Option<CertificateSummary>, Option<String>), String> {
        let mut failure = None;
        for (index, (kind, address)) in self.sources.iter().enumerate() {
            let service = address.host_str().unwrap_or_default();
            if domain.contains(service) {
                return Err(format!(
                    "Subdomains were not looked up, as the public list of certificates is part of {domain}."
                ));
            }
            match self.ask(*kind, address, domain).await {
                Ok((names, summary)) if index == 0 => return Ok((names, summary, None)),
                Ok((names, summary)) => {
                    let note = "The main public list of certificates didn't answer, so subdomains come from a second list, which may be shorter.";
                    return Ok((names, summary, Some(note.to_owned())));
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
    ) -> Result<(Vec<String>, Option<CertificateSummary>), String> {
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
                    .append_pair("expand", "dns_names")
                    .append_pair("expand", "issuer");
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

/// The names and summary in CertSpotter's answer: a list of certificates, each
/// with the names and issuer it covers.
fn spotted_names(
    domain: &DomainName,
    json: &[u8],
) -> Option<(Vec<String>, Option<CertificateSummary>)> {
    #[derive(Deserialize)]
    struct Issuer {
        #[serde(default)]
        friendly_name: Option<String>,
        #[serde(default)]
        name: Option<String>,
    }
    #[derive(Deserialize)]
    struct Issuance {
        #[serde(default)]
        dns_names: Vec<String>,
        #[serde(default)]
        issuer: Option<Issuer>,
        #[serde(default)]
        not_before: Option<String>,
    }
    let issuances: Vec<Issuance> = serde_json::from_slice(json).ok()?;
    let cutoff = Utc::now() - ChronoDuration::days(90);
    let mut issuers = BTreeSet::new();
    let mut wildcards = BTreeSet::new();
    let mut recent_90d = 0usize;
    for issuance in &issuances {
        if let Some(issuer) = &issuance.issuer
            && let Some(label) = issuer
                .friendly_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_owned())
                .or_else(|| issuer.name.as_deref().and_then(issuer_label))
        {
            issuers.insert(label);
        }
        if issuance
            .not_before
            .as_deref()
            .and_then(parse_timestamp)
            .is_some_and(|ts| ts >= cutoff)
        {
            recent_90d += 1;
        }
        for name in &issuance.dns_names {
            if let Some(wc) = clean_wildcard(domain, name) {
                wildcards.insert(wc);
            }
        }
    }
    let subdomains = clean(
        domain,
        issuances
            .iter()
            .flat_map(|issuance| issuance.dns_names.iter().map(String::as_str)),
    );
    let summary = CertificateSummary {
        issuers: issuers.into_iter().collect(),
        wildcards: wildcards.into_iter().collect(),
        recent_90d,
    };
    Some((subdomains, (!summary.is_empty()).then_some(summary)))
}

fn names(domain: &DomainName, json: &[u8]) -> Option<(Vec<String>, Option<CertificateSummary>)> {
    #[derive(Deserialize)]
    struct Entry {
        /// One name per line.
        name_value: String,
        #[serde(default)]
        issuer_name: Option<String>,
        #[serde(default)]
        entry_timestamp: Option<String>,
        #[serde(default)]
        not_before: Option<String>,
    }
    let entries: Vec<Entry> = serde_json::from_slice(json).ok()?;
    let cutoff = Utc::now() - ChronoDuration::days(90);
    let mut issuers = BTreeSet::new();
    let mut wildcards = BTreeSet::new();
    let mut recent_90d = 0usize;
    for entry in &entries {
        if let Some(label) = entry.issuer_name.as_deref().and_then(issuer_label) {
            issuers.insert(label);
        }
        let issued = entry
            .not_before
            .as_deref()
            .and_then(parse_timestamp)
            .or_else(|| entry.entry_timestamp.as_deref().and_then(parse_timestamp));
        if issued.is_some_and(|ts| ts >= cutoff) {
            recent_90d += 1;
        }
        for line in entry.name_value.lines() {
            if let Some(wc) = clean_wildcard(domain, line) {
                wildcards.insert(wc);
            }
        }
    }
    let subdomains = clean(
        domain,
        entries.iter().flat_map(|entry| entry.name_value.lines()),
    );
    let summary = CertificateSummary {
        issuers: issuers.into_iter().collect(),
        wildcards: wildcards.into_iter().collect(),
        recent_90d,
    };
    Some((subdomains, (!summary.is_empty()).then_some(summary)))
}

/// Extracts a readable CA name (`O=` preferred, else `CN=`) from an X.509
/// issuer DN string such as `C=US, O=Let's Encrypt, CN=R10`.
fn issuer_label(dn: &str) -> Option<String> {
    let mut org = None;
    let mut cn = None;
    for part in dn.split(',') {
        let part = part.trim();
        if let Some((key, val)) = part.split_once('=') {
            let val = val.trim().trim_matches('"');
            if val.is_empty() {
                continue;
            }
            match key.trim() {
                "O" if org.is_none() => org = Some(val.to_owned()),
                "CN" if cn.is_none() => cn = Some(val.to_owned()),
                _ => {}
            }
        }
    }
    org.or(cn)
}

fn parse_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let raw = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(raw, fmt) {
            return Some(naive.and_utc());
        }
    }
    None
}

fn clean_wildcard(domain: &DomainName, raw: &str) -> Option<String> {
    let name = raw.trim().to_ascii_lowercase();
    let base = name.strip_prefix("*.")?;
    if !domain.contains(base) {
        return None;
    }
    let ok = base
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    ok.then_some(name)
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
