use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};

use crate::{Authorization, Certificate, Finding, Location, RecordKind, Source};

/// A domain such as `example.com`, in the form used in DNS.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DomainName(String);

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("\"{0}\" is not a domain name, such as example.com")]
pub struct InvalidDomain(String);

impl DomainName {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `host` is this domain or one below it.
    pub fn contains(&self, host: &str) -> bool {
        host.strip_suffix(&self.0)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    }

    /// How the domain is named in [`Finding::asset`].
    pub fn asset(&self) -> String {
        format!("dns:{self}")
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<DomainName> for String {
    fn from(domain: DomainName) -> Self {
        domain.0
    }
}

impl TryFrom<String> for DomainName {
    type Error = InvalidDomain;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl FromStr for DomainName {
    type Err = InvalidDomain;

    /// Accepts a web address too, as people paste those.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidDomain(text.trim().to_owned());
        let trimmed = text.trim().trim_end_matches('.');
        let address = if trimmed.contains("://") {
            trimmed.to_owned()
        } else {
            format!("https://{trimmed}")
        };
        let url = Url::parse(&address).map_err(|_| invalid())?;
        let Some(Host::Domain(host)) = url.host() else {
            return Err(invalid());
        };
        let name = host.trim_end_matches('.');
        let name = name.strip_prefix("www.").unwrap_or(name);
        let label_ok = |label: &str| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        };
        if name.len() > 253 || !name.contains('.') || !name.split('.').all(label_ok) {
            return Err(invalid());
        }
        Ok(Self(name.to_owned()))
    }
}

/// What the resolver said to one question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsAnswer {
    Records(Vec<String>),
    /// The name exists, or may exist, but has no record of this kind.
    NoRecords,
    NoSuchName,
    /// Nothing can be concluded, as the question wasn't answered.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsLookup {
    pub name: String,
    pub kind: RecordKind,
    pub answer: DnsAnswer,
}

/// Summary of public certificate-transparency records observed for a domain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateSummary {
    /// Distinct certificate authorities observed issuing certificates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuers: Vec<String>,
    /// Wildcard names seen in issued certificates (such as `*.example.com`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wildcards: Vec<String>,
    /// Certificates observed with an issuance date within the last 90 days.
    #[serde(default)]
    pub recent_90d: usize,
}

impl CertificateSummary {
    pub fn is_empty(&self) -> bool {
        self.issuers.is_empty() && self.wildcards.is_empty() && self.recent_90d == 0
    }
}

/// Everything learned about a domain from public sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconSnapshot {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub lookups: Vec<DnsLookup>,
    /// Selectors under which a DKIM key was found. Having none doesn't show
    /// that DKIM is off, as selectors can't be listed.
    pub dkim_selectors: Vec<String>,
    /// Names seen in public certificates. They were not contacted, and adding
    /// one to the scope is up to the user.
    pub subdomains: Vec<String>,
    /// Certificate authorities, wildcards and recent issuance count seen in
    /// public certificate logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificates: Option<CertificateSummary>,
    /// Checks that couldn't reach a conclusion this time.
    #[serde(default)]
    pub inconclusive: Vec<String>,
    /// What was left out and why, in sentences a client can read.
    pub coverage_warnings: Vec<String>,
    /// What the domain's web servers answered, when any were asked: its
    /// MTA-STS policy, and with the user's permission, its subdomains.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub web: Vec<WebAnswer>,
}

/// One request to a web server of the domain or one of its subdomains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAnswer {
    pub url: Url,
    /// 0 if there was no answer, and then `error` says why.
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The `Server` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// The certificate it presented, valid or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Certificate>,
    /// The hosting service whose page for an unclaimed address it showed,
    /// such as "GitHub Pages".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unclaimed: Option<String>,
    /// The text, kept only for small files that are public by design, such
    /// as an MTA-STS policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl WebAnswer {
    /// An attempt that got no answer.
    pub fn failed(url: Url, error: impl Into<String>) -> Self {
        Self {
            url,
            status: 0,
            error: Some(error.into()),
            title: None,
            server: None,
            certificate: None,
            unclaimed: None,
            text: None,
        }
    }

    /// Whether the server answered at all.
    pub fn answered(&self) -> bool {
        self.status != 0
    }
}

impl ReconSnapshot {
    /// Whether any question was answered.
    pub fn answered_anything(&self) -> bool {
        self.lookups
            .iter()
            .any(|lookup| lookup.answer != DnsAnswer::Failed)
    }

    pub(crate) fn answered(&self, location: &Location) -> bool {
        let (name, kind) = match location {
            Location::Dns { name, kind } => (name, kind),
            Location::Web(url) => {
                return self
                    .web
                    .iter()
                    .any(|answer| answer.url == *url && answer.answered());
            }
            Location::Port { .. } => return false,
        };
        self.lookups.iter().any(|lookup| {
            lookup.name == *name && lookup.kind == *kind && lookup.answer != DnsAnswer::Failed
        })
    }

    pub(crate) fn rechecked(&self, finding: &Finding) -> bool {
        let concluded = match &finding.source {
            Source::Automated { check_id } => !self.inconclusive.contains(check_id),
            Source::Manual => false,
        };
        concluded && finding.seen_only_where(|location| self.answered(location))
    }
}

/// A domain that belongs to the client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Domain {
    pub name: DomainName,
    pub authorization: Authorization,
    /// DKIM selectors given by the user, kept for the next check.
    #[serde(default)]
    pub selectors: Vec<String>,
    pub scan: Option<ReconSnapshot>,
    /// When each check that got answers finished, oldest first.
    pub history: Vec<DateTime<Utc>>,
}
