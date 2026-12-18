use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, Serializer};
use url::Url;

use crate::{Certificate, Finding, Location, ScanTarget, Source};

/// A non-destructive posture check.
///
/// Checks only read what the crawler captured. They never send requests, so
/// scope and rate limits are enforced in one place.
pub trait Check: Send + Sync {
    /// A stable, dotted identifier such as `headers.hsts-missing`.
    ///
    /// Finding IDs are built from it, so changing one orphans the auditor's
    /// edits in existing projects.
    fn id(&self) -> &'static str;

    fn run(&self, target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding>;
}

/// Everything captured by one crawl.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub pages: Vec<CrawledPage>,
    /// Absent for plain-HTTP targets.
    pub tls: Option<TlsInfo>,
    /// Whether the site answered a request that claimed to come from another
    /// site.
    #[serde(default)]
    pub cors_probed: bool,
    /// What the scan left out and why, in sentences a client can read.
    #[serde(default)]
    pub coverage_warnings: Vec<String>,
    /// Software recognized on the site, such as WordPress and its plugins.
    #[serde(default)]
    pub software: Vec<Software>,
    /// What the site's own pages and scripts refer to: API addresses,
    /// GraphQL endpoints and cloud services.
    #[serde(default, skip_serializing_if = "Discovered::is_empty")]
    pub discovered: Discovered,
    /// Answers from cloud storage and databases that the site's own pages or
    /// scripts refer to. They are kept apart from `pages`, as they come from
    /// other companies' servers, so only the cloud checks read them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cloud: Vec<CrawledPage>,
    /// Whether in-scope requests carried a session the client gave for the
    /// scan. Only this fact is kept, never the session itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub authenticated: bool,
}

/// Addresses that a crawl found in the site's code but didn't crawl.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Discovered {
    /// Same-site API paths, such as `/api/orders`, and the pages that a
    /// Next.js build lists. Only listed, never requested for this.
    pub routes: Vec<String>,
    /// Same-site GraphQL endpoints. Each was asked one read-only question.
    pub graphql: Vec<Url>,
    /// Cloud storage and databases that the code refers to.
    pub cloud: Vec<Url>,
    /// Pages that were opened in a browser, so that what their scripts add
    /// was seen too.
    pub rendered: Vec<Url>,
    /// Other sites that pages load scripts or styles from, whose domain DNS
    /// says doesn't exist, so anyone could register it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unregistered_hosts: Vec<String>,
    /// Those other sites whose domain DNS gave a clear answer about, either
    /// way. Only for these can a recheck say whether they are still gone.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns_checked_hosts: Vec<String>,
    /// Whether the site answered one `OPTIONS` request for its first page.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub methods_probed: bool,
    /// The methods that answer advertised, in capitals, such as `GET`. Only
    /// listed: no other method is ever sent.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_methods: Vec<String>,
}

impl Discovered {
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
            && self.graphql.is_empty()
            && self.cloud.is_empty()
            && self.rendered.is_empty()
            && self.unregistered_hosts.is_empty()
            && self.dns_checked_hosts.is_empty()
            && !self.methods_probed
            && self.allowed_methods.is_empty()
    }
}

/// What a piece of software is to the site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareKind {
    /// WordPress itself.
    WordPress,
    WordPressPlugin,
    WordPressTheme,
    /// A web server, language, framework, application or network service,
    /// such as nginx, PHP, Next.js or Grafana.
    Technology,
}

impl SoftwareKind {
    pub fn describe(self) -> &'static str {
        match self {
            Self::WordPress => "WordPress",
            Self::WordPressPlugin => "WordPress plugin",
            Self::WordPressTheme => "WordPress theme",
            Self::Technology => "software",
        }
    }
}

/// A piece of software recognized on a site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Software {
    pub kind: SoftwareKind,
    /// The name in the WordPress directory, such as `contact-form-7`.
    /// `wordpress` for WordPress itself.
    pub slug: String,
    /// The installed version, if the site reveals it.
    pub version: Option<String>,
    /// Where the version, or else the software, was seen.
    pub seen_at: Url,
    /// How the version was worked out, such as "its readme.txt".
    pub how: String,
    /// The newest version in the WordPress directory, if it was asked.
    #[serde(default)]
    pub latest: Option<String>,
    /// Why the WordPress directory withdrew it, if it did.
    #[serde(default)]
    pub withdrawn: Option<String>,
}

impl ScanSnapshot {
    /// Whether any request succeeded.
    ///
    /// If not, for example because the site was down, blocked the scanner or
    /// redirected out of scope, a lack of findings means nothing.
    pub fn retrieved_content(&self) -> bool {
        self.pages
            .iter()
            .any(|page| (200..300).contains(&page.status))
    }

    /// Whether this scan looked everywhere an earlier scan saw `finding`.
    ///
    /// Only then does its absence from this scan mean that it is fixed.
    pub(crate) fn rechecked(&self, finding: &Finding, earlier: Option<&ScanSnapshot>) -> bool {
        if matches!(&finding.source, Source::Automated { check_id } if check_id.starts_with("tls."))
        {
            return self.tls.is_some();
        }
        // The answers to the `Origin` probe are separate from the pages.
        if matches!(&finding.source, Source::Automated { check_id } if check_id.starts_with("cors."))
            && !self.cors_probed
        {
            return false;
        }
        // So is the answer to the `OPTIONS` request.
        if matches!(&finding.source, Source::Automated { check_id } if check_id == "headers.http-methods")
            && !self.discovered.methods_probed
        {
            return false;
        }
        // An exposed file is a problem because any visitor can download it.
        // A refusal (401 or 403) at its address, in a scan that other pages
        // answered, says no visitor can now, as when an edge rule blocks it.
        // A scanner blocked everywhere still proves nothing.
        let exposure = matches!(&finding.source, Source::Automated { check_id } if check_id == "exposure.files");
        let refused = |url: &Url| {
            exposure
                && self.retrieved_content()
                && self
                    .pages
                    .iter()
                    .any(|page| page.url == *url && matches!(page.status, 401 | 403))
        };
        // Whether a script's domain exists is asked of DNS, not the script.
        let dns = matches!(&finding.source, Source::Automated { check_id } if check_id == "subresources.unregistered-host");
        // Without the session the earlier scan carried, pages answer as the
        // logged-out site does, often by redirecting to the login form,
        // which says nothing about what they held.
        if !dns && !self.authenticated && earlier.is_some_and(|earlier| earlier.authenticated) {
            return false;
        }
        let asked_dns = |url: &Url| {
            dns && url.host_str().is_some_and(|host| {
                let host = host.trim_end_matches('.').to_ascii_lowercase();
                self.discovered.dns_checked_hosts.contains(&host)
            })
        };
        finding.seen_only_where(|location| {
            let Location::Web(url) = location else {
                return false;
            };
            self.answered(url)
                || asked_dns(url)
                || refused(url)
                || earlier.is_some_and(|earlier| self.stopped_loading(url, earlier))
        })
    }

    /// Whether `url` gave an answer that says something about its content.
    /// Being blocked or failing doesn't, but a missing page does.
    pub(crate) fn answered(&self, url: &Url) -> bool {
        self.pages
            .iter()
            .chain(&self.cloud)
            .any(|page| page.url == *url && matches!(page.status, 200..=399 | 404 | 410))
    }

    /// Whether the pages that loaded the script at `url` were fetched again
    /// and no page loads it now. Build tools rename scripts on each release,
    /// so a fixed one is often never requested again.
    fn stopped_loading(&self, url: &Url, earlier: &ScanSnapshot) -> bool {
        // A source map is found through its script.
        let script = url.as_str().strip_suffix(".map").unwrap_or(url.as_str());
        let loads = |page: &&CrawledPage| {
            page.subresources
                .iter()
                .any(|resource| resource.url.as_str() == script)
        };
        let mut loaded_by = earlier.pages.iter().filter(loads).peekable();
        loaded_by.peek().is_some()
            && loaded_by.all(|page| self.answered(&page.url))
            && !self.pages.iter().any(|page| loads(&page))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Document,
    Script,
    Stylesheet,
    SourceMap,
    Other,
}

/// One response. Each redirect hop is recorded as its own entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawledPage {
    pub url: Url,
    pub status: u16,
    pub kind: ResourceKind,
    /// In the order received; a name such as `Set-Cookie` can repeat.
    #[serde(serialize_with = "without_cookie_values")]
    pub headers: Vec<Header>,
    /// Available to checks but never saved, so run them before saving.
    #[serde(skip)]
    pub body: String,
    pub title: Option<String>,
    pub forms: Vec<Form>,
    pub subresources: Vec<Subresource>,
}

impl CrawledPage {
    /// Every value of a header, matched without regard to case.
    pub fn header<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Form {
    pub action: Url,
    pub method: String,
    pub inputs: Vec<FormInput>,
}

/// A form field. Its value is deliberately not captured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormInput {
    pub name: Option<String>,
    /// The `type` attribute, such as `password` or `hidden`.
    pub kind: String,
    pub autocomplete: Option<String>,
}

/// A script, stylesheet or other asset that a page loads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subresource {
    pub url: Url,
    pub kind: ResourceKind,
    pub integrity: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsInfo {
    /// The negotiated version, such as `TLSv1.3`.
    pub protocol: String,
    pub certificate_issuer: String,
    pub certificate_expires_at: DateTime<Utc>,
    /// The certificates the server sent, its own first.
    #[serde(default)]
    pub chain: Vec<Certificate>,
    /// Old versions the server still accepts when asked, such as `TLSv1.0`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub legacy_protocols: Vec<String>,
    /// Weak cipher suites the server chose when only those were offered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weak_ciphers: Vec<String>,
}

/// Project files get shared, so session cookies must not end up in them.
fn without_cookie_values<S: Serializer>(
    headers: &[Header],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(headers.iter().map(|header| Header {
        name: header.name.clone(),
        value: if header.name.eq_ignore_ascii_case("set-cookie") {
            redact_cookie(&header.value)
        } else {
            header.value.clone()
        },
    }))
}

/// Keeps a cookie's name and attributes, which checks and reports need.
fn redact_cookie(cookie: &str) -> String {
    let (pair, attributes) = match cookie.split_once(';') {
        Some((pair, attributes)) => (pair, Some(attributes)),
        None => (cookie, None),
    };
    // Browsers treat a cookie without `=` as a value with no name.
    let name = pair.split_once('=').map_or("", |(name, _)| name);
    match attributes {
        Some(attributes) => format!("{name}=[redacted];{attributes}"),
        None => format!("{name}=[redacted]"),
    }
}
