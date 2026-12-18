use std::path::{Path, PathBuf};

use caliper_core::{
    AssessmentProject, Asset, AssetScan, Authorization, CrawlLimits, DomainName, Finding,
    InvalidDomain, InvalidRange, NetworkRange, ProjectError, ScanSnapshot, ScanTarget, TargetError,
};
use caliper_crawler::{CrawlError, CrawlOptions, CrawlProgress};
use caliper_recon::ReconError;
use serde::Deserialize;
use thiserror::Error;
use url::Url;

const MAX_PAGES: u32 = 10_000;
const MAX_DEPTH: usize = 100;
const MAX_DELAY_MS: u64 = 60_000;

/// What someone asked to scan, not yet checked.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanRequest {
    /// A web address. Without a scheme, `https://` is assumed.
    pub url: String,
    /// Who confirms that the site may be scanned.
    pub authorized_by: String,
    pub auth_ref: Option<String>,
    /// Used only for a new project, as is `name`.
    pub client: Option<String>,
    pub name: Option<String>,
    pub extra_origins: Vec<String>,
    pub max_pages: u32,
    pub max_depth: usize,
    pub delay_ms: u64,
    pub fetch_scripts: bool,
    /// Ask for the short list of files that sites leave public by mistake.
    pub probe_files: bool,
    /// Ask the WordPress directory for the newest versions of what is found.
    pub wordpress_lookup: bool,
    /// Ask each GraphQL endpoint and API description that the site's code
    /// names, and the cloud storage it refers to, one read-only question.
    pub api_checks: bool,
    /// Also open pages in the installed browser, to see what scripts add.
    pub deep: bool,
    /// Requests in flight at once, kept between 1 and
    /// [`caliper_crawler::MAX_CONCURRENCY`]. The delay between requests
    /// still applies.
    pub concurrency: usize,
    /// Allows the site to be added to a project about other things.
    pub add_to_project: bool,
    /// A session to scan with, sent only to in-scope HTTPS addresses. Never
    /// read from or written to a file.
    #[serde(skip)]
    pub credentials: Option<caliper_crawler::Credentials>,
}

impl Default for ScanRequest {
    fn default() -> Self {
        Self {
            url: String::new(),
            authorized_by: String::new(),
            auth_ref: None,
            client: None,
            name: None,
            extra_origins: Vec::new(),
            max_pages: 50,
            max_depth: 3,
            delay_ms: 250,
            fetch_scripts: true,
            probe_files: true,
            wordpress_lookup: true,
            api_checks: true,
            deep: false,
            concurrency: caliper_crawler::DEFAULT_CONCURRENCY,
            add_to_project: false,
            credentials: None,
        }
    }
}

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("\"{0}\" is not a valid web address")]
    InvalidUrl(String),
    #[error(transparent)]
    Target(#[from] TargetError),
    #[error("{0}")]
    Limit(String),
    #[error(transparent)]
    Domain(#[from] InvalidDomain),
    #[error(transparent)]
    Range(#[from] InvalidRange),
    #[error("{file} already holds scans of {existing}, not of {wanted}")]
    DifferentAsset {
        file: String,
        existing: String,
        wanted: String,
    },
    #[error(transparent)]
    Project(#[from] ProjectError),
    #[error(transparent)]
    Crawl(#[from] CrawlError),
    #[error(
        "the site redirects to {destination}, which is out of scope; scan that address instead, or add {} to the scope",
        .destination.origin().ascii_serialization()
    )]
    RedirectedOutOfScope { destination: Url },
    #[error("the site's TLS certificate was rejected ({cause})")]
    Certificate { cause: String },
    #[error("the site could not be reached")]
    Unreachable,
    #[error("the site returned no usable pages ({0})")]
    NoContent(String),
    #[error(transparent)]
    Recon(#[from] ReconError),
    #[error("nothing on this network answered")]
    NoDevices,
    #[error("this project has no open findings from a scan, so there is nothing to check again")]
    NothingToRecheck,
    #[error("none of the addresses could be checked again: {0}")]
    RecheckFailed(String),
    #[error("could not look up the server's address ({0})")]
    Resolve(String),
    #[error(transparent)]
    Credentials(#[from] caliper_crawler::CredentialError),
    #[error(
        "the session given for the scan couldn't be removed from its results, so nothing was saved"
    )]
    Redaction,
}

/// A checked scan, ready to run.
#[derive(Debug, Clone)]
pub struct Scan {
    target: ScanTarget,
    options: CrawlOptions,
    client: String,
    name: String,
    pub(crate) add_to_project: bool,
}

impl ScanRequest {
    pub fn prepare(self) -> Result<Scan, ScanError> {
        let base_url = parse_address(&self.url)?;
        let host = base_url.host_str().unwrap_or_default().to_owned();

        let mut target = ScanTarget::new(
            base_url,
            Authorization::now(&self.authorized_by, self.auth_ref)?,
        )?;
        for origin in self.extra_origins {
            target.allow_origin(parse_address(&origin)?)?;
        }

        if !(1..=MAX_PAGES).contains(&self.max_pages) {
            let message = format!("the page limit must be between 1 and {MAX_PAGES}");
            return Err(ScanError::Limit(message));
        }
        if self.max_depth > MAX_DEPTH {
            let message = format!("the link depth must be at most {MAX_DEPTH}");
            return Err(ScanError::Limit(message));
        }
        if self.delay_ms > MAX_DELAY_MS {
            let message = format!("the delay must be at most {MAX_DELAY_MS} milliseconds");
            return Err(ScanError::Limit(message));
        }
        target.limits = CrawlLimits {
            max_pages: self.max_pages,
            delay_ms: self.delay_ms,
        };
        if let Some(credentials) = &self.credentials {
            credentials.check_target(&target)?;
        }

        Ok(Scan {
            target,
            options: CrawlOptions {
                max_depth: self.max_depth,
                fetch_scripts: self.fetch_scripts,
                probe_files: self.probe_files,
                wordpress_lookup: self.wordpress_lookup,
                api_checks: self.api_checks,
                deep: self.deep,
                concurrency: self.concurrency.clamp(1, caliper_crawler::MAX_CONCURRENCY),
                credentials: self.credentials,
                ..CrawlOptions::default()
            },
            client: not_blank(self.client).unwrap_or(host),
            add_to_project: self.add_to_project,
            name: not_blank(self.name).unwrap_or_else(|| "Web Security Assessment".to_owned()),
        })
    }
}

impl Scan {
    pub fn target(&self) -> &ScanTarget {
        &self.target
    }

    /// The session the scan carries, if any.
    pub(crate) fn credentials(&self) -> Option<&caliper_crawler::Credentials> {
        self.options.credentials.as_ref()
    }

    /// Crawls the site. Fails if nothing usable came back, as a lack of
    /// findings would then look like a clean result.
    pub async fn crawl(
        &self,
        on_progress: &mut (dyn FnMut(CrawlProgress) + Send),
    ) -> Result<ScanSnapshot, ScanError> {
        let mut certificate_error = None;
        let mut watch = |event: CrawlProgress| {
            if let CrawlProgress::RequestError {
                message,
                is_tls_error: true,
                ..
            } = &event
            {
                certificate_error.get_or_insert_with(|| message.clone());
            }
            on_progress(event);
        };
        let snapshot =
            caliper_crawler::crawl(&self.target, &self.options, Some(&mut watch)).await?;

        if snapshot.retrieved_content() {
            Ok(snapshot)
        } else {
            Err(self.explain_failure(&snapshot, certificate_error))
        }
    }

    fn explain_failure(&self, snapshot: &ScanSnapshot, certificate: Option<String>) -> ScanError {
        let redirect = snapshot
            .pages
            .iter()
            .filter(|page| (300..400).contains(&page.status))
            .filter_map(|page| page.url.join(page.header("location").next()?.trim()).ok())
            .find(|destination| !self.target.in_scope(destination));
        if let Some(destination) = redirect {
            return ScanError::RedirectedOutOfScope { destination };
        }
        if let Some(cause) = certificate {
            return ScanError::Certificate { cause };
        }
        if snapshot.pages.is_empty() {
            return ScanError::Unreachable;
        }
        let responses: Vec<_> = snapshot
            .pages
            .iter()
            .take(3)
            .map(|page| format!("{} from {}", page.status, page.url))
            .collect();
        ScanError::NoContent(responses.join(", "))
    }

    pub(crate) fn into_labels(self) -> (Labels, bool) {
        let labels = Labels {
            client: self.client,
            name: self.name,
        };
        (labels, self.add_to_project)
    }
}

/// What to call a new project.
#[derive(Debug, Clone)]
pub struct Labels {
    pub client: String,
    pub name: String,
}

/// Adds the results of a scan to the project at `path`, or starts a new one.
///
/// The file is read here, not when the scan starts, so edits made while the
/// scan was running are kept.
pub fn record(
    path: &Path,
    labels: Labels,
    add_to_project: bool,
    scan: AssetScan,
    findings: Vec<Finding>,
) -> Result<AssessmentProject, ScanError> {
    let wanted = match &scan {
        AssetScan::Website(target, _) => Wanted::Website(target.base_url()),
        AssetScan::Domain { name, .. } => Wanted::Domain(name),
        AssetScan::Network { range, .. } => Wanted::Network(*range),
    };
    let mut project = existing_project(path, wanted, add_to_project)?.unwrap_or_else(|| {
        let mut project = AssessmentProject::empty(labels.name, labels.client);
        // A new project carries the agency's branding from `caliper config`.
        if let Some(profile) = crate::profile::Profile::load() {
            profile.apply(&mut project.report);
        }
        project
    });
    project.record(scan, findings);
    project.save(path)?;
    Ok(project)
}

/// Something about to be scanned.
#[derive(Debug, Clone, Copy)]
pub enum Wanted<'a> {
    Website(&'a Url),
    Domain(&'a DomainName),
    Network(NetworkRange),
}

impl Wanted<'_> {
    fn name(self) -> String {
        match self {
            Self::Website(url) => url.origin().ascii_serialization(),
            Self::Domain(domain) => domain.to_string(),
            Self::Network(range) => range.to_string(),
        }
    }

    /// Whether the project is clearly about the same client already.
    fn belongs_to(self, project: &AssessmentProject) -> bool {
        match self {
            Self::Website(url) => {
                let host = url.host_str().unwrap_or_default();
                project
                    .website(&url.origin().ascii_serialization())
                    .is_some()
                    || project
                        .domains
                        .iter()
                        .any(|known| known.name.contains(host))
            }
            Self::Domain(domain) => {
                let hosts = project
                    .websites
                    .iter()
                    .filter_map(|website| website.target.base_url().host_str());
                project.domains.iter().any(|known| known.name == *domain)
                    || hosts.into_iter().any(|host| domain.contains(host))
            }
            // Countless offices use the same private addresses.
            Self::Network(range) => project.networks.iter().any(|known| known.range == range),
        }
    }
}

/// Loads the project at `path` if there is one, and checks that it is about
/// what is `wanted`, unless `add_to_project` allows adding it. Otherwise a
/// mistyped file name could put one client's results in another's report.
pub fn existing_project(
    path: &Path,
    wanted: Wanted<'_>,
    add_to_project: bool,
) -> Result<Option<AssessmentProject>, ScanError> {
    if !path.exists() {
        return Ok(None);
    }
    let project = AssessmentProject::load(path)?;
    let existing: Vec<_> = project.assets().map(Asset::name).collect();
    if !add_to_project && !existing.is_empty() && !wanted.belongs_to(&project) {
        return Err(ScanError::DifferentAsset {
            file: path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            existing: existing.join(", "),
            wanted: wanted.name(),
        });
    }
    Ok(Some(project))
}

/// The name of the project file for a site, such as `example.com.caliper.json`.
pub fn project_file_name(url: &Url) -> PathBuf {
    file_name(url.host_str().unwrap_or("assessment"))
}

/// The name of a project file for something called `name`.
pub fn file_name(name: &str) -> PathBuf {
    let name: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    PathBuf::from(format!("{name}.caliper.json"))
}

/// Parses a web address, assuming `https://` if it has no scheme.
pub fn parse_address(text: &str) -> Result<Url, ScanError> {
    let text = text.trim();
    let parsed = if text.contains("://") {
        Url::parse(text)
    } else {
        Url::parse(&format!("https://{text}"))
    };
    parsed.map_err(|_| ScanError::InvalidUrl(text.to_owned()))
}

pub(crate) fn not_blank(text: Option<String>) -> Option<String> {
    text.map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_project_takes_unrelated_things_only_when_asked() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("client.caliper.json");
        let target = |address: &str| {
            let request = ScanRequest {
                url: address.into(),
                authorized_by: "Test Auditor".into(),
                ..ScanRequest::default()
            };
            request.prepare().unwrap().target
        };
        let first = target("example.com");
        let project = AssessmentProject::new("Audit", "Client", first.clone());
        project.save(&path).unwrap();

        let allowed = |wanted, add| existing_project(&path, wanted, add).is_ok();
        let shop = target("shop.example.com");
        assert!(allowed(Wanted::Website(first.base_url()), false));
        assert!(!allowed(Wanted::Website(shop.base_url()), false));
        assert!(allowed(Wanted::Website(shop.base_url()), true));

        let own = "example.com".parse().unwrap();
        let other = "other.com".parse().unwrap();
        assert!(allowed(Wanted::Domain(&own), false));
        assert!(!allowed(Wanted::Domain(&other), false));

        let office = Wanted::Network("192.168.1.0/24".parse().unwrap());
        assert!(!allowed(office, false));
        assert!(allowed(office, true));
    }
}
