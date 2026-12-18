//! Every kind of scan, from a request to a saved project. The server and the
//! command line both use this, so they follow the same rules.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use caliper_core::{
    AssessmentProject, Asset, AssetScan, Authorization, DomainName, Finding, Location,
    NetworkRange, Presence, ScanTarget, Source, Status, Website,
};
use caliper_crawler::{CrawlOptions, CrawlProgress, revisit};
use caliper_network::Progress as NetworkProgress;
use caliper_recon::{
    CertificateLog, Reach, Resolve, SystemResolver, WebClient, parse_selector, recon_with,
};
use serde::Deserialize;

use crate::scan::{
    Labels, Scan, ScanError, Wanted, existing_project, file_name, not_blank, record,
};

/// A request to check a domain's email protection and DNS.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReconRequest {
    pub domain: String,
    /// DKIM selectors to try besides the common ones.
    pub selectors: Vec<String>,
    /// Whether to look for subdomains in the public list of certificates.
    pub subdomains: bool,
    /// Visit subdomains whose alias points to a hosting service, to confirm
    /// that the service no longer holds them.
    pub check_takeovers: bool,
    /// Visit every subdomain found, and read its certificate.
    pub include_subdomains: bool,
    /// Ask DNS about a few names that look like the domain.
    pub lookalikes: bool,
    pub authorized_by: String,
    pub auth_ref: Option<String>,
    /// Used only for a new project, as is `name`.
    pub client: Option<String>,
    pub name: Option<String>,
    pub add_to_project: bool,
}

impl Default for ReconRequest {
    fn default() -> Self {
        Self {
            domain: String::new(),
            selectors: Vec::new(),
            subdomains: true,
            check_takeovers: false,
            include_subdomains: false,
            lookalikes: false,
            authorized_by: String::new(),
            auth_ref: None,
            client: None,
            name: None,
            add_to_project: false,
        }
    }
}

/// A request to list the devices on a network.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkRequest {
    pub range: String,
    pub authorized_by: String,
    pub auth_ref: Option<String>,
    /// Used only for a new project, as is `name`.
    pub client: Option<String>,
    pub name: Option<String>,
    pub add_to_project: bool,
}

/// A request to check the open findings of a project again.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecheckRequest {
    pub authorized_by: String,
    pub auth_ref: Option<String>,
    /// A session to check with, as for a scan. Without one, findings that
    /// an authenticated scan saw stay "not rechecked".
    #[serde(skip)]
    pub credentials: Option<caliper_crawler::Credentials>,
}

#[derive(Debug, Clone)]
pub struct ReconJob {
    domain: DomainName,
    selectors: Vec<String>,
    subdomains: bool,
    /// Those of an earlier check, for a recheck.
    known_subdomains: Option<Vec<String>>,
    check_takeovers: bool,
    include_subdomains: bool,
    lookalikes: bool,
    authorization: Authorization,
    labels: Labels,
    add_to_project: bool,
}

#[derive(Debug, Clone)]
pub struct NetworkJob {
    range: NetworkRange,
    authorization: Authorization,
    labels: Labels,
    add_to_project: bool,
}

impl ReconRequest {
    pub fn prepare(self) -> Result<ReconJob, ScanError> {
        let domain: DomainName = self.domain.parse()?;
        let typed = self.selectors.iter().filter(|text| !text.trim().is_empty());
        Ok(ReconJob {
            selectors: typed
                .map(|text| parse_selector(text))
                .collect::<Result<_, _>>()?,
            subdomains: self.subdomains,
            known_subdomains: None,
            check_takeovers: self.check_takeovers,
            include_subdomains: self.include_subdomains,
            lookalikes: self.lookalikes,
            authorization: Authorization::now(&self.authorized_by, self.auth_ref)?,
            labels: Labels {
                client: not_blank(self.client).unwrap_or_else(|| domain.to_string()),
                name: not_blank(self.name).unwrap_or_else(|| "Security Assessment".to_owned()),
            },
            add_to_project: self.add_to_project,
            domain,
        })
    }
}

impl NetworkRequest {
    pub fn prepare(self) -> Result<NetworkJob, ScanError> {
        let range: NetworkRange = self.range.parse()?;
        Ok(NetworkJob {
            authorization: Authorization::now(&self.authorized_by, self.auth_ref)?,
            labels: Labels {
                client: not_blank(self.client).unwrap_or_else(|| range.to_string()),
                name: not_blank(self.name).unwrap_or_else(|| "Security Assessment".to_owned()),
            },
            add_to_project: self.add_to_project,
            range,
        })
    }
}

/// The open findings of a project, and where to look for them.
#[derive(Debug, Clone)]
pub struct RecheckJob {
    places: Vec<Place>,
    credentials: Option<caliper_crawler::Credentials>,
}

#[derive(Debug, Clone)]
enum Place {
    Website(Box<Website>, Vec<url::Url>),
    Domain(Box<ReconJob>),
    Network(NetworkRange, Vec<(std::net::Ipv4Addr, u16)>, Authorization),
}

impl Place {
    fn name(&self) -> String {
        match self {
            Self::Website(website, _) => website.target.origin(),
            Self::Domain(job) => job.domain.to_string(),
            Self::Network(range, ..) => range.to_string(),
        }
    }
}

impl RecheckRequest {
    pub fn prepare(self, project: &AssessmentProject) -> Result<RecheckJob, ScanError> {
        let authorization = Authorization::now(&self.authorized_by, self.auth_ref)?;
        let mut places = Vec::new();
        for asset in project.assets() {
            let id = asset.id();
            let seen: Vec<&Location> = project
                .findings
                .iter()
                .filter(|finding| finding.asset.as_ref() == Some(&id) && is_open(finding))
                .flat_map(Finding::locations)
                .collect();
            if seen.is_empty() {
                continue;
            }
            places.push(match asset {
                Asset::Website(website) => {
                    let mut urls: BTreeSet<_> = seen
                        .into_iter()
                        .filter_map(Location::web)
                        .cloned()
                        .collect();
                    // A script on another site is judged by the pages that
                    // load it, so those are fetched again too.
                    if let Some(scan) = &website.scan {
                        let outside: Vec<url::Url> = urls
                            .iter()
                            .filter(|url| !website.target.in_scope(url))
                            .cloned()
                            .collect();
                        for page in &scan.pages {
                            if page
                                .subresources
                                .iter()
                                .any(|resource| outside.contains(&resource.url))
                            {
                                urls.insert(page.url.clone());
                            }
                        }
                    }
                    let website = Website {
                        target: website.target.reauthorized(authorization.clone()),
                        ..website.clone()
                    };
                    if let Some(credentials) = &self.credentials {
                        credentials.check_target(&website.target)?;
                    }
                    Place::Website(Box::new(website), urls.into_iter().collect())
                }
                Asset::Domain(domain) => {
                    // Look again only in the ways that found something.
                    let open = |prefix: &str| {
                        project.findings.iter().any(|finding| {
                            finding.asset.as_ref() == Some(&id)
                                && is_open(finding)
                                && finding.kind().starts_with(prefix)
                        })
                    };
                    let earlier = domain.scan.as_ref();
                    Place::Domain(Box::new(ReconJob {
                        domain: domain.name.clone(),
                        selectors: domain.selectors.clone(),
                        subdomains: false,
                        known_subdomains: earlier.map(|scan| scan.subdomains.clone()),
                        check_takeovers: open("dns.takeover") || open("dns.dangling"),
                        include_subdomains: open("subdomains."),
                        lookalikes: open("dns.lookalike"),
                        authorization: authorization.clone(),
                        labels: Labels {
                            client: String::new(),
                            name: String::new(),
                        },
                        add_to_project: false,
                    }))
                }
                Asset::Network(network) => {
                    let ports = seen.into_iter().filter_map(|location| match location {
                        Location::Port { address, port } => Some((*address, *port)),
                        _ => None,
                    });
                    Place::Network(network.range, ports.collect(), authorization.clone())
                }
            });
        }
        if places.is_empty() {
            return Err(ScanError::NothingToRecheck);
        }
        Ok(RecheckJob {
            places,
            credentials: self.credentials,
        })
    }
}

fn is_open(finding: &Finding) -> bool {
    finding.source != Source::Manual
        && finding.presence != Presence::Gone
        && finding.status != Status::Dismissed
}

/// A scan that is ready to run.
#[derive(Debug, Clone)]
pub enum Job {
    Website(Box<Scan>),
    Domain(ReconJob),
    Network(NetworkJob),
    Recheck(RecheckJob),
}

#[derive(Debug, Clone)]
pub enum JobProgress {
    Crawl(CrawlProgress),
    Network(NetworkProgress),
    /// What is being looked at now.
    Step(String),
}

/// What a job found, not saved yet.
#[derive(Debug)]
pub struct Results {
    pub scans: Vec<(AssetScan, Vec<Finding>)>,
    /// What went wrong without stopping the job.
    pub warnings: Vec<String>,
}

type OnProgress<'a> = &'a mut (dyn FnMut(JobProgress) + Send);

impl Job {
    /// What the job looks at, in words.
    pub fn target(&self) -> String {
        match self {
            Self::Website(scan) => scan.target().base_url().to_string(),
            Self::Domain(job) => job.domain.to_string(),
            Self::Network(job) => job.range.to_string(),
            Self::Recheck(job) => {
                let names: Vec<_> = job.places.iter().map(Place::name).collect();
                names.join(", ")
            }
        }
    }

    /// The project file to use if the user doesn't choose one. A network has
    /// none, as different clients' networks often have the same addresses.
    pub fn default_file(&self) -> Option<PathBuf> {
        match self {
            Self::Website(scan) => Some(crate::scan::project_file_name(scan.target().base_url())),
            Self::Domain(job) => Some(file_name(job.domain.as_str())),
            Self::Network(_) | Self::Recheck(_) => None,
        }
    }

    /// Checks that the results may go in the project at `path`.
    pub fn check_file(&self, path: &Path) -> Result<(), ScanError> {
        let (wanted, add) = match self {
            Self::Website(scan) => (
                Wanted::Website(scan.target().base_url()),
                scan.add_to_project,
            ),
            Self::Domain(job) => (Wanted::Domain(&job.domain), job.add_to_project),
            Self::Network(job) => (Wanted::Network(job.range), job.add_to_project),
            Self::Recheck(_) => return Ok(()),
        };
        existing_project(path, wanted, add).map(drop)
    }

    /// Runs the scan. Fails if it saw nothing, as a lack of findings would
    /// then look like a clean result.
    pub async fn run(&self, on_progress: OnProgress<'_>) -> Result<Results, ScanError> {
        let mut results = self.look(on_progress).await?;
        // Whether CISA lists a CVE as exploited is known only now.
        if let Some(catalog) = caliper_auditor::kev::installed_catalog() {
            for (_, findings) in &mut results.scans {
                caliper_auditor::kev::tag(findings, &catalog);
            }
        }
        Ok(results)
    }

    /// Runs two jobs side by side, such as an audit's website and domain
    /// checks, which ask different servers. Progress from both goes to
    /// `on_progress`. The results come back in the order given, so saving
    /// them one after the other gives the same project however the work
    /// interleaved.
    pub async fn run_pair(
        first: &Job,
        second: &Job,
        on_progress: OnProgress<'_>,
    ) -> (Result<Results, ScanError>, Result<Results, ScanError>) {
        let shared = std::sync::Mutex::new(on_progress);
        let report = |event: JobProgress| {
            let mut on_progress = shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            on_progress(event);
        };
        let (mut to_first, mut to_second) = (report, report);
        tokio::join!(first.run(&mut to_first), second.run(&mut to_second))
    }

    async fn look(&self, on_progress: OnProgress<'_>) -> Result<Results, ScanError> {
        match self {
            Self::Website(scan) => {
                let credentials = scan.credentials();
                let mut watch = |event| on_progress(crate::redact::progress(event, credentials));
                let mut snapshot = scan.crawl(&mut watch).await?;
                let hosts = third_party_hosts(scan.target(), &snapshot);
                if !hosts.is_empty()
                    && let Ok(resolver) = SystemResolver::new()
                {
                    on_progress(JobProgress::Step(
                        "Checking that the sites its scripts come from still exist".to_owned(),
                    ));
                    let (gone, checked) = unregistered_hosts(hosts, &resolver).await;
                    snapshot.discovered.unregistered_hosts = gone;
                    snapshot.discovered.dns_checked_hosts = checked;
                }
                on_progress(JobProgress::Step("Checking what was found".to_owned()));
                let target = scan.target().clone();
                Ok(Results::one(audit(target, snapshot, credentials).await?))
            }
            Self::Domain(job) => {
                let resolver = SystemResolver::new()?;
                on_progress(JobProgress::Step(recon_step(job)));
                Ok(Results::one(job.run_with(&resolver).await?))
            }
            Self::Network(job) => {
                let mut watch = |event| on_progress(JobProgress::Network(event));
                let scan = caliper_network::scan(job.range, &mut watch).await;
                if scan.devices.is_empty() {
                    return Err(ScanError::NoDevices);
                }
                let mut findings = caliper_network::check(job.range, &scan);
                findings.extend(caliper_auditor::stack::network_findings(&scan));
                let scan = AssetScan::Network {
                    range: job.range,
                    authorization: job.authorization.clone(),
                    scan,
                };
                Ok(Results::one((scan, findings)))
            }
            Self::Recheck(job) => job.run(on_progress).await,
        }
    }

    /// Adds the results to the project at `path`, or starts a new one.
    pub fn save(self, path: &Path, results: Results) -> Result<AssessmentProject, ScanError> {
        let (labels, add) = match self {
            Self::Website(scan) => scan.into_labels(),
            Self::Domain(job) => (job.labels, job.add_to_project),
            Self::Network(job) => (job.labels, job.add_to_project),
            Self::Recheck(_) => {
                // Read again, so edits made during the check are kept.
                let mut project = AssessmentProject::load(path)?;
                for (scan, findings) in results.scans {
                    project.record_recheck(scan, findings);
                }
                project.save(path)?;
                return Ok(project);
            }
        };
        let mut saved = None;
        for (scan, findings) in results.scans {
            saved = Some(record(path, labels.clone(), add, scan, findings)?);
        }
        saved.ok_or(ScanError::NothingToRecheck)
    }
}

impl Results {
    fn one(scan: (AssetScan, Vec<Finding>)) -> Self {
        Self {
            scans: vec![scan],
            warnings: Vec::new(),
        }
    }
}

/// Other sites that the pages load scripts or styles from, whose registered
/// domain doesn't exist in DNS. Only DNS is asked, and only about those
/// domains' name servers, never the sites themselves.
///
/// Returns the hosts whose domain doesn't exist, and every host that DNS gave
/// a clear answer about, so that a recheck can tell a fixed one.
pub async fn unregistered_hosts(
    hosts: Vec<String>,
    resolver: &impl Resolve,
) -> (Vec<String>, Vec<String>) {
    use caliper_core::{DnsAnswer, RecordKind};
    // `None` when DNS didn't answer.
    let mut asked: Vec<(String, Option<bool>)> = Vec::new();
    let mut unregistered = Vec::new();
    let mut checked = Vec::new();
    for host in hosts {
        let domain = caliper_recon::registered(&host).to_owned();
        let gone = match asked.iter().find(|(known, _)| *known == domain) {
            Some((_, gone)) => *gone,
            None => {
                if asked.len() >= 30 {
                    break;
                }
                let gone = match resolver.lookup(&domain, RecordKind::Ns).await {
                    DnsAnswer::NoSuchName => Some(true),
                    DnsAnswer::Records(_) | DnsAnswer::NoRecords => Some(false),
                    DnsAnswer::Failed => None,
                };
                asked.push((domain, gone));
                gone
            }
        };
        if let Some(gone) = gone {
            checked.push(host.clone());
            if gone {
                unregistered.push(host);
            }
        }
    }
    (unregistered, checked)
}

/// The other sites that pages load scripts or styles from.
fn third_party_hosts(target: &ScanTarget, snapshot: &caliper_core::ScanSnapshot) -> Vec<String> {
    use caliper_core::ResourceKind;
    let mut hosts: Vec<String> = Vec::new();
    for page in &snapshot.pages {
        for resource in &page.subresources {
            if !matches!(
                resource.kind,
                ResourceKind::Script | ResourceKind::Stylesheet
            ) || target.in_scope(&resource.url)
            {
                continue;
            }
            let Some(host) = resource.url.host_str() else {
                continue;
            };
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if host.parse::<std::net::IpAddr>().is_err()
                && host.contains('.')
                && !hosts.contains(&host)
            {
                hosts.push(host);
            }
        }
    }
    hosts
}

/// Runs the website checks on another thread, as a large site takes a while.
/// After an authenticated scan, the session is then removed from everything
/// that will be saved or shown.
async fn audit(
    target: ScanTarget,
    snapshot: caliper_core::ScanSnapshot,
    credentials: Option<&caliper_crawler::Credentials>,
) -> Result<(AssetScan, Vec<Finding>), ScanError> {
    let audit = tokio::task::spawn_blocking(move || {
        let findings = caliper_auditor::run_all(&target, &snapshot);
        (AssetScan::Website(target, snapshot), findings)
    });
    let (mut scan, mut findings) = match audit.await {
        Ok(results) => results,
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    };
    if let Some(credentials) = credentials {
        crate::redact::scrub_results(&mut scan, &mut findings, credentials)
            .map_err(|_| ScanError::Redaction)?;
    }
    Ok((scan, findings))
}

/// Says which sources a domain check asks, and what it visits, as the plan
/// promises.
fn recon_step(job: &ReconJob) -> String {
    let mut asked = vec!["public DNS servers"];
    if job.subdomains {
        asked.push("public lists of certificates");
    }
    let mut step = format!(
        "Asking {}, and reading the domain's MTA-STS policy",
        asked.join(" and ")
    );
    if job.include_subdomains {
        step.push_str(", then visiting its subdomains");
    } else if job.check_takeovers {
        step.push_str(", then visiting subdomains that point to hosting services");
    }
    if job.lookalikes {
        step.push_str(", and asking DNS about lookalike domains");
    }
    step
}

impl ReconJob {
    async fn run_with(
        &self,
        resolver: &impl Resolve,
    ) -> Result<(AssetScan, Vec<Finding>), ScanError> {
        let certificates = match self.subdomains && self.known_subdomains.is_none() {
            true => Some(CertificateLog::new().map_err(caliper_recon::ReconError::Http)?),
            false => None,
        };
        let web = WebClient::new().map_err(caliper_recon::ReconError::Http)?;
        let reach = Reach {
            certificates: certificates.as_ref(),
            known_subdomains: self.known_subdomains.as_deref(),
            web: Some(&web),
            check_takeovers: self.check_takeovers,
            include_subdomains: self.include_subdomains,
            lookalikes: self.lookalikes,
        };
        let (scan, findings) = recon_with(&self.domain, &self.selectors, resolver, reach).await?;
        let scan = AssetScan::Domain {
            name: self.domain.clone(),
            authorization: self.authorization.clone(),
            selectors: self.selectors.clone(),
            scan,
        };
        Ok((scan, findings))
    }
}

impl RecheckJob {
    async fn run(&self, on_progress: OnProgress<'_>) -> Result<Results, ScanError> {
        let mut results = Results {
            scans: Vec::new(),
            warnings: Vec::new(),
        };
        for place in &self.places {
            on_progress(JobProgress::Step(place.name()));
            match place.look(on_progress, self.credentials.as_ref()).await {
                Ok(scan) => results.scans.push(scan),
                // The other assets can still be checked.
                Err(error) => results.warnings.push(format!("{}: {error}", place.name())),
            }
        }
        if results.scans.is_empty() {
            return Err(ScanError::RecheckFailed(results.warnings.join("; ")));
        }
        Ok(results)
    }
}

impl Place {
    async fn look(
        &self,
        on_progress: OnProgress<'_>,
        credentials: Option<&caliper_crawler::Credentials>,
    ) -> Result<(AssetScan, Vec<Finding>), ScanError> {
        match self {
            Self::Website(website, urls) => {
                let mut watch = |event| on_progress(crate::redact::progress(event, credentials));
                let options = CrawlOptions {
                    credentials: credentials.cloned(),
                    ..CrawlOptions::default()
                };
                let urls = urls.iter().cloned();
                let earlier = website.scan.as_ref();
                let mut scan =
                    revisit(&website.target, &options, urls, earlier, &mut watch).await?;
                if scan.pages.is_empty() {
                    return Err(ScanError::Unreachable);
                }
                // Ask DNS again about script domains that were gone, so
                // the finding is confirmed or shown fixed.
                if earlier.is_some_and(|scan| !scan.discovered.unregistered_hosts.is_empty()) {
                    let hosts = third_party_hosts(&website.target, &scan);
                    if !hosts.is_empty()
                        && let Ok(resolver) = SystemResolver::new()
                    {
                        let (gone, checked) = unregistered_hosts(hosts, &resolver).await;
                        scan.discovered.unregistered_hosts = gone;
                        scan.discovered.dns_checked_hosts = checked;
                    }
                }
                audit(website.target.clone(), scan, credentials).await
            }
            Self::Domain(job) => job.run_with(&SystemResolver::new()?).await,
            Self::Network(range, ports, authorization) => {
                let mut watch = |event| on_progress(JobProgress::Network(event));
                let ports = ports.iter().copied();
                let scan = caliper_network::recheck(*range, ports, &mut watch).await;
                if scan.devices.is_empty() {
                    return Err(ScanError::NoDevices);
                }
                let mut findings = caliper_network::check(*range, &scan);
                findings.extend(caliper_auditor::stack::network_findings(&scan));
                let scan = AssetScan::Network {
                    range: *range,
                    authorization: authorization.clone(),
                    scan,
                };
                Ok((scan, findings))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn asks_dns_only_about_the_domains_of_other_sites_scripts() {
        use caliper_core::{DnsAnswer, RecordKind};
        struct Fake(std::sync::Mutex<Vec<String>>);
        impl Resolve for Fake {
            async fn lookup(&self, name: &str, kind: RecordKind) -> DnsAnswer {
                assert_eq!(kind, RecordKind::Ns);
                self.0.lock().unwrap().push(name.to_owned());
                if name == "old-widget.example" {
                    DnsAnswer::NoSuchName
                } else if name == "flaky.example" {
                    DnsAnswer::Failed
                } else {
                    DnsAnswer::Records(vec!["ns1.host.example.".into()])
                }
            }
        }
        let fake = Fake(Default::default());
        let hosts = vec![
            "cdn.old-widget.example".to_owned(),
            "static.old-widget.example".to_owned(),
            "cdn.jsdelivr.net".to_owned(),
            "cdn.flaky.example".to_owned(),
        ];
        let (gone, checked) = unregistered_hosts(hosts, &fake).await;
        assert_eq!(
            gone,
            ["cdn.old-widget.example", "static.old-widget.example"]
        );
        assert_eq!(
            checked,
            [
                "cdn.old-widget.example",
                "static.old-widget.example",
                "cdn.jsdelivr.net"
            ],
            "no answer is no proof either way"
        );
        assert_eq!(
            *fake.0.lock().unwrap(),
            ["old-widget.example", "jsdelivr.net", "flaky.example"]
        );
    }

    #[test]
    fn the_progress_names_only_the_sources_asked() {
        let job = |subdomains, include_subdomains, lookalikes| {
            let request = ReconRequest {
                domain: "example.com".into(),
                subdomains,
                include_subdomains,
                lookalikes,
                authorized_by: "Test".into(),
                ..ReconRequest::default()
            };
            recon_step(&request.prepare().unwrap())
        };
        assert!(!job(false, false, false).contains("certificates"));
        assert!(job(true, false, false).contains("certificates"));
        assert!(!job(true, false, false).contains("visiting"));
        assert!(job(true, true, false).contains("visiting its subdomains"));
        assert!(job(false, false, true).contains("lookalike"));
    }

    /// Serves a site whose missing header can be fixed during the test.
    async fn site() -> (String, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        use axum::response::Html;
        use axum::routing::get;
        use std::sync::atomic::{AtomicBool, Ordering};
        let fixed = std::sync::Arc::new(AtomicBool::new(false));
        let flag = fixed.clone();
        let page = move |body: &'static str| {
            let flag = flag.clone();
            get(move || {
                let value = if flag.load(Ordering::Relaxed) {
                    "nosniff"
                } else {
                    "none"
                };
                async move { ([("x-content-type-options", value)], Html(body)) }
            })
        };
        let site = axum::Router::new()
            .route("/", page("<a href='/a'>a</a>"))
            .route("/a", page("<p>a</p>"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, site).await.unwrap() });
        (format!("http://{address}/"), fixed)
    }

    fn website(url: &str) -> Job {
        let request = crate::scan::ScanRequest {
            url: url.to_owned(),
            authorized_by: "Test Auditor".to_owned(),
            delay_ms: 1,
            ..crate::scan::ScanRequest::default()
        };
        Job::Website(Box::new(request.prepare().unwrap()))
    }

    #[tokio::test]
    async fn a_scan_is_saved_and_a_recheck_confirms_the_fix() {
        let folder = tempfile::tempdir().unwrap();
        let (url, fixed) = site().await;
        let job = website(&url);
        let path = folder.path().join(job.default_file().unwrap());
        job.check_file(&path).unwrap();
        let results = job.run(&mut |_| {}).await.unwrap();
        let project = job.save(&path, results).unwrap();
        let nosniff = |project: &AssessmentProject| {
            let found = project
                .findings
                .iter()
                .find(|f| f.id.starts_with("headers.xcto"));
            found.unwrap().presence
        };
        assert_eq!(nosniff(&project), Presence::Found);
        let pages = &project.websites[0].scan.as_ref().unwrap().pages;
        let documents = pages
            .iter()
            .filter(|page| page.kind == caliper_core::ResourceKind::Document);
        assert_eq!(documents.count(), 2);

        // Nothing is left to recheck once it is fixed and dismissed.
        fixed.store(true, std::sync::atomic::Ordering::Relaxed);
        let request = || RecheckRequest {
            authorized_by: "Second Person".to_owned(),
            auth_ref: None,
            credentials: None,
        };
        let job = Job::Recheck(request().prepare(&project).unwrap());
        let results = job.run(&mut |_| {}).await.unwrap();
        let project = job.save(&path, results).unwrap();
        assert_eq!(nosniff(&project), Presence::Gone);
        assert_eq!(
            project.websites[0].history.len(),
            1,
            "a recheck isn't a full scan"
        );
        let authorized = project.websites[0].target.authorization();
        assert_eq!(authorized.confirmed_by, "Second Person");

        let mut all_handled = project.clone();
        for finding in &mut all_handled.findings {
            finding.status = Status::Dismissed;
        }
        assert!(matches!(
            request().prepare(&all_handled),
            Err(ScanError::NothingToRecheck)
        ));
        let blank = RecheckRequest {
            authorized_by: " ".to_owned(),
            auth_ref: None,
            credentials: None,
        };
        assert!(blank.prepare(&project).is_err());
    }

    /// Two slow sites that count how many of their home pages are being
    /// answered at once.
    async fn slow_sites() -> (
        String,
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use axum::response::Html;
        use axum::routing::get;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let open = std::sync::Arc::new(AtomicUsize::new(0));
        let most = std::sync::Arc::new(AtomicUsize::new(0));
        let mut urls = Vec::new();
        for _ in 0..2 {
            let (open, most) = (open.clone(), most.clone());
            let home = get(move || {
                let (open, most) = (open.clone(), most.clone());
                async move {
                    let now = open.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    open.fetch_sub(1, Ordering::SeqCst);
                    Html("<p>home</p>")
                }
            });
            let site = axum::Router::new().route("/", home);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, site).await.unwrap() });
            urls.push(format!("http://{address}/"));
        }
        (urls.remove(0), urls.remove(0), most)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_audits_two_parts_run_side_by_side_and_save_in_order() {
        let (first_url, second_url, most) = slow_sites().await;
        let job = |url: &str, add| {
            let request = crate::scan::ScanRequest {
                url: url.to_owned(),
                authorized_by: "Test Auditor".to_owned(),
                delay_ms: 1,
                probe_files: false,
                fetch_scripts: false,
                api_checks: false,
                wordpress_lookup: false,
                add_to_project: add,
                ..crate::scan::ScanRequest::default()
            };
            Job::Website(Box::new(request.prepare().unwrap()))
        };
        let (first, second) = (job(&first_url, false), job(&second_url, true));
        let mut events = 0usize;
        let (a, b) = Job::run_pair(&first, &second, &mut |_| events += 1).await;
        assert_eq!(
            most.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "both home pages were being answered at once"
        );
        assert!(events > 0, "progress from both reaches the one callback");

        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("audit.caliper.json");
        first.save(&path, a.unwrap()).unwrap();
        let project = second.save(&path, b.unwrap()).unwrap();
        let sites: Vec<String> = project
            .websites
            .iter()
            .map(|site| site.target.base_url().to_string())
            .collect();
        assert_eq!(sites, [first_url, second_url], "saved in the order given");
    }

    /// A single-page app that answers every address with its page, except
    /// one real file; and a site whose "not found" page is a debug page.
    #[tokio::test]
    async fn copies_of_the_not_found_page_are_dropped_without_hiding_real_problems() {
        use axum::http::StatusCode;
        use axum::response::{Html, IntoResponse};
        use axum::routing::get;
        const SHELL: &str = "<!doctype html><html><head><title>Shop</title></head>\
            <body><div id=\"root\"></div><script src=\"/app.js\"></script></body></html>";
        let spa = axum::Router::new()
            .route(
                "/.env",
                get(|| async { "APP_ENV=production\nDB_PASSWORD=correct-horse\n" }),
            )
            .fallback(get(|| async { Html(SHELL) }));
        const DEBUG: &str = "<html><body><h1>Whoops, looks like something went wrong.</h1>\
            <pre>Illuminate\\Database\\QueryException in /var/www/app/Http/Kernel.php</pre>\
            <p>Stack trace: #0 /var/www/vendor/laravel/framework</p></body></html>";
        let debug = axum::Router::new()
            .route("/", get(|| async { Html("<p>home</p>") }))
            .fallback(get(|| async {
                (StatusCode::NOT_FOUND, Html(DEBUG)).into_response()
            }));
        let mut urls = Vec::new();
        for site in [spa, debug] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, site).await.unwrap() });
            urls.push(format!("http://{address}/"));
        }
        let scan = async |url: &str| {
            let request = crate::scan::ScanRequest {
                url: url.to_owned(),
                authorized_by: "Test Auditor".to_owned(),
                delay_ms: 1,
                fetch_scripts: false,
                wordpress_lookup: false,
                ..crate::scan::ScanRequest::default()
            };
            let job = Job::Website(Box::new(request.prepare().unwrap()));
            let mut results = job.run(&mut |_| {}).await.unwrap();
            let (scan, findings) = results.scans.remove(0);
            let AssetScan::Website(_, snapshot) = scan else {
                panic!("a website scan");
            };
            let kinds: Vec<String> = findings.iter().map(|f| f.kind().to_owned()).collect();
            (snapshot, kinds)
        };

        let (snapshot, kinds) = scan(&urls[0]).await;
        let exposure: Vec<_> = kinds
            .iter()
            .filter(|k| k.starts_with("exposure."))
            .collect();
        assert_eq!(exposure, ["exposure.files#env"], "{kinds:?}");
        let copies = snapshot
            .pages
            .iter()
            .filter(|page| page.kind == caliper_core::ResourceKind::Other)
            .filter(|page| page.status == 200 && page.body.is_empty())
            .count();
        assert!(copies >= 40, "only {copies} copies were dropped");
        let missing = snapshot
            .pages
            .iter()
            .find(|page| page.url.path() == "/caliper-missing-page-check")
            .unwrap();
        assert!(!missing.body.is_empty());

        let (snapshot, kinds) = scan(&urls[1]).await;
        assert!(
            kinds
                .iter()
                .any(|kind| kind == "exposure.debug-errors#laravel"),
            "{kinds:?}"
        );
        assert!(
            snapshot
                .pages
                .iter()
                .filter(|page| page.status == 404)
                .all(|page| !page.body.is_empty()),
            "a debug page is never treated as a copy"
        );
    }

    /// A WordPress site that left its settings file public, and that answers
    /// every other address with its home page.
    #[tokio::test]
    async fn finds_exposed_files_and_wordpress_plugins_without_false_alarms() {
        use axum::response::Html;
        use axum::routing::get;
        const HOME: &str = r#"<html><head><meta name="generator" content="WordPress 6.1.1">
            <script src="/wp-content/plugins/contact-form-7/index.js?ver=5.3.1"></script></head>
            <body><a href="/about">About</a></body></html>"#;
        let site = axum::Router::new()
            .route("/", get(|| async { Html(HOME) }))
            .route(
                "/.env",
                get(|| async { "APP_ENV=production\nDB_PASSWORD=correct-horse\n" }),
            )
            .route(
                "/wp-content/plugins/contact-form-7/readme.txt",
                get(|| async { "=== Contact Form 7 ===\nStable tag: 5.3.1\n" }),
            )
            .fallback(get(|| async { Html(HOME) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, site).await.unwrap() });

        let request = crate::scan::ScanRequest {
            url: format!("http://{address}/"),
            authorized_by: "Test Auditor".to_owned(),
            delay_ms: 1,
            wordpress_lookup: false,
            ..crate::scan::ScanRequest::default()
        };
        let job = Job::Website(Box::new(request.prepare().unwrap()));
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("site.caliper.json");
        let results = job.run(&mut |_| {}).await.unwrap();
        let project = job.save(&path, results).unwrap();

        let kinds: Vec<&str> = project.findings.iter().map(Finding::kind).collect();
        assert!(kinds.contains(&"exposure.files#env"), "{kinds:?}");
        let exposure: Vec<_> = kinds
            .iter()
            .filter(|kind| kind.starts_with("exposure."))
            .collect();
        assert_eq!(
            exposure.len(),
            1,
            "the home page served at other addresses isn't a file: {kinds:?}"
        );
        let env = project
            .findings
            .iter()
            .find(|finding| finding.kind() == "exposure.files#env")
            .unwrap();
        assert!(!env.evidence[0].detail.contains("correct-horse"));
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(
            !saved.contains("correct-horse"),
            "file contents are never saved"
        );

        let software = &project.websites[0].scan.as_ref().unwrap().software;
        let plugin = software
            .iter()
            .find(|item| item.slug == "contact-form-7")
            .unwrap();
        assert_eq!(plugin.version.as_deref(), Some("5.3.1"));
        assert_eq!(plugin.how, "its readme.txt");
        let wordpress = software
            .iter()
            .find(|item| item.slug == "wordpress")
            .unwrap();
        assert_eq!(wordpress.version.as_deref(), Some("6.1.1"));
    }

    #[tokio::test]
    async fn a_scan_never_lands_in_another_clients_project() {
        let folder = tempfile::tempdir().unwrap();
        let (first, _) = site().await;
        let (second, _) = site().await;
        let path = folder.path().join("client.caliper.json");
        let job = website(&first);
        let results = job.run(&mut |_| {}).await.unwrap();
        job.save(&path, results).unwrap();

        assert!(matches!(
            website(&second).check_file(&path),
            Err(ScanError::DifferentAsset { .. })
        ));
        let network = NetworkRequest {
            range: "192.168.1.0/24".to_owned(),
            authorized_by: "Test Auditor".to_owned(),
            ..NetworkRequest::default()
        };
        let network = Job::Network(network.prepare().unwrap());
        assert!(network.check_file(&path).is_err());
        assert_eq!(
            network.default_file(),
            None,
            "addresses repeat between offices"
        );
    }

    /// A site with an old Apache, an open GraphQL schema, a public API
    /// description and its settings file left public.
    #[tokio::test]
    async fn finds_api_exposure_old_software_and_the_chain_they_make() {
        use axum::response::{Html, IntoResponse};
        use axum::routing::get;
        const HOME: &str = r#"<html><body><script src="/app.js"></script><a href="/about">About</a></body></html>"#;
        let apache = |body: &'static str, kind: &'static str| {
            get(move || async move {
                (
                    [("server", "Apache/2.4.49 (Unix)"), ("content-type", kind)],
                    body,
                )
                    .into_response()
            })
        };
        let site = axum::Router::new()
            .route("/", apache(HOME, "text/html"))
            .route("/about", apache("<p>About</p>", "text/html"))
            .route(
                "/app.js",
                apache(r#"fetch("/api/orders");const g="/graphql";"#, "text/javascript"),
            )
            .route(
                "/graphql",
                apache(
                    r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query"},{"name":"Order"}]}}}"#,
                    "application/json",
                ),
            )
            .route(
                "/v3/api-docs",
                apache(
                    r#"{"openapi":"3.0.1","paths":{"/api/orders":{},"/api/users":{}}}"#,
                    "application/json",
                ),
            )
            .route(
                "/.env",
                apache("APP_KEY=base64:abc\nDB_PASSWORD=correct-horse\n", "text/plain"),
            )
            .fallback(get(|| async { Html(HOME) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, site).await.unwrap() });

        let request = crate::scan::ScanRequest {
            url: format!("http://{address}/"),
            authorized_by: "Test Auditor".to_owned(),
            delay_ms: 1,
            wordpress_lookup: false,
            ..crate::scan::ScanRequest::default()
        };
        let job = Job::Website(Box::new(request.prepare().unwrap()));
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("site.caliper.json");
        let results = job.run(&mut |_| {}).await.unwrap();
        let project = job.save(&path, results).unwrap();

        let kinds: Vec<&str> = project.findings.iter().map(Finding::kind).collect();
        for expected in [
            "stack.vulnerable#apache",
            "api.graphql-introspection",
            "api.openapi-exposed",
            "exposure.files#env",
        ] {
            assert!(kinds.contains(&expected), "{expected} in {kinds:?}");
        }
        let apache = project
            .findings
            .iter()
            .find(|finding| finding.kind() == "stack.vulnerable#apache")
            .unwrap();
        assert!(apache.cves().contains(&"CVE-2021-41773".to_owned()));
        assert!(
            project.findings.iter().all(|f| f.remediation.is_empty()),
            "diagnosis only"
        );

        let chains = project.chains();
        assert!(
            chains
                .iter()
                .any(|chain| chain.key == "credential-exposure"),
            "{chains:?}"
        );
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("\"attack_chains\""));
        assert!(
            !saved.contains("correct-horse"),
            "file contents are never saved"
        );
        let scan = project.websites[0].scan.as_ref().unwrap();
        assert!(
            scan.discovered
                .routes
                .iter()
                .any(|route| route == "/api/orders")
        );
        assert_eq!(scan.discovered.graphql.len(), 1);
    }

    #[tokio::test]
    async fn an_echoed_session_is_never_saved_shown_or_reported() {
        use axum::http::HeaderMap;
        use axum::response::IntoResponse;
        use axum::routing::get;
        const TOKEN: &str = "tok_engine_SECRET_999";
        const COOKIE: &str = "cookie-engine-777";
        let signed_in = |headers: &HeaderMap| {
            headers
                .get("authorization")
                .is_some_and(|value| value.as_bytes() == format!("Bearer {TOKEN}").as_bytes())
        };
        let home = get(move |headers: HeaderMap| async move {
            if !signed_in(&headers) {
                return ([("location", "/login")], axum::http::StatusCode::FOUND).into_response();
            }
            (
                [
                    ("content-type", "text/html"),
                    ("x-echo", "Bearer tok_engine_SECRET_999"),
                    ("set-cookie", "sid=cookie-engine-777; Path=/"),
                ],
                format!(
                    "<title>Hello {TOKEN}</title><a href='/hop'>h</a>\
                     <script>window.__INITIAL_STATE__={{\"session\":\"{TOKEN}\",\"c\":\"{COOKIE}\"}}</script>"
                ),
            )
                .into_response()
        });
        let hop = get(|| async {
            (
                [("location", "/?session=tok_engine_SECRET_999")],
                axum::http::StatusCode::FOUND,
            )
        });
        let site = axum::Router::new().route("/", home).route("/hop", hop);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, site).await.unwrap() });

        let credentials = caliper_crawler::Credentials::new(
            Some(&format!("Authorization: Bearer {TOKEN}")),
            Some(&format!("sid={COOKIE}")),
        )
        .unwrap();
        let request = crate::scan::ScanRequest {
            url: format!("http://{address}/"),
            authorized_by: "Test Auditor".to_owned(),
            delay_ms: 1,
            wordpress_lookup: false,
            credentials: credentials.clone(),
            ..crate::scan::ScanRequest::default()
        };
        let shown = format!("{request:?}");
        let job = Job::Website(Box::new(request.prepare().unwrap()));
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("site.caliper.json");
        let mut events = Vec::new();
        let results = job
            .run(&mut |event| events.push(format!("{event:?}")))
            .await
            .unwrap();
        let shown = format!("{shown} {job:?} {results:?} {}", events.join(" "));
        let project = job.save(&path, results).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        let report = caliper_reporter::render_html(
            &project,
            chrono::Utc::now(),
            caliper_reporter::Style::Technical,
        );
        let sarif = caliper_reporter::render_sarif(&project);
        for (place, text) in [
            ("the project file", &saved),
            ("debug output and progress", &shown),
            ("the report", &report),
            ("SARIF", &sarif),
        ] {
            assert!(
                !text.contains("SECRET_999") && !text.contains("engine-777"),
                "the session leaked into {place}"
            );
        }
        let scan = project.websites[0].scan.as_ref().unwrap();
        assert!(scan.authenticated);
        assert_eq!(scan.pages[0].status, 200, "the scan was signed in");
        assert!(
            saved.contains("REDACTED-CREDENTIAL"),
            "echoes were replaced"
        );
        assert!(report.contains("Signed in"));

        // Logged out, the site redirects to the login form: nothing the
        // signed-in scan saw can be marked fixed by that.
        let open = project.findings.len();
        assert!(open > 0);
        let recheck = RecheckRequest {
            authorized_by: "Test Auditor".to_owned(),
            ..RecheckRequest::default()
        };
        let job = Job::Recheck(recheck.prepare(&project).unwrap());
        let results = job.run(&mut |_| {}).await.unwrap();
        let project = job.save(&path, results).unwrap();
        assert!(
            project
                .findings
                .iter()
                .all(|f| f.presence != Presence::Gone),
            "{:?}",
            project
                .findings
                .iter()
                .map(|f| (&f.id, f.presence))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn credentials_for_a_plain_http_site_are_refused() {
        let request = crate::scan::ScanRequest {
            url: "http://shop.example.com/".to_owned(),
            authorized_by: "Test Auditor".to_owned(),
            credentials: caliper_crawler::Credentials::new(Some("X-Api-Key: abcdef123"), None)
                .unwrap(),
            ..crate::scan::ScanRequest::default()
        };
        assert!(matches!(request.prepare(), Err(ScanError::Credentials(_))));
    }
}
