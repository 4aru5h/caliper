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
                    let urls: BTreeSet<_> = seen
                        .into_iter()
                        .filter_map(Location::web)
                        .cloned()
                        .collect();
                    let website = Website {
                        target: website.target.reauthorized(authorization.clone()),
                        ..website.clone()
                    };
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
                        check_takeovers: open("dns.takeover"),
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
        Ok(RecheckJob { places })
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

    async fn look(&self, on_progress: OnProgress<'_>) -> Result<Results, ScanError> {
        match self {
            Self::Website(scan) => {
                let mut watch = |event| on_progress(JobProgress::Crawl(event));
                let snapshot = scan.crawl(&mut watch).await?;
                on_progress(JobProgress::Step("Checking what was found".to_owned()));
                let target = scan.target().clone();
                Ok(Results::one(audit(target, snapshot).await))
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

/// Runs the website checks on another thread, as a large site takes a while.
async fn audit(
    target: ScanTarget,
    snapshot: caliper_core::ScanSnapshot,
) -> (AssetScan, Vec<Finding>) {
    let audit = tokio::task::spawn_blocking(move || {
        let findings = caliper_auditor::run_all(&target, &snapshot);
        (AssetScan::Website(target, snapshot), findings)
    });
    match audit.await {
        Ok(results) => results,
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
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
            match place.look(on_progress).await {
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
    ) -> Result<(AssetScan, Vec<Finding>), ScanError> {
        match self {
            Self::Website(website, urls) => {
                let mut watch = |event| on_progress(JobProgress::Crawl(event));
                let options = CrawlOptions::default();
                let urls = urls.iter().cloned();
                let earlier = website.scan.as_ref();
                let scan = revisit(&website.target, &options, urls, earlier, &mut watch).await?;
                if scan.pages.is_empty() {
                    return Err(ScanError::Unreachable);
                }
                Ok(audit(website.target.clone(), scan).await)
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
        };
        assert!(blank.prepare(&project).is_err());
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
}
