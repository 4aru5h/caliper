use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::chains::{self, AttackChain};
use crate::{
    Authorization, Domain, DomainName, Finding, Location, Month, MonthlyNotes, Network,
    NetworkRange, NetworkSnapshot, Presence, ReconSnapshot, ScanSnapshot, ScanTarget,
};

/// The project file format written by this build.
///
/// Increase it when a change stops older files from loading, and convert
/// those files in [`AssessmentProject::from_json`].
///
/// - Format 1 held a single website, and didn't record when findings changed.
/// - Format 2 held only websites. A build that writes it would drop what
///   format 3 added.
/// - Format 3 had no attack chains, CISA KEV tags, cloud answers, or A and
///   CNAME records. A build that reads it would fail on the new record kinds.
pub const SCHEMA_VERSION: u32 = 4;

#[derive(Debug, Error)]
pub enum ProjectError {
    #[error("could not access {path}")]
    Io { path: PathBuf, source: io::Error },
    #[error("not a valid Caliper project")]
    Json(#[from] serde_json::Error),
    #[error(
        "this project uses format {found}, but this version of Caliper supports only formats up to {SCHEMA_VERSION}"
    )]
    UnsupportedVersion { found: u32 },
}

/// What the client report says about its author.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReportSettings {
    /// The person or company presenting the report.
    pub prepared_by: String,
    pub contact: String,
    /// Replaces the generated executive summary unless blank.
    pub summary: String,
    /// A PNG or JPEG as a `data:` URL.
    pub logo: Option<String>,
}

/// A website that belongs to the client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Website {
    pub target: ScanTarget,
    /// The latest scan, if there has been one.
    pub scan: Option<ScanSnapshot>,
    /// When each scan that retrieved something finished, oldest first.
    pub history: Vec<DateTime<Utc>>,
}

/// What a scan looked at, and what it saw there.
#[derive(Debug, Clone)]
// Built once per scan and moved a few times, so its size doesn't matter.
#[allow(clippy::large_enum_variant)]
pub enum AssetScan {
    Website(ScanTarget, ScanSnapshot),
    Domain {
        name: DomainName,
        authorization: Authorization,
        selectors: Vec<String>,
        scan: ReconSnapshot,
    },
    Network {
        range: NetworkRange,
        authorization: Authorization,
        scan: NetworkSnapshot,
    },
}

impl AssetScan {
    /// The asset as named in [`Finding::asset`].
    pub fn asset(&self) -> String {
        match self {
            Self::Website(target, _) => target.origin(),
            Self::Domain { name, .. } => name.asset(),
            Self::Network { range, .. } => range.asset(),
        }
    }

    pub fn finished_at(&self) -> DateTime<Utc> {
        match self {
            Self::Website(_, scan) => scan.finished_at,
            Self::Domain { scan, .. } => scan.finished_at,
            Self::Network { scan, .. } => scan.finished_at,
        }
    }

    /// Whether the scan saw anything. If not, a lack of findings means
    /// nothing.
    pub fn is_usable(&self) -> bool {
        match self {
            Self::Website(_, scan) => scan.retrieved_content(),
            Self::Domain { scan, .. } => scan.answered_anything(),
            Self::Network { scan, .. } => !scan.devices.is_empty(),
        }
    }

    /// Whether the absence of `finding` from this scan means that it is fixed.
    fn rechecked(&self, finding: &Finding, project: &AssessmentProject) -> bool {
        match self {
            Self::Website(target, scan) => {
                let earlier = project.website(&target.origin());
                scan.rechecked(finding, earlier.and_then(|site| site.scan.as_ref()))
            }
            Self::Domain { scan, .. } => scan.rechecked(finding),
            Self::Network { scan, .. } => scan.rechecked(finding),
        }
    }

    fn answered(&self, location: &Location) -> bool {
        match self {
            Self::Website(_, scan) => location.web().is_some_and(|url| scan.answered(url)),
            Self::Domain { scan, .. } => scan.answered(location),
            Self::Network { scan, .. } => scan.answered(location),
        }
    }
}

/// A website, domain or network, as reports and lists need it.
#[derive(Debug, Clone, Copy)]
pub enum Asset<'a> {
    Website(&'a Website),
    Domain(&'a Domain),
    Network(&'a Network),
}

impl<'a> Asset<'a> {
    /// The asset as named in [`Finding::asset`].
    pub fn id(self) -> String {
        match self {
            Self::Website(site) => site.target.origin(),
            Self::Domain(domain) => domain.name.asset(),
            Self::Network(network) => network.range.asset(),
        }
    }

    /// What people call the asset, such as `https://example.com`,
    /// `example.com` or `192.168.1.0/24`.
    pub fn name(self) -> String {
        match self {
            Self::Website(site) => site.target.origin(),
            Self::Domain(domain) => domain.name.to_string(),
            Self::Network(network) => network.range.to_string(),
        }
    }

    /// When each scan that saw something finished, oldest first.
    pub fn history(self) -> &'a [DateTime<Utc>] {
        match self {
            Self::Website(site) => &site.history,
            Self::Domain(domain) => &domain.history,
            Self::Network(network) => &network.history,
        }
    }

    pub fn authorization(self) -> &'a Authorization {
        match self {
            Self::Website(site) => site.target.authorization(),
            Self::Domain(domain) => &domain.authorization,
            Self::Network(network) => &network.authorization,
        }
    }

    /// When the latest scan finished, whether or not it saw anything.
    pub fn last_scan(self) -> Option<DateTime<Utc>> {
        match self {
            Self::Website(site) => site.scan.as_ref().map(|scan| scan.finished_at),
            Self::Domain(domain) => domain.scan.as_ref().map(|scan| scan.finished_at),
            Self::Network(network) => network.scan.as_ref().map(|scan| scan.finished_at),
        }
    }

    /// Whether the latest scan saw anything.
    pub fn is_examined(self) -> bool {
        self.last_scan().is_some() && self.last_scan() == self.history().last().copied()
    }

    /// The scan before the latest one, not counting any that saw nothing.
    pub fn previous_scan(self) -> Option<DateTime<Utc>> {
        self.history().iter().rev().nth(1).copied()
    }

    /// What the latest scan left out.
    pub fn coverage_warnings(self) -> &'a [String] {
        let warnings = match self {
            Self::Website(site) => site.scan.as_ref().map(|scan| &scan.coverage_warnings),
            Self::Domain(domain) => domain.scan.as_ref().map(|scan| &scan.coverage_warnings),
            Self::Network(network) => network.scan.as_ref().map(|scan| &scan.coverage_warnings),
        };
        warnings.map_or(&[], Vec::as_slice)
    }
}

/// How a finding differs from an earlier scan of its asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// It wasn't there before, or it had gone and is back.
    New,
    Unchanged,
    Fixed,
    /// See [`Presence::NotChecked`].
    NotChecked,
}

/// One client engagement, saved as a single JSON file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssessmentProject {
    schema_version: u32,
    pub name: String,
    pub client: String,
    pub created_at: DateTime<Utc>,
    /// Never two with the same origin.
    pub websites: Vec<Website>,
    #[serde(default)]
    pub domains: Vec<Domain>,
    #[serde(default)]
    pub networks: Vec<Network>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub report: ReportSettings,
    /// Notes for the monthly owner report.
    #[serde(default)]
    pub months: BTreeMap<Month, MonthlyNotes>,
    /// The attack chains that the findings made when the file was saved.
    /// Use [`chains`](Self::chains) for the current ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_chains: Vec<AttackChain>,
}

impl AssessmentProject {
    /// A project about one website, not scanned yet.
    pub fn new(name: impl Into<String>, client: impl Into<String>, target: ScanTarget) -> Self {
        Self {
            websites: vec![Website {
                target,
                scan: None,
                history: Vec::new(),
            }],
            ..Self::empty(name, client)
        }
    }

    /// A project without any assets. Recording a scan adds them.
    pub fn empty(name: impl Into<String>, client: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            name: name.into(),
            client: client.into(),
            created_at: Utc::now(),
            websites: Vec::new(),
            domains: Vec::new(),
            networks: Vec::new(),
            findings: Vec::new(),
            report: ReportSettings::default(),
            months: BTreeMap::new(),
            attack_chains: Vec::new(),
        }
    }

    /// The website with this origin, such as `https://example.com`.
    pub fn website(&self, origin: &str) -> Option<&Website> {
        self.websites
            .iter()
            .find(|website| website.target.origin() == origin)
    }

    /// Every website, domain and network.
    pub fn assets(&self) -> impl Iterator<Item = Asset<'_>> {
        let websites = self.websites.iter().map(Asset::Website);
        let domains = self.domains.iter().map(Asset::Domain);
        let networks = self.networks.iter().map(Asset::Network);
        websites.chain(domains).chain(networks)
    }

    pub fn asset(&self, id: &str) -> Option<Asset<'_>> {
        self.assets().find(|asset| asset.id() == id)
    }

    /// Records a scan of a website. See [`record`](Self::record).
    pub fn record_scan(&mut self, target: ScanTarget, scan: ScanSnapshot, reported: Vec<Finding>) {
        self.record(AssetScan::Website(target, scan), reported);
    }

    /// Stores a scan of one asset and updates that asset's findings, keeping
    /// the auditor's work. An asset that is new to the project is added to it.
    ///
    /// - A finding seen before keeps its status, manual evidence and, if
    ///   edited, its text and score.
    /// - A finding that is no longer reported stays, with its [`Presence`]
    ///   updated.
    /// - Manual findings and those of other assets are untouched.
    ///
    /// A scan that saw nothing is stored but changes no findings, as it can't
    /// show that an issue is gone.
    pub fn record(&mut self, scan: AssetScan, reported: Vec<Finding>) {
        let at = scan.finished_at();
        let usable = scan.is_usable();
        if usable {
            let asset = scan.asset();
            let mut reported = merge(reported, &asset, at);
            for mut old in std::mem::take(&mut self.findings) {
                if old.asset.as_ref() != Some(&asset) {
                    self.findings.push(old);
                    continue;
                }
                match reported.iter().position(|new| new.id == old.id) {
                    Some(index) => refresh(&mut old, reported.remove(index)),
                    None if old.presence == Presence::Gone => {}
                    None if scan.rechecked(&old, self) => mark_gone(&mut old, at),
                    None => old.presence = Presence::NotChecked,
                }
                self.findings.push(old);
            }
            self.findings.extend(reported);
        }
        self.store(scan, usable.then_some(at));
        self.attack_chains = self.chains();
    }

    /// Updates the known findings of one asset from a scan that looked only
    /// at the places where they were seen.
    ///
    /// Findings that are new to the project are ignored, as such a scan can't
    /// tell how widespread they are. The latest full scan is kept, and
    /// comparisons between scans are still made with full scans.
    pub fn record_recheck(&mut self, scan: AssetScan, reported: Vec<Finding>) {
        let at = scan.finished_at();
        let asset = scan.asset();
        let mut reported = merge(reported, &asset, at);
        for mut old in std::mem::take(&mut self.findings) {
            if old.asset.as_ref() != Some(&asset) {
                self.findings.push(old);
                continue;
            }
            match reported.iter().position(|new| new.id == old.id) {
                Some(index) => {
                    let mut new = reported.remove(index);
                    // Places that didn't answer may still have the issue.
                    let unanswered = old.evidence.iter().filter(|item| {
                        !item.manual
                            && !scan.answered(&item.location)
                            && !new.evidence.contains(item)
                    });
                    let unanswered: Vec<_> = unanswered.cloned().collect();
                    new.evidence.extend(unanswered);
                    refresh(&mut old, new);
                }
                None if old.presence != Presence::Gone && scan.rechecked(&old, self) => {
                    mark_gone(&mut old, at);
                }
                None => {}
            }
            self.findings.push(old);
        }
        self.reauthorize(scan);
        self.attack_chains = self.chains();
    }

    fn store(&mut self, scan: AssetScan, usable_at: Option<DateTime<Utc>>) {
        match scan {
            AssetScan::Website(target, scan) => {
                let origin = target.origin();
                let index = self
                    .websites
                    .iter()
                    .position(|website| website.target.origin() == origin);
                let mut history = index
                    .map(|index| std::mem::take(&mut self.websites[index].history))
                    .unwrap_or_default();
                history.extend(usable_at);
                let website = Website {
                    target,
                    scan: Some(scan),
                    history,
                };
                put(&mut self.websites, index, website);
            }
            AssetScan::Domain {
                name,
                authorization,
                selectors,
                scan,
            } => {
                let index = self.domains.iter().position(|domain| domain.name == name);
                let mut history = index
                    .map(|index| std::mem::take(&mut self.domains[index].history))
                    .unwrap_or_default();
                history.extend(usable_at);
                let domain = Domain {
                    name,
                    authorization,
                    selectors,
                    scan: Some(scan),
                    history,
                };
                put(&mut self.domains, index, domain);
            }
            AssetScan::Network {
                range,
                authorization,
                scan,
            } => {
                let index = self
                    .networks
                    .iter()
                    .position(|network| network.range == range);
                let mut history = index
                    .map(|index| std::mem::take(&mut self.networks[index].history))
                    .unwrap_or_default();
                history.extend(usable_at);
                let network = Network {
                    range,
                    authorization,
                    scan: Some(scan),
                    history,
                };
                put(&mut self.networks, index, network);
            }
        }
    }

    /// Keeps the authorization of a scan whose results are not stored.
    fn reauthorize(&mut self, scan: AssetScan) {
        match scan {
            AssetScan::Website(target, _) => {
                let origin = target.origin();
                for website in &mut self.websites {
                    if website.target.origin() == origin {
                        let authorization = target.authorization().clone();
                        website.target = website.target.reauthorized(authorization);
                    }
                }
            }
            AssetScan::Domain {
                name,
                authorization,
                ..
            } => {
                for domain in self.domains.iter_mut().filter(|domain| domain.name == name) {
                    domain.authorization = authorization.clone();
                }
            }
            AssetScan::Network {
                range,
                authorization,
                ..
            } => {
                for network in self.networks.iter_mut().filter(|net| net.range == range) {
                    network.authorization = authorization.clone();
                }
            }
        }
    }

    /// How `finding` differs from the previous scan of its asset.
    ///
    /// `None` if there is nothing to compare: the finding was added by hand,
    /// its asset was scanned only once, or it was fixed before then.
    pub fn change(&self, finding: &Finding) -> Option<Change> {
        let previous = self.asset(finding.asset.as_deref()?)?.previous_scan()?;
        change_since(finding, previous)
    }

    /// How `finding` differs from what was known when `month` began.
    ///
    /// For an asset first scanned during the month, that first scan is the
    /// starting point, so its findings aren't called new.
    pub fn monthly_change(&self, finding: &Finding, month: Month) -> Option<Change> {
        let Some(asset) = finding.asset.as_deref().and_then(|id| self.asset(id)) else {
            // Added by hand, so there is no scan to compare with.
            return change_since(finding, month.start());
        };
        let history = asset.history();
        let before = history.iter().rfind(|scan| **scan < month.start());
        change_since(finding, *before.or(history.first())?)
    }

    /// Adds a blank manual finding for the auditor to fill in.
    pub fn add_manual_finding(&mut self, title: impl Into<String>) -> &mut Finding {
        let highest = self
            .findings
            .iter()
            .filter_map(|finding| finding.id.strip_prefix("manual-")?.parse::<u32>().ok())
            .max()
            .unwrap_or(0);
        self.findings
            .push_mut(Finding::manual(highest + 1, title.into()))
    }

    /// The attack chains that the open findings make now.
    pub fn chains(&self) -> Vec<AttackChain> {
        chains::correlate(&self.findings)
    }

    /// Writes the project, with its attack chains worked out again.
    pub fn to_json(&self) -> Result<String, ProjectError> {
        let chains = self.chains();
        if chains == self.attack_chains {
            return Ok(serde_json::to_string_pretty(self)?);
        }
        let current = Self {
            attack_chains: chains,
            ..self.clone()
        };
        Ok(serde_json::to_string_pretty(&current)?)
    }

    pub fn from_json(json: &str) -> Result<Self, ProjectError> {
        // Read first, so a newer file gets a clear error instead of a
        // complaint about whichever field changed.
        match format_version(json.as_bytes())? {
            1 => {
                let mut project: Self =
                    serde_json::from_value(upgrade(serde_json::from_str(json)?))?;
                project.attack_chains = project.chains();
                Ok(project)
            }
            // Format 2 is format 3 without domains, networks and months, and
            // format 3 is format 4 without what [`SCHEMA_VERSION`] lists.
            2 | 3 | SCHEMA_VERSION => {
                let mut project: Self = serde_json::from_str(json)?;
                project.schema_version = SCHEMA_VERSION;
                project.attack_chains = project.chains();
                Ok(project)
            }
            found => Err(ProjectError::UnsupportedVersion { found }),
        }
    }

    pub fn load(path: &Path) -> Result<Self, ProjectError> {
        let json = fs::read_to_string(path).map_err(|source| ProjectError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::from_json(&json)
    }

    /// Saves with [`write_atomically`] and returns what was written.
    ///
    /// A file in an older format is first copied to `<name>.v1.bak` or
    /// `.v2.bak`, because older versions of Caliper can't read what replaces
    /// it.
    pub fn save(&self, path: &Path) -> Result<String, ProjectError> {
        let json = self.to_json()?;
        keep_older_format(path)
            .and_then(|()| write_atomically(path, json.as_bytes()))
            .map_err(|source| ProjectError::Io {
                path: path.to_owned(),
                source,
            })?;
        Ok(json)
    }
}

fn format_version(json: &[u8]) -> serde_json::Result<u32> {
    #[derive(Deserialize)]
    struct Version {
        schema_version: u32,
    }
    serde_json::from_slice(json).map(|Version { schema_version }| schema_version)
}

/// Converts a format 1 project, which held a single website.
fn upgrade(mut project: Value) -> Value {
    if !project.is_object() {
        return project; // Reading it reports the problem.
    }
    let target = project["target"].take();
    let scan = project["scan"].take();
    // If the target is invalid, reading the result reports it.
    let origin = serde_json::from_value(target.clone())
        .map(|target: ScanTarget| target.origin())
        .unwrap_or_default();
    let usable = serde_json::from_value(scan.clone())
        .is_ok_and(|scan: Option<ScanSnapshot>| scan.is_some_and(|scan| scan.retrieved_content()));
    let scanned_at = scan["finished_at"].clone();
    let since = if scanned_at.is_null() {
        project["created_at"].clone()
    } else {
        scanned_at.clone()
    };

    let findings = project["findings"].as_array_mut().into_iter().flatten();
    for finding in findings.filter(|finding| finding.is_object()) {
        if finding["source"] != "manual" {
            let id = finding["id"].as_str().unwrap_or_default();
            finding["id"] = json!(id_on(id, &origin));
            finding["asset"] = json!(origin);
        }
        let gone = finding["detected"] == false;
        finding["presence"] = json!(if gone {
            Presence::Gone
        } else {
            Presence::Found
        });
        finding["since"] = since.clone();
    }
    let history = if usable { vec![scanned_at] } else { Vec::new() };
    project["websites"] = json!([{ "target": target, "scan": scan, "history": history }]);
    project["schema_version"] = json!(SCHEMA_VERSION);
    project
}

fn keep_older_format(path: &Path) -> io::Result<()> {
    let Ok(current) = fs::read(path) else {
        return Ok(()); // A new file. Any other problem stops the write too.
    };
    let Ok(version @ 1..SCHEMA_VERSION) = format_version(&current) else {
        return Ok(());
    };
    let mut backup = path.as_os_str().to_owned();
    backup.push(format!(".v{version}.bak"));
    let backup = PathBuf::from(backup);
    if !backup.exists() {
        write_atomically(&backup, &current)?;
    }
    Ok(())
}

/// Writes a temporary file beside `path` and renames it into place, so a crash
/// part-way through cannot destroy a file that already exists.
pub fn write_atomically(path: &Path, contents: &[u8]) -> io::Result<()> {
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut temporary = NamedTempFile::new_in(directory)?;
    temporary.write_all(contents)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    Ok(())
}

fn put<T>(assets: &mut Vec<T>, index: Option<usize>, asset: T) {
    match index {
        Some(index) => assets[index] = asset,
        None => assets.push(asset),
    }
}

fn change_since(finding: &Finding, earlier: DateTime<Utc>) -> Option<Change> {
    match finding.presence {
        Presence::NotChecked => Some(Change::NotChecked),
        Presence::Found if finding.since > earlier => Some(Change::New),
        Presence::Found => Some(Change::Unchanged),
        Presence::Gone if finding.since > earlier => Some(Change::Fixed),
        Presence::Gone => None,
    }
}

fn mark_gone(finding: &mut Finding, at: DateTime<Utc>) {
    finding.presence = Presence::Gone;
    finding.since = at;
}

/// The ID of a finding on one of the project's assets.
fn id_on(id: &str, asset: &str) -> String {
    format!("{id}@{asset}")
}

/// Assigns what a scan reported to its asset, and combines the findings that
/// are about the same issue.
fn merge(reported: Vec<Finding>, asset: &str, at: DateTime<Utc>) -> Vec<Finding> {
    let mut merged: Vec<Finding> = Vec::new();
    for mut finding in reported {
        finding.id = id_on(&finding.id, asset);
        finding.asset = Some(asset.to_owned());
        finding.presence = Presence::Found;
        finding.since = at;
        finding.first_seen = Some(at);
        finding.remediation.clear();
        match merged.iter_mut().find(|other| other.id == finding.id) {
            Some(other) => other.evidence.extend(finding.evidence),
            None => merged.push(finding),
        }
    }
    merged
}

/// Replaces `old` with `new`, except for what the auditor decided.
fn refresh(old: &mut Finding, new: Finding) {
    let manual_evidence = old.evidence.extract_if(.., |evidence| evidence.manual);
    let mut evidence = new.evidence.clone();
    evidence.extend(manual_evidence);

    // Whether CISA lists it as exploited is a fact about the world, not
    // wording, so it is updated even when the auditor edited the finding.
    let known_exploited = new.known_exploited.clone();
    // The first report stays the first, even after the issue came back.
    let first_seen = old.first_seen.or(new.first_seen);
    // One that was merely not checked had never gone away.
    let since = if old.presence == Presence::Gone {
        new.since
    } else {
        old.since
    };
    if !old.edited {
        *old = Finding {
            status: old.status,
            ..new
        };
    }
    old.presence = Presence::Found;
    old.since = since;
    old.evidence = evidence;
    old.known_exploited = known_exploited;
    old.first_seen = first_seen;
}
