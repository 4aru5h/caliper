//! WordPress, its plugins and themes: known vulnerabilities, outdated or
//! withdrawn versions, and two settings that help attackers.
//!
//! Known vulnerabilities come from a local copy of Wordfence Intelligence,
//! which `caliper update-data` downloads with the user's own free API key. It
//! is read from [`database_path`] whenever it changes. Without it, outdated
//! and withdrawn software is still reported.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use caliper_core::cvss::BaseVector;
use caliper_core::{Check, Evidence, Finding, ScanSnapshot, ScanTarget, Software, SoftwareKind};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Where Caliper keeps data it downloads: `CALIPER_DATA_DIR` if set, else the
/// usual folder for application data.
pub fn data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CALIPER_DATA_DIR").filter(|dir| !dir.is_empty()) {
        return PathBuf::from(dir);
    }
    let var = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    if cfg!(windows) {
        if let Some(dir) = var("LOCALAPPDATA").or_else(|| var("APPDATA")) {
            return PathBuf::from(dir).join("Caliper");
        }
    } else if cfg!(target_os = "macos") {
        if let Some(home) = var("HOME") {
            return PathBuf::from(home).join("Library/Application Support/Caliper");
        }
    } else if let Some(dir) = var("XDG_DATA_HOME") {
        return PathBuf::from(dir).join("caliper");
    } else if let Some(home) = var("HOME") {
        return PathBuf::from(home).join(".local/share/caliper");
    }
    PathBuf::from(".caliper")
}

/// The local copy of the vulnerability data.
pub fn database_path() -> PathBuf {
    data_dir().join("wordpress-vulnerabilities.json")
}

/// Known vulnerabilities in WordPress, its plugins and themes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VulnDatabase {
    pub source: String,
    pub updated: Option<DateTime<Utc>>,
    /// Keyed by `plugin:<slug>`, `theme:<slug>` or `core:wordpress`.
    pub software: BTreeMap<String, Entry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Entry {
    /// What the software is called, such as "Contact Form 7".
    pub name: String,
    pub advisories: Vec<Advisory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub title: String,
    pub cve: Option<String>,
    pub cvss: Option<BaseVector>,
    pub ranges: Vec<VersionRange>,
    /// Versions that fix it.
    pub patched: Vec<String>,
    pub reference: String,
}

/// Versions between two bounds. `None` means no bound.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionRange {
    pub from: Option<String>,
    pub from_inclusive: bool,
    pub to: Option<String>,
    pub to_inclusive: bool,
}

impl VersionRange {
    pub fn contains(&self, version: &str) -> bool {
        let above = match &self.from {
            None => true,
            Some(from) => match compare_versions(version, from) {
                Ordering::Greater => true,
                Ordering::Equal => self.from_inclusive,
                Ordering::Less => false,
            },
        };
        let below = match &self.to {
            None => true,
            Some(to) => match compare_versions(version, to) {
                Ordering::Less => true,
                Ordering::Equal => self.to_inclusive,
                Ordering::Greater => false,
            },
        };
        above && below
    }
}

/// Compares versions such as `5.3.2` and `5.10`, part by part.
pub fn compare_versions(left: &str, right: &str) -> Ordering {
    let parts = |text: &str| -> Vec<u64> {
        text.split(['.', '-'])
            .map(|part| {
                let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
                digits.parse().unwrap_or(0)
            })
            .collect()
    };
    let (left, right) = (parts(left), parts(right));
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        if a != b {
            return a.cmp(&b);
        }
    }
    Ordering::Equal
}

fn key(kind: SoftwareKind, slug: &str) -> String {
    match kind {
        SoftwareKind::WordPress => "core:wordpress".to_owned(),
        SoftwareKind::WordPressPlugin => format!("plugin:{slug}"),
        SoftwareKind::WordPressTheme => format!("theme:{slug}"),
        // Never in the WordPress data.
        SoftwareKind::Technology => format!("other:{slug}"),
    }
}

impl VulnDatabase {
    /// Reads the feed of Wordfence Intelligence (version 2 or 3), which is a
    /// JSON object or array of vulnerability records.
    pub fn from_wordfence(feed: &serde_json::Value, updated: DateTime<Utc>) -> Self {
        let mut database = Self {
            source: "Wordfence Intelligence".to_owned(),
            updated: Some(updated),
            software: BTreeMap::new(),
        };
        let records: Vec<&serde_json::Value> = match feed.get("data").unwrap_or(feed) {
            serde_json::Value::Object(map) => map.values().collect(),
            serde_json::Value::Array(items) => items.iter().collect(),
            _ => Vec::new(),
        };
        for record in records {
            let text = |value: &serde_json::Value| value.as_str().map(str::to_owned);
            let Some(id) = text(&record["id"]) else {
                continue;
            };
            let title = text(&record["title"]).unwrap_or_else(|| id.clone());
            // Only a well-formed identifier, so a report never cites a
            // placeholder such as "N/A" or "CVE-pending" as a CVE.
            let cve = text(&record["cve"])
                .map(|cve| cve.trim().to_ascii_uppercase())
                .filter(|cve| is_cve(cve));
            let cvss = record["cvss"]["vector"].as_str().and_then(|vector| {
                let normalized = vector.replace("CVSS:3.0/", "CVSS:3.1/");
                normalized.parse::<BaseVector>().ok()
            });
            let reference = record["references"]
                .as_array()
                .and_then(|links| links.iter().find_map(|link| link.as_str()))
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    format!("https://www.wordfence.com/threat-intel/vulnerabilities/id/{id}")
                });
            for software in record["software"].as_array().into_iter().flatten() {
                let kind = match software["type"].as_str() {
                    Some("plugin") => SoftwareKind::WordPressPlugin,
                    Some("theme") => SoftwareKind::WordPressTheme,
                    Some("core") => SoftwareKind::WordPress,
                    _ => continue,
                };
                let Some(slug) = software["slug"].as_str() else {
                    continue;
                };
                let slug = slug.to_ascii_lowercase();
                let ranges: Vec<VersionRange> = match &software["affected_versions"] {
                    serde_json::Value::Object(map) => map.values().filter_map(range).collect(),
                    serde_json::Value::Array(items) => items.iter().filter_map(range).collect(),
                    _ => Vec::new(),
                };
                if ranges.is_empty() {
                    continue;
                }
                let patched = software["patched_versions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|version| version.as_str().map(str::to_owned))
                    .collect();
                let entry = database.software.entry(key(kind, &slug)).or_default();
                if entry.name.is_empty() {
                    entry.name = text(&software["name"]).unwrap_or_else(|| slug.clone());
                }
                entry.advisories.push(Advisory {
                    id: id.clone(),
                    title: title.clone(),
                    cve: cve.clone(),
                    cvss,
                    ranges,
                    patched,
                    reference: reference.clone(),
                });
            }
        }
        database
    }

    pub fn advisory_count(&self) -> usize {
        self.software
            .values()
            .map(|entry| entry.advisories.len())
            .sum()
    }

    /// The advisories that apply to a version, the most severe first.
    pub fn affecting(&self, kind: SoftwareKind, slug: &str, version: &str) -> Vec<&Advisory> {
        let mut found: Vec<&Advisory> = self
            .software
            .get(&key(kind, slug))
            .into_iter()
            .flat_map(|entry| &entry.advisories)
            .filter(|advisory| advisory.ranges.iter().any(|range| range.contains(version)))
            .collect();
        found.sort_by_key(|advisory| {
            (
                std::cmp::Reverse(advisory.cvss.map(|vector| vector.score())),
                advisory.id.clone(),
            )
        });
        found.dedup_by(|a, b| a.id == b.id);
        found
    }

    pub fn name(&self, kind: SoftwareKind, slug: &str) -> Option<&str> {
        self.software
            .get(&key(kind, slug))
            .map(|entry| entry.name.as_str())
            .filter(|name| !name.is_empty())
    }
}

/// Whether `text` is a CVE identifier: `CVE-`, a year, and 4 or more digits.
pub fn is_cve(text: &str) -> bool {
    let mut parts = text.split('-');
    let (Some("CVE"), Some(year), Some(number), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    year.len() == 4 && digits(year) && number.len() >= 4 && digits(number)
}

impl VersionRange {
    /// The range in words, such as "from 1.0 through 2.3.4".
    pub fn describe(&self) -> String {
        let from = self.from.as_ref().map(|from| match self.from_inclusive {
            true => format!("from {from}"),
            false => format!("after {from}"),
        });
        let to = self.to.as_ref().map(|to| match self.to_inclusive {
            true => format!("through {to}"),
            false => format!("before {to}"),
        });
        match (from, to) {
            (Some(from), Some(to)) => format!("{from} {to}"),
            (Some(from), None) => format!("{from} on"),
            (None, Some(to)) => format!("every version {to}"),
            (None, None) => "every version".to_owned(),
        }
    }
}

fn range(value: &serde_json::Value) -> Option<VersionRange> {
    let bound = |name: &str| {
        value[name]
            .as_str()
            .map(str::trim)
            .filter(|text| !text.is_empty() && *text != "*")
            .map(str::to_owned)
    };
    let range = VersionRange {
        from: bound("from_version"),
        from_inclusive: value["from_inclusive"].as_bool().unwrap_or(true),
        to: bound("to_version"),
        to_inclusive: value["to_inclusive"].as_bool().unwrap_or(true),
    };
    // A record that names no versions at all, or only `*` on both sides,
    // would match every version ever released.
    (range.from.is_some() || range.to.is_some()).then_some(range)
}

type Cached = Option<(PathBuf, SystemTime, Arc<VulnDatabase>)>;
static CACHE: Mutex<Cached> = Mutex::new(None);

/// The installed vulnerability data, read again whenever the file changes.
pub fn installed_database() -> Option<Arc<VulnDatabase>> {
    let path = database_path();
    let modified = std::fs::metadata(&path)
        .and_then(|meta| meta.modified())
        .ok()?;
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((cached_path, cached_time, database)) = cache.as_ref()
        && *cached_path == path
        && *cached_time == modified
    {
        return Some(database.clone());
    }
    let text = std::fs::read_to_string(&path).ok()?;
    let database: VulnDatabase = serde_json::from_str(&text).ok()?;
    let database = Arc::new(database);
    *cache = Some((path, modified, database.clone()));
    Some(database)
}

/// Software with known vulnerabilities.
pub struct VulnerableSoftwareCheck {
    /// Used instead of the installed data, for tests.
    pub database: Option<Arc<VulnDatabase>>,
    /// Reads the installed data. The file holds tens of thousands of
    /// advisories, so it is read only when WordPress was found.
    load: fn() -> Option<Arc<VulnDatabase>>,
}

impl Default for VulnerableSoftwareCheck {
    fn default() -> Self {
        Self {
            database: None,
            load: installed_database,
        }
    }
}

impl VulnerableSoftwareCheck {
    /// The check with `database` in place of the installed data.
    pub fn with_database(database: Arc<VulnDatabase>) -> Self {
        Self {
            database: Some(database),
            ..Self::default()
        }
    }

    fn database(&self) -> Option<Arc<VulnDatabase>> {
        self.database.clone().or_else(self.load)
    }
}

/// Whether the scan found WordPress itself, or any of its plugins or themes.
fn found_wordpress(scan: &ScanSnapshot) -> bool {
    scan.software.iter().any(|software| {
        matches!(
            software.kind,
            SoftwareKind::WordPress | SoftwareKind::WordPressPlugin | SoftwareKind::WordPressTheme
        )
    })
}

fn display_name(software: &Software, database: Option<&VulnDatabase>) -> String {
    let name = database
        .and_then(|database| database.name(software.kind, &software.slug))
        .map(str::to_owned)
        .unwrap_or_else(|| software.slug.clone());
    match software.kind {
        SoftwareKind::WordPress => "WordPress".to_owned(),
        SoftwareKind::WordPressPlugin => format!("the {name} plugin"),
        SoftwareKind::WordPressTheme => format!("the {name} theme"),
        SoftwareKind::Technology => name,
    }
}

fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn finding_key(software: &Software) -> String {
    match software.kind {
        SoftwareKind::WordPress => "core".to_owned(),
        SoftwareKind::WordPressPlugin => format!("plugin-{}", software.slug),
        SoftwareKind::WordPressTheme => format!("theme-{}", software.slug),
        SoftwareKind::Technology => format!("other-{}", software.slug),
    }
}

impl Check for VulnerableSoftwareCheck {
    fn id(&self) -> &'static str {
        "wordpress.vulnerable"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        // Before the data is read: most sites aren't WordPress.
        if !found_wordpress(scan) {
            return Vec::new();
        }
        let Some(database) = self.database() else {
            return Vec::new();
        };
        let mut findings = Vec::new();
        for software in &scan.software {
            let Some(version) = &software.version else {
                continue;
            };
            let advisories = database.affecting(software.kind, &software.slug, version);
            if advisories.is_empty() {
                continue;
            }
            let name = display_name(software, Some(&database));
            let count = match advisories.len() {
                1 => "1 published vulnerability".to_owned(),
                count => format!("{count} published vulnerabilities"),
            };
            let mut finding = Finding::automated(
                self.id(),
                Some(&finding_key(software)),
                format!("{} {version} has known vulnerabilities", capitalized(&name)),
            );
            let listed: Vec<String> = advisories
                .iter()
                .take(5)
                .map(|advisory| {
                    let score = advisory
                        .cvss
                        .map(|vector| format!(" (CVSS {})", vector.score()))
                        .unwrap_or_default();
                    match &advisory.cve {
                        Some(cve) => format!("{cve}{score}: {}", advisory.title),
                        None => format!("{}{score}", advisory.title),
                    }
                })
                .collect();
            let more = match advisories.len().saturating_sub(5) {
                0 => String::new(),
                more => format!("\n\nAnd {more} more."),
            };
            finding.description = format!(
                "The site runs {name} {version}, which has {count}. Attackers scan the internet for \
                 sites running vulnerable plugins, often within days of a disclosure. The score is \
                 that of the most severe one.\n\n{}{more}",
                listed.join("\n\n")
            );
            finding.references = advisories
                .iter()
                .take(5)
                .map(|advisory| advisory.reference.clone())
                .collect();
            finding.cwe = Some(1395);
            finding.cvss = advisories.iter().find_map(|advisory| advisory.cvss);
            finding.evidence.push(Evidence::automated(
                software.seen_at.clone(),
                format!("Version {version}, from {}", software.how),
            ));
            // Each match with the range it fell in and where it is described.
            for advisory in advisories.iter().take(5) {
                let Some(range) = advisory.ranges.iter().find(|range| range.contains(version))
                else {
                    continue;
                };
                let id = advisory.cve.as_deref().unwrap_or(&advisory.title);
                finding.evidence.push(Evidence::automated(
                    software.seen_at.clone(),
                    format!(
                        "{id}: version {version} is in the affected range ({}); {}",
                        range.describe(),
                        advisory.reference
                    ),
                ));
            }
            findings.push(finding);
        }
        findings
    }
}

/// Software that is behind the newest version in the WordPress directory.
/// Reported only when no known vulnerability already covers it.
#[derive(Default)]
pub struct OutdatedSoftwareCheck {
    pub database: Option<Arc<VulnDatabase>>,
}

impl Check for OutdatedSoftwareCheck {
    fn id(&self) -> &'static str {
        "wordpress.outdated"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let database = self.database.clone().or_else(installed_database);
        let mut findings = Vec::new();
        for software in &scan.software {
            let (Some(version), Some(latest)) = (&software.version, &software.latest) else {
                continue;
            };
            if !compare_versions(latest, version).is_gt() {
                continue;
            }
            let vulnerable = database.as_ref().is_some_and(|database| {
                !database
                    .affecting(software.kind, &software.slug, version)
                    .is_empty()
            });
            if vulnerable {
                continue;
            }
            let name = display_name(software, database.as_deref());
            let mut finding = Finding::automated(
                self.id(),
                Some(&finding_key(software)),
                format!(
                    "{} is out of date ({version}; the newest is {latest})",
                    capitalized(&name)
                ),
            );
            let data = if database.is_some() {
                "No published vulnerability affects this version."
            } else {
                "Caliper's vulnerability data isn't installed, so this version wasn't checked for \
                 published vulnerabilities. Run `caliper update-data` to check it."
            };
            finding.description = format!(
                "The site runs {name} {version}, but {latest} is available. Updates often fix \
                 security problems before they are published. {data}"
            );
            finding.cwe = Some(1104);
            finding.evidence.push(Evidence::automated(
                software.seen_at.clone(),
                format!("Version {version}, from {}", software.how),
            ));
            findings.push(finding);
        }
        findings
    }
}

/// Plugins and themes that the WordPress directory has withdrawn, often
/// because of an unfixed security problem.
pub struct WithdrawnSoftwareCheck;

impl Check for WithdrawnSoftwareCheck {
    fn id(&self) -> &'static str {
        "wordpress.withdrawn"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        scan.software
            .iter()
            .filter_map(|software| {
                let reason = software.withdrawn.as_ref()?;
                let name = display_name(software, None);
                let mut finding = Finding::automated(
                    self.id(),
                    Some(&finding_key(software)),
                    format!(
                        "{} was withdrawn from the WordPress directory",
                        capitalized(&name)
                    ),
                );
                finding.description = format!(
                    "The WordPress directory no longer offers {name} ({reason}). Withdrawn plugins \
                     get no updates, and are often withdrawn because of a security problem that \
                     wasn't fixed."
                );
                finding.cwe = Some(1104);
                let version = software
                    .version
                    .as_ref()
                    .map(|version| format!("Version {version}, from {}", software.how))
                    .unwrap_or_else(|| format!("Seen in {}", software.how));
                finding
                    .evidence
                    .push(Evidence::automated(software.seen_at.clone(), version));
                Some(finding)
            })
            .collect()
    }
}

/// The REST API lists the site's user names, which are its login names.
pub struct UserListCheck;

impl Check for UserListCheck {
    fn id(&self) -> &'static str {
        "wordpress.user-list"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence = Vec::new();
        for page in &scan.pages {
            if !(200..300).contains(&page.status)
                || !page.url.path().ends_with("/wp-json/wp/v2/users")
            {
                continue;
            }
            let Ok(serde_json::Value::Array(users)) = serde_json::from_str(&page.body) else {
                continue;
            };
            let names: Vec<String> = users
                .iter()
                .filter_map(|user| user["slug"].as_str().map(str::to_owned))
                .collect();
            if names.is_empty() {
                continue;
            }
            let shown: Vec<String> = names
                .iter()
                .take(5)
                .map(|name| format!("`{name}`"))
                .collect();
            let more = match names.len().saturating_sub(5) {
                0 => String::new(),
                more => format!(" and {more} more"),
            };
            evidence.push(Evidence::automated(
                page.url.clone(),
                format!(
                    "Lists {} user name(s): {}{more}",
                    names.len(),
                    shown.join(", ")
                ),
            ));
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut finding = Finding::automated(
            self.id(),
            None,
            "WordPress lists the site's user names publicly",
        );
        finding.description = "The REST API's users endpoint lists the accounts that have \
             published content. Their names are usually also their login names, so an attacker \
             needs only to guess the passwords."
            .to_owned();
        finding.cwe = Some(200);
        finding.cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N".parse().ok();
        finding.evidence = evidence;
        vec![finding]
    }
}

/// XML-RPC answers, which lets attackers try many passwords per request.
pub struct XmlRpcCheck;

impl Check for XmlRpcCheck {
    fn id(&self) -> &'static str {
        "wordpress.xmlrpc"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let evidence: Vec<Evidence> = scan
            .pages
            .iter()
            .filter(|page| {
                page.url.path().ends_with("/xmlrpc.php")
                    && matches!(page.status, 200 | 405)
                    && page
                        .body
                        .contains("XML-RPC server accepts POST requests only")
            })
            .map(|page| Evidence::automated(page.url.clone(), "XML-RPC is turned on"))
            .collect();
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut finding = Finding::automated(self.id(), None, "WordPress XML-RPC is turned on");
        finding.description = "`xmlrpc.php` accepts requests. Few sites still need it, and it \
             lets an attacker try hundreds of passwords in a single request, which login limits \
             often don't count."
            .to_owned();
        finding.cwe = Some(307);
        finding.evidence = evidence;
        vec![finding]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::cvss::Severity;
    use caliper_core::{Authorization, CrawledPage, Header, ResourceKind};
    use url::Url;

    fn target() -> ScanTarget {
        ScanTarget::new(
            Url::parse("https://example.com/").unwrap(),
            Authorization::now("Test", None).unwrap(),
        )
        .unwrap()
    }

    fn feed() -> serde_json::Value {
        serde_json::json!({
            "1": {
                "id": "1",
                "title": "Contact Form 7 <= 5.3.1 - Unrestricted File Upload",
                "software": [{
                    "type": "plugin", "name": "Contact Form 7", "slug": "contact-form-7",
                    "affected_versions": {"* - 5.3.1": {"from_version": "*", "from_inclusive": true, "to_version": "5.3.1", "to_inclusive": true}},
                    "patched": true, "patched_versions": ["5.3.2"]
                }],
                "references": ["https://example.org/advisory/1"],
                "cvss": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "score": 9.8},
                "cve": "CVE-2020-35489"
            },
            "2": {
                "id": "2",
                "title": "Contact Form 7 < 5.0 - XSS",
                "software": [{
                    "type": "plugin", "slug": "contact-form-7",
                    "affected_versions": {"x": {"from_version": "*", "from_inclusive": true, "to_version": "5.0", "to_inclusive": false}},
                    "patched_versions": ["5.0"]
                }],
                "cvss": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
                "cve": null
            }
        })
    }

    fn scan(software: Vec<Software>, pages: Vec<CrawledPage>) -> ScanSnapshot {
        ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages,
            tls: None,
            cors_probed: false,
            coverage_warnings: Vec::new(),
            software,
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        }
    }

    fn plugin(slug: &str, version: &str, latest: Option<&str>) -> Software {
        Software {
            kind: SoftwareKind::WordPressPlugin,
            slug: slug.to_owned(),
            version: Some(version.to_owned()),
            seen_at: Url::parse(&format!(
                "https://example.com/wp-content/plugins/{slug}/readme.txt"
            ))
            .unwrap(),
            how: "its readme.txt".to_owned(),
            latest: latest.map(str::to_owned),
            withdrawn: None,
        }
    }

    static LOADS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// Counts reads of the data, and finds none installed.
    fn counted_load() -> Option<Arc<VulnDatabase>> {
        LOADS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        None
    }

    #[test]
    fn a_site_without_wordpress_never_reads_the_vulnerability_data() {
        use std::sync::atomic::Ordering;
        let check = VulnerableSoftwareCheck {
            database: None,
            load: counted_load,
        };
        let server = Software {
            kind: SoftwareKind::Technology,
            ..plugin("apache", "2.4.49", None)
        };
        for software in [Vec::new(), vec![server]] {
            assert!(check.run(&target(), &scan(software, Vec::new())).is_empty());
        }
        assert_eq!(LOADS.load(Ordering::SeqCst), 0, "the file was never opened");

        let wordpress = scan(vec![plugin("contact-form-7", "5.3.1", None)], Vec::new());
        check.run(&target(), &wordpress);
        assert_eq!(
            LOADS.load(Ordering::SeqCst),
            1,
            "read once WordPress is found"
        );
    }

    #[test]
    fn matches_versions_against_the_feed() {
        let database = Arc::new(VulnDatabase::from_wordfence(&feed(), Utc::now()));
        assert_eq!(database.advisory_count(), 2);
        let check = VulnerableSoftwareCheck::with_database(database.clone());
        let findings = check.run(
            &target(),
            &scan(
                vec![plugin("contact-form-7", "5.3.1", Some("6.0"))],
                Vec::new(),
            ),
        );
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.id, "wordpress.vulnerable#plugin-contact-form-7");
        assert_eq!(finding.severity(), Severity::Critical);
        assert!(finding.title.contains("Contact Form 7 plugin 5.3.1"));
        assert!(finding.description.contains("CVE-2020-35489"));
        assert!(finding.remediation.is_empty(), "diagnosis only");

        let fixed = check.run(
            &target(),
            &scan(vec![plugin("contact-form-7", "5.3.2", None)], Vec::new()),
        );
        assert!(fixed.is_empty());
        let older = database.affecting(SoftwareKind::WordPressPlugin, "contact-form-7", "4.9");
        assert_eq!(older.len(), 2);
        let exactly = database.affecting(SoftwareKind::WordPressPlugin, "contact-form-7", "5.0");
        assert_eq!(exactly.len(), 1, "5.0 is excluded from the second range");

        // CVSS 3.0 vectors and mixed-case slugs in Wordfence feeds are normalized.
        let v30_feed = serde_json::json!([{
            "id": "v30",
            "title": "Legacy CVSS 3.0 Plugin Issue",
            "software": [{
                "type": "plugin",
                "name": "MixedCase",
                "slug": "Mixed-Case-Plugin",
                "affected_versions": {"*": {"from_version": "*", "from_inclusive": true, "to_version": "1.2", "to_inclusive": true}},
                "patched_versions": ["1.3"]
            }],
            "cvss": {"vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
            "cve": "CVE-2019-99999"
        }]);
        let db = VulnDatabase::from_wordfence(&v30_feed, Utc::now());
        let matched = db.affecting(SoftwareKind::WordPressPlugin, "mixed-case-plugin", "1.0");
        assert_eq!(matched.len(), 1);
        assert!(matched[0].cvss.is_some());
    }

    #[test]
    fn reports_outdated_software_only_when_no_vulnerability_covers_it() {
        let database = Arc::new(VulnDatabase::from_wordfence(&feed(), Utc::now()));
        let check = OutdatedSoftwareCheck {
            database: Some(database),
        };
        let found = check.run(
            &target(),
            &scan(
                vec![
                    plugin("contact-form-7", "5.3.1", Some("6.0")),
                    plugin("akismet", "5.0", Some("5.3")),
                    plugin("hello", "1.0", Some("1.0")),
                ],
                Vec::new(),
            ),
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "wordpress.outdated#plugin-akismet");
        assert_eq!(found[0].cvss, None, "informational");
    }

    #[test]
    fn reports_withdrawn_plugins_user_lists_and_xmlrpc() {
        let mut withdrawn = plugin("wp-symposium", "15.1", None);
        withdrawn.withdrawn = Some("withdrawn on 2015-09-11, reason: Security Issue".into());
        let page = |path: &str, status: u16, body: &str| CrawledPage {
            url: Url::parse("https://example.com/")
                .unwrap()
                .join(path)
                .unwrap(),
            status,
            kind: ResourceKind::Other,
            headers: vec![Header {
                name: "content-type".into(),
                value: "application/json".into(),
            }],
            body: body.to_owned(),
            title: None,
            forms: Vec::new(),
            subresources: Vec::new(),
        };
        let snapshot = scan(
            vec![withdrawn],
            vec![
                page(
                    "/wp-json/wp/v2/users",
                    200,
                    r#"[{"id":1,"name":"Admin","slug":"admin"},{"id":2,"slug":"editor"}]"#,
                ),
                page(
                    "/xmlrpc.php",
                    405,
                    "XML-RPC server accepts POST requests only.",
                ),
            ],
        );
        let withdrawn = WithdrawnSoftwareCheck.run(&target(), &snapshot);
        assert_eq!(withdrawn.len(), 1);
        assert!(withdrawn[0].description.contains("Security Issue"));
        let users = UserListCheck.run(&target(), &snapshot);
        assert_eq!(users.len(), 1);
        assert!(users[0].evidence[0].detail.contains("`admin`"));
        assert_eq!(XmlRpcCheck.run(&target(), &snapshot).len(), 1);
    }

    #[test]
    fn an_empty_range_never_matches_everything() {
        let feed = serde_json::json!([{
            "id": "x", "title": "t",
            "software": [{"type": "plugin", "slug": "a", "affected_versions": {}}]
        }]);
        let database = VulnDatabase::from_wordfence(&feed, Utc::now());
        assert_eq!(database.advisory_count(), 0);
    }

    #[test]
    fn wildcard_ranges_and_malformed_cves_are_refused() {
        let feed = serde_json::json!([
            {
                "id": "wild", "title": "Applies to everything?",
                "software": [{"type": "plugin", "slug": "a", "affected_versions": {
                    "*": {"from_version": "*", "to_version": "*"},
                    "blank": {"from_version": " ", "to_version": ""}
                }}],
                "cve": "CVE-2024-11111"
            },
            {
                "id": "odd", "title": "Odd identifiers",
                "software": [{"type": "plugin", "slug": "b", "affected_versions": {
                    "x": {"from_version": "*", "to_version": "2.0", "to_inclusive": false}
                }}],
                "cve": "CVE-pending"
            }
        ]);
        let database = VulnDatabase::from_wordfence(&feed, Utc::now());
        assert_eq!(
            database.advisory_count(),
            1,
            "the wildcard-only record is skipped"
        );
        let matched = database.affecting(SoftwareKind::WordPressPlugin, "b", "1.0");
        assert_eq!(matched[0].cve, None);
        for (text, valid) in [
            ("CVE-2021-44228", true),
            ("CVE-2024-123456", true),
            ("CVE-21-44228", false),
            ("CVE-2021-442", false),
            ("CVE-2021-44228x", false),
            ("N/A", false),
            ("CVE-2021-4422-8", false),
        ] {
            assert_eq!(is_cve(text), valid, "{text}");
        }
    }

    #[test]
    fn evidence_names_the_version_its_range_and_the_advisory() {
        let database = Arc::new(VulnDatabase::from_wordfence(&feed(), Utc::now()));
        let check = VulnerableSoftwareCheck::with_database(database);
        let findings = check.run(
            &target(),
            &scan(vec![plugin("contact-form-7", "4.9", None)], Vec::new()),
        );
        let details: Vec<&str> = findings[0]
            .evidence
            .iter()
            .map(|e| e.detail.as_str())
            .collect();
        assert!(details.contains(
            &"CVE-2020-35489: version 4.9 is in the affected range (every version through 5.3.1); https://example.org/advisory/1"
        ), "{details:?}");
        assert!(details.iter().any(|detail| detail.contains("(every version before 5.0); https://www.wordfence.com/threat-intel/vulnerabilities/id/2")), "{details:?}");
    }
}
