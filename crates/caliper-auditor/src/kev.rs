//! CISA's Known Exploited Vulnerabilities catalog: the CVEs that are known to
//! have been used in real attacks.
//!
//! `caliper update-data` downloads it (it is public and needs no key) and
//! keeps only what is shown here, in [`catalog_path`]. Findings whose CVEs
//! are in it are tagged with [`tag`], so reports can say that they are
//! actively exploited. CISA's "required action" text isn't kept, as Caliper
//! reports problems and leaves the fixing to people.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use caliper_core::Finding;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::wordpress::data_dir;

/// Where CISA publishes the catalog.
pub const FEED: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/// The local copy.
pub fn catalog_path() -> PathBuf {
    data_dir().join("cisa-kev.json")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KevCatalog {
    /// CISA's own version of the catalog, such as `2026.12.15`.
    pub version: Option<String>,
    /// When it was installed.
    pub updated: Option<DateTime<Utc>>,
    /// Keyed by CVE, such as `CVE-2021-41773`.
    pub entries: BTreeMap<String, KevEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KevEntry {
    pub vendor: String,
    pub product: String,
    pub name: String,
    /// When CISA added it, such as `2021-11-03`.
    pub added: String,
    /// Whether ransomware campaigns are known to use it.
    pub ransomware: bool,
}

impl KevCatalog {
    /// Reads CISA's feed. Records without a CVE are skipped.
    pub fn from_cisa(feed: &serde_json::Value, updated: DateTime<Utc>) -> Self {
        let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().trim().to_owned();
        let mut entries = BTreeMap::new();
        for record in feed["vulnerabilities"].as_array().into_iter().flatten() {
            let cve = text(&record["cveID"]).to_ascii_uppercase();
            if !cve.starts_with("CVE-") {
                continue;
            }
            entries.insert(
                cve,
                KevEntry {
                    vendor: text(&record["vendorProject"]),
                    product: text(&record["product"]),
                    name: text(&record["vulnerabilityName"]),
                    added: text(&record["dateAdded"]),
                    ransomware: text(&record["knownRansomwareCampaignUse"])
                        .eq_ignore_ascii_case("known"),
                },
            );
        }
        Self {
            version: feed["catalogVersion"].as_str().map(str::to_owned),
            updated: Some(updated),
            entries,
        }
    }

    pub fn get(&self, cve: &str) -> Option<&KevEntry> {
        self.entries.get(&cve.to_ascii_uppercase())
    }
}

/// Marks the findings whose CVEs are in the catalog, and unmarks the rest.
pub fn tag(findings: &mut [Finding], catalog: &KevCatalog) {
    for finding in findings {
        finding.known_exploited = finding
            .cves()
            .into_iter()
            .filter(|cve| catalog.get(cve).is_some())
            .collect();
    }
}

type Cached = Option<(PathBuf, SystemTime, Arc<KevCatalog>)>;
static CACHE: Mutex<Cached> = Mutex::new(None);

/// The installed catalog, read again whenever the file changes.
pub fn installed_catalog() -> Option<Arc<KevCatalog>> {
    let path = catalog_path();
    let modified = std::fs::metadata(&path)
        .and_then(|meta| meta.modified())
        .ok()?;
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((cached_path, cached_time, catalog)) = cache.as_ref()
        && *cached_path == path
        && *cached_time == modified
    {
        return Some(catalog.clone());
    }
    let text = std::fs::read_to_string(&path).ok()?;
    let catalog: KevCatalog = serde_json::from_str(&text).ok()?;
    let catalog = Arc::new(catalog);
    *cache = Some((path, modified, catalog.clone()));
    Some(catalog)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed() -> serde_json::Value {
        serde_json::json!({
            "title": "CISA Catalog of Known Exploited Vulnerabilities",
            "catalogVersion": "2026.12.15",
            "count": 3,
            "vulnerabilities": [
                {
                    "cveID": "CVE-2021-41773",
                    "vendorProject": "Apache",
                    "product": "HTTP Server",
                    "vulnerabilityName": "Apache HTTP Server Path Traversal Vulnerability",
                    "dateAdded": "2021-11-03",
                    "requiredAction": "Apply updates per vendor instructions.",
                    "knownRansomwareCampaignUse": "Known"
                },
                {
                    "cveID": "cve-2017-7269",
                    "vendorProject": "Microsoft",
                    "product": "IIS",
                    "vulnerabilityName": "IIS WebDAV Buffer Overflow",
                    "dateAdded": "2021-11-03",
                    "knownRansomwareCampaignUse": "Unknown"
                },
                { "vendorProject": "No CVE" }
            ]
        })
    }

    #[test]
    fn reads_the_catalog_without_cisas_instructions() {
        let catalog = KevCatalog::from_cisa(&feed(), Utc::now());
        assert_eq!(catalog.version.as_deref(), Some("2026.12.15"));
        assert_eq!(catalog.entries.len(), 2);
        let apache = catalog.get("cve-2021-41773").unwrap();
        assert!(apache.ransomware);
        assert_eq!(apache.product, "HTTP Server");
        assert!(!catalog.get("CVE-2017-7269").unwrap().ransomware);
        let saved = serde_json::to_string(&catalog).unwrap();
        assert!(!saved.contains("Apply updates"), "no fixing instructions");
    }

    #[test]
    fn tags_only_findings_with_listed_cves() {
        let catalog = KevCatalog::from_cisa(&feed(), Utc::now());
        let mut listed = Finding::automated("stack.vulnerable", Some("apache"), "Apache 2.4.49");
        listed.description = "CVE-2021-42013 and CVE-2021-41773.".into();
        let mut unlisted = Finding::automated("libraries.vulnerable", Some("x"), "x");
        unlisted.description = "CVE-2020-11022".into();
        unlisted.known_exploited = vec!["CVE-2020-11022".into()];
        let mut findings = [listed, unlisted];
        tag(&mut findings, &catalog);
        assert_eq!(findings[0].known_exploited, ["CVE-2021-41773"]);
        assert!(
            findings[1].known_exploited.is_empty(),
            "a stale tag is removed"
        );
    }
}
