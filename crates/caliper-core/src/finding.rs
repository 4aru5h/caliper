use caliper_cvss::{BaseVector, Score, Severity};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::Location;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Reported by the [`Check`](crate::Check) with this ID.
    Automated { check_id: String },
    /// Written by the auditor.
    Manual,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Not reviewed yet.
    #[default]
    Open,
    Confirmed,
    /// A false positive or accepted risk, left out of reports.
    Dismissed,
}

/// What the latest usable scan of the site says about a finding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    /// Reported by it, or added by hand.
    #[default]
    Found,
    /// Not reported, but the scan didn't look everywhere the issue was seen.
    /// It may still be there, so reports keep it.
    NotChecked,
    /// Not reported, although the scan looked where the issue was seen.
    Gone,
}

/// Where a finding was seen, and what was seen there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    #[serde(rename = "url")]
    pub location: Location,
    /// Pass any credential through [`mask_secret`] first.
    pub detail: String,
    /// Added by the auditor, so a rescan keeps it.
    pub manual: bool,
}

impl Evidence {
    pub fn automated(location: impl Into<Location>, detail: impl Into<String>) -> Self {
        Self {
            location: location.into(),
            detail: detail.into(),
            manual: false,
        }
    }

    pub fn manual(location: impl Into<Location>, detail: impl Into<String>) -> Self {
        Self {
            location: location.into(),
            detail: detail.into(),
            manual: true,
        }
    }
}

/// One issue, however many pages it affects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stays the same across rescans, which is how edits are carried over.
    ///
    /// Recording a scan adds the asset to it, as several websites in a
    /// project can have the same issue.
    pub id: String,
    /// What it was reported for: the origin of a website, `dns:` and a
    /// domain, or `net:` and a range. Absent for manual findings, which apply
    /// to the whole project.
    pub asset: Option<String>,
    pub source: Source,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remediation: String,
    pub references: Vec<String>,
    /// The CWE number, such as 79 for cross-site scripting.
    pub cwe: Option<u32>,
    /// Absent for informational findings.
    pub cvss: Option<BaseVector>,
    pub status: Status,
    pub evidence: Vec<Evidence>,
    /// The auditor changed the text or score, so a rescan must not replace it.
    pub edited: bool,
    pub presence: Presence,
    /// When it was last added or, if it is gone, when it was found to be gone.
    pub since: DateTime<Utc>,
}

impl Finding {
    /// A finding reported by a check.
    ///
    /// Use `key` when one check can report several distinct issues, such as
    /// one per outdated library. It must not change between scans. Findings
    /// with the same check and key are merged when the scan is recorded.
    pub fn automated(check_id: &str, key: Option<&str>, title: impl Into<String>) -> Self {
        let id = match key {
            Some(key) => format!("{check_id}#{key}"),
            None => check_id.to_owned(),
        };
        let source = Source::Automated {
            check_id: check_id.to_owned(),
        };
        Self::blank(id, source, title.into())
    }

    pub(crate) fn manual(number: u32, title: String) -> Self {
        Self::blank(format!("manual-{number}"), Source::Manual, title)
    }

    fn blank(id: String, source: Source, title: String) -> Self {
        Self {
            id,
            asset: None,
            source,
            title,
            description: String::new(),
            remediation: String::new(),
            references: Vec::new(),
            cwe: None,
            cvss: None,
            status: Status::Open,
            evidence: Vec::new(),
            edited: false,
            presence: Presence::Found,
            since: Utc::now(),
        }
    }

    pub fn score(&self) -> Score {
        self.cvss.map_or(Score::ZERO, |vector| vector.score())
    }

    /// [`Severity::None`] means the finding is informational.
    pub fn severity(&self) -> Severity {
        self.score().severity()
    }

    /// The distinct places in the evidence, in the order first seen.
    pub fn locations(&self) -> Vec<&Location> {
        let mut locations = Vec::new();
        for evidence in &self.evidence {
            if !locations.contains(&&evidence.location) {
                locations.push(&evidence.location);
            }
        }
        locations
    }

    /// The check and key, such as `headers.csp#missing`, without the asset.
    pub fn kind(&self) -> &str {
        match &self.asset {
            Some(asset) => self
                .id
                .strip_suffix(asset.as_str())
                .and_then(|id| id.strip_suffix('@'))
                .unwrap_or(&self.id),
            None => &self.id,
        }
    }

    /// Whether `looked_at` holds for every place where a scan saw this.
    pub(crate) fn seen_only_where(&self, looked_at: impl Fn(&Location) -> bool) -> bool {
        let mut seen = self.evidence.iter().filter(|item| !item.manual).peekable();
        seen.peek().is_some() && seen.all(|item| looked_at(&item.location))
    }
}

/// Shortens a credential to something recognizable but unusable.
///
/// Shows the first four characters, or none if that would reveal a large
/// part of a short secret.
pub fn mask_secret(secret: &str) -> String {
    if secret.chars().count() < 16 {
        return "[redacted]".to_owned();
    }
    let visible: String = secret.chars().take(4).collect();
    format!("{visible}...[redacted]")
}
