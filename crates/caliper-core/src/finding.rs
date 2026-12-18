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
    /// The CVEs behind it that CISA lists as exploited in real attacks, from
    /// its Known Exploited Vulnerabilities catalog. Worked out at each scan,
    /// so an edit by the auditor never hides it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_exploited: Vec<String>,
    /// When a scan first reported it, or it was added by hand. Absent in
    /// projects saved before this was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<DateTime<Utc>>,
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
        let mut finding = Self::blank(format!("manual-{number}"), Source::Manual, title);
        finding.first_seen = Some(finding.since);
        finding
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
            known_exploited: Vec::new(),
            first_seen: None,
        }
    }

    /// The CVE numbers it mentions, such as CVE-2021-41773, in the order
    /// first seen. Read from its title, description and references.
    pub fn cves(&self) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        let texts = [self.title.as_str(), self.description.as_str()]
            .into_iter()
            .chain(self.references.iter().map(String::as_str));
        for text in texts {
            for cve in cve_numbers(text) {
                if !found.contains(&cve) {
                    found.push(cve);
                }
            }
        }
        found
    }

    /// Whether CISA lists one of its CVEs as exploited in real attacks.
    pub fn is_known_exploited(&self) -> bool {
        !self.known_exploited.is_empty()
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

/// Finds `CVE-YYYY-NNNN` numbers in text, in upper case. The number part has
/// four to seven digits, as the CVE program allows.
fn cve_numbers(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut index = 0;
    while index + 13 <= bytes.len() {
        let rest = &bytes[index..];
        let starts = rest[..4].eq_ignore_ascii_case(b"cve-")
            // Not part of a longer word, such as `XCVE-`.
            && (index == 0 || !bytes[index - 1].is_ascii_alphanumeric())
            && rest[4..8].iter().all(u8::is_ascii_digit)
            && rest[8] == b'-';
        if starts {
            let digits = rest[9..].iter().take_while(|b| b.is_ascii_digit()).count();
            let after = rest.get(9 + digits);
            if (4..=7).contains(&digits) && !after.is_some_and(u8::is_ascii_alphanumeric) {
                let year = String::from_utf8_lossy(&rest[4..8]);
                let number = String::from_utf8_lossy(&rest[9..9 + digits]);
                found.push(format!("CVE-{year}-{number}"));
                index += 9 + digits;
                continue;
            }
        }
        index += 1;
    }
    found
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_cve_numbers_in_any_text() {
        let mut finding = Finding::automated("x", None, "jQuery 1.8 (cve-2020-11022)");
        finding.description = "See CVE-2020-11023, CVE-2020-11022 and XCVE-2019-0001. \
                               Not CVE-20-1, CVE-2021-123 or CVE-2021-12345678. Ünïcode cvé."
            .into();
        finding.references = vec!["https://nvd.nist.gov/vuln/detail/CVE-2019-11358".into()];
        assert_eq!(
            finding.cves(),
            ["CVE-2020-11022", "CVE-2020-11023", "CVE-2019-11358"]
        );
        assert!(cve_numbers("ends with CVE-2024-6387").contains(&"CVE-2024-6387".to_owned()));
        assert!(cve_numbers("c\u{e9}ve-2024-6387 \u{2014}").is_empty());
    }
}
