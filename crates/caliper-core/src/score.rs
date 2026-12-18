//! A security posture score: 0 to 100, a grade from A+ to F, and five
//! pillars that say where the score was lost.
//!
//! The score is worked out from the findings alone, with fixed weights, so
//! the same findings always give the same score. It is a summary for
//! people, not a measure of risk in itself: every finding still has its own
//! CVSS score.
//!
//! Each pillar starts at 100 and loses points for its open findings, the
//! worst first and each later one counting less, so ten small problems
//! never outweigh one serious one. The overall score is a weighted average
//! of the pillars that were assessed, held within 30 points of the weakest
//! one. Two kinds of finding cap the grade however good the rest is: a
//! vulnerability CISA lists as exploited in real attacks, and a critical
//! exposure of credentials or secrets. One caps it at D, more than one at F.

use caliper_cvss::Severity;
use serde::Serialize;

use crate::{AssessmentProject, Finding, Presence, Status};

/// Where a finding counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Pillar {
    Transport,
    Application,
    Exposure,
    Email,
    Software,
}

impl Pillar {
    pub const ALL: [Pillar; 5] = [
        Pillar::Transport,
        Pillar::Application,
        Pillar::Exposure,
        Pillar::Email,
        Pillar::Software,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Pillar::Transport => "Transport & TLS",
            Pillar::Application => "Application Hardening",
            Pillar::Exposure => "Secrets & Exposure",
            Pillar::Email => "Email & Brand",
            Pillar::Software => "Software & Supply Chain",
        }
    }

    /// How much the pillar weighs in the overall score, out of 100.
    fn weight(self) -> u32 {
        match self {
            Pillar::Transport => 15,
            Pillar::Application => 20,
            Pillar::Exposure => 30,
            Pillar::Email => 15,
            Pillar::Software => 20,
        }
    }

    /// The pillar a finding counts in, from its check.
    pub fn of(finding: &Finding) -> Pillar {
        let kind = finding.kind();
        let rules: &[(&[&str], Pillar)] = &[
            (
                &[
                    "tls.*",
                    "transport.*",
                    "headers.hsts-missing*",
                    "network.cleartext-*",
                    "network.plain-login*",
                    "network.certificate*",
                ],
                Pillar::Transport,
            ),
            (
                &[
                    "libraries.*",
                    "stack.*",
                    "wordpress.vulnerable*",
                    "wordpress.outdated*",
                    "wordpress.withdrawn*",
                    "subresources.*",
                    "network.outdated*",
                ],
                Pillar::Software,
            ),
            (
                &[
                    "exposure.*",
                    "scripts.*",
                    "cloud.*",
                    "api.*",
                    "site.*",
                    "wordpress.user-list*",
                    "wordpress.xmlrpc*",
                    "dns.takeover*",
                    "subdomains.*",
                    "network.database*",
                    "network.open-database*",
                    "network.docker-api*",
                    "network.etcd*",
                    "network.exposed-dashboard*",
                    "network.file-sharing*",
                    "network.directory*",
                    "network.remote-access*",
                ],
                Pillar::Exposure,
            ),
            (&["email.*", "dns.*"], Pillar::Email),
        ];
        rules
            .iter()
            .find(|(patterns, _)| patterns.iter().any(|p| crate::chains::matches(p, kind)))
            .map_or(Pillar::Application, |(_, pillar)| *pillar)
    }
}

/// A letter for the score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Grade {
    /// 95 or more, with nothing open above Low.
    APlus,
    A,
    B,
    C,
    D,
    F,
}

impl Grade {
    pub fn label(self) -> &'static str {
        match self {
            Grade::APlus => "A+",
            Grade::A => "A",
            Grade::B => "B",
            Grade::C => "C",
            Grade::D => "D",
            Grade::F => "F",
        }
    }

    /// The grade for `score`. A+ also needs nothing open above Low.
    pub fn of(score: u8, worst: Severity) -> Grade {
        match score {
            95.. if worst <= Severity::Low => Grade::APlus,
            90.. => Grade::A,
            80..=89 => Grade::B,
            70..=79 => Grade::C,
            60..=69 => Grade::D,
            _ => Grade::F,
        }
    }

    /// A word for the grade, for people who don't read letters as grades.
    pub fn meaning(self) -> &'static str {
        match self {
            Grade::APlus => "Excellent",
            Grade::A => "Strong",
            Grade::B => "Good",
            Grade::C => "Fair",
            Grade::D => "Weak",
            Grade::F => "Critical",
        }
    }
}

impl std::fmt::Display for Grade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// One pillar's score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PillarScore {
    pub pillar: Pillar,
    /// `None` if nothing this pillar covers was scanned.
    pub score: Option<u8>,
    /// Open findings that count in it.
    pub findings: usize,
}

/// Why the grade is lower than the score alone would make it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cap {
    /// The highest grade allowed.
    pub grade: Grade,
    /// Open findings with a vulnerability CISA lists as exploited.
    pub known_exploited: usize,
    /// Open critical exposures of credentials or secrets.
    pub critical_secrets: usize,
}

impl Cap {
    /// What capped the grade, in words.
    pub fn reason(&self) -> String {
        let mut parts = Vec::new();
        if self.known_exploited > 0 {
            parts.push(count(
                self.known_exploited,
                "open finding involves a vulnerability that is actively exploited in the wild (CISA KEV)",
                "open findings involve vulnerabilities that are actively exploited in the wild (CISA KEV)",
            ));
        }
        if self.critical_secrets > 0 {
            parts.push(count(
                self.critical_secrets,
                "critical exposure of credentials or secrets is open",
                "critical exposures of credentials or secrets are open",
            ));
        }
        format!("Grade capped at {}: {}.", self.grade, parts.join(", and "))
    }
}

/// The posture of a set of findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Posture {
    /// 0 to 100.
    pub score: u8,
    pub grade: Grade,
    pub pillars: Vec<PillarScore>,
    /// Set if a finding held the grade down.
    pub cap: Option<Cap>,
    /// Open findings counted.
    pub findings: usize,
}

impl Posture {
    pub fn pillar(&self, pillar: Pillar) -> Option<&PillarScore> {
        self.pillars.iter().find(|score| score.pillar == pillar)
    }
}

/// What was scanned, which decides the pillars that can be scored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Coverage {
    pub website: bool,
    pub domain: bool,
    pub network: bool,
}

impl Coverage {
    fn assesses(self, pillar: Pillar) -> bool {
        match pillar {
            Pillar::Transport | Pillar::Exposure | Pillar::Software => self.website || self.network,
            Pillar::Application => self.website,
            Pillar::Email => self.domain,
        }
    }
}

/// Points a finding takes from its pillar before the later ones count less.
fn penalty(finding: &Finding) -> u32 {
    let base = match finding.severity() {
        Severity::Critical => 45,
        Severity::High => 28,
        Severity::Medium => 12,
        Severity::Low => 4,
        Severity::None => 0,
    };
    if finding.is_known_exploited() {
        base * 3 / 2
    } else {
        base
    }
}

/// Whether the finding exposes credentials or secrets, and is critical.
/// Kinds that leak credentials or secrets.
pub(crate) const SECRETS: &[&str] = &[
    "scripts.hardcoded-secret*",
    "scripts.hydration-leak#secret",
    "scripts.jwt#privileged-claims",
    "exposure.files#env",
    "exposure.files#aws-credentials",
    "exposure.files#wp-config-backup",
    "exposure.files#config-backup",
    "exposure.files#git",
    "exposure.files#sftp-config",
    "exposure.files#ssh-private-key",
    "exposure.files#npmrc",
    "exposure.files#shell-history",
    "exposure.files#backup",
    "exposure.files#htpasswd",
    "exposure.files#actuator",
    "exposure.files#docker-compose",
    "exposure.files#debug-dashboard",
    "cloud.supabase-service-role*",
];

fn is_critical_secret(finding: &Finding) -> bool {
    let kind = finding.kind();
    finding.severity() == Severity::Critical
        && (SECRETS.iter().any(|p| crate::chains::matches(p, kind))
            || finding.cwe == Some(798)
            || finding.cwe == Some(522))
}

/// Whether a finding counts: it is still reported, or not yet rechecked,
/// and nobody dismissed it.
pub fn is_open(finding: &Finding) -> bool {
    finding.presence != Presence::Gone && finding.status != Status::Dismissed
}

/// The posture of `findings`, which should be the open ones. `None` if
/// nothing was scanned and there are no findings to score.
pub fn posture<'a>(
    findings: impl IntoIterator<Item = &'a Finding>,
    coverage: Coverage,
) -> Option<Posture> {
    let findings: Vec<&Finding> = findings.into_iter().collect();
    let mut pillars = Vec::new();
    for pillar in Pillar::ALL {
        let mine: Vec<&Finding> = findings
            .iter()
            .copied()
            .filter(|finding| Pillar::of(finding) == pillar)
            .collect();
        if !coverage.assesses(pillar) && mine.is_empty() {
            pillars.push(PillarScore {
                pillar,
                score: None,
                findings: 0,
            });
            continue;
        }
        let mut penalties: Vec<u32> = mine.iter().map(|finding| penalty(finding)).collect();
        penalties.sort_unstable_by(|a, b| b.cmp(a));
        // In thousandths of a point: the n-th worst counts 1/n.
        let lost: u32 = penalties
            .iter()
            .enumerate()
            .map(|(index, points)| points * 1000 / (index as u32 + 1))
            .sum();
        let score = 100_000u32.saturating_sub(lost).div_ceil(1000);
        pillars.push(PillarScore {
            pillar,
            score: Some(u8::try_from(score).unwrap_or(100)),
            findings: mine.len(),
        });
    }

    let scored: Vec<(Pillar, u32)> = pillars
        .iter()
        .filter_map(|p| Some((p.pillar, u32::from(p.score?))))
        .collect();
    if scored.is_empty() {
        return None;
    }
    let weights: u32 = scored.iter().map(|(pillar, _)| pillar.weight()).sum();
    let weighted: u32 = scored
        .iter()
        .map(|(pillar, score)| pillar.weight() * score)
        .sum();
    let average = (weighted + weights / 2) / weights;
    let weakest = scored.iter().map(|(_, score)| *score).min().unwrap_or(0);
    let mut score = average.min(weakest + 30).min(100) as u8;

    let known_exploited = findings.iter().filter(|f| f.is_known_exploited()).count();
    let critical_secrets = findings
        .iter()
        .filter(|f| is_critical_secret(f) && !f.is_known_exploited())
        .count();
    let worst = findings
        .iter()
        .map(|finding| finding.severity())
        .max()
        .unwrap_or(Severity::None);
    let mut grade = Grade::of(score, worst);
    let mut cap = None;
    let capping = known_exploited + critical_secrets;
    if capping > 0 {
        let (most, ceiling) = if capping > 1 {
            (Grade::F, 59)
        } else {
            (Grade::D, 69)
        };
        if grade < most {
            grade = most;
            score = score.min(ceiling);
        }
        cap = Some(Cap {
            grade: most,
            known_exploited,
            critical_secrets,
        });
    }
    Some(Posture {
        score,
        grade,
        pillars,
        cap,
        findings: findings.len(),
    })
}

impl AssessmentProject {
    /// What has been scanned.
    pub fn coverage(&self) -> Coverage {
        Coverage {
            website: self.websites.iter().any(|w| w.scan.is_some()),
            domain: self.domains.iter().any(|d| d.scan.is_some()),
            network: self.networks.iter().any(|n| n.scan.is_some()),
        }
    }

    /// The posture now: the findings that are still open.
    pub fn posture(&self) -> Option<Posture> {
        posture(self.findings.iter().filter(|f| is_open(f)), self.coverage())
    }

    /// The posture before any fixes: every finding found, open or fixed,
    /// that nobody dismissed.
    pub fn posture_before(&self) -> Option<Posture> {
        let found = self
            .findings
            .iter()
            .filter(|finding| finding.status != Status::Dismissed);
        posture(found, self.coverage())
    }

    /// The posture of one asset, by its ID, from its own open findings.
    pub fn asset_posture(&self, asset: &str) -> Option<Posture> {
        let coverage = match self.asset(asset)? {
            crate::Asset::Website(w) => Coverage {
                website: w.scan.is_some(),
                ..Coverage::default()
            },
            crate::Asset::Domain(d) => Coverage {
                domain: d.scan.is_some(),
                ..Coverage::default()
            },
            crate::Asset::Network(n) => Coverage {
                network: n.scan.is_some(),
                ..Coverage::default()
            },
        };
        let mine = self
            .findings
            .iter()
            .filter(|f| is_open(f) && f.asset.as_deref() == Some(asset));
        posture(mine, coverage)
    }
}

fn count(number: usize, one: &str, many: &str) -> String {
    format!("{number} {}", if number == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRITICAL: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
    const HIGH: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
    const MEDIUM: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N";
    const LOW: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N";

    fn finding(id: &str, vector: Option<&str>) -> Finding {
        let (check, key) = match id.split_once('#') {
            Some((check, key)) => (check, Some(key)),
            None => (id, None),
        };
        Finding {
            cvss: vector.map(|v| v.parse().unwrap()),
            ..Finding::automated(check, key, id)
        }
    }

    fn everything() -> Coverage {
        Coverage {
            website: true,
            domain: true,
            network: false,
        }
    }

    #[test]
    fn findings_land_in_their_pillars() {
        let pillar = |id| Pillar::of(&finding(id, None));
        assert_eq!(pillar("tls.posture#legacy-protocol"), Pillar::Transport);
        assert_eq!(pillar("headers.hsts-missing"), Pillar::Transport);
        assert_eq!(pillar("headers.csp#missing"), Pillar::Application);
        assert_eq!(pillar("cookies.flags#session"), Pillar::Application);
        assert_eq!(pillar("exposure.files#env"), Pillar::Exposure);
        assert_eq!(pillar("scripts.hardcoded-secret#stripe"), Pillar::Exposure);
        assert_eq!(pillar("email.dmarc#missing"), Pillar::Email);
        assert_eq!(pillar("dns.caa"), Pillar::Email);
        assert_eq!(pillar("dns.takeover#shop"), Pillar::Exposure);
        assert_eq!(pillar("libraries.vulnerable#jquery"), Pillar::Software);
        assert_eq!(pillar("wordpress.vulnerable#core"), Pillar::Software);
        assert_eq!(pillar("wordpress.user-list"), Pillar::Exposure);
        assert_eq!(pillar("manual-1"), Pillar::Application);
    }

    #[test]
    fn a_clean_scan_is_an_a_plus_and_the_same_findings_give_the_same_score() {
        let clean = posture([], everything()).unwrap();
        assert_eq!((clean.score, clean.grade), (100, Grade::APlus));
        assert!(clean.cap.is_none());

        let findings = [
            finding("headers.csp#missing", Some(MEDIUM)),
            finding("cookies.flags", Some(LOW)),
            finding("email.dmarc#missing", Some(MEDIUM)),
        ];
        let once = posture(&findings, everything()).unwrap();
        let reversed: Vec<_> = findings.iter().rev().collect();
        assert_eq!(posture(reversed, everything()).unwrap(), once);
        assert!(once.score < 100 && once.score >= 80, "{}", once.score);
        assert_eq!(once.pillar(Pillar::Application).unwrap().findings, 2);
        assert_eq!(once.pillar(Pillar::Application).unwrap().score, Some(86));
    }

    #[test]
    fn unscanned_pillars_are_not_assessed() {
        let website_only = Coverage {
            website: true,
            ..Coverage::default()
        };
        let score = posture([], website_only).unwrap();
        assert_eq!(score.pillar(Pillar::Email).unwrap().score, None);
        assert_eq!(score.pillar(Pillar::Transport).unwrap().score, Some(100));
        assert!(posture([], Coverage::default()).is_none());
    }

    #[test]
    fn later_findings_count_less_than_the_first() {
        let one = [finding("headers.csp#missing", Some(HIGH))];
        let many: Vec<Finding> = (0..10)
            .map(|n| finding(&format!("headers.x{n}"), Some(LOW)))
            .collect();
        let one = posture(&one, everything()).unwrap();
        let many = posture(&many, everything()).unwrap();
        let application = |p: &Posture| p.pillar(Pillar::Application).unwrap().score.unwrap();
        assert!(
            application(&many) > application(&one),
            "ten lows beat one high"
        );
    }

    #[test]
    fn good_headers_never_mask_an_exploited_vulnerability_or_a_leaked_secret() {
        let mut exploited = finding("stack.vulnerable#apache", Some(MEDIUM));
        exploited.known_exploited = vec!["CVE-2021-41773".into()];
        let one = posture([&exploited], everything()).unwrap();
        assert_eq!(one.grade, Grade::D);
        assert!(one.score <= 69);
        assert!(one.cap.as_ref().unwrap().reason().contains("CISA KEV"));

        let secret = finding("scripts.hardcoded-secret#stripe", Some(CRITICAL));
        let both = posture([&exploited, &secret], everything()).unwrap();
        assert_eq!(both.grade, Grade::F);
        assert!(both.score <= 59);
        let cap = both.cap.unwrap();
        assert_eq!((cap.known_exploited, cap.critical_secrets), (1, 1));

        // Password files, settings endpoints and compose files leak secrets too.
        for kind in [
            "exposure.files#htpasswd",
            "exposure.files#actuator",
            "exposure.files#docker-compose",
            "exposure.files#backup",
        ] {
            let leak = finding(kind, Some(CRITICAL));
            let capped = posture([&leak], everything()).unwrap();
            assert_eq!(capped.cap.unwrap().critical_secrets, 1, "{kind}");
        }

        // A low-severity secret rule doesn't cap.
        let identifier = finding("scripts.hardcoded-secret#razorpay-key-id", None);
        assert!(posture([&identifier], everything()).unwrap().cap.is_none());
    }

    #[test]
    fn grades_follow_the_bands() {
        assert_eq!(Grade::of(100, Severity::Low), Grade::APlus);
        assert_eq!(Grade::of(97, Severity::Medium), Grade::A);
        assert_eq!(Grade::of(85, Severity::None), Grade::B);
        assert_eq!(Grade::of(70, Severity::None), Grade::C);
        assert_eq!(Grade::of(60, Severity::None), Grade::D);
        assert_eq!(Grade::of(59, Severity::None), Grade::F);
    }
}
