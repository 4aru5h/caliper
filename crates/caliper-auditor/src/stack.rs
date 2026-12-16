//! Server software versions with well-known, serious vulnerabilities.
//!
//! The table below is small and written by hand: each entry is a published
//! CVE with its CVSS 3.1 vector from NVD or the vendor, for versions that a
//! site or a service banner states. Version numbers say nothing about fixes
//! that a Linux distribution backported, so findings ask for confirmation.
//! Whether a CVE is exploited in real attacks comes from CISA's catalog, see
//! [`crate::kev`], never from this table.

use caliper_core::{
    Check, Evidence, Finding, Location, NetworkSnapshot, ScanSnapshot, ScanTarget, Software,
    SoftwareKind,
};

use crate::wordpress::compare_versions;

/// Versions from `introduced` on, up to but not including `fixed`, or up to
/// and including `last`.
#[derive(Debug, Clone, Copy)]
pub struct Range {
    pub introduced: &'static str,
    pub fixed: Option<&'static str>,
    pub last: Option<&'static str>,
}

const fn until(introduced: &'static str, fixed: &'static str) -> Range {
    Range {
        introduced,
        fixed: Some(fixed),
        last: None,
    }
}

const fn through(introduced: &'static str, last: &'static str) -> Range {
    Range {
        introduced,
        fixed: None,
        last: Some(last),
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Advisory {
    /// As in [`crate::kev`] and `caliper_crawler::fingerprint`.
    pub slug: &'static str,
    pub cve: &'static str,
    pub title: &'static str,
    pub vector: &'static str,
    pub ranges: &'static [Range],
    /// Said in the finding when it only applies in some set-ups.
    pub condition: Option<&'static str>,
}

pub const ADVISORIES: &[Advisory] = &[
    Advisory {
        slug: "apache",
        cve: "CVE-2021-41773",
        title: "Path traversal lets anyone read files outside the web folder",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        ranges: &[through("2.4.49", "2.4.49")],
        condition: None,
    },
    Advisory {
        slug: "apache",
        cve: "CVE-2021-42013",
        title: "Path traversal that can lead to running commands on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[through("2.4.49", "2.4.50")],
        condition: None,
    },
    Advisory {
        slug: "iis",
        cve: "CVE-2017-7269",
        title: "Buffer overflow in the WebDAV service lets anyone run code on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[through("6.0", "6.0")],
        condition: Some("It applies when WebDAV is turned on."),
    },
    Advisory {
        slug: "drupal",
        cve: "CVE-2018-7600",
        title: "\"Drupalgeddon 2\": anyone can run code on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[
            until("6.0", "7.58"),
            until("8.0.0", "8.3.9"),
            until("8.4.0", "8.4.6"),
            until("8.5.0", "8.5.1"),
        ],
        condition: None,
    },
    Advisory {
        slug: "php",
        cve: "CVE-2019-11043",
        title: "Memory corruption in PHP-FPM lets anyone run code on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[
            until("7.1.0", "7.1.33"),
            until("7.2.0", "7.2.24"),
            until("7.3.0", "7.3.11"),
        ],
        condition: Some("It applies when PHP-FPM runs behind nginx with a particular setting."),
    },
    Advisory {
        slug: "grafana",
        cve: "CVE-2021-43798",
        title: "Path traversal lets anyone read files on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        ranges: &[
            until("8.0.0", "8.0.7"),
            until("8.1.0", "8.1.8"),
            until("8.2.0", "8.2.7"),
            until("8.3.0", "8.3.1"),
        ],
        condition: None,
    },
    Advisory {
        slug: "phpmyadmin",
        cve: "CVE-2018-12613",
        title: "Logged-in users can include files and run code on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[until("4.8.0", "4.8.2")],
        condition: None,
    },
    Advisory {
        slug: "nextjs",
        cve: "CVE-2025-29927",
        title: "A request header lets anyone skip the checks in middleware, such as logins",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        ranges: &[
            until("11.1.4", "12.3.5"),
            until("13.0.0", "13.5.9"),
            until("14.0.0", "14.2.25"),
            until("15.0.0", "15.2.3"),
        ],
        condition: Some(
            "It applies when the site relies on Next.js middleware for access checks and runs it itself, rather than on a host such as Vercel.",
        ),
    },
    Advisory {
        slug: "openssh",
        cve: "CVE-2024-6387",
        title: "\"regreSSHion\": a race condition can let anyone run code as root",
        vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[until("0.0", "4.4"), until("8.5", "9.8")],
        condition: Some("It applies to Linux systems that use glibc."),
    },
];

/// How many numbers a version has, such as 3 for `2.4.49` and 2 for `8.9p1`.
fn precision(version: &str) -> usize {
    version
        .split(['.', '-'])
        .take_while(|part| part.starts_with(|c: char| c.is_ascii_digit()))
        .count()
}

impl Range {
    /// Whether `version` is in the range. A version that states fewer
    /// numbers than the range's bounds, such as `7` against `7.58`, says
    /// too little to tell.
    pub fn contains(&self, version: &str) -> bool {
        let bounds = [Some(self.introduced), self.fixed, self.last];
        let needed = bounds
            .iter()
            .flatten()
            .map(|b| precision(b))
            .max()
            .unwrap_or(1);
        if precision(version) < needed {
            return false;
        }
        if compare_versions(version, self.introduced).is_lt() {
            return false;
        }
        match (self.fixed, self.last) {
            (Some(fixed), _) => compare_versions(version, fixed).is_lt(),
            (None, Some(last)) => !compare_versions(version, last).is_gt(),
            (None, None) => true,
        }
    }
}

/// The advisories that apply to a version of a piece of software.
pub fn affecting(slug: &str, version: &str) -> Vec<&'static Advisory> {
    ADVISORIES
        .iter()
        .filter(|advisory| advisory.slug == slug)
        .filter(|advisory| advisory.ranges.iter().any(|range| range.contains(version)))
        .collect()
}

/// What people call the software with this slug.
fn name(slug: &str) -> &str {
    match slug {
        "apache" => "Apache HTTP Server",
        "iis" => "Microsoft IIS",
        "drupal" => "Drupal",
        "php" => "PHP",
        "grafana" => "Grafana",
        "phpmyadmin" => "phpMyAdmin",
        "nextjs" => "Next.js",
        "openssh" => "OpenSSH",
        other => other,
    }
}

/// A finding about one piece of software, seen at `location`.
fn finding(slug: &str, key: &str, version: &str, location: Location, how: &str) -> Option<Finding> {
    let mut advisories = affecting(slug, version);
    if advisories.is_empty() {
        return None;
    }
    advisories.sort_by_key(|advisory| {
        let score = advisory
            .vector
            .parse::<caliper_core::cvss::BaseVector>()
            .map(|vector| vector.score())
            .ok();
        std::cmp::Reverse(score)
    });
    let name = name(slug);
    let mut finding = Finding::automated(
        "stack.vulnerable",
        Some(key),
        format!("{name} {version} has known vulnerabilities"),
    );
    let listed: Vec<String> = advisories
        .iter()
        .map(|advisory| {
            let condition = advisory
                .condition
                .map(|condition| format!(" {condition}"))
                .unwrap_or_default();
            format!("{}: {}.{condition}", advisory.cve, advisory.title)
        })
        .collect();
    finding.description = format!(
        "The server states that it runs {name} {version}. Published vulnerabilities affect that version, and attackers scan the internet for servers that still have them. Some vendors and Linux distributions fix these problems without changing the version number, so someone should confirm the installed version and its patches. The score is that of the most severe one.\n\n{}",
        listed.join("\n\n")
    );
    finding.cwe = Some(1395);
    finding.cvss = advisories[0].vector.parse().ok();
    finding.references = advisories
        .iter()
        .map(|advisory| format!("https://nvd.nist.gov/vuln/detail/{}", advisory.cve))
        .collect();
    finding.evidence = vec![Evidence::automated(
        location,
        format!("Version {version}, from {how}"),
    )];
    Some(finding)
}

/// Web software with published vulnerabilities, from what the site states.
pub struct StackVulnerabilityCheck;

impl Check for StackVulnerabilityCheck {
    fn id(&self) -> &'static str {
        "stack.vulnerable"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        scan.software
            .iter()
            .filter(|software| software.kind == SoftwareKind::Technology)
            .filter_map(
                |Software {
                     slug,
                     version,
                     seen_at,
                     how,
                     ..
                 }| {
                    finding(slug, slug, version.as_deref()?, seen_at.clone().into(), how)
                },
            )
            .collect()
    }
}

/// The OpenSSH version in an SSH greeting, such as `8.9p1` in
/// `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6`.
pub fn openssh_version(banner: &str) -> Option<&str> {
    let start = banner.find("OpenSSH_")? + "OpenSSH_".len();
    let rest = &banner[start..];
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.'))
        .unwrap_or(rest.len());
    let version = &rest[..end];
    version
        .starts_with(|c: char| c.is_ascii_digit())
        .then_some(version)
}

/// Network services with published vulnerabilities, from their greetings.
pub fn network_findings(scan: &NetworkSnapshot) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    for device in &scan.devices {
        for service in &device.services {
            let Some(version) = service.banner.as_deref().and_then(openssh_version) else {
                continue;
            };
            let location = Location::Port {
                address: device.address,
                port: service.port,
            };
            // One finding per version, as each has its own title.
            let key = format!("openssh-{version}");
            let Some(found) = finding("openssh", &key, version, location, "its greeting") else {
                continue;
            };
            match findings.iter_mut().find(|known| known.id == found.id) {
                Some(known) => known.evidence.extend(found.evidence),
                None => findings.push(found),
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::cvss::Severity;
    use caliper_core::{Device, Service};
    use chrono::Utc;

    #[test]
    fn ranges_need_enough_of_the_version_to_tell() {
        assert_eq!(affecting("apache", "2.4.49").len(), 2);
        assert_eq!(affecting("apache", "2.4.50").len(), 1);
        assert!(affecting("apache", "2.4.51").is_empty());
        assert!(affecting("apache", "2.4").is_empty());
        assert!(affecting("drupal", "7").is_empty(), "a major version alone");
        assert_eq!(affecting("drupal", "7.57").len(), 1);
        assert!(affecting("drupal", "7.58").is_empty());
        assert_eq!(affecting("openssh", "8.9p1").len(), 1);
        assert!(affecting("openssh", "9.8p1").is_empty());
        assert!(affecting("openssh", "7.4p1").is_empty());
        assert_eq!(affecting("nextjs", "14.2.24").len(), 1);
        assert!(affecting("nextjs", "14.2.25").is_empty());
        assert_eq!(affecting("iis", "6.0").len(), 1);
        assert!(affecting("iis", "10.0").is_empty());
        for advisory in ADVISORIES {
            assert!(
                advisory
                    .vector
                    .parse::<caliper_core::cvss::BaseVector>()
                    .is_ok(),
                "{}",
                advisory.cve
            );
        }
    }

    #[test]
    fn reports_web_software_and_ssh_greetings() {
        let software = Software {
            kind: SoftwareKind::Technology,
            slug: "apache".into(),
            version: Some("2.4.49".into()),
            seen_at: url::Url::parse("https://shop.example/").unwrap(),
            how: "its Server header".into(),
            latest: None,
            withdrawn: None,
        };
        let found = finding(
            &software.slug,
            &software.slug,
            "2.4.49",
            software.seen_at.clone().into(),
            &software.how,
        )
        .unwrap();
        assert_eq!(found.id, "stack.vulnerable#apache");
        assert_eq!(found.severity(), Severity::Critical);
        assert_eq!(found.cves(), ["CVE-2021-42013", "CVE-2021-41773"]);
        assert!(found.remediation.is_empty());

        assert_eq!(
            openssh_version("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"),
            Some("8.9p1")
        );
        assert_eq!(openssh_version("SSH-2.0-dropbear_2022.83"), None);
        let ssh = |address: [u8; 4], banner: &str| Device {
            address: address.into(),
            services: vec![Service {
                port: 22,
                name: "SSH".into(),
                banner: Some(banner.into()),
                title: None,
                certificate: None,
                asks_for_login: false,
                inspected: true,
            }],
        };
        let scan = NetworkSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            addresses: 3,
            ports: vec![22],
            devices: vec![
                ssh([192, 168, 1, 2], "SSH-2.0-OpenSSH_8.9p1"),
                ssh([192, 168, 1, 3], "SSH-2.0-OpenSSH_8.9p1 Debian"),
                ssh([192, 168, 1, 4], "SSH-2.0-OpenSSH_9.9"),
            ],
            coverage_warnings: Vec::new(),
        };
        let found = network_findings(&scan);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "stack.vulnerable#openssh-8.9p1");
        assert_eq!(found[0].evidence.len(), 2);
    }
}
