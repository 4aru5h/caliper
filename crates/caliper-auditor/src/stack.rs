//! Server software versions with well-known, serious vulnerabilities.
//!
//! The table below is small and written by hand: each entry is a published
//! CVE with its CVSS 3.1 vector from NVD or the vendor, for versions that a
//! site or a service banner states. Version numbers say nothing about fixes
//! that a Linux distribution backported, so findings ask for confirmation.
//! Whether a CVE is exploited in real attacks comes from CISA's catalog, see
//! [`crate::kev`], never from this table.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use caliper_core::{
    Check, Evidence, Finding, Location, NetworkSnapshot, ScanSnapshot, ScanTarget, Software,
    SoftwareKind,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::wordpress::{compare_versions, data_dir, is_cve};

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
        slug: "joomla",
        cve: "CVE-2023-23752",
        title: "Anyone can read the site's configuration, including the database login, through its web API",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        ranges: &[through("4.0.0", "4.2.7")],
        condition: None,
    },
    Advisory {
        slug: "openssh",
        cve: "CVE-2024-6387",
        title: "\"regreSSHion\": a race condition can let anyone run code as root",
        vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[until("0.0", "4.4"), until("8.5", "9.8")],
        condition: Some("It applies to Linux systems that use glibc."),
    },
    // Added in v1.0 Wave 3. Every one below except the Express, Envoy,
    // nginx and OpenSSH user-list entries is in CISA's catalog of exploited
    // vulnerabilities; the catalog itself decides the tag.
    Advisory {
        slug: "openssh",
        cve: "CVE-2018-15473",
        title: "Anyone can tell which user names exist on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        ranges: &[through("0.0", "7.7")],
        condition: None,
    },
    Advisory {
        slug: "apache",
        cve: "CVE-2021-40438",
        title: "A crafted request makes the server's proxy send requests to any address (SSRF)",
        vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
        ranges: &[through("2.4.0", "2.4.48")],
        condition: Some("It applies when the server uses mod_proxy."),
    },
    Advisory {
        slug: "nginx",
        cve: "CVE-2021-23017",
        title: "A one-byte overwrite in the DNS resolver can crash the server or let an attacker run code",
        vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:H",
        ranges: &[until("0.6.18", "1.20.1")],
        condition: Some("It applies when the resolver directive is used."),
    },
    Advisory {
        slug: "php",
        cve: "CVE-2024-4577",
        title: "Argument injection in PHP-CGI lets anyone run code on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[
            until("5.0.0", "8.1.29"),
            until("8.2.0", "8.2.20"),
            until("8.3.0", "8.3.8"),
        ],
        condition: Some(
            "It applies to PHP running as CGI on Windows with some code pages, such as Chinese and Japanese.",
        ),
    },
    Advisory {
        slug: "tomcat",
        cve: "CVE-2020-1938",
        title: "\"Ghostcat\": anyone who can reach the AJP connector can read files, and sometimes run code",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[
            until("6.0.0", "7.0.100"),
            until("8.0.0", "8.5.51"),
            until("9.0.0", "9.0.31"),
        ],
        condition: Some("It applies when the AJP connector (port 8009 by default) can be reached."),
    },
    Advisory {
        slug: "tomcat",
        cve: "CVE-2017-12617",
        title: "Uploading a JSP file with PUT lets anyone run code on the server",
        vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[
            until("7.0.0", "7.0.82"),
            until("8.0.0", "8.0.47"),
            until("8.5.0", "8.5.23"),
            until("9.0.0", "9.0.1"),
        ],
        condition: Some(
            "It applies when HTTP PUT is enabled (the default servlet's readonly set to false).",
        ),
    },
    Advisory {
        slug: "tomcat",
        cve: "CVE-2025-24813",
        title: "A partial PUT request can let anyone run code or read files on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[
            until("9.0.0", "9.0.99"),
            until("10.1.0", "10.1.35"),
            until("11.0.0", "11.0.3"),
        ],
        condition: Some(
            "It applies when the default servlet may write files, which is off by default.",
        ),
    },
    Advisory {
        slug: "spring-boot",
        cve: "CVE-2022-22965",
        title: "\"Spring4Shell\": data binding lets anyone run code on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[until("2.0.0", "2.5.12"), until("2.6.0", "2.6.6")],
        condition: Some(
            "It applies to applications on Java 9 or later deployed as a WAR file on Tomcat.",
        ),
    },
    Advisory {
        slug: "laravel",
        cve: "CVE-2021-3129",
        title: "The Ignition debug page lets anyone run code on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[until("6.0.0", "8.4.2")],
        condition: Some("It applies when debug mode is on and Ignition is older than 2.5.2."),
    },
    Advisory {
        slug: "express",
        cve: "CVE-2024-29041",
        title: "Malformed addresses in redirects can send visitors to another site",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        ranges: &[until("0.0.0", "4.19.2")],
        condition: Some("It applies when the site redirects to addresses that users supply."),
    },
    Advisory {
        slug: "magento",
        cve: "CVE-2022-24086",
        title: "Improper input validation at checkout lets anyone run code on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[until("2.3.3", "2.3.7-p3"), until("2.4.0", "2.4.3-p2")],
        condition: Some("Stores with Adobe's emergency patch MDVA-43395 applied are protected."),
    },
    Advisory {
        slug: "magento",
        cve: "CVE-2024-34102",
        title: "\"CosmicSting\": an XML external entity flaw lets anyone read files, including secret keys",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[through("2.4.0", "2.4.7")],
        condition: Some(
            "Security releases such as 2.4.7-p1, 2.4.6-p6 and 2.4.5-p8 carry the fix, so only the exact patch level can settle it.",
        ),
    },
    Advisory {
        slug: "confluence",
        cve: "CVE-2022-26134",
        title: "OGNL injection lets anyone run code on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[
            until("1.3.0", "7.4.17"),
            until("7.5.0", "7.13.7"),
            until("7.14.0", "7.14.3"),
            until("7.15.0", "7.15.2"),
            until("7.16.0", "7.16.4"),
            until("7.17.0", "7.17.4"),
            until("7.18.0", "7.18.1"),
        ],
        condition: None,
    },
    Advisory {
        slug: "confluence",
        cve: "CVE-2023-22515",
        title: "Anyone can create an administrator account",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[
            until("8.0.0", "8.3.3"),
            until("8.4.0", "8.4.3"),
            until("8.5.0", "8.5.2"),
        ],
        condition: None,
    },
    Advisory {
        slug: "gitlab",
        cve: "CVE-2021-22205",
        title: "An uploaded image lets anyone run code on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        ranges: &[
            until("11.9.0", "13.8.8"),
            until("13.9.0", "13.9.6"),
            until("13.10.0", "13.10.3"),
        ],
        condition: None,
    },
    Advisory {
        slug: "gitlab",
        cve: "CVE-2023-7028",
        title: "Password reset emails can be sent to an attacker's address, taking over any account",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
        ranges: &[
            until("16.1.0", "16.1.6"),
            until("16.2.0", "16.2.9"),
            until("16.3.0", "16.3.7"),
            until("16.4.0", "16.4.5"),
            until("16.5.0", "16.5.6"),
            until("16.6.0", "16.6.4"),
            until("16.7.0", "16.7.2"),
        ],
        condition: None,
    },
    Advisory {
        slug: "jenkins",
        cve: "CVE-2024-23897",
        title: "The built-in command line lets anyone read files on the server, including secrets",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        // Weekly 2.440 and 2.441 are affected too, but their numbers can't
        // be told from the fixed LTS 2.440.1, so they aren't matched.
        ranges: &[through("1.0.0", "2.426.2"), until("2.427", "2.440")],
        condition: None,
    },
    Advisory {
        slug: "kibana",
        cve: "CVE-2019-7609",
        title: "Prototype pollution in Timelion lets anyone with access run code on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        ranges: &[until("0.0.0", "5.6.15"), until("6.0.0", "6.6.1")],
        condition: None,
    },
    Advisory {
        slug: "elasticsearch",
        cve: "CVE-2015-1427",
        title: "The Groovy scripting sandbox can be escaped to run commands on the server",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[until("0.0.0", "1.3.8"), until("1.4.0", "1.4.3")],
        condition: Some("It applies when dynamic scripting is on, the default in these versions."),
    },
    Advisory {
        slug: "envoy",
        cve: "CVE-2019-18801",
        title: "A crafted HTTP/1 request overflows a buffer, which can crash the proxy or let an attacker run code",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ranges: &[through("1.0.0", "1.12.1")],
        condition: Some("It applies when Envoy forwards HTTP/1 requests to HTTP/2 back ends."),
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
        in_range(version, self.introduced, self.fixed, self.last)
    }
}

fn in_range(version: &str, introduced: &str, fixed: Option<&str>, last: Option<&str>) -> bool {
    let needed = [Some(introduced), fixed, last]
        .iter()
        .flatten()
        .map(|bound| precision(bound))
        .max()
        .unwrap_or(1);
    if precision(version) < needed {
        return false;
    }
    // Magento's patch levels, such as `2.4.3-p2`, count after `2.4.3`.
    let compare = |a: &str, b: &str| compare_versions(&a.replace("-p", "."), &b.replace("-p", "."));
    if compare(version, introduced).is_lt() {
        return false;
    }
    match (fixed, last) {
        (Some(fixed), _) => compare(version, fixed).is_lt(),
        (None, Some(last)) => !compare(version, last).is_gt(),
        (None, None) => true,
    }
}

/// One vulnerability matched to a version, from the table above or from
/// the catalog `caliper update-data` installs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    /// A CVE, or the advisory's own identifier when it has none.
    pub id: String,
    pub title: String,
    pub vector: Option<String>,
    pub condition: Option<String>,
    pub reference: String,
    /// The range the version fell in, in words.
    pub range: String,
}

fn describe_range(introduced: &str, fixed: Option<&str>, last: Option<&str>) -> String {
    let from = match introduced.trim_start_matches(['0', '.']).is_empty() {
        true => "every version".to_owned(),
        false => format!("from {introduced}"),
    };
    match (fixed, last) {
        (Some(fixed), _) => format!("{from} before {fixed}"),
        (None, Some(last)) => format!("{from} through {last}"),
        (None, None) => format!("{from} on"),
    }
}

/// The advisories that apply to a version of a piece of software, from the
/// table above and the installed catalog.
pub fn affecting(slug: &str, version: &str) -> Vec<Known> {
    affecting_in(installed_stack().as_deref(), slug, version)
}

/// As [`affecting`], with `catalog` in place of the installed one.
pub fn affecting_in(catalog: Option<&StackCatalog>, slug: &str, version: &str) -> Vec<Known> {
    let mut found: Vec<Known> = Vec::new();
    for advisory in ADVISORIES.iter().filter(|advisory| advisory.slug == slug) {
        if let Some(range) = advisory.ranges.iter().find(|range| range.contains(version)) {
            found.push(Known {
                id: advisory.cve.to_owned(),
                title: advisory.title.to_owned(),
                vector: Some(advisory.vector.to_owned()),
                condition: advisory.condition.map(str::to_owned),
                reference: format!("https://nvd.nist.gov/vuln/detail/{}", advisory.cve),
                range: describe_range(range.introduced, range.fixed, range.last),
            });
        }
    }
    let catalog = catalog.into_iter().flat_map(|catalog| &catalog.advisories);
    for advisory in catalog.filter(|advisory| advisory.slug == slug) {
        let id = advisory.cve.clone().unwrap_or_else(|| advisory.id.clone());
        if found.iter().any(|known| known.id == id) {
            continue;
        }
        let range = advisory.ranges.iter().find(|range| {
            in_range(
                version,
                &range.introduced,
                range.fixed.as_deref(),
                range.last.as_deref(),
            )
        });
        if let Some(range) = range {
            found.push(Known {
                id,
                title: advisory.summary.trim_end_matches('.').to_owned(),
                vector: advisory.vector.clone(),
                condition: None,
                reference: format!("https://osv.dev/vulnerability/{}", advisory.id),
                range: describe_range(
                    &range.introduced,
                    range.fixed.as_deref(),
                    range.last.as_deref(),
                ),
            });
        }
    }
    found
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
        "joomla" => "Joomla",
        "magento" => "Magento",
        "django" => "Django",
        "nginx" => "nginx",
        "tomcat" => "Apache Tomcat",
        "spring-boot" => "Spring Boot",
        "laravel" => "Laravel",
        "express" => "Express",
        "confluence" => "Confluence",
        "gitlab" => "GitLab",
        "jenkins" => "Jenkins",
        "kibana" => "Kibana",
        "elasticsearch" => "Elasticsearch",
        "envoy" => "Envoy",
        other => other,
    }
}

/// A finding about one piece of software, seen at `location`.
fn finding(slug: &str, key: &str, version: &str, location: Location, how: &str) -> Option<Finding> {
    let mut advisories = affecting(slug, version);
    if advisories.is_empty() {
        return None;
    }
    let score = |advisory: &Known| {
        advisory
            .vector
            .as_deref()
            .and_then(|vector| vector.parse::<caliper_core::cvss::BaseVector>().ok())
            .map(|vector| vector.score())
    };
    advisories.sort_by(|a, b| {
        score(b)
            .partial_cmp(&score(a))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let name = name(slug);
    let mut finding = Finding::automated(
        "stack.vulnerable",
        Some(key),
        format!("{name} {version} has known vulnerabilities"),
    );
    let listed: Vec<String> = advisories
        .iter()
        .take(8)
        .map(|advisory| {
            let condition = advisory
                .condition
                .as_ref()
                .map(|condition| format!(" {condition}"))
                .unwrap_or_default();
            format!("{}: {}.{condition}", advisory.id, advisory.title)
        })
        .collect();
    let more = match advisories.len().saturating_sub(8) {
        0 => String::new(),
        more => format!("\n\nAnd {more} more."),
    };
    finding.description = format!(
        "The server states that it runs {name} {version}. Published vulnerabilities affect that version, and attackers scan the internet for servers that still have them. Some vendors and Linux distributions fix these problems without changing the version number, so someone should confirm the installed version and its patches. The score is that of the most severe one.\n\n{}{more}",
        listed.join("\n\n")
    );
    finding.cwe = Some(1395);
    finding.cvss = advisories
        .iter()
        .find_map(|advisory| advisory.vector.as_deref()?.parse().ok());
    finding.references = advisories
        .iter()
        .take(8)
        .map(|advisory| advisory.reference.clone())
        .collect();
    finding.evidence = vec![Evidence::automated(
        location.clone(),
        format!("Version {version}, from {how}"),
    )];
    for advisory in advisories.iter().take(8) {
        finding.evidence.push(Evidence::automated(
            location.clone(),
            format!(
                "{}: version {version} is in the affected range ({}); {}",
                advisory.id, advisory.range, advisory.reference
            ),
        ));
    }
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

/// Versions below `below` stopped receiving security updates on `since`
/// (year, month, day), as the vendor published.
#[derive(Debug, Clone, Copy)]
pub struct EndOfLife {
    pub slug: &'static str,
    pub below: &'static str,
    pub since: (i32, u32, u32),
    /// What ended, as the vendor names it.
    pub what: &'static str,
}

pub const END_OF_LIFE: &[EndOfLife] = &[
    EndOfLife {
        slug: "php",
        below: "8.2",
        since: (2025, 12, 31),
        what: "PHP 8.1 and older",
    },
    EndOfLife {
        slug: "php",
        below: "8.3",
        since: (2026, 12, 31),
        what: "PHP 8.2",
    },
    EndOfLife {
        slug: "apache",
        below: "2.4",
        since: (2017, 7, 11),
        what: "Apache HTTP Server 2.2 and older",
    },
    EndOfLife {
        slug: "iis",
        below: "10",
        since: (2023, 10, 10),
        what: "IIS 8.5 and older (Windows Server 2012 R2 and older)",
    },
    EndOfLife {
        slug: "drupal",
        below: "8",
        since: (2025, 1, 5),
        what: "Drupal 7",
    },
    EndOfLife {
        slug: "drupal",
        below: "10",
        since: (2023, 11, 1),
        what: "Drupal 8 and 9",
    },
    EndOfLife {
        slug: "joomla",
        below: "4",
        since: (2023, 8, 17),
        what: "Joomla 3 and older",
    },
    EndOfLife {
        slug: "joomla",
        below: "5",
        since: (2025, 10, 14),
        what: "Joomla 4",
    },
    EndOfLife {
        slug: "magento",
        below: "2",
        since: (2020, 6, 30),
        what: "Magento 1",
    },
    EndOfLife {
        slug: "magento",
        below: "2.4",
        since: (2022, 9, 8),
        what: "Magento 2.3 and older",
    },
    // Django 5.0 and 5.1 ended earlier, but 4.2 LTS ended on this date, so
    // nothing still supported is ever flagged.
    EndOfLife {
        slug: "django",
        below: "5.2",
        since: (2026, 4, 30),
        what: "Django 5.1 and older",
    },
];

/// The end of support that `version` is past on `day`, if any, from the
/// table above alone.
pub fn end_of_life(
    slug: &str,
    version: &str,
    day: chrono::NaiveDate,
) -> Option<&'static EndOfLife> {
    END_OF_LIFE.iter().find(|eol| {
        let (y, m, d) = eol.since;
        eol.slug == slug
            && precision(version) >= precision(eol.below)
            && compare_versions(version, eol.below).is_lt()
            && chrono::NaiveDate::from_ymd_opt(y, m, d).is_some_and(|since| day > since)
    })
}

/// An end of support that a version is past.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// What ended, such as "PHP 8.1".
    pub what: String,
    pub since: NaiveDate,
    /// Where the date comes from.
    pub source: &'static str,
}

/// The end of support that `version` is past on `day`, from the installed
/// endoflife.date data, or else the table above.
///
/// When the data knows the release series and says it is still supported,
/// the table isn't asked: the data is newer.
pub fn end_of_life_in(
    data: Option<&EolData>,
    slug: &str,
    version: &str,
    day: NaiveDate,
) -> Option<Ended> {
    if let Some(cycle) = data.and_then(|data| data.cycle(slug, version)) {
        let since = cycle.eol?;
        return (day > since).then(|| Ended {
            what: format!("{} {}", name(slug), cycle.cycle),
            since,
            source: "endoflife.date",
        });
    }
    let eol = end_of_life(slug, version, day)?;
    let (y, m, d) = eol.since;
    Some(Ended {
        what: eol.what.to_owned(),
        since: NaiveDate::from_ymd_opt(y, m, d)?,
        source: "the vendor's announcement",
    })
}

/// Web software past its vendor's end of support, from what the site states.
pub struct EndOfLifeCheck;

impl Check for EndOfLifeCheck {
    fn id(&self) -> &'static str {
        "stack.end-of-life"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let day = scan.finished_at.date_naive();
        let data = installed_eol();
        scan.software
            .iter()
            .filter(|software| software.kind == SoftwareKind::Technology)
            .filter_map(|software| {
                let version = software.version.as_deref()?;
                let eol = end_of_life_in(data.as_deref(), &software.slug, version, day)?;
                let name = name(&software.slug);
                let mut finding = Finding::automated(
                    self.id(),
                    Some(&software.slug),
                    format!("{name} {version} no longer receives security updates"),
                );
                finding.description = format!(
                    "The site states that it runs {name} {version}. Support for {} ended on {}, according to {}, so vulnerabilities found since then are never fixed in it, and attackers look for such versions. Some Linux distributions and hosts still patch old versions themselves, so someone should confirm whether this one is covered.",
                    eol.what,
                    eol.since.format("%Y-%m-%d"),
                    eol.source,
                );
                finding.cwe = Some(1104);
                finding.cvss = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L".parse().ok();
                finding.evidence = vec![Evidence::automated(
                    software.seen_at.clone(),
                    format!("Version {version}, from {}", software.how),
                )];
                if eol.source == "endoflife.date" {
                    finding.references = vec![format!(
                        "https://endoflife.date/{}",
                        eol_product(&software.slug).unwrap_or(&software.slug)
                    )];
                }
                Some(finding)
            })
            .collect()
    }
}

// What `caliper update-data` installs beside CISA's catalog: release dates
// from endoflife.date, and vulnerabilities of server software from OSV.

/// Where endoflife.date publishes each product's release series.
pub const EOL_API: &str = "https://endoflife.date/api";

/// Products on endoflife.date, by the slug `fingerprint` gives.
pub const EOL_PRODUCTS: &[(&str, &str)] = &[
    ("apache", "apache-http-server"),
    ("django", "django"),
    ("drupal", "drupal"),
    ("elasticsearch", "elasticsearch"),
    ("confluence", "confluence"),
    ("envoy", "envoy"),
    ("gitlab", "gitlab"),
    ("grafana", "grafana"),
    ("iis", "iis"),
    ("jenkins", "jenkins"),
    ("joomla", "joomla"),
    ("kibana", "kibana"),
    ("laravel", "laravel"),
    ("magento", "magento"),
    ("nextjs", "nextjs"),
    ("nginx", "nginx"),
    ("php", "php"),
    ("postgresql", "postgresql"),
    ("redis", "redis"),
    ("spring-boot", "spring-boot"),
    ("tomcat", "tomcat"),
];

/// The endoflife.date product for a slug.
pub fn eol_product(slug: &str) -> Option<&'static str> {
    EOL_PRODUCTS
        .iter()
        .find(|(known, _)| *known == slug)
        .map(|(_, product)| *product)
}

/// Packages on OSV whose advisories cover server software, by slug:
/// `(slug, ecosystem, package)`.
pub const OSV_PACKAGES: &[(&str, &str, &str)] = &[
    ("django", "PyPI", "django"),
    ("drupal", "Packagist", "drupal/core"),
    ("elasticsearch", "Maven", "org.elasticsearch:elasticsearch"),
    ("express", "npm", "express"),
    ("grafana", "Go", "github.com/grafana/grafana"),
    ("jenkins", "Maven", "org.jenkins-ci.main:jenkins-core"),
    ("joomla", "Packagist", "joomla/joomla-cms"),
    ("laravel", "Packagist", "laravel/framework"),
    ("magento", "Packagist", "magento/community-edition"),
    ("nextjs", "npm", "next"),
    ("phpmyadmin", "Packagist", "phpmyadmin/phpmyadmin"),
    (
        "spring-boot",
        "Maven",
        "org.springframework.boot:spring-boot",
    ),
    (
        "tomcat",
        "Maven",
        "org.apache.tomcat.embed:tomcat-embed-core",
    ),
];

/// Release series and the day each stopped getting security fixes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EolData {
    pub updated: Option<DateTime<Utc>>,
    /// Keyed by slug.
    pub products: BTreeMap<String, Vec<EolCycle>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EolCycle {
    /// Such as `8.2`, or `9` for every 9.x release.
    pub cycle: String,
    /// `None` while supported, or when no date was published.
    pub eol: Option<NaiveDate>,
}

impl EolData {
    /// Adds endoflife.date's answer for one product: an array of release
    /// series, each with `cycle` and `eol` (a date, or `false` while it is
    /// supported). Returns how many series were read.
    pub fn add_endoflife(&mut self, slug: &str, answer: &Value) -> usize {
        let cycles: Vec<EolCycle> = answer
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let cycle = match &entry["cycle"] {
                    Value::String(text) => text.trim().to_owned(),
                    Value::Number(number) => number.to_string(),
                    _ => return None,
                };
                let valid = !cycle.is_empty()
                    && cycle.starts_with(|c: char| c.is_ascii_digit())
                    && cycle.chars().all(|c| c.is_ascii_digit() || c == '.');
                // `true` with no date says it ended, but not when.
                let eol = match &entry["eol"] {
                    Value::String(date) => Some(NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?),
                    Value::Bool(false) | Value::Null => None,
                    _ => return None,
                };
                valid.then_some(EolCycle { cycle, eol })
            })
            .collect();
        let count = cycles.len();
        if count > 0 {
            self.products.insert(slug.to_owned(), cycles);
        }
        count
    }

    /// The release series `version` belongs to: the longest that it starts
    /// with, if the version states as many numbers as the series does.
    pub fn cycle(&self, slug: &str, version: &str) -> Option<&EolCycle> {
        self.products
            .get(slug)?
            .iter()
            .filter(|cycle| {
                precision(version) >= precision(&cycle.cycle)
                    && (version == cycle.cycle
                        || version
                            .strip_prefix(cycle.cycle.as_str())
                            .is_some_and(|rest| rest.starts_with(['.', '-', 'p'])))
            })
            .max_by_key(|cycle| cycle.cycle.len())
    }
}

/// Vulnerabilities of server software, as `caliper update-data` installs
/// them from OSV.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackCatalog {
    pub updated: Option<DateTime<Utc>>,
    pub advisories: Vec<CatalogAdvisory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogAdvisory {
    pub slug: String,
    /// OSV's identifier, such as a GHSA.
    pub id: String,
    pub cve: Option<String>,
    pub summary: String,
    pub vector: Option<String>,
    pub ranges: Vec<CatalogRange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogRange {
    pub introduced: String,
    pub fixed: Option<String>,
    pub last: Option<String>,
}

impl StackCatalog {
    /// Adds OSV's answer to a query about one package. Advisories without a
    /// CVSS 3 vector or a bounded range, withdrawn ones and malicious
    /// packages are left out. Returns how many were added.
    pub fn add_osv(&mut self, slug: &str, ecosystem: &str, package: &str, answer: &Value) -> usize {
        let mut added = 0;
        for entry in answer["vulns"].as_array().into_iter().flatten() {
            let Some(id) = entry["id"].as_str() else {
                continue;
            };
            if id.starts_with("MAL-") || !entry["withdrawn"].is_null() {
                continue;
            }
            let ranges: Vec<CatalogRange> = entry["affected"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|affected| {
                    affected["package"]["name"] == package
                        && affected["package"]["ecosystem"] == ecosystem
                })
                .flat_map(|affected| affected["ranges"].as_array().cloned().unwrap_or_default())
                .filter(|range| range["type"] != "GIT")
                .flat_map(|range| osv_ranges(&range["events"]))
                .collect();
            let vector = entry["severity"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|severity| severity["type"] == "CVSS_V3")
                .find_map(|severity| base_vector(severity["score"].as_str()?));
            if ranges.is_empty() || vector.is_none() {
                continue;
            }
            let cve = entry["aliases"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .chain(std::iter::once(id))
                .find(|alias| is_cve(alias))
                .map(str::to_owned);
            let summary = entry["summary"].as_str().unwrap_or(id).trim();
            self.advisories.push(CatalogAdvisory {
                slug: slug.to_owned(),
                id: id.to_owned(),
                cve,
                summary: summary.chars().take(200).collect(),
                vector,
                ranges,
            });
            added += 1;
        }
        added
    }
}

/// Each `introduced` event starts a range that the next event ends. With no
/// end, OSV says no fixed release exists.
fn osv_ranges(events: &Value) -> Vec<CatalogRange> {
    let events = events.as_array().cloned().unwrap_or_default();
    let text = |event: &Value, key: &str| {
        event[key]
            .as_str()
            .map(|version| version.trim().trim_start_matches('v').to_owned())
            .filter(|version| version.starts_with(|c: char| c.is_ascii_digit()))
    };
    events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| {
            let introduced = text(event, "introduced")?;
            let end = events.get(index + 1);
            Some(CatalogRange {
                introduced,
                fixed: end.and_then(|end| text(end, "fixed")),
                last: end.and_then(|end| text(end, "last_affected")),
            })
        })
        .collect()
}

/// A CVSS 3.0 or 3.1 vector, read as 3.1: the base metrics mean the same.
fn base_vector(text: &str) -> Option<String> {
    let metrics: Vec<&str> = text.split('/').skip(1).take(8).collect();
    let vector = format!("CVSS:3.1/{}", metrics.join("/"));
    vector
        .parse::<caliper_core::cvss::BaseVector>()
        .is_ok()
        .then_some(vector)
}

/// The installed endoflife.date data.
pub fn eol_path() -> PathBuf {
    data_dir().join("eol-data.json")
}

/// The installed catalog of server software vulnerabilities.
pub fn stack_path() -> PathBuf {
    data_dir().join("stack-vulnerabilities.json")
}

type Cache<T> = Mutex<Option<(PathBuf, SystemTime, Arc<T>)>>;
static EOL_CACHE: Cache<EolData> = Mutex::new(None);
static STACK_CACHE: Cache<StackCatalog> = Mutex::new(None);

/// A file in the data folder, read again whenever it changes. `None` if it
/// isn't there or can't be read, so the built-in tables are used instead.
fn installed<T: DeserializeOwned>(path: PathBuf, cache: &Cache<T>) -> Option<Arc<T>> {
    let modified = std::fs::metadata(&path)
        .and_then(|meta| meta.modified())
        .ok()?;
    let mut cache = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((cached, time, value)) = cache.as_ref()
        && *cached == path
        && *time == modified
    {
        return Some(value.clone());
    }
    let value: Arc<T> = Arc::new(serde_json::from_str(&std::fs::read_to_string(&path).ok()?).ok()?);
    *cache = Some((path, modified, value.clone()));
    Some(value)
}

pub fn installed_eol() -> Option<Arc<EolData>> {
    installed(eol_path(), &EOL_CACHE)
}

pub fn installed_stack() -> Option<Arc<StackCatalog>> {
    installed(stack_path(), &STACK_CACHE)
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
                // The affected ranges are the same for every device.
                Some(known) => known.evidence.extend(found.evidence.into_iter().take(1)),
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
        assert_eq!(affecting_in(None, "apache", "2.4.49").len(), 2);
        assert_eq!(affecting_in(None, "apache", "2.4.50").len(), 1);
        assert!(affecting_in(None, "apache", "2.4.51").is_empty());
        assert!(affecting_in(None, "apache", "2.4").is_empty());
        assert!(
            affecting_in(None, "drupal", "7").is_empty(),
            "a major version alone"
        );
        assert_eq!(affecting_in(None, "drupal", "7.57").len(), 1);
        assert!(affecting_in(None, "drupal", "7.58").is_empty());
        assert_eq!(affecting_in(None, "openssh", "8.9p1").len(), 1);
        assert!(affecting_in(None, "openssh", "9.8p1").is_empty());
        assert_eq!(
            affecting_in(None, "openssh", "7.4p1")[0].id,
            "CVE-2018-15473",
            "only the user-list flaw"
        );
        assert_eq!(affecting_in(None, "nextjs", "14.2.24").len(), 1);
        assert!(affecting_in(None, "nextjs", "14.2.25").is_empty());
        assert_eq!(affecting_in(None, "iis", "6.0").len(), 1);
        assert!(affecting_in(None, "iis", "10.0").is_empty());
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
    fn end_of_life_needs_a_full_enough_version_and_a_past_date() {
        let day = |y, m, d| chrono::NaiveDate::from_ymd_opt(y, m, d).unwrap();
        let today = day(2026, 12, 18);
        assert_eq!(
            end_of_life("php", "7.4.33", today).unwrap().what,
            "PHP 8.1 and older"
        );
        assert_eq!(end_of_life("php", "8.1.2", today).unwrap().below, "8.2");
        assert!(
            end_of_life("php", "8.2.10", today).is_none(),
            "until the end of 2026"
        );
        assert!(end_of_life("php", "8.2.10", day(2027, 1, 1)).is_some());
        assert!(
            end_of_life("php", "8", today).is_none(),
            "too little to tell"
        );
        assert!(end_of_life("php", "8.4.1", today).is_none());
        assert!(end_of_life("drupal", "7", today).is_some());
        assert!(end_of_life("joomla", "3.10.12", today).is_some());
        assert!(end_of_life("magento", "2.3", today).is_some());
        assert!(end_of_life("magento", "2.4", today).is_none());
        assert!(end_of_life("nginx", "1.0", today).is_none());
        assert_eq!(affecting_in(None, "joomla", "4.2.7").len(), 1);
        assert!(affecting_in(None, "joomla", "4.2.8").is_empty());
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
        assert_eq!(found[0].locations().len(), 2);
        assert_eq!(found[0].evidence.len(), 3, "the range is said once");
    }

    #[test]
    fn the_new_server_entries_match_only_their_affected_releases() {
        let ids = |slug: &str, version: &str| -> Vec<String> {
            affecting_in(None, slug, version)
                .into_iter()
                .map(|known| known.id)
                .collect()
        };
        assert_eq!(ids("tomcat", "9.0.30"), ["CVE-2020-1938", "CVE-2025-24813"]);
        assert_eq!(ids("tomcat", "9.0.31"), ["CVE-2025-24813"]);
        assert!(ids("tomcat", "9.0.99").is_empty());
        assert_eq!(ids("tomcat", "8.5.22"), ["CVE-2020-1938", "CVE-2017-12617"]);
        assert_eq!(ids("confluence", "7.13.6"), ["CVE-2022-26134"]);
        assert!(ids("confluence", "7.13.7").is_empty());
        assert_eq!(ids("confluence", "8.4.2"), ["CVE-2023-22515"]);
        assert_eq!(ids("gitlab", "16.7.1"), ["CVE-2023-7028"]);
        assert!(ids("gitlab", "16.7.2").is_empty());
        assert_eq!(ids("jenkins", "2.426.2"), ["CVE-2024-23897"]);
        assert!(ids("jenkins", "2.426.3").is_empty());
        assert_eq!(ids("jenkins", "2.439"), ["CVE-2024-23897"]);
        assert!(ids("jenkins", "2.440.1").is_empty(), "the fixed LTS");
        assert_eq!(ids("magento", "2.4.3-p1").len(), 2);
        assert_eq!(ids("magento", "2.4.3").len(), 2);
        assert_eq!(ids("magento", "2.4.3-p2"), ["CVE-2024-34102"]);
        assert!(
            ids("magento", "2.4").is_empty(),
            "magento_version states two numbers"
        );
        assert_eq!(ids("php", "8.3.7"), ["CVE-2024-4577"]);
        assert!(ids("php", "8.3.8").is_empty());
        assert_eq!(ids("nginx", "1.20.0"), ["CVE-2021-23017"]);
        assert!(ids("nginx", "1.20.1").is_empty() && ids("nginx", "1.21.0").is_empty());
        assert_eq!(ids("apache", "2.4.48"), ["CVE-2021-40438"]);
        assert_eq!(ids("kibana", "6.6.0"), ["CVE-2019-7609"]);
        assert_eq!(ids("express", "4.19.1"), ["CVE-2024-29041"]);
        assert!(ids("express", "4.19.2").is_empty());
        let mut cves: Vec<&str> = ADVISORIES.iter().map(|advisory| advisory.cve).collect();
        cves.sort_unstable();
        let count = cves.len();
        cves.dedup();
        assert_eq!(cves.len(), count, "each CVE once");
        assert!(ADVISORIES.iter().all(|advisory| is_cve(advisory.cve)));
    }

    fn day(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).unwrap()
    }

    #[test]
    fn installed_release_dates_come_first_and_the_table_is_the_fallback() {
        let mut data = EolData::default();
        let php = serde_json::json!([
            {"cycle": "8.4", "eol": "2028-12-31"},
            {"cycle": "8.2", "eol": "2026-12-31", "latest": "8.2.27"},
            {"cycle": "8.1", "eol": "2025-12-31"},
            {"cycle": "7.4", "eol": "2022-11-28"},
            {"cycle": "weird", "eol": "2020-01-01"},
            {"cycle": "5.6", "eol": true}
        ]);
        assert_eq!(data.add_endoflife("php", &php), 4);
        let tomcat = serde_json::json!([
            {"cycle": "10.1", "eol": false},
            {"cycle": "9", "eol": "2027-03-31"},
            {"cycle": "8.5", "eol": "2024-03-31"},
            {"cycle": "8", "eol": "2018-06-30"}
        ]);
        assert_eq!(data.add_endoflife("tomcat", &tomcat), 4);
        let today = day(2026, 12, 19);

        let ended = end_of_life_in(Some(&data), "php", "7.4.33", today).unwrap();
        assert_eq!(
            (ended.what.as_str(), ended.since, ended.source),
            ("PHP 7.4", day(2022, 11, 28), "endoflife.date")
        );
        assert!(end_of_life_in(Some(&data), "php", "8.2.10", today).is_none());
        assert!(end_of_life_in(Some(&data), "php", "8.2.10", day(2027, 1, 1)).is_some());
        let ended = end_of_life_in(Some(&data), "tomcat", "8.5.100", today).unwrap();
        assert_eq!(
            ended.what, "Apache Tomcat 8.5",
            "the longest series wins over 8"
        );
        assert!(end_of_life_in(Some(&data), "tomcat", "9.0.98", today).is_none());
        assert!(
            end_of_life_in(Some(&data), "tomcat", "10.1.30", today).is_none(),
            "supported"
        );
        assert!(
            end_of_life_in(Some(&data), "tomcat", "10", today).is_none(),
            "too little to tell"
        );
        // PHP 5.6 has no date in the data, so the table answers.
        let ended = end_of_life_in(Some(&data), "php", "5.6.40", today).unwrap();
        assert_eq!(ended.source, "the vendor's announcement");
        // Products the data doesn't list use the table.
        assert!(end_of_life_in(Some(&data), "drupal", "7.98", today).is_some());
        assert_eq!(
            end_of_life_in(None, "php", "8.1.2", today).unwrap().what,
            "PHP 8.1 and older"
        );
    }

    #[test]
    fn the_installed_catalog_adds_osv_advisories_without_repeating_the_table() {
        let answer = serde_json::json!({"vulns": [
            {
                "id": "GHSA-aaaa-bbbb-cccc",
                "aliases": ["CVE-2020-1938"],
                "summary": "Ghostcat, again",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.tomcat.embed:tomcat-embed-core"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "9.0.0"}, {"fixed": "9.0.31"}]}]}]
            },
            {
                "id": "GHSA-dddd-eeee-ffff",
                "aliases": ["CVE-2023-46589"],
                "summary": "Request smuggling via trailer headers.",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"}],
                "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.tomcat.embed:tomcat-embed-core"},
                    "ranges": [
                        {"type": "ECOSYSTEM", "events": [{"introduced": "9.0.0-M1"}, {"fixed": "9.0.83"}]},
                        {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc123"}]}
                    ]}]
            },
            {"id": "MAL-2024-1", "summary": "malicious", "affected": []},
            {"id": "GHSA-no-score", "summary": "no vector", "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.tomcat.embed:tomcat-embed-core"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0"}]}]}]},
            {"id": "GHSA-other", "summary": "other package", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.tomcat:tomcat-catalina"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
        ]});
        let mut catalog = StackCatalog::default();
        let added = catalog.add_osv(
            "tomcat",
            "Maven",
            "org.apache.tomcat.embed:tomcat-embed-core",
            &answer,
        );
        assert_eq!(added, 2);
        let known = affecting_in(Some(&catalog), "tomcat", "9.0.30");
        let ids: Vec<&str> = known.iter().map(|known| known.id.as_str()).collect();
        assert_eq!(ids, ["CVE-2020-1938", "CVE-2025-24813", "CVE-2023-46589"]);
        let smuggling = &known[2];
        assert_eq!(
            smuggling.reference,
            "https://osv.dev/vulnerability/GHSA-dddd-eeee-ffff"
        );
        assert_eq!(smuggling.range, "from 9.0.0-M1 before 9.0.83");
        assert_eq!(smuggling.title, "Request smuggling via trailer headers");
        assert!(
            smuggling
                .vector
                .as_deref()
                .unwrap()
                .starts_with("CVSS:3.1/")
        );
        assert!(
            affecting_in(Some(&catalog), "tomcat", "9.0.83").is_empty()
                || affecting_in(Some(&catalog), "tomcat", "9.0.83")
                    .iter()
                    .all(|k| k.id != "CVE-2023-46589")
        );
    }

    #[test]
    fn a_finding_names_each_match_with_its_range_and_link() {
        let found = finding(
            "tomcat",
            "tomcat",
            "9.0.30",
            url::Url::parse("https://app.example/").unwrap().into(),
            "its error page",
        )
        .unwrap();
        let details: Vec<&str> = found.evidence.iter().map(|e| e.detail.as_str()).collect();
        assert_eq!(details[0], "Version 9.0.30, from its error page");
        assert!(details.contains(
            &"CVE-2020-1938: version 9.0.30 is in the affected range (from 9.0.0 before 9.0.31); https://nvd.nist.gov/vuln/detail/CVE-2020-1938"
        ), "{details:?}");
    }
}
