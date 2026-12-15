//! Client-side libraries with published vulnerabilities.
//!
//! The advisories come from <https://osv.dev>. Refresh them with
//! `cargo run -p caliper-auditor --example update_advisories`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use caliper_core::cvss::BaseVector;
use caliper_core::{Check, Evidence, Finding, ResourceKind, ScanSnapshot, ScanTarget};
use regex::Regex;
use semver::Version;
use serde::{Deserialize, Serialize};
use url::Url;

/// A library the check can recognize.
pub struct Library {
    /// Its npm name, which OSV uses.
    pub package: &'static str,
    name: &'static str,
    /// Other names used in file names and CDN paths, in lower case.
    aliases: &'static [&'static str],
    /// How the comment at the top of the file names it, before the version.
    banner: Option<&'static str>,
}

const fn library(
    package: &'static str,
    name: &'static str,
    aliases: &'static [&'static str],
    banner: Option<&'static str>,
) -> Library {
    Library {
        package,
        name,
        aliases,
        banner,
    }
}

pub const LIBRARIES: &[Library] = &[
    library(
        "angular",
        "AngularJS",
        &["angular.js", "angularjs"],
        Some("AngularJS v"),
    ),
    library("axios", "Axios", &[], Some("axios v")),
    library(
        "bootstrap",
        "Bootstrap",
        &["twitter-bootstrap"],
        Some("Bootstrap v"),
    ),
    library("bootstrap-table", "Bootstrap Table", &[], None),
    library("chart.js", "Chart.js", &["chartjs"], Some(r"Chart\.js v?")),
    library("ckeditor4", "CKEditor 4", &["ckeditor"], None),
    library(
        "datatables.net",
        "DataTables",
        &["datatables"],
        Some("DataTables "),
    ),
    library("dompurify", "DOMPurify", &["purify"], Some("DOMPurify ")),
    library(
        "handlebars",
        "Handlebars",
        &["handlebars.js"],
        Some("handlebars v"),
    ),
    library(
        "highlight.js",
        "Highlight.js",
        &["highlightjs"],
        Some(r"Highlight\.js v?"),
    ),
    library(
        "jquery",
        "jQuery",
        &[],
        Some("jQuery (?:JavaScript Library )?v"),
    ),
    library(
        "jquery-ui",
        "jQuery UI",
        &["jqueryui"],
        Some("jQuery UI - v"),
    ),
    library(
        "jquery-validation",
        "jQuery Validation",
        &["jquery-validate", "jquery.validate"],
        Some("jQuery Validation Plugin (?:- )?v"),
    ),
    library(
        "knockout",
        "Knockout",
        &[],
        Some("Knockout JavaScript library v"),
    ),
    library("lodash", "Lodash", &["lodash.js"], None),
    library("marked", "Marked", &[], Some("marked v")),
    library("mermaid", "Mermaid", &[], None),
    library("moment", "Moment.js", &["moment.js"], None),
    library("mustache", "Mustache.js", &["mustache.js"], None),
    library(
        "plotly.js",
        "Plotly.js",
        &["plotly"],
        Some(r"plotly\.js (?:\([a-z -]+\) )?v"),
    ),
    library("prismjs", "Prism", &["prism"], None),
    library("quill", "Quill", &[], Some("Quill Editor v")),
    library("select2", "Select2", &[], Some("Select2 ")),
    library("summernote", "Summernote", &[], Some("Summernote v")),
    library("swiper", "Swiper", &[], Some("Swiper ")),
    library("three", "Three.js", &["three.js"], None),
    library(
        "tinymce",
        "TinyMCE",
        &[],
        Some(r"Copyright \(c\) Tiny Technologies(?s:.){0,300}?Version: "),
    ),
    library(
        "underscore",
        "Underscore",
        &["underscore.js"],
        Some(r"Underscore\.js "),
    ),
    library("video.js", "Video.js", &["videojs"], Some(r"Video\.js ")),
    library("vue", "Vue", &["vue.js"], Some(r"Vue(?:\.js)? v")),
    library("vuetify", "Vuetify", &[], Some("Vuetify v")),
];

/// One published vulnerability, as stored in `advisories.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Advisory {
    /// The OSV identifier.
    pub id: String,
    pub cve: Option<String>,
    pub summary: String,
    /// Absent if it was published without a CVSS 3 score.
    pub cvss: Option<BaseVector>,
    pub ranges: Vec<Range>,
}

/// Versions from `introduced` up to, but not including, `fixed`. Without a
/// fix, up to and including `last_affected`, or every later version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Range {
    pub introduced: Version,
    pub fixed: Option<Version>,
    pub last_affected: Option<Version>,
}

impl Range {
    fn contains(&self, version: &Version) -> bool {
        *version >= self.introduced
            && self.fixed.as_ref().is_none_or(|fixed| version < fixed)
            && self
                .last_affected
                .as_ref()
                .is_none_or(|last| version <= last)
    }
}

static ADVISORIES: LazyLock<BTreeMap<String, Vec<Advisory>>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("advisories.json")).expect("advisories.json is valid")
});

/// A release number with at least two parts, and perhaps a pre-release tag.
const VERSION: &str = r"(\d{1,4}\.\d{1,4}(?:\.\d{1,5})?(?:-(?:alpha|beta|rc)[0-9.]*)?)";

/// Matches `/jquery/3.4.1/` and `/jquery@3.4.1/` in CDN paths.
static IN_PATH: LazyLock<Regex> =
    LazyLock::new(|| pattern(&format!(r"/([a-z][a-z0-9._-]*)[@/]{VERSION}(?:/|$)")));
/// Matches `jquery-3.4.1.min.js` and similar file names.
static IN_FILE_NAME: LazyLock<Regex> = LazyLock::new(|| {
    let suffixes = "min|slim|bundle|umd|prod|global|esm|core|custom|full|all";
    pattern(&format!(
        r"/([a-z][a-z0-9._-]*?)[-.]v?{VERSION}(?:[.-](?:{suffixes}))*\.js$"
    ))
});
static CKEDITOR: LazyLock<Regex> =
    LazyLock::new(|| pattern(&format!(r"^https?://cdn\.ckeditor\.com/{VERSION}/")));
static BANNERS: LazyLock<Vec<(&'static Library, Regex)>> = LazyLock::new(|| {
    LIBRARIES
        .iter()
        .filter_map(|library| {
            // Only right at the start of a comment, so that "requires
            // Bootstrap v3" doesn't count.
            let start = r"(?:/\*|//)[\s*!]*(?:@?(?:license|preserve)[\s*]+)*";
            let banner = pattern(&format!("{start}{}{VERSION}", library.banner?));
            Some((library, banner))
        })
        .collect()
});

fn pattern(text: &str) -> Regex {
    Regex::new(&format!("(?i){text}")).expect("the pattern is valid")
}

/// Recognizes a library from the address it is loaded from.
fn from_url(url: &Url) -> Option<(&'static Library, Version)> {
    if let Some(found) = CKEDITOR.captures(url.as_str()) {
        return Some((named("ckeditor4")?, version(&found[1])?));
    }
    [&*IN_FILE_NAME, &*IN_PATH].into_iter().find_map(|pattern| {
        pattern
            .captures_iter(url.path())
            .find_map(|found| Some((named(&found[1])?, version(&found[2])?)))
    })
}

/// Recognizes libraries from the comments inside a script.
fn from_contents(script: &str) -> impl Iterator<Item = (&'static Library, Version)> {
    BANNERS.iter().flat_map(move |(library, banner)| {
        banner
            .captures_iter(script)
            .filter_map(|found| Some((*library, version(&found[1])?)))
    })
}

fn named(name: &str) -> Option<&'static Library> {
    let name = name.to_ascii_lowercase();
    LIBRARIES
        .iter()
        .find(|library| library.package == name || library.aliases.contains(&name.as_str()))
}

/// Parses a version, reading `3.4` as `3.4.0`.
fn version(text: &str) -> Option<Version> {
    let (numbers, tag) = match text.split_once('-') {
        Some((numbers, tag)) => (numbers, format!("-{tag}")),
        None => (text, String::new()),
    };
    let missing = if numbers.split('.').count() == 2 {
        ".0"
    } else {
        ""
    };
    Version::parse(&format!("{numbers}{missing}{tag}")).ok()
}

/// Flags libraries whose version has published vulnerabilities.
pub struct VulnerableLibraryCheck;

#[derive(Default)]
struct Found {
    versions: BTreeSet<Version>,
    evidence: Vec<Evidence>,
}

impl Check for VulnerableLibraryCheck {
    fn id(&self) -> &'static str {
        "libraries.vulnerable"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut found: BTreeMap<&str, (&Library, Found)> = BTreeMap::new();
        let mut add = |library: &'static Library, version: Version, evidence: Evidence| {
            if !affecting(library, &version).is_empty() {
                let entry = found
                    .entry(library.package)
                    .or_insert_with(|| (library, Found::default()));
                entry.1.versions.insert(version);
                if !entry.1.evidence.contains(&evidence) {
                    entry.1.evidence.push(evidence);
                }
            }
        };

        for page in &scan.pages {
            for script in &page.subresources {
                if script.kind == ResourceKind::Script
                    && let Some((library, version)) = from_url(&script.url)
                {
                    let detail = format!("Loads {} {version} from `{}`", library.name, script.url);
                    add(
                        library,
                        version,
                        Evidence::automated(page.url.clone(), detail),
                    );
                }
            }
            if page.kind == ResourceKind::Script {
                for (library, version) in from_contents(&page.body) {
                    let detail = format!("Contains {} {version}", library.name);
                    add(
                        library,
                        version,
                        Evidence::automated(page.url.clone(), detail),
                    );
                }
            }
        }
        found
            .into_values()
            .map(|(library, found)| self.finding(library, found))
            .collect()
    }
}

/// The advisories that apply to a version, the most severe first.
fn affecting(library: &Library, version: &Version) -> Vec<&'static Advisory> {
    let mut advisories: Vec<_> = ADVISORIES
        .get(library.package)
        .into_iter()
        .flatten()
        .filter(|advisory| advisory.ranges.iter().any(|range| range.contains(version)))
        .collect();
    advisories.sort_by_key(|advisory| {
        let score = advisory.cvss.map(|vector| vector.score());
        (std::cmp::Reverse(score), &advisory.id)
    });
    advisories
}

impl VulnerableLibraryCheck {
    fn finding(&self, library: &Library, found: Found) -> Finding {
        let versions: Vec<_> = found.versions.iter().map(Version::to_string).collect();
        let versions = versions.join(" and ");

        // Versions share most advisories, so list each one once.
        let mut advisories: Vec<&Advisory> = Vec::new();
        let mut unfixed = false;
        let mut upgrade_to: Option<&Version> = None;
        for version in &found.versions {
            for advisory in affecting(library, version) {
                let ranges = advisory.ranges.iter();
                let matching = ranges.filter(|range| range.contains(version));
                match matching.filter_map(|range| range.fixed.as_ref()).min() {
                    Some(fixed) => upgrade_to = upgrade_to.max(Some(fixed)),
                    None => unfixed = true,
                }
                if !advisories.iter().any(|listed| listed.id == advisory.id) {
                    advisories.push(advisory);
                }
            }
        }
        advisories
            .sort_by_key(|advisory| std::cmp::Reverse(advisory.cvss.map(|vector| vector.score())));

        let name = library.name;
        let count = match advisories.len() {
            1 => "1 published vulnerability".to_owned(),
            count => format!("{count} published vulnerabilities"),
        };
        let listed: Vec<_> = advisories
            .iter()
            .take(5)
            .map(|advisory| {
                let id = advisory.cve.as_ref().unwrap_or(&advisory.id);
                format!("{id}: {}", advisory.summary.trim_end_matches('.'))
            })
            .collect();
        let more = match advisories.len().saturating_sub(5) {
            0 => String::new(),
            more => format!("\n\nand {more} more."),
        };

        let mut finding = Finding::automated(
            self.id(),
            Some(library.package),
            format!("{name} {versions} has known vulnerabilities"),
        );
        finding.description = format!(
            "The site uses {name} {versions}, which has {count}. Whether they can be exploited here \
             depends on how the site uses the library. The score is that of the most severe one.\n\n{}{more}",
            listed.join("\n\n")
        );
        finding.remediation = match (upgrade_to, unfixed) {
            (Some(version), false) => format!(
                "Upgrade to {name} {version} or later, which fixes all of them. Check the release notes \
                 first, as a new major version can change how the library works."
            ),
            (Some(version), true) => format!(
                "Upgrade to {name} {version} or later. Some of these vulnerabilities have no fixed \
                 version, so check whether they affect the site and consider replacing the library."
            ),
            (None, _) => format!(
                "No fixed version of {name} has been published. Check whether the vulnerabilities affect \
                 the site, and plan to replace the library."
            ),
        };
        finding.references = advisories
            .iter()
            .take(5)
            .map(|advisory| format!("https://osv.dev/vulnerability/{}", advisory.id))
            .collect();
        // Dependency on a vulnerable third-party component.
        finding.cwe = Some(1395);
        finding.cvss = advisories.iter().find_map(|advisory| advisory.cvss);
        finding.evidence = found.evidence;
        finding
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Authorization, CrawledPage, Subresource};
    use chrono::Utc;

    fn recognized(url: &str) -> Option<(&'static str, String)> {
        let (library, version) = from_url(&url.parse().unwrap())?;
        Some((library.package, version.to_string()))
    }

    #[test]
    fn recognizes_libraries_from_addresses() {
        for (url, package, version) in [
            (
                "https://code.jquery.com/jquery-3.4.1.min.js",
                "jquery",
                "3.4.1",
            ),
            (
                "https://code.jquery.com/jquery-3.5.0.slim.min.js",
                "jquery",
                "3.5.0",
            ),
            (
                "https://ajax.googleapis.com/ajax/libs/jquery/1.12.4/jquery.min.js",
                "jquery",
                "1.12.4",
            ),
            (
                "https://code.jquery.com/ui/1.12.1/jquery-ui.min.js?x=1",
                "",
                "",
            ),
            (
                "https://cdnjs.cloudflare.com/ajax/libs/jqueryui/1.12.1/jquery-ui.min.js",
                "jquery-ui",
                "1.12.1",
            ),
            (
                "https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.min.js",
                "bootstrap",
                "4.3.1",
            ),
            (
                "https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/3.3/js/bootstrap.js",
                "bootstrap",
                "3.3.0",
            ),
            ("https://unpkg.com/vue@2.6.11", "vue", "2.6.11"),
            (
                "https://unpkg.com/vue@3.0.0-rc.1/dist/vue.global.js",
                "vue",
                "3.0.0-rc.1",
            ),
            (
                "https://cdn.ckeditor.com/4.16.0/standard/ckeditor.js",
                "ckeditor4",
                "4.16.0",
            ),
            (
                "https://example.com/js/jquery.validate-1.19.0.min.js",
                "jquery-validation",
                "1.19.0",
            ),
            // Plugins and versions without a name are not the library itself.
            (
                "https://example.com/js/bootstrap-datepicker-1.6.4.min.js",
                "",
                "",
            ),
            ("https://example.com/js/jquery.cookie-1.4.1.js", "", ""),
            ("https://example.com/assets/1.2.3/app.js", "", ""),
            ("https://example.com/jquery.min.js?ver=1.2.3", "", ""),
            // Generic site-owned script names must not trigger third-party library CVEs.
            ("https://example.com/js/chart-1.2.0.js", "", ""),
            ("https://example.com/video/2.0.0/player.js", "", ""),
            ("https://example.com/js/highlight-1.0.0.min.js", "", ""),
            (
                "https://cdn.jsdelivr.net/npm/chart.js@2.9.3/dist/Chart.min.js",
                "chart.js",
                "2.9.3",
            ),
            (
                "https://vjs.zencdn.net/video.js/7.14.0/video.min.js",
                "video.js",
                "7.14.0",
            ),
        ] {
            let expected = (!package.is_empty()).then(|| (package, version.to_owned()));
            assert_eq!(recognized(url), expected, "{url}");
        }
    }

    #[test]
    fn recognizes_libraries_from_their_comments() {
        let found = |script: &str| -> Vec<_> {
            from_contents(script)
                .map(|(library, version)| format!("{} {version}", library.package))
                .collect()
        };
        assert_eq!(
            found("/*! jQuery v3.4.1 | (c) JS Foundation */"),
            ["jquery 3.4.1"]
        );
        assert_eq!(
            found("/*!\n * jQuery JavaScript Library v1.12.4\n */"),
            ["jquery 1.12.4"]
        );
        assert_eq!(
            found("/*! jQuery UI - v1.12.1 - 2016-09-14"),
            ["jquery-ui 1.12.1"]
        );
        assert_eq!(
            found("/*! @license DOMPurify 2.0.7 | (c)"),
            ["dompurify 2.0.7"]
        );
        assert_eq!(
            found("a();/*! jQuery v2.2.4 */b();/*!\n  * Bootstrap v4.3.1 (https"),
            ["bootstrap 4.3.1", "jquery 2.2.4"]
        );
        assert!(found("/* My theme, requires Bootstrap v3.3.7 */").is_empty());
        assert!(found("/*! jQuery Migrate v1.4.1 */ 'jQuery v1.0.0'").is_empty());
    }

    #[test]
    fn ranges_end_before_the_fix_and_after_the_last_affected_version() {
        let parse = |text: &str| Version::parse(text).unwrap();
        let fixed = Range {
            introduced: parse("1.0.0"),
            fixed: Some(parse("3.5.0")),
            last_affected: None,
        };
        assert!(fixed.contains(&parse("3.4.1")) && fixed.contains(&parse("3.5.0-rc.1")));
        assert!(!fixed.contains(&parse("3.5.0")) && !fixed.contains(&parse("0.9.0")));
        let last = Range {
            introduced: parse("0.0.0"),
            fixed: None,
            last_affected: Some(parse("1.8.3")),
        };
        assert!(last.contains(&parse("1.8.3")) && !last.contains(&parse("1.8.4")));
    }

    #[test]
    fn every_library_has_advisories() {
        for library in LIBRARIES {
            assert!(
                ADVISORIES
                    .get(library.package)
                    .is_some_and(|list| !list.is_empty()),
                "{}",
                library.package
            );
        }
    }

    #[test]
    fn reports_each_vulnerable_library_once() {
        let target = ScanTarget::new(
            "https://example.com/".parse().unwrap(),
            Authorization {
                confirmed_by: "Test".into(),
                confirmed_at: Utc::now(),
                reference: None,
            },
        )
        .unwrap();
        let page = |path: &str, scripts: &[&str]| CrawledPage {
            url: target.base_url().join(path).unwrap(),
            status: 200,
            kind: ResourceKind::Document,
            headers: Vec::new(),
            body: String::new(),
            title: None,
            forms: Vec::new(),
            subresources: scripts
                .iter()
                .map(|url| Subresource {
                    url: url.parse().unwrap(),
                    kind: ResourceKind::Script,
                    integrity: None,
                })
                .collect(),
        };
        let old = "https://code.jquery.com/jquery-1.12.4.min.js";
        let newer = "https://code.jquery.com/jquery-3.4.1.min.js";
        let fine = "https://code.jquery.com/jquery-3.7.1.min.js";
        let run = |pages| {
            VulnerableLibraryCheck.run(
                &target,
                &ScanSnapshot {
                    started_at: Utc::now(),
                    finished_at: Utc::now(),
                    pages,
                    tls: None,
                    cors_probed: true,
                    coverage_warnings: Vec::new(),
                    software: Vec::new(),
                },
            )
        };

        assert!(run(vec![page("/", &[fine])]).is_empty());
        let findings = run(vec![
            page("/", &[old, newer]),
            page("/about", &[newer, fine]),
        ]);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.id, "libraries.vulnerable#jquery");
        assert_eq!(
            finding.title,
            "jQuery 1.12.4 and 3.4.1 has known vulnerabilities"
        );
        assert!(finding.description.contains("CVE-2020-11022"));
        assert!(finding.remediation.contains("3.5.0"));
        assert_eq!(finding.evidence.len(), 3);
        assert!(finding.cvss.is_some());
    }
}
