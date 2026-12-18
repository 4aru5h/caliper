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
    /// A pattern anywhere in the file that comes just before the version,
    /// for libraries that state it in code rather than in a comment.
    marker: Option<&'static str>,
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
        marker: None,
    }
}

impl Library {
    const fn marked(self, marker: &'static str) -> Self {
        Self {
            marker: Some(marker),
            ..self
        }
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
    library("moment", "Moment.js", &["moment.js"], None).marked(r"//! moment\.js\s*//! version : "),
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
    // Added in v1.0 Wave 3.
    library("@angular/core", "Angular", &["angular-core"], None),
    library(
        "backbone",
        "Backbone.js",
        &["backbone.js"],
        Some(r"Backbone\.js "),
    ),
    library("bootbox", "Bootbox", &["bootbox.js"], None)
        .marked(r"bootbox\.js(?s:.){0,40}?version:\s*"),
    library(
        "bootstrap-select",
        "Bootstrap-select",
        &[],
        Some("Bootstrap-select v"),
    ),
    library("ckeditor5", "CKEditor 5", &[], None),
    library("codemirror", "CodeMirror", &[], None).marked(r#"CodeMirror\.version\s*=\s*["']"#),
    library("crypto-js", "CryptoJS", &["cryptojs"], None),
    library("dojo", "Dojo", &[], None),
    library("echarts", "Apache ECharts", &[], None),
    library("fabric", "Fabric.js", &["fabric.js"], None).marked(r#"fabric\|\|\{version:\s*["']"#),
    library("firebase", "Firebase JS SDK", &["firebasejs"], None),
    library("foundation-sites", "Foundation", &["foundation"], None),
    library(
        "froala-editor",
        "Froala Editor",
        &["froala_editor", "froala"],
        Some("froala_editor v"),
    ),
    library("grapesjs", "GrapesJS", &[], None),
    library("highcharts", "Highcharts", &[], Some("Highcharts JS v")),
    library(
        "jquery-mobile",
        "jQuery Mobile",
        &["jquery.mobile", "jquerymobile"],
        Some("jQuery Mobile (?:v)?"),
    ),
    library(
        "js-cookie",
        "JavaScript Cookie",
        &[],
        Some("JavaScript Cookie v"),
    ),
    library("jspdf", "jsPDF", &[], None)
        .marked(r"jsPDF - PDF Document creation from JavaScript\s*\*?\s*Version "),
    library("jsrsasign", "jsrsasign", &[], None),
    library("jszip", "JSZip", &[], Some("JSZip v")),
    library("katex", "KaTeX", &[], None),
    library("keycloak-js", "Keycloak JS adapter", &["keycloak"], None),
    library("markdown-it", "markdown-it", &[], Some("markdown-it ")),
    library(
        "materialize-css",
        "Materialize",
        &["materialize"],
        Some("Materialize v"),
    ),
    library("mathjax", "MathJax", &[], None),
    library("moment-timezone", "Moment Timezone", &[], None)
        .marked(r"moment-timezone\.js\s*//! version : "),
    library("next", "Next.js", &[], None),
    library("node-forge", "Forge", &["forge"], None),
    library("papaparse", "Papa Parse", &[], None).marked(r"Papa Parse\s*v"),
    library("pdfjs-dist", "PDF.js", &["pdf.js", "pdfjs"], None)
        .marked(r#"pdfjsVersion\s*=\s*["']"#),
    library("preact", "Preact", &[], None),
    library("react", "React", &[], None),
    library("react-dom", "ReactDOM", &[], None),
    library("redoc", "Redoc", &[], None),
    library("showdown", "Showdown", &[], Some("showdown v ?")),
    library("svelte", "Svelte", &[], None),
    library("sweetalert2", "SweetAlert2", &[], Some("sweetalert2 v")),
    library(
        "swagger-ui-dist",
        "Swagger UI",
        &["swagger-ui", "swagger-ui-bundle"],
        None,
    ),
    library("trix", "Trix", &[], None),
    library(
        "ua-parser-js",
        "UAParser.js",
        &["ua-parser"],
        Some(r"UAParser\.js v"),
    ),
    library("xlsx", "SheetJS", &["sheetjs"], None),
    library("ag-grid-community", "AG Grid", &[], None),
    library("auth0-js", "Auth0.js", &["auth0"], Some("auth0-js v")),
    library("auth0-lock", "Auth0 Lock", &[], None),
    library(
        "aws-sdk",
        "AWS SDK for JavaScript",
        &[],
        Some("AWS SDK for JavaScript v"),
    ),
    library("bootstrap-tagsinput", "Bootstrap Tags Input", &[], None),
    library("handsontable", "Handsontable", &[], None),
    library("jodit", "Jodit", &[], None),
    library("jquery-deparam", "jQuery deparam", &[], None),
    library("jquery-ujs", "jQuery UJS", &[], None),
    library("jquery.terminal", "jQuery Terminal", &[], None),
    library("js-yaml", "JS-YAML", &[], Some("js-yaml ")),
    library("luxon", "Luxon", &[], None),
    library(
        "mediaelement",
        "MediaElement.js",
        &["mediaelement-and-player"],
        None,
    )
    .marked(r#"mejs\.version\s*=\s*["']"#),
    library("openpgp", "OpenPGP.js", &[], Some(r"OpenPGP\.js v")),
    library("pivottable", "PivotTable.js", &[], None),
    library("plupload", "Plupload", &[], None)
        .marked(r"Plupload - multi-runtime File Uploader\s*\*?\s*v"),
    library("remarkable", "Remarkable", &[], Some("remarkable ")),
    library("sanitize-html", "sanitize-html", &[], None),
    library("suneditor", "SunEditor", &[], None),
    library("urijs", "URI.js", &["uri.js"], None)
        .marked(r"URI\.js - Mutating URLs(?s:.){0,40}?Version: "),
    library("validator", "validator.js", &["validator.js"], None),
    library("vue-i18n", "Vue I18n", &[], None),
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

/// The [`fingerprint`] of each published build of a vulnerable version, with
/// its package and version. Made with
/// `cargo run -p caliper-auditor --example update_library_hashes`.
static HASHES: LazyLock<BTreeMap<String, (String, String)>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("library_hashes.json")).expect("library_hashes.json is valid")
});

/// A SHA-256 of a script, in hexadecimal, that survives the usual changes
/// made when a library is copied into a site: a new file name, the license
/// comment at the top removed, the source map line removed, Windows line
/// endings and surrounding white space.
pub fn fingerprint(script: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, normalized(script).as_bytes());
    digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// What [`fingerprint`] hashes.
fn normalized(script: &str) -> String {
    let mut text = script.replace("\r\n", "\n");
    loop {
        let trimmed = text.trim_start();
        let rest = if let Some(rest) = trimmed.strip_prefix("/*") {
            match rest.find("*/") {
                Some(end) => rest[end + 2..].to_owned(),
                None => break,
            }
        } else if trimmed.starts_with("//") && !trimmed.starts_with("//#") {
            match trimmed.find('\n') {
                Some(end) => trimmed[end + 1..].to_owned(),
                None => String::new(),
            }
        } else {
            break;
        };
        text = rest;
    }
    let mut text = text.trim().to_owned();
    if let Some(at) = text.rfind("//# sourceMappingURL=")
        && !text[at..].contains('\n')
    {
        text.truncate(at);
    }
    text.trim().to_owned()
}

/// Whether any advisory applies to this version of `package`. For the data
/// update tools.
#[doc(hidden)]
pub fn is_affected(package: &str, version: &Version) -> bool {
    ADVISORIES.get(package).is_some_and(|advisories| {
        advisories
            .iter()
            .any(|advisory| advisory.ranges.iter().any(|range| range.contains(version)))
    })
}

/// Recognizes a published build of a library by its contents alone.
fn from_hash(script: &str) -> Option<(&'static Library, Version)> {
    from_hash_in(&HASHES, script)
}

fn from_hash_in(
    hashes: &BTreeMap<String, (String, String)>,
    script: &str,
) -> Option<(&'static Library, Version)> {
    // Every fingerprinted build is far longer; this keeps an empty or
    // trivial script from ever matching one.
    if normalized(script).len() < 1024 {
        return None;
    }
    let (package, release) = hashes.get(&fingerprint(script))?;
    Some((named(package)?, version(release)?))
}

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

/// Patterns for the libraries that state their version in code.
static MARKERS: LazyLock<Vec<(&'static Library, Regex)>> = LazyLock::new(|| {
    LIBRARIES
        .iter()
        .filter_map(|library| {
            let marker = library.marker?;
            let marker = match marker.contains("{v}") {
                true => marker.replace("{v}", VERSION),
                false => format!("{marker}{VERSION}"),
            };
            Some((library, pattern(&marker)))
        })
        .collect()
});

/// Angular 2 and later name their version on the page's root element.
static NG_VERSION: LazyLock<Regex> =
    LazyLock::new(|| pattern(&format!(r#"\sng-version="{VERSION}""#)));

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

/// Recognizes libraries from the comments inside a script, or the
/// statements that set its version.
fn from_contents(script: &str) -> impl Iterator<Item = (&'static Library, Version)> {
    BANNERS
        .iter()
        .chain(MARKERS.iter())
        .flat_map(move |(library, banner)| {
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
            if page.kind == ResourceKind::Document
                && let Some(found) = NG_VERSION.captures(&page.body)
                && let (Some(library), Some(version)) = (named("@angular/core"), version(&found[1]))
            {
                let detail = format!(
                    "The page names {} {version} on its root element",
                    library.name
                );
                add(
                    library,
                    version,
                    Evidence::automated(page.url.clone(), detail),
                );
            }
            if page.kind == ResourceKind::Script {
                let stated: Vec<_> = from_contents(&page.body).collect();
                // A renamed copy, whose license comment may be gone too.
                if let Some((library, version)) = from_hash(&page.body)
                    && !stated
                        .iter()
                        .any(|(named, _)| named.package == library.package)
                {
                    let detail = format!(
                        "Is an unchanged copy of {} {version} (matched by its SHA-256 fingerprint)",
                        library.name
                    );
                    add(
                        library,
                        version,
                        Evidence::automated(page.url.clone(), detail),
                    );
                }
                for (library, version) in stated {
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
        for version in &found.versions {
            for advisory in affecting(library, version) {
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
    fn recognizes_versions_stated_in_code_and_on_the_page() {
        let cases = [
            (
                "//! moment.js\n//! version : 2.29.1\n//! authors",
                "moment",
                "2.29.1",
            ),
            ("const pdfjsVersion = '2.16.105';", "pdfjs-dist", "2.16.105"),
            ("CodeMirror.version = \"5.58.1\";", "codemirror", "5.58.1"),
            ("mejs.version = '4.2.16';", "mediaelement", "4.2.16"),
            ("/*! @azure/msal-browser v2.30.0 */", "", ""),
            ("/*! OpenPGP.js v4.10.4 - 2021 */", "openpgp", "4.10.4"),
            ("// AWS SDK for JavaScript v2.814.0\n", "aws-sdk", "2.814.0"),
        ];
        for (script, package, version) in cases {
            let found: Vec<_> = from_contents(script)
                .map(|(library, version)| (library.package, version.to_string()))
                .collect();
            if package.is_empty() {
                assert!(found.is_empty(), "{script}: {found:?}");
            } else {
                assert_eq!(found, [(package, version.to_owned())], "{script}");
            }
        }
        let page = CrawledPage {
            url: "https://example.com/".parse().unwrap(),
            status: 200,
            kind: ResourceKind::Document,
            headers: Vec::new(),
            body: r#"<app-root _nghost-ng-c1 ng-version="11.0.4"></app-root>"#.into(),
            title: None,
            forms: Vec::new(),
            subresources: Vec::new(),
        };
        let scan = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![page],
            tls: None,
            cors_probed: false,
            coverage_warnings: Vec::new(),
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };
        let target = ScanTarget::new(
            "https://example.com/".parse().unwrap(),
            Authorization::now("Test", None).unwrap(),
        )
        .unwrap();
        let findings = VulnerableLibraryCheck.run(&target, &scan);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind(), "libraries.vulnerable#@angular/core");
        assert!(findings[0].title.contains("Angular 11.0.4"));
    }

    #[test]
    fn a_renamed_or_stripped_copy_is_recognized_by_its_fingerprint() {
        let original = format!(
            "/*! Lodash v4.17.15 | license */\n!function(){{{}}}();\n//# sourceMappingURL=lodash.min.js.map\n",
            "var a=1;".repeat(300)
        );
        let mut hashes = BTreeMap::new();
        hashes.insert(
            fingerprint(&original),
            ("lodash".to_owned(), "4.17.15".to_owned()),
        );
        let stripped = format!("!function(){{{}}}();", "var a=1;".repeat(300));
        let windows = original.replace('\n', "\r\n");
        let relicensed = format!("/* vendor.js, bundled 2026 */\n// copied\n{stripped}\n");
        for copy in [&original, &stripped, &windows, &relicensed] {
            let (library, version) = from_hash_in(&hashes, copy).expect("recognized");
            assert_eq!(
                (library.package, version.to_string().as_str()),
                ("lodash", "4.17.15")
            );
        }
        let changed = stripped.replacen("a=1", "a=2", 1);
        assert!(
            from_hash_in(&hashes, &changed).is_none(),
            "one byte changed"
        );
        let mut tiny = BTreeMap::new();
        tiny.insert(fingerprint(""), ("lodash".to_owned(), "4.17.15".to_owned()));
        assert!(from_hash_in(&tiny, "/* nothing */").is_none());
        assert!(from_hash_in(&tiny, &format!("/*{}*/", " ".repeat(2000))).is_none());
    }

    #[test]
    fn every_fingerprint_names_a_vulnerable_version_of_a_known_library() {
        assert!(HASHES.len() > 250, "{}", HASHES.len());
        for (hash, (package, release)) in HASHES.iter() {
            assert_eq!(hash.len(), 64);
            let library = named(package).unwrap_or_else(|| panic!("{package}"));
            let version = version(release).unwrap();
            assert!(
                !affecting(library, &version).is_empty(),
                "{package} {release}"
            );
        }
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
                    discovered: Default::default(),
                    cloud: Vec::new(),
                    authenticated: false,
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
        assert!(finding.remediation.is_empty(), "diagnosis only");
        assert_eq!(finding.evidence.len(), 3);
        assert!(finding.cvss.is_some());
    }
}
