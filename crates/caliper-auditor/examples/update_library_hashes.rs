//! Records the fingerprints of published builds of vulnerable library
//! versions, so a renamed copy is still recognized:
//! `cargo run -p caliper-auditor --example update_library_hashes`
//!
//! Files come from jsDelivr's copy of npm. Only package names, versions and
//! file paths are sent.

use std::collections::{BTreeMap, BTreeSet};
use std::{error::Error, fs, time::Duration};

use caliper_auditor::libraries::{fingerprint, is_affected};
use semver::Version;
use serde_json::Value;

/// The builds sites copy most, as paths inside each npm package. The first
/// path a version has is used.
const FILES: &[(&str, &[&str])] = &[
    ("angular", &["angular.min.js"]),
    ("axios", &["dist/axios.min.js"]),
    (
        "bootstrap",
        &[
            "dist/js/bootstrap.min.js",
            "dist/js/bootstrap.bundle.min.js",
        ],
    ),
    ("bootstrap-select", &["dist/js/bootstrap-select.min.js"]),
    ("chart.js", &["dist/Chart.min.js", "dist/chart.umd.js"]),
    ("ckeditor4", &["ckeditor.js"]),
    ("crypto-js", &["crypto-js.js"]),
    (
        "datatables.net",
        &["js/jquery.dataTables.min.js", "js/dataTables.min.js"],
    ),
    ("dompurify", &["dist/purify.min.js"]),
    ("handlebars", &["dist/handlebars.min.js"]),
    ("highcharts", &["highcharts.js"]),
    ("jquery", &["dist/jquery.min.js", "dist/jquery.js"]),
    ("jquery-ui", &["dist/jquery-ui.min.js", "jquery-ui.min.js"]),
    ("jquery-validation", &["dist/jquery.validate.min.js"]),
    ("js-yaml", &["dist/js-yaml.min.js"]),
    ("jspdf", &["dist/jspdf.umd.min.js", "dist/jspdf.min.js"]),
    ("jsrsasign", &["lib/jsrsasign-all-min.js"]),
    ("jszip", &["dist/jszip.min.js"]),
    ("katex", &["dist/katex.min.js"]),
    ("knockout", &["build/output/knockout-latest.js"]),
    ("lodash", &["lodash.min.js", "lodash.js"]),
    ("markdown-it", &["dist/markdown-it.min.js"]),
    ("marked", &["marked.min.js", "lib/marked.js"]),
    ("moment", &["min/moment.min.js", "moment.js"]),
    ("node-forge", &["dist/forge.min.js"]),
    ("pdfjs-dist", &["build/pdf.min.js", "build/pdf.js"]),
    ("prismjs", &["prism.js"]),
    ("quill", &["dist/quill.min.js"]),
    ("react-dom", &["umd/react-dom.production.min.js"]),
    ("select2", &["dist/js/select2.min.js"]),
    ("showdown", &["dist/showdown.min.js"]),
    ("summernote", &["dist/summernote.min.js"]),
    ("sweetalert2", &["dist/sweetalert2.all.min.js"]),
    ("swagger-ui-dist", &["swagger-ui-bundle.js"]),
    ("tinymce", &["tinymce.min.js"]),
    ("ua-parser-js", &["dist/ua-parser.min.js"]),
    ("underscore", &["underscore-min.js"]),
    ("urijs", &["src/URI.min.js"]),
    ("validator", &["validator.min.js"]),
    ("vue", &["dist/vue.min.js", "dist/vue.global.prod.js"]),
];

/// Vulnerable versions fingerprinted per package: the newest patch of each
/// of the newest minor releases.
const VERSIONS_PER_PACKAGE: usize = 10;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let client = reqwest::Client::builder()
        .user_agent("caliper-data-update")
        .timeout(Duration::from_secs(60))
        .build()?;
    let mut hashes: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (package, paths) in FILES {
        let listing = client
            .get(format!(
                "https://data.jsdelivr.com/v1/packages/npm/{package}"
            ))
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        let listing: Value = serde_json::from_slice(&listing)?;
        let versions = chosen(package, &listing);
        let mut recorded = 0;
        for version in versions {
            for path in *paths {
                tokio::time::sleep(Duration::from_millis(150)).await;
                let url = format!("https://cdn.jsdelivr.net/npm/{package}@{version}/{path}");
                let Ok(response) = client.get(&url).send().await else {
                    continue;
                };
                if !response.status().is_success() {
                    continue;
                }
                let bytes = response.bytes().await?;
                let text = String::from_utf8_lossy(&bytes);
                hashes.insert(
                    fingerprint(&text),
                    ((*package).to_owned(), version.to_string()),
                );
                recorded += 1;
                break;
            }
        }
        println!("{package}: {recorded}");
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/library_hashes.json");
    fs::write(path, format!("{:#}\n", serde_json::to_value(&hashes)?))?;
    println!("{} fingerprints", hashes.len());
    Ok(())
}

/// The vulnerable releases to fingerprint, newest first.
fn chosen(package: &str, listing: &Value) -> Vec<Version> {
    let versions = listing["versions"].as_array().cloned().unwrap_or_default();
    let mut newest: BTreeMap<(u64, u64), Version> = BTreeMap::new();
    for entry in versions {
        let text = entry["version"]
            .as_str()
            .or(entry.as_str())
            .unwrap_or_default();
        let Ok(version) = Version::parse(text) else {
            continue;
        };
        if !version.pre.is_empty() || !is_affected(package, &version) {
            continue;
        }
        let key = (version.major, version.minor);
        if newest.get(&key).is_none_or(|known| *known < version) {
            newest.insert(key, version);
        }
    }
    let picked: BTreeSet<Version> = newest
        .into_values()
        .rev()
        .take(VERSIONS_PER_PACKAGE)
        .collect();
    picked.into_iter().rev().collect()
}
