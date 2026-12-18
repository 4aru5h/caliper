//! Downloads the advisories that `VulnerableLibraryCheck` uses:
//! `cargo run -p caliper-auditor --example update_advisories`

use std::{collections::BTreeMap, error::Error, fs};

use caliper_auditor::libraries::{Advisory, LIBRARIES, Range};
use caliper_core::cvss::BaseVector;
use semver::Version;
use serde_json::{Value, json};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let client = reqwest::Client::new();
    let mut libraries = BTreeMap::new();
    for library in LIBRARIES {
        let query = json!({ "package": { "name": library.package, "ecosystem": "npm" } });
        let response = client
            .post("https://api.osv.dev/v1/query")
            .body(query.to_string())
            .send()
            .await?
            .error_for_status()?;
        let results: Value = serde_json::from_slice(&response.bytes().await?)?;
        let mut advisories: Vec<_> = results["vulns"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| advisory(entry, library.package))
            .collect();
        advisories.sort_by(|a, b| a.id.cmp(&b.id));
        println!("{}: {}", library.package, advisories.len());
        libraries.insert(library.package, advisories);
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/advisories.json");
    fs::write(path, format!("{:#}\n", serde_json::to_value(libraries)?))?;
    Ok(())
}

fn advisory(entry: &Value, package: &str) -> Option<Advisory> {
    let id = entry["id"].as_str()?;
    // Malicious copies of a package are a different problem.
    if id.starts_with("MAL-") || !entry["withdrawn"].is_null() {
        return None;
    }
    let items = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let ranges: Vec<_> = items(&entry["affected"])
        .iter()
        .filter(|affected| {
            // Other registries use some of the same names.
            let named = &affected["package"];
            named["name"] == package && named["ecosystem"] == "npm"
        })
        .flat_map(|affected| {
            let ranges = items(&affected["ranges"]);
            if ranges.is_empty() {
                // A few advisories only list the exact versions.
                items(&affected["versions"]).iter().map(exactly).collect()
            } else {
                let events = ranges.iter().map(|range| items(&range["events"]));
                events
                    .flat_map(|events| between(&events))
                    .collect::<Vec<_>>()
            }
        })
        .collect();
    if ranges.is_empty() {
        return None;
    }
    Some(Advisory {
        id: id.to_owned(),
        cve: items(&entry["aliases"])
            .iter()
            .filter_map(Value::as_str)
            .find(|alias| alias.starts_with("CVE-"))
            .map(str::to_owned),
        summary: entry["summary"].as_str().unwrap_or(id).trim().to_owned(),
        cvss: items(&entry["severity"])
            .iter()
            .filter(|severity| severity["type"] == "CVSS_V3")
            .find_map(|severity| base_vector(severity["score"].as_str()?)),
        ranges,
    })
}

fn exactly(version: &Value) -> Range {
    Range {
        introduced: parse(version),
        fixed: None,
        last_affected: Some(parse(version)),
    }
}

/// Each `introduced` event starts a range, which the next event ends.
fn between(events: &[Value]) -> Vec<Range> {
    let version = |event: &Value, kind: &str| event.get(kind).map(parse);
    events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| {
            let end = events.get(index + 1);
            Some(Range {
                introduced: version(event, "introduced")?,
                fixed: end.and_then(|end| version(end, "fixed")),
                last_affected: end.and_then(|end| version(end, "last_affected")),
            })
        })
        .collect()
}

/// Stops the update if a version can't be read. Skipping it would hide
/// vulnerabilities, or report them in fixed versions.
fn parse(version: &Value) -> Version {
    match version.as_str() {
        Some("0") => Version::new(0, 0, 0),
        // `13.0` means `13.0.0`; reading it so hides nothing.
        Some(text) if !text.contains('-') && text.split('.').count() < 3 => {
            let mut parts = text.split('.').map(|part| part.parse::<u64>().ok());
            let major = parts.next().flatten();
            let minor = parts.next().unwrap_or(Some(0));
            match (major, minor) {
                (Some(major), Some(minor)) => Version::new(major, minor, 0),
                _ => panic!("can't read the version {version}"),
            }
        }
        text => text
            .and_then(|text| Version::parse(text).ok())
            .unwrap_or_else(|| panic!("can't read the version {version}")),
    }
}

/// Reads the base metrics, which mean the same in CVSS 3.0 and 3.1.
fn base_vector(text: &str) -> Option<BaseVector> {
    let metrics: Vec<_> = text.split('/').skip(1).take(8).collect();
    format!("CVSS:3.1/{}", metrics.join("/")).parse().ok()
}
