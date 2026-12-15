use caliper_core::{AssessmentProject, Finding, Presence, Source, Status, cvss::Severity};
use serde_json::{Value, json};

use crate::web_url;

/// Renders the findings as SARIF 2.1.0, for code-scanning dashboards.
///
/// Dismissed findings are included but marked as suppressed. Findings that are
/// gone are left out.
pub fn render_sarif(project: &AssessmentProject) -> String {
    let findings: Vec<_> = project
        .findings
        .iter()
        .filter(|finding| finding.presence != Presence::Gone)
        .collect();
    let rules: Vec<_> = findings.iter().map(|finding| rule(finding)).collect();
    let results: Vec<_> = findings
        .iter()
        .enumerate()
        .map(|(index, finding)| result(project, index, finding))
        .collect();

    let log = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "Caliper",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            }},
            "results": results,
        }],
    });
    format!("{log:#}")
}

/// Findings are already grouped by issue, so each one gets its own rule.
fn rule(finding: &Finding) -> Value {
    let mut tags = vec!["security".to_owned()];
    tags.extend(finding.cwe.map(|cwe| format!("external/cwe/cwe-{cwe:03}")));
    let mut properties = json!({ "tags": tags });
    // GitHub ranks alerts by this score. Informational findings have none.
    if finding.severity() != Severity::None {
        properties["security-severity"] = json!(finding.score().to_string());
    }

    let mut rule = json!({
        "id": finding.id,
        "shortDescription": { "text": finding.title },
        "fullDescription": { "text": or_title(&finding.description, finding) },
        "help": { "text": or_title(&finding.description, finding) },
        "properties": properties,
    });
    let help = finding
        .references
        .iter()
        .find_map(|reference| web_url(reference));
    if let Some(url) = help {
        rule["helpUri"] = json!(url);
    }
    rule
}

fn result(project: &AssessmentProject, rule_index: usize, finding: &Finding) -> Value {
    let mut places: Vec<_> = finding
        .locations()
        .iter()
        .map(ToString::to_string)
        .collect();
    if places.is_empty() {
        // GitHub rejects results without a location.
        let website = finding
            .asset
            .as_deref()
            .and_then(|origin| project.website(origin))
            .or(project.websites.first());
        places.extend(website.map(|website| website.target.base_url().to_string()));
    }
    let locations: Vec<_> = places
        .into_iter()
        .map(|url| json!({ "physicalLocation": { "artifactLocation": { "uri": url } } }))
        .collect();
    let mut properties = json!({
        "source": match finding.source {
            Source::Manual => "manual",
            Source::Automated { .. } => "automated",
        },
    });
    if let Some(vector) = finding.cvss {
        properties["cvssV3_1"] = json!(vector);
    }
    let suppressions = match finding.status {
        Status::Dismissed => json!([{ "kind": "external", "status": "accepted" }]),
        Status::Open | Status::Confirmed => json!([]),
    };

    json!({
        "ruleId": finding.id,
        "ruleIndex": rule_index,
        "level": match finding.severity() {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::None => "note",
        },
        "message": { "text": or_title(&finding.description, finding) },
        "locations": locations,
        "partialFingerprints": { "caliperFindingId/v1": finding.id },
        "suppressions": suppressions,
        "properties": properties,
    })
}

fn or_title<'a>(text: &'a str, finding: &'a Finding) -> &'a str {
    if text.trim().is_empty() {
        &finding.title
    } else {
        text
    }
}
