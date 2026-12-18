//! The verification certificate: one or two pages showing what was fixed,
//! proven by a later scan, with the posture before and after.
//!
//! It states facts the project records: when each finding was first seen,
//! when a scan of the same places no longer found it, and who authorized
//! the scans. Its digest is a SHA-256 of that state, so a copy of the
//! project file can show that the certificate wasn't altered.

use std::cmp::Reverse;
use std::fmt::Write;

use caliper_core::advice::plain;
use caliper_core::score::Posture;
use caliper_core::{AssessmentProject, Asset, Finding, Presence, Status};
use chrono::{DateTime, SecondsFormat, Utc};
use maud::{DOCTYPE, Markup, html};

use crate::html::{class, count, date, head, label, logo_size};
use crate::posture::card;

/// Open findings listed before the rest are counted, to keep it short.
const MAX_OPEN: usize = 8;

/// Renders the verification certificate as one self-contained HTML document.
pub fn render_proof(project: &AssessmentProject, generated_at: DateTime<Utc>) -> String {
    let before = project.posture_before();
    let now = project.posture();
    let mut fixed: Vec<&Finding> = project
        .findings
        .iter()
        .filter(|f| f.presence == Presence::Gone && f.status != Status::Dismissed)
        .collect();
    fixed.sort_by_key(|f| (Reverse(f.score()), f.id.as_str()));
    let open = crate::reportable(project);
    let accepted: Vec<&Finding> = project
        .findings
        .iter()
        .filter(|f| f.status == Status::Dismissed && f.presence != Presence::Gone)
        .collect();
    let report = &project.report;
    let digest = proof_digest(project);

    html! {
        (DOCTYPE)
        html lang="en" {
            (head(
                &format!("Security Verification Certificate: {}", project.client),
                include_str!("proof.css"),
            ))
            body.proof {
                header.masthead {
                    div.firm {
                        @if let Some(logo) = report.logo.as_deref().filter(|logo| logo_size(logo).is_some()) {
                            img src=(logo) alt=(report.prepared_by);
                        } @else {
                            (report.prepared_by)
                        }
                    }
                    div {
                        p.kicker { "Security Verification Certificate" }
                        h1 { (project.client) }
                        p.assets { (names(project)) }
                    }
                    dl.issued {
                        div { dt { "Issued" } dd { (date(generated_at)) } }
                        div { dt { "Assessment" } dd { (project.name) } }
                    }
                }
                main {
                    section.scores {
                        (tile(before.as_ref(), "Before remediation"))
                        div.arrow aria-hidden="true" { "→" }
                        (tile(now.as_ref(), "After verification"))
                    }
                    p.lead { (statement(before.as_ref(), now.as_ref(), fixed.len(), open.len())) }
                    dl.tally {
                        div { dt { "Verified fixed" } dd.good { (fixed.len()) } }
                        div { dt { "Still open" } dd { (open.len()) } }
                        div { dt { "Accepted risk" } dd { (accepted.len()) } }
                    }

                    section {
                        h2 { "Findings verified as fixed" }
                        @if fixed.is_empty() {
                            p { "No finding has been verified as fixed yet." }
                        } @else {
                            p.small {
                                "Each was reported by an earlier scan. A later scan examined the same places "
                                "and no longer found it."
                            }
                            table {
                                thead { tr {
                                    th scope="col" { "Finding" }
                                    th scope="col" { "Severity" }
                                    th scope="col" { "First seen (UTC)" }
                                    th scope="col" { "Verified fixed (UTC)" }
                                } }
                                tbody {
                                    @for finding in &fixed {
                                        tr {
                                            td {
                                                (title(finding))
                                                @if let Some(name) = asset_of(project, finding) {
                                                    br; span.mono { (name) }
                                                }
                                            }
                                            td { span.severity.(class(finding.severity())) { (label(finding.severity())) } }
                                            td.when { (first_seen(project, finding).map(stamp).unwrap_or_else(|| "Not recorded".to_owned())) }
                                            td.when { (stamp(finding.since)) }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    @if !open.is_empty() {
                        section {
                            h2 { "Still open" }
                            ul.compact {
                                @for finding in open.iter().take(MAX_OPEN) {
                                    li {
                                        span.severity.(class(finding.severity())) { (label(finding.severity())) }
                                        " " (title(finding))
                                        @if finding.presence == Presence::NotChecked { span.small { " (not rechecked)" } }
                                    }
                                }
                                @if open.len() > MAX_OPEN {
                                    li.small { "and " (open.len() - MAX_OPEN) " more, listed in the full report" }
                                }
                            }
                        }
                    }
                    @if !accepted.is_empty() {
                        section {
                            h2 { "Accepted risk" }
                            p.small { "Reviewed and dismissed by the assessor, as a false alarm or a risk the client accepts." }
                            ul.compact {
                                @for finding in &accepted {
                                    li { (title(finding)) " (" (label(finding.severity())) ")" }
                                }
                            }
                        }
                    }

                    section.authorization {
                        h2 { "Authorization" }
                        table {
                            thead { tr {
                                th scope="col" { "Asset" }
                                th scope="col" { "Authorized by" }
                                th scope="col" { "Last scanned (UTC)" }
                            } }
                            tbody {
                                @for asset in project.assets() {
                                    @let authorization = asset.authorization();
                                    tr {
                                        td.mono { (asset.name()) }
                                        td {
                                            (authorization.confirmed_by) ", " (date(authorization.confirmed_at))
                                            @if let Some(reference) = &authorization.reference { br; span.small { (reference) } }
                                        }
                                        td.when { (asset.last_scan().map(stamp).unwrap_or_else(|| "Never".to_owned())) }
                                    }
                                }
                            }
                        }
                    }

                    section.digest {
                        h2 { "Verification digest" }
                        p.small {
                            "SHA-256 of who prepared this certificate and for whom, the findings with their titles, status and dates, the scores and the authorizations "
                            "above. Recomputing it from the same project file gives the same value."
                        }
                        p.hash { (grouped(&digest)) }
                    }
                }
                footer {
                    p {
                        "This certificate reflects automated, non-destructive checks of the assets listed, "
                        "at the times shown. It covers only what those checks examine and does not "
                        "guarantee the absence of other vulnerabilities."
                    }
                    @if !report.contact.trim().is_empty() {
                        p { (report.prepared_by) " · " (report.contact) }
                    }
                }
            }
        }
    }
    .into_string()
}

fn tile(posture: Option<&Posture>, caption: &str) -> Markup {
    match posture {
        Some(posture) => card(posture, caption),
        None => html! {
            div.posture.empty { div.figure { p.caption { (caption) } p.number { "-" } } }
        },
    }
}

fn statement(before: Option<&Posture>, now: Option<&Posture>, fixed: usize, open: usize) -> String {
    let (Some(before), Some(now)) = (before, now) else {
        return "Nothing has been scanned yet, so there is nothing to verify.".to_owned();
    };
    let movement = if now.score > before.score {
        format!(
            "The security posture improved from {} ({}) to {} ({})",
            before.score, before.grade, now.score, now.grade
        )
    } else {
        format!("The security posture is {} ({})", now.score, now.grade)
    };
    format!(
        "{movement}, with {} verified as fixed by a later scan and {} still open.",
        count(fixed, "finding", "findings"),
        open
    )
}

fn title(finding: &Finding) -> &str {
    plain(finding).map_or(finding.title.as_str(), |plain| plain.title)
}

fn asset_of(project: &AssessmentProject, finding: &Finding) -> Option<String> {
    if project.assets().count() < 2 {
        return None;
    }
    project.asset(finding.asset.as_deref()?).map(Asset::name)
}

/// When it was first reported, or for projects older than that record, the
/// asset's first scan.
fn first_seen(project: &AssessmentProject, finding: &Finding) -> Option<DateTime<Utc>> {
    finding.first_seen.or_else(|| {
        let asset = project.asset(finding.asset.as_deref()?)?;
        asset.history().first().copied()
    })
}

fn stamp(at: DateTime<Utc>) -> String {
    at.format("%-d %b %Y %H:%M").to_string()
}

fn names(project: &AssessmentProject) -> String {
    let names: Vec<String> = project.assets().map(Asset::name).collect();
    names.join(", ")
}

/// The digest in groups of eight, so it can be read aloud and compared.
fn grouped(digest: &str) -> String {
    let chars: Vec<char> = digest.chars().collect();
    let groups: Vec<String> = chars.chunks(8).map(|g| g.iter().collect()).collect();
    groups.join(" ")
}

/// The SHA-256, in hex, of what the certificate states: who prepared it
/// and for whom, the scores, every finding's title, status, score and
/// dates, and each asset's authorization. It doesn't depend on when the
/// certificate was printed.
pub fn proof_digest(project: &AssessmentProject) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, canonical(project).as_bytes());
    digest.as_ref().iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

/// What the digest covers, as compact JSON: every text is a quoted, escaped
/// string, so no value can pass for a separator or another field, and
/// findings and assets are sorted by ID, so the order they were added in
/// doesn't matter.
fn canonical(project: &AssessmentProject) -> String {
    let rfc = |at: DateTime<Utc>| at.to_rfc3339_opts(SecondsFormat::Secs, true);
    let posture = |p: Option<Posture>| match p {
        Some(p) => serde_json::json!({ "score": p.score, "grade": p.grade.label() }),
        None => serde_json::Value::Null,
    };
    let mut findings: Vec<&Finding> = project.findings.iter().collect();
    findings.sort_by(|a, b| a.id.cmp(&b.id));
    let findings: Vec<serde_json::Value> = findings
        .into_iter()
        .map(|finding| {
            serde_json::json!({
                "id": finding.id,
                "title": finding.title,
                "shown_title": title(finding),
                "status": format!("{:?}", finding.status),
                "presence": format!("{:?}", finding.presence),
                "since": rfc(finding.since),
                "first_seen": finding.first_seen.map(rfc),
                "score": finding.score().to_string(),
            })
        })
        .collect();
    let mut assets: Vec<(String, serde_json::Value)> = project
        .assets()
        .map(|asset| {
            let authorization = asset.authorization();
            let id = asset.id();
            let value = serde_json::json!({
                "id": id,
                "authorized_by": authorization.confirmed_by,
                "authorized_at": rfc(authorization.confirmed_at),
                "reference": authorization.reference,
                "last_scan": asset.last_scan().map(rfc),
            });
            (id, value)
        })
        .collect();
    assets.sort_by(|a, b| a.0.cmp(&b.0));
    let assets: Vec<serde_json::Value> = assets.into_iter().map(|(_, value)| value).collect();
    let report = &project.report;
    serde_json::json!({
        "format": "caliper-proof-v2",
        "client": project.client,
        "name": project.name,
        "prepared_by": report.prepared_by,
        "contact": report.contact,
        "before": posture(project.posture_before()),
        "now": posture(project.posture()),
        "findings": findings,
        "assets": assets,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_digest_is_sha256_and_follows_the_state() {
        let mut project = AssessmentProject::empty("Audit", "Client");
        let first = proof_digest(&project);
        assert_eq!(first.len(), 64);
        assert_eq!(
            first,
            proof_digest(&project),
            "the same state, the same digest"
        );
        project.client = "Another client".into();
        assert_ne!(first, proof_digest(&project));

        // The algorithm itself, on a known value.
        let known = ring::digest::digest(&ring::digest::SHA256, b"abc");
        assert_eq!(
            known.as_ref()[..4],
            [0xba, 0x78, 0x16, 0xbf],
            "SHA-256 of \"abc\" starts ba7816bf"
        );
        assert_eq!(grouped("0123456789abcdef"), "01234567 89abcdef");
    }

    fn with_site() -> AssessmentProject {
        let authorization = caliper_core::Authorization {
            confirmed_by: "Owner".into(),
            confirmed_at: "2026-01-01T00:00:00Z".parse().unwrap(),
            reference: Some("EL-1".into()),
        };
        let target =
            caliper_core::ScanTarget::new("https://a.example/".parse().unwrap(), authorization)
                .unwrap();
        let mut project = AssessmentProject::new("Audit", "Client", target);
        let mut finding = Finding::automated("manual-x", None, "First title");
        finding.since = "2026-01-02T00:00:00Z".parse().unwrap();
        project.findings.push(finding);
        project
    }

    #[test]
    fn separators_in_text_cant_make_two_states_look_alike() {
        // Under a line-based form, these two printed the same text.
        let mut one = AssessmentProject::empty("b", "a");
        one.client = "a\nname:b".into();
        one.name = String::new();
        let mut two = AssessmentProject::empty("", "a");
        two.name = "b\nname:".into();
        assert_ne!(proof_digest(&one), proof_digest(&two));
        // The canonical form is JSON, which escapes every value.
        let parsed: serde_json::Value = serde_json::from_str(&canonical(&one)).unwrap();
        assert_eq!(parsed["client"], "a\nname:b");
        assert_eq!(parsed["format"], "caliper-proof-v2");
    }

    #[test]
    fn what_the_certificate_prints_is_covered() {
        let base = with_site();
        let digest = proof_digest(&base);

        let mut retitled = base.clone();
        retitled.findings[0].title = "Another title".into();
        assert_ne!(proof_digest(&retitled), digest, "the finding's title");

        let mut referenced = base.clone();
        let target = referenced.websites[0].target.clone();
        let authorization = caliper_core::Authorization {
            reference: Some("EL-2".into()),
            ..target.authorization().clone()
        };
        referenced.websites[0].target =
            caliper_core::ScanTarget::new(target.base_url().clone(), authorization).unwrap();
        assert_ne!(
            proof_digest(&referenced),
            digest,
            "the authorization's reference"
        );

        let mut branded = base.clone();
        branded.report.prepared_by = "Someone else".into();
        assert_ne!(proof_digest(&branded), digest, "who prepared it");
    }

    #[test]
    fn the_order_assets_and_findings_were_added_in_doesnt_matter() {
        let mut first = with_site();
        let other = caliper_core::ScanTarget::new(
            "https://b.example/".parse().unwrap(),
            first.websites[0].target.authorization().clone(),
        )
        .unwrap();
        first.websites.push(caliper_core::Website {
            target: other,
            scan: None,
            history: Vec::new(),
        });
        first.findings.push(Finding {
            since: first.findings[0].since,
            ..Finding::automated("manual-a", None, "Second")
        });
        let mut second = first.clone();
        second.websites.reverse();
        second.findings.reverse();
        assert_eq!(proof_digest(&first), proof_digest(&second));
    }
}
