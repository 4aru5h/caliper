//! The monthly report for the owner of a business: one page, no jargon.

use caliper_core::advice::plain;
use caliper_core::{
    AssessmentProject, Asset, Change, Finding, Month, MonthlyNotes, Presence, Status,
    cvss::Severity,
};
use chrono::{DateTime, Utc};
use maud::{DOCTYPE, Markup, html};

use crate::html::{count, date, head, logo_size};

/// Longer lists are cut short to keep the report to one page. The full report
/// has everything.
const MAX_ASSETS: usize = 4;
const MAX_ITEMS: usize = 3;

/// Renders the monthly owner report as one self-contained HTML document.
///
/// It describes the findings as they are now, compared with the start of
/// `month`, and includes the notes written for that month.
pub fn render_owner(
    project: &AssessmentProject,
    month: Month,
    generated_at: DateTime<Utc>,
) -> String {
    let mut findings: Vec<_> = project
        .findings
        .iter()
        .filter(|finding| finding.status != Status::Dismissed)
        .collect();
    findings.sort_by(|a, b| b.score().cmp(&a.score()).then_with(|| a.id.cmp(&b.id)));
    // Things that carry no direct risk would only distract here.
    let (suggestions, findings): (Vec<_>, Vec<_>) = findings
        .into_iter()
        .partition(|finding| finding.severity() == Severity::None);

    let changed = |wanted| {
        let matching = findings.iter().copied();
        let matching =
            matching.filter(move |finding| project.monthly_change(finding, month) == Some(wanted));
        matching.collect::<Vec<_>>()
    };
    let fixed = changed(Change::Fixed);
    let new = changed(Change::New);
    let open: Vec<_> = findings
        .iter()
        .copied()
        .filter(|finding| finding.presence != Presence::Gone)
        .filter(|finding| !new.iter().any(|other| other.id == finding.id))
        .collect();
    let suggestions = suggestions
        .iter()
        .filter(|finding| finding.presence != Presence::Gone)
        .count();
    let checked = project
        .assets()
        .any(|asset| checked_in(asset, month).is_some());

    let empty = MonthlyNotes::default();
    let notes = project.months.get(&month).unwrap_or(&empty);
    let report = &project.report;
    html! {
        (DOCTYPE)
        html lang="en" {
            (head(
                &format!("{}: {}", month.describe(), project.client),
                include_str!("owner.css"),
            ))
            body.owner {
                header {
                    div.firm {
                        @if let Some(logo) = report.logo.as_deref().filter(|logo| logo_size(logo).is_some()) {
                            img src=(logo) alt=(report.prepared_by);
                        } @else {
                            (report.prepared_by)
                        }
                    }
                    p { (month.describe()) }
                }
                main {
                    h1 { "Security update for " (project.client) }
                    p.lead { (summary(fixed.len(), new.len(), open.len(), checked)) }
                    section {
                        h2 { "What we checked" }
                        (assets(project, month))
                    }
                    section {
                        h2 { "Work this month" }
                        dl.notes {
                            (note("Staff training", &notes.training))
                            (note("Account reviews", &notes.accounts))
                            (note("Backups", &notes.backups))
                        }
                    }
                    @if !notes.decisions.trim().is_empty() {
                        section.decision {
                            h2 { "We need your decision" }
                            p { (notes.decisions.trim()) }
                        }
                    }
                    (list("New", &new, Detail::Impact))
                    (list("Still open", &open, Detail::Urgency))
                    (list("Fixed", &fixed, Detail::None))
                    @if suggestions > 0 {
                        p.small {
                            "The full report also has "
                            (count(suggestions, "suggestion", "suggestions"))
                            " that would improve security but carry no direct risk."
                        }
                    }
                }
                footer {
                    p {
                        "This shows the situation on " (date(generated_at))
                        ". It covers only what is listed under \"What we checked\", and can't "
                        "guarantee that there are no other problems."
                    }
                    @if !report.contact.trim().is_empty() {
                        p { "Questions? " (report.contact) }
                    }
                }
            }
        }
    }
    .into_string()
}

fn summary(fixed: usize, new: usize, open: usize, checked: bool) -> Markup {
    html! {
        @if !checked {
            "Nothing was checked this month. What follows is from earlier checks. "
        }
        @if fixed + new + open == 0 {
            @if checked { "We found no problems that need fixing." }
            @else { "No open problems are known." }
        } @else {
            strong { (count(fixed, "problem", "problems")) " fixed" } ", "
            strong { (new) " new" } " and "
            strong { (open) " still open" } "."
        }
    }
}

/// When the asset was last examined in this month, if it was.
fn checked_in(asset: Asset<'_>, month: Month) -> Option<DateTime<Utc>> {
    let mut history = asset.history().iter().copied();
    history.rfind(|scan| Month::of(scan.date_naive()) == month)
}

fn assets(project: &AssessmentProject, month: Month) -> Markup {
    let all: Vec<_> = project.assets().collect();
    html! {
        @if all.is_empty() { p { "Nothing yet." } }
        ul.plain {
            @for asset in all.iter().take(MAX_ASSETS) {
                li {
                    (kind(*asset)) " " strong { (asset.name()) }
                    " "
                    span.small {
                        @match checked_in(*asset, month) {
                            Some(scan) => { "Checked on " (date(scan)) }
                            None => { "Not checked this month" }
                        }
                    }
                }
            }
            @if all.len() > MAX_ASSETS {
                li.small { "and " (all.len() - MAX_ASSETS) " more" }
            }
        }
    }
}

fn kind(asset: Asset<'_>) -> &'static str {
    match asset {
        Asset::Website(_) => "Website",
        Asset::Domain(_) => "Email and domain",
        Asset::Network(_) => "Office network",
    }
}

fn note(label: &str, text: &str) -> Markup {
    let text = text.trim();
    html! {
        dt { (label) }
        dd { @if text.is_empty() { span.small { "Nothing recorded this month" } } @else { (text) } }
    }
}

/// How much to say about each item. Problems that are still open were
/// explained in an earlier month.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Detail {
    Impact,
    Urgency,
    None,
}

fn list(title: &str, findings: &[&Finding], detail: Detail) -> Markup {
    let open = detail != Detail::None;
    if findings.is_empty() {
        return html! {};
    }
    html! {
        section {
            h2 { (title) }
            ul.items {
                @for finding in findings.iter().take(MAX_ITEMS) {
                    li {
                        div {
                            strong { (plain(finding).map_or(finding.title.as_str(), |plain| plain.title)) }
                            @if detail == Detail::Impact {
                                @if let Some(plain) = plain(finding) { p { (plain.impact) } }
                            }
                            @if open {
                                @if finding.presence == Presence::NotChecked {
                                    p.small { "Couldn't be checked again this time." }
                                }
                            }
                        }
                        @if open {
                            span.urgency.(class(finding.severity())) { (urgency(finding.severity())) }
                        }
                    }
                }
            }
            @if findings.len() > MAX_ITEMS {
                p.small { "and " (findings.len() - MAX_ITEMS) " more in the full report" }
            }
        }
    }
}

fn urgency(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "Fix now",
        Severity::Medium => "Fix soon",
        Severity::Low | Severity::None => "When convenient",
    }
}

fn class(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "now",
        Severity::Medium => "soon",
        Severity::Low | Severity::None => "later",
    }
}
