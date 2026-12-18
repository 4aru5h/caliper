//! The posture score card, the overview of each asset's risk, and the
//! compliance readiness matrix.

use caliper_core::compliance::{self, FrameworkStatus, Readiness};
use caliper_core::score::Posture;
use caliper_core::{AssessmentProject, Asset, Finding, Grade, cvss::Severity};
use maud::{Markup, html};

use crate::html::{Style, class, label, reference};

/// The class that colours a grade.
pub(crate) fn grade_class(grade: Grade) -> &'static str {
    match grade {
        Grade::APlus | Grade::A => "grade-a",
        Grade::B => "grade-b",
        Grade::C => "grade-c",
        Grade::D => "grade-d",
        Grade::F => "grade-f",
    }
}

/// The score, the grade and what capped it, as one card.
pub(crate) fn card(posture: &Posture, caption: &str) -> Markup {
    html! {
        div.posture {
            div.grade.(grade_class(posture.grade)) {
                span.letter { (posture.grade.label()) }
                span.meaning { (posture.grade.meaning()) }
            }
            div.figure {
                p.caption { (caption) }
                p.number { (posture.score) span.outof { "/100" } }
                @if let Some(cap) = &posture.cap {
                    p.cap { (cap.reason()) }
                }
            }
        }
    }
}

/// A horizontal bar for each of the five pillars.
pub(crate) fn pillars(posture: &Posture) -> Markup {
    html! {
        table.pillars {
            caption { "Score by area" }
            tbody {
                @for pillar in &posture.pillars {
                    tr {
                        th scope="row" { (pillar.pillar.name()) }
                        td.bar {
                            @if let Some(score) = pillar.score {
                                span.track aria-hidden="true" {
                                    span.fill.(fill_class(score)) style={ "width:" (score) "%" } {}
                                }
                            } @else {
                                span.track.unassessed aria-hidden="true" {}
                            }
                        }
                        td.number {
                            @match pillar.score {
                                Some(score) => (score),
                                None => span.muted { "Not assessed" },
                            }
                        }
                    }
                }
            }
        }
    }
}

fn fill_class(score: u8) -> &'static str {
    match score {
        90.. => "fill-a",
        80..=89 => "fill-b",
        70..=79 => "fill-c",
        60..=69 => "fill-d",
        _ => "fill-f",
    }
}

/// The score section of the executive summary.
pub(crate) fn summary(project: &AssessmentProject) -> Markup {
    let Some(posture) = project.posture() else {
        return html! {};
    };
    html! {
        div.score-card {
            (card(&posture, "Security posture score"))
            (pillars(&posture))
        }
        p.score-note {
            "The score sums up the open findings in this report, from 0 to 100. Each area loses "
            "points for its findings, the most severe counting most. A vulnerability that is "
            "actively exploited, or a critical leak of credentials, caps the grade at D, or at F "
            "if there is more than one. Areas that were not scanned are not assessed."
        }
    }
}

/// Each asset's score and open findings, when the report covers several
/// websites.
pub(crate) fn assets(project: &AssessmentProject, findings: &[&Finding]) -> Markup {
    if project.websites.len() < 2 {
        return html! {};
    }
    html! {
        h3 { "Asset risk overview" }
        table.assets {
            thead { tr {
                th scope="col" { "Asset" }
                th.number scope="col" { "Score" }
                th scope="col" { "Grade" }
                @for severity in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low] {
                    th.number.(class(severity)) scope="col" { (label(severity)) }
                }
                th scope="col" { "Worst" }
            } }
            tbody {
                @for asset in project.assets() {
                    @let id = asset.id();
                    @let mine: Vec<&&Finding> = findings
                        .iter()
                        .filter(|finding| finding.asset.as_deref() == Some(id.as_str()))
                        .collect();
                    @let posture = project.asset_posture(&id);
                    tr {
                        td {
                            span.kind { (kind(asset)) } br;
                            span.mono { (short_name(asset)) }
                        }
                        td.number {
                            @match &posture { Some(p) => (p.score), None => "-" }
                        }
                        td {
                            @if let Some(p) = &posture {
                                span.grade-tag.(grade_class(p.grade)) { (p.grade.label()) }
                            } @else { "-" }
                        }
                        @for severity in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low] {
                            td.number { (mine.iter().filter(|f| f.severity() == severity).count()) }
                        }
                        td {
                            @if let Some(worst) = mine.first().filter(|f| f.severity() != Severity::None) {
                                @let index = findings.iter().position(|f| f.id == worst.id).unwrap_or(0);
                                a href={ "#" (reference(index)) } { (reference(index)) }
                            } @else { "None" }
                        }
                    }
                }
            }
        }
    }
}

/// The asset's name without the scheme, which the table has no room for.
fn short_name(asset: Asset<'_>) -> String {
    let name = asset.name();
    name.strip_prefix("https://")
        .or_else(|| name.strip_prefix("http://"))
        .map_or(name.clone(), str::to_owned)
}

fn kind(asset: Asset<'_>) -> &'static str {
    match asset {
        Asset::Website(_) => "Website",
        Asset::Domain(_) => "Domain",
        Asset::Network(_) => "Network",
    }
}

/// The compliance readiness matrix. The simple report shows one row per
/// framework; the technical report shows every control.
pub(crate) fn compliance(
    project: &AssessmentProject,
    findings: &[&Finding],
    style: Style,
) -> Markup {
    if project.coverage() == Default::default() {
        return html! {};
    }
    let overview = compliance::overview(project);
    let cited = |ids: &[String]| -> Vec<usize> {
        let mut numbers: Vec<usize> = ids
            .iter()
            .filter_map(|id| findings.iter().position(|f| f.id == *id))
            .collect();
        numbers.sort_unstable();
        numbers.dedup();
        numbers
    };
    html! {
        section.compliance.(if style == Style::Simple { "compact" } else { "full" }) {
            h2 { "Compliance readiness overview" }
            p {
                "How the findings bear on common security frameworks. This is a readiness indicator "
                "from automated, external checks: it is not an audit or a certification, and controls "
                "that need testing by hand are not listed."
            }
            table.matrix {
                thead { tr {
                    th scope="col" { "Framework" }
                    @if style == Style::Technical { th scope="col" { "Control" } }
                    th scope="col" { "Status" }
                    th scope="col" { "Findings" }
                } }
                tbody {
                    @for framework in &overview {
                        @if style == Style::Technical {
                            @for (index, control) in framework.controls.iter().enumerate() {
                                tr.(row_class(framework, index)) {
                                    td {
                                        @if index == 0 { (framework_name(framework)) }
                                    }
                                    td { span.mono { (control.id) } " " (control.name) }
                                    td { (status(control.readiness)) }
                                    td { (numbers(&cited(&control.findings))) }
                                }
                            }
                        } @else {
                            @let ids: Vec<String> = framework.controls.iter().flat_map(|c| c.findings.clone()).collect();
                            tr {
                                td { (framework_name(framework)) }
                                td { (status(framework.readiness)) }
                                td { (numbers(&cited(&ids))) }
                            }
                        }
                    }
                }
            }
            @if overview.iter().any(|f| !f.highlighted) {
                p.small {
                    "PCI DSS is shown for reference: no login, checkout or payment page was seen, so it "
                    "may not apply."
                }
            }
        }
    }
}

fn row_class(framework: &FrameworkStatus, index: usize) -> &'static str {
    if index == 0 {
        "first"
    } else if framework.highlighted {
        ""
    } else {
        "dim"
    }
}

fn framework_name(framework: &FrameworkStatus) -> Markup {
    html! {
        strong { (framework.framework.name()) }
        @if framework.framework == compliance::Framework::PciDss4 && framework.highlighted {
            br; span.small { "Login or payment pages seen" }
        }
    }
}

fn status(readiness: Readiness) -> Markup {
    let class = match readiness {
        Readiness::AtRisk => "at-risk",
        Readiness::NeedsReview => "needs-review",
        Readiness::NoIssues => "no-issues",
    };
    html! { span.readiness.(class) { (readiness.label()) } }
}

fn numbers(numbers: &[usize]) -> Markup {
    html! {
        @if numbers.is_empty() {
            span.muted { "-" }
        } @else {
            @for (position, index) in numbers.iter().enumerate() {
                @if position > 0 { ", " }
                a href={ "#" (reference(*index)) } { "#" (reference(*index)) }
            }
        }
    }
}
