use base64::{Engine, prelude::BASE64_STANDARD};
use caliper_core::advice::plain;
use caliper_core::{
    AssessmentProject, Asset, Change, DnsAnswer, Evidence, Finding, Location, Presence,
    ScanSnapshot, Source, Status, Website, cvss::Severity,
};
use chrono::{DateTime, Utc};
use maud::{DOCTYPE, Markup, PreEscaped, html};

use crate::diagram::{self, Node};
use crate::posture;
use crate::{reportable, web_url};

/// Who the report is written for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// Says what each problem means for the business and how much work it is.
    Simple,
    /// Has everything a developer or another auditor needs.
    Technical,
}

/// Places listed for each distinct observation before the rest are counted.
const MAX_PLACES: usize = 10;

const SEVERITIES: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::None,
];

/// Renders the report as one self-contained HTML document.
///
/// Scanned sites control much of this text. `maud` escapes it, and the
/// document's content security policy blocks scripts and network requests.
pub fn render_html(
    project: &AssessmentProject,
    generated_at: DateTime<Utc>,
    style: Style,
) -> String {
    let findings = reportable(project);

    html! {
        (DOCTYPE)
        html lang="en" {
            (head(&format!("{}: {}", project.name, project.client), ""))
            body.(if style == Style::Simple { "executive" } else { "technical" }) {
                div.watermark aria-hidden="true" { "CONFIDENTIAL" }
                (cover(project, generated_at, style))
                main {
                    (summary(project, &findings, style))
                    @if style == Style::Simple {
                        (posture::compliance(project, &findings, style))
                        (executive_risks(project, &findings))
                        (fixed(project, style))
                        (severity_scale())
                        (scope_and_method(project))
                    } @else {
                        (overview(project, &findings, style))
                        (posture::compliance(project, &findings, style))
                        @if !findings.is_empty() {
                            section {
                                h2 { "Detailed findings" }
                                @for (index, finding) in findings.iter().enumerate() {
                                    (detail(project, index, finding, style))
                                }
                            }
                        }
                        (fixed(project, style))
                        (scope_and_method(project))
                        (severity_scale())
                        (dns_records(project))
                        (devices(project))
                        (connections(project))
                        (responses_examined(project))
                    }
                }
            }
        }
    }
    .into_string()
}

/// The document's head. Its policy blocks scripts and network requests.
pub(crate) fn head(title: &str, extra_style: &str) -> Markup {
    html! {
        head {
            meta charset="utf-8";
            meta http-equiv="Content-Security-Policy"
                content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:";
            meta name="viewport" content="width=device-width, initial-scale=1";
            meta name="referrer" content="no-referrer";
            title { (title) }
            style { (PreEscaped(stylesheet())) (PreEscaped(extra_style)) }
        }
    }
}

fn cover(project: &AssessmentProject, generated_at: DateTime<Utc>, style: Style) -> Markup {
    let report = &project.report;
    let last_scan = project.assets().filter_map(Asset::last_scan).max();
    html! {
        header.cover {
            div.cover-top {
                div.firm {
                    @if let Some(logo) = report.logo.as_deref().filter(|logo| logo_size(logo).is_some()) {
                        img src=(logo) alt=(report.prepared_by);
                    } @else {
                        (report.prepared_by)
                    }
                }
                span.confidential-badge { "CONFIDENTIAL" }
            }
            div.title {
                @if style == Style::Simple {
                    p.kicker { "Executive Security Summary" }
                }
                h1 { (project.name) }
                p { "Prepared for " (project.client) }
                @if style == Style::Simple {
                    p.intro {
                        "A plain-language summary of externally observable security risks, ranked by "
                        "CVSS v3.1 severity score. Full technical evidence, raw headers and affected "
                        "addresses are provided separately in the technical report."
                    }
                }
            }
            dl {
                div { dt { "Target" } dd { (asset_names(project, project.assets())) } }
                @if let Some(last_scan) = last_scan {
                    div { dt { "Last scanned" } dd { (date(last_scan)) } }
                }
                div { dt { "Report issued" } dd { (date(generated_at)) } }
                @if let Some(posture) = project.posture() {
                    div {
                        dt { "Security posture" }
                        dd {
                            strong { (posture.score) "/100" } ", grade "
                            span.grade-tag.(posture::grade_class(posture.grade)) { (posture.grade.label()) }
                            " (" (posture.grade.meaning()) ")"
                        }
                    }
                }
                @if !report.contact.trim().is_empty() {
                    div { dt { "Contact" } dd { (report.contact) } }
                }
                div { dt { "Classification" } dd { "Confidential" } }
            }
        }
    }
}

fn summary(project: &AssessmentProject, findings: &[&Finding], style: Style) -> Markup {
    let written = project.report.summary.trim();
    html! {
        section.summary {
            h2 { "Executive summary" }
            (posture::assets(project, findings))
            (posture::summary(project))
            @if written.is_empty() {
                (generated_summary(project, findings, style))
            } @else {
                (prose(written))
            }
            (comparison(project))
            @if project.assets().any(|asset| !asset.coverage_warnings().is_empty()) {
                p { "Some things were " a href="#not-examined" { "not examined" } "." }
            }
            @if !findings.is_empty() {
                (distribution(findings))
            }
            (attack_chains(project, findings, style))
            @if findings.iter().any(|finding| finding.severity() != Severity::None) {
                h3 { "Highest-priority findings" }
                ol.priorities {
                    @for (index, finding) in findings
                        .iter()
                        .filter(|finding| finding.severity() != Severity::None)
                        .take(3)
                        .enumerate()
                    {
                        li {
                            a href={ "#" (reference(index)) } { (title(finding, style)) }
                            @if let Some(name) = asset_of(project, finding) { " on " (name) } " " (severity_tag(finding))
                        }
                    }
                }
            }
        }
    }
}

/// Findings that make an attack together, as `caliper_core::chains` finds
/// them, among the findings in this report.
fn attack_chains(project: &AssessmentProject, findings: &[&Finding], style: Style) -> Markup {
    let chains = project.chains();
    if chains.is_empty() {
        return html! {};
    }
    let position = |id: &str| findings.iter().position(|finding| finding.id == id);
    html! {
        h3 { "Attack chains" }
        p {
            "Some findings are more dangerous together than apart. Each chain below "
            "combines findings in this report into an attack that becomes likely."
        }
        @for chain in &chains {
            @let severity = chain.severity(&project.findings);
            @let nodes: Vec<Node<'_>> = chain
                .members(&project.findings)
                .filter_map(|member| {
                    Some(Node {
                        reference: reference(position(&member.id)?),
                        title: title(member, style),
                        severity: member.severity(),
                    })
                })
                .collect();
            div.chain {
                h4 { (chain.name) " " span.severity.(class(severity)) { (label(severity)) } }
                p { (chain.impact) }
                @if !nodes.is_empty() {
                    (diagram::chain(&nodes, &chain.name, severity))
                }
                ul {
                    @for member in chain.members(&project.findings) {
                        @if let Some(index) = position(&member.id) {
                            li {
                                a href={ "#" (reference(index)) } { (reference(index)) }
                                " " (title(member, style))
                            }
                        }
                    }
                }
            }
        }
    }
}

/// A mark for findings whose CVEs CISA lists as exploited in real attacks.
fn exploited(finding: &Finding) -> Markup {
    html! {
        @if finding.is_known_exploited() {
            span.kev { "Actively exploited in the wild (CISA KEV)" }
        }
    }
}

/// The websites that have been scanned, with their latest scan.
fn scans(project: &AssessmentProject) -> impl Iterator<Item = (&Website, &ScanSnapshot)> {
    project
        .websites
        .iter()
        .filter_map(|website| Some((website, website.scan.as_ref()?)))
}

/// What to call an asset. A website that is the only thing in the report needs
/// no more than its host, but two can differ only in scheme or port.
fn asset_name(project: &AssessmentProject, asset: Asset<'_>) -> String {
    match asset {
        Asset::Website(site) if project.assets().count() == 1 => {
            let host = site.target.base_url().host_str();
            host.unwrap_or_default().to_owned()
        }
        _ => asset.name(),
    }
}

fn asset_names<'a>(
    project: &AssessmentProject,
    assets: impl IntoIterator<Item = Asset<'a>>,
) -> String {
    let names = assets.into_iter().map(|asset| asset_name(project, asset));
    names.collect::<Vec<_>>().join(", ")
}

/// The asset a finding belongs to, if the report covers several.
fn asset_of(project: &AssessmentProject, finding: &Finding) -> Option<String> {
    if project.assets().count() < 2 {
        return None;
    }
    project.asset(finding.asset.as_deref()?).map(Asset::name)
}

/// The finding's title in the words of the report's readers.
fn title(finding: &Finding, style: Style) -> &str {
    match (style, plain(finding)) {
        (Style::Simple, Some(plain)) => plain.title,
        _ => &finding.title,
    }
}

fn generated_summary(project: &AssessmentProject, findings: &[&Finding], style: Style) -> Markup {
    let responses: usize = scans(project).map(|(_, scan)| scan.pages.len()).sum();
    let devices: usize = project
        .networks
        .iter()
        .filter_map(|network| network.scan.as_ref())
        .map(|scan| scan.devices.len())
        .sum();
    let (examined, unexamined): (Vec<_>, Vec<_>) =
        project.assets().partition(|asset| asset.is_examined());
    html! {
        p {
            "This report covers " strong { (asset_names(project, project.assets())) } ". "
            @if responses > 0 {
                "The assessment examined " (count(responses, "response", "responses"))
                " from the website for weaknesses in how it is configured and delivered. "
            }
            @if project.domains.iter().any(|domain| domain.scan.is_some()) {
                "It checked the public records that protect the domain and its email. "
            }
            @if devices > 0 {
                "It listed the services on " (count(devices, "device", "devices"))
                " in the office network."
            }
        }
        @if !examined.is_empty() && !unexamined.is_empty() {
            p { strong {
                "The latest scan got nothing from " (asset_names(project, unexamined))
                ", so this report may be out of date there. Scan again before relying on it."
            } }
        } @else if examined.is_empty() {
            p { strong {
                @if project.assets().any(|asset| asset.last_scan().is_some()) {
                    "The latest scan could not retrieve any content, so it says nothing about "
                    "security. Scan again before relying on this report."
                } @else {
                    "Nothing has been scanned, so this report covers only what was found by hand."
                }
            } }
        }
        @let exploited_count = findings.iter().filter(|finding| finding.is_known_exploited()).count();
        @if exploited_count > 0 {
            p { strong {
                (count(exploited_count, "issue involves", "issues involve"))
                " a vulnerability that CISA lists as actively exploited in the wild, in its "
                "Known Exploited Vulnerabilities catalog. Attackers already use these."
            } }
        }
        @match findings.first() {
            None if examined.is_empty() => {},
            None => p {
                "No issues were identified within the scope described in this report. "
                "This does not guarantee that there are no vulnerabilities."
            },
            Some(worst) => p {
                "It identified " strong { (count(findings.len(), "issue", "issues")) } ". "
                @if worst.severity() == Severity::None {
                    "None of them carries a direct risk by itself."
                } @else {
                    "The most severe is rated " strong { (label(worst.severity())) }
                    ", with a CVSS score of " (worst.score()) " out of 10: " (title(worst, style)) "."
                }
            },
        }
    }
}

/// What changed since the previous scan, if there was one.
fn comparison(project: &AssessmentProject) -> Markup {
    let mut previous: Vec<_> = project
        .assets()
        .filter_map(Asset::previous_scan)
        .map(date)
        .collect();
    previous.dedup();
    if previous.is_empty() {
        return html! {};
    }
    let total = |change| {
        let counted = project.findings.iter().filter(|finding| {
            finding.status != Status::Dismissed && project.change(finding) == Some(change)
        });
        counted.count()
    };
    let not_checked = total(Change::NotChecked);
    html! {
        p {
            "Since the previous scan"
            @if let [date] = &previous[..] { " on " (date) }
            ": " strong { (total(Change::Fixed)) " fixed" } ", "
            strong { (total(Change::New)) " new" } ", "
            (total(Change::Unchanged)) " unchanged"
            @if not_checked > 0 { ", " (not_checked) " not rechecked" }
            "."
        }
    }
}

fn scan_status(project: &AssessmentProject, finding: &Finding) -> Option<&'static str> {
    match finding.presence {
        // Worth saying even if there is no earlier scan to compare with.
        Presence::NotChecked => {
            Some("Not rechecked: the scan did not reach every page where this was seen")
        }
        _ => match project.change(finding)? {
            Change::New => Some("New since the previous scan"),
            Change::Unchanged => Some("Still present"),
            Change::Fixed | Change::NotChecked => None,
        },
    }
}

/// One band, divided in proportion to the number of findings per severity.
fn distribution(findings: &[&Finding]) -> Markup {
    let counts = SEVERITIES.map(|severity| {
        let total = findings
            .iter()
            .filter(|finding| finding.severity() == severity)
            .count();
        (severity, total)
    });
    html! {
        div.distribution {
            div.band aria-hidden="true" {
                @for (severity, total) in counts.iter().filter(|(_, total)| *total > 0) {
                    span.(class(*severity)) style={ "flex-grow:" (total) } {}
                }
            }
            table {
                caption { "Findings by severity" }
                thead { tr {
                    @for (severity, _) in counts {
                        th.(class(severity)) scope="col" { (label(severity)) }
                    }
                } }
                tbody { tr { @for (_, total) in counts { td { (total) } } } }
            }
        }
    }
}

fn executive_risks(project: &AssessmentProject, findings: &[&Finding]) -> Markup {
    if findings.is_empty() {
        return html! {};
    }
    let scored: Vec<(usize, &Finding)> = findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.severity() != Severity::None)
        .map(|(i, f)| (i, *f))
        .collect();
    let info: Vec<(usize, &Finding)> = findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.severity() == Severity::None)
        .map(|(i, f)| (i, *f))
        .collect();

    html! {
        section.risks {
            h2 { "Identified risks" }
            p.small {
                "Ordered from highest to lowest CVSS v3.1 score. Full technical evidence and affected "
                "addresses are provided in the separate technical report."
            }
            @for (index, finding) in &scored {
                @let p = plain(finding);
                @let places = finding.locations().len();
                article.risk-card id=(reference(*index)) {
                    div.risk-head {
                        div.risk-title {
                            span.id { (reference(*index)) }
                            " "
                            strong { (title(finding, Style::Simple)) }
                        }
                        span.cvss-pill.(class(finding.severity())) {
                            (label(finding.severity()))
                            @if finding.cvss.is_some() { " · " (finding.score()) }
                        }
                    }
                    @if finding.is_known_exploited() {
                        p.risk-kev { (exploited(finding)) }
                    }
                    @if let Some(p) = p {
                        p.risk-body { (p.impact) }
                    } @else if !finding.description.trim().is_empty() {
                        div.risk-body { (prose(&finding.description)) }
                    }
                    p.risk-meta {
                        @if let Some(name) = asset_of(project, finding) {
                            span.mono { (name) }
                            @if places > 0 { " · " }
                        }
                        @if places > 0 {
                            (count(places, "location", "locations"))
                        }
                        @if let Some(status) = scan_status(project, finding) {
                            " · " (status)
                        }
                    }
                }
            }
            @if !info.is_empty() {
                h3.info-heading { "Additional observations (Informational)" }
                table.info-table {
                    thead { tr {
                        th scope="col" { "ID" }
                        th scope="col" { "Observation" }
                        th scope="col" { "Why it matters" }
                    } }
                    tbody {
                        @for (index, finding) in &info {
                            @let p = plain(finding);
                            tr id=(reference(*index)) {
                                td.id { (reference(*index)) }
                                td { strong { (title(finding, Style::Simple)) } }
                                td {
                                    @if let Some(p) = p {
                                        (p.impact)
                                    } @else {
                                        (finding.description.lines().next().unwrap_or_default())
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn overview(project: &AssessmentProject, findings: &[&Finding], style: Style) -> Markup {
    if findings.is_empty() {
        return html! {};
    }
    html! {
        section {
            h2 { "Findings overview" }
            table.overview {
                thead { tr {
                    th scope="col" { "ID" }
                    th scope="col" { "Finding" }
                    th scope="col" { "Severity" }
                    th.number scope="col" { "CVSS" }
                    th.number scope="col" { "Places" }
                } }
                tbody {
                    @for (index, finding) in findings.iter().enumerate() {
                        tr {
                            td.id { a href={ "#" (reference(index)) } { (reference(index)) } }
                            td {
                                (title(finding, style))
                                @if finding.is_known_exploited() { br; (exploited(finding)) }
                                @if let Some(name) = asset_of(project, finding) { br; span.mono { (name) } }
                            }
                            td { span.severity.(class(finding.severity())) { (label(finding.severity())) } }
                            td.number { @if finding.cvss.is_some() { (finding.score()) } @else { "n/a" } }
                            td.number { (finding.locations().len()) }
                        }
                    }
                }
            }
        }
    }
}

fn detail(project: &AssessmentProject, index: usize, finding: &Finding, style: Style) -> Markup {
    let technical = style == Style::Technical;
    let plain = plain(finding);
    html! {
        article.finding id=(reference(index)) {
            header {
                h3 { span.id { (reference(index)) } " " (title(finding, style)) }
                (severity_tag(finding))
            }
            @if !technical && let Some(plain) = plain { p.impact { (plain.impact) } }
            @if finding.is_known_exploited() { p { (exploited(finding)) } }
            dl.facts {
                @if let Some(name) = asset_of(project, finding) {
                    div { dt { "Found on" } dd.mono { (name) } }
                }
                @if technical {
                    @if let Some(vector) = finding.cvss {
                        div { dt { "CVSS vector" } dd.mono { (vector) } }
                    }
                    @if let Some(cwe) = finding.cwe {
                        div {
                            dt { "Weakness" }
                            dd { a href={ "https://cwe.mitre.org/data/definitions/" (cwe) ".html" } { "CWE-" (cwe) } }
                        }
                    }
                }
                @if finding.is_known_exploited() {
                    div {
                        dt { "Exploited" }
                        dd {
                            "Listed in CISA's Known Exploited Vulnerabilities catalog: "
                            span.mono { (finding.known_exploited.join(", ")) }
                        }
                    }
                }
                @if technical || !matches!((&finding.source, finding.status), (Source::Automated { .. }, Status::Open)) {
                    div { dt { "Verification" } dd { (verification(finding)) } }
                }
                @if let Some(status) = scan_status(project, finding) {
                    div { dt { "Latest scan" } dd { (status) } }
                }
            }
            // The plain text has already said this.
            @if (technical || plain.is_none()) && !finding.description.trim().is_empty() {
                h4 { "What we found" }
                (prose(&finding.description))
            }
            @if !finding.evidence.is_empty() {
                h4 { @if technical { "Evidence" } @else { "Where" } }
                (evidence(&finding.evidence, MAX_PLACES))
            }
            @if technical && !finding.references.is_empty() {
                h4 { "References" }
                ul.references { @for reference in &finding.references { li { (link(reference)) } } }
            }
        }
    }
}

fn verification(finding: &Finding) -> &'static str {
    match (&finding.source, finding.status) {
        (Source::Manual, _) => "Found by manual review",
        (Source::Automated { .. }, Status::Confirmed) => "Automated check, confirmed by review",
        (Source::Automated { .. }, _) => "Automated check",
    }
}

/// Lists each distinct observation once, with the places where it was seen.
fn evidence(evidence: &[Evidence], limit: usize) -> Markup {
    let mut groups: Vec<(&str, Vec<&Location>)> = Vec::new();
    for item in evidence {
        let places = match groups.iter().position(|(detail, _)| *detail == item.detail) {
            Some(index) => &mut groups[index].1,
            None => &mut groups.push_mut((&item.detail, Vec::new())).1,
        };
        if !places.contains(&&item.location) {
            places.push(&item.location);
        }
    }
    html! {
        @for (detail, places) in groups {
            div.evidence {
                (prose(detail))
                ul {
                    @for place in places.iter().take(limit) { li { (place.describe()) } }
                    @if places.len() > limit {
                        li.more { "and " (places.len() - limit) " more" }
                    }
                }
            }
        }
    }
}

fn fixed(project: &AssessmentProject, style: Style) -> Markup {
    let findings: Vec<_> = project
        .findings
        .iter()
        .filter(|finding| finding.presence == Presence::Gone && finding.status != Status::Dismissed)
        .collect();
    if findings.is_empty() {
        return html! {};
    }
    html! {
        section {
            h2 { "Fixed issues" }
            p {
                "An earlier scan reported these issues. A later scan examined the same places "
                "and no longer found them."
            }
            ul {
                @for finding in findings {
                    li {
                        (title(finding, style)) " (" (label(finding.severity())) ")"
                        @if let Some(name) = asset_of(project, finding) { " on " (name) }
                        ", confirmed " (date(finding.since))
                    }
                }
            }
        }
    }
}

fn scope_and_method(project: &AssessmentProject) -> Markup {
    let warned: Vec<_> = project
        .assets()
        .filter(|asset| !asset.coverage_warnings().is_empty())
        .collect();
    html! {
        section {
            h2 { "Scope and method" }
            @for website in &project.websites { (scope(website)) }
            @for asset in project.assets().filter(|asset| !matches!(asset, Asset::Website(_))) {
                dl.facts {
                    div { dt { "In scope" } dd.mono { (asset.name()) } }
                    (authorized_by(asset))
                }
            }
            @if !project.websites.is_empty() {
                p {
                    strong { "Website. " }
                    "An automated crawler followed links within the scope above and recorded each response. "
                    "The responses were then checked for weaknesses in transport security, HTTP headers, "
                    "cookies, cross-origin access, forms, page resources and client-side code, and for JavaScript "
                    "libraries with published vulnerabilities. "
                    @if project.websites.iter().any(|site| site.scan.as_ref().is_some_and(|scan| scan.authenticated)) {
                        "Pages that nothing links to may not have been examined."
                    } @else {
                        "Pages that need a login, and pages that nothing links to, may not have been examined."
                    }
                }
            }
            @if !project.domains.is_empty() {
                p {
                    strong { "Domain. " }
                    "The domain's public DNS records were looked up, along with the public list of issued "
                    "certificates. Nothing was sent to the domain's own web or mail servers."
                }
            }
            @if !project.networks.is_empty() {
                p {
                    strong { "Network. " }
                    "Each address in the range was tried on a fixed list of common ports, and what the "
                    "services said about themselves was recorded. Nobody's password was tried, and nothing was "
                    "sent to printers or databases."
                }
            }
            p {
                "The automated checks are non-destructive: they did not try to exploit any weakness, "
                "guess credentials or change data. Each finding states whether it was also reviewed by a "
                "person. The results describe the situation at the time of the scan."
            }
            @if !warned.is_empty() {
                h3 id="not-examined" { "What the scan did not examine" }
                @for asset in warned {
                    @if project.assets().count() > 1 { h4 { (asset.name()) } }
                    ul { @for warning in asset.coverage_warnings() { li { (warning) } } }
                }
            }
        }
    }
}

fn authorized_by(asset: Asset<'_>) -> Markup {
    let authorization = asset.authorization();
    html! {
        div {
            dt { "Authorized by" }
            dd {
                (authorization.confirmed_by) ", " (date(authorization.confirmed_at))
                @if let Some(reference) = &authorization.reference { " (" (reference) ")" }
            }
        }
    }
}

fn scope(website: &Website) -> Markup {
    let target = &website.target;
    html! {
        dl.facts {
            div {
                dt { "In scope" }
                dd.mono {
                    (target.origin())
                    @for origin in target.extra_origins() {
                        br; (origin.origin().ascii_serialization())
                    }
                }
            }
            (authorized_by(Asset::Website(website)))
            @if let Some(scan) = &website.scan {
                div { dt { "Responses examined" } dd { (scan.pages.len()) } }
                @if scan.authenticated {
                    div {
                        dt { "Signed in" }
                        dd {
                            "Yes. Requests to the site carried a session the client provided, so pages "
                            "behind the login were examined too. The session itself was not recorded."
                        }
                    }
                }
                @if !scan.cloud.is_empty() {
                    div {
                        dt { "Also asked" }
                        dd {
                            "Cloud storage that the site's own code names, one read-only request each: "
                            span.mono {
                                @for (index, page) in scan.cloud.iter().enumerate() {
                                    @if index > 0 { ", " }
                                    (page.url.host_str().unwrap_or_default())
                                }
                            }
                        }
                    }
                }
                @if !scan.discovered.rendered.is_empty() {
                    div {
                        dt { "Opened in a browser" }
                        dd { (count(scan.discovered.rendered.len(), "page", "pages")) ", to see what their scripts add" }
                    }
                }
                @if let Some(tls) = &scan.tls {
                    div {
                        dt { "TLS" }
                        dd {
                            (tls.protocol) ", certificate from " (tls.certificate_issuer)
                            ", expires " (date(tls.certificate_expires_at))
                        }
                    }
                }
            }
        }
    }
}

fn severity_scale() -> Markup {
    let rows = [
        (
            "9.0 to 10.0",
            "Fix immediately. An attack is likely to be easy and serious.",
        ),
        (
            "7.0 to 8.9",
            "Fix as a priority. An attack could cause significant harm.",
        ),
        (
            "4.0 to 6.9",
            "Plan a fix. An attack needs certain conditions or has limited effects.",
        ),
        (
            "0.1 to 3.9",
            "Fix during routine work. The risk is small on its own.",
        ),
        (
            "0.0 or not scored",
            "No direct risk, but acting on it is good practice.",
        ),
    ];
    html! {
        section.scale {
            h2 { "CVSS v3.1 severity legend" }
            p {
                "Scores follow version 3.1 of the Common Vulnerability Scoring System (CVSS), "
                "the global 0.0 to 10.0 standard for rating how easily a weakness can be exploited "
                "and how much business impact it could cause."
            }
            table {
                thead { tr {
                    th scope="col" { "Rating" }
                    th scope="col" { "CVSS score" }
                    th scope="col" { "Meaning" }
                } }
                tbody {
                    @for (severity, (range, meaning)) in SEVERITIES.into_iter().zip(rows) {
                        tr {
                            td { span.severity.(class(severity)) { (label(severity)) } }
                            td { (range) }
                            td { (meaning) }
                        }
                    }
                }
            }
        }
    }
}

fn dns_records(project: &AssessmentProject) -> Markup {
    let answer = |answer: &DnsAnswer| match answer {
        DnsAnswer::Records(records) => html! {
            @for (index, record) in records.iter().enumerate() {
                @if index > 0 { br; }
                (record)
            }
        },
        DnsAnswer::NoRecords => html! { "No record" },
        DnsAnswer::NoSuchName => html! { "No such name" },
        DnsAnswer::Failed => html! { "No answer" },
    };
    html! {
        @for domain in &project.domains {
            @if let Some(scan) = &domain.scan {
                section {
                    h2 { "DNS records of " (domain.name) }
                    table.pages {
                        thead { tr {
                            th scope="col" { "Name" }
                            th scope="col" { "Type" }
                            th scope="col" { "Answer" }
                        } }
                        tbody {
                            // Most selectors that were tried don't exist.
                            @for lookup in scan.lookups.iter().filter(|lookup| {
                                !lookup.name.contains("._domainkey.")
                                    || matches!(lookup.answer, DnsAnswer::Records(_))
                            }) {
                                tr { td { (lookup.name) } td { (lookup.kind) } td { (answer(&lookup.answer)) } }
                            }
                        }
                    }
                    @if let Some(certs) = scan.certificates.as_ref().filter(|c| !c.is_empty()) {
                        h4 { "Public certificate log summary" }
                        dl.facts {
                            @if !certs.issuers.is_empty() {
                                div { dt { "Issuers observed" } dd { (certs.issuers.join(", ")) } }
                            }
                            @if !certs.wildcards.is_empty() {
                                div { dt { "Wildcards" } dd.mono { (certs.wildcards.join(", ")) } }
                            }
                            @if certs.recent_90d > 0 {
                                div { dt { "Issued (last 90d)" } dd { (certs.recent_90d) } }
                            }
                        }
                    }
                    @if !scan.subdomains.is_empty() {
                        h4 { "Subdomains named in public certificates" }
                        p { "These were not contacted or checked." }
                        ul.names { @for name in &scan.subdomains { li { (name) } } }
                    }
                }
            }
        }
    }
}

fn devices(project: &AssessmentProject) -> Markup {
    html! {
        @for network in &project.networks {
            @if let Some(scan) = network.scan.as_ref().filter(|scan| !scan.devices.is_empty()) {
                section {
                    h2 { "Devices on " (network.range) }
                    table.pages {
                        thead { tr {
                            th scope="col" { "Address" }
                            th scope="col" { "Port" }
                            th scope="col" { "Service" }
                            th scope="col" { "Says about itself" }
                        } }
                        tbody {
                            @for device in &scan.devices {
                                @if device.services.is_empty() {
                                    tr { td { (device.address) } td { "-" } td { "None open" } td {} }
                                }
                                @for service in &device.services {
                                    tr {
                                        td { (device.address) }
                                        td { (service.port) }
                                        td { (service.name) }
                                        td {
                                            (service.banner.as_deref().unwrap_or_default())
                                            @if let Some(title) = &service.title { " \"" (title) "\"" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The certificates, redirects and front page headers of each website.
fn connections(project: &AssessmentProject) -> Markup {
    html! {
        @for (website, scan) in scans(project) {
            @let redirects: Vec<_> = scan
                .pages
                .iter()
                .filter_map(|page| Some((page, page.header("location").next()?)))
                .filter(|(page, _)| (300..400).contains(&page.status))
                .collect();
            @let front = scan.pages.iter().find(|page| (200..300).contains(&page.status) && !page.headers.is_empty());
            @let chain = scan.tls.as_ref().map_or(&[][..], |tls| &tls.chain);
            @if !redirects.is_empty() || front.is_some() || !chain.is_empty() {
                section {
                    h2 { "Connection details for " (website.target.origin()) }
                    @if !chain.is_empty() {
                        h4 { "Certificates" }
                        table.pages {
                            thead { tr {
                                th scope="col" { "Issued to" }
                                th scope="col" { "Issued by" }
                                th scope="col" { "Expires" }
                            } }
                            tbody { @for certificate in chain {
                                tr {
                                    td { (certificate.subject) }
                                    td { (certificate.issuer) }
                                    td { (date(certificate.expires_at)) }
                                }
                            } }
                        }
                    }
                    @if !redirects.is_empty() {
                        h4 { "Redirects" }
                        table.pages {
                            thead { tr {
                                th scope="col" { "From" }
                                th scope="col" { "Status" }
                                th scope="col" { "To" }
                            } }
                            tbody { @for (page, location) in redirects {
                                tr { td { (page.url) } td { (page.status) } td { (location) } }
                            } }
                        }
                    }
                    @if let Some(front) = front {
                        h4 { "Response headers of " (front.url) }
                        table.pages {
                            thead { tr { th scope="col" { "Name" } th scope="col" { "Value" } } }
                            tbody { @for header in &front.headers {
                                tr { td { (header.name) } td { (header.value) } }
                            } }
                        }
                    }
                }
            }
        }
    }
}

fn responses_examined(project: &AssessmentProject) -> Markup {
    let pages: Vec<_> = scans(project).flat_map(|(_, scan)| &scan.pages).collect();
    if pages.is_empty() {
        return html! {};
    }
    html! {
        section {
            h2 { "Responses examined" }
            table.pages {
                thead { tr { th scope="col" { "URL" } th.number scope="col" { "Status" } } }
                tbody {
                    @for page in pages {
                        tr { td { (page.url) } td.number { (page.status) } }
                    }
                }
            }
        }
    }
}

pub(crate) fn reference(index: usize) -> String {
    format!("F-{:02}", index + 1)
}

fn severity_tag(finding: &Finding) -> Markup {
    html! {
        span.severity.(class(finding.severity())) {
            (label(finding.severity()))
            @if finding.cvss.is_some() { " " (finding.score()) }
        }
    }
}

pub(crate) fn label(severity: Severity) -> &'static str {
    match severity {
        Severity::None => "Informational",
        Severity::Low => "Low",
        Severity::Medium => "Medium",
        Severity::High => "High",
        Severity::Critical => "Critical",
    }
}

pub(crate) fn class(severity: Severity) -> &'static str {
    match severity {
        Severity::None => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

pub(crate) fn count(number: usize, one: &str, many: &str) -> String {
    format!("{number} {}", if number == 1 { one } else { many })
}

pub(crate) fn date(date: DateTime<Utc>) -> String {
    date.format("%-d %B %Y").to_string()
}

/// Splits text into paragraphs at blank lines and shows `backticked` spans as
/// code. All other text appears as written.
fn prose(text: &str) -> Markup {
    let text = text.replace("\r\n", "\n");
    html! {
        @for paragraph in text.split("\n\n").map(str::trim).filter(|p| !p.is_empty()) {
            p { (inline_code(paragraph)) }
        }
    }
}

fn inline_code(text: &str) -> Markup {
    // With an unmatched backtick there is no telling which spans are code.
    if !text.matches('`').count().is_multiple_of(2) {
        return html! { (text) };
    }
    html! {
        @for (index, part) in text.split('`').enumerate() {
            @if index % 2 == 1 { code { (part) } } @else { (part) }
        }
    }
}

/// Links web addresses only, so a `javascript:` URL stays inert text.
fn link(text: &str) -> Markup {
    match web_url(text) {
        Some(url) => html! { a href=(url) { (text) } },
        None => html! { (text) },
    }
}

/// The size of a logo given as a `data:` URL, or `None` if reports can't show
/// it: it isn't a PNG, JPEG or SVG image, it is larger than
/// [`MAX_LOGO_BYTES`], or it is an SVG with anything active or remote in it
/// (see [`svg_problem`]).
///
/// Logos come from project files and `profile.toml`, which anyone could
/// have written, so they are checked here, where reports read them. An SVG
/// shown as an image can't run scripts or load anything, and the report's
/// content security policy blocks both anyway; this is a third line.
pub fn logo_size(data_url: &str) -> Option<usize> {
    const KINDS: [&str; 3] = [
        "data:image/png;base64,",
        "data:image/jpeg;base64,",
        "data:image/svg+xml;base64,",
    ];
    let (kind, data) = KINDS
        .iter()
        .find_map(|prefix| Some((*prefix, data_url.strip_prefix(prefix)?)))?;
    // Base64 is 4 characters for every 3 bytes: refuse before decoding.
    if data.len() > MAX_LOGO_BYTES.div_ceil(3) * 4 {
        return None;
    }
    let image = BASE64_STANDARD.decode(data).ok()?;
    if image.len() > MAX_LOGO_BYTES {
        return None;
    }
    if kind == KINDS[2] && svg_problem(&String::from_utf8_lossy(&image)).is_some() {
        return None;
    }
    Some(image.len())
}

/// The largest logo a report embeds.
pub const MAX_LOGO_BYTES: usize = 512 * 1024;

/// Why an SVG can't be a logo, or `None` if it can: it must be an `<svg>`
/// with no scripts, event handlers, embedded HTML, entity declarations,
/// `xlink:href` links or remote addresses. Namespace declarations such as
/// `xmlns="http://www.w3.org/2000/svg"` are the only addresses allowed.
pub fn svg_problem(svg: &str) -> Option<&'static str> {
    let text = svg.to_ascii_lowercase();
    if !text.contains("<svg") {
        return Some("it isn't an SVG image");
    }
    let banned: [(&str, &'static str); 5] = [
        ("<script", "an SVG logo can't contain scripts"),
        ("javascript:", "an SVG logo can't contain javascript: links"),
        (
            "<foreignobject",
            "an SVG logo can't embed HTML (foreignObject)",
        ),
        ("<!entity", "an SVG logo can't declare entities"),
        ("xlink:href", "an SVG logo can't link with xlink:href"),
    ];
    if let Some((_, why)) = banned.iter().find(|(word, _)| text.contains(word)) {
        return Some(why);
    }
    if has_event_handler(&text) {
        return Some("an SVG logo can't contain event handlers such as onload");
    }
    let without_namespaces = strip_namespaces(&text);
    if without_namespaces.contains("http://") || without_namespaces.contains("https://") {
        return Some("an SVG logo can't refer to other addresses");
    }
    None
}

/// Whether lowercased markup has an attribute such as `onload=`.
fn has_event_handler(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(found) = text[at..].find("on") {
        let start = at + found;
        at = start + 2;
        let before = start.checked_sub(1).map(|i| bytes[i]);
        // An attribute name starts after white space, a slash or a quote.
        if !matches!(
            before,
            Some(b' ' | b'\t' | b'\n' | b'\r' | b'/' | b'"' | b'\'')
        ) {
            continue;
        }
        let mut end = start + 2;
        while end < bytes.len() && bytes[end].is_ascii_alphabetic() {
            end += 1;
        }
        if end == start + 2 {
            continue;
        }
        while end < bytes.len() && bytes[end].is_ascii_whitespace() {
            end += 1;
        }
        if bytes.get(end) == Some(&b'=') {
            return true;
        }
    }
    false
}

/// Lowercased markup without its `xmlns` and `xmlns:*` attributes.
fn strip_namespaces(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(found) = rest.find("xmlns") {
        out.push_str(&rest[..found]);
        let after = &rest[found + 5..];
        // The rest of the name, such as `:xlink`, then `=` and a quoted value.
        let name_end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == ':' || c == '-' || c == '_'))
            .unwrap_or(after.len());
        let value = after[name_end..].trim_start();
        let Some(value) = value.strip_prefix('=') else {
            rest = after;
            continue;
        };
        let value = value.trim_start();
        let Some(quote) = value.chars().next().filter(|c| *c == '"' || *c == '\'') else {
            rest = after;
            continue;
        };
        match value[1..].find(quote) {
            Some(close) => rest = &value[1 + close + 1..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// Turns an image file's bytes into a logo that reports can show: a PNG,
/// JPEG or SVG `data:` URL. The type is read from the bytes, not the name.
pub fn logo_from_bytes(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() > MAX_LOGO_BYTES {
        return Err(format!(
            "the logo is {} KB; the most a report embeds is {} KB",
            bytes.len() / 1024,
            MAX_LOGO_BYTES / 1024
        ));
    }
    let kind = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        "jpeg"
    } else {
        let text = String::from_utf8_lossy(bytes);
        let start = text
            .trim_start_matches('\u{feff}')
            .trim_start()
            .to_ascii_lowercase();
        if start.starts_with("<svg") || (start.starts_with("<?xml") && start.contains("<svg")) {
            if let Some(why) = svg_problem(&text) {
                return Err(why.to_owned());
            }
            "svg+xml"
        } else {
            return Err("the logo must be a PNG, JPEG or SVG image".to_owned());
        }
    };
    let url = format!("data:image/{kind};base64,{}", BASE64_STANDARD.encode(bytes));
    match logo_size(&url) {
        Some(_) => Ok(url),
        None => Err("the logo can't be shown in a report".to_owned()),
    }
}

fn stylesheet() -> String {
    let face = |family: &str, weights: &str, range: &str, font: &[u8]| {
        format!(
            "@font-face{{font-family:\"{family}\";font-weight:{weights};unicode-range:{range};\
             src:url(data:font/woff2;base64,{}) format(\"woff2\")}}\n",
            BASE64_STANDARD.encode(font)
        )
    };
    let latin = "U+0000-00FF,U+2000-206F,U+20AC,U+2122";
    let latin_ext = "U+0100-02BA,U+1E00-1E9F,U+1EF2-1EFF,U+20A0-20AB,U+20AD-20C0";
    [
        face(
            "Plus Jakarta Sans",
            "200 800",
            latin,
            include_bytes!("../../../assets/fonts/plus-jakarta-sans-latin.woff2"),
        ),
        face(
            "Plus Jakarta Sans",
            "200 800",
            latin_ext,
            include_bytes!("../../../assets/fonts/plus-jakarta-sans-latin-ext.woff2"),
        ),
        face(
            "IBM Plex Mono",
            "400",
            latin,
            include_bytes!("../../../assets/fonts/ibm-plex-mono-latin.woff2"),
        ),
        include_str!("report.css").to_owned(),
    ]
    .concat()
}
