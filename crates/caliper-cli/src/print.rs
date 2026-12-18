//! What the program says about a project.

use std::cmp::Reverse;
use std::fmt::Write;

use caliper_core::advice::plain;
use caliper_core::cvss::Severity;
use caliper_core::{
    AssessmentProject, Asset, Change, DnsAnswer, Finding, Presence, RecordKind, Status,
};
use chrono::Local;

use crate::ui::{BOLD, CYAN, DIM, GREEN, Paint, RED, YELLOW, clean, wrap};

/// Places listed for each finding in Nerd Mode before the rest are counted.
const MAX_PLACES: usize = 10;
/// Where the text of a finding starts: after its number, severity and score.
const INDENT: usize = 20;

/// The findings that `show` lists, in its order: the worst at the top. Their
/// numbers are what `confirm` and `dismiss` take, so they don't depend on the
/// review status. Otherwise dismissing one would renumber the rest, and the
/// next command would change the wrong finding.
pub fn numbered(project: &AssessmentProject) -> Vec<&Finding> {
    let mut findings: Vec<_> = project
        .findings
        .iter()
        .filter(|finding| finding.presence != Presence::Gone)
        .collect();
    findings.sort_by_key(|finding| (Reverse(finding.score()), finding.id.as_str()));
    findings
}

/// Describes a project and its findings. `nerd` adds everything a developer
/// or another auditor needs.
pub fn summary(project: &AssessmentProject, nerd: bool, paint: Paint, width: usize) -> String {
    let mut text = String::new();
    // Writing to a string can't fail.
    let _ = write_summary(&mut text, project, nerd, paint, width);
    text
}

fn write_summary(
    out: &mut String,
    project: &AssessmentProject,
    nerd: bool,
    paint: Paint,
    width: usize,
) -> std::fmt::Result {
    let findings = numbered(project);
    let open: Vec<_> = findings
        .iter()
        .filter(|finding| finding.status != Status::Dismissed)
        .collect();

    let title = format!("{} · {}", clean(&project.client), clean(&project.name));
    writeln!(out, "{}", paint.paint(BOLD, &title))?;
    for asset in project.assets() {
        let when = match asset.last_scan() {
            Some(scan) => format!(
                "scanned {}",
                scan.with_timezone(&Local).format("%-d %b %Y, %H:%M")
            ),
            None => "not scanned".to_owned(),
        };
        writeln!(
            out,
            "  {}  {}",
            clean(&asset.name()),
            paint.paint(DIM, &when)
        )?;
        // Anything contacted beyond the asset itself is said, never silent.
        let beyond = match asset {
            Asset::Website(website) => website.scan.as_ref().and_then(|scan| {
                let hosts: Vec<&str> = scan.cloud.iter().filter_map(|p| p.url.host_str()).collect();
                (!hosts.is_empty()).then(|| {
                    format!(
                        "also asked cloud storage its code names: {}",
                        hosts.join(", ")
                    )
                })
            }),
            Asset::Domain(domain) => domain.scan.as_ref().and_then(|scan| {
                let visited = scan
                    .web
                    .iter()
                    .filter(|answer| answer.url.path() == "/")
                    .filter_map(|answer| answer.url.host_str())
                    .collect::<std::collections::BTreeSet<_>>()
                    .len();
                let noun = if visited == 1 {
                    "subdomain"
                } else {
                    "subdomains"
                };
                (visited > 0).then(|| format!("also visited {visited} {noun}"))
            }),
            Asset::Network(_) => None,
        };
        if let Some(beyond) = beyond {
            let text = wrap(&clean(&beyond), width.saturating_sub(4), 4);
            writeln!(out, "    {}", paint.paint(DIM, &text))?;
        }
    }
    writeln!(out)?;

    let count = |severity| {
        open.iter()
            .filter(|finding| finding.severity() == severity)
            .count()
    };
    let mut counts = Vec::new();
    for severity in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::None,
    ] {
        let total = count(severity);
        if total > 0 {
            let label = paint.severity(severity);
            counts.push(format!("{total} {}", label.trim_end()));
        }
    }
    let heading = match open.len() {
        0 => "No open findings".to_owned(),
        1 => "1 open finding".to_owned(),
        total => format!("{total} open findings"),
    };
    writeln!(
        out,
        "{}  {}",
        paint.paint(BOLD, &heading),
        counts.join("  ")
    )?;

    write_posture(out, project, paint, width)?;
    write_chains(out, project, &findings, paint, width)?;

    for (index, finding) in findings.iter().enumerate() {
        writeln!(out)?;
        write_finding(out, project, index + 1, finding, nerd, paint, width)?;
    }

    let fixed: Vec<_> = project
        .findings
        .iter()
        .filter(|finding| finding.presence == Presence::Gone && finding.status != Status::Dismissed)
        .collect();
    if !fixed.is_empty() {
        writeln!(out, "\n{}", paint.paint(BOLD, "Fixed"))?;
        for finding in fixed {
            let title = shown_title(finding, nerd);
            writeln!(out, "  {} {}", paint.paint(GREEN, "✔"), clean(title))?;
        }
    }

    let warnings: Vec<_> = project
        .assets()
        .flat_map(Asset::coverage_warnings)
        .collect();
    if !warnings.is_empty() {
        writeln!(out, "\n{}", paint.paint(BOLD, "Not examined"))?;
        for warning in warnings {
            let text = wrap(&clean(warning), width.saturating_sub(4), 4);
            writeln!(out, "  {} {text}", paint.paint(YELLOW, "!"))?;
        }
    }
    if nerd {
        for asset in project.assets() {
            write_telemetry(out, asset, paint)?;
        }
    }
    Ok(())
}

/// The posture score, its grade, and a bar for each of the five pillars.
fn write_posture(
    out: &mut String,
    project: &AssessmentProject,
    paint: Paint,
    width: usize,
) -> std::fmt::Result {
    let Some(posture) = project.posture() else {
        return Ok(());
    };
    let colour = |score: u8| match score {
        80.. => GREEN,
        60..=79 => YELLOW,
        _ => RED,
    };
    writeln!(out)?;
    let grade = format!("{} · {}", posture.grade, posture.grade.meaning());
    writeln!(
        out,
        "{}  {}  {}",
        paint.paint(BOLD, "Security posture"),
        paint.paint(BOLD, &format!("{}/100", posture.score)),
        paint.paint(colour(posture.score), &grade)
    )?;
    for pillar in &posture.pillars {
        let name = format!("{:<24}", pillar.pillar.name());
        match pillar.score {
            Some(score) => {
                let filled = usize::from(score).div_ceil(10).min(10);
                let bar = format!("{}{}", "█".repeat(filled), "░".repeat(10 - filled));
                writeln!(
                    out,
                    "  {name}{}  {score:>3}",
                    paint.paint(colour(score), &bar)
                )?;
            }
            None => writeln!(out, "  {name}{}", paint.paint(DIM, "not assessed"))?,
        }
    }
    if let Some(cap) = &posture.cap {
        let text = wrap(&cap.reason(), width.saturating_sub(4), 4);
        writeln!(out, "  {} {text}", paint.paint(RED, "!"))?;
    }
    Ok(())
}

/// Findings that make an attack together, with the numbers `show` gives them.
fn write_chains(
    out: &mut String,
    project: &AssessmentProject,
    numbered: &[&Finding],
    paint: Paint,
    width: usize,
) -> std::fmt::Result {
    let chains = project.chains();
    if chains.is_empty() {
        return Ok(());
    }
    writeln!(out, "\n{}", paint.paint(BOLD, "Attack chains"))?;
    for chain in &chains {
        let severity = chain.severity(&project.findings);
        writeln!(
            out,
            "  {} {}  {}",
            paint.paint(RED, "▲"),
            paint.paint(BOLD, &chain.name),
            paint.severity(severity).trim_end()
        )?;
        writeln!(
            out,
            "    {}",
            wrap(&chain.impact, width.saturating_sub(4), 4)
        )?;
        let numbers: Vec<String> = chain
            .members(&project.findings)
            .filter_map(|member| numbered.iter().position(|f| f.id == member.id))
            .map(|index| (index + 1).to_string())
            .collect();
        let label = if numbers.len() == 1 {
            "Finding"
        } else {
            "Findings"
        };
        writeln!(
            out,
            "    {}",
            paint.paint(DIM, &format!("{label} {}", numbers.join(", ")))
        )?;
    }
    Ok(())
}

fn shown_title(finding: &Finding, nerd: bool) -> &str {
    match plain(finding) {
        Some(plain) if !nerd => plain.title,
        _ => &finding.title,
    }
}

/// Short notes after a finding's title: its asset, if there are several, and
/// how it compares with the previous scan. Returns `(rendered, plain_width)`.
fn tags(project: &AssessmentProject, finding: &Finding, paint: Paint) -> (String, usize) {
    let mut parts = Vec::new();
    let mut plain_width = 0usize;
    let mut push = |style, text: String| {
        if !parts.is_empty() {
            plain_width += 2;
        }
        plain_width += text.chars().count();
        parts.push(paint.paint(style, &text));
    };
    if project.assets().count() > 1
        && let Some(asset) = finding.asset.as_deref().and_then(|id| project.asset(id))
    {
        push(DIM, clean(&asset.name()));
    }
    match (finding.status, finding.presence, project.change(finding)) {
        (Status::Dismissed, ..) => push(DIM, "dismissed".to_owned()),
        (_, Presence::NotChecked, _) => push(DIM, "not rechecked".to_owned()),
        (_, _, Some(Change::New)) => push(YELLOW, "new".to_owned()),
        _ => {}
    }
    if finding.status == Status::Confirmed {
        push(GREEN, "confirmed".to_owned());
    }
    if finding.is_known_exploited() {
        push(RED, "exploited in the wild (CISA KEV)".to_owned());
    }
    (parts.join("  "), plain_width)
}

fn write_finding(
    out: &mut String,
    project: &AssessmentProject,
    number: usize,
    finding: &Finding,
    nerd: bool,
    paint: Paint,
    width: usize,
) -> std::fmt::Result {
    let score = match finding.cvss {
        Some(_) => format!("{:>4}", finding.score().to_string()),
        None => "    ".to_owned(),
    };
    let dismissed = finding.status == Status::Dismissed;
    let text_width = width.saturating_sub(INDENT).max(30);
    let title_plain = clean(shown_title(finding, nerd));
    let title_wrapped = wrap(&title_plain, text_width, 0);
    let last_title_len = title_wrapped
        .rsplit('\n')
        .next()
        .map_or(0, |line| line.chars().count());
    let title_style = if dismissed { DIM } else { BOLD };
    let title = paint.paint_wrapped(title_style, &title_plain, text_width, INDENT);
    let (tags, tags_width) = tags(project, finding, paint);
    let tags = if tags.is_empty() {
        tags
    } else if last_title_len + 2 + tags_width <= text_width {
        format!("  {tags}")
    } else {
        format!("\n{}{tags}", " ".repeat(INDENT))
    };
    writeln!(
        out,
        "{}  {} {}  {title}{tags}",
        paint.paint(DIM, &format!("{number:>3}")),
        paint.severity(finding.severity()),
        paint.paint(DIM, &score),
    )?;
    let line = |out: &mut String, text: &str| {
        writeln!(
            out,
            "{}{}",
            " ".repeat(INDENT),
            wrap(text, text_width, INDENT)
        )
    };

    if !nerd {
        if let Some(plain) = plain(finding).filter(|_| !dismissed) {
            line(out, plain.impact)?;
        }
        return Ok(());
    }

    let field = |out: &mut String, label: &str, value: &str| {
        let label = paint.paint(DIM, &format!("{label:<9}"));
        let value = wrap(&clean(value), text_width.saturating_sub(9), INDENT + 9);
        writeln!(out, "{}{label}{value}", " ".repeat(INDENT))
    };
    field(out, "id", &finding.id)?;
    if let Some(vector) = finding.cvss {
        field(out, "vector", &vector.to_string())?;
    }
    if let Some(cwe) = finding.cwe {
        field(out, "cwe", &format!("CWE-{cwe}"))?;
    }
    if finding.is_known_exploited() {
        field(out, "kev", &finding.known_exploited.join(", "))?;
    }
    for evidence in finding.evidence.iter().take(MAX_PLACES) {
        let seen = format!("{}: {}", evidence.location.describe(), evidence.detail);
        field(out, "seen", &seen)?;
    }
    if finding.evidence.len() > MAX_PLACES {
        let more = format!("and {} more", finding.evidence.len() - MAX_PLACES);
        field(out, "", &more)?;
    }
    Ok(())
}

fn write_telemetry(out: &mut String, asset: Asset<'_>, paint: Paint) -> std::fmt::Result {
    writeln!(out, "\n{}", paint.paint(BOLD, &clean(&asset.name())))?;
    match asset {
        Asset::Website(website) => {
            let Some(scan) = &website.scan else {
                return Ok(());
            };
            if let Some(tls) = &scan.tls {
                writeln!(out, "  {}", tls.protocol)?;
                for certificate in &tls.chain {
                    writeln!(
                        out,
                        "    {}\n    {}",
                        clean(&certificate.subject),
                        paint.paint(
                            DIM,
                            &format!(
                                "issued by {}, expires {}",
                                clean(&certificate.issuer),
                                certificate.expires_at.format("%Y-%m-%d")
                            )
                        )
                    )?;
                }
            }
            for page in &scan.pages {
                let status = paint.paint(
                    if page.status < 400 { GREEN } else { YELLOW },
                    &page.status.to_string(),
                );
                write!(out, "  {status} {}", clean(page.url.as_str()))?;
                if (300..400).contains(&page.status)
                    && let Some(location) = page.header("location").next()
                {
                    write!(out, " {} {}", paint.paint(DIM, "→"), clean(location))?;
                }
                writeln!(out)?;
            }
            let front = scan
                .pages
                .iter()
                .find(|page| (200..300).contains(&page.status));
            if let Some(front) = front {
                writeln!(
                    out,
                    "  {}",
                    paint.paint(DIM, &format!("headers of {}", clean(front.url.as_str())))
                )?;
                for header in &front.headers {
                    writeln!(
                        out,
                        "    {}: {}",
                        paint.paint(CYAN, &clean(&header.name)),
                        clean(&header.value)
                    )?;
                }
            }
            if scan.authenticated {
                writeln!(
                    out,
                    "  {}",
                    paint.paint(DIM, "scanned signed in (the session was not saved)")
                )?;
            }
            if !scan.software.is_empty() {
                writeln!(out, "  {}", paint.paint(DIM, "software"))?;
                for software in &scan.software {
                    let version = software.version.as_deref().unwrap_or("version not shown");
                    writeln!(
                        out,
                        "    {} {}  {}",
                        clean(&software.slug),
                        clean(version),
                        paint.paint(DIM, &format!("from {}", clean(&software.how)))
                    )?;
                }
            }
            let discovered = &scan.discovered;
            let lists: [(&str, Vec<String>); 4] = [
                (
                    "opened in a browser",
                    discovered.rendered.iter().map(|u| u.to_string()).collect(),
                ),
                (
                    "GraphQL endpoints",
                    discovered.graphql.iter().map(|u| u.to_string()).collect(),
                ),
                (
                    "cloud services the code names",
                    discovered.cloud.iter().map(|u| u.to_string()).collect(),
                ),
                ("routes the code names", discovered.routes.clone()),
            ];
            for (label, items) in lists {
                if items.is_empty() {
                    continue;
                }
                writeln!(out, "  {}", paint.paint(DIM, label))?;
                for item in items.iter().take(50) {
                    writeln!(out, "    {}", clean(item))?;
                }
                if items.len() > 50 {
                    writeln!(
                        out,
                        "    {}",
                        paint.paint(DIM, &format!("and {} more", items.len() - 50))
                    )?;
                }
            }
        }
        Asset::Domain(domain) => {
            let Some(scan) = &domain.scan else {
                return Ok(());
            };
            for lookup in &scan.lookups {
                // Aliases and addresses are asked about many names, most of
                // which have none.
                let quiet = matches!(lookup.kind, RecordKind::A | RecordKind::Cname)
                    && matches!(lookup.answer, DnsAnswer::NoRecords | DnsAnswer::NoSuchName);
                if quiet {
                    continue;
                }
                let question = format!("{:<5} {}", lookup.kind.to_string(), clean(&lookup.name));
                let question = paint.paint(CYAN, &question);
                match &lookup.answer {
                    DnsAnswer::Records(records) => {
                        for record in records {
                            writeln!(out, "  {question}  {}", clean(record))?;
                        }
                    }
                    DnsAnswer::NoRecords => {
                        writeln!(out, "  {question}  {}", paint.paint(DIM, "no record"))?
                    }
                    DnsAnswer::NoSuchName => {
                        writeln!(out, "  {question}  {}", paint.paint(DIM, "no such name"))?
                    }
                    DnsAnswer::Failed => {
                        writeln!(out, "  {question}  {}", paint.paint(YELLOW, "no answer"))?
                    }
                }
            }
            if !scan.subdomains.is_empty() {
                let visited = scan.web.iter().any(|answer| answer.url.path() == "/");
                let note = if visited {
                    "subdomains in public certificates"
                } else {
                    "subdomains in public certificates, not contacted"
                };
                writeln!(out, "  {}", paint.paint(DIM, note))?;
                for name in &scan.subdomains {
                    writeln!(out, "    {}", clean(name))?;
                }
            }
            if !scan.web.is_empty() {
                writeln!(out, "  {}", paint.paint(DIM, "web requests"))?;
            }
            for answer in &scan.web {
                let status = match (answer.status, &answer.error) {
                    (0, Some(error)) => paint.paint(YELLOW, &clean(error)),
                    (status, _) => paint.paint(
                        if status < 400 { GREEN } else { YELLOW },
                        &status.to_string(),
                    ),
                };
                let mut says: Vec<String> = Vec::new();
                says.extend(answer.title.as_deref().map(clean));
                says.extend(answer.server.as_deref().map(clean));
                says.extend(
                    answer.unclaimed.as_deref().map(|service| {
                        format!("{}'s page for an unclaimed address", clean(service))
                    }),
                );
                if let Some(certificate) = &answer.certificate {
                    says.push(format!(
                        "certificate expires {}",
                        certificate.expires_at.format("%Y-%m-%d")
                    ));
                }
                writeln!(
                    out,
                    "    {status} {}  {}",
                    clean(answer.url.as_str()),
                    paint.paint(DIM, &says.join(" · "))
                )?;
            }
        }
        Asset::Network(network) => {
            let Some(scan) = &network.scan else {
                return Ok(());
            };
            for device in &scan.devices {
                writeln!(out, "  {}", paint.paint(CYAN, &device.address.to_string()))?;
                for service in &device.services {
                    let says = [service.banner.as_deref(), service.title.as_deref()];
                    let says: Vec<_> = says.into_iter().flatten().map(clean).collect();
                    writeln!(
                        out,
                        "    {:<6}{:<28}{}",
                        service.port,
                        service.name,
                        paint.paint(DIM, &says.join(" · "))
                    )?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{
        Authorization, CrawledPage, Evidence, Header, ResourceKind, ScanSnapshot, ScanTarget,
    };
    use chrono::Utc;
    use url::Url;

    fn project() -> AssessmentProject {
        let url: Url = "https://example.com/".parse().unwrap();
        let target =
            ScanTarget::new(url.clone(), Authorization::now("Test", None).unwrap()).unwrap();
        let page = |status, name: &str, value: &str| CrawledPage {
            url: url.clone(),
            status,
            kind: ResourceKind::Document,
            headers: vec![Header {
                name: name.into(),
                value: value.into(),
            }],
            body: String::new(),
            title: None,
            forms: vec![],
            subresources: vec![],
        };
        let scan = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![
                page(301, "location", "/home"),
                page(200, "server", "nginx/1.2 \u{1b}[2J"),
            ],
            tls: None,
            cors_probed: true,
            coverage_warnings: vec!["One page could not be retrieved.".into()],
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };
        let finding = Finding {
            evidence: vec![Evidence::automated(url, "Missing \u{1b}]0;x\u{7}header")],
            cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N".parse().ok(),
            ..Finding::automated("headers.xcto-missing", None, "Missing nosniff")
        };
        let dismissed = Finding {
            status: Status::Dismissed,
            cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".parse().ok(),
            evidence: finding.evidence.clone(),
            ..Finding::automated("headers.csp", Some("missing"), "False alarm")
        };
        let mut project = AssessmentProject::empty("Review", "Client");
        project.record_scan(target, scan, vec![finding, dismissed]);
        project
    }

    fn text(project: &AssessmentProject, nerd: bool) -> String {
        summary(project, nerd, Paint::none(), 100)
    }

    #[test]
    fn the_default_is_plain_and_nerd_mode_is_complete() {
        let project = project();
        let plain = text(&project, false);
        assert!(plain.contains("1 open finding  1 LOW"), "{plain}");
        assert!(
            plain.contains("  2  LOW       3.1  Browsers may guess file types on this site"),
            "{plain}"
        );
        assert!(plain.contains("One page could not be retrieved."));
        for detail in ["CVSS:3.1", "nginx", "nosniff", "301"] {
            assert!(!plain.contains(detail), "{detail}");
        }
        let nerd = text(&project, true);
        for detail in [
            "vector   CVSS:3.1/AV:N",
            "301 https://example.com/ → /home",
            "server: nginx",
        ] {
            assert!(nerd.contains(detail), "{detail}\n{nerd}");
        }
    }

    #[test]
    fn show_gives_the_score_and_a_bar_for_each_area() {
        let project = project();
        let posture = project.posture().unwrap();
        let plain = text(&project, false);
        let line = format!(
            "Security posture  {}/100  {} · ",
            posture.score, posture.grade
        );
        assert!(plain.contains(&line), "{plain}");
        assert!(
            plain.contains("  Application Hardening   ██████████  "),
            "{plain}"
        );
        assert!(
            plain.contains("  Email & Brand           not assessed"),
            "{plain}"
        );
    }

    #[test]
    fn numbers_do_not_change_when_findings_are_dismissed() {
        let mut project = project();
        let kinds = |project: &AssessmentProject| -> Vec<String> {
            numbered(project)
                .iter()
                .map(|f| f.kind().to_owned())
                .collect()
        };
        assert_eq!(
            kinds(&project),
            ["headers.csp#missing", "headers.xcto-missing"]
        );
        let plain = text(&project, false);
        assert!(
            plain.contains(
                "  1  CRITICAL  9.8  Nothing limits which scripts can run on the site  dismissed"
            ),
            "{plain}"
        );
        project
            .findings
            .iter_mut()
            .for_each(|f| f.status = Status::Open);
        assert_eq!(
            kinds(&project),
            ["headers.csp#missing", "headers.xcto-missing"]
        );
    }

    #[test]
    fn scanned_text_cannot_control_the_terminal() {
        let nerd = text(&project(), true);
        assert!(!nerd.contains(['\u{1b}', '\u{7}']));
    }

    #[test]
    fn narrow_terminal_wraps_titles_tags_and_fix_places_under_title() {
        let mut project = project();
        // Add a second website so asset tags appear alongside status tags.
        let other: Url = "https://shop.example.com/".parse().unwrap();
        let target = ScanTarget::new(other, Authorization::now("Test", None).unwrap()).unwrap();
        project.record_scan(
            target,
            ScanSnapshot {
                started_at: Utc::now(),
                finished_at: Utc::now(),
                pages: vec![],
                tls: None,
                cors_probed: false,
                coverage_warnings: vec![],
                software: Vec::new(),
                discovered: Default::default(),
                cloud: Vec::new(),
                authenticated: false,
            },
            vec![],
        );

        let narrow = summary(&project, false, Paint::none(), 80);
        for line in narrow.lines() {
            assert!(
                line.chars().count() <= 80,
                "line exceeded 80 cols ({}): {line}",
                line.chars().count()
            );
        }
        // Long title + asset + status tag wraps onto an indented line under the title.
        assert!(
            narrow.contains("\n                    https://example.com  dismissed"),
            "{narrow}"
        );

        let nerd = summary(&project, true, Paint::none(), 80);
        assert!(nerd.contains("vector   CVSS:3.1/"), "{nerd}");
    }

    #[test]
    fn attack_chains_and_exploited_findings_stand_out() {
        let mut project = project();
        let at = |kind: &str| {
            let (check, key) = kind.split_once('#').unwrap_or((kind, ""));
            let mut finding = Finding::automated(check, (!key.is_empty()).then_some(key), kind);
            finding.cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N".parse().ok();
            finding.id = format!("{}@https://example.com", finding.id);
            finding.asset = Some("https://example.com".into());
            finding
        };
        let mut vulnerable = at("wordpress.vulnerable#core");
        vulnerable.known_exploited = vec!["CVE-2019-8942".into()];
        project.findings = vec![vulnerable, at("wordpress.xmlrpc")];
        let text = summary(&project, false, Paint::none(), 100);
        assert!(text.contains("Attack chains"), "{text}");
        assert!(text.contains("Full WordPress takeover"));
        assert!(
            text.contains("Findings 1, 2") || text.contains("Findings 2, 1"),
            "{text}"
        );
        assert!(text.contains("exploited in the wild (CISA KEV)"));
        let nerd = summary(&project, true, Paint::none(), 100);
        assert!(nerd.contains("kev      CVE-2019-8942"), "{nerd}");
    }
}
