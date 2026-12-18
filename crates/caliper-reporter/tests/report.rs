use caliper_core::{
    AssessmentProject, AssetScan, Authorization, CrawledPage, Device, DnsAnswer, DnsLookup,
    Evidence, Finding, Header, Location, Month, MonthlyNotes, NetworkSnapshot, Presence,
    ReconSnapshot, RecordKind, ResourceKind, ScanSnapshot, ScanTarget, Service, Status,
};
use caliper_reporter::{Style, logo_size, render_html, render_owner, render_sarif, reportable};
use chrono::Utc;
use serde_json::Value;

const HOSTILE: &str = "<script>alert(1)</script>\"'><img src=x onerror=alert(1)>";
const CRITICAL: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
const LOW: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N";

fn project(findings: Vec<Finding>) -> AssessmentProject {
    let authorization = Authorization {
        confirmed_by: "Test Auditor".into(),
        confirmed_at: Utc::now(),
        reference: None,
    };
    let target = ScanTarget::new("https://example.com/".parse().unwrap(), authorization).unwrap();
    let mut project = AssessmentProject::new("Example assessment", "Example Ltd", target);
    project.findings = findings;
    project
}

/// Records that the site was scanned just now, whatever the outcome.
fn scanned(project: &mut AssessmentProject, scan: ScanSnapshot) {
    let website = &mut project.websites[0];
    website.history = Vec::from_iter(scan.retrieved_content().then_some(scan.finished_at));
    website.scan = Some(scan);
}

fn finding(id: &str, vector: Option<&str>) -> Finding {
    Finding {
        cvss: vector.map(|vector| vector.parse().unwrap()),
        ..Finding::automated(id, None, format!("Title of {id}"))
    }
}

fn scan(status: u16) -> ScanSnapshot {
    ScanSnapshot {
        started_at: Utc::now(),
        finished_at: Utc::now(),
        pages: vec![CrawledPage {
            url: "https://example.com/".parse().unwrap(),
            status,
            kind: ResourceKind::Document,
            headers: vec![],
            body: String::new(),
            title: None,
            forms: vec![],
            subresources: vec![],
        }],
        cors_probed: true,
        coverage_warnings: Vec::new(),
        tls: None,
        software: Vec::new(),
        discovered: Default::default(),
        cloud: Vec::new(),
        authenticated: false,
    }
}

fn html(project: &AssessmentProject) -> String {
    render_html(project, Utc::now(), Style::Technical)
}

fn simple(project: &AssessmentProject) -> String {
    render_html(project, Utc::now(), Style::Simple)
}

#[test]
fn text_from_the_scanned_site_is_escaped() {
    let mut finding = finding("check", Some(CRITICAL));
    finding.title = HOSTILE.into();
    finding.description = format!("{HOSTILE} `{HOSTILE}`");
    finding.remediation = HOSTILE.into();
    finding.references = vec![HOSTILE.into(), "javascript:alert(1)".into()];
    finding.evidence = vec![Evidence::automated(
        "https://example.com/?q=<script>"
            .parse::<url::Url>()
            .unwrap(),
        HOSTILE,
    )];
    let mut project = project(vec![finding]);
    project.client = HOSTILE.into();
    project.name = HOSTILE.into();
    project.report.prepared_by = HOSTILE.into();
    project.report.summary = HOSTILE.into();
    // An SVG that carries a script is never shown.
    project.report.logo = Some(
        "data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9eD48c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+PC9zdmc+"
            .into(),
    );

    let month = Month::of(Utc::now().date_naive());
    let notes = MonthlyNotes {
        training: HOSTILE.into(),
        accounts: HOSTILE.into(),
        backups: HOSTILE.into(),
        decisions: HOSTILE.into(),
    };
    project.months.insert(month, notes);
    for html in [
        html(&project),
        simple(&project),
        render_owner(&project, month, Utc::now()),
        caliper_reporter::render_proof(&project, Utc::now()),
    ] {
        assert!(!html.contains("<script"));
        assert!(!html.contains("<img"));
        assert!(!html.contains("href=\"javascript:"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("default-src 'none'"));
    }
}

#[test]
fn only_current_undismissed_findings_are_reported_worst_first() {
    let mut dismissed = finding("dismissed", Some(CRITICAL));
    dismissed.status = Status::Dismissed;
    let mut gone = finding("gone", Some(CRITICAL));
    gone.presence = Presence::Gone;
    let project = project(vec![
        finding("info", None),
        dismissed,
        finding("low", Some(LOW)),
        gone,
        finding("critical", Some(CRITICAL)),
    ]);

    let ids: Vec<_> = reportable(&project).iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids, ["critical", "low", "info"]);

    let html = html(&project);
    assert!(!html.contains("Title of dismissed"));
    let (before, after) = html.split_once("Fixed issues").unwrap();
    assert!(!before.contains("Title of gone"));
    assert!(after.contains("Title of gone"));
}

#[test]
fn a_report_without_findings_does_not_overclaim() {
    let mut project = project(vec![]);
    scanned(&mut project, scan(200));
    let html = html(&project);
    assert!(html.contains("No issues were identified"));
    assert!(html.contains("does not guarantee"));
    assert!(!html.contains("Detailed findings"));
}

#[test]
fn a_scan_that_retrieved_nothing_is_not_a_clean_result() {
    let mut project = project(vec![]);
    assert!(html(&project).contains("Nothing has been scanned"));
    for status in [301, 403, 503] {
        scanned(&mut project, scan(status));
        let html = html(&project);
        assert!(html.contains("could not retrieve any content"));
        assert!(!html.contains("No issues were identified"));
    }
}

#[test]
fn a_written_summary_replaces_the_generated_one() {
    let mut project = project(vec![finding("low", Some(LOW))]);
    assert!(html(&project).contains("It identified"));
    project.report.summary = "First.\r\n\r\nSecond.".into();

    let html = html(&project);
    assert!(html.contains("<p>First.</p><p>Second.</p>"));
    assert!(!html.contains("It identified"));
}

#[test]
fn repeated_evidence_is_grouped_and_long_lists_are_counted() {
    let mut finding = finding("check", Some(LOW));
    finding.evidence = (0..25)
        .map(|number| {
            let url: url::Url = format!("https://example.com/{number}").parse().unwrap();
            Evidence::automated(url, "Header absent")
        })
        .collect();

    let html = html(&project(vec![finding]));
    assert_eq!(html.matches("Header absent").count(), 1);
    assert!(html.contains("and 15 more"));
}

#[test]
fn simple_report_stays_executive_while_technical_keeps_all_evidence() {
    let mut f = finding("forms.hygiene#missing-csrf-token", Some(LOW));
    f.evidence = (0..12)
        .map(|n| {
            let url: url::Url = format!("https://example.com/page-{n}").parse().unwrap();
            Evidence::automated(
                url,
                format!("POST form targeting /page-{n} has no CSRF token"),
            )
        })
        .collect();
    let proj = project(vec![f]);
    let s = simple(&proj);
    let t = html(&proj);
    assert!(s.contains("<div class=\"watermark\" aria-hidden=\"true\">CONFIDENTIAL</div>"));
    assert!(s.contains("Identified risks"));
    assert!(s.contains("CVSS v3.1 severity legend"));
    assert!(s.contains("12 locations"));
    assert!(!s.contains("POST form targeting /page-0"));
    assert!(t.contains("POST form targeting /page-0"));
    assert!(t.contains("POST form targeting /page-11"));
}

#[test]
fn sarif_marks_levels_and_suppressions() {
    let mut dismissed = finding("dismissed", Some(LOW));
    dismissed.status = Status::Dismissed;
    let project = project(vec![
        finding("critical", Some(CRITICAL)),
        dismissed,
        finding("info", None),
    ]);
    let sarif: Value = serde_json::from_str(&render_sarif(&project)).unwrap();
    let run = &sarif["runs"][0];

    assert_eq!(run["results"][0]["level"], "error");
    assert_eq!(run["results"][0]["suppressions"], Value::Array(vec![]));
    assert_eq!(run["results"][1]["suppressions"][0]["status"], "accepted");
    let rules = &run["tool"]["driver"]["rules"];
    assert_eq!(rules[0]["properties"]["security-severity"], "9.8");
    assert!(rules[2]["properties"].get("security-severity").is_none());
}

#[test]
fn the_report_says_what_was_not_examined() {
    let mut project = project(vec![]);
    let mut scan = scan(200);
    scanned(&mut project, scan.clone());
    assert!(!html(&project).contains("not-examined\""));

    scan.coverage_warnings = vec!["The page limit of 50 was reached. <b>".into()];
    scanned(&mut project, scan);
    let html = html(&project);
    assert!(html.contains("What the scan did not examine"));
    assert!(html.contains("The page limit of 50 was reached. &lt;b&gt;"));
}

#[test]
fn sarif_results_always_have_a_location_and_valid_help_links() {
    let mut finding = finding("manual", None);
    finding.references = vec![
        "https://not a url".into(),
        "https://example.org/help".into(),
    ];
    let sarif: Value = serde_json::from_str(&render_sarif(&project(vec![finding]))).unwrap();
    let run = &sarif["runs"][0];

    assert_eq!(
        run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "https://example.com/"
    );
    assert_eq!(
        run["tool"]["driver"]["rules"][0]["helpUri"],
        "https://example.org/help"
    );
}

#[test]
fn only_png_jpeg_and_clean_svg_logos_have_a_size() {
    assert_eq!(logo_size("data:image/png;base64,AAAA"), Some(3));
    assert_eq!(logo_size("data:image/jpeg;base64,AAAA"), Some(3));
    assert_eq!(
        logo_size("data:image/svg+xml;base64,AAAA"),
        None,
        "not an SVG"
    );
    let svg = |text: &str| {
        use base64::Engine;
        format!(
            "data:image/svg+xml;base64,{}",
            base64::prelude::BASE64_STANDARD.encode(text)
        )
    };
    assert_eq!(
        logo_size(&svg("<svg xmlns='http://www.w3.org/2000/svg'/>")),
        Some(41)
    );
    assert_eq!(
        logo_size(&svg("<svg><script>alert(1)</script></svg>")),
        None
    );
    assert_eq!(logo_size("data:image/png;base64,not base64"), None);
    assert_eq!(logo_size("https://example.com/logo.png"), None);
}

#[test]
fn svg_logos_with_anything_active_or_remote_are_refused() {
    use base64::Engine;
    let svg = |text: &str| {
        format!(
            "data:image/svg+xml;base64,{}",
            base64::prelude::BASE64_STANDARD.encode(text)
        )
    };
    let ns = "xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink='http://www.w3.org/1999/xlink'";
    let clean = format!(
        "<SVG {ns} viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"#123\"/><text>Online</text></SVG>"
    );
    assert!(
        logo_size(&svg(&clean)).is_some(),
        "namespaces and words like Online are fine"
    );
    assert!(
        caliper_reporter::logo_from_bytes(clean.as_bytes()).is_ok(),
        "<SVG in capitals"
    );

    for hostile in [
        format!("<svg {ns}><foreignObject><div>x</div></foreignObject></svg>"),
        format!("<!DOCTYPE svg [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><svg {ns}>&x;</svg>"),
        format!("<svg {ns} onload=\"alert(1)\"/>"),
        format!("<svg {ns}><rect ONERROR = 'x'/></svg>"),
        format!("<svg {ns}><use xlink:href=\"#a\"/></svg>"),
        format!("<svg {ns}><image href=\"https://tracker.example/p.png\"/></svg>"),
        format!("<svg {ns}><style>@import url(http://evil.example/a.css);</style></svg>"),
        format!("<svg {ns}><script>alert(1)</script></svg>"),
    ] {
        assert_eq!(logo_size(&svg(&hostile)), None, "{hostile}");
        assert!(
            caliper_reporter::logo_from_bytes(hostile.as_bytes()).is_err(),
            "{hostile}"
        );
        assert!(
            caliper_reporter::svg_problem(&hostile).is_some(),
            "{hostile}"
        );
    }
}

#[test]
fn a_logo_over_the_limit_is_refused_wherever_it_comes_from() {
    use base64::Engine;
    let max = caliper_reporter::MAX_LOGO_BYTES;
    let png = |size: usize| {
        let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        bytes.resize(size, 0);
        format!(
            "data:image/png;base64,{}",
            base64::prelude::BASE64_STANDARD.encode(bytes)
        )
    };
    assert_eq!(logo_size(&png(max)), Some(max));
    // A project file or profile written by hand can't get a larger one in.
    assert_eq!(logo_size(&png(max + 1)), None);
    let mut project = project(vec![]);
    project.report.logo = Some(png(max + 1));
    assert!(!simple(&project).contains("<img"));
}

#[test]
fn a_rescan_is_compared_with_the_previous_one() {
    let seen = |id| Finding {
        evidence: vec![Evidence::automated(
            "https://example.com/".parse::<url::Url>().unwrap(),
            "Seen here",
        )],
        ..finding(id, Some(LOW))
    };
    let mut project = project(vec![]);
    let target = project.websites[0].target.clone();
    let at = |day| ScanSnapshot {
        finished_at: chrono::DateTime::UNIX_EPOCH + chrono::Duration::days(day),
        ..scan(200)
    };
    project.record_scan(target.clone(), at(0), vec![seen("old"), seen("same")]);
    assert!(!html(&project).contains("Since the previous scan"));

    project.record_scan(target, at(30), vec![seen("same"), seen("fresh")]);
    let html = html(&project);
    assert!(html.contains("Since the previous scan on 1 January 1970"));
    assert!(html.contains("1 fixed</strong>, <strong>1 new</strong>, 1 unchanged."));
    assert!(html.contains("Title of old (Low), confirmed 31 January 1970"));
}

#[test]
fn an_issue_that_was_not_rechecked_stays_in_the_report() {
    let mut unchecked = finding("unchecked", Some(CRITICAL));
    unchecked.presence = Presence::NotChecked;
    let project = project(vec![unchecked]);
    assert_eq!(reportable(&project).len(), 1);
    assert!(html(&project).contains("Not rechecked"));
}

#[test]
fn a_report_on_several_websites_names_them() {
    let mut project = project(vec![]);
    let target = project.websites[0].target.clone();
    let other = ScanTarget::new(
        "https://shop.example.org/".parse().unwrap(),
        target.authorization().clone(),
    )
    .unwrap();
    project.record_scan(target, scan(200), vec![finding("check", Some(LOW))]);
    project.record_scan(other, scan(403), vec![]);

    let html = html(&project);
    assert!(html.contains("<strong>https://example.com, https://shop.example.org</strong>"));
    assert!(html.contains("got nothing from https://shop.example.org"));
    assert!(html.contains("<dt>Found on</dt><dd class=\"mono\">https://example.com</dd>"));
}

fn at(text: &str) -> chrono::DateTime<Utc> {
    format!("{text}T12:00:00Z").parse().unwrap()
}

/// A client with a website, a domain and an office network.
fn whole_client() -> AssessmentProject {
    let mut project = AssessmentProject::empty("Security Assessment", "Example Ltd");
    let authorization = Authorization::now("Test Auditor", None).unwrap();
    let target = ScanTarget::new(
        "https://example.com/".parse().unwrap(),
        authorization.clone(),
    )
    .unwrap();
    let mut site = scan(200);
    site.finished_at = at("2026-12-03");
    site.pages[0].headers.push(Header {
        name: "server".into(),
        value: "nginx".into(),
    });
    let page: url::Url = "https://example.com/".parse().unwrap();
    let nosniff = Finding {
        description: "Responses omit a header.".into(),
        remediation: "Add the header.".into(),
        evidence: vec![Evidence::automated(page, "Missing header")],
        ..finding("headers.xcto-missing", Some(LOW))
    };
    project.record_scan(target, site, vec![nosniff]);

    let name = "_dmarc.example.com".to_owned();
    let kind = RecordKind::Txt;
    let dmarc = Finding {
        evidence: vec![Evidence::automated(
            Location::Dns {
                name: name.clone(),
                kind,
            },
            "No record",
        )],
        ..finding("email.dmarc", Some(CRITICAL))
    };
    let lookup = DnsLookup {
        name,
        kind,
        answer: DnsAnswer::NoRecords,
    };
    let recon = AssetScan::Domain {
        name: "example.com".parse().unwrap(),
        authorization: authorization.clone(),
        selectors: vec![],
        scan: ReconSnapshot {
            started_at: at("2026-11-03"),
            finished_at: at("2026-11-03"),
            lookups: vec![lookup],
            dkim_selectors: vec![],
            subdomains: vec!["shop.example.com".into()],
            certificates: None,
            inconclusive: vec![],
            coverage_warnings: vec!["DKIM is unknown.".into()],
            web: vec![],
        },
    };
    project.record(recon, vec![dmarc]);

    let printer = Service {
        port: 9100,
        name: "Printer".into(),
        banner: None,
        title: None,
        certificate: None,
        asks_for_login: false,
        inspected: true,
    };
    let network = AssetScan::Network {
        range: "192.168.1.0/24".parse().unwrap(),
        authorization,
        scan: NetworkSnapshot {
            started_at: at("2026-12-03"),
            finished_at: at("2026-12-03"),
            addresses: 254,
            ports: vec![9100],
            devices: vec![Device {
                address: [192, 168, 1, 7].into(),
                services: vec![printer],
            }],
            coverage_warnings: vec![],
        },
    };
    project.record(network, vec![]);
    project
}

#[test]
fn the_simple_report_explains_and_the_technical_one_proves() {
    let project = whole_client();
    let (simple, technical) = (simple(&project), html(&project));
    for report in [&simple, &technical] {
        assert!(report.contains("https://example.com, example.com, 192.168.1.0/24"));
        assert!(report.contains("DKIM is unknown."));
        assert!(report.contains("9.8"));
        // Caliper reports what is wrong, never how to fix it.
        for forbidden in ["How to fix it", "Work to fix", "add_header"] {
            assert!(!report.contains(forbidden), "{forbidden}");
        }
    }
    assert!(technical.contains("TXT record of _dmarc.example.com"));
    assert!(!simple.contains("TXT record of _dmarc.example.com"));
    assert!(simple.contains("Browsers may guess file types on this site"));
    assert!(simple.contains("could be run as a program"));
    for detail in ["CVSS:3.1/", "CWE-", "Responses omit", "DNS records of"] {
        assert!(!simple.contains(detail), "{detail}");
    }
    assert!(technical.contains("Title of headers.xcto-missing"));
    assert!(technical.contains("DNS records of example.com"));
    assert!(technical.contains("<li>shop.example.com</li>"));
    assert!(technical.contains("<td>192.168.1.7</td><td>9100</td><td>Printer</td>"));
    assert!(technical.contains("<td>server</td><td>nginx</td>"));
}

#[test]
fn the_owner_report_has_no_jargon() {
    let mut project = whole_client();
    let december: Month = "2026-12".parse().unwrap();
    let notes = MonthlyNotes {
        training: "Ten people practised spotting fake invoices.".into(),
        ..MonthlyNotes::default()
    };
    project.months.insert(december, notes);
    let render = |month: &str| render_owner(&project, month.parse().unwrap(), at("2026-12-20"));

    let html = render("2026-12");
    let body = html.split_once("<body").unwrap().1;
    for jargon in [
        "CVSS",
        "CWE",
        "DMARC",
        "TXT",
        "9.8",
        "Critical",
        "X-Content",
        "Header",
        "dns:",
    ] {
        assert!(!body.contains(jargon), "{jargon}");
    }
    assert!(body.contains("December 2026"));
    assert!(body.contains("0 problems fixed"));
    assert!(body.contains("2 still open"));
    assert!(body.contains("Fix now") && body.contains("When convenient"));
    assert!(body.contains("Checked on 3 December 2026"));
    assert!(body.contains("Not checked this month"), "the domain wasn't");
    assert!(body.contains("Ten people practised"));
    assert_eq!(body.matches("Nothing recorded this month").count(), 2);

    // Another month must not show December's work or checks.
    let january = render("2027-01");
    assert!(!january.contains("Ten people practised"));
    assert!(january.contains("Nothing was checked this month."));
}

#[test]
fn the_owner_report_cuts_long_lists() {
    let mut project = whole_client();
    let many = (0..9).map(|number| finding(&format!("check-{number}"), Some(LOW)));
    project.findings.extend(many);
    project.findings.push(finding("suggestion", None));
    let html = render_owner(&project, "2026-12".parse().unwrap(), Utc::now());
    assert!(html.contains("more in the full report"));
    assert!(html.contains("1 suggestion that"));
    assert!(!html.contains("Title of suggestion"));
}

#[test]
fn sarif_locations_can_be_records_and_ports() {
    let sarif = render_sarif(&whole_client());
    assert!(sarif.contains("\"uri\": \"dns:_dmarc.example.com?type=TXT\""));
}

#[test]
fn attack_chains_and_exploited_vulnerabilities_lead_the_summary() {
    let mut vulnerable = finding("wordpress.vulnerable#plugin-x", Some(CRITICAL));
    vulnerable.known_exploited = vec!["CVE-2020-35489".into()];
    vulnerable.remediation = "Update the plugin to 5.3.2.".into();
    let mut users = finding("wordpress.user-list", Some(LOW));
    for item in [&mut vulnerable, &mut users] {
        item.asset = Some("https://example.com".into());
        item.id = format!("{}@https://example.com", item.id);
    }
    let mut project = project(vec![vulnerable, users]);
    scanned(&mut project, scan(200));
    for report in [simple(&project), html(&project)] {
        let summary = report.split("Detailed findings").next().unwrap();
        assert!(summary.contains("Attack chains"));
        assert!(summary.contains("Full WordPress takeover"));
        assert!(
            summary.contains("href=\"#F-01\""),
            "chains link to their findings"
        );
        assert!(summary.contains("1 issue involves a vulnerability that CISA lists"));
        assert!(report.contains("Actively exploited in the wild (CISA KEV)"));
        assert!(!report.contains("5.3.2"), "diagnosis only: no fix text");
    }
    assert!(html(&project).contains("CVE-2020-35489"));

    // Without the second part there is no chain, and no empty heading.
    project.findings.truncate(1);
    assert!(!simple(&project).contains("Attack chains"));
}

/// Every asset a report embeds is in the document itself.
fn self_contained(html: &str) {
    assert!(html.contains("default-src 'none'"));
    for remote in ["src=\"http", "url(http", "href=\"//", "@import"] {
        assert!(!html.contains(remote), "{remote}");
    }
    assert!(!html.contains("<script"));
}

#[test]
fn the_score_chains_and_compliance_lead_both_reports() {
    let mut vulnerable = finding("wordpress.vulnerable#plugin-x", Some(CRITICAL));
    vulnerable.known_exploited = vec!["CVE-2020-35489".into()];
    let mut users = finding("wordpress.user-list", Some(LOW));
    for item in [&mut vulnerable, &mut users] {
        item.asset = Some("https://example.com".into());
        item.id = format!("{}@https://example.com", item.id);
    }
    let mut project = project(vec![vulnerable, users]);
    scanned(&mut project, scan(200));
    let posture = project.posture().unwrap();
    assert_eq!(
        posture.grade,
        caliper_core::Grade::D,
        "capped by the KEV finding"
    );

    for (style, report) in [
        (Style::Simple, simple(&project)),
        (Style::Technical, html(&project)),
    ] {
        self_contained(&report);
        let summary = report.split("Detailed findings").next().unwrap();
        assert!(summary.contains("Security posture score"));
        assert!(summary.contains(&format!(
            "{}<span class=\"outof\">/100</span>",
            posture.score
        )));
        assert!(summary.contains("Grade capped at D"));
        for pillar in caliper_core::Pillar::ALL {
            assert!(
                summary.contains(&pillar.name().replace('&', "&amp;")),
                "{style:?}"
            );
        }
        assert!(summary.contains("Not assessed"), "no domain was checked");
        // The chain as a diagram, labelled with the finding numbers.
        assert!(summary.contains("<svg class=\"chain-diagram\""));
        assert!(summary.contains("F-01 · Critical"));
        assert!(summary.contains("BUSINESS IMPACT"));
        // The compliance matrix cites findings by number.
        assert!(report.contains("Compliance readiness overview"));
        assert!(report.contains("OWASP Top 10 (2021)"));
        assert!(report.contains("India DPDP Act 2023"));
        assert!(report.contains("ISO/IEC 27001:2022 Annex A"));
        assert!(report.contains(">#F-01</a>"));
        assert!(report.contains("At Risk"));
    }
    assert!(simple(&project).contains("<section class=\"compliance compact\">"));
    assert!(html(&project).contains("<section class=\"compliance full\">"));
    let css = simple(&project);
    assert!(css.contains(".compliance.compact { break-inside: avoid; }"));
    assert!(css.contains(".matrix td:last-child a { white-space: nowrap; }"));
    let rows = |report: &str| report.matches("<span class=\"readiness").count();
    assert_eq!(rows(&simple(&project)), 5, "one row per framework");
    assert!(
        rows(&html(&project)) > 20,
        "every control in the technical report"
    );
    // The cover states the grade too.
    assert!(simple(&project).contains("<dt>Security posture</dt>"));
}

#[test]
fn several_websites_get_an_asset_risk_overview() {
    let mut project = project(vec![]);
    let target = project.websites[0].target.clone();
    project.record_scan(
        target.clone(),
        scan(200),
        vec![finding("headers.csp", Some(CRITICAL))],
    );
    let heading = "<h3>Asset risk overview</h3>";
    assert!(
        !simple(&project).contains(heading),
        "one website needs none"
    );

    let other = ScanTarget::new(
        "https://shop.example.com/".parse().unwrap(),
        target.authorization().clone(),
    )
    .unwrap();
    project.record_scan(other, scan(200), vec![]);
    let report = simple(&project);
    assert!(report.contains(heading));
    let table = report.split(heading).nth(1).unwrap();
    let table = table.split("</table>").next().unwrap();
    assert!(table.contains(">example.com<") && table.contains(">shop.example.com<"));
    assert!(table.contains(">100<"), "the clean site scores 100");
    assert!(
        table.contains("href=\"#F-01\""),
        "the other links its worst finding"
    );
}

#[test]
fn the_certificate_proves_each_fix_with_its_dates_and_a_digest() {
    let mut project = project(vec![]);
    let target = project.websites[0].target.clone();
    let mut first = scan(200);
    first.finished_at = "2026-01-02T10:00:00Z".parse().unwrap();
    let mut second = scan(200);
    second.finished_at = "2026-01-20T10:00:00Z".parse().unwrap();
    let issue = |id: &str, vector| Finding {
        evidence: vec![Evidence::automated(
            "https://example.com/".parse::<url::Url>().unwrap(),
            "seen",
        )],
        ..finding(id, Some(vector))
    };
    project.record_scan(
        target.clone(),
        first,
        vec![issue("headers.csp", CRITICAL), issue("cookies.flags", LOW)],
    );
    project.record_scan(target, second, vec![issue("cookies.flags", LOW)]);

    let proof = caliper_reporter::render_proof(&project, Utc::now());
    self_contained(&proof);
    assert!(proof.contains("Security Verification Certificate"));
    assert!(proof.contains("Before remediation") && proof.contains("After verification"));
    let before = project.posture_before().unwrap();
    let after = project.posture().unwrap();
    assert!(after.score > before.score);
    assert!(proof.contains(&format!(
        "improved from {} ({}) to {} ({})",
        before.score, before.grade, after.score, after.grade
    )));
    let shown = |id: &str| {
        let finding = project
            .findings
            .iter()
            .find(|f| f.id.starts_with(id))
            .unwrap();
        caliper_core::advice::plain(finding).map_or(finding.title.clone(), |p| p.title.to_owned())
    };
    let fixed = proof.split("Findings verified as fixed").nth(1).unwrap();
    let fixed = fixed.split("</table>").next().unwrap();
    assert!(fixed.contains(&shown("headers.csp")), "{fixed}");
    assert!(fixed.contains("2 Jan 2026 10:00"), "first seen");
    assert!(fixed.contains("20 Jan 2026 10:00"), "verified fixed");
    assert!(
        !fixed.contains(&shown("cookies.flags")),
        "still open, so not in the fixed table"
    );
    assert!(proof.contains("Still open"));
    assert!(proof.contains("Test Auditor"), "the authorization");

    let digest = caliper_reporter::proof_digest(&project);
    let grouped: Vec<String> = digest
        .as_bytes()
        .chunks(8)
        .map(|chunk| String::from_utf8(chunk.to_vec()).unwrap())
        .collect();
    assert!(proof.contains(&grouped.join(" ")));
    // The digest doesn't depend on when it is printed.
    let later = caliper_reporter::render_proof(&project, Utc::now() + chrono::TimeDelta::days(3));
    assert!(later.contains(&grouped.join(" ")));
}
