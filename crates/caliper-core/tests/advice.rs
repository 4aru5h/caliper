use caliper_core::advice::{Stack, fixes, plain};
use caliper_core::{
    AssessmentProject, Authorization, CrawledPage, Finding, Header, ResourceKind, ScanSnapshot,
    ScanTarget,
};
use chrono::Utc;

fn project(headers: &[(&str, &str)], check: &str, key: Option<&str>) -> AssessmentProject {
    let target = ScanTarget::new(
        "https://example.com/".parse().unwrap(),
        Authorization::now("Test", None).unwrap(),
    )
    .unwrap();
    let header = |(name, value): &(&str, &str)| Header {
        name: (*name).into(),
        value: (*value).into(),
    };
    let scan = ScanSnapshot {
        started_at: Utc::now(),
        finished_at: Utc::now(),
        pages: vec![CrawledPage {
            url: target.base_url().clone(),
            status: 200,
            kind: ResourceKind::Document,
            headers: headers.iter().map(header).collect(),
            body: String::new(),
            title: None,
            forms: vec![],
            subresources: vec![],
        }],
        tls: None,
        cors_probed: true,
        coverage_warnings: vec![],
        software: Vec::new(),
    };
    let mut project = AssessmentProject::empty("Review", "Client");
    project.record_scan(target, scan, vec![Finding::automated(check, key, "Title")]);
    project
}

#[test]
fn recognizes_what_a_site_runs_on() {
    let stacks = |headers: &[(&str, &str)]| {
        let project = project(headers, "check", None);
        let scan = project.websites[0].scan.as_ref().unwrap();
        Stack::detect(scan, |_| true)
    };
    assert_eq!(
        stacks(&[("Server", "nginx/1.24.0 (Ubuntu)")]),
        [Stack::Nginx]
    );
    assert_eq!(stacks(&[("server", "Apache")]), [Stack::Apache]);
    assert_eq!(stacks(&[("server", "Apache-Coyote/1.1")]), []);
    assert_eq!(stacks(&[("server", "cloudflare")]), [Stack::Cloudflare]);
    assert_eq!(
        stacks(&[("cf-ray", "1"), ("x-vercel-id", "2")]),
        [Stack::Cloudflare, Stack::Vercel]
    );
    assert_eq!(stacks(&[("x-nf-request-id", "1")]), [Stack::Netlify]);
    assert_eq!(stacks(&[("server", "secret")]), []);
}

#[test]
fn fixes_fit_the_site_and_the_finding() {
    let fix = |server, check, key| {
        let project = project(&[("server", server)], check, key);
        fixes(&project, &project.findings[0])
    };
    let nginx = fix("nginx", "headers.xcto-missing", None);
    assert_eq!(nginx.len(), 1);
    assert!(
        nginx[0]
            .snippet
            .contains("add_header X-Content-Type-Options \"nosniff\" always;")
    );

    // An untested policy must not be able to break the site.
    let csp = fix("Apache", "headers.csp", Some("missing"));
    assert!(
        csp[0]
            .snippet
            .contains("Content-Security-Policy-Report-Only")
    );
    assert!(
        csp[0]
            .note
            .unwrap()
            .contains("rename the header to `Content-Security-Policy`")
    );
    assert_eq!(nginx[0].note, None);

    let vercel = fix("Vercel", "headers.hsts-missing", Some("weak-max-age"));
    let json: serde_json::Value = serde_json::from_str(&vercel[0].snippet).unwrap();
    assert_eq!(
        json["headers"][0]["headers"][0]["value"],
        "max-age=31536000"
    );

    assert!(fix("Netlify", "headers.server-disclosure", None).is_empty());
    assert!(fix("nginx", "forms.hygiene", Some("missing-csrf-token")).is_empty());
    assert!(fix("secret", "headers.xcto-missing", None).is_empty());
}

#[test]
fn the_auditors_words_are_not_replaced() {
    let mut project = project(&[], "libraries.vulnerable", Some("jquery"));
    let finding = &mut project.findings[0];
    assert!(plain(finding).unwrap().title.contains("outdated code"));
    finding.edited = true;
    assert_eq!(plain(finding), None);
    assert_eq!(plain(project.add_manual_finding("By hand")), None);
}
