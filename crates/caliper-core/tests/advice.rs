use caliper_core::advice::plain;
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
        discovered: Default::default(),
        cloud: Vec::new(),
        authenticated: false,
    };
    let mut project = AssessmentProject::empty("Review", "Client");
    project.record_scan(target, scan, vec![Finding::automated(check, key, "Title")]);
    project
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
