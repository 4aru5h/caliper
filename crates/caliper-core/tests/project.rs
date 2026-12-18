use caliper_core::{
    AssessmentProject, Authorization, Change, CrawledPage, Evidence, Finding, Header, Presence,
    ProjectError, ResourceKind, ScanSnapshot, ScanTarget, Status, Subresource, cvss::Severity,
};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use url::Url;

fn url(text: &str) -> Url {
    text.parse().unwrap()
}

fn target(address: &str) -> ScanTarget {
    let authorization = Authorization {
        confirmed_by: "Test Auditor".into(),
        confirmed_at: Utc::now(),
        reference: None,
    };
    ScanTarget::new(url(address), authorization).unwrap()
}

fn project() -> AssessmentProject {
    let target = target("https://example.com/");
    AssessmentProject::new("Example assessment", "Example Ltd", target)
}

/// Records a scan of `https://example.com/`.
fn record(project: &mut AssessmentProject, scan: ScanSnapshot, reported: Vec<Finding>) {
    project.record_scan(target("https://example.com/"), scan, reported);
}

/// A scan that got these answers, `day` days after some fixed date.
fn scan_of(day: i64, pages: &[(&str, u16)]) -> ScanSnapshot {
    let at = DateTime::UNIX_EPOCH + Duration::days(20_000 + day);
    let page = scan().pages.remove(0);
    ScanSnapshot {
        started_at: at,
        finished_at: at,
        pages: pages
            .iter()
            .map(|(path, status)| CrawledPage {
                url: url("https://example.com/").join(path).unwrap(),
                status: *status,
                ..page.clone()
            })
            .collect(),
        ..scan()
    }
}

/// Makes the first page load this script.
fn loading(mut scan: ScanSnapshot, script: &str) -> ScanSnapshot {
    scan.pages[0].subresources.push(Subresource {
        url: url("https://example.com/").join(script).unwrap(),
        kind: ResourceKind::Script,
        integrity: None,
    });
    scan
}

fn scan() -> ScanSnapshot {
    ScanSnapshot {
        started_at: Utc::now(),
        finished_at: Utc::now(),
        pages: vec![CrawledPage {
            url: url("https://example.com/"),
            status: 200,
            kind: ResourceKind::Document,
            headers: vec![
                Header {
                    name: "Set-Cookie".into(),
                    value: "session=topsecret; Path=/; HttpOnly".into(),
                },
                Header {
                    name: "set-cookie".into(),
                    value: "namelesssecret".into(),
                },
            ],
            body: "private page body".into(),
            title: Some("Example".into()),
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

fn hsts(path: &str) -> Finding {
    Finding {
        evidence: vec![Evidence::automated(
            url("https://example.com/").join(path).unwrap(),
            "header absent",
        )],
        cvss: Some(
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
                .parse()
                .unwrap(),
        ),
        ..Finding::automated("headers.hsts-missing", None, "HSTS is not enabled")
    }
}

#[test]
fn reports_of_the_same_issue_are_merged() {
    let mut project = project();
    record(
        &mut project,
        scan(),
        vec![hsts("/a"), hsts("/b"), hsts("/a")],
    );

    assert_eq!(project.findings.len(), 1);
    assert_eq!(project.findings[0].evidence.len(), 3);
    assert_eq!(project.findings[0].locations().len(), 2);
}

#[test]
fn keys_keep_findings_from_one_check_apart() {
    let library = |key| Finding::automated("libraries.outdated", Some(key), "Outdated library");
    let mut project = project();
    record(
        &mut project,
        scan(),
        vec![library("jquery"), library("lodash")],
    );

    assert_eq!(project.findings.len(), 2);
}

#[test]
fn a_rescan_keeps_the_auditors_work() {
    let mut project = project();
    record(&mut project, scan(), vec![hsts("/old")]);
    let finding = &mut project.findings[0];
    finding.title = "Reworded by the auditor".into();
    finding.cvss = None;
    finding.edited = true;
    finding.status = Status::Confirmed;
    finding.evidence.push(Evidence::manual(
        url("https://example.com/"),
        "seen by hand",
    ));

    record(&mut project, scan(), vec![hsts("/new"), hsts("/new2")]);

    let finding = &project.findings[0];
    assert_eq!(finding.title, "Reworded by the auditor");
    assert_eq!(finding.severity(), Severity::None);
    assert_eq!(finding.status, Status::Confirmed);
    assert_eq!(finding.presence, Presence::Found);
    let mut details: Vec<_> = finding
        .evidence
        .iter()
        .map(|e| e.location.web().unwrap().path())
        .collect();
    details.sort_unstable();
    assert_eq!(details, ["/", "/new", "/new2"]);
}

#[test]
fn a_rescan_updates_unedited_text_but_keeps_the_status() {
    let mut project = project();
    record(&mut project, scan(), vec![hsts("/")]);
    project.findings[0].status = Status::Dismissed;

    let improved = Finding {
        title: "Better wording".into(),
        ..hsts("/")
    };
    record(&mut project, scan(), vec![improved]);

    assert_eq!(project.findings[0].title, "Better wording");
    assert_eq!(project.findings[0].status, Status::Dismissed);
}

#[test]
fn findings_missing_from_a_rescan_are_marked_and_can_return() {
    let mut project = project();
    record(&mut project, scan(), vec![hsts("/")]);
    project.add_manual_finding("Found by hand");

    record(&mut project, scan(), vec![]);
    assert_eq!(project.findings[0].presence, Presence::Gone);
    assert_eq!(project.findings[1].presence, Presence::Found);

    record(&mut project, scan(), vec![hsts("/")]);
    assert_eq!(project.findings[0].presence, Presence::Found);
    assert_eq!(project.findings.len(), 2);
}

#[test]
fn a_scan_that_retrieved_nothing_changes_no_findings() {
    let mut project = project();
    record(&mut project, scan(), vec![hsts("/")]);
    let before = project.findings.clone();

    let mut blocked = scan();
    blocked.pages[0].status = 403;
    record(&mut project, blocked, vec![]);

    assert_eq!(project.findings, before);
    assert!(
        !project.websites[0]
            .scan
            .as_ref()
            .unwrap()
            .retrieved_content()
    );
}

#[test]
fn manual_findings_get_unused_ids() {
    let mut project = project();
    project.add_manual_finding("First");
    project.add_manual_finding("Second");
    project.findings.remove(0);

    assert_eq!(project.add_manual_finding("Third").id, "manual-3");
}

#[test]
fn saving_and_loading_preserves_the_project() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("example.caliper.json");
    let mut original = project();
    record(&mut original, scan(), vec![hsts("/")]);
    original.add_manual_finding("Found by hand");

    original.save(&path).unwrap();
    original.save(&path).unwrap(); // Replacing an existing file works too.
    let loaded = AssessmentProject::load(&path).unwrap();

    assert_eq!(loaded.findings, original.findings);
    assert_eq!(loaded.websites[0].target, original.websites[0].target);
    // A second round trip is exact, as nothing is left to redact.
    assert_eq!(
        AssessmentProject::from_json(&loaded.to_json().unwrap()).unwrap(),
        loaded
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn saved_projects_leave_out_bodies_and_cookie_values() {
    let mut project = project();
    record(&mut project, scan(), vec![]);
    let json = project.to_json().unwrap();

    assert!(!json.contains("topsecret"));
    assert!(!json.contains("namelesssecret"));
    assert!(!json.contains("private page body"));
    assert!(json.contains("session=[redacted]; Path=/; HttpOnly"));
}

#[test]
fn files_from_another_format_version_are_rejected() {
    let json = project()
        .to_json()
        .unwrap()
        .replace("\"schema_version\": 4", "\"schema_version\": 5");

    assert!(matches!(
        AssessmentProject::from_json(&json),
        Err(ProjectError::UnsupportedVersion { found: 5 })
    ));
}

#[test]
fn files_without_report_settings_still_load() {
    let mut json: serde_json::Value = serde_json::from_str(&project().to_json().unwrap()).unwrap();
    json.as_object_mut().unwrap().remove("report").unwrap();

    let loaded = AssessmentProject::from_json(&json.to_string()).unwrap();
    assert_eq!(loaded.report, Default::default());
}

#[test]
fn files_without_coverage_warnings_still_load() {
    let mut project = project();
    record(&mut project, scan(), vec![]);
    let mut json: serde_json::Value = serde_json::from_str(&project.to_json().unwrap()).unwrap();
    let scan = json["websites"][0]["scan"].as_object_mut().unwrap();
    scan.remove("coverage_warnings").unwrap();

    let loaded = AssessmentProject::from_json(&json.to_string()).unwrap();
    assert!(
        loaded.websites[0]
            .scan
            .as_ref()
            .unwrap()
            .coverage_warnings
            .is_empty()
    );
}

#[test]
fn saving_at_the_same_time_never_mixes_or_loses_the_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("example.caliper.json");
    let project = project();
    project.save(&path).unwrap();

    std::thread::scope(|scope| {
        for _ in 0..8 {
            // Windows may refuse to replace a file that is being replaced.
            // That is fine, as long as the file stays whole.
            scope.spawn(|| (0..20).for_each(|_| drop(project.save(&path))));
        }
    });

    assert_eq!(AssessmentProject::load(&path).unwrap(), project);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn a_finding_is_gone_only_if_the_scan_looked_where_it_was() {
    let presence_after = |status| {
        let mut project = project();
        record(
            &mut project,
            scan_of(0, &[("/", 200), ("/a", 200)]),
            vec![hsts("/a")],
        );
        let pages: &[_] = match status {
            Some(status) => &[("/", 200), ("/a", status)],
            None => &[("/", 200)],
        };
        record(&mut project, scan_of(1, pages), vec![]);
        project.findings[0].presence
    };
    for looked in [200, 301, 404, 410] {
        assert_eq!(presence_after(Some(looked)), Presence::Gone, "{looked}");
    }
    for did_not in [Some(403), Some(429), Some(500), None] {
        assert_eq!(presence_after(did_not), Presence::NotChecked, "{did_not:?}");
    }
}

#[test]
fn an_exposed_file_refused_to_every_visitor_is_gone() {
    let exposed = || Finding {
        evidence: hsts("/.env").evidence,
        ..Finding::automated("exposure.files", Some("env"), "Environment file is public")
    };
    let presence_after = |finding: Finding, pages: &[(&str, u16)]| {
        let mut project = project();
        record(
            &mut project,
            scan_of(0, &[("/", 200), ("/.env", 200)]),
            vec![finding],
        );
        record(&mut project, scan_of(1, pages), vec![]);
        project.findings[0].presence
    };
    // Blocked at the edge while the rest of the site answers: fixed.
    for refused in [401, 403] {
        assert_eq!(
            presence_after(exposed(), &[("/", 200), ("/.env", refused)]),
            Presence::Gone,
            "{refused}"
        );
    }
    // A scanner refused everywhere proves nothing (such a scan is set aside
    // entirely, so the finding stays found).
    assert_eq!(
        presence_after(exposed(), &[("/", 403), ("/.env", 403)]),
        Presence::Found
    );
    // Rate limits and errors still prove nothing.
    assert_eq!(
        presence_after(exposed(), &[("/", 200), ("/.env", 429)]),
        Presence::NotChecked
    );
    // Other findings keep the strict rule: a 403 says nothing about headers.
    let header = Finding {
        evidence: hsts("/.env").evidence,
        ..hsts("/.env")
    };
    assert_eq!(
        presence_after(header, &[("/", 200), ("/.env", 403)]),
        Presence::NotChecked
    );
}

#[test]
fn a_replaced_script_counts_as_checked() {
    let presence_after = |second: ScanSnapshot| {
        let mut project = project();
        let first = scan_of(0, &[("/", 200), ("/app.1.js", 200), ("/app.1.js.map", 200)]);
        let reported = vec![hsts("/app.1.js"), hsts("/app.1.js.map")];
        record(&mut project, loading(first, "/app.1.js"), reported);
        record(&mut project, second, vec![]);
        project.findings[0].presence
    };
    let replaced = scan_of(1, &[("/", 200), ("/app.2.js", 200)]);
    assert_eq!(
        presence_after(loading(replaced, "/app.2.js")),
        Presence::Gone
    );
    // The page still loads it, but it wasn't fetched this time.
    let skipped = scan_of(1, &[("/", 200)]);
    assert_eq!(
        presence_after(loading(skipped, "/app.1.js")),
        Presence::NotChecked
    );
}

#[test]
fn a_script_from_a_lapsed_domain_is_judged_by_dns() {
    const SCRIPT: &str = "https://cdn.gone.example/w.js";
    let presence_after = |second: ScanSnapshot, still_gone: bool| {
        let mut project = project();
        let lapsed = Finding {
            evidence: vec![Evidence::automated(url(SCRIPT), "loaded by /")],
            ..Finding::automated("subresources.unregistered-host", None, "Lapsed domain")
        };
        record(
            &mut project,
            loading(scan_of(0, &[("/", 200)]), SCRIPT),
            vec![lapsed.clone()],
        );
        let reported = if still_gone { vec![lapsed] } else { vec![] };
        record(&mut project, second, reported);
        project.findings[0].presence
    };
    let asked = |mut scan: ScanSnapshot| {
        scan.discovered.dns_checked_hosts = vec!["cdn.gone.example".into()];
        scan
    };
    // DNS now finds the domain: fixed, though the page still loads it.
    let registered = asked(loading(scan_of(1, &[("/", 200)]), SCRIPT));
    assert_eq!(presence_after(registered.clone(), false), Presence::Gone);
    // DNS still finds nothing: still there.
    assert_eq!(presence_after(registered, true), Presence::Found);
    // DNS didn't answer: nothing can be said.
    let unasked = loading(scan_of(1, &[("/", 200)]), SCRIPT);
    assert_eq!(presence_after(unasked, false), Presence::NotChecked);
    // The page stopped loading it: fixed, whatever DNS says.
    assert_eq!(
        presence_after(scan_of(1, &[("/", 200)]), false),
        Presence::Gone
    );
}

#[test]
fn a_tls_finding_is_gone_only_if_the_handshake_was_examined() {
    let mut project = project();
    let tls = Finding {
        evidence: hsts("/").evidence,
        ..Finding::automated("tls.posture", Some("expired"), "Expired certificate")
    };
    record(&mut project, scan_of(0, &[("/", 200)]), vec![tls]);
    record(&mut project, scan_of(1, &[("/", 200)]), vec![]);
    assert_eq!(project.findings[0].presence, Presence::NotChecked);
}

#[test]
fn changes_are_measured_from_the_previous_scan() {
    let library = |key| Finding {
        evidence: hsts("/").evidence,
        ..Finding::automated("libraries.vulnerable", Some(key), key)
    };
    let pages = [("/", 200)];
    let mut project = project();
    let changes = |project: &AssessmentProject| -> Vec<_> {
        let change = |finding| project.change(finding);
        project.findings.iter().map(change).collect()
    };

    record(
        &mut project,
        scan_of(0, &pages),
        vec![library("a"), library("b")],
    );
    project.add_manual_finding("By hand");
    assert_eq!(changes(&project), [None, None, None]);

    record(
        &mut project,
        scan_of(1, &pages),
        vec![library("b"), library("c")],
    );
    let (new, same, fixed) = (Change::New, Change::Unchanged, Change::Fixed);
    assert_eq!(
        changes(&project),
        [Some(fixed), Some(same), None, Some(new)]
    );

    // A blocked scan says nothing, so the last useful comparison stays.
    record(&mut project, scan_of(2, &[("/", 403)]), vec![]);
    assert_eq!(
        changes(&project),
        [Some(fixed), Some(same), None, Some(new)]
    );

    record(
        &mut project,
        scan_of(3, &pages),
        vec![library("b"), library("c")],
    );
    assert_eq!(changes(&project), [None, Some(same), None, Some(same)]);

    // One that comes back is new again.
    record(
        &mut project,
        scan_of(4, &pages),
        vec![library("a"), library("b")],
    );
    assert_eq!(
        changes(&project),
        [Some(new), Some(same), None, Some(fixed)]
    );
}

#[test]
fn websites_in_one_project_do_not_affect_each_other() {
    let mut project = project();
    record(&mut project, scan(), vec![hsts("/")]);
    project.findings[0].status = Status::Confirmed;
    let before = project.findings[0].clone();

    let shop = target("https://shop.example.com/");
    let mut shop_finding = hsts("/");
    shop_finding.evidence[0].location = url("https://shop.example.com/").into();
    project.record_scan(shop.clone(), scan(), vec![shop_finding]);
    assert_eq!(project.websites.len(), 2);
    assert_eq!(project.findings.len(), 2);
    assert_ne!(project.findings[0].id, project.findings[1].id);

    project.record_scan(shop, scan(), vec![]);
    assert_eq!(project.websites.len(), 2);
    assert_eq!(project.findings[0], before);
}

/// The project as format 1 saved it, with one finding of each kind.
fn format_1() -> Value {
    let mut project = project();
    record(&mut project, scan_of(0, &[("/", 200)]), vec![hsts("/")]);
    project.findings[0].title = "Edited".into();
    project.findings[0].edited = true;
    project.findings[0].status = Status::Confirmed;
    project.add_manual_finding("By hand");

    let mut json = serde_json::to_value(&project).unwrap();
    json["schema_version"] = json!(1);
    let website = json["websites"][0].take();
    let object = json.as_object_mut().unwrap();
    object.remove("websites");
    object.insert("target".into(), website["target"].clone());
    object.insert("scan".into(), website["scan"].clone());
    let findings = json["findings"].as_array_mut().unwrap();
    findings[0]["id"] = json!("headers.hsts-missing");
    for finding in findings.iter_mut() {
        let finding = finding.as_object_mut().unwrap();
        for key in ["asset", "presence", "since"] {
            finding.remove(key);
        }
        finding.insert("detected".into(), json!(true));
    }
    let mut gone = findings[0].clone();
    gone["id"] = json!("headers.old");
    gone["detected"] = json!(false);
    findings.push(gone);
    json
}

#[test]
fn format_1_projects_open_with_every_edit_and_can_be_rescanned() {
    let mut project = AssessmentProject::from_json(&format_1().to_string()).unwrap();
    let [edited, manual, gone] = &project.findings[..] else {
        panic!("expected three findings");
    };
    assert_eq!(edited.title, "Edited");
    assert_eq!(edited.status, Status::Confirmed);
    assert_eq!((manual.id.as_str(), &manual.asset), ("manual-1", &None));
    assert_eq!(gone.presence, Presence::Gone);
    assert_eq!(project.change(edited), None);

    record(&mut project, scan_of(1, &[("/", 200)]), vec![hsts("/")]);
    assert_eq!(project.findings.len(), 3, "the rescan must recognize them");
    assert_eq!(project.findings[0].title, "Edited");
    assert_eq!(
        project.change(&project.findings[0]),
        Some(Change::Unchanged)
    );
}

#[test]
fn a_format_1_file_is_backed_up_once_before_it_is_replaced() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("example.caliper.json");
    let original = format_1().to_string();
    std::fs::write(&path, &original).unwrap();

    let project = AssessmentProject::load(&path).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    let written = project.save(&path).unwrap();
    project.save(&path).unwrap();

    assert_eq!(std::fs::read_to_string(&path).unwrap(), written);
    let backup = directory.path().join("example.caliper.json.v1.bak");
    assert_eq!(std::fs::read_to_string(backup).unwrap(), original);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
}

#[test]
fn damaged_format_1_files_are_errors_rather_than_crashes() {
    let mut odd_finding = format_1();
    odd_finding["findings"][0] = json!("text");
    let mut no_target = format_1();
    no_target.as_object_mut().unwrap().remove("target");
    let mut bad_scan = format_1();
    bad_scan["scan"] = json!([1]);
    for json in [
        json!([1]),
        json!({"schema_version": 1}),
        odd_finding,
        no_target,
        bad_scan,
    ] {
        assert!(matches!(
            AssessmentProject::from_json(&json.to_string()),
            Err(ProjectError::Json(_))
        ));
    }
}

#[test]
fn attack_chains_are_saved_fresh_and_cisa_tags_survive_edits() {
    use caliper_core::{Evidence, Finding, Status};
    let mut project = project();
    let asset = project.websites[0].target.origin();
    let found = |kind: &str, vector: Option<&str>| {
        let (check, key) = kind.split_once('#').unwrap_or((kind, ""));
        let key = (!key.is_empty()).then_some(key);
        let mut finding = Finding::automated(check, key, kind);
        finding.cvss = vector.map(|vector| vector.parse().unwrap());
        finding.evidence = vec![Evidence::automated(
            url::Url::parse(&format!("{asset}/")).unwrap(),
            "seen",
        )];
        finding
    };
    let high = Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N");
    let mut vulnerable = found("wordpress.vulnerable#core", high);
    vulnerable.description = "WordPress has CVE-2019-8942.".into();
    vulnerable.known_exploited = vec!["CVE-2019-8942".into()];
    let reported = vec![vulnerable, found("wordpress.xmlrpc", high)];
    record(&mut project, scan_of(1, &[("/", 200)]), reported.clone());
    assert_eq!(project.attack_chains.len(), 1);

    // An edit keeps the auditor's words, but the CISA tag follows the data.
    let id = project.attack_chains[0].findings[0].clone();
    let edited = project.findings.iter_mut().find(|f| f.id == id).unwrap();
    edited.edited = true;
    edited.title = "Auditor's title".into();
    let mut untagged = reported.clone();
    untagged[0].known_exploited.clear();
    record(&mut project, scan_of(2, &[("/", 200)]), untagged);
    let kept = project.findings.iter().find(|f| f.id == id).unwrap();
    assert_eq!(kept.title, "Auditor's title");
    assert!(kept.known_exploited.is_empty());

    // Dismissing a part outside `record` still saves the current chains.
    for finding in &mut project.findings {
        if finding.kind() == "wordpress.xmlrpc" {
            finding.status = Status::Dismissed;
        }
    }
    assert_eq!(project.attack_chains.len(), 1, "stale in memory");
    assert!(project.chains().is_empty());
    let saved = AssessmentProject::from_json(&project.to_json().unwrap()).unwrap();
    assert!(saved.attack_chains.is_empty());
    assert!(!project.to_json().unwrap().contains("attack_chains"));
}

#[test]
fn the_first_report_is_remembered_through_rescans_and_fixes() {
    let mut project = project();
    let issue = |at: &str| Finding {
        evidence: vec![Evidence::automated(
            url("https://example.com/").join(at).unwrap(),
            "x",
        )],
        ..Finding::automated("headers.csp", None, "No CSP")
    };
    record(&mut project, scan_of(0, &[("", 200)]), vec![issue("")]);
    let first = project.findings[0]
        .first_seen
        .expect("set when first reported");
    assert_eq!(first, scan_of(0, &[]).finished_at);

    record(&mut project, scan_of(5, &[("", 200)]), vec![issue("")]);
    assert_eq!(project.findings[0].first_seen, Some(first));

    // Fixed: still says when it was first seen, and since when it is gone.
    record(&mut project, scan_of(9, &[("", 200)]), vec![]);
    let fixed = &project.findings[0];
    assert_eq!(fixed.presence, Presence::Gone);
    assert_eq!(fixed.first_seen, Some(first));
    assert_eq!(fixed.since, scan_of(9, &[]).finished_at);

    // Older files have no such field, and still load.
    let mut json: Value = serde_json::from_str(&project.to_json().unwrap()).unwrap();
    json["findings"][0]
        .as_object_mut()
        .unwrap()
        .remove("first_seen");
    let old = AssessmentProject::from_json(&json.to_string()).unwrap();
    assert_eq!(old.findings[0].first_seen, None);
}

#[test]
fn a_scan_without_the_session_never_marks_an_authenticated_finding_fixed() {
    let signed_in = |day| ScanSnapshot {
        authenticated: true,
        ..scan_of(day, &[("/", 200), ("/account", 200)])
    };
    let mut project = project();
    record(&mut project, signed_in(0), vec![hsts("/account")]);

    // Logged out, the account page redirects to the login form.
    record(
        &mut project,
        scan_of(1, &[("/", 200), ("/account", 302)]),
        vec![],
    );
    assert_eq!(project.findings[0].presence, Presence::NotChecked);

    record(&mut project, signed_in(2), vec![]);
    assert_eq!(
        project.findings[0].presence,
        Presence::Gone,
        "a scan with the session again can tell"
    );

    let saved = project.to_json().unwrap();
    assert!(
        saved.contains("\"authenticated\": true"),
        "the fact is kept"
    );
}
