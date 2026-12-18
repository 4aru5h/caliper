//! Domains, networks and rechecks.

use std::net::Ipv4Addr;

use caliper_core::{
    AssessmentProject, AssetScan, Authorization, Change, CrawledPage, Device, DnsAnswer, DnsLookup,
    DomainName, Evidence, Finding, InvalidRange, Location, Month, NetworkRange, NetworkSnapshot,
    Presence, ReconSnapshot, RecordKind, ResourceKind, ScanSnapshot, ScanTarget, Service, Status,
};
use chrono::{DateTime, Duration, Utc};

fn authorization() -> Authorization {
    Authorization::now("Test Auditor", None).unwrap()
}

fn at(day: i64) -> DateTime<Utc> {
    DateTime::UNIX_EPOCH + Duration::days(20_000 + day)
}

fn dns(name: &str) -> Location {
    Location::Dns {
        name: name.into(),
        kind: RecordKind::Txt,
    }
}

fn recon(day: i64, answer: DnsAnswer) -> AssetScan {
    let lookup = |name: &str, answer| DnsLookup {
        name: name.into(),
        kind: RecordKind::Txt,
        answer,
    };
    AssetScan::Domain {
        name: "example.com".parse().unwrap(),
        authorization: authorization(),
        selectors: vec![],
        scan: ReconSnapshot {
            started_at: at(day),
            finished_at: at(day),
            lookups: vec![
                lookup("example.com", DnsAnswer::NoRecords),
                lookup("_dmarc.example.com", answer),
            ],
            dkim_selectors: vec![],
            subdomains: vec![],
            certificates: None,
            inconclusive: vec![],
            coverage_warnings: vec![],
            web: vec![],
        },
    }
}

fn dmarc() -> Finding {
    Finding {
        evidence: vec![Evidence::automated(dns("_dmarc.example.com"), "No record")],
        ..Finding::automated("email.dmarc", Some("missing"), "No DMARC")
    }
}

const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

fn network(day: i64, device: Option<&[(u16, bool)]>) -> AssetScan {
    let service = |&(port, inspected): &(u16, bool)| Service {
        port,
        name: "Test".into(),
        banner: None,
        title: None,
        certificate: None,
        asks_for_login: false,
        inspected,
    };
    let other = Device {
        address: Ipv4Addr::new(192, 168, 1, 2),
        services: vec![],
    };
    let device = device.map(|services| Device {
        address: ROUTER,
        services: services.iter().map(service).collect(),
    });
    AssetScan::Network {
        range: "192.168.1.0/24".parse().unwrap(),
        authorization: authorization(),
        scan: NetworkSnapshot {
            started_at: at(day),
            finished_at: at(day),
            addresses: 254,
            ports: vec![23, 80],
            devices: device.into_iter().chain([other]).collect(),
            coverage_warnings: vec![],
        },
    }
}

fn telnet() -> Finding {
    let port = Location::Port {
        address: ROUTER,
        port: 23,
    };
    Finding {
        evidence: vec![Evidence::automated(port, "Open")],
        ..Finding::automated("network.cleartext-login", Some("telnet"), "Telnet")
    }
}

#[test]
fn each_kind_of_asset_keeps_its_own_findings() {
    let mut project = AssessmentProject::empty("Review", "Client");
    project.record(recon(0, DnsAnswer::NoRecords), vec![dmarc()]);
    project.record(network(0, Some(&[(23, true)])), vec![telnet()]);
    let before = project.findings.clone();
    assert_eq!(before[0].id, "email.dmarc#missing@dns:example.com");
    assert_eq!(before[0].kind(), "email.dmarc#missing");
    assert_eq!(
        before[1].id,
        "network.cleartext-login#telnet@net:192.168.1.0/24"
    );

    // The router no longer has Telnet. That says nothing about the domain.
    project.record(network(1, Some(&[])), vec![]);
    assert_eq!(project.findings[0], before[0]);
    assert_eq!(project.change(&project.findings[1]), Some(Change::Fixed));

    let json = project.to_json().unwrap();
    assert_eq!(AssessmentProject::from_json(&json).unwrap(), project);
    assert!(json.contains("dns:_dmarc.example.com?type=TXT"));
    assert!(json.contains("tcp://192.168.1.1:23"));
}

#[test]
fn a_domain_finding_is_gone_only_if_the_lookup_was_answered() {
    let presence_after = |second: AssetScan| {
        let mut project = AssessmentProject::empty("Review", "Client");
        project.record(recon(0, DnsAnswer::NoRecords), vec![dmarc()]);
        project.record(second, vec![]);
        project.findings[0].presence
    };
    let policy = DnsAnswer::Records(vec!["v=DMARC1; p=reject".into()]);
    assert_eq!(presence_after(recon(1, policy.clone())), Presence::Gone);
    assert_eq!(
        presence_after(recon(1, DnsAnswer::Failed)),
        Presence::NotChecked
    );

    let mut undecided = recon(1, policy);
    if let AssetScan::Domain { scan, .. } = &mut undecided {
        scan.inconclusive.push("email.dmarc".into());
    }
    assert_eq!(presence_after(undecided), Presence::NotChecked);
}

#[test]
fn a_network_finding_is_gone_only_if_the_device_was_examined() {
    let presence_after = |device: Option<&[(u16, bool)]>| {
        let mut project = AssessmentProject::empty("Review", "Client");
        project.record(network(0, Some(&[(23, true)])), vec![telnet()]);
        project.record(network(1, device), vec![]);
        project.findings[0].presence
    };
    assert_eq!(presence_after(Some(&[(80, true)])), Presence::Gone);
    assert_eq!(presence_after(None), Presence::NotChecked, "switched off");
    assert_eq!(
        presence_after(Some(&[(23, false)])),
        Presence::NotChecked,
        "open, but said nothing"
    );
}

fn site(pages: &[(&str, u16)], day: i64) -> AssetScan {
    let target = ScanTarget::new("https://example.com/".parse().unwrap(), authorization()).unwrap();
    let page = |(path, status): &(&str, u16)| CrawledPage {
        url: target.base_url().join(path).unwrap(),
        status: *status,
        kind: ResourceKind::Document,
        headers: vec![],
        body: String::new(),
        title: None,
        forms: vec![],
        subresources: vec![],
    };
    let scan = ScanSnapshot {
        started_at: at(day),
        finished_at: at(day),
        pages: pages.iter().map(page).collect(),
        tls: None,
        cors_probed: false,
        coverage_warnings: vec![],
        software: Vec::new(),
        discovered: Default::default(),
        cloud: Vec::new(),
        authenticated: false,
    };
    AssetScan::Website(target, scan)
}

fn seen_at(check: &str, paths: &[&str]) -> Finding {
    let base: url::Url = "https://example.com/".parse().unwrap();
    let evidence = |path: &&str| Evidence::automated(base.join(path).unwrap(), "Seen");
    Finding {
        evidence: paths.iter().map(evidence).collect(),
        ..Finding::automated(check, None, check)
    }
}

#[test]
fn a_recheck_updates_known_findings_and_nothing_else() {
    let mut project = AssessmentProject::empty("Review", "Client");
    let all = [("/", 200), ("/a", 200), ("/b", 200)];
    let reported = vec![
        seen_at("fixed", &["/a"]),
        seen_at("partly", &["/a", "/b"]),
        seen_at("blocked", &["/b"]),
    ];
    project.record(site(&all, 0), reported);
    project.findings[1].status = Status::Confirmed;
    let full = project.websites[0].clone();

    // `/b` is down, and the checks also report something new.
    let found = vec![seen_at("partly", &["/a"]), seen_at("new", &["/a"])];
    project.record_recheck(site(&[("/a", 200), ("/b", 503)], 1), found);

    let presences: Vec<_> = project.findings.iter().map(|f| f.presence).collect();
    assert_eq!(
        presences,
        [Presence::Gone, Presence::Found, Presence::Found]
    );
    assert_eq!(project.findings[0].since, at(1));
    assert_eq!(project.findings[1].status, Status::Confirmed);
    assert_eq!(project.findings[1].locations().len(), 2);
    assert_eq!(project.websites[0].scan, full.scan);
    assert_eq!(project.websites[0].history, full.history);

    // A recheck that got no answers changes nothing.
    let before = project.findings.clone();
    project.record_recheck(site(&[("/a", 503)], 2), vec![]);
    assert_eq!(project.findings, before);

    // The next full scan still counts it as fixed since the previous one.
    project.record(site(&all, 3), vec![seen_at("partly", &["/a"])]);
    assert_eq!(project.change(&project.findings[0]), Some(Change::Fixed));
}

#[test]
fn a_cors_finding_needs_the_probe_to_be_answered() {
    let mut project = AssessmentProject::empty("Review", "Client");
    let pages = [("/", 200)];
    project.record(
        site(&pages, 0),
        vec![seen_at("cors.misconfiguration", &["/"])],
    );
    project.record(site(&pages, 1), vec![]);
    assert_eq!(project.findings[0].presence, Presence::NotChecked);
}

#[test]
fn monthly_changes_start_from_the_last_scan_before_the_month() {
    let month: Month = "2024-11".parse().unwrap();
    let day = |date: &str| {
        let date = format!("{date}T12:00:00Z")
            .parse::<DateTime<Utc>>()
            .unwrap();
        (date - at(0)).num_days()
    };
    let mut project = AssessmentProject::empty("Review", "Client");
    let pages = [("/", 200)];
    let found = |names: &[&str]| names.iter().map(|name| seen_at(name, &["/"])).collect();
    project.record(site(&pages, day("2024-09-02")), found(&["ancient", "a"]));
    project.record(site(&pages, day("2024-10-02")), found(&["a", "b"]));
    project.record(site(&pages, day("2024-11-03")), found(&["a", "c"]));
    project.record(site(&pages, day("2024-11-20")), found(&["a", "c"]));

    let change = |name: &str| {
        let finding = project.findings.iter().find(|f| f.title == name).unwrap();
        project.monthly_change(finding, month)
    };
    assert_eq!(change("ancient"), None, "fixed before this month");
    assert_eq!(change("a"), Some(Change::Unchanged));
    assert_eq!(change("b"), Some(Change::Fixed));
    assert_eq!(change("c"), Some(Change::New), "new earlier this month");

    let mut first = AssessmentProject::empty("Review", "Client");
    first.record(site(&pages, day("2024-11-03")), found(&["a"]));
    assert_eq!(
        first.monthly_change(&first.findings[0], month),
        Some(Change::Unchanged),
        "the first scan ever finds nothing new"
    );
}

#[test]
fn months_have_one_spelling() {
    assert_eq!(
        "2026-12".parse::<Month>().unwrap().describe(),
        "December 2026"
    );
    for bad in ["2026-13", "2026-1", "26-01", "2026-12-01", "", "+2026-12"] {
        assert!(bad.parse::<Month>().is_err(), "{bad}");
    }
}

#[test]
fn domains_are_normalized() {
    let parsed = |text: &str| text.parse::<DomainName>().map(String::from);
    for same in [
        "example.com",
        " Example.COM. ",
        "www.example.com",
        "https://www.example.com/contact?x=1",
    ] {
        assert_eq!(parsed(same).unwrap(), "example.com", "{same}");
    }
    assert_eq!(parsed("münchen.de").unwrap(), "xn--mnchen-3ya.de");
    for bad in [
        "",
        "localhost",
        "192.168.1.1",
        "[::1]",
        "a b.com",
        "exa$mple.com",
        "a..com",
    ] {
        assert!(parsed(bad).is_err(), "{bad}");
    }
    let domain: DomainName = "example.com".parse().unwrap();
    assert!(domain.contains("example.com") && domain.contains("a.b.example.com"));
    assert!(!domain.contains("badexample.com") && !domain.contains("example.com.evil.net"));
}

#[test]
fn only_private_ranges_and_single_public_addresses_are_accepted() {
    let parse = |text: &str| text.parse::<NetworkRange>();
    let range = parse("192.168.1.77/24").unwrap();
    assert_eq!(range.to_string(), "192.168.1.0/24");
    assert_eq!(range.addresses().count(), 254);
    assert!(range.contains(Ipv4Addr::new(192, 168, 1, 255)));
    assert!(!range.contains(Ipv4Addr::new(192, 168, 2, 0)));
    assert_eq!(parse("10.0.0.0/22").unwrap().addresses().count(), 1022);
    assert_eq!(parse("10.0.0.4/31").unwrap().addresses().count(), 2);
    let public = parse("8.8.8.8").unwrap();
    assert!(public.is_public() && !range.is_public());
    assert_eq!(public.addresses().count(), 1);

    assert_eq!(parse("10.0.0.0/21"), Err(InvalidRange::TooLarge));
    assert_eq!(parse("10.0.0.0/0"), Err(InvalidRange::TooLarge));
    assert_eq!(parse("8.8.8.0/24"), Err(InvalidRange::PublicRange));
    assert_eq!(parse("8.8.8.8/31"), Err(InvalidRange::PublicRange));
    for reserved in ["169.254.169.254", "0.0.0.0", "255.255.255.255", "224.0.0.1"] {
        assert!(
            matches!(parse(reserved), Err(InvalidRange::Reserved(_))),
            "{reserved}"
        );
    }
    for bad in [
        "",
        "192.168.1",
        "192.168.1.0/33",
        "::1",
        "example.com",
        "10.0.0.0/-1",
    ] {
        assert!(matches!(parse(bad), Err(InvalidRange::Syntax(_))), "{bad}");
    }
}

#[test]
fn every_location_survives_saving() {
    for text in [
        "https://example.com/a?b=c",
        "dns:_dmarc.example.com?type=TXT",
        "dns:shop.example.com?type=CNAME",
        "dns:examp1e.com?type=A",
        "tcp://10.0.0.1:445",
    ] {
        assert_eq!(text.parse::<Location>().unwrap().to_string(), text);
    }
    for bad in [
        "dns:x",
        "dns:x?type=AAAA",
        "tcp://x:1",
        "tcp://10.0.0.1:99999",
        "x",
    ] {
        assert!(bad.parse::<Location>().is_err(), "{bad}");
    }
}

#[test]
fn format_2_projects_open_and_are_backed_up() {
    let mut project = AssessmentProject::empty("Review", "Client");
    project.record(site(&[("/", 200)], 0), vec![seen_at("check", &["/"])]);
    let mut json = serde_json::to_value(&project).unwrap();
    let object = json.as_object_mut().unwrap();
    for added in ["domains", "networks", "months"] {
        object.remove(added).unwrap();
    }
    object["schema_version"] = 2.into();
    let scan = object["websites"][0]["scan"].as_object_mut().unwrap();
    scan.remove("cors_probed").unwrap();

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("example.caliper.json");
    std::fs::write(&path, json.to_string()).unwrap();
    let opened = AssessmentProject::load(&path).unwrap();
    assert_eq!(opened, project);
    opened.save(&path).unwrap();
    let backup = directory.path().join("example.caliper.json.v2.bak");
    assert_eq!(std::fs::read_to_string(backup).unwrap(), json.to_string());
    assert_eq!(AssessmentProject::load(&path).unwrap(), project);
}
