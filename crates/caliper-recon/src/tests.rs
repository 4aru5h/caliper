use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use caliper_core::cvss::Severity;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;

/// Answers from a list, and remembers every question.
#[derive(Default)]
struct FakeDns {
    answers: HashMap<(String, RecordKind), DnsAnswer>,
    asked: Mutex<Vec<String>>,
}

impl FakeDns {
    /// A well-protected domain, to which tests make changes.
    fn good() -> Self {
        let mut dns = Self::default();
        dns.set(
            "example.com",
            RecordKind::Txt,
            &["v=spf1 include:_spf.mail.test -all", "other"],
        );
        dns.set(
            "_spf.mail.test",
            RecordKind::Txt,
            &["v=spf1 ip4:192.0.2.0/24 ~all"],
        );
        dns.set(
            "_dmarc.example.com",
            RecordKind::Txt,
            &["v=DMARC1; p=reject; rua=mailto:a@example.com"],
        );
        dns.set("example.com", RecordKind::Ns, &["ns1.dns.test."]);
        dns.set("example.com", RecordKind::Mx, &["10 mail.example.com."]);
        dns.set(
            "example.com",
            RecordKind::Caa,
            &["0 issue \"letsencrypt.org\""],
        );
        dns.set("example.com", RecordKind::Ds, &["1 13 2 ABCD"]);
        dns.set(
            "google._domainkey.example.com",
            RecordKind::Txt,
            &[&format!("v=DKIM1; k=rsa; p={}", "A".repeat(392))],
        );
        dns.set(
            "_mta-sts.example.com",
            RecordKind::Txt,
            &["v=STSv1; id=20261212"],
        );
        dns.set(
            "_smtp._tls.example.com",
            RecordKind::Txt,
            &["v=TLSRPTv1; rua=mailto:tls@example.com"],
        );
        dns
    }

    fn set(&mut self, name: &str, kind: RecordKind, records: &[&str]) {
        let records = records.iter().map(|record| (*record).to_owned()).collect();
        self.answer(name, kind, DnsAnswer::Records(records));
    }

    fn answer(&mut self, name: &str, kind: RecordKind, answer: DnsAnswer) {
        self.answers.insert((name.to_owned(), kind), answer);
    }
}

impl Resolve for FakeDns {
    async fn lookup(&self, name: &str, kind: RecordKind) -> DnsAnswer {
        self.asked.lock().unwrap().push(format!("{kind} {name}"));
        let answer = self.answers.get(&(name.to_owned(), kind));
        answer.cloned().unwrap_or(DnsAnswer::NoRecords)
    }
}

fn domain() -> DomainName {
    "example.com".parse().unwrap()
}

async fn check(dns: &FakeDns) -> (ReconSnapshot, Vec<Finding>) {
    recon(&domain(), &[], dns, None).await.unwrap()
}

async fn ids(dns: &FakeDns) -> Vec<String> {
    let (scan, findings) = check(dns).await;
    for finding in &findings {
        assert!(!finding.evidence.is_empty());
        assert!(
            finding.remediation.is_empty(),
            "diagnosis only: {}",
            finding.id
        );
        // The project can only tell that it is fixed if this was looked up.
        for evidence in &finding.evidence {
            let Location::Dns { name, kind } = &evidence.location else {
                panic!("not a DNS record");
            };
            assert!(
                scan.lookups
                    .iter()
                    .any(|l| l.name == *name && l.kind == *kind)
            );
        }
        let plain = caliper_core::advice::plain(finding);
        assert!(plain.is_some(), "{} has no plain text", finding.id);
        let scored = finding.severity() != Severity::None;
        let email_risk = finding.id.starts_with("email.") && !finding.id.starts_with("email.bimi");
        assert_eq!(scored, email_risk, "{}", finding.id);
    }
    findings.into_iter().map(|finding| finding.id).collect()
}

#[tokio::test]
async fn a_protected_domain_has_no_findings() {
    let (scan, findings) = check(&FakeDns::good()).await;
    assert_eq!(findings, []);
    assert_eq!(scan.dkim_selectors, ["google"]);
    assert_eq!(scan.inconclusive, [""; 0]);
    assert_eq!(scan.coverage_warnings, [""; 0]);
}

#[tokio::test]
async fn an_unprotected_domain_is_reported() {
    let mut dns = FakeDns::default();
    dns.set("example.com", RecordKind::Ns, &["ns1.dns.test."]);
    assert_eq!(
        ids(&dns).await,
        [
            "email.spf#missing",
            "email.dmarc#missing",
            "dns.caa",
            "dns.dnssec"
        ]
    );
    // Not finding a DKIM key must not be reported as DKIM being off.
    let (scan, _) = check(&dns).await;
    assert!(scan.coverage_warnings[0].contains("doesn't show that email is unsigned"));
}

#[tokio::test]
async fn weak_spf_records_are_reported() {
    let problem = async |record: &str| {
        let mut dns = FakeDns::good();
        dns.set("example.com", RecordKind::Txt, &[record]);
        dns.set("strict.test", RecordKind::Txt, &["v=spf1 -all"]);
        dns.set("open.test", RecordKind::Txt, &["v=spf1 +all"]);
        ids(&dns).await.join(" ")
    };
    for fine in [
        "v=spf1 -all",
        "V=SPF1 a mx ~ALL",
        "v=spf1 redirect=strict.test",
        "v=spf1 a/24 mx:mail.test/24 exists:%{i}.test ~all",
        "v=spf1 include:open.test -all",
    ] {
        assert_eq!(problem(fine).await, "", "{fine}");
    }
    for open in ["v=spf1 +all", "v=spf1 all", "v=spf1 redirect=open.test"] {
        assert_eq!(problem(open).await, "email.spf#allows-everyone", "{open}");
    }
    for neutral in ["v=spf1 a ?all", "v=spf1 a"] {
        assert_eq!(problem(neutral).await, "email.spf#neutral", "{neutral}");
    }
    // RFC 7208 makes a redirect to a name without SPF a permanent error.
    assert_eq!(
        problem("v=spf1 redirect=nothing.test").await,
        "email.spf#neutral email.spf#broken-include"
    );
    assert_eq!(problem("v=spf10 -all").await, "email.spf#missing");
    let ten = "a mx ".repeat(5);
    assert_eq!(problem(&format!("v=spf1 {ten} -all")).await, "");
    assert_eq!(
        problem(&format!("v=spf1 {ten} a -all")).await,
        "email.spf#too-many-lookups"
    );
}

#[tokio::test]
async fn spf_lists_that_include_each_other_do_not_loop() {
    let mut dns = FakeDns::good();
    dns.set(
        "example.com",
        RecordKind::Txt,
        &["v=spf1 include:a.test -all"],
    );
    dns.set("a.test", RecordKind::Txt, &["v=spf1 include:b.test -all"]);
    dns.set(
        "b.test",
        RecordKind::Txt,
        &["v=spf1 include:a.test redirect=b.test"],
    );
    assert_eq!(ids(&dns).await, ["email.spf#too-many-lookups"]);
}

#[tokio::test]
async fn several_records_are_an_error() {
    let mut dns = FakeDns::good();
    dns.set(
        "example.com",
        RecordKind::Txt,
        &["v=spf1 -all", "v=spf1 mx -all"],
    );
    dns.set(
        "_dmarc.example.com",
        RecordKind::Txt,
        &["v=DMARC1; p=reject", "v=DMARC1; p=none"],
    );
    assert_eq!(
        ids(&dns).await,
        ["email.spf#multiple", "email.dmarc#multiple"]
    );
}

#[tokio::test]
async fn dmarc_policies_are_judged() {
    let problem = async |record: &str| {
        let mut dns = FakeDns::good();
        dns.set("_dmarc.example.com", RecordKind::Txt, &[record]);
        ids(&dns).await.join(" ")
    };
    for fine in [
        "v=DMARC1;p=quarantine",
        "v = DMARC1 ; P = Reject ; sp=quarantine",
    ] {
        assert_eq!(problem(fine).await, "", "{fine}");
    }
    for weak in [
        "v=DMARC1; p=none",
        "v=DMARC1; rua=mailto:a@b.c",
        "v=DMARC1; p=banana",
    ] {
        assert_eq!(problem(weak).await, "email.dmarc#monitor-only", "{weak}");
    }
    assert_eq!(
        problem("v=DMARC1; p=reject; sp=none").await,
        "email.dmarc#subdomains-unprotected"
    );
    assert_eq!(problem("spf2.0/pra").await, "email.dmarc#missing");
}

#[tokio::test]
async fn subdomains_inherit_dmarc_and_caa() {
    let shop: DomainName = "shop.example.com".parse().unwrap();
    let mut dns = FakeDns::good();
    dns.set("shop.example.com", RecordKind::Txt, &["v=spf1 -all"]);
    let found = async |dns: &FakeDns| {
        let (_, findings) = recon(&shop, &[], dns, None).await.unwrap();
        let ids: Vec<_> = findings.into_iter().map(|finding| finding.id).collect();
        ids.join(" ")
    };
    // It has no name servers of its own, so DNSSEC isn't its concern.
    assert_eq!(found(&dns).await, "");
    dns.set(
        "_dmarc.example.com",
        RecordKind::Txt,
        &["v=DMARC1; p=reject; sp=none"],
    );
    assert_eq!(found(&dns).await, "email.dmarc#monitor-only");
}

#[tokio::test]
async fn weak_dkim_keys_are_reported_under_any_selector() {
    let mut dns = FakeDns::good();
    let name = "custom._domainkey.example.com";
    dns.set(
        name,
        RecordKind::Txt,
        &[&format!("k=rsa; p={}", "A".repeat(124))],
    );
    // Short keys are normal for this kind, and an empty one was withdrawn.
    dns.set(
        "s1._domainkey.example.com",
        RecordKind::Txt,
        &["k=ed25519; p=AAAA"],
    );
    dns.set(
        "s2._domainkey.example.com",
        RecordKind::Txt,
        &["v=DKIM1; p="],
    );

    assert_eq!(check(&dns).await.1, []);
    let selector = parse_selector(" Custom ").unwrap();
    let (scan, findings) = recon(&domain(), &[selector], &dns, None).await.unwrap();
    assert_eq!(findings[0].id, "email.dkim#weak-key");
    assert_eq!(scan.dkim_selectors, ["custom", "google", "s1"]);
    for bad in ["", "a b", "a..b", "a/b"] {
        assert!(parse_selector(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn unanswered_questions_lead_to_no_conclusions() {
    let failing = async |name: &str, kind| {
        let mut dns = FakeDns::default();
        dns.set("example.com", RecordKind::Ns, &["ns1.dns.test."]);
        dns.set(
            "example.com",
            RecordKind::Txt,
            &["v=spf1 include:a.test -all"],
        );
        dns.set("a.test", RecordKind::Txt, &["v=spf1 -all"]);
        dns.answer(name, kind, DnsAnswer::Failed);
        let (scan, findings) = check(&dns).await;
        assert!(scan.coverage_warnings[0].contains("didn't answer 1 question,"));
        let ids: Vec<_> = findings.into_iter().map(|finding| finding.id).collect();
        (scan.inconclusive.join(" "), ids.join(" "))
    };
    let (unsure, found) = failing("_dmarc.example.com", RecordKind::Txt).await;
    assert_eq!(
        (unsure.as_str(), found.as_str()),
        ("email.dmarc", "dns.caa dns.dnssec")
    );
    assert_eq!(failing("a.test", RecordKind::Txt).await.0, "email.spf");
    assert_eq!(failing("example.com", RecordKind::Caa).await.0, "dns.caa");
    assert_eq!(failing("example.com", RecordKind::Ds).await.0, "dns.dnssec");
}

#[tokio::test]
async fn missing_domains_and_dead_connections_are_errors() {
    let with = |answer: DnsAnswer| {
        let mut dns = FakeDns::default();
        for kind in [RecordKind::Txt, RecordKind::Ns, RecordKind::Mx] {
            dns.answer("example.com", kind, answer.clone());
        }
        dns
    };
    let dns = with(DnsAnswer::NoSuchName);
    let error = recon(&domain(), &[], &dns, None).await.unwrap_err();
    assert!(matches!(error, ReconError::NoSuchDomain(_)));
    let dns = with(DnsAnswer::Failed);
    let error = recon(&domain(), &[], &dns, None).await.unwrap_err();
    assert!(matches!(error, ReconError::NoAnswers));
    assert_eq!(dns.asked.lock().unwrap().len(), 3, "must not keep waiting");
}

/// A proxy that answers every request itself and records its first line. It
/// sees all the HTTP traffic of a [`CertificateLog::through`] client.
async fn recording_proxy(response: String) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0; 4096];
            let length = stream.read(&mut buffer).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buffer[..length]);
            let line = request.lines().next().unwrap_or_default().to_owned();
            seen.lock().unwrap().push(line);
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    (address, requests)
}

fn http(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn nothing_is_ever_sent_to_the_domain() {
    let entries = r#"[
        {"name_value": "example.com\nwww.example.com"},
        {"name_value": "*.Shop.example.com\nadmin@example.com\nexample.com.evil.test"},
        {"name_value": "a.dev.example.com\n<b>.example.com"}
    ]"#;
    let (proxy, requests) = recording_proxy(http("200 OK", entries)).await;
    let log = CertificateLog::through(&proxy, "http://certificates.test/");
    let dns = FakeDns::good();
    let (scan, _) = recon(&domain(), &[], &dns, Some(&log)).await.unwrap();

    assert_eq!(
        scan.subdomains,
        ["a.dev.example.com", "shop.example.com", "www.example.com"]
    );
    // This is all of the HTTP traffic.
    assert_eq!(
        *requests.lock().unwrap(),
        ["GET http://certificates.test/?q=%25.example.com&exclude=expired&output=json HTTP/1.1"]
    );
    // No address was looked up either, so nothing could have connected. The
    // subdomains' aliases were asked of DNS, to find ones left pointing at a
    // service, but nothing else about them.
    let asked = dns.asked.lock().unwrap();
    assert!(asked.iter().all(|question| !question.starts_with("A ")));
    for subdomain in &scan.subdomains {
        assert!(
            !asked
                .iter()
                .any(|question| question.ends_with(subdomain.as_str())
                    && question != &format!("CNAME {subdomain}"))
        );
    }
}

#[tokio::test]
async fn a_redirect_to_the_domain_is_not_followed() {
    let redirect = "HTTP/1.1 302 Found\r\nLocation: http://example.com/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (proxy, requests) = recording_proxy(redirect.to_owned()).await;
    let log = CertificateLog::through(&proxy, "http://certificates.test/");
    let (scan, _) = recon(&domain(), &[], &FakeDns::good(), Some(&log))
        .await
        .unwrap();
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert_eq!(scan.coverage_warnings.len(), 1);
}

#[tokio::test]
async fn a_failed_certificate_lookup_is_announced() {
    for (status, body) in [("502 Bad Gateway", ""), ("200 OK", "<html>busy</html>")] {
        let (proxy, _) = recording_proxy(http(status, body)).await;
        let log = CertificateLog::through(&proxy, "http://certificates.test/");
        let (scan, findings) = recon(&domain(), &[], &FakeDns::good(), Some(&log))
            .await
            .unwrap();
        assert!(scan.coverage_warnings[0].contains("Subdomains are missing"));
        assert_eq!(findings, []);
    }
}

#[tokio::test]
async fn the_certificate_service_is_not_asked_about_itself() {
    let (proxy, requests) = recording_proxy(http("200 OK", "[]")).await;
    let log = CertificateLog::through(&proxy, "http://search.certificates.test/");
    let own: DomainName = "certificates.test".parse().unwrap();
    let mut dns = FakeDns::default();
    dns.set("certificates.test", RecordKind::Ns, &["ns."]);
    let (scan, _) = recon(&own, &[], &dns, Some(&log)).await.unwrap();
    assert_eq!(requests.lock().unwrap().len(), 0);
    assert!(
        scan.coverage_warnings
            .iter()
            .any(|w| w.contains("part of certificates.test"))
    );
}

#[tokio::test]
async fn a_subdomain_may_include_its_parents_spf() {
    let mail: DomainName = "mail.example.com".parse().unwrap();
    let check = async |record: &str| {
        let mut dns = FakeDns::good();
        dns.set("mail.example.com", RecordKind::Txt, &[record]);
        let (scan, findings) = recon(&mail, &[], &dns, None).await.unwrap();
        let ids: Vec<_> = findings.into_iter().map(|finding| finding.id).collect();
        (scan.inconclusive, ids.join(" "))
    };
    // The parent's CAA record is asked for before the SPF lists are followed.
    let (unsure, found) = check("v=spf1 include:example.com +all").await;
    assert_eq!(
        (unsure.len(), found.as_str()),
        (0, "email.spf#allows-everyone")
    );
    let (unsure, found) = check("v=spf1 redirect=example.com").await;
    assert_eq!((unsure.len(), found.as_str()), (0, ""));
}

#[tokio::test]
async fn empty_spf_references_do_not_hide_other_problems() {
    let problem = async |record: &str| {
        let mut dns = FakeDns::good();
        dns.set("example.com", RecordKind::Txt, &[record]);
        let (scan, findings) = check(&dns).await;
        assert_eq!(scan.inconclusive, [""; 0], "{record}");
        let ids: Vec<_> = findings.into_iter().map(|finding| finding.id).collect();
        ids.join(" ")
    };
    assert_eq!(
        problem("v=spf1 include: +all").await,
        "email.spf#allows-everyone"
    );
    assert_eq!(problem("v=spf1 a redirect=").await, "email.spf#neutral");
    assert_eq!(problem("v=spf1 redirect= -all").await, "");
}

#[tokio::test]
async fn a_policy_for_none_of_the_email_does_not_count() {
    let problem = async |record: &str| {
        let mut dns = FakeDns::good();
        dns.set("_dmarc.example.com", RecordKind::Txt, &[record]);
        ids(&dns).await.join(" ")
    };
    assert_eq!(
        problem("v=DMARC1; p=reject; pct=0").await,
        "email.dmarc#monitor-only"
    );
    assert_eq!(problem("v=DMARC1; p=reject; pct=50").await, "");
    assert_eq!(
        problem("v=DMARC1; p=reject; sp=quarantine; pct = 0 ").await,
        "email.dmarc#monitor-only"
    );
}

#[tokio::test]
async fn mta_sts_and_tlsrpt_are_flagged_only_when_mx_is_present() {
    let mut dns = FakeDns::good();
    dns.answer(
        "_mta-sts.example.com",
        RecordKind::Txt,
        DnsAnswer::NoRecords,
    );
    dns.answer(
        "_smtp._tls.example.com",
        RecordKind::Txt,
        DnsAnswer::NoRecords,
    );
    let found = ids(&dns).await;
    assert_eq!(found, ["dns.mta-sts#missing", "dns.tlsrpt#missing"]);

    // Without MX records, MTA-STS and TLS-RPT are not flagged.
    dns.answer("example.com", RecordKind::Mx, DnsAnswer::NoRecords);
    assert_eq!(ids(&dns).await, [""; 0]);
}

/// A proxy that answers by the first entry whose text is in the request's
/// first line, or with 404, and records every first line.
async fn routing_proxy(routes: Vec<(&'static str, String)>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0; 4096];
            let length = stream.read(&mut buffer).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buffer[..length]);
            let line = request.lines().next().unwrap_or_default().to_owned();
            let response = routes
                .iter()
                .find(|(part, _)| line.contains(part))
                .map_or_else(
                    || http("404 Not Found", ""),
                    |(_, response)| response.clone(),
                );
            seen.lock().unwrap().push(line);
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    (address, requests)
}

#[tokio::test]
async fn a_second_list_of_certificates_is_used_when_the_first_fails() {
    let spotted = r#"[{"dns_names":["example.com","www.example.com","*.cdn.example.com"]}]"#;
    let (proxy, requests) = routing_proxy(vec![
        ("certificates.test", http("502 Bad Gateway", "")),
        ("spotter.test", http("200 OK", spotted)),
    ])
    .await;
    let log = CertificateLog::with_backup(
        &proxy,
        "http://certificates.test/",
        "http://spotter.test/v1/issuances",
    );
    let (scan, _) = recon(&domain(), &[], &FakeDns::good(), Some(&log))
        .await
        .unwrap();
    assert_eq!(scan.subdomains, ["cdn.example.com", "www.example.com"]);
    assert!(
        scan.coverage_warnings
            .iter()
            .any(|w| w.contains("second list"))
    );
    let asked = requests.lock().unwrap();
    assert_eq!(asked.len(), 2);
    assert!(asked[1].contains("domain=example.com&include_subdomains=true"));
}

fn reach<'a>(subdomains: &'a [String]) -> Reach<'a> {
    Reach {
        known_subdomains: Some(subdomains),
        ..Reach::default()
    }
}

#[tokio::test]
async fn aliases_to_services_that_dropped_them_are_takeovers() {
    let mut dns = FakeDns::good();
    dns.set(
        "old.example.com",
        RecordKind::Cname,
        &["old-shop.azurewebsites.net."],
    );
    dns.answer(
        "old-shop.azurewebsites.net",
        RecordKind::A,
        DnsAnswer::NoSuchName,
    );
    dns.set(
        "live.example.com",
        RecordKind::Cname,
        &["live-shop.azurewebsites.net."],
    );
    dns.set("live-shop.azurewebsites.net", RecordKind::A, &["20.1.2.3"]);
    dns.set(
        "blog.example.com",
        RecordKind::Cname,
        &["example.github.io."],
    );
    let subdomains: Vec<String> = ["old.example.com", "live.example.com", "blog.example.com"]
        .map(str::to_owned)
        .to_vec();

    // DNS alone proves the Azure one. GitHub Pages needs a visit.
    let (scan, findings) = recon_with(&domain(), &[], &dns, reach(&subdomains))
        .await
        .unwrap();
    let takeovers: Vec<_> = findings
        .iter()
        .filter(|f| f.kind().starts_with("dns.takeover"))
        .map(|f| f.id.as_str())
        .collect();
    assert_eq!(takeovers, ["dns.takeover#old.example.com"]);
    assert!(
        scan.coverage_warnings
            .iter()
            .any(|w| w.contains("1 subdomain points"))
    );
    assert!(scan.web.is_empty(), "nothing was visited");

    // With permission, the subdomain is visited once and shows GitHub's page.
    let (proxy, requests) = routing_proxy(vec![(
        "blog.example.com",
        http(
            "404 Not Found",
            "<h1>There isn't a GitHub Pages site here.</h1>",
        ),
    )])
    .await;
    let web = WebClient::through(&proxy);
    let allowed = Reach {
        web: Some(&web),
        check_takeovers: true,
        ..reach(&subdomains)
    };
    let (scan, findings) = recon_with(&domain(), &[], &dns, allowed).await.unwrap();
    let blog = findings
        .iter()
        .find(|f| f.kind() == "dns.takeover#blog.example.com")
        .unwrap();
    assert_eq!(blog.severity(), Severity::High);
    assert_eq!(blog.evidence.len(), 2);
    let asked = requests.lock().unwrap().clone();
    assert!(
        asked
            .iter()
            .any(|line| line == "GET http://blog.example.com/ HTTP/1.1")
    );
    assert!(
        asked
            .iter()
            .all(|line| line.contains("blog.example.com") || line.contains("mta-sts")),
        "only the aliased subdomain and the policy: {asked:?}"
    );
    assert!(
        scan.web
            .iter()
            .all(|answer| answer.text.is_none() || answer.url.path() != "/")
    );
}

#[tokio::test]
async fn the_mta_sts_policy_is_read_and_judged() {
    let policy = |text: &str| http("200 OK", text);
    let cases = [
        (
            policy("version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800\n"),
            None,
        ),
        (
            policy("version: STSv1\nmode: testing\nmx: *.example.com\nmax_age: 86400\n"),
            Some("dns.mta-sts-policy#testing"),
        ),
        (
            policy("version: STSv1\nmode: enforce\nmx: *.mailhost.test\nmax_age: 86400\n"),
            Some("dns.mta-sts-policy#mx-mismatch"),
        ),
        (
            policy("mode: enforce\n"),
            Some("dns.mta-sts-policy#invalid"),
        ),
        (
            http("404 Not Found", ""),
            Some("dns.mta-sts-policy#unreachable"),
        ),
    ];
    for (response, expected) in cases {
        let (proxy, requests) = routing_proxy(vec![("mta-sts.example.com", response)]).await;
        let web = WebClient::through(&proxy);
        let allowed = Reach {
            web: Some(&web),
            ..Reach::default()
        };
        let (scan, findings) = recon_with(&domain(), &[], &FakeDns::good(), allowed)
            .await
            .unwrap();
        let found: Vec<&str> = findings
            .iter()
            .map(Finding::kind)
            .filter(|kind| kind.starts_with("dns.mta-sts-policy"))
            .collect();
        assert_eq!(found, expected.into_iter().collect::<Vec<_>>());
        assert_eq!(
            *requests.lock().unwrap(),
            ["GET http://mta-sts.example.com/.well-known/mta-sts.txt HTTP/1.1"]
        );
        assert!(scan.inconclusive.is_empty(), "{:?}", scan.inconclusive);
    }
    // Without the policy record, the file isn't asked for.
    let mut dns = FakeDns::good();
    dns.answer(
        "_mta-sts.example.com",
        RecordKind::Txt,
        DnsAnswer::NoRecords,
    );
    let (proxy, requests) = routing_proxy(vec![]).await;
    let web = WebClient::through(&proxy);
    let allowed = Reach {
        web: Some(&web),
        ..Reach::default()
    };
    recon_with(&domain(), &[], &dns, allowed).await.unwrap();
    assert!(requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn bimi_and_broken_spf_includes_are_judged() {
    let mut dns = FakeDns::good();
    dns.set(
        "default._bimi.example.com",
        RecordKind::Txt,
        &["v=BIMI1; l=https://example.com/logo.svg; a="],
    );
    assert!(
        ids(&dns).await.is_empty(),
        "a BIMI logo with p=reject is fine"
    );
    dns.set(
        "_dmarc.example.com",
        RecordKind::Txt,
        &["v=DMARC1; p=quarantine; pct=50"],
    );
    assert!(
        ids(&dns)
            .await
            .contains(&"email.bimi#unenforced".to_owned())
    );
    dns.set(
        "default._bimi.example.com",
        RecordKind::Txt,
        &["v=BIMI1; l=http://example.com/logo.png"],
    );
    assert!(ids(&dns).await.contains(&"email.bimi#invalid".to_owned()));

    let mut dns = FakeDns::good();
    dns.set(
        "example.com",
        RecordKind::Txt,
        &["v=spf1 include:_spf.mail.test include:gone.mail.test -all"],
    );
    dns.set(
        "gone.mail.test",
        RecordKind::Txt,
        &["google-site-verification=x"],
    );
    let found = ids(&dns).await;
    assert_eq!(found, ["email.spf#broken-include"]);
    let (_, findings) = check(&dns).await;
    let locations: Vec<String> = findings[0]
        .evidence
        .iter()
        .map(|e| e.location.to_string())
        .collect();
    assert!(locations.contains(&"dns:gone.mail.test?type=TXT".to_owned()));
}

#[tokio::test]
async fn lookalikes_are_asked_only_when_allowed_and_only_of_dns() {
    let mut dns = FakeDns::good();
    dns.set("examp1e.com", RecordKind::A, &["203.0.113.7"]);
    dns.set("examp1e.com", RecordKind::Mx, &["10 mx.examp1e.com."]);
    dns.set("example.net", RecordKind::A, &["203.0.113.8"]);
    // `.net` answers for every name here, so it proves nothing.
    dns.set(
        "caliper-unregistered-check.net",
        RecordKind::A,
        &["203.0.113.9"],
    );

    assert!(
        !ids(&dns)
            .await
            .iter()
            .any(|id| id.starts_with("dns.lookalike"))
    );
    assert!(
        dns.asked
            .lock()
            .unwrap()
            .iter()
            .all(|q| !q.contains("examp1e"))
    );

    let allowed = Reach {
        lookalikes: true,
        ..Reach::default()
    };
    let (_, findings) = recon_with(&domain(), &[], &dns, allowed).await.unwrap();
    let lookalikes: Vec<_> = findings
        .iter()
        .filter(|f| f.kind().starts_with("dns.lookalike"))
        .collect();
    assert_eq!(lookalikes.len(), 1);
    assert_eq!(lookalikes[0].kind(), "dns.lookalike#examp1e.com");
    assert_eq!(lookalikes[0].evidence.len(), 2);
    assert_eq!(lookalikes[0].cvss, None);
}

#[tokio::test]
async fn subdomains_are_visited_only_with_permission() {
    let subdomains: Vec<String> = ["staging.example.com", "www.example.com"]
        .map(str::to_owned)
        .to_vec();
    let (proxy, requests) = routing_proxy(vec![
        (
            "staging.example.com",
            http("200 OK", "<title>Staging Admin</title>"),
        ),
        ("www.example.com", http("200 OK", "<title>Shop</title>")),
    ])
    .await;
    let web = WebClient::through(&proxy);
    let mut dns = FakeDns::good();
    dns.answer(
        "_mta-sts.example.com",
        RecordKind::Txt,
        DnsAnswer::NoRecords,
    );
    let only_policy = Reach {
        web: Some(&web),
        ..reach(&subdomains)
    };
    recon_with(&domain(), &[], &dns, only_policy).await.unwrap();
    assert!(requests.lock().unwrap().is_empty());

    let allowed = Reach {
        include_subdomains: true,
        ..only_policy
    };
    let (scan, findings) = recon_with(&domain(), &[], &dns, allowed).await.unwrap();
    assert_eq!(requests.lock().unwrap().len(), 2);
    let forgotten: Vec<_> = findings
        .iter()
        .filter(|f| f.kind().starts_with("subdomains."))
        .map(Finding::kind)
        .collect();
    assert_eq!(forgotten, ["subdomains.forgotten#staging.example.com"]);
    assert!(
        scan.web.iter().all(|answer| answer.text.is_none()),
        "pages aren't kept"
    );
}

/// Answers like [`FakeDns`], each after a wait that depends on the name,
/// and counts how many questions were open at once.
struct SlowDns {
    inner: FakeDns,
    /// Turns the waits around, so answers arrive in another order.
    reversed: bool,
    open: std::sync::atomic::AtomicUsize,
    most: std::sync::atomic::AtomicUsize,
}

impl SlowDns {
    fn new(inner: FakeDns, reversed: bool) -> Self {
        Self {
            inner,
            reversed,
            open: Default::default(),
            most: Default::default(),
        }
    }
}

impl Resolve for SlowDns {
    async fn lookup(&self, name: &str, kind: RecordKind) -> DnsAnswer {
        use std::sync::atomic::Ordering;
        let now = self.open.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(now, Ordering::SeqCst);
        let spread = name.bytes().map(u64::from).sum::<u64>() % 9;
        let wait = if self.reversed { 8 - spread } else { spread };
        tokio::time::sleep(std::time::Duration::from_millis(wait * 3)).await;
        self.open.fetch_sub(1, Ordering::SeqCst);
        self.inner.lookup(name, kind).await
    }
}

#[tokio::test]
async fn questions_go_out_side_by_side_but_lookups_keep_one_order() {
    use std::sync::atomic::Ordering;
    let reach = |subdomains: &'static [String]| Reach {
        known_subdomains: Some(subdomains),
        lookalikes: true,
        ..Reach::default()
    };
    let subdomains: &'static [String] = Box::leak(
        (0..40)
            .map(|i| format!("s{i}.example.com"))
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
    let mut runs = Vec::new();
    for reversed in [false, true] {
        let dns = SlowDns::new(FakeDns::good(), reversed);
        let (scan, findings) = recon_with(&domain(), &[], &dns, reach(subdomains))
            .await
            .unwrap();
        let most = dns.most.load(Ordering::SeqCst);
        assert!(most > 1, "questions overlap");
        assert!(most <= MAX_DNS_IN_FLIGHT, "{most} at once");
        let ids: Vec<_> = findings.into_iter().map(|finding| finding.id).collect();
        runs.push((scan.lookups, ids, scan.dkim_selectors));
    }
    assert_eq!(runs[0], runs[1], "the order of answers changes nothing");

    // The order a one-at-a-time check asks in.
    let order: Vec<String> = runs[0]
        .0
        .iter()
        .take(10)
        .map(|lookup| format!("{} {}", lookup.kind, lookup.name))
        .collect();
    assert_eq!(
        order,
        [
            "TXT example.com",
            "NS example.com",
            "MX example.com",
            "TXT _dmarc.example.com",
            "CAA example.com",
            "DS example.com",
            "TXT _spf.mail.test",
            "TXT _mta-sts.example.com",
            "TXT _smtp._tls.example.com",
            "TXT default._bimi.example.com",
        ]
    );
    assert_eq!(runs[0].2, ["google"]);
    // Every subdomain's alias was asked, after the domain's own records.
    let cnames = runs[0]
        .0
        .iter()
        .filter(|lookup| lookup.kind == RecordKind::Cname)
        .count();
    assert_eq!(cnames, 40);
}

#[tokio::test]
async fn certificate_log_summarizes_issuers_wildcards_and_recent_issuances() {
    let recent = (chrono::Utc::now() - chrono::Duration::days(10))
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string();
    let old = "2020-01-01T00:00:00";
    let body = format!(
        r#"[
            {{"name_value": "*.example.com\nshop.example.com", "issuer_name": "C=US, O=Let's Encrypt, CN=R10", "not_before": "{recent}"}},
            {{"name_value": "api.example.com", "issuer_name": "C=US, O=Google Trust Services, CN=WE1", "not_before": "{old}"}}
        ]"#
    );
    let (proxy, _) = routing_proxy(vec![("certificates.test", http("200 OK", &body))]).await;
    let log = CertificateLog::through(&proxy, "http://certificates.test/");
    let dns = FakeDns::good();
    let reach = Reach {
        certificates: Some(&log),
        ..Reach::default()
    };
    let (scan, _) = recon_with(&domain(), &[], &dns, reach).await.unwrap();
    let certs = scan.certificates.expect("certificate summary populated");
    assert_eq!(certs.issuers, ["Google Trust Services", "Let's Encrypt"]);
    assert_eq!(certs.wildcards, ["*.example.com"]);
    assert_eq!(certs.recent_90d, 1);
}

#[tokio::test]
async fn spf_flags_too_many_void_lookups_and_over_broad_ranges() {
    let mut dns = FakeDns::good();
    dns.set(
        "example.com",
        RecordKind::Txt,
        &["v=spf1 include:missing1.test include:missing2.test include:missing3.test -all"],
    );
    dns.answer("missing1.test", RecordKind::Txt, DnsAnswer::NoSuchName);
    dns.answer("missing2.test", RecordKind::Txt, DnsAnswer::NoSuchName);
    dns.answer("missing3.test", RecordKind::Txt, DnsAnswer::NoSuchName);
    let found = ids(&dns).await;
    assert!(
        found.iter().any(|id| id == "email.spf#void-lookups"),
        "got {found:?}"
    );

    let mut dns = FakeDns::good();
    dns.set(
        "example.com",
        RecordKind::Txt,
        &["v=spf1 ip4:203.0.0.0/8 -all"],
    );
    let found = ids(&dns).await;
    assert!(
        found.iter().any(|id| id == "email.spf#broad-range"),
        "got {found:?}"
    );
}

#[tokio::test]
async fn ownership_verifying_dangling_cname_is_reported_as_low_dangling_not_takeover() {
    let subdomains = vec!["cdn.example.com".to_owned()];
    let (proxy, _) = routing_proxy(vec![(
        "cdn.example.com",
        http(
            "403 Forbidden",
            "ERROR: The request could not be satisfied. Bad request. CloudFront",
        ),
    )])
    .await;
    let web = WebClient::through(&proxy);
    let mut dns = FakeDns::good();
    dns.set(
        "cdn.example.com",
        RecordKind::Cname,
        &["d111111abcdef8.cloudfront.net."],
    );
    dns.answer(
        "_mta-sts.example.com",
        RecordKind::Txt,
        DnsAnswer::NoRecords,
    );
    let reach = Reach {
        web: Some(&web),
        check_takeovers: true,
        ..reach(&subdomains)
    };
    let (_, findings) = recon_with(&domain(), &[], &dns, reach).await.unwrap();
    let dangling: Vec<_> = findings
        .iter()
        .filter(|f| f.kind().starts_with("dns.dangling"))
        .collect();
    assert_eq!(dangling.len(), 1, "expected dns.dangling, got {findings:?}");
    assert!(
        !findings
            .iter()
            .any(|f| f.kind().starts_with("dns.takeover")),
        "ownership-verifying service should not emit dns.takeover"
    );
}
