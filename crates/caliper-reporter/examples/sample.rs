//! Writes a fictional project and its reports, for checking the design:
//! `cargo run -p caliper-reporter --example sample -- <directory>`

use std::{env, error::Error, fs, path::PathBuf};

use caliper_core::{
    AssessmentProject, AssetScan, Authorization, CrawledPage, Device, DnsAnswer, DnsLookup,
    Evidence, Finding, Location, Month, MonthlyNotes, NetworkSnapshot, ReconSnapshot, RecordKind,
    ReportSettings, ResourceKind, ScanSnapshot, ScanTarget, Service, Status, TlsInfo,
};
use caliper_reporter::{
    Style, export_pdf, proof_digest, render_html, render_owner, render_proof, render_sarif,
};
use chrono::{DateTime, TimeDelta, Utc};
use url::Url;

fn main() -> Result<(), Box<dyn Error>> {
    let directory = PathBuf::from(env::args_os().nth(1).ok_or("usage: sample <directory>")?);
    let project = sample()?;
    let now = project.created_at;
    let fixed = after_fixes(&project)?;
    let reports = [
        ("simple", render_html(&project, now, Style::Simple)),
        ("technical", render_html(&project, now, Style::Technical)),
        (
            "owner",
            render_owner(&project, Month::of(now.date_naive()), now),
        ),
        ("proof", render_proof(&fixed, now + TimeDelta::days(8))),
    ];
    for (name, html) in reports {
        fs::write(directory.join(format!("{name}.html")), &html)?;
        export_pdf(&html, &directory.join(format!("{name}.pdf")))?;
    }
    fs::write(directory.join("sample.sarif"), render_sarif(&project))?;
    println!("Verification digest: {}", proof_digest(&fixed));
    Ok(())
}

fn sample() -> Result<AssessmentProject, Box<dyn Error>> {
    let now: DateTime<Utc> = "2026-01-15T10:00:00Z".parse()?;
    let base: Url = "https://shop.example.com/".parse()?;
    let authorization = Authorization {
        confirmed_by: "Meera Nair".into(),
        confirmed_at: now - TimeDelta::days(2),
        reference: Some("Engagement letter EL-014".into()),
    };
    let mut target = ScanTarget::new(base.clone(), authorization)?;
    target.allow_origin("https://api.example.com/".parse()?)?;

    let urls = [
        "",
        "about",
        "contact",
        "products",
        "products/kettles",
        "products/mugs",
        "products/trays",
        "cart",
        "checkout",
        "login",
        "register",
        "journal",
        "journal/winter-glazes",
        "shipping",
        "returns",
        "privacy",
    ]
    .iter()
    .map(|path| base.join(path))
    .collect::<Result<Vec<_>, _>>()?;
    let on_every_page = |detail: &str| -> Vec<Evidence> {
        urls.iter()
            .map(|url| Evidence::automated(url.clone(), detail))
            .collect()
    };

    let findings = vec![
        Finding {
            description: "The main JavaScript bundle contains the secret key for the payment provider. Anyone who opens the site can read it and use it to issue refunds or read customer records.".into(),
            remediation: "Revoke the key now, then create a new one that stays on the server.\n\nMove the calls that use it behind an endpoint on `api.example.com` that checks who is asking.".into(),
            references: vec!["https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html".into()],
            cwe: Some(798),
            cvss: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N".parse()?),
            status: Status::Confirmed,
            evidence: vec![Evidence::automated(
                base.join("assets/app.4f1c.js")?,
                "Key found: `sk_l...[redacted]`",
            )],
            ..Finding::automated("scripts.secret", Some("payment-key"), "Payment secret key exposed in JavaScript")
        },
        Finding {
            description: "The session cookie is missing the `HttpOnly` flag, so a script running on the page can read it.".into(),
            remediation: "Set `HttpOnly`, `Secure` and `SameSite=Lax` on the session cookie.".into(),
            references: vec!["https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cookies".into()],
            cwe: Some(1004),
            cvss: Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N".parse()?),
            evidence: vec![Evidence::automated(
                base.join("login")?,
                "`Set-Cookie: session=[redacted]; Path=/`",
            )],
            ..Finding::automated("cookies.flags", None, "Session cookie can be read by scripts")
        },
        Finding {
            description: "Responses do not include a `Content-Security-Policy` header. If an attacker manages to inject a script, nothing limits what it can do.".into(),
            remediation: "Start with `Content-Security-Policy-Report-Only` to see what would break, then enforce the policy.".into(),
            cwe: Some(693),
            cvss: Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N".parse()?),
            evidence: on_every_page("No `Content-Security-Policy` header"),
            ..Finding::automated("headers.csp", None, "No content security policy")
        },
        Finding {
            description: "The server names its exact version in every response.".into(),
            remediation: "Turn off version details, for example with `server_tokens off` in nginx.".into(),
            cwe: Some(200),
            evidence: on_every_page("`Server: nginx/1.18.0`"),
            ..Finding::automated("headers.server", None, "Server version is disclosed")
        },
    ];
    let pages = urls
        .iter()
        .map(|url| CrawledPage {
            url: url.clone(),
            status: 200,
            kind: ResourceKind::Document,
            headers: vec![],
            body: String::new(),
            title: Some("Example shop".into()),
            forms: vec![],
            subresources: vec![],
        })
        .collect();

    let mut project = AssessmentProject::new(
        "Website Security Assessment",
        "Example Ceramics Pvt. Ltd.",
        target.clone(),
    );
    project.created_at = now;
    project.report = ReportSettings {
        prepared_by: "Northlight Security".into(),
        contact: "reports@northlight.example".into(),
        ..ReportSettings::default()
    };
    let scan = ScanSnapshot {
        started_at: now - TimeDelta::hours(1),
        finished_at: now,
        pages,
        cors_probed: true,
        coverage_warnings: Vec::new(),
        tls: Some(TlsInfo {
            protocol: "TLSv1.3".into(),
            certificate_issuer: "Let's Encrypt".into(),
            certificate_expires_at: now + TimeDelta::days(61),
            chain: Vec::new(),
            legacy_protocols: Vec::new(),
            weak_ciphers: Vec::new(),
        }),
        software: Vec::new(),
        discovered: Default::default(),
        cloud: Vec::new(),
        authenticated: false,
    };
    // An earlier scan, to show how the report compares them.
    let mut earlier = scan.clone();
    earlier.finished_at = now - TimeDelta::days(30);
    let mut reported = findings.clone();
    reported.truncate(2);
    // Seen on pages the later scan examined again, so both are proven fixed.
    reported.push(Finding {
        cvss: Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N".parse()?),
        evidence: vec![Evidence::automated(
            base.clone(),
            "Certificate expired on 2 December 2025",
        )],
        ..Finding::automated(
            "tls.posture",
            Some("expired"),
            "The TLS certificate had expired",
        )
    });
    reported.push(Finding {
        cvss: Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N".parse()?),
        cwe: Some(693),
        evidence: vec![Evidence::automated(
            base.join("login")?,
            "No `X-Content-Type-Options` header",
        )],
        ..Finding::automated(
            "headers.xcto-missing",
            None,
            "Browsers may guess content types",
        )
    });
    project.record_scan(target.clone(), earlier, reported);
    project.record_scan(target, scan, findings);

    add_domain_and_network(&mut project, now)?;
    add_blog(&mut project, now)?;

    let manual = project.add_manual_finding("Discount codes can be applied more than once");
    manual.description = "Adding the same discount code again after changing the quantity reduces the total a second time. This was reproduced by hand with a test order that was not submitted.".into();
    manual.remediation = "Recalculate the discount on the server each time the cart changes, and store which codes were used.".into();
    manual.cwe = Some(840);
    manual.cvss = Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N".parse()?);
    manual.status = Status::Confirmed;
    manual.since = now - TimeDelta::days(1);
    manual.first_seen = Some(manual.since);
    manual.evidence = vec![Evidence::manual(
        "https://shop.example.com/cart".parse::<Url>()?,
        "The total fell from 2,400 to 2,160 and then to 1,944 with one 10% code",
    )];
    Ok(project)
}

/// The project a week later, after the payment key and the session cookie
/// were fixed and the site was scanned again, for the certificate.
fn after_fixes(project: &AssessmentProject) -> Result<AssessmentProject, Box<dyn Error>> {
    let mut project = project.clone();
    let website = project.websites[0].clone();
    let mut scan = website.scan.clone().ok_or("the shop was scanned")?;
    scan.started_at += TimeDelta::days(7);
    scan.finished_at += TimeDelta::days(7);
    // The bundle that held the key is examined again, and no longer has it.
    scan.pages.push(CrawledPage {
        url: website.target.base_url().join("assets/app.4f1c.js")?,
        status: 200,
        kind: ResourceKind::Script,
        headers: vec![],
        body: String::new(),
        title: None,
        forms: vec![],
        subresources: vec![],
    });
    let still: Vec<Finding> = project
        .findings
        .iter()
        .filter(|f| f.asset.as_deref() == Some("https://shop.example.com"))
        .filter(|f| f.presence != caliper_core::Presence::Gone)
        .filter(|f| !f.id.starts_with("scripts.secret") && !f.id.starts_with("cookies.flags"))
        .filter(|f| !f.id.starts_with("tls.posture"))
        .map(|f| Finding {
            id: f.id.split('@').next().unwrap_or(&f.id).to_owned(),
            asset: None,
            ..f.clone()
        })
        .collect();
    project.record_scan(website.target, scan, still);
    Ok(project)
}

/// A second website, so the report shows each asset's risk.
fn add_blog(project: &mut AssessmentProject, now: DateTime<Utc>) -> Result<(), Box<dyn Error>> {
    let base: Url = "https://journal.example.com/".parse()?;
    let authorization = Authorization {
        confirmed_by: "Meera Nair".into(),
        confirmed_at: now - TimeDelta::days(2),
        reference: Some("Engagement letter EL-014".into()),
    };
    let target = ScanTarget::new(base.clone(), authorization)?;
    let scan = ScanSnapshot {
        started_at: now - TimeDelta::minutes(20),
        finished_at: now - TimeDelta::minutes(10),
        pages: vec![CrawledPage {
            url: base.clone(),
            status: 200,
            kind: ResourceKind::Document,
            headers: vec![],
            body: String::new(),
            title: Some("Journal".into()),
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
    };
    let findings = vec![
        Finding {
            description: "Responses don't include a `Strict-Transport-Security` header, so a visitor's first request can be sent without encryption and redirected.".into(),
            cwe: Some(319),
            cvss: Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N".parse()?),
            evidence: vec![Evidence::automated(base.clone(), "No `Strict-Transport-Security` header")],
            ..Finding::automated("headers.hsts-missing", None, "HSTS is not enabled")
        },
        Finding {
            description: "The journal names staff email addresses, which tell an attacker whom to write to and whose name to use.".into(),
            evidence: vec![Evidence::automated(base.join("about")?, "`accounts@example.com`, `meera@example.com`")],
            ..Finding::automated("site.email-addresses", None, "Staff email addresses are published")
        },
    ];
    project.record_scan(target, scan, findings);
    Ok(())
}

fn add_domain_and_network(
    project: &mut AssessmentProject,
    now: DateTime<Utc>,
) -> Result<(), Box<dyn Error>> {
    // A fixed date, so the sample's digest is the same on every run.
    let authorization = Authorization {
        confirmed_by: "Priya Nair, Director".into(),
        confirmed_at: now - TimeDelta::days(1),
        reference: None,
    };
    let record = |name: &str, kind, records: &[&str]| DnsLookup {
        name: name.into(),
        kind,
        answer: match records {
            [] => DnsAnswer::NoRecords,
            _ => DnsAnswer::Records(records.iter().map(|text| (*text).into()).collect()),
        },
    };
    let dmarc = "_dmarc.example.com";
    let domain = AssetScan::Domain {
        name: "example.com".parse()?,
        authorization: authorization.clone(),
        selectors: vec![],
        scan: ReconSnapshot {
            started_at: now,
            finished_at: now,
            lookups: vec![
                record(
                    "example.com",
                    RecordKind::Txt,
                    &["v=spf1 include:_spf.mail.example ~all"],
                ),
                record("example.com", RecordKind::Mx, &["10 mail.example."]),
                record(dmarc, RecordKind::Txt, &[]),
            ],
            dkim_selectors: vec![],
            subdomains: vec!["shop.example.com".into(), "old.example.com".into()],
            certificates: None,
            inconclusive: vec![],
            coverage_warnings: vec![],
            web: vec![],
        },
    };
    let missing = Finding {
        description: "The domain has no DMARC record, so mail servers aren't told what to do with email that only pretends to come from it.".into(),
        remediation: "Add a TXT record named `_dmarc` with `v=DMARC1; p=none; rua=mailto:you@yourdomain`.".into(),
        cvss: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N".parse()?),
        evidence: vec![Evidence::automated(
            Location::Dns {
                name: dmarc.into(),
                kind: RecordKind::Txt,
            },
            "There is no record that starts with `v=DMARC1`",
        )],
        ..Finding::automated("email.dmarc", Some("missing"), "No DMARC Record")
    };
    project.record(domain, vec![missing]);

    let address = [192, 168, 1, 1].into();
    let network = AssetScan::Network {
        range: "192.168.1.0/24".parse()?,
        authorization,
        scan: NetworkSnapshot {
            started_at: now,
            finished_at: now,
            addresses: 254,
            ports: vec![23],
            devices: vec![Device {
                address,
                services: vec![Service {
                    port: 23,
                    name: "Telnet".into(),
                    banner: Some("Router login:".into()),
                    title: None,
                    certificate: None,
                    asks_for_login: false,
                    inspected: true,
                }],
            }],
            coverage_warnings: vec![],
        },
    };
    let telnet = Finding {
        description: "Telnet sends everything without encryption, including passwords.".into(),
        remediation: "Turn Telnet off in the device's settings.".into(),
        cvss: Some("CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N".parse()?),
        evidence: vec![Evidence::automated(
            Location::Port { address, port: 23 },
            "Telnet accepts connections",
        )],
        ..Finding::automated(
            "network.cleartext-login",
            Some("telnet"),
            "Telnet Is Enabled",
        )
    };
    project.record(network, vec![telnet]);

    let notes = MonthlyNotes {
        training: "Twelve people practised spotting fake invoices. Three clicked the link, and we showed them what to look for.".into(),
        accounts: "Removed the accounts of two people who have left, and turned on two-step login for everyone in accounts.".into(),
        backups: "Restored last week's backup to a spare computer, and everything opened.".into(),
        decisions: "The router no longer gets updates from its maker. May we replace it for about Rs 6,000?".into(),
    };
    project.months.insert(Month::of(now.date_naive()), notes);
    Ok(())
}
