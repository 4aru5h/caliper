//! Which findings bear on the controls of common security frameworks.
//!
//! The mapping is fixed: each control lists the kinds of finding that show
//! a gap in it, so the same project always gives the same overview. It is a
//! readiness indicator from automated checks, not an audit or a
//! certification, and it only covers controls that the checks can see from
//! outside. Every row names the findings behind it.

use caliper_cvss::Severity;
use serde::Serialize;

use crate::score::{Coverage, is_open};
use crate::{AssessmentProject, Finding};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Framework {
    Owasp2021,
    Dpdp2023,
    CertIn,
    PciDss4,
    Iso27001,
}

impl Framework {
    pub const ALL: [Framework; 5] = [
        Framework::Owasp2021,
        Framework::Dpdp2023,
        Framework::CertIn,
        Framework::PciDss4,
        Framework::Iso27001,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Framework::Owasp2021 => "OWASP Top 10 (2021)",
            Framework::Dpdp2023 => "India DPDP Act 2023",
            Framework::CertIn => "CERT-In Cyber Security Guidelines",
            Framework::PciDss4 => "PCI DSS v4.0",
            Framework::Iso27001 => "ISO/IEC 27001:2022 Annex A",
        }
    }
}

/// What the checks can say about a control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Readiness {
    /// An open finding of Medium severity or above, or one CISA lists as
    /// exploited, bears on it.
    AtRisk,
    /// Only low or informational findings bear on it, or what it covers
    /// wasn't scanned.
    NeedsReview,
    /// It was scanned, and nothing open bears on it.
    NoIssues,
}

impl Readiness {
    pub fn label(self) -> &'static str {
        match self {
            Readiness::AtRisk => "At Risk",
            Readiness::NeedsReview => "Needs Review",
            Readiness::NoIssues => "No Issues Detected",
        }
    }
}

/// What a control needs scanned before "no issues" means anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Needs {
    Website,
    Domain,
    WebsiteOrNetwork,
}

pub struct Control {
    pub framework: Framework,
    /// Such as `A05:2021` or `Req. 6.3.3`.
    pub id: &'static str,
    pub name: &'static str,
    /// Finding kinds, with a trailing `*` matching any kind it starts.
    kinds: &'static [&'static str],
    /// Weaknesses (CWE numbers) that show a gap in it too, so findings
    /// added by hand, or by checks with other names, are counted.
    cwes: &'static [u32],
    needs: Needs,
}

// The weaknesses behind each group of kinds.
const TLS_CWE: &[u32] = &[295, 319, 326, 327, 523, 757];
const PATCHING_CWE: &[u32] = &[937, 1035, 1104, 1395];
const SECRETS_CWE: &[u32] = &[312, 522, 538, 540, 615, 798];
const MISCONFIGURATION_CWE: &[u32] = &[16, 209, 497, 548, 693, 1021];
const EMAIL_CWE: &[u32] = &[];
const INTEGRITY_CWE: &[u32] = &[353, 494, 829];
const AUTHENTICATION_CWE: &[u32] = &[287, 307, 521, 522, 614, 798, 1004];
const PERSONAL_DATA_CWE: &[u32] = &[311, 312, 359, 522, 538, 798];
const NETWORK_CWE: &[u32] = &[];
const ACCESS_CWE: &[u32] = &[284, 285, 548, 552, 639, 942];

const TLS: &[&str] = &[
    "tls.*",
    "transport.*",
    "headers.hsts-missing*",
    "network.cleartext-*",
    "network.plain-login*",
];
const PATCHING: &[&str] = &[
    "libraries.*",
    "stack.*",
    "wordpress.vulnerable*",
    "wordpress.outdated*",
    "wordpress.withdrawn*",
    "network.outdated*",
];
const SECRETS: &[&str] = &[
    "scripts.hardcoded-secret*",
    "scripts.hydration-leak#secret",
    "scripts.jwt*",
    "exposure.files*",
    "cloud.*",
    "scripts.exposed-source-map*",
];
const MISCONFIGURATION: &[&str] = &[
    "headers.*",
    "exposure.*",
    "api.*",
    "site.robots-sensitive-paths*",
    "wordpress.xmlrpc*",
    "network.exposed-dashboard*",
    "network.docker-api*",
    "network.etcd*",
    "network.database*",
    "network.open-database*",
    "network.remote-access*",
    "network.file-sharing*",
    "network.directory*",
    "network.smb-signing*",
];
const EMAIL: &[&str] = &["email.*", "dns.mta-sts*", "dns.tlsrpt*", "dns.lookalike*"];
const INTEGRITY: &[&str] = &["subresources.*", "headers.csp*"];
const AUTHENTICATION: &[&str] = &[
    "cookies.*",
    "forms.hygiene*",
    "scripts.hardcoded-secret*",
    "scripts.jwt*",
    "cloud.supabase-service-role*",
    "wordpress.user-list*",
    "wordpress.xmlrpc*",
    "network.remote-access*",
];
const PERSONAL_DATA: &[&str] = &[
    "exposure.*",
    "scripts.hardcoded-secret*",
    "scripts.hydration-leak*",
    "scripts.jwt*",
    "cloud.*",
    "api.*",
    "cors.*",
    "cookies.*",
    "forms.hygiene*",
    "network.database*",
    "network.open-database*",
    "wordpress.user-list*",
    "dns.takeover*",
];
const NETWORK: &[&str] = &[
    "network.*",
    "dns.takeover*",
    "dns.dangling*",
    "subdomains.*",
];

pub const CONTROLS: &[Control] = &[
    // OWASP Top 10 (2021). Injection, design, logging and SSRF need testing
    // by hand, so they aren't listed.
    Control {
        framework: Framework::Owasp2021,
        id: "A01:2021",
        name: "Broken Access Control",
        kinds: &[
            "cors.*",
            "cloud.bucket-listing*",
            "cloud.firebase-open*",
            "exposure.files#directory-listing",
            "wordpress.user-list*",
            "dns.takeover*",
        ],
        cwes: ACCESS_CWE,
        needs: Needs::Website,
    },
    Control {
        framework: Framework::Owasp2021,
        id: "A02:2021",
        name: "Cryptographic Failures",
        kinds: TLS,
        cwes: TLS_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::Owasp2021,
        id: "A05:2021",
        name: "Security Misconfiguration",
        kinds: MISCONFIGURATION,
        cwes: MISCONFIGURATION_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::Owasp2021,
        id: "A06:2021",
        name: "Vulnerable and Outdated Components",
        kinds: PATCHING,
        cwes: PATCHING_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::Owasp2021,
        id: "A07:2021",
        name: "Identification and Authentication Failures",
        kinds: AUTHENTICATION,
        cwes: AUTHENTICATION_CWE,
        needs: Needs::Website,
    },
    Control {
        framework: Framework::Owasp2021,
        id: "A08:2021",
        name: "Software and Data Integrity Failures",
        kinds: &["subresources.*"],
        cwes: INTEGRITY_CWE,
        needs: Needs::Website,
    },
    // DPDP Act 2023, Section 8(5): a Data Fiduciary must protect personal
    // data with reasonable security safeguards to prevent a breach.
    Control {
        framework: Framework::Dpdp2023,
        id: "Sec. 8(5)",
        name: "Safeguards against exposure of personal data",
        kinds: PERSONAL_DATA,
        cwes: PERSONAL_DATA_CWE,
        needs: Needs::Website,
    },
    Control {
        framework: Framework::Dpdp2023,
        id: "Sec. 8(5)",
        name: "Protection of personal data in transit",
        kinds: TLS,
        cwes: TLS_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::Dpdp2023,
        id: "Sec. 8(5)",
        name: "Known-vulnerable software that could lead to a breach",
        kinds: PATCHING,
        cwes: PATCHING_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    // CERT-In: practices named in its guidelines, described rather than
    // numbered, as they appear in several of its documents.
    Control {
        framework: Framework::CertIn,
        id: "Patching",
        name: "Timely patching of known vulnerabilities",
        kinds: PATCHING,
        cwes: PATCHING_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::CertIn,
        id: "Hardening",
        name: "Secure configuration of internet-facing systems",
        kinds: MISCONFIGURATION,
        cwes: MISCONFIGURATION_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::CertIn,
        id: "Encryption",
        name: "Encryption of data in transit",
        kinds: TLS,
        cwes: TLS_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::CertIn,
        id: "Email",
        name: "Email authentication (SPF, DKIM, DMARC)",
        kinds: EMAIL,
        cwes: EMAIL_CWE,
        needs: Needs::Domain,
    },
    Control {
        framework: Framework::CertIn,
        id: "Credentials",
        name: "Protection of credentials and keys",
        kinds: SECRETS,
        cwes: SECRETS_CWE,
        needs: Needs::Website,
    },
    // PCI DSS v4.0.
    Control {
        framework: Framework::PciDss4,
        id: "Req. 2.2",
        name: "System components are configured securely",
        kinds: MISCONFIGURATION,
        cwes: MISCONFIGURATION_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::PciDss4,
        id: "Req. 4.2.1",
        name: "Strong cryptography over public networks",
        kinds: TLS,
        cwes: TLS_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::PciDss4,
        id: "Req. 6.3.3",
        name: "Known vulnerabilities are patched",
        kinds: PATCHING,
        cwes: PATCHING_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::PciDss4,
        id: "Req. 6.4.3",
        name: "Payment page scripts are authorized and their integrity assured",
        kinds: INTEGRITY,
        cwes: INTEGRITY_CWE,
        needs: Needs::Website,
    },
    Control {
        framework: Framework::PciDss4,
        id: "Req. 8.6.2",
        name: "Account passwords are not hard-coded in scripts or files",
        kinds: &[
            "scripts.hardcoded-secret*",
            "exposure.files*",
            "cloud.supabase-service-role*",
        ],
        cwes: &[259, 798],
        needs: Needs::Website,
    },
    // ISO/IEC 27001:2022 Annex A.
    Control {
        framework: Framework::Iso27001,
        id: "A.5.14",
        name: "Information transfer",
        kinds: EMAIL,
        cwes: EMAIL_CWE,
        needs: Needs::Domain,
    },
    Control {
        framework: Framework::Iso27001,
        id: "A.8.8",
        name: "Management of technical vulnerabilities",
        kinds: PATCHING,
        cwes: PATCHING_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::Iso27001,
        id: "A.8.9",
        name: "Configuration management",
        kinds: MISCONFIGURATION,
        cwes: MISCONFIGURATION_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::Iso27001,
        id: "A.8.12",
        name: "Data leakage prevention",
        kinds: SECRETS,
        cwes: SECRETS_CWE,
        needs: Needs::Website,
    },
    Control {
        framework: Framework::Iso27001,
        id: "A.8.20",
        name: "Networks security",
        kinds: NETWORK,
        cwes: NETWORK_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
    Control {
        framework: Framework::Iso27001,
        id: "A.8.24",
        name: "Use of cryptography",
        kinds: TLS,
        cwes: TLS_CWE,
        needs: Needs::WebsiteOrNetwork,
    },
];

impl Control {
    /// Whether `finding` shows a gap in this control.
    pub fn covers(&self, finding: &Finding) -> bool {
        let kind = finding.kind();
        self.kinds
            .iter()
            .any(|pattern| crate::chains::matches(pattern, kind))
            || finding.cwe.is_some_and(|cwe| self.cwes.contains(&cwe))
    }

    fn assessed(&self, coverage: Coverage) -> bool {
        match self.needs {
            Needs::Website => coverage.website,
            Needs::Domain => coverage.domain,
            Needs::WebsiteOrNetwork => coverage.website || coverage.network,
        }
    }
}

/// Every kind a control names.
pub(crate) fn named_kinds() -> impl Iterator<Item = &'static str> {
    CONTROLS
        .iter()
        .flat_map(|control| control.kinds.iter().copied())
}

/// One control and what the findings say about it.
#[derive(Debug, Clone, Serialize)]
pub struct ControlStatus {
    pub framework: Framework,
    pub id: &'static str,
    pub name: &'static str,
    pub readiness: Readiness,
    /// The IDs of the open findings that bear on it, as in the project.
    pub findings: Vec<String>,
    /// Whether what it covers was scanned.
    pub assessed: bool,
}

/// One framework's controls.
#[derive(Debug, Clone, Serialize)]
pub struct FrameworkStatus {
    pub framework: Framework,
    /// The worst status among its controls.
    pub readiness: Readiness,
    pub controls: Vec<ControlStatus>,
    /// For PCI DSS: whether a login, checkout or payment page was seen, so
    /// the framework is likely to apply. Always true for the others.
    pub highlighted: bool,
}

/// The readiness of each framework's controls, from the open findings.
pub fn overview(project: &AssessmentProject) -> Vec<FrameworkStatus> {
    let open: Vec<&Finding> = project.findings.iter().filter(|f| is_open(f)).collect();
    let coverage = project.coverage();
    let payments = has_payment_surface(project);
    Framework::ALL
        .into_iter()
        .map(|framework| {
            let controls: Vec<ControlStatus> = CONTROLS
                .iter()
                .filter(|control| control.framework == framework)
                .map(|control| status(control, &open, coverage))
                .collect();
            let readiness = controls
                .iter()
                .map(|control| control.readiness)
                .min()
                .unwrap_or(Readiness::NeedsReview);
            FrameworkStatus {
                framework,
                readiness,
                controls,
                highlighted: framework != Framework::PciDss4 || payments,
            }
        })
        .collect()
}

fn status(control: &Control, open: &[&Finding], coverage: Coverage) -> ControlStatus {
    let mine: Vec<&Finding> = open
        .iter()
        .copied()
        .filter(|finding| control.covers(finding))
        .collect();
    let assessed = control.assessed(coverage);
    let at_risk = mine
        .iter()
        .any(|f| f.severity() >= Severity::Medium || f.is_known_exploited());
    let readiness = if at_risk {
        Readiness::AtRisk
    } else if !mine.is_empty() || !assessed {
        Readiness::NeedsReview
    } else {
        Readiness::NoIssues
    };
    ControlStatus {
        framework: control.framework,
        id: control.id,
        name: control.name,
        readiness,
        findings: mine.iter().map(|finding| finding.id.clone()).collect(),
        assessed,
    }
}

/// Whether a scanned website has a login, checkout or payment page, or
/// loads a payment provider's script, which puts PCI DSS in view.
pub fn has_payment_surface(project: &AssessmentProject) -> bool {
    // Whole path segments, such as `/cart` or `/checkout-step-2`, but not
    // `/cartography` or `/payroll-blog`.
    const WORDS: &[&str] = &[
        "checkout", "payment", "payments", "pay", "billing", "cart", "basket",
    ];
    const PROVIDERS: &[&str] = &[
        "razorpay",
        "stripe",
        "paypal",
        "paytm",
        "cashfree",
        "payu",
        "ccavenue",
        "phonepe",
        "braintree",
        "instamojo",
    ];
    project
        .websites
        .iter()
        .filter_map(|website| website.scan.as_ref())
        .flat_map(|scan| &scan.pages)
        .any(|page| {
            let segments: Vec<String> = page
                .url
                .path_segments()
                .into_iter()
                .flatten()
                .map(|segment| {
                    // The word before any extension or `-` / `_` suffix.
                    let segment = segment.to_ascii_lowercase();
                    let stem = segment.split(['.', '-', '_']).next().unwrap_or_default();
                    stem.to_owned()
                })
                .collect();
            let password = page
                .forms
                .iter()
                .any(|form| form.inputs.iter().any(|input| input.kind == "password"));
            let provider = page.subresources.iter().any(|sub| {
                let host = sub.url.host_str().unwrap_or_default().to_ascii_lowercase();
                PROVIDERS.iter().any(|name| host.contains(name))
            });
            password
                || provider
                || segments
                    .iter()
                    .any(|segment| WORDS.contains(&segment.as_str()))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Authorization, ScanSnapshot, ScanTarget};

    fn project(findings: Vec<Finding>, paths: &[&str]) -> AssessmentProject {
        let base: url::Url = "https://shop.example.com/".parse().unwrap();
        let target =
            ScanTarget::new(base.clone(), Authorization::now("Owner", None).unwrap()).unwrap();
        let mut project = AssessmentProject::new("Audit", "Client", target.clone());
        let now = chrono::Utc::now();
        let pages = paths
            .iter()
            .map(|path| crate::CrawledPage {
                url: base.join(path).unwrap(),
                status: 200,
                kind: crate::ResourceKind::Document,
                headers: Vec::new(),
                body: String::new(),
                title: None,
                forms: Vec::new(),
                subresources: Vec::new(),
            })
            .collect();
        let scan = ScanSnapshot {
            started_at: now,
            finished_at: now,
            pages,
            tls: None,
            cors_probed: false,
            coverage_warnings: Vec::new(),
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        };
        project.record_scan(target, scan, findings);
        project
    }

    fn finding(id: &str, vector: Option<&str>) -> Finding {
        let (check, key) = id.split_once('#').map_or((id, None), |(c, k)| (c, Some(k)));
        Finding {
            cvss: vector.map(|v| v.parse().unwrap()),
            ..Finding::automated(check, key, id)
        }
    }

    const MEDIUM: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N";

    #[test]
    fn findings_put_their_controls_at_risk_and_others_stay_clear() {
        let project = project(
            vec![
                finding("headers.csp#missing", Some(MEDIUM)),
                finding("headers.server-disclosure", None),
            ],
            &["", "about"],
        );
        let overview = overview(&project);
        let owasp = &overview[0];
        assert_eq!(owasp.framework, Framework::Owasp2021);
        let a05 = owasp.controls.iter().find(|c| c.id == "A05:2021").unwrap();
        assert_eq!(a05.readiness, Readiness::AtRisk);
        assert_eq!(a05.findings.len(), 2, "both headers findings are cited");
        let a06 = owasp.controls.iter().find(|c| c.id == "A06:2021").unwrap();
        assert_eq!(a06.readiness, Readiness::NoIssues);
        assert_eq!(owasp.readiness, Readiness::AtRisk);

        // No domain was checked, so email controls can't be called clear.
        let certin = overview
            .iter()
            .find(|f| f.framework == Framework::CertIn)
            .unwrap();
        let email = certin.controls.iter().find(|c| c.id == "Email").unwrap();
        assert_eq!(email.readiness, Readiness::NeedsReview);
        assert!(!email.assessed);

        let pci = overview
            .iter()
            .find(|f| f.framework == Framework::PciDss4)
            .unwrap();
        assert!(!pci.highlighted, "no login or payment page was seen");
    }

    #[test]
    fn a_checkout_page_highlights_pci_dss() {
        let project = project(Vec::new(), &["", "checkout"]);
        let pci = overview(&project)
            .into_iter()
            .find(|f| f.framework == Framework::PciDss4)
            .unwrap();
        assert!(pci.highlighted);
        assert!(
            pci.controls
                .iter()
                .all(|c| c.readiness == Readiness::NoIssues)
        );
    }

    #[test]
    fn a_finding_from_any_source_counts_by_its_weakness() {
        let mut leaked = finding(
            "manual-1",
            Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
        );
        leaked.cwe = Some(798);
        let project = project(vec![leaked], &[""]);
        let overview = overview(&project);
        let pci = overview
            .iter()
            .find(|f| f.framework == Framework::PciDss4)
            .unwrap();
        let passwords = pci.controls.iter().find(|c| c.id == "Req. 8.6.2").unwrap();
        assert_eq!(passwords.readiness, Readiness::AtRisk);
        let iso = overview
            .iter()
            .find(|f| f.framework == Framework::Iso27001)
            .unwrap();
        let leakage = iso.controls.iter().find(|c| c.id == "A.8.12").unwrap();
        assert_eq!(leakage.findings.len(), 1);
    }

    #[test]
    fn payment_pages_are_whole_path_segments() {
        let pci = |paths: &[&str]| {
            overview(&project(Vec::new(), paths))
                .into_iter()
                .find(|f| f.framework == Framework::PciDss4)
                .unwrap()
                .highlighted
        };
        for path in [
            "cart",
            "shop/cart/",
            "checkout-step-2",
            "pay",
            "billing.php",
            "en/basket",
        ] {
            assert!(pci(&["", path]), "{path}");
        }
        for path in [
            "cartography",
            "payroll-blog",
            "blog/paying-it-forward",
            "carton",
            "repay",
        ] {
            assert!(!pci(&["", path]), "{path}");
        }
    }

    #[test]
    fn a_directory_listing_is_broken_access_control() {
        let listing = finding("exposure.files#directory-listing", Some(MEDIUM));
        let owasp = overview(&project(vec![listing], &[""])).remove(0);
        let a01 = owasp.controls.iter().find(|c| c.id == "A01:2021").unwrap();
        assert_eq!(a01.readiness, Readiness::AtRisk);
    }

    #[test]
    fn low_findings_only_need_review() {
        let low = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N";
        let project = project(vec![finding("cookies.flags", Some(low))], &[""]);
        let owasp = overview(&project).remove(0);
        let a07 = owasp.controls.iter().find(|c| c.id == "A07:2021").unwrap();
        assert_eq!(a07.readiness, Readiness::NeedsReview);
    }
}
