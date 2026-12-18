//! Attack chains: findings that together give an attacker far more than any
//! one of them does alone.
//!
//! The rules are fixed and only look at which findings are open, so the same
//! project always gives the same chains. A chain is never a new finding: it
//! points at findings that are reported anyway, and it goes away when one of
//! its parts is fixed or dismissed.

use caliper_cvss::Severity;
use serde::{Deserialize, Serialize};

use crate::{Finding, Presence, Status};

/// Findings that, together, make a likely attack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackChain {
    /// Stable between scans, such as `invoice-spoofing`.
    pub key: String,
    pub name: String,
    /// What an attacker could do with them together, in plain language.
    pub impact: String,
    /// The IDs of the findings it combines, the most severe first.
    pub findings: Vec<String>,
}

impl AttackChain {
    /// The most severe of its findings, as found in `findings`.
    pub fn severity(&self, findings: &[Finding]) -> Severity {
        self.members(findings)
            .map(Finding::severity)
            .max()
            .unwrap_or(Severity::None)
    }

    /// Its findings, in its order. Missing ones are skipped.
    pub fn members<'a>(&'a self, findings: &'a [Finding]) -> impl Iterator<Item = &'a Finding> {
        self.findings
            .iter()
            .filter_map(|id| findings.iter().find(|finding| finding.id == *id))
    }
}

/// One step of a chain: any of these findings will do.
struct Step {
    /// Kinds such as `email.dmarc#missing`. A trailing `*` matches any kind
    /// that starts with what comes before it.
    kinds: &'static [&'static str],
    /// Whether informational findings count. They do only where the
    /// information itself helps the attack, such as published addresses.
    informational: bool,
}

struct Rule {
    key: &'static str,
    name: &'static str,
    impact: &'static str,
    steps: &'static [Step],
    /// Whether every step must be on the same website, domain or network.
    same_asset: bool,
}

/// Ways to send email that passes as the company's.
const SPOOFABLE: &[&str] = &[
    "email.dmarc#missing",
    "email.dmarc#monitor-only",
    "email.dmarc#multiple",
    "email.dmarc#subdomains-unprotected",
    "email.spf#missing",
    "email.spf#multiple",
    "email.spf#allows-everyone",
    "email.spf#too-many-lookups",
    "email.spf#broken-include",
];

const RULES: &[Rule] = &[
    Rule {
        key: "invoice-spoofing",
        name: "Executive invoice spoofing",
        impact: "Email can be sent that passes as the company's own, and attackers can see whose name to use and whom to write to. A convincing invoice or payment request from a director to the accounts team, or to customers, is one of the costliest frauds businesses face.",
        steps: &[
            Step {
                kinds: SPOOFABLE,
                informational: false,
            },
            Step {
                kinds: &["site.email-addresses", "dns.lookalike*"],
                informational: true,
            },
        ],
        same_asset: false,
    },
    Rule {
        key: "brand-impersonation",
        name: "Impersonation from the company's own addresses",
        impact: "An attacker could put a fake login or payment page on one of the company's own subdomains, then send email that passes as the company's with a link to it. Both the address and the sender would look genuine.",
        steps: &[
            Step {
                kinds: &["dns.takeover*"],
                informational: false,
            },
            Step {
                kinds: SPOOFABLE,
                informational: false,
            },
        ],
        same_asset: false,
    },
    Rule {
        key: "wordpress-takeover",
        name: "Full WordPress takeover",
        impact: "The site runs WordPress software with a published security hole, and it also helps attackers find their way in, by listing login names or speeding up password guessing. Together they make a takeover of the whole site, its content and its visitors' data likely.",
        steps: &[
            Step {
                kinds: &["wordpress.vulnerable*"],
                informational: false,
            },
            Step {
                kinds: &[
                    "wordpress.user-list",
                    "wordpress.xmlrpc",
                    "exposure.files#wp-config-backup",
                    "exposure.files#debug-log",
                ],
                informational: false,
            },
        ],
        same_asset: true,
    },
    Rule {
        key: "credential-exposure",
        name: "Live credential and data exposure",
        impact: "Secret keys or passwords are public, and so is a way into the company's data, such as an open database, a cloud store or a full description of its API. An attacker needs no skill to combine them, so the data should be treated as already copied.",
        steps: &[
            Step {
                kinds: &[
                    "exposure.files#env",
                    "exposure.files#wp-config-backup",
                    "exposure.files#aws-credentials",
                    "exposure.files#sftp-config",
                    "exposure.files#git",
                    "exposure.files#config-backup",
                    "exposure.files#docker-compose",
                    "exposure.files#npmrc",
                    "exposure.files#ssh-private-key",
                    "exposure.files#shell-history",
                    "scripts.hardcoded-secret*",
                    "cloud.supabase-service-role*",
                ],
                informational: false,
            },
            Step {
                kinds: &[
                    "cloud.firebase-open*",
                    "cloud.bucket-listing*",
                    "api.openapi-exposed*",
                    "api.graphql-introspection*",
                    "network.database*",
                    "network.open-database*",
                    "exposure.files#backup",
                    "exposure.files#database-admin",
                ],
                informational: true,
            },
        ],
        same_asset: false,
    },
    Rule {
        key: "unpatched-and-mapped",
        name: "Unpatched software, with a map of the site",
        impact: "The site runs software with published security holes or no more security updates, and its error pages or diagnostics show how it is built. Automated tools look for exactly this pairing: the version tells them which attack to use, and the details tell them where.",
        steps: &[
            Step {
                kinds: &[
                    "stack.vulnerable*",
                    "stack.end-of-life*",
                    "libraries.vulnerable*",
                ],
                informational: false,
            },
            Step {
                kinds: &[
                    "exposure.debug-errors*",
                    "exposure.files#phpinfo",
                    "exposure.files#app-log",
                    "exposure.files#debug-log",
                    "scripts.exposed-source-map",
                ],
                informational: false,
            },
        ],
        same_asset: true,
    },
    Rule {
        key: "script-injection",
        name: "Injected scripts would run unchecked",
        impact: "The site loads a script library with a published security hole, or code from a domain anyone can register, and nothing limits which scripts a page may run. An attacker's script would run in visitors' browsers with full access to what they see and type, including logins and card details.",
        steps: &[
            Step {
                kinds: &["libraries.vulnerable*", "subresources.unregistered-host*"],
                informational: false,
            },
            Step {
                kinds: &["headers.csp*"],
                informational: false,
            },
        ],
        same_asset: true,
    },
    Rule {
        key: "office-login-relay",
        name: "Office logins can be relayed",
        impact: "Computers in the office accept file sharing without signed messages, and passwords cross the network unprotected or remote logins are open. An attacker who gets onto the network, for example through one infected laptop, can capture or relay staff logins and move from computer to computer.",
        steps: &[
            Step {
                kinds: &["network.smb-signing*"],
                informational: false,
            },
            Step {
                kinds: &[
                    "network.cleartext-login*",
                    "network.plain-login*",
                    "network.remote-access*",
                ],
                informational: true,
            },
        ],
        same_asset: true,
    },
    Rule {
        key: "subdomain-session-theft",
        name: "Subdomain takeover can steal main-site logins",
        impact: "A subdomain can be claimed by an attacker, and the main site's session cookie is shared across every subdomain. Hosting a page on the claimed subdomain lets an attacker read or hijack logged-in sessions on the main site.",
        steps: &[
            Step {
                kinds: &["dns.takeover*"],
                informational: false,
            },
            Step {
                kinds: &["cookies.flags#broad-domain"],
                informational: false,
            },
        ],
        same_asset: false,
    },
    Rule {
        key: "cross-origin-account-takeover",
        name: "Other websites can read private API data",
        impact: "The site lets any origin send credentialed requests and exposes its API schema. A malicious page visited by a logged-in user can silently call the site's API in the background and copy their private account data.",
        steps: &[
            Step {
                kinds: &["cors.*"],
                informational: false,
            },
            Step {
                kinds: &["api.openapi-exposed*", "api.graphql-introspection*"],
                informational: true,
            },
        ],
        same_asset: true,
    },
    Rule {
        key: "session-hijack-xss",
        name: "Script flaw can steal visitor sessions",
        impact: "The site loads a script library with a known security hole, lacks a strong script policy, and leaves session cookies exposed to scripts. One injected script can read visitors' session cookies and take over their accounts.",
        steps: &[
            Step {
                kinds: &["libraries.vulnerable*"],
                informational: false,
            },
            Step {
                kinds: &["headers.csp*"],
                informational: false,
            },
            Step {
                kinds: &["cookies.flags*"],
                informational: false,
            },
        ],
        same_asset: true,
    },
    Rule {
        key: "ssr-data-leak",
        name: "Page data and source maps expose backend internals",
        impact: "Server-rendered page state or exposed source maps leak internal addresses, tokens or secrets alongside exposed API details, giving an attacker a direct map into the application's backend.",
        steps: &[
            Step {
                kinds: &["scripts.hydration-leak*", "scripts.exposed-source-map*"],
                informational: false,
            },
            Step {
                kinds: &[
                    "scripts.hardcoded-secret*",
                    "scripts.jwt*",
                    "api.openapi-exposed*",
                    "api.graphql-introspection*",
                ],
                informational: true,
            },
        ],
        same_asset: true,
    },
    Rule {
        key: "payment-transport-risk",
        name: "Logins or forms run over weak encryption",
        impact: "The site accepts unencrypted HTTP or outdated TLS protocols while handling login or form submissions. Someone on the same network can intercept or tamper with credentials and customer details in transit.",
        steps: &[
            Step {
                kinds: &[
                    "transport.cleartext-http*",
                    "tls.posture#legacy-protocol",
                    "tls.posture#weak-cipher",
                ],
                informational: false,
            },
            Step {
                kinds: &["forms.hygiene*", "cookies.flags*"],
                informational: false,
            },
        ],
        same_asset: true,
    },
];

/// Every kind a rule names.
pub(crate) fn named_kinds() -> impl Iterator<Item = &'static str> {
    RULES
        .iter()
        .flat_map(|rule| rule.steps)
        .flat_map(|step| step.kinds.iter().copied())
}

pub(crate) fn matches(pattern: &str, kind: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => kind.starts_with(prefix),
        None => kind == pattern,
    }
}

/// Whether a finding still describes the current state.
fn active(finding: &Finding) -> bool {
    finding.presence != Presence::Gone && finding.status != Status::Dismissed
}

/// The attack chains that `findings` make, in a fixed order.
pub fn correlate(findings: &[Finding]) -> Vec<AttackChain> {
    let active: Vec<&Finding> = findings.iter().filter(|f| active(f)).collect();
    let mut chains = Vec::new();
    for rule in RULES {
        let assets: Vec<Option<&str>> = if rule.same_asset {
            let mut assets: Vec<Option<&str>> = Vec::new();
            for finding in &active {
                if !assets.contains(&finding.asset.as_deref()) {
                    assets.push(finding.asset.as_deref());
                }
            }
            assets
        } else {
            vec![None]
        };
        for asset in assets {
            let candidates = active
                .iter()
                .filter(|finding| !rule.same_asset || finding.asset.as_deref() == asset);
            let mut members: Vec<&Finding> = Vec::new();
            let mut complete = true;
            for step in rule.steps {
                let found: Vec<&Finding> = candidates
                    .clone()
                    .copied()
                    .filter(|finding| {
                        step.kinds
                            .iter()
                            .any(|pattern| matches(pattern, finding.kind()))
                    })
                    .filter(|finding| step.informational || finding.severity() != Severity::None)
                    .collect();
                if found.is_empty() {
                    complete = false;
                    break;
                }
                for finding in found {
                    if !members.iter().any(|known| known.id == finding.id) {
                        members.push(finding);
                    }
                }
            }
            if !complete {
                continue;
            }
            members.sort_by_key(|finding| (std::cmp::Reverse(finding.score()), &finding.id));
            let key = match asset {
                Some(asset) if rule.same_asset => format!("{}@{asset}", rule.key),
                _ => rule.key.to_owned(),
            };
            chains.push(AttackChain {
                key,
                name: rule.name.to_owned(),
                impact: rule.impact.to_owned(),
                findings: members.iter().map(|finding| finding.id.clone()).collect(),
            });
        }
    }
    chains
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(kind: &str, vector: Option<&str>, asset: &str) -> Finding {
        let (check, key) = match kind.split_once('#') {
            Some((check, key)) => (check, Some(key)),
            None => (kind, None),
        };
        let mut finding = Finding::automated(check, key, kind);
        finding.cvss = vector.map(|vector| vector.parse().unwrap());
        finding.id = format!("{}@{asset}", finding.id);
        finding.asset = Some(asset.to_owned());
        finding
    }

    const HIGH: Option<&str> = Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N");
    const MEDIUM: Option<&str> = Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N");

    #[test]
    fn new_rules_combine_software_debug_pages_and_office_logins() {
        let site = "https://shop.example";
        let office = "net:192.168.1.0/24";
        let findings = vec![
            finding("stack.end-of-life#php", MEDIUM, site),
            finding("exposure.debug-errors#laravel", MEDIUM, site),
            finding("libraries.vulnerable#jquery", MEDIUM, site),
            finding("headers.csp#missing", MEDIUM, site),
            finding("network.smb-signing", HIGH, office),
            finding("network.remote-access#rdp", None, office),
            finding("exposure.files#docker-compose", HIGH, site),
            finding("exposure.files#database-admin", MEDIUM, site),
        ];
        let keys: Vec<String> = correlate(&findings).into_iter().map(|c| c.key).collect();
        assert_eq!(
            keys,
            [
                "credential-exposure".to_owned(),
                format!("unpatched-and-mapped@{site}"),
                format!("script-injection@{site}"),
                format!("office-login-relay@{office}"),
            ]
        );
    }

    #[test]
    fn spoofable_email_and_public_addresses_make_invoice_fraud() {
        let findings = vec![
            finding("email.dmarc#missing", MEDIUM, "dns:shop.example"),
            finding("site.email-addresses", None, "https://shop.example"),
            finding("headers.csp#missing", MEDIUM, "https://shop.example"),
        ];
        let chains = correlate(&findings);
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].key, "invoice-spoofing");
        assert_eq!(
            chains[0].findings,
            [
                "email.dmarc#missing@dns:shop.example",
                "site.email-addresses@https://shop.example"
            ]
        );
        assert_eq!(chains[0].severity(&findings), Severity::Medium);
    }

    #[test]
    fn one_part_alone_is_not_a_chain() {
        let findings = vec![
            finding("email.dmarc#missing", MEDIUM, "dns:shop.example"),
            finding("wordpress.user-list", MEDIUM, "https://shop.example"),
            finding("exposure.files#env", HIGH, "https://shop.example"),
        ];
        assert!(correlate(&findings).is_empty());
    }

    #[test]
    fn fixed_and_dismissed_findings_break_a_chain() {
        let mut findings = vec![
            finding(
                "wordpress.vulnerable#plugin-x",
                HIGH,
                "https://shop.example",
            ),
            finding("wordpress.xmlrpc", MEDIUM, "https://shop.example"),
        ];
        assert_eq!(correlate(&findings).len(), 1);
        findings[1].status = Status::Dismissed;
        assert!(correlate(&findings).is_empty());
        findings[1].status = Status::Open;
        findings[0].presence = Presence::Gone;
        assert!(correlate(&findings).is_empty());
    }

    #[test]
    fn a_wordpress_chain_needs_both_parts_on_one_site() {
        let findings = vec![
            finding("wordpress.vulnerable#core", HIGH, "https://a.example"),
            finding("wordpress.user-list", MEDIUM, "https://b.example"),
        ];
        assert!(correlate(&findings).is_empty());
        let findings = vec![
            finding("wordpress.vulnerable#core", HIGH, "https://a.example"),
            finding("wordpress.user-list", MEDIUM, "https://a.example"),
        ];
        let chains = correlate(&findings);
        assert_eq!(chains[0].key, "wordpress-takeover@https://a.example");
        assert_eq!(chains[0].severity(&findings), Severity::High);
    }

    #[test]
    fn an_informational_key_is_not_a_leaked_credential() {
        let findings = vec![
            finding(
                "scripts.hardcoded-secret#google-api-key",
                None,
                "https://a.example",
            ),
            finding("api.openapi-exposed", None, "https://a.example"),
        ];
        assert!(correlate(&findings).is_empty());
        let findings = vec![
            finding(
                "scripts.hardcoded-secret#stripe-live-secret",
                HIGH,
                "https://a.example",
            ),
            finding("api.openapi-exposed", None, "https://a.example"),
        ];
        assert_eq!(correlate(&findings)[0].key, "credential-exposure");
    }

    #[test]
    fn wave3_attack_chains_correlate_expected_findings() {
        let site = "https://app.example";
        let dom = "dns:example";
        let findings = vec![
            finding("dns.takeover#staging", HIGH, dom),
            finding("cookies.flags#broad-domain", MEDIUM, site),
            finding("cors.arbitrary-origin", HIGH, site),
            finding("api.openapi-exposed", None, site),
            finding("libraries.vulnerable#jquery", MEDIUM, site),
            finding("headers.csp#missing", MEDIUM, site),
            finding("scripts.hydration-leak#internal-address", MEDIUM, site),
            finding("scripts.jwt#no-expiry", MEDIUM, site),
            finding("tls.posture#legacy-protocol", MEDIUM, site),
            finding("forms.hygiene#csrf-missing", MEDIUM, site),
        ];
        let keys: Vec<String> = correlate(&findings).into_iter().map(|c| c.key).collect();
        for expected in [
            "subdomain-session-theft".to_owned(),
            format!("cross-origin-account-takeover@{site}"),
            format!("session-hijack-xss@{site}"),
            format!("ssr-data-leak@{site}"),
            format!("payment-transport-risk@{site}"),
        ] {
            assert!(keys.contains(&expected), "missing {expected} in {keys:?}");
        }
    }
}
