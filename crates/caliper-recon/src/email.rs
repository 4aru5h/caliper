//! SPF, DMARC and DKIM.

use caliper_core::{DomainName, Finding, RecordKind};

use crate::{Answers, Unanswered, Verdict, seen, with_parents};

pub const SPF: &str = "email.spf";
pub const DMARC: &str = "email.dmarc";
pub const DKIM: &str = "email.dkim";
pub const MTA_STS: &str = "dns.mta-sts";
pub const TLSRPT: &str = "dns.tlsrpt";

/// Mail servers give up on an SPF record that needs more lookups than this.
const SPF_LOOKUP_LIMIT: usize = 10;

const SPOOFING: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N";
const PARTIAL_SPOOFING: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N";
const HARDER_SPOOFING: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N";

fn finding(check: &str, key: &str, title: &str, vector: &str) -> Finding {
    Finding {
        cwe: Some(290),
        cvss: vector.parse().ok(),
        ..Finding::automated(check, Some(key), title)
    }
}

// --- SPF ---

pub fn is_spf(record: &str) -> bool {
    let version = record.split(' ').next().unwrap_or_default();
    version.eq_ignore_ascii_case("v=spf1")
}

/// A part of an SPF record, such as `include:example.net` or `-all`.
struct Term<'a> {
    qualifier: char,
    name: String,
    value: &'a str,
}

fn spf_terms(record: &str) -> impl Iterator<Item = Term<'_>> {
    record.split_whitespace().skip(1).map(|term| {
        let (qualifier, rest) = match term.chars().next() {
            Some(sign @ ('+' | '-' | '~' | '?')) => (sign, &term[1..]),
            _ => ('+', term),
        };
        let (name, value) = match rest.find([':', '=', '/']) {
            Some(end) if rest[end..].starts_with('/') => (&rest[..end], ""),
            Some(end) => (&rest[..end], &rest[end + 1..]),
            None => (rest, ""),
        };
        Term {
            qualifier,
            name: name.to_ascii_lowercase(),
            value,
        }
    })
}

/// The other SPF records that this one refers to.
pub fn spf_references(record: &str) -> Vec<String> {
    spf_terms(record)
        .filter(|term| matches!(term.name.as_str(), "include" | "redirect"))
        // `%` marks a name that depends on the message being checked.
        .filter(|term| !term.value.is_empty() && !term.value.contains('%'))
        .map(|term| normalize(term.value))
        .collect()
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn spf_record<'a>(answers: &'a Answers<'_>, name: &str) -> Result<Option<&'a String>, Unanswered> {
    let records = answers.records(name, RecordKind::Txt)?;
    Ok(records.iter().find(|record| is_spf(record)))
}

/// How many lookups a mail server needs, counting to just past the limit.
fn spf_lookups(answers: &Answers<'_>, record: &str) -> Result<usize, Unanswered> {
    let mut records = vec![record.to_owned()];
    let mut count = 0;
    while let Some(record) = records.pop() {
        for term in spf_terms(&record) {
            let name = term.name.as_str();
            if !matches!(name, "include" | "redirect" | "a" | "mx" | "ptr" | "exists") {
                continue;
            }
            count += 1;
            if count > SPF_LOOKUP_LIMIT {
                return Ok(count);
            }
            // An empty or variable name can't be looked up. Mail servers treat
            // the first as an error in the record, not as a missing answer.
            let follow = matches!(name, "include" | "redirect")
                && !term.value.is_empty()
                && !term.value.contains('%');
            if follow && let Some(next) = spf_record(answers, &normalize(term.value))? {
                records.push(next.clone());
            }
        }
    }
    Ok(count)
}

/// What the record says about senders it doesn't list, such as `-`.
fn spf_default(answers: &Answers<'_>, record: &str) -> Result<char, Unanswered> {
    let mut record = record.to_owned();
    for _ in 0..SPF_LOOKUP_LIMIT {
        if let Some(all) = spf_terms(&record).find(|term| term.name == "all") {
            return Ok(all.qualifier);
        }
        let redirect = spf_terms(&record)
            .find(|term| term.name == "redirect" && !term.value.is_empty())
            .map(|term| normalize(term.value));
        match redirect {
            Some(name) if name.contains('%') => return Err(Unanswered),
            Some(name) => match spf_record(answers, &name)? {
                Some(next) => record = next.clone(),
                None => break,
            },
            None => break,
        }
    }
    Ok('?')
}

pub fn check_spf(domain: &DomainName, answers: &Answers<'_>) -> Verdict {
    let name = domain.as_str();
    let records: Vec<_> = answers
        .records(name, RecordKind::Txt)?
        .iter()
        .filter(|record| is_spf(record))
        .collect();
    let reference = "https://www.rfc-editor.org/rfc/rfc7208";

    let [record] = records[..] else {
        let mut finding = if records.is_empty() {
            let mut finding = finding(SPF, "missing", "No SPF Record", PARTIAL_SPOOFING);
            finding.description = "The domain has no SPF record, so receiving mail servers can't tell which servers may send email for it.".into();
            finding.remediation = "Add a TXT record that lists every service that sends your email and ends in `~all`, for example `v=spf1 include:_spf.google.com ~all` for Google Workspace. If the domain never sends email, use `v=spf1 -all`.".into();
            finding.evidence = vec![seen(
                name,
                RecordKind::Txt,
                "There is no record that starts with `v=spf1`",
            )];
            finding
        } else {
            let mut finding = finding(SPF, "multiple", "Several SPF Records", PARTIAL_SPOOFING);
            finding.description = "The domain has more than one SPF record. The standard requires mail servers to treat this as an error, so none of them has any effect.".into();
            finding.remediation = "Combine them into a single record that starts with one `v=spf1` and ends with one `all`.".into();
            finding.evidence = records
                .iter()
                .map(|record| seen(name, RecordKind::Txt, quoted(record)))
                .collect();
            finding
        };
        finding.references = vec![reference.into()];
        return Ok(vec![finding]);
    };

    let evidence = vec![seen(name, RecordKind::Txt, quoted(record))];
    let mut findings = Vec::new();
    match spf_default(answers, record)? {
        '+' => {
            let mut finding = finding(
                SPF,
                "allows-everyone",
                "SPF Record Allows Every Server",
                SPOOFING,
            );
            finding.description = "The SPF record ends in `+all`, which approves every server on the internet to send email for this domain.".into();
            finding.remediation =
                "List the services that send your email, and end the record with `~all` instead."
                    .into();
            findings.push(finding);
        }
        '?' => {
            let mut finding = finding(
                SPF,
                "neutral",
                "SPF Record Takes No Position on Other Servers",
                HARDER_SPOOFING,
            );
            finding.description = "The SPF record has no `all` rule, or ends in `?all`, so it says nothing about servers that aren't on the list.".into();
            finding.remediation = "Check that the record lists every service that sends your email, then end it with `~all`.".into();
            findings.push(finding);
        }
        _ => {}
    }
    if spf_lookups(answers, record)? > SPF_LOOKUP_LIMIT {
        let mut finding = finding(
            SPF,
            "too-many-lookups",
            "SPF Record Needs Too Many Lookups",
            HARDER_SPOOFING,
        );
        finding.description = "Checking the SPF record takes more than 10 DNS lookups. The standard requires mail servers to stop there and treat the record as an error.".into();
        finding.remediation = "Remove services you no longer use. If it is still too long, send some kinds of email from a subdomain with its own SPF record.".into();
        findings.push(finding);
    }
    for finding in &mut findings {
        finding.references = vec![reference.into()];
        finding.evidence.clone_from(&evidence);
    }
    Ok(findings)
}

// --- DMARC ---

pub fn is_dmarc(record: &str) -> bool {
    let version = record.split(';').next().unwrap_or_default();
    let version: String = version.split_whitespace().collect();
    version.eq_ignore_ascii_case("v=DMARC1")
}

fn tag<'a>(record: &'a str, name: &str) -> Option<&'a str> {
    record.split(';').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then_some(value.trim())
    })
}

/// Whether a policy makes mail servers act on fake email. `pct=0` applies it
/// to none of it.
fn enforces(policy: &str, record: &str) -> bool {
    let applied_to_none = tag(record, "pct").is_some_and(|percent| percent.trim() == "0");
    !applied_to_none
        && (policy.eq_ignore_ascii_case("quarantine") || policy.eq_ignore_ascii_case("reject"))
}

pub fn check_dmarc(domain: &DomainName, answers: &Answers<'_>) -> Verdict {
    let reference = "https://www.rfc-editor.org/rfc/rfc7489";
    for parent in with_parents(domain.as_str()) {
        let name = format!("_dmarc.{parent}");
        let records: Vec<_> = answers
            .records(&name, RecordKind::Txt)?
            .iter()
            .filter(|record| is_dmarc(record))
            .collect();
        let evidence = records
            .iter()
            .map(|record| seen(&name, RecordKind::Txt, quoted(record)))
            .collect();
        let mut found = match records[..] {
            [] => continue,
            [record] => {
                let policy = tag(record, "p").unwrap_or("none");
                let for_subdomains = tag(record, "sp").unwrap_or(policy);
                let own = parent == domain.as_str();
                let applied = if own { policy } else { for_subdomains };
                if !enforces(applied, record) {
                    let mut finding = finding(
                        DMARC,
                        "monitor-only",
                        "DMARC Policy Doesn't Block Fake Email",
                        PARTIAL_SPOOFING,
                    );
                    finding.description = "The DMARC policy is `none`, or applies to none of the email (`pct=0`), so mail servers deliver email that fails the checks as if nothing were wrong.".into();
                    finding.remediation = "Add an address to the record's `rua` tag to receive reports. Once they show that your real email passes, change the policy to `p=quarantine`, and later to `p=reject`.".into();
                    finding
                } else if own && !enforces(for_subdomains, record) {
                    let mut finding = finding(
                        DMARC,
                        "subdomains-unprotected",
                        "DMARC Policy Leaves Subdomains Unprotected",
                        HARDER_SPOOFING,
                    );
                    finding.description = "The DMARC record protects the domain itself, but `sp=none` tells mail servers to accept fake email from its subdomains, including ones that don't exist.".into();
                    finding.remediation = "Remove the `sp` tag, so that subdomains get the same protection, or set it to `sp=reject`. First check that no subdomain sends email that fails the checks.".into();
                    finding
                } else {
                    return Ok(Vec::new());
                }
            }
            _ => {
                let mut finding = finding(DMARC, "multiple", "Several DMARC Records", SPOOFING);
                finding.description = "There is more than one DMARC record. The standard requires mail servers to ignore all of them.".into();
                finding.remediation = "Keep one DMARC record and delete the others.".into();
                finding
            }
        };
        found.evidence = evidence;
        found.references = vec![reference.into()];
        return Ok(vec![found]);
    }

    let mut missing = finding(DMARC, "missing", "No DMARC Record", SPOOFING);
    missing.description = "The domain has no DMARC record, so mail servers aren't told what to do with email that only pretends to come from it. Most will deliver it.".into();
    missing.remediation = "Add a TXT record named `_dmarc` with `v=DMARC1; p=none; rua=mailto:you@yourdomain`, using an address that you read. Once the reports show that your real email passes, change the policy to `p=quarantine`, and later to `p=reject`.".into();
    missing.references = vec![reference.into()];
    missing.evidence = vec![seen(
        &format!("_dmarc.{domain}"),
        RecordKind::Txt,
        "There is no record that starts with `v=DMARC1`",
    )];
    Ok(vec![missing])
}

// --- DKIM ---

pub fn dkim_name(selector: &str, domain: &str) -> String {
    format!("{selector}._domainkey.{domain}")
}

/// The public key in a DKIM record, unless it was withdrawn.
pub fn dkim_key(record: &str) -> Option<String> {
    let key: String = tag(record, "p")?.split_whitespace().collect();
    (!key.is_empty()).then_some(key)
}

/// Only judges keys that were found. Not finding one proves nothing.
pub fn check_dkim(domain: &DomainName, answers: &Answers<'_>) -> Verdict {
    /// The shortest encoding of a 1,024-bit RSA key.
    const SHORTEST_1024_BIT_KEY: usize = 212;

    let suffix = format!("._domainkey.{domain}");
    let mut evidence = Vec::new();
    for lookup in answers
        .0
        .iter()
        .filter(|lookup| lookup.name.ends_with(&suffix))
    {
        // An unanswered one has no evidence here, so a weak key that was
        // found earlier is not taken to be fixed.
        let Ok(records) = answers.records(&lookup.name, lookup.kind) else {
            continue;
        };
        for record in records {
            let is_rsa = tag(record, "k").is_none_or(|kind| kind.eq_ignore_ascii_case("rsa"));
            let is_weak = dkim_key(record).is_some_and(|key| key.len() < SHORTEST_1024_BIT_KEY);
            if is_rsa && is_weak {
                evidence.push(seen(&lookup.name, lookup.kind, quoted(record)));
            }
        }
    }
    if evidence.is_empty() {
        return Ok(Vec::new());
    }
    let mut finding = finding(DKIM, "weak-key", "Weak DKIM Key", HARDER_SPOOFING);
    finding.cwe = Some(326);
    finding.description = "A DKIM key is shorter than 1,024 bits. Keys of this size can be broken, which would let someone sign fake email.".into();
    finding.remediation = "Create a new 2,048-bit key with your email provider, publish it under a new name, and then remove the old one.".into();
    finding.references = vec!["https://www.rfc-editor.org/rfc/rfc8301".into()];
    finding.evidence = evidence;
    Ok(vec![finding])
}

// --- MTA-STS & TLS-RPT ---

/// Checks whether a domain that receives email (has MX records) publishes MTA-STS.
pub fn check_mta_sts(domain: &DomainName, answers: &Answers<'_>) -> Verdict {
    if answers.records(domain.as_str(), RecordKind::Mx)?.is_empty() {
        return Ok(Vec::new());
    }
    let name = format!("_mta-sts.{domain}");
    let has_sts = answers.records(&name, RecordKind::Txt)?.iter().any(|r| {
        r.split(';')
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect::<String>()
            .eq_ignore_ascii_case("v=STSv1")
    });
    if has_sts {
        return Ok(Vec::new());
    }
    let mut finding = Finding::automated(MTA_STS, Some("missing"), "No MTA-STS Record");
    finding.description = "The domain receives email (has MX records) but has no MTA-STS TXT record, so sending mail servers are not required to enforce TLS when delivering mail.".into();
    finding.remediation = "Publish an MTA-STS policy at `https://mta-sts.<domain>/.well-known/mta-sts.txt` and add a TXT record at `_mta-sts` with `v=STSv1; id=<timestamp>`.".into();
    finding.references = vec!["https://www.rfc-editor.org/rfc/rfc8461".into()];
    finding.evidence = vec![seen(
        &name,
        RecordKind::Txt,
        "There is no record that starts with `v=STSv1`",
    )];
    Ok(vec![finding])
}

/// Checks whether a domain that receives email (has MX records) publishes SMTP TLS Reporting.
pub fn check_tlsrpt(domain: &DomainName, answers: &Answers<'_>) -> Verdict {
    if answers.records(domain.as_str(), RecordKind::Mx)?.is_empty() {
        return Ok(Vec::new());
    }
    let name = format!("_smtp._tls.{domain}");
    let has_rpt = answers.records(&name, RecordKind::Txt)?.iter().any(|r| {
        r.split(';')
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect::<String>()
            .eq_ignore_ascii_case("v=TLSRPTv1")
    });
    if has_rpt {
        return Ok(Vec::new());
    }
    let mut finding = Finding::automated(TLSRPT, Some("missing"), "No SMTP TLS-RPT Record");
    finding.description = "The domain receives email but has no TLS-RPT record, so sending mail servers cannot report TLS negotiation failures.".into();
    finding.remediation =
        "Add a TXT record at `_smtp._tls` such as `v=TLSRPTv1; rua=mailto:tls-reports@yourdomain`."
            .into();
    finding.references = vec!["https://www.rfc-editor.org/rfc/rfc8460".into()];
    finding.evidence = vec![seen(
        &name,
        RecordKind::Txt,
        "There is no record that starts with `v=TLSRPTv1`",
    )];
    Ok(vec![finding])
}

fn quoted(record: &str) -> String {
    let short: String = record.chars().take(400).collect();
    let dots = if short.len() < record.len() {
        "..."
    } else {
        ""
    };
    format!("`{}{dots}`", short.replace('`', "'"))
}
