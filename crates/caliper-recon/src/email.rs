//! SPF, DMARC and DKIM.

use caliper_core::{DomainName, Evidence, Finding, Location, RecordKind, WebAnswer};

use crate::{Answers, Unanswered, Verdict, seen, with_parents};

pub const SPF: &str = "email.spf";
pub const DMARC: &str = "email.dmarc";
pub const DKIM: &str = "email.dkim";
pub const MTA_STS: &str = "dns.mta-sts";
pub const MTA_STS_POLICY: &str = "dns.mta-sts-policy";
pub const TLSRPT: &str = "dns.tlsrpt";
pub const BIMI: &str = "email.bimi";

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

/// Lists that the record includes, or redirects to, that have no SPF
/// record. RFC 7208 makes this a permanent error, so mail servers stop
/// checking. Names whose answer is missing are left out, as nothing can be
/// said about them.
fn spf_broken(answers: &Answers<'_>, record: &str) -> Vec<String> {
    let mut broken = Vec::new();
    let mut visited: Vec<String> = Vec::new();
    let mut records = vec![record.to_owned()];
    while let Some(record) = records.pop() {
        for name in spf_references(&record) {
            if visited.contains(&name) || visited.len() >= SPF_LOOKUP_LIMIT {
                continue;
            }
            visited.push(name.clone());
            match spf_record(answers, &name) {
                Ok(Some(next)) => records.push(next.clone()),
                Ok(None) => broken.push(name),
                Err(Unanswered) => {}
            }
        }
    }
    broken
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
            finding.evidence = vec![seen(
                name,
                RecordKind::Txt,
                "There is no record that starts with `v=spf1`",
            )];
            finding
        } else {
            let mut finding = finding(SPF, "multiple", "Several SPF Records", PARTIAL_SPOOFING);
            finding.description = "The domain has more than one SPF record. The standard requires mail servers to treat this as an error, so none of them has any effect.".into();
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
        findings.push(finding);
    }
    let broken = spf_broken(answers, record);
    if !broken.is_empty() {
        let mut finding = finding(
            SPF,
            "broken-include",
            "SPF Record Includes Lists That Don't Exist",
            HARDER_SPOOFING,
        );
        finding.description = format!(
            "The SPF record includes or redirects to {}, which has no SPF record. The standard makes this a permanent error, so mail servers that follow it stop checking, and some reject the company's real email.",
            broken
                .iter()
                .map(|name| format!("`{name}`"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        finding.references = vec![reference.into()];
        finding.evidence.clone_from(&evidence);
        for name in &broken {
            finding.evidence.push(seen(
                name,
                RecordKind::Txt,
                "Has no record that starts with `v=spf1`",
            ));
        }
        findings.push(finding);
    }
    // RFC 7208 4.6.4: more than 2 lookups that find nothing is an error.
    let void: Vec<&String> = broken
        .iter()
        .filter(|name| {
            answers
                .records(name, RecordKind::Txt)
                .is_ok_and(<[String]>::is_empty)
        })
        .collect();
    if void.len() > 2 {
        let mut finding = finding(
            SPF,
            "void-lookups",
            "SPF Record Has Too Many Lookups That Find Nothing",
            HARDER_SPOOFING,
        );
        finding.description = format!(
            "Checking the SPF record asks DNS about {} names that don't exist or have no records. The standard lets mail servers stop after 2 such lookups and treat the record as an error.",
            void.len()
        );
        findings.push(finding);
    }
    // `ip4:` ranges of /8 or wider approve millions of addresses.
    let broad: Vec<String> = spf_terms(record)
        .filter(|term| term.qualifier != '-' && matches!(term.name.as_str(), "ip4" | "ip6"))
        .filter_map(|term| {
            let raw = record.split_whitespace().find(|t| {
                t.trim_start_matches(['+', '~', '?'])
                    .to_ascii_lowercase()
                    .starts_with(&format!("{}:", term.name))
            })?;
            let prefix: u8 = raw.rsplit_once('/')?.1.parse().ok()?;
            let limit = if term.name == "ip4" { 8 } else { 16 };
            (prefix <= limit).then(|| format!("`{raw}`"))
        })
        .collect();
    if !broad.is_empty() {
        let mut finding = finding(
            SPF,
            "broad-range",
            "SPF Record Approves Huge Address Ranges",
            SPOOFING,
        );
        finding.description = format!(
            "The SPF record approves {}, which covers millions of addresses run by many companies. Anyone who controls one of them can send email that passes SPF for this domain.",
            broad.join(", ")
        );
        findings.push(finding);
    }
    for finding in &mut findings {
        finding.references = vec![reference.into()];
        if finding.evidence.is_empty() {
            finding.evidence.clone_from(&evidence);
        }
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
                    finding
                } else if own && !enforces(for_subdomains, record) {
                    let mut finding = finding(
                        DMARC,
                        "subdomains-unprotected",
                        "DMARC Policy Leaves Subdomains Unprotected",
                        HARDER_SPOOFING,
                    );
                    finding.description = "The DMARC record protects the domain itself, but `sp=none` tells mail servers to accept fake email from its subdomains, including ones that don't exist.".into();
                    finding
                } else {
                    return Ok(Vec::new());
                }
            }
            _ => {
                let mut finding = finding(DMARC, "multiple", "Several DMARC Records", SPOOFING);
                finding.description = "There is more than one DMARC record. The standard requires mail servers to ignore all of them.".into();
                finding
            }
        };
        found.evidence = evidence;
        found.references = vec![reference.into()];
        return Ok(vec![found]);
    }

    let mut missing = finding(DMARC, "missing", "No DMARC Record", SPOOFING);
    missing.description = "The domain has no DMARC record, so mail servers aren't told what to do with email that only pretends to come from it. Most will deliver it.".into();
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

/// Whether the domain's DMARC record makes mail servers block or quarantine
/// all fake email: the condition for inboxes to show a BIMI logo.
fn dmarc_enforced(domain: &DomainName, answers: &Answers<'_>) -> Result<bool, Unanswered> {
    let name = format!("_dmarc.{domain}");
    let records = answers.records(&name, RecordKind::Txt)?;
    let mut dmarc = records.iter().filter(|record| is_dmarc(record));
    let (Some(record), None) = (dmarc.next(), dmarc.next()) else {
        return Ok(false);
    };
    let policy = tag(record, "p").unwrap_or("none");
    let partial = tag(record, "pct").is_some_and(|percent| percent.trim() != "100");
    Ok(enforces(policy, record) && !partial)
}

pub fn bimi_name(domain: &str) -> String {
    format!("default._bimi.{domain}")
}

/// BIMI, the record that lets inboxes show the company's logo beside its
/// email. Having none isn't reported: it is optional.
pub fn check_bimi(domain: &DomainName, answers: &Answers<'_>) -> Verdict {
    let name = bimi_name(domain.as_str());
    let records = answers.records(&name, RecordKind::Txt)?;
    let Some(record) = records.iter().find(|record| {
        record
            .split(';')
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect::<String>()
            .eq_ignore_ascii_case("v=BIMI1")
    }) else {
        return Ok(Vec::new());
    };
    let logo = tag(record, "l").unwrap_or_default();
    let certificate = tag(record, "a").unwrap_or_default();
    // An empty record says that the domain has no logo on purpose.
    if logo.is_empty() && certificate.is_empty() {
        return Ok(Vec::new());
    }
    let reference = "https://bimigroup.org/implementation-guide/";
    let evidence = vec![seen(&name, RecordKind::Txt, quoted(record))];
    let logo_ok = logo.to_ascii_lowercase().starts_with("https://")
        && logo.to_ascii_lowercase().ends_with(".svg");
    let mut finding = if !logo_ok {
        let mut finding = Finding::automated(BIMI, Some("invalid"), "BIMI Record Is Invalid");
        finding.description = "The BIMI record doesn't point to the logo as an `https://` address of an SVG file, so inboxes ignore it.".into();
        finding
    } else if !dmarc_enforced(domain, answers)? {
        let mut finding = Finding::automated(
            BIMI,
            Some("unenforced"),
            "BIMI Logo Can't Be Shown Without an Enforced DMARC Policy",
        );
        finding.description = "The domain publishes a BIMI logo, but its DMARC policy doesn't quarantine or reject all fake email. Inboxes show the logo only for domains that do, so it isn't shown.".into();
        finding
    } else {
        return Ok(Vec::new());
    };
    finding.references = vec![reference.into()];
    finding.evidence = evidence;
    Ok(vec![finding])
}

/// An MTA-STS policy, as RFC 8461 defines it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub version: Option<String>,
    pub mode: Option<String>,
    pub max_age: Option<u64>,
    pub mx: Vec<String>,
}

pub fn parse_policy(text: &str) -> Policy {
    let mut policy = Policy::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "version" => policy.version = Some(value.to_owned()),
            "mode" => policy.mode = Some(value.to_ascii_lowercase()),
            "max_age" => policy.max_age = value.parse().ok(),
            "mx" => policy.mx.push(value.to_ascii_lowercase()),
            _ => {}
        }
    }
    policy
}

/// Whether an MX host matches a policy's pattern, such as `*.example.com`.
/// A wildcard stands for exactly one label.
fn mx_matches(pattern: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let pattern = pattern.trim_end_matches('.');
    match pattern.strip_prefix("*.") {
        Some(rest) => host
            .split_once('.')
            .is_some_and(|(label, parent)| !label.is_empty() && parent == rest),
        None => host == pattern,
    }
}

/// The MTA-STS policy file, when the domain says it has one.
pub fn check_mta_sts_policy(
    domain: &DomainName,
    answers: &Answers<'_>,
    web: &[WebAnswer],
) -> Verdict {
    let name = format!("_mta-sts.{domain}");
    let has_sts = answers.records(&name, RecordKind::Txt)?.iter().any(|r| {
        r.split(';')
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect::<String>()
            .eq_ignore_ascii_case("v=STSv1")
    });
    if !has_sts {
        return Ok(Vec::new());
    }
    let host = format!("mta-sts.{domain}");
    let Some(answer) = web.iter().find(|answer| {
        answer.url.host_str() == Some(host.as_str())
            && answer.url.path() == "/.well-known/mta-sts.txt"
    }) else {
        // The file wasn't asked for. Findings about it stay unchecked, as
        // they were seen at its address, which this check didn't answer.
        return Ok(Vec::new());
    };
    let reference = "https://www.rfc-editor.org/rfc/rfc8461";
    let at = |detail: String| Evidence::automated(Location::Web(answer.url.clone()), detail);
    let mut finding = if !answer.answered() || answer.status != 200 {
        let why = match (&answer.error, answer.status) {
            (Some(error), _) => error.clone(),
            (None, status) => format!("it answered with HTTP {status}"),
        };
        let mut finding = Finding::automated(
            MTA_STS_POLICY,
            Some("unreachable"),
            "MTA-STS Policy Can't Be Fetched",
        );
        finding.description = format!(
            "The domain says it has an MTA-STS policy, but the policy file at {} can't be fetched: {why}. Mail servers then treat the domain as having no policy, and may deliver its email without encryption.",
            answer.url
        );
        finding.evidence = vec![at(format!("Not fetched: {why}"))];
        finding
    } else {
        let policy = parse_policy(answer.text.as_deref().unwrap_or_default());
        let mode = policy.mode.as_deref().unwrap_or_default();
        let valid = policy.version.as_deref() == Some("STSv1")
            && matches!(mode, "enforce" | "testing" | "none")
            && policy.max_age.is_some_and(|age| age <= 31_557_600)
            && (mode == "none" || !policy.mx.is_empty());
        if !valid {
            let mut finding =
                Finding::automated(MTA_STS_POLICY, Some("invalid"), "MTA-STS Policy Is Invalid");
            finding.description = "The MTA-STS policy file is missing a required line, such as `version: STSv1`, a `mode`, a `max_age` of at most a year, or the `mx` lines. Mail servers ignore a policy they can't read.".into();
            finding.evidence = vec![at(
                "The policy can't be read as RFC 8461 requires".to_owned()
            )];
            finding
        } else if mode != "enforce" {
            let mut finding = Finding::automated(
                MTA_STS_POLICY,
                Some("testing"),
                "MTA-STS Policy Doesn't Enforce Encryption",
            );
            finding.description = format!(
                "The MTA-STS policy is in `{mode}` mode, so mail servers deliver the domain's email even when its encryption can't be checked. Someone who can intercept the connection could then read or change it."
            );
            finding.evidence = vec![at(format!("`mode: {mode}`"))];
            finding
        } else {
            let hosts: Vec<String> = answers
                .records(domain.as_str(), RecordKind::Mx)?
                .iter()
                .filter_map(|record| record.split_whitespace().last())
                .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
                .filter(|host| !host.is_empty())
                .collect();
            let unlisted: Vec<&String> = hosts
                .iter()
                .filter(|host| !policy.mx.iter().any(|pattern| mx_matches(pattern, host)))
                .collect();
            if unlisted.is_empty() {
                return Ok(Vec::new());
            }
            let mut finding = finding(
                MTA_STS_POLICY,
                "mx-mismatch",
                "MTA-STS Policy Doesn't Name the Mail Servers",
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L",
            );
            finding.cwe = Some(1188);
            let names: Vec<String> = unlisted.iter().map(|host| format!("`{host}`")).collect();
            finding.description = format!(
                "The MTA-STS policy enforces encryption, but doesn't list the mail server {}. Mail servers that follow the policy refuse to deliver to a server it doesn't list, so some of the company's email may not arrive.",
                names.join(", ")
            );
            finding.evidence = vec![
                at(format!("Lists `{}`", policy.mx.join("`, `"))),
                seen(
                    domain.as_str(),
                    RecordKind::Mx,
                    format!("Mail goes to {}", names.join(", ")),
                ),
            ];
            finding
        }
    };
    finding.references = vec![reference.into()];
    Ok(vec![finding])
}
