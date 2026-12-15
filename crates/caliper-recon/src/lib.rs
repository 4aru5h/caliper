//! Passive checks of a domain: who may send email as it, how its DNS is
//! protected, and which subdomains are publicly known.
//!
//! Only public sources are asked: the computer's DNS resolver, and a log of
//! issued certificates. Nothing is sent to the domain's own servers, and the
//! subdomains found are listed but never contacted.

mod certificates;
mod email;
mod resolver;

use caliper_core::RecordKind;
use caliper_core::{DnsAnswer, DnsLookup, DomainName, Evidence, Finding, Location, ReconSnapshot};
use chrono::Utc;
use thiserror::Error;

pub use certificates::CertificateLog;
pub use resolver::{Resolve, SystemResolver};

/// Selectors that common email services use for DKIM.
const COMMON_SELECTORS: &[&str] = &[
    "google",
    "selector1",
    "selector2",
    "default",
    "dkim",
    "mail",
    "k1",
    "k2",
    "k3",
    "s1",
    "s2",
    "zoho",
    "zmail",
    "protonmail",
    "fm1",
];

/// Lookups made to follow the lists that an SPF record includes. Mail servers
/// stop at 10.
const MAX_SPF_LOOKUPS: usize = 20;

const MAX_SUBDOMAINS: usize = 500;

#[derive(Debug, Error)]
pub enum ReconError {
    #[error("there is no domain called {0}")]
    NoSuchDomain(DomainName),
    #[error("the DNS server didn't answer; check the internet connection and try again")]
    NoAnswers,
    #[error("could not read this computer's DNS settings: {0}")]
    Resolver(String),
    #[error("could not prepare the certificate lookup: {0}")]
    Http(#[from] reqwest::Error),
    #[error("\"{0}\" is not a DKIM selector")]
    InvalidSelector(String),
}

/// Checks what the user typed, such as `selector1`.
pub fn parse_selector(text: &str) -> Result<String, ReconError> {
    let selector = text.trim().to_ascii_lowercase();
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    if selector.len() <= 120 && selector.split('.').all(label_ok) {
        Ok(selector)
    } else {
        Err(ReconError::InvalidSelector(text.trim().to_owned()))
    }
}

/// Looks the domain up and evaluates the answers.
///
/// Without `certificates`, subdomains aren't looked up.
pub async fn recon(
    domain: &DomainName,
    selectors: &[String],
    resolver: &impl Resolve,
    certificates: Option<&CertificateLog>,
) -> Result<(ReconSnapshot, Vec<Finding>), ReconError> {
    let started_at = Utc::now();
    let mut questions = Questions {
        resolver,
        lookups: Vec::new(),
    };
    let name = domain.as_str();

    for kind in [RecordKind::Txt, RecordKind::Ns, RecordKind::Mx] {
        questions.ask(name, kind).await;
    }
    let answers = || questions.lookups.iter().map(|lookup| &lookup.answer);
    // Stop before waiting for many more questions that won't be answered.
    if answers().all(|answer| *answer == DnsAnswer::Failed) {
        return Err(ReconError::NoAnswers);
    }
    if answers().any(|answer| *answer == DnsAnswer::NoSuchName) {
        return Err(ReconError::NoSuchDomain(domain.clone()));
    }

    for parent in with_parents(name) {
        let dmarc = format!("_dmarc.{parent}");
        if let DnsAnswer::Records(records) = questions.ask(&dmarc, RecordKind::Txt).await
            && records.iter().any(|record| email::is_dmarc(record))
        {
            break;
        }
    }
    for parent in with_parents(name) {
        if let DnsAnswer::Records(_) = questions.ask(parent, RecordKind::Caa).await {
            break;
        }
    }
    questions.ask(name, RecordKind::Ds).await;
    questions.follow_spf(name).await;
    questions
        .ask(&format!("_mta-sts.{name}"), RecordKind::Txt)
        .await;
    questions
        .ask(&format!("_smtp._tls.{name}"), RecordKind::Txt)
        .await;

    let mut dkim_selectors = Vec::new();
    let common = COMMON_SELECTORS
        .iter()
        .map(|selector| (*selector).to_owned());
    for selector in selectors.iter().cloned().chain(common) {
        if dkim_selectors.contains(&selector) {
            continue;
        }
        let key = email::dkim_name(&selector, name);
        if let DnsAnswer::Records(records) = questions.ask(&key, RecordKind::Txt).await
            && records
                .iter()
                .any(|record| email::dkim_key(record).is_some())
        {
            dkim_selectors.push(selector);
        }
    }

    let mut coverage_warnings = Vec::new();
    let unanswered = questions
        .lookups
        .iter()
        .filter(|lookup| lookup.answer == DnsAnswer::Failed)
        .count();
    if unanswered > 0 {
        let noun = if unanswered == 1 {
            "question"
        } else {
            "questions"
        };
        coverage_warnings.push(format!(
            "The DNS server didn't answer {unanswered} {noun}, so some checks may be incomplete."
        ));
    }
    if dkim_selectors.is_empty() {
        coverage_warnings.push(
            "No DKIM signing key was found under the names that common email services use. \
             This doesn't show that email is unsigned, as the key can have any name."
                .to_owned(),
        );
    }
    let mut subdomains = match certificates {
        None => Vec::new(),
        Some(log) => log.subdomains(domain).await.unwrap_or_else(|warning| {
            coverage_warnings.push(warning);
            Vec::new()
        }),
    };
    if subdomains.len() > MAX_SUBDOMAINS {
        coverage_warnings.push(format!(
            "Only the first {MAX_SUBDOMAINS} of {} known subdomains are listed.",
            subdomains.len()
        ));
        subdomains.truncate(MAX_SUBDOMAINS);
    }

    let mut snapshot = ReconSnapshot {
        started_at,
        finished_at: Utc::now(),
        lookups: questions.lookups,
        dkim_selectors,
        subdomains,
        inconclusive: Vec::new(),
        coverage_warnings,
    };
    let (findings, inconclusive) = evaluate(domain, &snapshot);
    snapshot.inconclusive = inconclusive;
    Ok((snapshot, findings))
}

/// Judges the answers. Also returns the checks for which an answer that
/// matters is missing.
fn evaluate(domain: &DomainName, scan: &ReconSnapshot) -> (Vec<Finding>, Vec<String>) {
    let answers = Answers(&scan.lookups);
    let mut findings = Vec::new();
    let mut inconclusive = Vec::new();
    let checks: [(&str, Verdict); 7] = [
        (email::SPF, email::check_spf(domain, &answers)),
        (email::DMARC, email::check_dmarc(domain, &answers)),
        (email::DKIM, email::check_dkim(domain, &answers)),
        (email::MTA_STS, email::check_mta_sts(domain, &answers)),
        (email::TLSRPT, email::check_tlsrpt(domain, &answers)),
        (CAA, check_caa(domain, &answers)),
        (DNSSEC, check_dnssec(domain, &answers)),
    ];
    for (check, verdict) in checks {
        match verdict {
            Ok(found) => findings.extend(found),
            Err(Unanswered) => inconclusive.push(check.to_owned()),
        }
    }
    (findings, inconclusive)
}

const CAA: &str = "dns.caa";
const DNSSEC: &str = "dns.dnssec";

/// A question that matters to a check wasn't answered.
struct Unanswered;

type Verdict = Result<Vec<Finding>, Unanswered>;

struct Answers<'a>(&'a [DnsLookup]);

impl Answers<'_> {
    /// The records with this name, or none if there are none.
    fn records(&self, name: &str, kind: RecordKind) -> Result<&[String], Unanswered> {
        let lookup = self
            .0
            .iter()
            .find(|lookup| lookup.name == name && lookup.kind == kind);
        match lookup.map(|lookup| &lookup.answer) {
            Some(DnsAnswer::Records(records)) => Ok(records),
            Some(DnsAnswer::NoRecords | DnsAnswer::NoSuchName) => Ok(&[]),
            Some(DnsAnswer::Failed) | None => Err(Unanswered),
        }
    }
}

fn check_caa(domain: &DomainName, answers: &Answers<'_>) -> Verdict {
    for parent in with_parents(domain.as_str()) {
        if !answers.records(parent, RecordKind::Caa)?.is_empty() {
            return Ok(Vec::new());
        }
    }
    let mut finding = Finding::automated(CAA, None, "No CAA Record");
    finding.description = "The domain has no CAA record, so any certificate authority may issue a certificate for it.".into();
    finding.remediation = "Add a CAA record that names the certificate authorities you use, for example `0 issue \"letsencrypt.org\"`. List all of them, including those used by your hosting or CDN provider, or renewals will fail.".into();
    finding.references = vec!["https://www.rfc-editor.org/rfc/rfc8659".into()];
    finding.evidence = vec![seen(
        domain.as_str(),
        RecordKind::Caa,
        "There is no CAA record",
    )];
    Ok(vec![finding])
}

fn check_dnssec(domain: &DomainName, answers: &Answers<'_>) -> Verdict {
    let name = domain.as_str();
    // Only the top of a zone is signed by itself. A name without its own name
    // servers is covered by the domain above it.
    if answers.records(name, RecordKind::Ns)?.is_empty()
        || !answers.records(name, RecordKind::Ds)?.is_empty()
    {
        return Ok(Vec::new());
    }
    let mut finding = Finding::automated(DNSSEC, None, "DNSSEC Is Not Enabled");
    finding.description =
        "The domain has no DS record, so resolvers can't check that its DNS answers are genuine."
            .into();
    finding.remediation = "Turn on DNSSEC with your DNS provider, then add the DS record it gives you at your domain registrar. Follow the provider's steps in order, as a wrong DS record takes the domain offline.".into();
    finding.references = vec!["https://www.rfc-editor.org/rfc/rfc9364".into()];
    finding.evidence = vec![seen(name, RecordKind::Ds, "There is no DS record")];
    Ok(vec![finding])
}

fn seen(name: &str, kind: RecordKind, detail: impl Into<String>) -> Evidence {
    let name = name.to_owned();
    Evidence::automated(Location::Dns { name, kind }, detail)
}

/// The name and each one above it, except for top-level domains.
///
/// This can include a shared suffix such as `co.in`. Asking about it is
/// harmless, and email servers do the same.
fn with_parents(name: &str) -> impl Iterator<Item = &str> {
    let parents = std::iter::successors(Some(name), |name| Some(name.split_once('.')?.1));
    parents.take_while(|name| name.contains('.')).take(8)
}

struct Questions<'a, R> {
    resolver: &'a R,
    lookups: Vec<DnsLookup>,
}

impl<R: Resolve> Questions<'_, R> {
    /// Looks a name up, unless that was done before.
    async fn ask(&mut self, name: &str, kind: RecordKind) -> DnsAnswer {
        let known = self
            .lookups
            .iter()
            .find(|lookup| lookup.name == name && lookup.kind == kind);
        if let Some(known) = known {
            return known.answer.clone();
        }
        let answer = self.resolver.lookup(name, kind).await;
        self.lookups.push(DnsLookup {
            name: name.to_owned(),
            kind,
            answer: answer.clone(),
        });
        answer
    }

    async fn follow_spf(&mut self, name: &str) {
        let mut names = vec![name.to_owned()];
        let mut asked = 0;
        while let Some(name) = names.pop()
            && asked < MAX_SPF_LOOKUPS
        {
            asked += 1;
            if let DnsAnswer::Records(records) = self.ask(&name, RecordKind::Txt).await {
                for record in records.iter().filter(|record| email::is_spf(record)) {
                    names.extend(email::spf_references(record));
                }
                // Other kinds of record for the same name, such as CAA records of a
                // parent domain, don't count.
                let asked = |name: &String| {
                    let txt = |lookup: &&DnsLookup| lookup.kind == RecordKind::Txt;
                    self.lookups
                        .iter()
                        .filter(txt)
                        .any(|lookup| lookup.name == *name)
                };
                names.retain(|name| !asked(name));
            }
        }
    }
}

#[cfg(test)]
mod tests;
