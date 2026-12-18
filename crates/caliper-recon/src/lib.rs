//! Checks of a domain: who may send email as it, how its DNS is protected,
//! which subdomains are publicly known, and whether any of them point to a
//! service that no longer holds them.
//!
//! By default only public sources are asked: the computer's DNS resolver, and
//! public lists of issued certificates. The one exception is the domain's
//! MTA-STS policy, a file it publishes for every mail server to read. Visiting
//! subdomains, and asking DNS about lookalike domains, happen only when
//! [`Reach`] allows them. See [`web`] for every request that is sent.

mod certificates;
mod email;
mod lookalikes;
mod resolver;
mod subdomains;
mod takeover;
mod web;

use caliper_core::RecordKind;
use caliper_core::{DnsAnswer, DnsLookup, DomainName, Evidence, Finding, Location, ReconSnapshot};
use chrono::Utc;
use thiserror::Error;
use tokio::sync::Semaphore;

pub use certificates::CertificateLog;
pub use lookalikes::registered;
pub use resolver::{Resolve, SystemResolver};
pub use web::WebClient;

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

/// DNS questions in flight at once.
pub const MAX_DNS_IN_FLIGHT: usize = 16;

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

/// What a domain check may do beyond asking DNS about the domain itself.
#[derive(Default, Clone, Copy)]
pub struct Reach<'a> {
    /// Look subdomains up in public lists of certificates.
    pub certificates: Option<&'a CertificateLog>,
    /// Use these subdomains instead, such as those of an earlier check.
    pub known_subdomains: Option<&'a [String]>,
    /// Fetch the domain's MTA-STS policy, and visit subdomains as allowed
    /// below. Without it, nothing is sent to the domain's web servers.
    pub web: Option<&'a WebClient>,
    /// Visit subdomains whose alias points to a hosting service, to see
    /// whether the service shows its page for an unclaimed address.
    pub check_takeovers: bool,
    /// Visit every subdomain found, and read its certificate.
    pub include_subdomains: bool,
    /// Ask DNS about a few names that look like the domain.
    pub lookalikes: bool,
}

/// How many subdomains are visited with `include_subdomains`.
pub const MAX_VISITED: usize = 50;

/// Looks the domain up and evaluates the answers.
///
/// Without `certificates`, subdomains aren't looked up.
pub async fn recon(
    domain: &DomainName,
    selectors: &[String],
    resolver: &impl Resolve,
    certificates: Option<&CertificateLog>,
) -> Result<(ReconSnapshot, Vec<Finding>), ReconError> {
    let reach = Reach {
        certificates,
        ..Reach::default()
    };
    recon_with(domain, selectors, resolver, reach).await
}

/// [`recon`], doing what `reach` allows.
pub async fn recon_with(
    domain: &DomainName,
    selectors: &[String],
    resolver: &impl Resolve,
    reach: Reach<'_>,
) -> Result<(ReconSnapshot, Vec<Finding>), ReconError> {
    let started_at = Utc::now();
    let limit = Semaphore::new(MAX_DNS_IN_FLIGHT);
    let mut questions = Questions {
        resolver,
        limit: &limit,
        lookups: Vec::new(),
        since: 0,
    };
    let name = domain.as_str();

    // Whether the domain exists at all: three questions at once.
    let apex = [RecordKind::Txt, RecordKind::Ns, RecordKind::Mx];
    questions
        .ask_many(apex.iter().map(|kind| (name.to_owned(), *kind)).collect())
        .await;
    let answers = || questions.lookups.iter().map(|lookup| &lookup.answer);
    // Stop before waiting for many more questions that won't be answered.
    if answers().all(|answer| *answer == DnsAnswer::Failed) {
        return Err(ReconError::NoAnswers);
    }
    if answers().any(|answer| *answer == DnsAnswer::NoSuchName) {
        return Err(ReconError::NoSuchDomain(domain.clone()));
    }

    // Everything else about the domain, side by side, and the certificate
    // lists meanwhile. Walks that stop at the first answer (DMARC and CAA up
    // the parents, SPF's includes) stay in order within themselves. Each
    // part's answers are added in the order a one-at-a-time check asks them,
    // so `lookups` doesn't depend on which answer came first.
    let mut dkim_wanted: Vec<String> = Vec::new();
    let common = COMMON_SELECTORS
        .iter()
        .map(|selector| (*selector).to_owned());
    for selector in selectors.iter().cloned().chain(common) {
        if !dkim_wanted.contains(&selector) {
            dkim_wanted.push(selector);
        }
    }
    let mut flat = vec![
        (format!("_mta-sts.{name}"), RecordKind::Txt),
        (format!("_smtp._tls.{name}"), RecordKind::Txt),
        (email::bimi_name(name), RecordKind::Txt),
    ];
    flat.extend(
        dkim_wanted
            .iter()
            .map(|selector| (email::dkim_name(selector, name), RecordKind::Txt)),
    );
    let mut dmarc = questions.fork();
    let mut caa = questions.fork();
    let mut ds = questions.fork();
    let mut spf = questions.fork();
    let mut rest = questions.fork();
    let dns = futures_util::future::join5(
        async move {
            for parent in with_parents(name) {
                let record = format!("_dmarc.{parent}");
                if let DnsAnswer::Records(records) = dmarc.ask(&record, RecordKind::Txt).await
                    && records.iter().any(|record| email::is_dmarc(record))
                {
                    break;
                }
            }
            dmarc.added()
        },
        async move {
            for parent in with_parents(name) {
                if let DnsAnswer::Records(_) = caa.ask(parent, RecordKind::Caa).await {
                    break;
                }
            }
            caa.added()
        },
        async move {
            ds.ask(name, RecordKind::Ds).await;
            ds.added()
        },
        async move {
            spf.follow_spf(name).await;
            spf.added()
        },
        async move {
            rest.ask_many(flat).await;
            rest.added()
        },
    );
    let certificates = async {
        match (reach.known_subdomains, reach.certificates) {
            (Some(known), _) => Ok((known.to_vec(), None, None)),
            (None, None) => Ok((Vec::new(), None, None)),
            (None, Some(log)) => log.subdomains(domain).await,
        }
    };
    let ((dmarc, caa, ds, spf, flat), listed) = futures_util::future::join(dns, certificates).await;
    for part in [dmarc, caa, ds, spf, flat] {
        questions.absorb(part);
    }
    let mta_sts = questions
        .known(&format!("_mta-sts.{name}"), RecordKind::Txt)
        .unwrap_or(DnsAnswer::Failed);

    let mut dkim_selectors = Vec::new();
    for selector in dkim_wanted {
        let key = email::dkim_name(&selector, name);
        if let Some(DnsAnswer::Records(records)) = questions.known(&key, RecordKind::Txt)
            && records
                .iter()
                .any(|record| email::dkim_key(record).is_some())
        {
            dkim_selectors.push(selector);
        }
    }

    let mut coverage_warnings = Vec::new();
    let (mut subdomains, cert_summary) = match listed {
        Ok((names, summary, note)) => {
            coverage_warnings.extend(note);
            (names, summary)
        }
        Err(warning) => {
            coverage_warnings.push(warning);
            (Vec::new(), None)
        }
    };
    if subdomains.len() > MAX_SUBDOMAINS {
        coverage_warnings.push(format!(
            "Only the first {MAX_SUBDOMAINS} of {} known subdomains are listed.",
            subdomains.len()
        ));
        subdomains.truncate(MAX_SUBDOMAINS);
    }

    // Where subdomains point, to find aliases left behind. DNS only.
    let aliased: Vec<(String, RecordKind)> = subdomains
        .iter()
        .take(takeover::MAX_SUBDOMAINS)
        .map(|subdomain| (subdomain.clone(), RecordKind::Cname))
        .collect();
    if subdomains.len() > takeover::MAX_SUBDOMAINS {
        coverage_warnings.push(format!(
            "Only the first {} subdomains were checked for aliases to services that no longer hold them.",
            takeover::MAX_SUBDOMAINS
        ));
    }
    // Lookalike names are asked meanwhile, as nothing depends on them.
    let lookalikes_wanted: Vec<(String, RecordKind)> = if reach.lookalikes {
        let candidates = lookalikes::candidates(domain);
        let mut asked: Vec<(String, RecordKind)> = lookalikes::endings(&candidates)
            .iter()
            .map(|ending| (lookalikes::wildcard_probe(ending), RecordKind::A))
            .collect();
        for candidate in &candidates {
            asked.push((candidate.clone(), RecordKind::A));
            asked.push((candidate.clone(), RecordKind::Mx));
        }
        asked
    } else {
        Vec::new()
    };
    let mut lookalike_questions = questions.fork();
    let lookalike_answers = async move {
        lookalike_questions.ask_many(lookalikes_wanted).await;
        lookalike_questions.added()
    };
    let mut alias_questions = questions.fork();
    let alias_answers = async {
        alias_questions.ask_many(aliased).await;
        let mut gone = Vec::new();
        for subdomain in subdomains.iter().take(takeover::MAX_SUBDOMAINS) {
            if let Some(DnsAnswer::Records(records)) =
                alias_questions.known(subdomain, RecordKind::Cname)
                && let Some(target) = takeover::alias_target(&records)
                && let Some(service) = takeover::service_of(&target)
                && matches!(service.sign, takeover::Sign::NoSuchName)
            {
                gone.push((target, RecordKind::A));
            }
        }
        alias_questions.ask_many(gone).await;
        alias_questions.added()
    };
    let (aliases, lookalike_answers) =
        futures_util::future::join(alias_answers, lookalike_answers).await;
    questions.absorb(aliases);
    let mut hosted: Vec<(String, String, &'static takeover::Service)> = Vec::new();
    for subdomain in subdomains.iter().take(takeover::MAX_SUBDOMAINS) {
        let Some(DnsAnswer::Records(records)) = questions.known(subdomain, RecordKind::Cname)
        else {
            continue;
        };
        let Some(target) = takeover::alias_target(&records) else {
            continue;
        };
        if let Some(service) = takeover::service_of(&target) {
            hosted.push((subdomain.clone(), target, service));
        }
    }

    let mut web = Vec::new();
    if let Some(client) = reach.web {
        let has_policy = matches!(&mta_sts, DnsAnswer::Records(records)
            if records.iter().any(|record| record.to_ascii_lowercase().replace(' ', "").starts_with("v=stsv1")));
        if has_policy && let Some(url) = client.policy_url(name) {
            web.push(client.policy(url).await);
        }
        if reach.check_takeovers {
            for (subdomain, target, service) in &hosted {
                if !matches!(service.sign, takeover::Sign::Page(_)) {
                    continue;
                }
                let Some(url) = client.front_page(subdomain, false) else {
                    continue;
                };
                let (mut answer, text) = client.page(url).await;
                answer.unclaimed = takeover::unclaimed_page(target, &text).map(str::to_owned);
                web.push(answer);
            }
        }
        if reach.include_subdomains {
            if subdomains.len() > MAX_VISITED {
                coverage_warnings.push(format!(
                    "Only the first {MAX_VISITED} subdomains were visited."
                ));
            }
            for subdomain in subdomains.iter().take(MAX_VISITED) {
                let Some(secure) = client.front_page(subdomain, true) else {
                    continue;
                };
                let (answer, _) = client.page(secure).await;
                let reached = answer.answered();
                web.push(answer);
                if !reached && let Some(plain) = client.front_page(subdomain, false) {
                    let already = web.iter().any(|known| known.url == plain);
                    if !already {
                        web.push(client.page(plain).await.0);
                    }
                }
            }
        }
    }
    let unconfirmed = hosted
        .iter()
        .filter(|(.., service)| matches!(service.sign, takeover::Sign::Page(_)))
        .count();
    if unconfirmed > 0 && !(reach.check_takeovers && reach.web.is_some()) {
        let noun = if unconfirmed == 1 {
            "subdomain points"
        } else {
            "subdomains point"
        };
        coverage_warnings.push(format!(
            "{unconfirmed} {noun} to hosting services where an unclaimed address can only be confirmed by visiting it, which this check didn't do."
        ));
    }

    questions.absorb(lookalike_answers);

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
        coverage_warnings.insert(
            0,
            format!(
                "The DNS server didn't answer {unanswered} {noun}, so some checks may be incomplete."
            ),
        );
    }
    if dkim_selectors.is_empty() {
        coverage_warnings.insert(
            usize::from(unanswered > 0),
            "No DKIM signing key was found under the names that common email services use. \
             This doesn't show that email is unsigned, as the key can have any name."
                .to_owned(),
        );
    }

    let mut snapshot = ReconSnapshot {
        started_at,
        finished_at: Utc::now(),
        lookups: questions.lookups,
        dkim_selectors,
        subdomains,
        certificates: cert_summary,
        inconclusive: Vec::new(),
        coverage_warnings,
        web,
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
    let checks: [(&str, Verdict); 9] = [
        (email::SPF, email::check_spf(domain, &answers)),
        (email::DMARC, email::check_dmarc(domain, &answers)),
        (email::DKIM, email::check_dkim(domain, &answers)),
        (email::MTA_STS, email::check_mta_sts(domain, &answers)),
        (
            email::MTA_STS_POLICY,
            email::check_mta_sts_policy(domain, &answers, &scan.web),
        ),
        (email::TLSRPT, email::check_tlsrpt(domain, &answers)),
        (email::BIMI, email::check_bimi(domain, &answers)),
        (CAA, check_caa(domain, &answers)),
        (DNSSEC, check_dnssec(domain, &answers)),
    ];
    for (check, verdict) in checks {
        match verdict {
            Ok(found) => findings.extend(found),
            Err(Unanswered) => inconclusive.push(check.to_owned()),
        }
    }
    // These look only where they asked, so a missing answer leaves their
    // findings unchecked rather than gone.
    findings.extend(takeover::check(
        domain,
        &scan.subdomains,
        &answers,
        &scan.web,
    ));
    let candidates = lookalikes::candidates(domain);
    findings.extend(lookalikes::check(domain, &candidates, &answers));
    findings.extend(subdomains::check(domain, &scan.web, scan.started_at));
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

/// The questions asked so far, with their answers in the order asked.
/// Every lookup waits for one of [`MAX_DNS_IN_FLIGHT`] places, however many
/// parts ask at once.
struct Questions<'a, R> {
    resolver: &'a R,
    limit: &'a Semaphore,
    lookups: Vec<DnsLookup>,
    /// Lookups before this one were known when this copy was made.
    since: usize,
}

impl<'a, R: Resolve> Questions<'a, R> {
    /// Asks the resolver, once a place is free.
    async fn lookup(&self, name: &str, kind: RecordKind) -> DnsAnswer {
        let _place = self.limit.acquire().await.ok();
        self.resolver.lookup(name, kind).await
    }

    /// A copy of what is known so far, for a part of the check that runs
    /// side by side with others. See [`Self::added`].
    fn fork(&self) -> Questions<'a, R> {
        Questions {
            resolver: self.resolver,
            limit: self.limit,
            lookups: self.lookups.clone(),
            since: self.lookups.len(),
        }
    }

    /// The lookups this copy added, in its own order.
    fn added(mut self) -> Vec<DnsLookup> {
        self.lookups.split_off(self.since)
    }

    /// Adds a part's lookups, skipping any another part already asked.
    fn absorb(&mut self, lookups: Vec<DnsLookup>) {
        for lookup in lookups {
            if self.known(&lookup.name, lookup.kind).is_none() {
                self.lookups.push(lookup);
            }
        }
    }

    /// Looks a name up, unless that was done before.
    async fn ask(&mut self, name: &str, kind: RecordKind) -> DnsAnswer {
        let known = self
            .lookups
            .iter()
            .find(|lookup| lookup.name == name && lookup.kind == kind);
        if let Some(known) = known {
            return known.answer.clone();
        }
        let answer = self.lookup(name, kind).await;
        self.lookups.push(DnsLookup {
            name: name.to_owned(),
            kind,
            answer: answer.clone(),
        });
        answer
    }

    /// Looks names up side by side, skipping those asked before. The
    /// answers are kept in the order asked for.
    async fn ask_many(&mut self, wanted: Vec<(String, RecordKind)>) {
        let mut unique: Vec<(String, RecordKind)> = Vec::new();
        for (name, kind) in wanted {
            if self.known(&name, kind).is_none() && !unique.contains(&(name.clone(), kind)) {
                unique.push((name, kind));
            }
        }
        let lookups = unique.iter().map(|(name, kind)| self.lookup(name, *kind));
        let answers = futures_util::future::join_all(lookups).await;
        for ((name, kind), answer) in unique.into_iter().zip(answers) {
            self.lookups.push(DnsLookup { name, kind, answer });
        }
    }

    /// The answer to a question asked before.
    fn known(&self, name: &str, kind: RecordKind) -> Option<DnsAnswer> {
        self.lookups
            .iter()
            .find(|lookup| lookup.name == name && lookup.kind == kind)
            .map(|lookup| lookup.answer.clone())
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
