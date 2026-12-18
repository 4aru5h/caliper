//! `--check-lookalikes`: domains that look like the company's, such as
//! `examp1e.com` or `example.co`, and whether someone has registered them.
//!
//! Only DNS is asked, about a short list that is always the same for a
//! domain. The names are never visited.

use caliper_core::{DnsAnswer, DomainName, Evidence, Finding, Location, RecordKind};

use crate::Answers;

/// How many names are asked about.
pub const MAX_CANDIDATES: usize = 40;

/// Endings that people mistype or that scammers favour, tried in place of
/// the domain's own.
const ENDINGS: &[&str] = &["com", "in", "co.in", "net", "org", "co", "info"];

/// Letters that look alike, both ways round where it makes sense.
const LOOKALIKE_LETTERS: &[(&str, &str)] = &[
    ("o", "0"),
    ("0", "o"),
    ("l", "1"),
    ("i", "1"),
    ("1", "l"),
    ("m", "rn"),
    ("w", "vv"),
    ("e", "3"),
];

/// The domain split into the label people recognize and its ending, such as
/// `example` and `co.in` for `example.co.in`.
fn split(domain: &str) -> Option<(&str, &str)> {
    let registered = registered(domain);
    registered.split_once('.')
}

/// The part of `domain` a company registers.
pub fn registered(domain: &str) -> &str {
    let labels: Vec<&str> = domain.split('.').collect();
    let shared = ["co", "com", "net", "org", "ac", "gov", "edu", "nic"];
    let keep = match labels.as_slice() {
        [.., second, top] if top.len() == 2 && shared.contains(second) => 3,
        _ => 2,
    };
    let start = labels.len().saturating_sub(keep);
    let skipped: usize = labels[..start].iter().map(|label| label.len() + 1).sum();
    &domain[skipped..]
}

/// The names to ask about, always the same for a domain.
pub fn candidates(domain: &DomainName) -> Vec<String> {
    let Some((label, ending)) = split(domain.as_str()) else {
        return Vec::new();
    };
    let own = format!("{label}.{ending}");
    let mut names: Vec<String> = Vec::new();
    let mut add = |candidate: String, ending: &str| {
        let valid = !candidate.is_empty()
            && candidate.len() <= 63
            && !candidate.starts_with('-')
            && !candidate.ends_with('-');
        let name = format!("{candidate}.{ending}");
        if valid && name != own && !names.contains(&name) {
            names.push(name);
        }
    };
    // Other endings.
    for other in ENDINGS {
        add(label.to_owned(), other);
    }
    let chars: Vec<char> = label.chars().collect();
    // Look-alike letters.
    for (from, to) in LOOKALIKE_LETTERS {
        if label.contains(from) {
            add(label.replacen(from, to, 1), ending);
        }
    }
    // A hyphen, or a missing one.
    if label.contains('-') {
        add(label.replace('-', ""), ending);
    } else if chars.len() > 3 {
        let middle = chars.len() / 2;
        let (left, right) = chars.split_at(middle);
        add(
            format!(
                "{}-{}",
                left.iter().collect::<String>(),
                right.iter().collect::<String>()
            ),
            ending,
        );
    }
    // A letter left out, doubled, or two swapped.
    for index in 0..chars.len() {
        let mut missing = chars.clone();
        missing.remove(index);
        add(missing.into_iter().collect(), ending);
        if index + 1 < chars.len() && chars[index] != chars[index + 1] {
            let mut swapped = chars.clone();
            swapped.swap(index, index + 1);
            add(swapped.into_iter().collect(), ending);
        }
        let mut doubled = chars.clone();
        doubled.insert(index, chars[index]);
        add(doubled.into_iter().collect(), ending);
    }
    names.truncate(MAX_CANDIDATES);
    names
}

/// Lookalike domains that exist: they have an address or a mail server.
pub fn check(domain: &DomainName, candidates: &[String], answers: &Answers<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for name in candidates {
        let records = |kind| match answers.records(name, kind) {
            Ok(records) => records.to_vec(),
            Err(_) => Vec::new(),
        };
        let addresses = records(RecordKind::A);
        let mail = records(RecordKind::Mx);
        if addresses.is_empty() && mail.is_empty() {
            continue;
        }
        // Some endings answer for every name, registered or not.
        let candidate_ending = split(name).map(|(_, ending)| ending);
        let wildcard = candidate_ending.is_some_and(|ending| {
            let probe = wildcard_probe(ending);
            answers.0.iter().any(|lookup| {
                lookup.kind == RecordKind::A
                    && lookup.name == probe
                    && matches!(lookup.answer, DnsAnswer::Records(_))
            })
        });
        if wildcard {
            continue;
        }
        let mut evidence = Vec::new();
        if !addresses.is_empty() {
            evidence.push(Evidence::automated(
                Location::Dns {
                    name: name.clone(),
                    kind: RecordKind::A,
                },
                format!("Has the address `{}`", addresses[0]),
            ));
        }
        if !mail.is_empty() {
            evidence.push(Evidence::automated(
                Location::Dns {
                    name: name.clone(),
                    kind: RecordKind::Mx,
                },
                format!("Can receive email, at `{}`", mail[0]),
            ));
        }
        let mut finding = Finding::automated(
            "dns.lookalike",
            Some(name),
            format!("{name}, which looks like {domain}, is registered"),
        );
        finding.description = format!(
            "{name} differs from {domain} by a letter or its ending, and it is registered and in use.{} It may belong to the company, or to someone protecting it. If not, it can be used for email and websites that customers and staff mistake for the company's. Caliper only asked DNS about it.",
            if mail.is_empty() {
                ""
            } else {
                " It can receive email, so it can also be set up to send it."
            }
        );
        finding.evidence = evidence;
        findings.push(finding);
    }
    findings
}

/// A name under `ending` that nobody would register, to tell endings that
/// answer for every name.
pub fn wildcard_probe(ending: &str) -> String {
    format!("caliper-unregistered-check.{ending}")
}

/// The endings used by `candidates`.
pub fn endings(candidates: &[String]) -> Vec<String> {
    let mut endings: Vec<String> = Vec::new();
    for name in candidates {
        if let Some((_, ending)) = split(name)
            && !endings.iter().any(|known| known == ending)
        {
            endings.push(ending.to_owned());
        }
    }
    endings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_are_few_fixed_and_never_the_domain_itself() {
        let domain: DomainName = "shop.example.co.in".parse().unwrap();
        let names = candidates(&domain);
        assert_eq!(names, candidates(&domain), "always the same");
        assert!(names.len() <= MAX_CANDIDATES);
        assert!(!names.contains(&"example.co.in".to_owned()));
        for expected in [
            "example.com",
            "example.in",
            "examp1e.co.in",
            "exmaple.co.in",
            "exampl.co.in",
        ] {
            assert!(
                names.contains(&expected.to_owned()),
                "{expected} in {names:?}"
            );
        }
        assert!(names.iter().all(|name| !name.contains("shop")));
        assert_eq!(
            endings(&["a.co.in".into(), "b.co.in".into(), "c.com".into()]),
            ["co.in", "com"]
        );
    }

    #[test]
    fn short_domains_still_get_candidates() {
        let domain: DomainName = "4aru5h.in".parse().unwrap();
        let names = candidates(&domain);
        assert!(names.contains(&"4aru5h.com".to_owned()));
        assert!(names.contains(&"4ar5h.in".to_owned()));
    }

    #[test]
    fn in_wildcard_does_not_suppress_co_in_lookalikes() {
        use caliper_core::DnsLookup;
        let domain: DomainName = "example.com".parse().unwrap();
        let lookups = vec![
            DnsLookup {
                name: wildcard_probe("in"),
                kind: RecordKind::A,
                answer: DnsAnswer::Records(vec!["203.0.113.1".into()]),
            },
            DnsLookup {
                name: wildcard_probe("co.in"),
                kind: RecordKind::A,
                answer: DnsAnswer::NoSuchName,
            },
            DnsLookup {
                name: "example.in".into(),
                kind: RecordKind::A,
                answer: DnsAnswer::Records(vec!["203.0.113.1".into()]),
            },
            DnsLookup {
                name: "example.co.in".into(),
                kind: RecordKind::A,
                answer: DnsAnswer::Records(vec!["198.51.100.2".into()]),
            },
        ];
        let found = check(
            &domain,
            &["example.in".into(), "example.co.in".into()],
            &Answers(&lookups),
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "dns.lookalike#example.co.in");
    }
}
