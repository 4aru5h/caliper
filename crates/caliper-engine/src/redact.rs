//! Keeps an authenticated scan's session out of everything saved or shown.
//!
//! The crawler never records the request headers it sends, but a site can
//! echo a session back: in a page that prints the token, in a `Location`
//! header, or in a script that a secret check then quotes. So whatever an
//! authenticated scan saves or reports passes through here first.

use caliper_core::{AssetScan, Finding};
use caliper_crawler::{CrawlProgress, Credentials};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use url::Url;

use crate::jobs::JobProgress;

/// Replaces the session wherever it appears in `value`'s saved form.
///
/// The value is rebuilt from that form only if something was replaced. A
/// page's body isn't part of it, so run this after the checks.
pub(crate) fn scrub<T: Serialize + DeserializeOwned>(
    value: &mut T,
    credentials: &Credentials,
) -> Result<(), serde_json::Error> {
    let mut tree = serde_json::to_value(&*value)?;
    if replace(&mut tree, credentials) {
        *value = serde_json::from_value(tree)?;
    }
    Ok(())
}

/// The results of an authenticated website scan, without the session.
pub(crate) fn scrub_results(
    scan: &mut AssetScan,
    findings: &mut Vec<Finding>,
    credentials: &Credentials,
) -> Result<(), serde_json::Error> {
    if let AssetScan::Website(_, snapshot) = scan {
        // The checks have read the bodies, and they are never saved.
        for page in snapshot.pages.iter_mut().chain(&mut snapshot.cloud) {
            page.body.clear();
        }
        scrub(snapshot, credentials)?;
        snapshot.authenticated = true;
    }
    scrub(findings, credentials)
}

/// A progress event, without the session, which can be echoed in an address
/// as well as in words.
pub(crate) fn progress(event: CrawlProgress, credentials: Option<&Credentials>) -> JobProgress {
    let Some(credentials) = credentials else {
        return JobProgress::Crawl(event);
    };
    let url = |url: Url| match credentials.appears_in(url.as_str()) {
        true => credentials
            .redact(url.as_str())
            .parse()
            .unwrap_or_else(|_| {
                let mut bare = url.clone();
                bare.set_query(None);
                bare.set_fragment(None);
                bare.set_path("/");
                bare
            }),
        false => url,
    };
    JobProgress::Crawl(match event {
        CrawlProgress::PageFetched {
            url: address,
            status,
            pages_crawled,
            max_pages,
        } => CrawlProgress::PageFetched {
            url: url(address),
            status,
            pages_crawled,
            max_pages,
        },
        CrawlProgress::ScriptFetched {
            url: address,
            scripts_fetched,
        } => CrawlProgress::ScriptFetched {
            url: url(address),
            scripts_fetched,
        },
        CrawlProgress::RequestError {
            url: address,
            message,
            is_tls_error,
        } => CrawlProgress::RequestError {
            url: url(address),
            message: credentials.redact(&message),
            is_tls_error,
        },
        CrawlProgress::CoverageWarning { message } => CrawlProgress::CoverageWarning {
            message: credentials.redact(&message),
        },
        CrawlProgress::Step(step) => CrawlProgress::Step(credentials.redact(&step)),
    })
}

/// Whether anything was replaced.
fn replace(tree: &mut Value, credentials: &Credentials) -> bool {
    match tree {
        Value::String(text) if credentials.appears_in(text) => {
            *text = credentials.redact(text);
            true
        }
        Value::Array(items) => items
            .iter_mut()
            .fold(false, |changed, item| replace(item, credentials) | changed),
        Value::Object(fields) => {
            let mut changed = false;
            let keys: Vec<String> = fields.keys().cloned().collect();
            for key in keys {
                let mut item = fields.remove(&key).unwrap_or(Value::Null);
                changed |= replace(&mut item, credentials);
                let key = if credentials.appears_in(&key) {
                    changed = true;
                    credentials.redact(&key)
                } else {
                    key
                };
                fields.insert(key, item);
            }
            changed
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::Evidence;

    #[test]
    fn a_session_echoed_anywhere_is_removed() {
        let credentials = Credentials::new(
            Some("Authorization: Bearer tok_live_ABCDEF123456"),
            Some("sid=cookie-value-998877"),
        )
        .unwrap()
        .unwrap();
        let mut findings = vec![Finding {
            evidence: vec![Evidence::automated(
                "https://example.com/?t=tok_live_ABCDEF123456"
                    .parse::<url::Url>()
                    .unwrap(),
                "the page prints sid=cookie-value-998877",
            )],
            ..Finding::automated("secrets.exposed", None, "A key tok_live_ABCDEF123456")
        }];
        scrub(&mut findings, &credentials).unwrap();
        let saved = serde_json::to_string(&findings).unwrap();
        assert!(!saved.contains("ABCDEF123456"), "{saved}");
        assert!(!saved.contains("cookie-value-998877"), "{saved}");
        assert!(saved.contains("REDACTED-CREDENTIAL"));
    }
}
