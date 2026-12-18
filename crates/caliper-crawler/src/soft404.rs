//! Recognizes a site's "page not found" answer when it is given for a
//! probed file.
//!
//! Many sites, single-page apps above all, answer every address with the
//! same HTML page. Asked for 50 files, they return 50 copies of it. The
//! answer to [`crate::probes::MISSING_PAGE`] is the baseline: a probe whose
//! answer has the same status, the same media type, about the same length
//! and the same opening (after removing numbers, tokens and the address
//! itself) is that page again. Its address, status and headers are kept, so
//! coverage and rechecks still see that it was asked, but its body is
//! dropped. Pages that show anything a check looks for (a debug trace, a
//! directory listing, settings, keys) are never treated as copies, and
//! neither is anything if the baseline itself shows such things.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use caliper_core::CrawledPage;

/// How much of the normalized page is compared exactly.
const PREFIX_CHARS: usize = 1024;
/// Runs of letters and digits at least this long are tokens, such as
/// nonces and build hashes, which differ from one answer to the next.
const TOKEN_CHARS: usize = 16;

/// Words that a check might need to see. A page with any of them keeps its
/// body, even if it is otherwise the "not found" page.
const REVEALING: &[&str] = &[
    "index of /",
    "directory listing for",
    "phpinfo()",
    "php version",
    "traceback",
    "stack trace",
    "stacktrace",
    "exception",
    "whoops",
    "werkzeug",
    "__debugger__",
    "debug = true",
    "fatal error",
    "parse error",
    "<b>warning</b>",
    "<b>notice</b>",
    "illuminate\\",
    "symfony\\component",
    "rails.root",
    "server status",
    "phpmyadmin",
    "adminer",
    "error log for",
    "application trace",
    "db_password",
    "aws_access_key",
    "private key-----",
    "[core]",
    "ref: refs/",
    "propertysources",
    "_authtoken",
    "-- mysql dump",
    "create table",
    "xml-rpc",
];

/// The fingerprint of the site's "not found" page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Baseline {
    status: u16,
    media_type: String,
    length: usize,
    prefix: u64,
}

impl Baseline {
    /// The fingerprint of the answer to a page that doesn't exist, if it is
    /// an HTML page that shows nothing a check looks for.
    pub fn of(page: &CrawledPage) -> Option<Self> {
        let media_type = html_media_type(page)?;
        if page.body.trim().is_empty() || reveals_something(&page.body) {
            return None;
        }
        let normalized = normalize(page);
        Some(Self {
            status: page.status,
            media_type,
            length: normalized.chars().count(),
            prefix: prefix_hash(&normalized),
        })
    }

    /// Whether `page` is the same answer, given for another address.
    pub fn matches(&self, page: &CrawledPage) -> bool {
        if page.status != self.status
            || html_media_type(page).as_deref() != Some(self.media_type.as_str())
            || page.body.trim().is_empty()
            || reveals_something(&page.body)
        {
            return false;
        }
        let normalized = normalize(page);
        let tolerance = (self.length / 50).max(64);
        normalized.chars().count().abs_diff(self.length) <= tolerance
            && prefix_hash(&normalized) == self.prefix
    }

    /// Drops the body of a copy of the "not found" page. Returns whether it
    /// did.
    pub fn strip_duplicate(&self, page: &mut CrawledPage) -> bool {
        let copy = self.matches(page);
        if copy {
            page.body = String::new();
        }
        copy
    }
}

/// `text/html` or an XHTML type, without parameters such as the charset.
fn html_media_type(page: &CrawledPage) -> Option<String> {
    let value = page.header("content-type").next()?.to_ascii_lowercase();
    let media_type = value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned();
    (media_type == "text/html" || media_type.contains("xhtml")).then_some(media_type)
}

fn reveals_something(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    REVEALING.iter().any(|word| lower.contains(word))
}

/// The page in lower case, without its own address, numbers or tokens, and
/// with runs of white space made single.
fn normalize(page: &CrawledPage) -> String {
    let mut text = page.body.to_ascii_lowercase();
    let path = page.url.path().to_ascii_lowercase();
    let segment = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned();
    for echo in [path.as_str(), segment.as_str()] {
        if echo.len() >= 3 {
            text = text.replace(echo, "");
        }
    }

    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    let mut space = false;
    let flush = |token: &mut String, out: &mut String| {
        if token.chars().count() >= TOKEN_CHARS {
            out.push('#');
        } else {
            out.extend(token.chars().filter(|c| !c.is_ascii_digit()));
        }
        token.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '/' | '=') {
            token.push(c);
            space = false;
            continue;
        }
        flush(&mut token, &mut out);
        if c.is_whitespace() {
            if !space {
                out.push(' ');
                space = true;
            }
        } else {
            out.push(c);
            space = false;
        }
    }
    flush(&mut token, &mut out);
    out
}

fn prefix_hash(normalized: &str) -> u64 {
    let prefix: String = normalized.chars().take(PREFIX_CHARS).collect();
    let mut hasher = DefaultHasher::new();
    prefix.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Header, ResourceKind};
    use url::Url;

    fn page(path: &str, status: u16, content_type: &str, body: &str) -> CrawledPage {
        CrawledPage {
            url: Url::parse("https://shop.example/")
                .unwrap()
                .join(path)
                .unwrap(),
            status,
            kind: ResourceKind::Other,
            headers: vec![Header {
                name: "Content-Type".into(),
                value: content_type.into(),
            }],
            body: body.into(),
            title: None,
            forms: Vec::new(),
            subresources: Vec::new(),
        }
    }

    fn shell(path: &str, nonce: &str) -> String {
        format!(
            "<!doctype html><html><head><title>Shop</title>\
             <script nonce=\"{nonce}\" src=\"/assets/app-9f8e7d6c5b4a39281706.js\"></script>\
             <link rel=\"canonical\" href=\"https://shop.example{path}\"></head>\
             <body><div id=\"root\"></div><!-- served 2026-12-19 10:{} --></body></html>",
            path.len()
        )
    }

    #[test]
    fn the_same_spa_page_for_another_address_is_a_copy() {
        let missing = page(
            "/caliper-missing-page-check",
            200,
            "text/html; charset=utf-8",
            &shell("/caliper-missing-page-check", "AbCdEf0123456789xyz"),
        );
        let baseline = Baseline::of(&missing).expect("an HTML page that reveals nothing");
        let mut env = page(
            "/.env",
            200,
            "text/html",
            &shell("/.env", "QqWwEeRrTtYy987654"),
        );
        assert!(baseline.strip_duplicate(&mut env));
        assert!(env.body.is_empty(), "the body of the copy is dropped");
        assert_eq!(env.status, 200, "the answer itself is kept");
        assert!(!env.headers.is_empty());
    }

    #[test]
    fn real_files_and_revealing_pages_are_never_copies() {
        let missing = page(
            "/caliper-missing-page-check",
            200,
            "text/html",
            &shell("/caliper-missing-page-check", "AbCdEf0123456789xyz"),
        );
        let baseline = Baseline::of(&missing).unwrap();

        // A real file: not HTML at all.
        let env = page("/.env", 200, "text/plain", "DB_PASSWORD=hunter2\n");
        assert!(!baseline.matches(&env));
        // A different status.
        let gone = page("/.env", 404, "text/html", &shell("/.env", "x"));
        assert!(!baseline.matches(&gone));
        // A different page.
        let listing = page(
            "/wp-content/uploads/",
            200,
            "text/html",
            "<html><head><title>Index of /wp-content/uploads</title></head><body>...</body></html>",
        );
        assert!(!baseline.matches(&listing));
        // The same shell, but with a debug trace in it.
        let debug = shell("/info.php", "x").replace(
            "<div id=\"root\"></div>",
            "<pre>Traceback (most recent call last)</pre>",
        );
        assert!(!baseline.matches(&page("/info.php", 200, "text/html", &debug)));
    }

    #[test]
    fn a_revealing_not_found_page_is_no_baseline() {
        let debug = page(
            "/caliper-missing-page-check",
            404,
            "text/html",
            "<h1>Whoops, looks like something went wrong.</h1><p>Illuminate\\Foundation</p>",
        );
        assert_eq!(
            Baseline::of(&debug),
            None,
            "the debug page must stay readable"
        );
        let json = page("/caliper-missing-page-check", 404, "application/json", "{}");
        assert_eq!(Baseline::of(&json), None);
    }
}
