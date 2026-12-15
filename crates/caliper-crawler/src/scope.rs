//! URL normalization and crawlability filtering on top of [`caliper_core::ScanTarget`].

use caliper_core::ScanTarget;
use url::Url;

/// Non-HTML binary/media/asset extensions skipped during HTML page BFS traversal.
const SKIP_EXTENSIONS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif", ".pdf", ".zip",
    ".tar", ".gz", ".7z", ".rar", ".mp3", ".mp4", ".webm", ".ogg", ".wav", ".avi", ".mov", ".woff",
    ".woff2", ".ttf", ".eot", ".otf", ".exe", ".dmg", ".msi", ".apk", ".iso", ".bin", ".css",
    ".js", ".mjs", ".map", ".xml", ".json", ".rss", ".atom",
];

/// Single-word tokens in path segments or query keys that suggest state-changing GET actions.
const ACTION_WORDS: &[&str] = &[
    "logout",
    "signout",
    "delete",
    "remove",
    "destroy",
    "unsubscribe",
    "deactivate",
    "cancel",
    "revoke",
    "purge",
    "reset",
    "checkout",
    "purchase",
];

/// Multi-word whole-token phrases (after splitting segments/keys into words) that suggest actions.
const ACTION_PHRASES: &[&[&str]] = &[
    &["log", "out"],
    &["sign", "out"],
    &["add", "to", "cart"],
    &["empty", "cart"],
    &["clear", "cart"],
];

/// Outcome of evaluating a candidate link from an HTML document.
#[derive(Debug, PartialEq, Eq)]
pub enum LinkDecision {
    Crawl(Url),
    SkippedAction(Url),
    Ignore,
}

/// Normalizes a URL in place for deterministic deduplication.
pub fn normalize_url(url: &mut Url) {
    url.set_fragment(None);
    if url.path().is_empty() {
        url.set_path("/");
    }
}

/// Resolves `raw_href` against `base`, normalizes it, and classifies it as crawlable,
/// skipped as a state-changing action link, or ignored (out of scope / non-HTML).
pub fn classify_crawlable_link(target: &ScanTarget, base: &Url, raw_href: &str) -> LinkDecision {
    let trimmed = raw_href.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("javascript:")
        || trimmed.starts_with("mailto:")
        || trimmed.starts_with("tel:")
        || trimmed.starts_with("data:")
    {
        return LinkDecision::Ignore;
    }

    let Ok(mut resolved) = base.join(trimmed) else {
        return LinkDecision::Ignore;
    };
    normalize_url(&mut resolved);

    if !target.in_scope(&resolved) || has_non_html_extension(&resolved) {
        return LinkDecision::Ignore;
    }

    if looks_like_action_url(&resolved) {
        return LinkDecision::SkippedAction(resolved);
    }

    LinkDecision::Crawl(resolved)
}

/// Convenience wrapper returning `Some(Url)` only when `classify_crawlable_link` returns `Crawl`.
pub fn resolve_crawlable_link(target: &ScanTarget, base: &Url, raw_href: &str) -> Option<Url> {
    match classify_crawlable_link(target, base, raw_href) {
        LinkDecision::Crawl(url) => Some(url),
        LinkDecision::SkippedAction(_) | LinkDecision::Ignore => None,
    }
}

/// Returns `true` if the URL's path segments or query parameters suggest a
/// state-changing action (e.g. `/logout`, `/cart/remove-item/3`, `/account/delete_account`,
/// `/?remove_item=abc`, `/?add-to-cart=12`, `/users/5/delete-confirm`).
pub fn looks_like_action_url(url: &Url) -> bool {
    if let Some(segments) = url.path_segments() {
        for seg in segments {
            // Strip script extension (e.g. `logout.php` -> `logout`) before splitting words.
            let stem = seg.split('.').next().unwrap_or(seg);
            if matches_action_identifier(stem) {
                return true;
            }
        }
    }

    for (key, value) in url.query_pairs() {
        if matches_action_identifier(&key) {
            return true;
        }
        let k = key.to_ascii_lowercase();
        if matches!(
            k.as_str(),
            "action" | "op" | "cmd" | "do" | "method" | "mode" | "task"
        ) && matches_action_identifier(&value)
        {
            return true;
        }
    }

    false
}

/// Splits an identifier on `-`, `_`, `.`, and camelCase boundaries, then checks
/// whether any word matches [`ACTION_WORDS`] or the hyphenated sequence contains
/// one of [`ACTION_PHRASES`].
fn matches_action_identifier(raw: &str) -> bool {
    let words = split_words(raw);
    if words.is_empty() {
        return false;
    }
    if words.iter().any(|w| ACTION_WORDS.contains(&w.as_str())) {
        return true;
    }
    ACTION_PHRASES.iter().any(|phrase| {
        words
            .windows(phrase.len())
            .any(|window| window.iter().map(String::as_str).eq(phrase.iter().copied()))
    })
}

fn split_words(raw: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = raw.chars().collect();

    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            continue;
        }
        if ch.is_ascii_uppercase() && !current.is_empty() {
            let prev_lower = chars[idx - 1].is_ascii_lowercase() || chars[idx - 1].is_ascii_digit();
            let next_lower = chars.get(idx + 1).is_some_and(char::is_ascii_lowercase);
            if prev_lower || next_lower {
                words.push(std::mem::take(&mut current));
            }
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn has_non_html_extension(url: &Url) -> bool {
    let path = url.path().to_ascii_lowercase();
    SKIP_EXTENSIONS.iter().any(|ext| path.ends_with(ext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::Authorization;
    use chrono::Utc;

    fn test_target(url: &str) -> ScanTarget {
        ScanTarget::new(
            Url::parse(url).unwrap(),
            Authorization {
                confirmed_by: "Aarush".into(),
                confirmed_at: Utc::now(),
                reference: None,
            },
        )
        .unwrap()
    }

    #[test]
    fn resolves_in_scope_and_skips_out_of_scope_or_assets() {
        let target = test_target("https://example.com/docs/index.html");
        let base = target.base_url();

        let link = resolve_crawlable_link(&target, base, "../about#team").unwrap();
        assert_eq!(link.as_str(), "https://example.com/about");

        assert!(resolve_crawlable_link(&target, base, "mailto:hi@example.com").is_none());
        assert!(resolve_crawlable_link(&target, base, "/img/logo.png").is_none());
        assert!(resolve_crawlable_link(&target, base, "https://sub.example.com/").is_none());
        assert!(resolve_crawlable_link(&target, base, "http://example.com/about").is_none());
        assert!(resolve_crawlable_link(&target, base, "https://other.com/page").is_none());
    }

    #[test]
    fn skips_destructive_action_links_within_segments_and_query_keys() {
        let target = test_target("https://example.com/");
        let base = target.base_url();

        for risky in [
            "/logout",
            "/logout.php",
            "/cart/remove?id=1",
            "/cart/remove-item/3",
            "/account/delete_account",
            "/users/5/delete-confirm",
            "/?remove_item=abc",
            "/?add-to-cart=12",
            "/account?action=delete",
            "/newsletter/unsubscribe?t=abc",
            "/user/logOut",
        ] {
            assert!(
                matches!(
                    classify_crawlable_link(&target, base, risky),
                    LinkDecision::SkippedAction(_)
                ),
                "expected `{risky}` to be skipped as an action link"
            );
        }

        assert!(resolve_crawlable_link(&target, base, "/pricing").is_some());
        assert!(resolve_crawlable_link(&target, base, "/docs/deleting-records").is_some());
        assert!(resolve_crawlable_link(&target, base, "/blog-outline").is_some());
        assert!(resolve_crawlable_link(&target, base, "/catalog-outdoor").is_some());
    }
}
