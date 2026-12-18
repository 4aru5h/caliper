//! Recognizes WordPress, its plugins and themes, and their versions.
//!
//! Only what a crawl or an ordinary visitor's request shows is used: file
//! addresses, the generator tag, plugin readme files and theme style sheets.

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use caliper_core::{CrawledPage, ResourceKind, ScanTarget, Software, SoftwareKind};
use regex::Regex;
use url::Url;

/// How many plugins and themes to fetch version files for.
pub const MAX_PLUGINS: usize = 25;
pub const MAX_THEMES: usize = 3;

static COMPONENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?P<origin>(?:https?:)?//[a-z0-9.:\[\]-]+)?(?P<prefix>(?:/[a-z0-9._~%-]+)*?)/wp-content/(?P<kind>plugins|themes)/(?P<slug>[a-z0-9][a-z0-9_.-]{0,99})/",
    )
    .expect("valid pattern")
});
static GENERATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<meta\s[^>]*content\s*=\s*["']WordPress\s+(\d+\.\d+(?:\.\d+)?)"#)
        .expect("valid pattern")
});
static FEED_GENERATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<generator>\s*https?://wordpress\.org/\?v=(\d+\.\d+(?:\.\d+)?)\s*</generator>")
        .expect("valid pattern")
});
static STABLE_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s*stable\s+tag\s*:\s*v?(\d+(?:\.\d+){0,3})\s*$").expect("valid pattern")
});
static CHANGELOG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s*(?:==+\s*changelog\s*==+|#+\s*changelog)\s*$").expect("valid pattern")
});
static CHANGELOG_ENTRY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(?:=+|#+|\*+)\s*(?:version\s+)?v?(\d+(?:\.\d+){1,3})\b")
        .expect("valid pattern")
});
static THEME_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^[\s*]*version\s*:\s*v?(\d+(?:\.\d+){0,3})").expect("valid pattern")
});

/// What the crawl showed of WordPress, before any version file is fetched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sighting {
    /// Where WordPress lives, such as `https://example.com/` or
    /// `https://example.com/blog/`. `None` if the site doesn't seem to use it.
    pub base: Option<Url>,
    /// Each plugin's folder, in the order first seen.
    pub plugins: Vec<(String, Url)>,
    pub themes: Vec<(String, Url)>,
}

impl Sighting {
    /// The files that reveal versions: plugin readmes, theme style sheets
    /// and, if no page named the WordPress version, the news feed.
    pub fn version_files(&self, pages: &[CrawledPage]) -> Vec<Url> {
        let mut files = Vec::new();
        for (_, folder) in self.plugins.iter().take(MAX_PLUGINS) {
            files.extend(folder.join("readme.txt").ok());
        }
        for (_, folder) in self.themes.iter().take(MAX_THEMES) {
            files.extend(folder.join("style.css").ok());
        }
        if let Some(base) = &self.base
            && core_version(pages).is_none()
        {
            files.extend(base.join("feed/").ok());
        }
        files
    }
}

/// Looks for WordPress in what was crawled.
pub fn sighting(target: &ScanTarget, pages: &[CrawledPage]) -> Sighting {
    let mut sighting = Sighting::default();
    let mut add = |kind: &str, slug: &str, folder: Url| {
        let list = if kind.eq_ignore_ascii_case("plugins") {
            &mut sighting.plugins
        } else {
            &mut sighting.themes
        };
        let slug = slug.to_ascii_lowercase();
        if !list.iter().any(|(known, _)| *known == slug) {
            list.push((slug, folder));
        }
    };
    let mut bases: BTreeMap<String, (usize, Url)> = BTreeMap::new();
    for page in pages {
        let mut texts: Vec<String> = page
            .subresources
            .iter()
            .map(|resource| resource.url.to_string())
            .collect();
        texts.push(page.url.to_string());
        if matches!(page.kind, ResourceKind::Document) {
            // Scripts often hold addresses written as `https:\/\/...`.
            texts.push(page.body.replace("\\/", "/"));
        }
        for text in &texts {
            for found in COMPONENT.captures_iter(text) {
                let whole = found.get(0).expect("whole match").as_str();
                let Ok(folder) = page.url.join(whole) else {
                    continue;
                };
                if !target.in_scope(&folder) {
                    continue;
                }
                let prefix = found.name("prefix").map_or("", |m| m.as_str());
                if let Ok(base) = folder.join(&format!("{prefix}/")) {
                    let entry = bases.entry(base.to_string()).or_insert((0, base));
                    entry.0 += 1;
                }
                add(&found["kind"], &found["slug"], folder);
            }
        }
        let includes = page.subresources.iter().any(|resource| {
            resource.url.path().contains("/wp-includes/") && target.in_scope(&resource.url)
        });
        let generator = page.kind == ResourceKind::Document && GENERATOR.is_match(&page.body);
        if (includes || generator)
            && let Ok(root) = page.url.join("/")
        {
            let entry = bases.entry(root.to_string()).or_insert((0, root));
            entry.0 += 1;
        }
    }
    sighting.base = bases
        .into_values()
        .max_by_key(|(count, _)| *count)
        .map(|(_, base)| base);
    sighting
}

/// Works out what is installed, from everything fetched so far.
pub fn identify(target: &ScanTarget, pages: &[CrawledPage]) -> Vec<Software> {
    let sighting = sighting(target, pages);
    let Some(base) = sighting.base.clone() else {
        // A recheck fetches only readme files, which still name plugins.
        return identify_from_files(pages);
    };
    let mut found = Vec::new();
    let core = core_version(pages);
    found.push(match &core {
        Some((version, at, how)) => Software {
            kind: SoftwareKind::WordPress,
            slug: "wordpress".to_owned(),
            version: Some(version.clone()),
            seen_at: at.clone(),
            how: (*how).to_owned(),
            latest: None,
            withdrawn: None,
        },
        None => Software {
            kind: SoftwareKind::WordPress,
            slug: "wordpress".to_owned(),
            version: None,
            seen_at: base,
            how: "its file addresses".to_owned(),
            latest: None,
            withdrawn: None,
        },
    });
    let core_version = core.map(|(version, ..)| version);
    for (slug, folder) in &sighting.plugins {
        found.push(component(
            SoftwareKind::WordPressPlugin,
            slug,
            folder,
            pages,
            core_version.as_deref(),
        ));
    }
    for (slug, folder) in &sighting.themes {
        found.push(component(
            SoftwareKind::WordPressTheme,
            slug,
            folder,
            pages,
            core_version.as_deref(),
        ));
    }
    found
}

/// Plugins named by the readme files that were fetched, for rechecks.
fn identify_from_files(pages: &[CrawledPage]) -> Vec<Software> {
    let mut found = Vec::new();
    for page in pages {
        let Some(found_here) = COMPONENT.captures(page.url.as_str()) else {
            continue;
        };
        let kind = if found_here["kind"].eq_ignore_ascii_case("plugins") {
            SoftwareKind::WordPressPlugin
        } else {
            SoftwareKind::WordPressTheme
        };
        let Ok(folder) = page.url.join("./") else {
            continue;
        };
        let slug = found_here["slug"].to_ascii_lowercase();
        if !found
            .iter()
            .any(|known: &Software| known.slug == slug && known.kind == kind)
        {
            found.push(component(kind, &slug, &folder, pages, None));
        }
    }
    found
}

fn component(
    kind: SoftwareKind,
    slug: &str,
    folder: &Url,
    pages: &[CrawledPage],
    core_version: Option<&str>,
) -> Software {
    let file = match kind {
        SoftwareKind::WordPressTheme => "style.css",
        _ => "readme.txt",
    };
    let version_file = folder.join(file).ok();
    let from_file = pages
        .iter()
        .filter(|page| Some(&page.url) == version_file.as_ref())
        .filter(|page| (200..300).contains(&page.status) && !is_html(page))
        .find_map(|page| {
            let version = match kind {
                SoftwareKind::WordPressTheme => theme_version(&page.body),
                _ => readme_version(&page.body),
            }?;
            Some((version, page.url.clone(), format!("its {file}")))
        });
    let (version, seen_at, how) = match from_file {
        Some((version, at, how)) => (Some(version), at, how),
        None => match asset_version(folder, pages, core_version) {
            Some((version, at)) => (
                Some(version),
                at,
                "the version number on its files".to_owned(),
            ),
            None => (None, folder.clone(), "its file addresses".to_owned()),
        },
    };
    Software {
        kind,
        slug: slug.to_owned(),
        version,
        seen_at,
        how,
        latest: None,
        withdrawn: None,
    }
}

fn is_html(page: &CrawledPage) -> bool {
    page.header("content-type").any(|value| {
        let value = value.to_ascii_lowercase();
        value.contains("text/html") || value.contains("xhtml")
    })
}

/// The WordPress version, where it was seen, and how.
fn core_version(pages: &[CrawledPage]) -> Option<(String, Url, &'static str)> {
    for page in pages {
        if page.kind == ResourceKind::Document
            && (200..300).contains(&page.status)
            && let Some(found) = GENERATOR.captures(&page.body)
        {
            return Some((found[1].to_owned(), page.url.clone(), "its generator tag"));
        }
    }
    for page in pages {
        if (200..300).contains(&page.status)
            && let Some(found) = FEED_GENERATOR.captures(&page.body)
        {
            return Some((found[1].to_owned(), page.url.clone(), "its news feed"));
        }
    }
    // Core files carry the WordPress version, except bundled libraries.
    let mut counts: BTreeMap<String, (usize, Url)> = BTreeMap::new();
    for page in pages {
        for resource in &page.subresources {
            let path = resource.url.path();
            if !path.contains("/wp-includes/") || path.contains("jquery") {
                continue;
            }
            if let Some(version) = ver_parameter(&resource.url) {
                let entry = counts.entry(version).or_insert((0, page.url.clone()));
                entry.0 += 1;
            }
        }
    }
    counts
        .into_iter()
        .max_by_key(|(_, (count, _))| *count)
        .filter(|(_, (count, _))| *count >= 2)
        .map(|(version, (_, at))| (version, at, "the version number on its core files"))
}

/// The most common `?ver=` on a plugin's or theme's files, unless it is the
/// WordPress version, which WordPress adds when a plugin gives none.
fn asset_version(
    folder: &Url,
    pages: &[CrawledPage],
    core_version: Option<&str>,
) -> Option<(String, Url)> {
    let mut counts: BTreeMap<String, (usize, Url)> = BTreeMap::new();
    for page in pages {
        for resource in &page.subresources {
            if !resource.url.as_str().starts_with(folder.as_str()) {
                continue;
            }
            if let Some(version) = ver_parameter(&resource.url)
                && Some(version.as_str()) != core_version
            {
                let entry = counts.entry(version).or_insert((0, page.url.clone()));
                entry.0 += 1;
            }
        }
    }
    counts
        .into_iter()
        .max_by_key(|(_, (count, _))| *count)
        .map(|(version, (_, at))| (version, at))
}

fn ver_parameter(url: &Url) -> Option<String> {
    let (_, value) = url.query_pairs().find(|(key, _)| key == "ver")?;
    let value = value.trim();
    let looks_like_version = value.split('.').count() >= 2
        && value.split('.').count() <= 4
        && value
            .split('.')
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()));
    looks_like_version.then(|| value.to_owned())
}

/// A plugin's version from its readme: the first changelog entry or the
/// stable tag, whichever is higher, as authors forget to update either one.
pub fn readme_version(readme: &str) -> Option<String> {
    let stable = STABLE_TAG.captures(readme).map(|found| found[1].to_owned());
    let changelog = CHANGELOG.find(readme).and_then(|heading| {
        CHANGELOG_ENTRY
            .captures(&readme[heading.end()..])
            .map(|found| found[1].to_owned())
    });
    match (stable, changelog) {
        (Some(stable), Some(changelog)) => {
            if compare_versions(&changelog, &stable).is_gt() {
                Some(changelog)
            } else {
                Some(stable)
            }
        }
        (stable, changelog) => stable.or(changelog),
    }
}

/// A theme's version from the comment at the top of its style sheet.
pub fn theme_version(style: &str) -> Option<String> {
    let end = style.floor_char_boundary(style.len().min(4096));
    let header = &style[..end];
    THEME_VERSION
        .captures(header)
        .map(|found| found[1].to_owned())
}

/// Compares versions such as `5.3.2` and `5.10`, part by part.
pub fn compare_versions(left: &str, right: &str) -> std::cmp::Ordering {
    let parts = |text: &str| -> Vec<u64> {
        text.split(['.', '-'])
            .map(|part| {
                let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
                digits.parse().unwrap_or(0)
            })
            .collect()
    };
    let (left, right) = (parts(left), parts(right));
    let length = left.len().max(right.len());
    for index in 0..length {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        match a.cmp(&b) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

/// Asks the WordPress directory for the newest version of each piece of
/// software, and whether it was withdrawn. Only the names of the plugins and
/// themes are sent, never the site's address.
pub async fn look_up_latest(
    software: &mut [Software],
    timeout: Duration,
    user_agent: &str,
    concurrency: usize,
) {
    let Ok(client) = reqwest::Client::builder()
        .user_agent(user_agent)
        .timeout(timeout)
        .build()
    else {
        return;
    };
    let client = Arc::new(client);
    // At most `concurrency` questions to the directory at once.
    let permits = Arc::new(tokio::sync::Semaphore::new(crate::pool::clamp(concurrency)));
    let mut tasks = tokio::task::JoinSet::new();
    for (index, item) in software.iter().enumerate() {
        let client = client.clone();
        let permits = permits.clone();
        let (kind, slug) = (item.kind, item.slug.clone());
        tasks.spawn(async move {
            let _permit = permits.acquire_owned().await.ok();
            (index, directory_entry(&client, kind, &slug).await)
        });
    }
    while let Some(result) = tasks.join_next().await {
        if let Ok((index, Some(entry))) = result {
            software[index].latest = entry.latest;
            software[index].withdrawn = entry.withdrawn;
        }
    }
}

struct DirectoryEntry {
    latest: Option<String>,
    withdrawn: Option<String>,
}

async fn directory_entry(
    client: &reqwest::Client,
    kind: SoftwareKind,
    slug: &str,
) -> Option<DirectoryEntry> {
    let address = match kind {
        // Not in the WordPress directory.
        SoftwareKind::Technology => return None,
        SoftwareKind::WordPress => "https://api.wordpress.org/core/version-check/1.7/".to_owned(),
        SoftwareKind::WordPressPlugin => {
            let mut url = Url::parse("https://api.wordpress.org/plugins/info/1.2/").ok()?;
            url.query_pairs_mut()
                .append_pair("action", "plugin_information")
                .append_pair("request[slug]", slug)
                .append_pair("request[fields][sections]", "0")
                .append_pair("request[fields][description]", "0")
                .append_pair("request[fields][versions]", "0")
                .append_pair("request[fields][reviews]", "0");
            url.to_string()
        }
        SoftwareKind::WordPressTheme => {
            let mut url = Url::parse("https://api.wordpress.org/themes/info/1.2/").ok()?;
            url.query_pairs_mut()
                .append_pair("action", "theme_information")
                .append_pair("request[slug]", slug);
            url.to_string()
        }
    };
    let response = client.get(address).send().await.ok()?;
    let body: serde_json::Value = response.json().await.ok()?;
    Some(parse_directory_entry(kind, &body))
}

fn parse_directory_entry(kind: SoftwareKind, body: &serde_json::Value) -> DirectoryEntry {
    if kind == SoftwareKind::WordPress {
        let latest = body["offers"][0]["current"].as_str().map(str::to_owned);
        return DirectoryEntry {
            latest,
            withdrawn: None,
        };
    }
    if body["closed"].as_bool() == Some(true) || body["error"].as_str() == Some("closed") {
        let reason = body["reason_text"]
            .as_str()
            .filter(|text| !text.is_empty())
            .unwrap_or("no reason given");
        let date = body["closed_date"].as_str().unwrap_or("an unknown date");
        return DirectoryEntry {
            latest: None,
            withdrawn: Some(format!("withdrawn on {date}, reason: {reason}")),
        };
    }
    DirectoryEntry {
        latest: body["version"].as_str().map(str::to_owned),
        withdrawn: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Authorization, Header, Subresource};

    fn target() -> ScanTarget {
        ScanTarget::new(
            Url::parse("https://shop.example/").unwrap(),
            Authorization::now("Test", None).unwrap(),
        )
        .unwrap()
    }

    fn page(url: &str, body: &str, resources: &[&str]) -> CrawledPage {
        CrawledPage {
            url: Url::parse(url).unwrap(),
            status: 200,
            kind: ResourceKind::Document,
            headers: vec![Header {
                name: "content-type".into(),
                value: "text/html".into(),
            }],
            body: body.to_owned(),
            title: None,
            forms: Vec::new(),
            subresources: resources
                .iter()
                .map(|url| Subresource {
                    url: Url::parse(url).unwrap(),
                    kind: ResourceKind::Script,
                    integrity: None,
                })
                .collect(),
        }
    }

    fn file(url: &str, body: &str) -> CrawledPage {
        CrawledPage {
            kind: ResourceKind::Other,
            headers: vec![Header {
                name: "content-type".into(),
                value: "text/plain".into(),
            }],
            ..page(url, body, &[])
        }
    }

    #[test]
    fn finds_wordpress_plugins_themes_and_versions() {
        let home = page(
            "https://shop.example/",
            r#"<meta name="generator" content="WordPress 6.1.1" />
               <script>var x = {"url":"https:\/\/shop.example\/wp-content\/plugins\/woocommerce\/assets\/"};</script>"#,
            &[
                "https://shop.example/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.3.1",
                "https://shop.example/wp-content/plugins/elementor/assets/js/frontend.min.js?ver=6.1.1",
                "https://shop.example/wp-content/themes/astra/assets/js/style.min.js?ver=4.0.2",
                "https://cdn.other.example/wp-content/plugins/evil/x.js",
            ],
        );
        let pages = vec![home];
        let seen = sighting(&target(), &pages);
        assert_eq!(
            seen.base.as_ref().unwrap().as_str(),
            "https://shop.example/"
        );
        let plugins: Vec<_> = seen.plugins.iter().map(|(slug, _)| slug.as_str()).collect();
        assert_eq!(plugins, ["contact-form-7", "elementor", "woocommerce"]);
        let files = seen.version_files(&pages);
        assert!(files.iter().any(|url| url.as_str()
            == "https://shop.example/wp-content/plugins/contact-form-7/readme.txt"));
        assert!(
            !files.iter().any(|url| url.path().ends_with("/feed/")),
            "the generator tag already names the version"
        );

        let mut pages = pages;
        pages.push(file(
            "https://shop.example/wp-content/plugins/woocommerce/readme.txt",
            "=== WooCommerce ===\nStable tag: 7.0.0\n\n== Changelog ==\n\n= 7.0.1 2022-10-01 =\n* Fix\n",
        ));
        let found = identify(&target(), &pages);
        let get = |slug: &str| found.iter().find(|item| item.slug == slug).unwrap();
        assert_eq!(get("wordpress").version.as_deref(), Some("6.1.1"));
        assert_eq!(get("contact-form-7").version.as_deref(), Some("5.3.1"));
        assert_eq!(
            get("elementor").version,
            None,
            "a ?ver= equal to the WordPress version says nothing"
        );
        assert_eq!(get("woocommerce").version.as_deref(), Some("7.0.1"));
        assert_eq!(get("woocommerce").how, "its readme.txt");
        assert_eq!(get("astra").version.as_deref(), Some("4.0.2"));
    }

    #[test]
    fn a_site_without_wordpress_has_none() {
        let pages = vec![page("https://shop.example/", "<p>hello</p>", &[])];
        assert!(identify(&target(), &pages).is_empty());
    }

    #[test]
    fn rechecks_identify_plugins_from_their_readme_alone() {
        let pages = vec![file(
            "https://shop.example/wp-content/plugins/akismet/readme.txt",
            "Stable tag: 5.0\n",
        )];
        let found = identify(&target(), &pages);
        let akismet = found.iter().find(|item| item.slug == "akismet").unwrap();
        assert_eq!(akismet.version.as_deref(), Some("5.0"));
    }

    #[test]
    fn reads_readmes_and_style_sheets() {
        assert_eq!(readme_version("Stable tag: trunk\n").as_deref(), None);
        assert_eq!(
            readme_version("Stable tag: 2.1\n== Changelog ==\n= 1.9 =\n").as_deref(),
            Some("2.1")
        );
        assert_eq!(
            readme_version("== Changelog ==\n\n### 3.4.5 - 2024\n").as_deref(),
            Some("3.4.5")
        );
        assert_eq!(
            theme_version("/*\nTheme Name: Astra\nVersion: 4.6.3\n*/").as_deref(),
            Some("4.6.3")
        );
        // Multi-byte UTF-8 character straddling byte 4096 must not panic.
        let utf8_boundary = format!(
            "/*\nVersion: 2.0.1\n*/{}\u{2014}tail",
            "a".repeat(4095 - "/*\nVersion: 2.0.1\n*/".len())
        );
        assert_eq!(theme_version(&utf8_boundary).as_deref(), Some("2.0.1"));
    }

    #[test]
    fn compares_versions_by_number() {
        use std::cmp::Ordering::*;
        assert_eq!(compare_versions("5.10", "5.9.9"), Greater);
        assert_eq!(compare_versions("5.3", "5.3.0"), Equal);
        assert_eq!(compare_versions("1.2.3", "1.2.10"), Less);
    }

    #[test]
    fn reads_the_directory() {
        let closed = serde_json::json!({"error":"closed","closed":true,"closed_date":"2015-09-11","reason_text":"Security Issue"});
        let entry = parse_directory_entry(SoftwareKind::WordPressPlugin, &closed);
        assert!(entry.withdrawn.unwrap().contains("Security Issue"));
        let open = serde_json::json!({"version":"6.2.6"});
        let entry = parse_directory_entry(SoftwareKind::WordPressPlugin, &open);
        assert_eq!(entry.latest.as_deref(), Some("6.2.6"));
        let core = serde_json::json!({"offers":[{"current":"6.8.1"}]});
        let entry = parse_directory_entry(SoftwareKind::WordPress, &core);
        assert_eq!(entry.latest.as_deref(), Some("6.8.1"));
    }
}
