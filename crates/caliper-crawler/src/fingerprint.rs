//! Recognizes the software behind a site, beyond WordPress: web servers,
//! languages, frameworks and web applications.
//!
//! Only what was already fetched is read: headers, cookie names, pages and
//! scripts. A version is reported only when the site states it.

use std::sync::LazyLock;

use caliper_core::{CrawledPage, ResourceKind, Software, SoftwareKind};
use regex::Regex;

/// Names as people know them, by slug.
pub const NAMES: &[(&str, &str)] = &[
    ("nginx", "nginx"),
    ("apache", "Apache HTTP Server"),
    ("iis", "Microsoft IIS"),
    ("litespeed", "LiteSpeed"),
    ("openresty", "OpenResty"),
    ("php", "PHP"),
    ("aspnet", "ASP.NET"),
    ("express", "Express"),
    ("nextjs", "Next.js"),
    ("laravel", "Laravel"),
    ("django", "Django"),
    ("drupal", "Drupal"),
    ("magento", "Magento"),
    ("grafana", "Grafana"),
    ("phpmyadmin", "phpMyAdmin"),
    ("openssh", "OpenSSH"),
    ("redis", "Redis"),
    ("postgresql", "PostgreSQL"),
];

/// What people call the software with this slug.
pub fn name(slug: &str) -> &str {
    NAMES
        .iter()
        .find(|(known, _)| *known == slug)
        .map_or(slug, |(_, name)| name)
}

static SERVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(nginx|apache|microsoft-iis|litespeed|openresty)(?:/(\d+(?:\.\d+){0,3}))?")
        .expect("valid pattern")
});
static POWERED_BY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(php|next\.js|express|asp\.net)(?:/(\d+(?:\.\d+){0,3}))?").expect("valid")
});
static DRUPAL_GENERATOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bDrupal\s+(\d+(?:\.\d+){0,2})").expect("valid pattern"));
static GRAFANA_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""buildInfo"\s*:\s*\{[^{}]{0,400}?"version"\s*:\s*"(\d+\.\d+\.\d+)"#)
        .expect("valid pattern")
});
static PMA_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:PMA_VERSION\s*[:=]\s*["']|phpmyadmin[^"'\s]{0,80}\?v=)(\d+\.\d+\.\d+)"#)
        .expect("valid pattern")
});
static NEXT_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"window\.next\s*=\s*\{\s*version\s*:\s*"(\d+\.\d+\.\d+)"#).expect("valid")
});

struct Found(Vec<Software>);

impl Found {
    /// Notes `slug`, keeping a version that was seen before.
    fn add(&mut self, slug: &str, version: Option<&str>, page: &CrawledPage, how: &str) {
        let version = version.map(str::to_owned);
        match self.0.iter_mut().find(|known| known.slug == slug) {
            Some(known) if known.version.is_none() && version.is_some() => {
                known.version = version;
                known.seen_at = page.url.clone();
                known.how = how.to_owned();
            }
            Some(_) => {}
            None => self.0.push(Software {
                kind: SoftwareKind::Technology,
                slug: slug.to_owned(),
                version,
                seen_at: page.url.clone(),
                how: how.to_owned(),
                latest: None,
                withdrawn: None,
            }),
        }
    }
}

fn cookie_names(page: &CrawledPage) -> impl Iterator<Item = String> + '_ {
    page.header("set-cookie").filter_map(|cookie| {
        let name = cookie.split(['=', ';']).next()?.trim();
        (!name.is_empty()).then(|| name.to_ascii_lowercase())
    })
}

/// The software that the fetched pages and scripts reveal, in the order
/// first seen.
pub fn identify(pages: &[CrawledPage]) -> Vec<Software> {
    let mut found = Found(Vec::new());
    for page in pages {
        if page.status == 0 {
            continue;
        }
        for server in page.header("server") {
            if let Some(capture) = SERVER.captures(server) {
                let slug = match capture[1].to_ascii_lowercase().as_str() {
                    "microsoft-iis" => "iis",
                    other => other,
                }
                .to_owned();
                let version = capture.get(2).map(|m| m.as_str());
                found.add(&slug, version, page, "its Server header");
            }
        }
        for powered in page.header("x-powered-by") {
            for capture in POWERED_BY.captures_iter(powered) {
                let slug = match capture[1].to_ascii_lowercase().as_str() {
                    "next.js" => "nextjs",
                    "asp.net" => "aspnet",
                    other => other,
                }
                .to_owned();
                let version = capture.get(2).map(|m| m.as_str());
                found.add(&slug, version, page, "its X-Powered-By header");
            }
        }
        if let Some(version) = page.header("x-aspnet-version").next() {
            let version = version.trim();
            let valid = !version.is_empty() && version.len() < 20;
            found.add(
                "aspnet",
                valid.then_some(version),
                page,
                "its X-AspNet-Version header",
            );
        }
        if page.header("x-drupal-cache").next().is_some()
            || page.header("x-drupal-dynamic-cache").next().is_some()
        {
            found.add("drupal", None, page, "its X-Drupal-Cache header");
        }
        for generator in page.header("x-generator") {
            if let Some(capture) = DRUPAL_GENERATOR.captures(generator) {
                found.add("drupal", Some(&capture[1]), page, "its X-Generator header");
            }
        }

        let cookies: Vec<String> = cookie_names(page).collect();
        let has = |name: &str| cookies.iter().any(|cookie| cookie == name);
        if has("laravel_session") {
            found.add("laravel", None, page, "its session cookie");
        }
        if has("csrftoken") && (has("sessionid") || page.body.contains("csrfmiddlewaretoken")) {
            found.add("django", None, page, "its cookies");
        }
        if has("phpsessid") {
            found.add("php", None, page, "its session cookie");
        }
        if has("grafana_session") {
            found.add("grafana", None, page, "its session cookie");
        }
        if has("phpmyadmin") || has("pma_lang") {
            found.add("phpmyadmin", None, page, "its cookies");
        }
        if has("form_key") && (has("frontend") || has("mage-cache-storage")) {
            found.add("magento", None, page, "its cookies");
        }

        if !(200..300).contains(&page.status) || page.body.is_empty() {
            continue;
        }
        match page.kind {
            ResourceKind::Document => {
                let body = &page.body;
                if body.contains("__NEXT_DATA__") || body.contains("/_next/static/") {
                    found.add("nextjs", None, page, "its page structure");
                }
                if body.contains("csrfmiddlewaretoken") {
                    found.add("django", None, page, "its form fields");
                }
                if body.contains("drupal-settings-json") || body.contains("Drupal.settings") {
                    found.add("drupal", None, page, "its page structure");
                }
                if let Some(capture) = generator(body).and_then(|g| DRUPAL_GENERATOR.captures(g)) {
                    found.add("drupal", Some(&capture[1]), page, "its generator tag");
                }
                if body.contains("Mage.Cookies") || body.contains("/frontend/Magento/") {
                    found.add("magento", None, page, "its page structure");
                }
                if body.contains("grafanaBootData") {
                    let version = GRAFANA_VERSION.captures(body);
                    let version = version.as_ref().map(|capture| &capture[1]);
                    found.add("grafana", version, page, "its start-up data");
                }
                if page
                    .title
                    .as_deref()
                    .is_some_and(|title| title.contains("phpMyAdmin"))
                {
                    let version = PMA_VERSION.captures(body);
                    let version = version.as_ref().map(|capture| &capture[1]);
                    found.add("phpmyadmin", version, page, "its login page");
                }
            }
            ResourceKind::Script => {
                if let Some(capture) = NEXT_VERSION.captures(&page.body) {
                    found.add("nextjs", Some(&capture[1]), page, "its scripts");
                }
            }
            _ => {}
        }
    }
    found.0
}

/// The content of a page's generator tag.
fn generator(body: &str) -> Option<&str> {
    static GENERATOR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)<meta\s[^>]*name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']{1,100})"#,
        )
        .expect("valid pattern")
    });
    GENERATOR
        .captures(body)
        .and_then(|capture| capture.get(1))
        .map(|m| m.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::Header;
    use url::Url;

    fn page(kind: ResourceKind, headers: &[(&str, &str)], body: &str) -> CrawledPage {
        CrawledPage {
            url: Url::parse("https://shop.example/").unwrap(),
            status: 200,
            kind,
            headers: headers
                .iter()
                .map(|(name, value)| Header {
                    name: (*name).into(),
                    value: (*value).into(),
                })
                .collect(),
            body: body.into(),
            title: None,
            forms: Vec::new(),
            subresources: Vec::new(),
        }
    }

    fn version<'a>(found: &'a [Software], slug: &str) -> Option<Option<&'a str>> {
        let item = found.iter().find(|item| item.slug == slug)?;
        Some(item.version.as_deref())
    }

    #[test]
    fn reads_servers_languages_and_frameworks() {
        let home = page(
            ResourceKind::Document,
            &[
                ("Server", "Apache/2.4.49 (Unix) OpenSSL/1.1.1"),
                ("X-Powered-By", "PHP/7.3.10"),
                ("Set-Cookie", "laravel_session=abc; HttpOnly"),
            ],
            r#"<meta name="Generator" content="Drupal 7 (https://www.drupal.org)"><script id="__NEXT_DATA__">{}</script>"#,
        );
        let bundle = page(
            ResourceKind::Script,
            &[("Server", "nginx")],
            r#"window.next={version:"13.4.12",appDir:!0}"#,
        );
        let found = identify(&[home, bundle]);
        assert_eq!(version(&found, "apache"), Some(Some("2.4.49")));
        assert_eq!(version(&found, "php"), Some(Some("7.3.10")));
        assert_eq!(version(&found, "laravel"), Some(None));
        assert_eq!(version(&found, "drupal"), Some(Some("7")));
        assert_eq!(version(&found, "nextjs"), Some(Some("13.4.12")));
        assert_eq!(version(&found, "nginx"), Some(None));
        assert!(
            found
                .iter()
                .all(|item| item.kind == SoftwareKind::Technology)
        );
        assert_eq!(name("nextjs"), "Next.js");
    }

    #[test]
    fn recognizes_admin_applications() {
        let mut login = page(
            ResourceKind::Document,
            &[("Set-Cookie", "pma_lang=en")],
            r#"<link href="./themes/pmahomme/css/theme.css?v=4.8.1">PMA_VERSION:"4.8.1""#,
        );
        login.title = Some("phpMyAdmin".into());
        let grafana = page(
            ResourceKind::Document,
            &[],
            r#"window.grafanaBootData = {"settings":{"buildInfo":{"commit":"x","version":"8.3.0"}}}"#,
        );
        let found = identify(&[login, grafana]);
        assert_eq!(version(&found, "phpmyadmin"), Some(Some("4.8.1")));
        assert_eq!(version(&found, "grafana"), Some(Some("8.3.0")));
    }

    #[test]
    fn a_plain_site_reveals_nothing() {
        let home = page(
            ResourceKind::Document,
            &[("Server", "cloudflare")],
            "<p>hi</p>",
        );
        assert!(identify(&[home]).is_empty());
    }
}
