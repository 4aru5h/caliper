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
    ("joomla", "Joomla"),
    ("grafana", "Grafana"),
    ("phpmyadmin", "phpMyAdmin"),
    ("openssh", "OpenSSH"),
    ("redis", "Redis"),
    ("postgresql", "PostgreSQL"),
    ("tomcat", "Apache Tomcat"),
    ("spring-boot", "Spring Boot"),
    ("jenkins", "Jenkins"),
    ("kibana", "Kibana"),
    ("elasticsearch", "Elasticsearch"),
    ("confluence", "Confluence"),
    ("gitlab", "GitLab"),
    ("envoy", "Envoy"),
];

/// What people call the software with this slug.
pub fn name(slug: &str) -> &str {
    NAMES
        .iter()
        .find(|(known, _)| *known == slug)
        .map_or(slug, |(_, name)| name)
}

static SERVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^\s*(nginx|apache|microsoft-iis|litespeed|openresty|envoy)(?:/(\d+(?:\.\d+){0,3}))?",
    )
    .expect("valid pattern")
});
static POWERED_BY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(php|next\.js|express|asp\.net)(?:/(\d+(?:\.\d+){0,3}))?").expect("valid")
});
static DRUPAL_GENERATOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bDrupal\s+(\d+(?:\.\d+){0,2})").expect("valid pattern"));
static JOOMLA_MANIFEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<extension[^>]*>.{0,400}?<name>(?:files_)?joomla</name>.{0,800}?<version>(\d+\.\d+(?:\.\d+)?)</version>")
        .expect("valid pattern")
});
static DRUPAL_CHANGELOG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*Drupal (\d+\.\d+(?:\.\d+)?), \d{4}-\d{2}-\d{2}").expect("valid")
});
static MAGENTO_VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^Magento/(\d+\.\d+(?:\.\d+)?) \(").expect("valid pattern"));
static GRAFANA_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""buildInfo"\s*:\s*\{[^{}]{0,400}?"version"\s*:\s*"(\d+\.\d+\.\d+)"#)
        .expect("valid pattern")
});
static PMA_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:PMA_VERSION\s*[:=]\s*["']|phpmyadmin[^"'\s]{0,80}\?v=)(\d+\.\d+\.\d+)"#)
        .expect("valid pattern")
});
/// Tomcat's own error and welcome pages: `Apache Tomcat/9.0.30`.
static TOMCAT_VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"Apache Tomcat/(\d+\.\d+\.\d+)").expect("valid pattern"));
/// Confluence names its version in a meta tag on every page.
static CONFLUENCE_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<meta\s+name="ajs-version-number"\s+content="(\d+\.\d+(?:\.\d+)?)""#)
        .expect("valid pattern")
});
/// Elasticsearch's front page: a JSON greeting with its version number.
static ELASTIC_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)"number"\s*:\s*"(\d+\.\d+\.\d+)".{0,600}?"tagline"\s*:\s*"You Know, for Search""#,
    )
    .expect("valid pattern")
});
static NEXT_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"window\.next\s*=\s*\{\s*version\s*:\s*"(\d+\.\d+\.\d+)"#).expect("valid")
});

struct Found(Vec<Software>);

impl Found {
    /// Notes `slug`, keeping a version that was seen before unless this one
    /// states more of it, such as `7.58` after `7`.
    fn add(&mut self, slug: &str, version: Option<&str>, page: &CrawledPage, how: &str) {
        let parts = |v: &str| v.split('.').count();
        let version = version.map(str::to_owned);
        match self.0.iter_mut().find(|known| known.slug == slug) {
            Some(known)
                if version.as_deref().is_some_and(|new| {
                    known
                        .version
                        .as_deref()
                        .is_none_or(|old| parts(new) > parts(old))
                }) =>
            {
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
        if let Some(version) = page.header("x-jenkins").next() {
            let version = version.trim();
            let valid = version.starts_with(|c: char| c.is_ascii_digit())
                && version.len() < 20
                && version.chars().all(|c| c.is_ascii_digit() || c == '.');
            found.add(
                "jenkins",
                valid.then_some(version),
                page,
                "its X-Jenkins header",
            );
        }
        if let Some(version) = page.header("kbn-version").next() {
            let version = version.trim();
            let valid = version.starts_with(|c: char| c.is_ascii_digit())
                && version.len() < 20
                && version.chars().all(|c| c.is_ascii_digit() || c == '.');
            found.add(
                "kibana",
                valid.then_some(version),
                page,
                "its kbn-version header",
            );
        }
        if page.header("x-confluence-request-time").next().is_some() {
            found.add(
                "confluence",
                None,
                page,
                "its X-Confluence-Request-Time header",
            );
        }
        if page.header("x-application-context").next().is_some() {
            found.add(
                "spring-boot",
                None,
                page,
                "its X-Application-Context header",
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
        if has("_gitlab_session") {
            found.add("gitlab", None, page, "its session cookie");
        }
        // Tomcat's error pages name it, and the missing-page probe asks for
        // one. Read before the success check below, as they are 404s.
        let tomcat_page = page.status >= 400
            || page
                .title
                .as_deref()
                .is_some_and(|title| title.starts_with("Apache Tomcat"));
        if page.kind != ResourceKind::Script
            && tomcat_page
            && let Some(capture) = TOMCAT_VERSION.captures(&page.body)
        {
            found.add("tomcat", Some(&capture[1]), page, "its error page");
        }
        if page.status >= 400 && page.body.contains("Whitelabel Error Page") {
            found.add("spring-boot", None, page, "its error page");
        }

        if !(200..300).contains(&page.status) || page.body.is_empty() {
            continue;
        }
        // Version files that the probes ask for, recognized by their contents.
        let path = page.url.path().to_ascii_lowercase();
        if path.ends_with("/administrator/manifests/files/joomla.xml")
            && let Some(capture) = JOOMLA_MANIFEST.captures(&page.body)
        {
            found.add("joomla", Some(&capture[1]), page, "its manifest file");
        }
        if path.ends_with("/changelog.txt")
            && let Some(capture) = DRUPAL_CHANGELOG.captures(&page.body)
        {
            found.add("drupal", Some(&capture[1]), page, "its CHANGELOG.txt");
        }
        if path.ends_with("/magento_version")
            && let Some(capture) = MAGENTO_VERSION.captures(page.body.trim())
        {
            found.add(
                "magento",
                Some(&capture[1]),
                page,
                "its magento_version address",
            );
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
                if generator(body).is_some_and(|g| g.starts_with("Joomla!"))
                    || body.contains("/media/jui/js/")
                    || body.contains("/media/system/js/core.js")
                {
                    found.add("joomla", None, page, "its page structure");
                }
                if body.contains("Mage.Cookies") || body.contains("/frontend/Magento/") {
                    found.add("magento", None, page, "its page structure");
                }
                if let Some(capture) = CONFLUENCE_VERSION.captures(body) {
                    found.add(
                        "confluence",
                        Some(&capture[1]),
                        page,
                        "its version meta tag",
                    );
                }
                if body.contains("content=\"GitLab\"") && body.contains("og:site_name") {
                    found.add("gitlab", None, page, "its page structure");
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
            ResourceKind::Other => {
                if let Some(capture) = ELASTIC_VERSION.captures(&page.body) {
                    found.add("elasticsearch", Some(&capture[1]), page, "its front page");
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
    fn reads_cms_versions_from_their_version_files() {
        let at = |path: &str, body: &str| {
            let mut found = page(ResourceKind::Other, &[], body);
            found.url = Url::parse("https://shop.example/")
                .unwrap()
                .join(path)
                .unwrap();
            found
        };
        let home = page(
            ResourceKind::Document,
            &[],
            r#"<meta name="generator" content="Drupal 7 (https://www.drupal.org)">"#,
        );
        let found = identify(&[
            home,
            at(
                "/CHANGELOG.txt",
                "\nDrupal 7.58, 2018-03-28\n-----------------------\n",
            ),
            at(
                "/administrator/manifests/files/joomla.xml",
                "<?xml version=\"1.0\"?>\n<extension type=\"file\" method=\"upgrade\">\n<name>files_joomla</name>\n<author>Joomla! Project</author>\n<version>4.2.7</version>",
            ),
            at("/magento_version", "Magento/2.3 (Community)"),
        ]);
        assert_eq!(version(&found, "drupal"), Some(Some("7.58")));
        assert_eq!(version(&found, "joomla"), Some(Some("4.2.7")));
        assert_eq!(version(&found, "magento"), Some(Some("2.3")));

        let joomla_home = page(
            ResourceKind::Document,
            &[],
            r#"<meta name="generator" content="Joomla! - Open Source Content Management">"#,
        );
        assert_eq!(version(&identify(&[joomla_home]), "joomla"), Some(None));
        let not_a_changelog = at("/CHANGELOG.txt", "# Changelog\n## 1.0.0");
        assert!(identify(&[not_a_changelog]).is_empty());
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

    #[test]
    fn reads_the_versions_of_java_and_devops_servers() {
        let mut missing = page(
            ResourceKind::Document,
            &[],
            "<html><head><title>HTTP Status 404 – Not Found</title></head><body><h3>Apache Tomcat/9.0.30</h3></body></html>",
        );
        missing.status = 404;
        let quoted = page(
            ResourceKind::Document,
            &[],
            "<p>We upgraded from Apache Tomcat/8.5.11 last year.</p>",
        );
        let jenkins = page(ResourceKind::Document, &[("X-Jenkins", "2.426.2")], "");
        let kibana = page(ResourceKind::Document, &[("kbn-version", "6.6.0")], "");
        let confluence = page(
            ResourceKind::Document,
            &[],
            r#"<meta name="ajs-version-number" content="7.13.6"><meta name="ajs-build-number" content="8703">"#,
        );
        let elastic = page(
            ResourceKind::Other,
            &[],
            r#"{"name":"node-1","version":{"number":"1.4.2","build_hash":"x"},"tagline":"You Know, for Search"}"#,
        );
        let envoy = page(ResourceKind::Document, &[("server", "envoy")], "");
        let gitlab = page(
            ResourceKind::Document,
            &[("set-cookie", "_gitlab_session=abc; path=/; HttpOnly")],
            "",
        );
        let mut whitelabel = page(
            ResourceKind::Document,
            &[],
            "<h1>Whitelabel Error Page</h1>",
        );
        whitelabel.status = 500;
        let found = identify(&[
            missing, quoted, jenkins, kibana, confluence, elastic, envoy, gitlab, whitelabel,
        ]);
        assert_eq!(
            version(&found, "tomcat"),
            Some(Some("9.0.30")),
            "the error page, not the quote"
        );
        assert_eq!(version(&found, "jenkins"), Some(Some("2.426.2")));
        assert_eq!(version(&found, "kibana"), Some(Some("6.6.0")));
        assert_eq!(version(&found, "confluence"), Some(Some("7.13.6")));
        assert_eq!(version(&found, "elasticsearch"), Some(Some("1.4.2")));
        assert_eq!(version(&found, "envoy"), Some(None));
        assert_eq!(version(&found, "gitlab"), Some(None));
        assert_eq!(version(&found, "spring-boot"), Some(None));

        let odd = page(ResourceKind::Document, &[("X-Jenkins", "2.x <script>")], "");
        assert_eq!(version(&identify(&[odd]), "jenkins"), Some(None));
    }
}
