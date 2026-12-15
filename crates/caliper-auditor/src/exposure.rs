//! Files left public by mistake: configuration, source code history,
//! backups, diagnostics and folder listings.
//!
//! A response counts only if its contents prove what it is, as many sites
//! answer every address with their home page. Secrets in these files are never
//! copied into evidence: only the names of the settings are.

use caliper_core::cvss::BaseVector;
use caliper_core::{Check, CrawledPage, Evidence, Finding, ScanSnapshot, ScanTarget};

/// Reading a file that holds working passwords or keys.
const LEAKS_CREDENTIALS: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N";
/// Reading private data, such as source code or a database copy.
const LEAKS_DATA: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
/// Reading details that make other attacks easier.
const LEAKS_DETAILS: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N";

/// What kind of exposed file a response is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Environment,
    Git,
    Subversion,
    Backup,
    WordPressConfig,
    PasswordFile,
    CloudCredentials,
    DeployConfig,
    PhpInfo,
    ServerStatus,
    SpringActuator,
    DsStore,
    DebugLog,
    Listing,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Self::Environment => "env",
            Self::Git => "git",
            Self::Subversion => "svn",
            Self::Backup => "backup",
            Self::WordPressConfig => "wp-config-backup",
            Self::PasswordFile => "htpasswd",
            Self::CloudCredentials => "aws-credentials",
            Self::DeployConfig => "sftp-config",
            Self::PhpInfo => "phpinfo",
            Self::ServerStatus => "server-status",
            Self::SpringActuator => "actuator",
            Self::DsStore => "ds-store",
            Self::DebugLog => "debug-log",
            Self::Listing => "directory-listing",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Environment => "Environment file with the site's settings is public",
            Self::Git => "The site's Git repository is public",
            Self::Subversion => "The site's Subversion working copy is public",
            Self::Backup => "A backup or database dump can be downloaded",
            Self::WordPressConfig => "A copy of the WordPress configuration is public",
            Self::PasswordFile => "A password file is public",
            Self::CloudCredentials => "Cloud access keys are public",
            Self::DeployConfig => "A deployment configuration with server logins is public",
            Self::PhpInfo => "A PHP diagnostics page is public",
            Self::ServerStatus => "The web server's status page is public",
            Self::SpringActuator => "The application's settings endpoint is public",
            Self::DsStore => "A macOS folder index file is public",
            Self::DebugLog => "The WordPress debug log is public",
            Self::Listing => "Folder contents can be listed",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Environment => {
                "The site serves its `.env` file, which applications use for their settings. It usually holds database passwords, API keys and the secret that signs logins."
            }
            Self::Git => {
                "The `.git` folder is served. With standard tools anyone can download the site's source code and its whole history, including passwords that were ever committed and later removed."
            }
            Self::Subversion => {
                "The `.svn` folder is served. It lists the site's files and can be used to download their source code."
            }
            Self::Backup => {
                "A backup archive or database dump is served at a predictable address. Such files usually hold the site's source code, its configuration and customers' data."
            }
            Self::WordPressConfig => {
                "An editor or a backup left a copy of `wp-config.php` with a different file ending, so the server sends it as text instead of running it. It holds the database password and the keys that sign logins."
            }
            Self::PasswordFile => {
                "The `.htpasswd` file, which protects folders with a password, is served. Its password hashes can be cracked offline."
            }
            Self::CloudCredentials => {
                "A cloud credentials file is served. The keys in it give access to the account's cloud services."
            }
            Self::DeployConfig => {
                "An editor's deployment settings, such as `.vscode/sftp.json`, are served. They usually hold the login to the web server."
            }
            Self::PhpInfo => {
                "A `phpinfo()` page is public. It shows the server's software versions, file paths and settings, and sometimes environment variables with secrets."
            }
            Self::ServerStatus => {
                "Apache's `server-status` page is public. It shows who is visiting the site right now and which addresses they request, including private ones."
            }
            Self::SpringActuator => {
                "A Spring Boot `actuator/env` endpoint is public. It lists the application's configuration, which often includes passwords."
            }
            Self::DsStore => {
                "A `.DS_Store` file, which a Mac creates in every folder, is served. It lists the names of the files in that folder, including ones that aren't linked anywhere."
            }
            Self::DebugLog => {
                "WordPress's `debug.log` is public. It shows errors with file paths and plugin names, and sometimes visitors' details."
            }
            Self::Listing => {
                "The server lists the contents of a folder that has no index page, so anyone can browse every file in it, including ones that aren't linked anywhere."
            }
        }
    }

    fn remediation(self) -> &'static str {
        match self {
            Self::Environment
            | Self::WordPressConfig
            | Self::CloudCredentials
            | Self::DeployConfig => {
                "Delete the file from the web folder, or block it in the server configuration. Then treat every password and key in it as stolen: change them all, starting with the database password, and check the logs for their use."
            }
            Self::Git | Self::Subversion => {
                "Block access to the folder in the server configuration, or deploy without it. Then change any password or key that was ever committed, as the history may already have been downloaded."
            }
            Self::Backup => {
                "Delete the file from the web folder and keep backups outside it. If it held customers' data, take advice on whether the exposure must be reported, and change the passwords it contained."
            }
            Self::PasswordFile => {
                "Move the file outside the web folder, block access to it, and change the passwords it protects."
            }
            Self::PhpInfo => "Delete the page. It is only meant for testing.",
            Self::ServerStatus => {
                "Allow `server-status` only from the server itself, with `Require local`, or turn off `mod_status`."
            }
            Self::SpringActuator => {
                "Expose only the `health` endpoint publicly (`management.endpoints.web.exposure.include=health`), and protect the rest with a login."
            }
            Self::DsStore => {
                "Delete `.DS_Store` files from the web folder and block them in the server configuration."
            }
            Self::DebugLog => {
                "Set `WP_DEBUG_LOG` to false or to a path outside the web folder, and delete the file."
            }
            Self::Listing => {
                "Turn off folder listings: `Options -Indexes` in Apache, or `autoindex off;` in Nginx."
            }
        }
    }

    fn cwe(self) -> u32 {
        match self {
            Self::Listing => 548,
            Self::Environment
            | Self::WordPressConfig
            | Self::CloudCredentials
            | Self::DeployConfig
            | Self::PasswordFile => 538,
            Self::Git | Self::Subversion | Self::Backup => 527,
            Self::PhpInfo | Self::ServerStatus | Self::SpringActuator | Self::DebugLog => 200,
            Self::DsStore => 538,
        }
    }
}

/// Looks for files that should never be public.
pub struct ExposedFileCheck;

impl Check for ExposedFileCheck {
    fn id(&self) -> &'static str {
        "exposure.files"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut findings: Vec<Finding> = Vec::new();
        for page in &scan.pages {
            if !(200..300).contains(&page.status) {
                continue;
            }
            let Some((kind, detail, credentials)) = recognize(page) else {
                continue;
            };
            let evidence = Evidence::automated(page.url.clone(), detail);
            if let Some(known) = findings
                .iter_mut()
                .find(|finding| finding.id == format!("{}#{}", self.id(), kind.key()))
            {
                known.evidence.push(evidence);
                if credentials {
                    known.cvss = vector(LEAKS_CREDENTIALS);
                }
                continue;
            }
            let mut finding = Finding::automated(self.id(), Some(kind.key()), kind.title());
            finding.description = kind.description().to_owned();
            finding.remediation = kind.remediation().to_owned();
            finding.cwe = Some(kind.cwe());
            finding.cvss = vector(match kind {
                _ if credentials => LEAKS_CREDENTIALS,
                Kind::Environment
                | Kind::Git
                | Kind::Subversion
                | Kind::Backup
                | Kind::WordPressConfig
                | Kind::PasswordFile
                | Kind::CloudCredentials
                | Kind::DeployConfig
                | Kind::SpringActuator => LEAKS_DATA,
                _ => LEAKS_DETAILS,
            });
            finding.evidence.push(evidence);
            findings.push(finding);
        }
        findings
    }
}

fn vector(text: &str) -> Option<BaseVector> {
    text.parse().ok()
}

fn is_html(page: &CrawledPage) -> bool {
    page.header("content-type").any(|value| {
        let value = value.to_ascii_lowercase();
        value.contains("text/html") || value.contains("xhtml")
    }) || looks_like_html(&page.body)
}

fn looks_like_html(body: &str) -> bool {
    let start: String = body
        .trim_start()
        .chars()
        .take(256)
        .collect::<String>()
        .to_ascii_lowercase();
    start.starts_with("<!doctype html") || start.starts_with("<html") || start.contains("<head")
}

/// Settings names that suggest working credentials.
fn secret_names(names: &[String]) -> Vec<&String> {
    const HINTS: &[&str] = &[
        "PASSWORD",
        "PASSWD",
        "PASS",
        "SECRET",
        "TOKEN",
        "KEY",
        "PRIVATE",
        "DSN",
        "CREDENTIAL",
        "AUTH",
    ];
    names
        .iter()
        .filter(|name| {
            let upper = name.to_ascii_uppercase();
            HINTS.iter().any(|hint| upper.contains(hint))
        })
        .collect()
}

fn list(names: &[&String], at_most: usize) -> String {
    let shown: Vec<String> = names
        .iter()
        .take(at_most)
        .map(|name| format!("`{name}`"))
        .collect();
    let more = names.len().saturating_sub(at_most);
    if more > 0 {
        format!("{} and {more} more", shown.join(", "))
    } else {
        shown.join(", ")
    }
}

/// What a response is, a description that holds no secret, and whether it
/// holds working credentials.
fn recognize(page: &CrawledPage) -> Option<(Kind, String, bool)> {
    let path = page.url.path().to_ascii_lowercase();
    let body = page.body.as_str();
    let file = path.rsplit('/').next().unwrap_or_default();

    // A folder listing can be any page.
    if is_listing(page) {
        return Some((
            Kind::Listing,
            "The server lists the folder's contents".to_owned(),
            false,
        ));
    }

    if file == ".env" && !is_html(page) {
        let names = env_names(body);
        if names.len() >= 2 {
            let secrets = secret_names(&names);
            let detail = if secrets.is_empty() {
                format!("Served as text, with {} settings", names.len())
            } else {
                format!(
                    "Served as text, with {} settings including {}",
                    names.len(),
                    list(&secrets, 5)
                )
            };
            return Some((Kind::Environment, detail, !secrets.is_empty()));
        }
    }
    if path.ends_with("/.git/head") {
        let text = body.trim();
        let is_hash = text.len() == 40 && text.chars().all(|c| c.is_ascii_hexdigit());
        if text.starts_with("ref: refs/") || is_hash {
            return Some((
                Kind::Git,
                "`.git/HEAD` is served, so the repository can be downloaded".to_owned(),
                false,
            ));
        }
    }
    if path.ends_with("/.svn/wc.db") && body.starts_with("SQLite format 3") {
        return Some((Kind::Subversion, "`.svn/wc.db` is served".to_owned(), false));
    }
    if (file.ends_with(".zip") && body.starts_with("PK\u{3}\u{4}"))
        || (file.ends_with(".sql") && !is_html(page) && is_sql_dump(body))
    {
        let what = if file.ends_with(".zip") {
            "a ZIP archive"
        } else {
            "a database dump"
        };
        return Some((Kind::Backup, format!("`{file}` is {what}"), false));
    }
    if file.starts_with("wp-config") && !is_html(page) && body.contains("DB_PASSWORD") {
        let detail = "Holds `DB_PASSWORD` and the rest of the database settings".to_owned();
        return Some((Kind::WordPressConfig, detail, true));
    }
    if file == ".htpasswd" && !is_html(page) && is_htpasswd(body) {
        let users = body.lines().filter(|line| line.contains(':')).count();
        let detail = format!("Holds password hashes for {users} user(s)");
        return Some((Kind::PasswordFile, detail, true));
    }
    if path.ends_with("/.aws/credentials")
        && !is_html(page)
        && body.to_ascii_lowercase().contains("aws_access_key_id")
    {
        let detail = "Holds `aws_access_key_id` and its secret".to_owned();
        return Some((Kind::CloudCredentials, detail, true));
    }
    if path.ends_with("/.vscode/sftp.json") && !is_html(page) {
        let lower = body.to_ascii_lowercase();
        if lower.contains("\"host\"")
            && (lower.contains("\"password\"") || lower.contains("\"username\""))
        {
            let credentials = lower.contains("\"password\"");
            let detail = if credentials {
                "Holds the server's address, a username and a password"
            } else {
                "Holds the server's address and a username"
            };
            return Some((Kind::DeployConfig, detail.to_owned(), credentials));
        }
    }
    if (file == "phpinfo.php" || file == "info.php")
        && body.contains("phpinfo()")
        && body.contains("PHP Version")
    {
        let version = body
            .split("PHP Version")
            .nth(1)
            .and_then(|rest| {
                let text: String = rest
                    .chars()
                    .skip_while(|c| !c.is_ascii_digit())
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                (!text.is_empty()).then_some(text)
            })
            .map(|version| format!(", showing PHP {version}"))
            .unwrap_or_default();
        return Some((
            Kind::PhpInfo,
            format!("`{file}` runs `phpinfo()`{version}"),
            false,
        ));
    }
    if file == "server-status" && body.contains("Apache Server Status for") {
        return Some((
            Kind::ServerStatus,
            "Shows Apache's live list of requests".to_owned(),
            false,
        ));
    }
    if path.ends_with("/actuator/env") && body.contains("propertySources") {
        return Some((
            Kind::SpringActuator,
            "Lists the application's configuration".to_owned(),
            false,
        ));
    }
    if file == ".ds_store" && body.starts_with("\0\0\0\u{1}Bud1") {
        return Some((Kind::DsStore, "`.DS_Store` is served".to_owned(), false));
    }
    if file == "debug.log" && !is_html(page) && is_php_log(body) {
        return Some((
            Kind::DebugLog,
            "Holds PHP errors and warnings".to_owned(),
            false,
        ));
    }
    None
}

fn is_listing(page: &CrawledPage) -> bool {
    if let Some(title) = page.title.as_deref() {
        let lower = title.trim().to_ascii_lowercase();
        return lower.starts_with("index of /") || lower.starts_with("directory listing for /");
    }
    let head: String = page.body.chars().take(2048).collect();
    let lower = head.to_ascii_lowercase();
    lower.contains("<title>index of /") || lower.contains("<title>directory listing for /")
}

/// The names in a `.env` file. Values are never kept.
fn env_names(body: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in body.lines().take(500) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((name, _)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let valid = !name.is_empty()
            && name.len() <= 80
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            && name
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
        if valid && !names.iter().any(|known| known == name) {
            names.push(name.to_owned());
        }
    }
    names
}

fn is_sql_dump(body: &str) -> bool {
    let head: String = body.chars().take(65_536).collect();
    head.contains("-- MySQL dump")
        || head.contains("-- MariaDB dump")
        || head.contains("-- PostgreSQL database dump")
        || head.contains("-- phpMyAdmin SQL Dump")
        || (head.contains("CREATE TABLE") && head.contains("INSERT INTO"))
}

fn is_htpasswd(body: &str) -> bool {
    let lines: Vec<&str> = body
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    !lines.is_empty()
        && lines.iter().take(20).all(|line| {
            let Some((user, hash)) = line.split_once(':') else {
                return false;
            };
            !user.is_empty()
                && !user.contains(' ')
                && (hash.starts_with("$apr1$")
                    || hash.starts_with("$2y$")
                    || hash.starts_with("$2a$")
                    || hash.starts_with("$2b$")
                    || hash.starts_with("{SHA}")
                    || hash.starts_with("$5$")
                    || hash.starts_with("$6$")
                    || (hash.len() == 13 && !hash.contains(' ')))
        })
}

fn is_php_log(body: &str) -> bool {
    let head: String = body.chars().take(65_536).collect();
    [
        "PHP Fatal error",
        "PHP Warning",
        "PHP Notice",
        "PHP Deprecated",
        "PHP Parse error",
    ]
    .iter()
    .any(|marker| head.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::cvss::Severity;
    use caliper_core::{Authorization, Header, ResourceKind};
    use chrono::Utc;
    use url::Url;

    fn target() -> ScanTarget {
        ScanTarget::new(
            Url::parse("https://example.com/").unwrap(),
            Authorization::now("Test", None).unwrap(),
        )
        .unwrap()
    }

    fn file(path: &str, content_type: &str, body: &str) -> CrawledPage {
        CrawledPage {
            url: Url::parse("https://example.com/")
                .unwrap()
                .join(path)
                .unwrap(),
            status: 200,
            kind: ResourceKind::Other,
            headers: vec![Header {
                name: "content-type".into(),
                value: content_type.into(),
            }],
            body: body.into(),
            title: None,
            forms: Vec::new(),
            subresources: Vec::new(),
        }
    }

    fn run(pages: Vec<CrawledPage>) -> Vec<Finding> {
        let scan = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages,
            tls: None,
            cors_probed: false,
            coverage_warnings: Vec::new(),
            software: Vec::new(),
        };
        ExposedFileCheck.run(&target(), &scan)
    }

    #[test]
    fn reports_an_env_file_without_copying_its_secrets() {
        let findings = run(vec![file(
            "/.env",
            "text/plain",
            "APP_NAME=Shop\nDB_HOST=localhost\nDB_PASSWORD=hunter2-very-secret\n# comment\nexport STRIPE_SECRET_KEY=sk_live_abc\n",
        )]);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.id, "exposure.files#env");
        assert_eq!(finding.severity(), Severity::Critical);
        let detail = &finding.evidence[0].detail;
        assert!(detail.contains("DB_PASSWORD") && detail.contains("STRIPE_SECRET_KEY"));
        assert!(!detail.contains("hunter2") && !detail.contains("sk_live"));
    }

    #[test]
    fn ignores_sites_that_answer_every_address_with_a_page() {
        let home =
            "<!DOCTYPE html><html><head><title>Shop</title></head><body>APP=1\nB=2</body></html>";
        let findings = run(vec![
            file("/.env", "text/html; charset=utf-8", home),
            file("/.git/HEAD", "text/html", home),
            file("/backup.zip", "text/html", home),
            file("/dump.sql", "text/html", home),
            file("/wp-config.php.bak", "text/html", home),
            file("/phpinfo.php", "text/html", home),
            file("/.DS_Store", "text/html", home),
            file("/wp-content/debug.log", "text/html", home),
        ]);
        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn recognizes_each_kind_by_its_contents() {
        let findings = run(vec![
            file("/.git/HEAD", "text/plain", "ref: refs/heads/main\n"),
            file("/backup.zip", "application/zip", "PK\u{3}\u{4}\u{14}\0rest"),
            file(
                "/dump.sql",
                "application/sql",
                "-- MySQL dump 10.13\nCREATE TABLE users (id int);",
            ),
            file(
                "/wp-config.php.bak",
                "text/plain",
                "<?php define( 'DB_PASSWORD', 'x' );",
            ),
            file(
                "/phpinfo.php",
                "text/html",
                "<html><title>phpinfo()</title><h1>PHP Version 7.4.3</h1>",
            ),
            file(
                "/.DS_Store",
                "application/octet-stream",
                "\0\0\0\u{1}Bud1\0\0",
            ),
            file(
                "/wp-content/debug.log",
                "text/plain",
                "[01-Jan-2024] PHP Warning: Undefined variable",
            ),
            file(
                "/wp-content/uploads/",
                "text/html",
                "<html><head><title>Index of /wp-content/uploads</title></head>",
            ),
            file("/.htpasswd", "text/plain", "admin:$apr1$abc$def\n"),
        ]);
        let keys: Vec<&str> = findings.iter().map(Finding::kind).collect();
        for key in [
            "exposure.files#git",
            "exposure.files#backup",
            "exposure.files#wp-config-backup",
            "exposure.files#phpinfo",
            "exposure.files#ds-store",
            "exposure.files#debug-log",
            "exposure.files#directory-listing",
            "exposure.files#htpasswd",
        ] {
            assert!(keys.contains(&key), "missing {key} in {keys:?}");
        }
        let backup = findings
            .iter()
            .find(|finding| finding.id.ends_with("#backup"))
            .unwrap();
        assert_eq!(backup.evidence.len(), 2, "one finding for both backups");
        let phpinfo = findings
            .iter()
            .find(|finding| finding.id.ends_with("#phpinfo"))
            .unwrap();
        assert!(phpinfo.evidence[0].detail.contains("7.4.3"));
    }

    #[test]
    fn a_missing_file_is_no_finding() {
        let mut page = file("/.env", "text/plain", "A=1\nB=2");
        page.status = 404;
        assert!(run(vec![page]).is_empty());
    }
}
