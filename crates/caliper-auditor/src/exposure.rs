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
    PackageToken,
    IdeProject,
    ShellHistory,
    PrivateKey,
    DockerCompose,
    ConfigBackup,
    AppLog,
    DatabaseAdmin,
    HealthDetails,
    Metrics,
    DebugDashboard,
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
            Self::PackageToken => "npmrc",
            Self::IdeProject => "ide-project",
            Self::ShellHistory => "shell-history",
            Self::PrivateKey => "ssh-private-key",
            Self::DockerCompose => "docker-compose",
            Self::ConfigBackup => "config-backup",
            Self::AppLog => "app-log",
            Self::DatabaseAdmin => "database-admin",
            Self::HealthDetails => "actuator-health",
            Self::Metrics => "metrics",
            Self::DebugDashboard => "debug-dashboard",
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
            Self::PackageToken => "A package registry token is public",
            Self::IdeProject => "An editor's project file is public",
            Self::ShellHistory => "A server's command history is public",
            Self::PrivateKey => "An SSH private key is public",
            Self::DockerCompose => "The site's Docker Compose file is public",
            Self::ConfigBackup => "A configuration file is public",
            Self::AppLog => "The application's error log is public",
            Self::DatabaseAdmin => "A database admin panel is open to the internet",
            Self::HealthDetails => "The application's detailed health report is public",
            Self::Metrics => "The application's monitoring metrics are public",
            Self::DebugDashboard => "A framework's debugging dashboard is public",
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
            Self::PackageToken => {
                "The `.npmrc` file is served with a token for a package registry. Whoever holds it can download private packages, and often publish new versions of them."
            }
            Self::IdeProject => {
                "A JetBrains `.idea/workspace.xml` file is served. It names the project's files, folders and run settings, which maps the application for an attacker."
            }
            Self::ShellHistory => {
                "A `.bash_history` file is served. It records commands typed on the server, which often include passwords, server names and file paths."
            }
            Self::PrivateKey => {
                "An SSH private key is served. If it is still trusted by a server, whoever downloads it can log in to that server."
            }
            Self::DockerCompose => {
                "The `docker-compose.yml` file is served. It describes every service behind the site, and often holds their passwords."
            }
            Self::ConfigBackup => {
                "A configuration file, or a backup copy of one, is served as text instead of being run or refused. Such files hold database logins and other secrets."
            }
            Self::AppLog => {
                "The application's error log or trace page is public. It shows errors with file paths and code, and often visitors' requests and personal details."
            }
            Self::DatabaseAdmin => {
                "A web panel for managing the database, such as phpMyAdmin or Adminer, answers anyone on the internet. Automated tools try common passwords against these panels all day, and a login gives full control of the data."
            }
            Self::HealthDetails => {
                "Spring Boot's `actuator/health` endpoint shows its full details to anyone: which database and other services the application uses, their versions, and its disk space. A short `UP` answer would be harmless; this one maps the systems behind the site."
            }
            Self::Metrics => {
                "A Prometheus `metrics` page is public. It lists the application's internal counters, which name its routes, libraries, versions and sometimes customers or hosts."
            }
            Self::DebugDashboard => {
                "A debugging dashboard such as Laravel Telescope or the Symfony Profiler answers anyone. These record every request the site receives, including session cookies, passwords typed into forms and database queries, so whoever opens it can take over visitors' accounts."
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
            Self::DsStore | Self::IdeProject => 538,
            Self::PackageToken | Self::PrivateKey | Self::DockerCompose | Self::ConfigBackup => 538,
            Self::ShellHistory | Self::AppLog => 532,
            Self::DatabaseAdmin => 1220,
            Self::HealthDetails | Self::Metrics => 200,
            Self::DebugDashboard => 489,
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
                | Kind::SpringActuator
                | Kind::PackageToken
                | Kind::ShellHistory
                | Kind::PrivateKey
                | Kind::DockerCompose
                | Kind::ConfigBackup
                | Kind::AppLog => LEAKS_DATA,
                Kind::DebugDashboard => LEAKS_CREDENTIALS,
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

/// A line of a Git reflog: two commit hashes, an author and a time.
fn is_reflog_line(line: &str) -> bool {
    let mut parts = line.splitn(3, ' ');
    let hash = |part: Option<&str>| {
        part.is_some_and(|part| part.len() == 40 && part.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    hash(parts.next())
        && hash(parts.next())
        && parts
            .next()
            .is_some_and(|rest| rest.contains('<') && rest.contains('>'))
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

    if file.starts_with(".env") && !file.ends_with(".example") && !is_html(page) {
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
    if path.ends_with("/.git/config") && !is_html(page) {
        let lower = body.to_ascii_lowercase();
        if lower.contains("[core]") && lower.contains("repositoryformatversion") {
            let credentials = url_with_password(body);
            let detail = if credentials {
                "`.git/config` is served, and its remote address holds a password or token"
            } else {
                "`.git/config` is served, so the repository can be downloaded"
            };
            return Some((Kind::Git, detail.to_owned(), credentials));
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
    if (path.ends_with("/.vscode/sftp.json") || file == "sftp-config.json" || file == ".ftpconfig")
        && !is_html(page)
    {
        let lower = body.to_ascii_lowercase();
        let has_password = lower.contains("\"password\"") || lower.contains("\"pass\"");
        if lower.contains("\"host\"")
            && (has_password || lower.contains("\"username\"") || lower.contains("\"user\""))
        {
            let credentials = has_password;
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
    if path.ends_with("/.git/logs/head") && !is_html(page) {
        let commits = body.lines().filter(|line| is_reflog_line(line)).count();
        if commits > 0 {
            let detail = format!(
                "`.git/logs/HEAD` is served, recording {commits} commit(s) with their authors' names and email addresses"
            );
            return Some((Kind::Git, detail, false));
        }
    }
    if path.ends_with("/actuator/health")
        && !is_html(page)
        && let Ok(serde_json::Value::Object(health)) =
            serde_json::from_str::<serde_json::Value>(body)
        && health.contains_key("status")
        && let Some(serde_json::Value::Object(parts)) =
            health.get("components").or_else(|| health.get("details"))
        && !parts.is_empty()
    {
        let names: Vec<&str> = parts.keys().map(String::as_str).take(6).collect();
        let detail = format!("Shows the health of {}", names.join(", "));
        return Some((Kind::HealthDetails, detail, false));
    }
    if file == "metrics"
        && !is_html(page)
        && body.lines().any(|line| line.starts_with("# HELP "))
        && body.lines().any(|line| line.starts_with("# TYPE "))
    {
        let count = body
            .lines()
            .filter(|line| line.starts_with("# TYPE "))
            .count();
        let detail = format!("Serves {count} Prometheus metrics");
        return Some((Kind::Metrics, detail, false));
    }
    if path.trim_end_matches('/').ends_with("/telescope")
        && (body.contains("window.Telescope") || body.contains("Laravel Telescope"))
    {
        let detail = "Laravel Telescope's dashboard answers without a login".to_owned();
        return Some((Kind::DebugDashboard, detail, false));
    }
    if path.trim_end_matches('/').ends_with("/_profiler")
        && body.contains("Symfony Profiler")
        && (body.contains("sf-toolbar") || body.contains("/_profiler/"))
    {
        let detail = "The Symfony Profiler answers without a login".to_owned();
        return Some((Kind::DebugDashboard, detail, false));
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
    if file == ".npmrc"
        && !is_html(page)
        && (body.contains("_authToken=") || body.contains("_auth="))
    {
        return Some((
            Kind::PackageToken,
            "Holds a registry `_authToken`".to_owned(),
            true,
        ));
    }
    if path.ends_with("/.idea/workspace.xml")
        && body.contains("<project version=")
        && body.contains("<component name=")
    {
        return Some((
            Kind::IdeProject,
            "`.idea/workspace.xml` is served".to_owned(),
            false,
        ));
    }
    if file == ".bash_history" && !is_html(page) && is_shell_history(body) {
        let lines = body.lines().filter(|line| !line.trim().is_empty()).count();
        return Some((
            Kind::ShellHistory,
            format!("Holds {lines} commands typed on a server"),
            false,
        ));
    }
    if (file == "id_rsa" || path.ends_with("/.ssh/id_rsa"))
        && body.contains("-----BEGIN")
        && body.contains("PRIVATE KEY-----")
    {
        return Some((
            Kind::PrivateKey,
            format!("`{file}` holds a private key"),
            true,
        ));
    }
    if file == "docker-compose.yml" && !is_html(page) {
        let lower = body.to_ascii_lowercase();
        if lower.contains("services:") && (lower.contains("image:") || lower.contains("build:")) {
            let credentials = ["password", "secret", "token", "api_key"]
                .iter()
                .any(|word| lower.contains(word));
            let detail = if credentials {
                "Lists the site's services, with settings named like passwords or keys"
            } else {
                "Lists the site's services"
            };
            return Some((Kind::DockerCompose, detail.to_owned(), credentials));
        }
    }
    if file == "config.php.bak" && !is_html(page) && body.trim_start().starts_with("<?php") {
        let credentials = body.to_ascii_lowercase().contains("pass");
        return Some((
            Kind::ConfigBackup,
            "`config.php.bak` is served as text, with its PHP source".to_owned(),
            credentials,
        ));
    }
    if file == "web.config" && !is_html(page) && body.contains("<configuration") {
        let lower = body.to_ascii_lowercase();
        let credentials = lower.contains("password=") || lower.contains("pwd=");
        let detail = if credentials {
            "`web.config` is served, with a connection string that holds a password"
        } else {
            "`web.config` is served"
        };
        return Some((Kind::ConfigBackup, detail.to_owned(), credentials));
    }
    if file == "laravel.log"
        && !is_html(page)
        && (body.contains(".ERROR: ") || body.contains("[stacktrace]"))
    {
        return Some((
            Kind::AppLog,
            "Laravel's log is served, with errors and stack traces".to_owned(),
            false,
        ));
    }
    if file == "elmah.axd" && body.contains("Error Log for") {
        return Some((
            Kind::AppLog,
            "ELMAH lists the application's errors".to_owned(),
            false,
        ));
    }
    if file == "trace.axd" && body.contains("Application Trace") {
        return Some((
            Kind::AppLog,
            "ASP.NET's trace page lists recent requests".to_owned(),
            false,
        ));
    }
    if file == "adminer.php"
        && body.contains("Adminer")
        && (body.contains("auth[username]") || body.contains("auth[driver]"))
    {
        return Some((
            Kind::DatabaseAdmin,
            "Adminer's login page answers".to_owned(),
            false,
        ));
    }
    if path.ends_with("/phpmyadmin/")
        && body.contains("phpMyAdmin")
        && (body.contains("pma_username") || body.contains("input_username"))
    {
        return Some((
            Kind::DatabaseAdmin,
            "phpMyAdmin's login page answers".to_owned(),
            false,
        ));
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

/// Whether an address such as `https://user:token@host/` holds a password.
fn url_with_password(text: &str) -> bool {
    text.lines().any(|line| {
        let Some((_, rest)) = line.split_once("://") else {
            return false;
        };
        let authority = rest.split(['/', ' ']).next().unwrap_or_default();
        authority
            .rsplit_once('@')
            .is_some_and(|(credentials, _)| credentials.contains(':') || credentials.len() >= 20)
    })
}

fn is_shell_history(body: &str) -> bool {
    const COMMANDS: &[&str] = &[
        "cd ",
        "ls",
        "sudo ",
        "git ",
        "cat ",
        "vi ",
        "vim ",
        "nano ",
        "mysql",
        "ssh ",
        "scp ",
        "php ",
        "npm ",
        "docker ",
        "systemctl ",
        "apt ",
        "yum ",
        "rm ",
        "cp ",
        "mv ",
        "chmod ",
        "exit",
    ];
    let lines: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(200)
        .collect();
    let commands = lines
        .iter()
        .filter(|line| COMMANDS.iter().any(|command| line.starts_with(command)))
        .count();
    lines.len() >= 3 && commands * 2 >= lines.len()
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

    /// Attack chains, scores and compliance in `caliper-core` name file
    /// kinds by their keys. A misspelt or renamed key would silently never
    /// match, so each one must be a key given here.
    #[test]
    fn every_file_kind_named_elsewhere_is_one_given_here() {
        let given: Vec<&str> = [
            Kind::Environment,
            Kind::Git,
            Kind::Subversion,
            Kind::Backup,
            Kind::WordPressConfig,
            Kind::PasswordFile,
            Kind::CloudCredentials,
            Kind::DeployConfig,
            Kind::PhpInfo,
            Kind::ServerStatus,
            Kind::SpringActuator,
            Kind::DsStore,
            Kind::DebugLog,
            Kind::Listing,
            Kind::PackageToken,
            Kind::IdeProject,
            Kind::ShellHistory,
            Kind::PrivateKey,
            Kind::DockerCompose,
            Kind::ConfigBackup,
            Kind::AppLog,
            Kind::DatabaseAdmin,
            Kind::HealthDetails,
            Kind::Metrics,
            Kind::DebugDashboard,
        ]
        .into_iter()
        .map(Kind::key)
        .collect();
        let named: Vec<&str> = caliper_core::named_kinds()
            .into_iter()
            .filter_map(|kind| kind.strip_prefix("exposure.files#"))
            .collect();
        assert!(named.len() > 10, "{named:?}");
        for key in named {
            assert!(given.contains(&key), "exposure.files#{key} is never given");
        }
    }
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
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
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
    fn recognizes_the_files_bots_look_for() {
        let findings = run(vec![
            file(
                "/.git/config",
                "text/plain",
                "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://deploy:ghp_abcdefabcdef@github.com/shop/site.git\n",
            ),
            file(
                "/.env.production",
                "text/plain",
                "APP_KEY=base64:x\nDB_PASSWORD=y\n",
            ),
            file(
                "/.npmrc",
                "text/plain",
                "//registry.npmjs.org/:_authToken=npm_x\n",
            ),
            file(
                "/id_rsa",
                "text/plain",
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n",
            ),
            file(
                "/.bash_history",
                "text/plain",
                "cd /var/www\nmysql -u root -pHunter2\nls -la\nsudo systemctl restart nginx\n",
            ),
            file(
                "/docker-compose.yml",
                "text/plain",
                "services:\n  db:\n    image: mysql:8\n    environment:\n      MYSQL_ROOT_PASSWORD: x\n",
            ),
            file(
                "/web.config",
                "application/xml",
                "<configuration><connectionStrings><add connectionString=\"Server=db;User Id=sa;Password=x\"/></connectionStrings></configuration>",
            ),
            file(
                "/storage/logs/laravel.log",
                "text/plain",
                "[2026-01-01 10:00:00] production.ERROR: SQLSTATE[HY000] {\"exception\":\"[object]\"}\n[stacktrace]\n",
            ),
            file(
                "/adminer.php",
                "text/html",
                "<html><title>Login - Adminer</title><input name=\"auth[driver]\"><input name=\"auth[username]\">",
            ),
            file(
                "/.idea/workspace.xml",
                "application/xml",
                "<?xml version=\"1.0\"?><project version=\"4\"><component name=\"ChangeListManager\">",
            ),
        ]);
        let keys: Vec<&str> = findings.iter().map(Finding::kind).collect();
        for key in [
            "exposure.files#git",
            "exposure.files#env",
            "exposure.files#npmrc",
            "exposure.files#ssh-private-key",
            "exposure.files#shell-history",
            "exposure.files#docker-compose",
            "exposure.files#config-backup",
            "exposure.files#app-log",
            "exposure.files#database-admin",
            "exposure.files#ide-project",
        ] {
            assert!(keys.contains(&key), "missing {key} in {keys:?}");
        }
        let git = findings.iter().find(|f| f.id.ends_with("#git")).unwrap();
        assert_eq!(git.severity(), Severity::Critical, "a token in the remote");
        for finding in &findings {
            for evidence in &finding.evidence {
                assert!(!evidence.detail.contains("Hunter2") && !evidence.detail.contains("ghp_"));
            }
        }
    }

    #[test]
    fn ordinary_pages_at_these_addresses_are_not_files() {
        let page = "<!DOCTYPE html><html><head><title>Shop</title></head><body>services: image: [core] repositoryformatversion -----BEGIN RSA PRIVATE KEY----- _authToken=</body></html>";
        let findings = run(vec![
            file("/.git/config", "text/html", page),
            file("/.npmrc", "text/html", page),
            file("/docker-compose.yml", "text/html", page),
            file("/.bash_history", "text/html", page),
            file("/phpmyadmin/", "text/html", page),
        ]);
        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn a_missing_file_is_no_finding() {
        let mut page = file("/.env", "text/plain", "A=1\nB=2");
        page.status = 404;
        assert!(run(vec![page]).is_empty());
    }

    #[test]
    fn recognizes_health_metrics_reflogs_and_debug_dashboards() {
        let findings = run(vec![
            file(
                "/actuator/health",
                "application/vnd.spring-boot.actuator.v3+json",
                r#"{"status":"UP","components":{"db":{"status":"UP","details":{"database":"PostgreSQL"}},"diskSpace":{"status":"UP"},"redis":{"status":"UP"}}}"#,
            ),
            file("/actuator/health", "application/json", r#"{"status":"UP"}"#),
            file(
                "/metrics",
                "text/plain; version=0.0.4",
                "# HELP http_requests_total Requests.\n# TYPE http_requests_total counter\nhttp_requests_total{route=\"/api/orders\"} 1027\n",
            ),
            file(
                "/.git/logs/HEAD",
                "text/plain",
                "0000000000000000000000000000000000000000 3f786850e387550fdab836ed7e6dc881de23001b Ravi Kumar <ravi@shop.example> 1700000000 +0530\tcommit (initial): first\n",
            ),
            file(
                "/telescope",
                "text/html",
                "<html><head><title>Telescope</title></head><body><div id=\"telescope\" v-cloak></div><script>window.Telescope = {\"path\":\"telescope\"};</script></body></html>",
            ),
            file(
                "/_profiler/",
                "text/html",
                "<html><head><title>Symfony Profiler</title></head><body><div class=\"sf-toolbar\"></div><a href=\"/_profiler/abc123\">abc123</a></body></html>",
            ),
        ]);
        let kinds: Vec<&str> = findings.iter().map(Finding::kind).collect();
        assert_eq!(
            kinds,
            [
                "exposure.files#actuator-health",
                "exposure.files#metrics",
                "exposure.files#git",
                "exposure.files#debug-dashboard",
            ]
        );
        assert_eq!(
            findings[0].evidence.len(),
            1,
            "a short UP answer is harmless"
        );
        assert!(
            findings[0].evidence[0]
                .detail
                .contains("db, diskSpace, redis")
        );
        assert!(
            !findings[2].evidence[0].detail.contains("ravi@"),
            "authors aren't copied"
        );
        assert_eq!(findings[3].evidence.len(), 2);
        assert_eq!(findings[3].severity(), Severity::Critical);

        // The same addresses answered by an ordinary page are nothing.
        let page = "<!DOCTYPE html><html><body>Our metrics: # HELP and # TYPE are words. Telescope rentals. Symfony Profiler tips.</body></html>";
        let ordinary = run(vec![
            file("/metrics", "text/html", page),
            file("/telescope", "text/html", page),
            file("/_profiler/", "text/html", page),
            file("/.git/logs/HEAD", "text/html", page),
            file("/actuator/health", "text/html", page),
        ]);
        assert!(ordinary.is_empty(), "{ordinary:?}");
    }
}
