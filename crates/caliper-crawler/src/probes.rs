//! A fixed list of files that sites leave public by mistake.
//!
//! Each is one ordinary `GET`, as any visitor could send. Nothing is
//! submitted or changed, and redirects aren't followed. Whether a response is
//! really such a file is decided by the checks, from its contents, as many
//! sites answer every address with their home page.

use url::Url;

/// When a file is worth asking for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum When {
    Always,
    /// Only on WordPress sites, relative to where WordPress lives.
    WordPress,
}

/// A page that no site has. Its answer is the site's "not found" page, which
/// also serves as the baseline for recognizing the same page given for a
/// probed file (see [`crate::soft404`]).
pub const MISSING_PAGE: &str = "caliper-missing-page-check";

pub const PROBES: &[(&str, When)] = &[
    (".env", When::Always),
    (".env.local", When::Always),
    (".env.production", When::Always),
    (".env.backup", When::Always),
    (".git/HEAD", When::Always),
    (".git/config", When::Always),
    (".svn/wc.db", When::Always),
    (".DS_Store", When::Always),
    (".htpasswd", When::Always),
    (".aws/credentials", When::Always),
    (".vscode/sftp.json", When::Always),
    ("backup.zip", When::Always),
    ("backup.sql", When::Always),
    ("database.sql", When::Always),
    ("dump.sql", When::Always),
    ("db.sql", When::Always),
    ("site.zip", When::Always),
    ("www.zip", When::Always),
    (".npmrc", When::Always),
    ("sftp-config.json", When::Always),
    (".ftpconfig", When::Always),
    (".idea/workspace.xml", When::Always),
    (".bash_history", When::Always),
    ("id_rsa", When::Always),
    (".ssh/id_rsa", When::Always),
    ("docker-compose.yml", When::Always),
    ("config.php.bak", When::Always),
    ("web.config", When::Always),
    ("storage/logs/laravel.log", When::Always),
    ("elmah.axd", When::Always),
    ("trace.axd", When::Always),
    ("adminer.php", When::Always),
    ("phpmyadmin/", When::Always),
    ("phpinfo.php", When::Always),
    ("info.php", When::Always),
    ("server-status", When::Always),
    ("actuator/env", When::Always),
    ("actuator/health", When::Always),
    ("metrics", When::Always),
    (".git/logs/HEAD", When::Always),
    ("telescope", When::Always),
    ("_profiler/", When::Always),
    // Version files of content management systems, read by the fingerprints.
    ("CHANGELOG.txt", When::Always),
    ("administrator/manifests/files/joomla.xml", When::Always),
    ("magento_version", When::Always),
    // A page that doesn't exist, to see whether errors reveal debug details.
    (MISSING_PAGE, When::Always),
    // API descriptions, judged by their contents.
    ("swagger.json", When::Always),
    ("openapi.json", When::Always),
    ("api-docs", When::Always),
    ("v2/api-docs", When::Always),
    ("v3/api-docs", When::Always),
    ("swagger/v1/swagger.json", When::Always),
    ("wp-config.php.bak", When::WordPress),
    ("wp-config.php~", When::WordPress),
    ("wp-config.php.save", When::WordPress),
    ("wp-config.php.old", When::WordPress),
    (".wp-config.php.swp", When::WordPress),
    ("wp-config.txt", When::WordPress),
    ("wp-content/debug.log", When::WordPress),
    ("wp-content/uploads/", When::WordPress),
    ("wp-json/wp/v2/users", When::WordPress),
    ("xmlrpc.php", When::WordPress),
];

/// The addresses to ask for. `site` is the site's root and `wordpress`
/// where WordPress lives, if it does.
pub fn addresses(site: &Url, wordpress: Option<&Url>) -> Vec<Url> {
    let mut urls = Vec::new();
    for (path, when) in PROBES {
        let base = match when {
            When::Always => Some(site),
            When::WordPress => wordpress,
        };
        if let Some(url) = base.and_then(|base| base.join(path).ok())
            && !urls.contains(&url)
        {
            urls.push(url);
        }
    }
    urls
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_for_wordpress_files_only_on_wordpress_sites() {
        let site = Url::parse("https://example.com/").unwrap();
        let plain = addresses(&site, None);
        assert!(plain.iter().any(|url| url.path() == "/.env"));
        assert!(!plain.iter().any(|url| url.path().contains("wp-")));
        assert!(plain.len() <= 60, "the list stays short");
        assert!(plain.iter().any(|url| url.path() == "/v3/api-docs"));

        let blog = Url::parse("https://example.com/blog/").unwrap();
        let wordpress = addresses(&site, Some(&blog));
        assert!(
            wordpress
                .iter()
                .any(|url| url.path() == "/blog/wp-config.php.bak")
        );
        assert!(wordpress.len() <= 62);
    }
}
