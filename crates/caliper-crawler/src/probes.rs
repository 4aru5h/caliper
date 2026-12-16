//! A short, fixed list of files that sites leave public by mistake.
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

pub const PROBES: &[(&str, When)] = &[
    (".env", When::Always),
    (".git/HEAD", When::Always),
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
    ("phpinfo.php", When::Always),
    ("info.php", When::Always),
    ("server-status", When::Always),
    ("actuator/env", When::Always),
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
        assert!(plain.len() <= 25, "the list stays short");
        assert!(plain.iter().any(|url| url.path() == "/v3/api-docs"));

        let blog = Url::parse("https://example.com/blog/").unwrap();
        let wordpress = addresses(&site, Some(&blog));
        assert!(
            wordpress
                .iter()
                .any(|url| url.path() == "/blog/wp-config.php.bak")
        );
        assert!(wordpress.len() <= 35);
    }
}
