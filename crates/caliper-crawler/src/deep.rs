//! `--deep`: opens pages in the installed Edge, Chrome or Chromium, so that
//! links, scripts and forms that the page's own scripts add are seen too.
//!
//! The browser loads the page as a visitor would, in a new, empty profile
//! that is deleted afterwards, and Caliper reads the finished page from it.
//! It loads what the page loads, as any visitor's browser does, but nothing
//! is clicked or typed, and Caliper itself still requests only addresses in
//! the scope.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use caliper_core::{CrawledPage, Form, Subresource};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use url::Url;

use crate::extract::{HtmlExtract, extract_html};

/// How many pages are opened in the browser, at most.
pub const MAX_RENDERED: usize = 5;
/// How long the page's scripts may run before it is read, in milliseconds
/// of the browser's own clock, which runs ahead when the page is idle.
const SCRIPT_TIME_MS: u32 = 5_000;
/// How long to wait for the browser in all.
const PATIENCE: Duration = Duration::from_secs(30);
/// How much of the finished page is read.
const MAX_DOM_BYTES: u64 = 2 * 1024 * 1024;

/// Opens pages in an installed browser.
#[derive(Debug, Clone)]
pub struct Renderer {
    browser: PathBuf,
    user_agent: String,
}

impl Renderer {
    /// The installed browser, if there is one.
    pub fn find(user_agent: &str) -> Option<Self> {
        Some(Self {
            browser: caliper_core::browser::find_browser()?,
            user_agent: user_agent.to_owned(),
        })
    }

    pub fn with_browser(browser: &Path, user_agent: &str) -> Self {
        Self {
            browser: browser.to_owned(),
            user_agent: user_agent.to_owned(),
        }
    }

    /// The page at `url` once its scripts have run, as HTML.
    pub async fn render(&self, url: &Url) -> Result<String, String> {
        let profile = tempfile::tempdir().map_err(|error| error.to_string())?;
        let mut profile_flag = std::ffi::OsString::from("--user-data-dir=");
        profile_flag.push(profile.path());
        let mut child = Command::new(&self.browser)
            .args(["--headless", "--disable-gpu", "--disable-extensions"])
            .args([
                "--no-first-run",
                "--no-default-browser-check",
                "--mute-audio",
            ])
            .arg(format!("--user-agent={}", self.user_agent))
            .arg(format!("--virtual-time-budget={SCRIPT_TIME_MS}"))
            .arg(profile_flag)
            .arg("--dump-dom")
            .arg(url.as_str())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| format!("could not start the browser: {error}"))?;
        let mut stdout = child.stdout.take().ok_or("the browser gave no output")?;
        let read = async {
            let mut dom = Vec::new();
            (&mut stdout)
                .take(MAX_DOM_BYTES)
                .read_to_end(&mut dom)
                .await
                .map_err(|error| error.to_string())?;
            drop(stdout);
            if dom.len() == MAX_DOM_BYTES as usize {
                let _ = child.kill().await;
            }
            let _ = child.wait().await;
            Ok::<_, String>(dom)
        };
        let dom = tokio::time::timeout(PATIENCE, read)
            .await
            .map_err(|_| "the browser took too long".to_owned())??;
        let dom = String::from_utf8_lossy(&dom).into_owned();
        if dom.trim().is_empty() {
            return Err("the browser returned an empty page".to_owned());
        }
        Ok(dom)
    }
}

/// Adds to `page` the forms and resources that only the rendered page has,
/// and returns what the rendered page holds, for its links and scripts.
pub fn merge(page: &mut CrawledPage, rendered_dom: &str) -> HtmlExtract {
    let rendered = extract_html(&page.url, rendered_dom);
    for form in &rendered.forms {
        if !page.forms.iter().any(|known| same_form(known, form)) {
            page.forms.push(form.clone());
        }
    }
    for resource in &rendered.subresources {
        if !page
            .subresources
            .iter()
            .any(|known| same_resource(known, resource))
        {
            page.subresources.push(resource.clone());
        }
    }
    if page.title.is_none() {
        page.title.clone_from(&rendered.title);
    }
    rendered
}

fn same_form(a: &Form, b: &Form) -> bool {
    a.action == b.action && a.method == b.method && a.inputs == b.inputs
}

fn same_resource(a: &Subresource, b: &Subresource) -> bool {
    a.url == b.url && a.kind == b.kind
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::ResourceKind;

    #[test]
    fn adds_what_scripts_put_on_the_page() {
        let html = r#"<div id="app"></div><script src="/main.js"></script>"#;
        let url = Url::parse("https://shop.example/").unwrap();
        let extracted = extract_html(&url, html);
        let mut page = CrawledPage {
            url,
            status: 200,
            kind: ResourceKind::Document,
            headers: Vec::new(),
            body: html.into(),
            title: None,
            forms: extracted.forms,
            subresources: extracted.subresources,
        };
        let dom = r#"<html><head><title>Shop</title></head><body><div id="app">
            <a href="/account">Account</a>
            <form action="/login" method="post"><input type="password" name="pw"></form>
            </div><script src="/main.js"></script><script src="/chunk-7.js"></script></body></html>"#;
        let rendered = merge(&mut page, dom);
        assert_eq!(page.forms.len(), 1);
        assert_eq!(page.forms[0].inputs[0].kind, "password");
        let scripts: Vec<_> = page.subresources.iter().map(|r| r.url.path()).collect();
        assert_eq!(scripts, ["/main.js", "/chunk-7.js"]);
        assert_eq!(page.title.as_deref(), Some("Shop"));
        assert_eq!(rendered.links, ["/account"]);
        // Merging the same page again adds nothing.
        merge(&mut page, dom);
        assert_eq!(page.forms.len(), 1);
        assert_eq!(page.subresources.len(), 2);
    }

    #[tokio::test]
    async fn a_missing_browser_is_an_error_not_a_crash() {
        let renderer = Renderer::with_browser(
            Path::new("caliper-test-no-such-browser.exe"),
            "CaliperSecurityAudit",
        );
        let url = Url::parse("https://shop.example/").unwrap();
        let error = renderer.render(&url).await.unwrap_err();
        assert!(error.contains("could not start the browser"), "{error}");
    }
}
