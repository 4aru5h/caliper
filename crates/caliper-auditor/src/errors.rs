//! Error pages that show debug details: stack traces, source code, file
//! paths and settings.
//!
//! Frameworks show these pages with an error status, such as the answer to
//! the missing page the crawler asks for, so only those count: a blog post
//! quoting a stack trace is served with 200. PHP's warnings are the
//! exception, as PHP prints them into ordinary pages. Scripts are never
//! read, as bundles often contain these words as text.

use caliper_core::cvss::BaseVector;
use caliper_core::{Check, CrawledPage, Evidence, Finding, ResourceKind, ScanSnapshot, ScanTarget};

/// Reading code, paths and settings that make other attacks easier.
const REVEALS_DETAILS: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N";
/// An interactive debugger that can run code once its PIN is known.
const DEBUG_CONSOLE: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H";

struct Framework {
    key: &'static str,
    name: &'static str,
    /// Every one of these must be on the page.
    all: &'static [&'static str],
    /// And at least one of these, if any are given.
    any: &'static [&'static str],
    vector: &'static str,
    /// Whether a page served with success can count.
    on_success: bool,
}

const FRAMEWORKS: &[Framework] = &[
    Framework {
        key: "werkzeug",
        name: "Werkzeug (Flask) interactive debugger",
        all: &["Werkzeug Debugger"],
        any: &["__debugger__", "class=\"debugger\"", "class=debugger"],
        vector: DEBUG_CONSOLE,
        on_success: false,
    },
    Framework {
        key: "django",
        name: "Django debug page",
        all: &["DEBUG = True"],
        any: &[
            "You're seeing this error because",
            "You’re seeing this error because",
        ],
        vector: REVEALS_DETAILS,
        on_success: false,
    },
    Framework {
        key: "laravel",
        name: "Laravel debug page",
        all: &["Illuminate\\"],
        any: &["Whoops", "ignition", "Ignition", "Stack trace"],
        vector: REVEALS_DETAILS,
        on_success: false,
    },
    Framework {
        key: "symfony",
        name: "Symfony debug page",
        all: &["Symfony\\Component\\"],
        any: &[
            "Stack Trace",
            "stack trace",
            "sf-toolbar",
            "exception-message",
        ],
        vector: REVEALS_DETAILS,
        on_success: false,
    },
    Framework {
        key: "rails",
        name: "Ruby on Rails debug page",
        all: &["Rails.root"],
        any: &[
            "Action Controller: Exception caught",
            "Routing Error",
            "Application Trace",
        ],
        vector: REVEALS_DETAILS,
        on_success: false,
    },
    Framework {
        key: "aspnet",
        name: "ASP.NET detailed error page",
        all: &["Server Error in '/"],
        any: &["Stack Trace:", "Source Error:"],
        vector: REVEALS_DETAILS,
        on_success: false,
    },
    Framework {
        key: "express",
        name: "Node.js stack trace",
        all: &["    at "],
        any: &[
            "node_modules/express",
            "node_modules\\express",
            "at Layer.handle",
        ],
        vector: REVEALS_DETAILS,
        on_success: false,
    },
    Framework {
        key: "java",
        name: "Java stack trace",
        all: &["\tat "],
        any: &["java.lang.", "org.springframework.", "org.apache.catalina"],
        vector: REVEALS_DETAILS,
        on_success: false,
    },
    Framework {
        key: "python",
        name: "Python traceback",
        all: &["Traceback (most recent call last)", "File \""],
        any: &[],
        vector: REVEALS_DETAILS,
        on_success: false,
    },
    Framework {
        key: "php",
        name: "PHP error message",
        all: &[" on line <b>"],
        any: &[
            "<b>Fatal error</b>:",
            "<b>Warning</b>:",
            "<b>Parse error</b>:",
        ],
        vector: REVEALS_DETAILS,
        on_success: true,
    },
];

fn shows(page: &CrawledPage, framework: &Framework) -> bool {
    let body = &page.body;
    (framework.on_success || page.status >= 400)
        && framework.all.iter().all(|marker| body.contains(marker))
        && (framework.any.is_empty() || framework.any.iter().any(|marker| body.contains(marker)))
}

/// Pages that show a framework's debug details to anyone.
pub struct DebugErrorCheck;

impl Check for DebugErrorCheck {
    fn id(&self) -> &'static str {
        "exposure.debug-errors"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut findings: Vec<Finding> = Vec::new();
        for page in &scan.pages {
            if !matches!(page.kind, ResourceKind::Document | ResourceKind::Other)
                || page.body.is_empty()
            {
                continue;
            }
            // The first framework that matches: Werkzeug pages are also
            // Python tracebacks.
            let Some(framework) = FRAMEWORKS.iter().find(|f| shows(page, f)) else {
                continue;
            };
            let evidence = Evidence::automated(
                page.url.clone(),
                format!("HTTP {} answered with a {}", page.status, framework.name),
            );
            let id = format!("{}#{}", self.id(), framework.key);
            if let Some(known) = findings.iter_mut().find(|finding| finding.id == id) {
                if known.evidence.len() < 5 {
                    known.evidence.push(evidence);
                }
                continue;
            }
            let mut finding = Finding::automated(
                self.id(),
                Some(framework.key),
                format!("Error pages show a {}", framework.name),
            );
            finding.description = if framework.key == "werkzeug" {
                "The site runs with Werkzeug's debugger turned on. Its error pages show the application's code, and offer a console that runs any Python command once its PIN is entered. The PIN can sometimes be worked out from details the site reveals.".to_owned()
            } else {
                format!(
                    "When something goes wrong, the site answers with a {} instead of a plain error page. It shows source code, file paths, software versions and sometimes settings, which tells an attacker how the application is built. Automated tools request broken addresses on purpose to get these pages.",
                    framework.name
                )
            };
            finding.cwe = Some(209);
            finding.cvss = framework.vector.parse::<BaseVector>().ok();
            finding.evidence.push(evidence);
            findings.push(finding);
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::Authorization;
    use caliper_core::cvss::Severity;
    use chrono::Utc;
    use url::Url;

    fn run(pages: Vec<(ResourceKind, u16, &str)>) -> Vec<Finding> {
        let target = ScanTarget::new(
            Url::parse("https://example.com/").unwrap(),
            Authorization::now("Test", None).unwrap(),
        )
        .unwrap();
        let pages = pages
            .into_iter()
            .enumerate()
            .map(|(i, (kind, status, body))| CrawledPage {
                url: Url::parse(&format!("https://example.com/p{i}")).unwrap(),
                status,
                kind,
                headers: Vec::new(),
                body: body.into(),
                title: None,
                forms: Vec::new(),
                subresources: Vec::new(),
            })
            .collect();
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
        DebugErrorCheck.run(&target, &scan)
    }

    #[test]
    fn recognizes_debug_pages_by_framework() {
        let found = run(vec![
            (
                ResourceKind::Other,
                404,
                "<title>Page not found</title>You're seeing this error because you have <code>DEBUG = True</code> in your Django settings file.",
            ),
            (
                ResourceKind::Document,
                500,
                "<h1>Server Error in '/' Application.</h1><b>Stack Trace:</b>",
            ),
            (
                ResourceKind::Other,
                500,
                "<title>TypeError // Werkzeug Debugger</title><div class=\"debugger\">Traceback (most recent call last):\n  File \"app.py\"",
            ),
            (
                ResourceKind::Document,
                200,
                "<br />\n<b>Warning</b>:  include(config.php): failed to open stream in <b>/var/www/index.php</b> on line <b>4</b>",
            ),
        ]);
        let keys: Vec<&str> = found.iter().map(Finding::kind).collect();
        assert_eq!(
            keys,
            [
                "exposure.debug-errors#django",
                "exposure.debug-errors#aspnet",
                "exposure.debug-errors#werkzeug",
                "exposure.debug-errors#php",
            ]
        );
        assert_eq!(found[2].severity(), Severity::High);
        assert_eq!(found[0].severity(), Severity::Medium);
    }

    #[test]
    fn scripts_and_plain_error_pages_are_not_debug_pages() {
        let found = run(vec![
            (
                ResourceKind::Script,
                200,
                "var s=\"Traceback (most recent call last)\"+\"File \\\"\";var d=\"DEBUG = True You're seeing this error because\";",
            ),
            (
                ResourceKind::Other,
                404,
                "<h1>Not Found</h1><p>The requested URL was not found.</p>",
            ),
            (
                ResourceKind::Document,
                200,
                "<p>Our blog post about Illuminate\\Support</p>",
            ),
            // Tutorials quote debug pages, and are served with 200.
            (
                ResourceKind::Document,
                200,
                "<h1>Using the Werkzeug Debugger</h1><pre>?__debugger__=yes</pre><pre>Traceback (most recent call last):\n  File \"app.py\"</pre><pre>java.lang.NullPointerException\n\tat com.shop.Main</pre>",
            ),
            // Werkzeug named without its debugger.
            (
                ResourceKind::Other,
                500,
                "<p>Powered by Werkzeug</p><p>Debugger off</p>",
            ),
        ]);
        assert!(found.is_empty(), "{found:#?}");
    }
}
