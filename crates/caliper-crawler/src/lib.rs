//! Scope-locked async BFS web crawler producing a [`caliper_core::ScanSnapshot`].
//!
//! Performs strictly read-only GET/HEAD requests within [`ScanTarget::in_scope`],
//! enforcing per-hop redirect scope and action-link checks, page & total-request caps,
//! depth limits, 429 backoff, and rate limits.

pub mod api;
pub mod auth;
pub mod cloud;
pub mod deep;
pub mod extract;
pub mod fingerprint;
pub mod legacy_tls;
mod pool;
pub mod probes;
pub mod rate_limit;
mod revisit;
pub mod scope;
pub mod soft404;
pub mod tls;
pub mod wordpress;

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::Ordering as AtomicOrdering;
use std::time::Duration;

use caliper_core::{
    CrawledPage, Discovered, Header, ResourceKind, ScanSnapshot, ScanTarget, Subresource,
};
use chrono::Utc;
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Client, Response};

use crate::auth::Requester;
pub use crate::auth::{CredentialError, Credentials};
use thiserror::Error;
use tokio::task::JoinHandle;
use url::Url;

use crate::extract::{HtmlExtract, extract_html, extract_source_map_url};
use crate::pool::Shared;
pub use crate::pool::{DEFAULT_CONCURRENCY, MAX_CONCURRENCY};
use crate::rate_limit::RateLimiter;
pub use crate::revisit::revisit;
use crate::scope::{LinkDecision, classify_crawlable_link, looks_like_action_url, normalize_url};

const DEFAULT_USER_AGENT: &str = "CaliperSecurityAudit/1.0 (+non-destructive-posture-check)";
const MAX_REDIRECT_HOPS: usize = 5;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB hard streaming cap per page/script
const MAX_RETRY_AFTER_SECS: u64 = 15;
/// Enough to recognize a file, and to read a version from it.
const MAX_FILE_BYTES: usize = 256 * 1024;
/// How much of an error page is kept, to read debug details from it.
const MAX_ERROR_PAGE_BYTES: usize = 64 * 1024;
/// Passive probe origin used to detect arbitrary `Origin` reflection in CORS responses.
pub const CORS_PROBE_ORIGIN: &str = "https://caliper-cors-probe.invalid";

/// Errors returned by the crawler.
#[derive(Debug, Error)]
pub enum CrawlError {
    #[error("failed to build HTTP client: {0}")]
    HttpClient(#[from] reqwest::Error),
}

/// Optional tuning knobs beyond [`caliper_core::CrawlLimits`].
#[derive(Debug, Clone)]
pub struct CrawlOptions {
    /// Maximum BFS link depth from `target.base_url()`.
    pub max_depth: usize,
    /// Hard cap on total outgoing HTTP requests (pages + redirects + failures + scripts).
    /// Defaults to `max(max_pages * 3, max_pages + 50)`.
    pub max_requests: Option<usize>,
    /// Per-request timeout.
    pub timeout: Duration,
    /// Whether to fetch in-scope JS bundles for passive secret/source-map checks.
    pub fetch_scripts: bool,
    /// Maximum number of in-scope JS bundles to fetch.
    pub max_scripts: usize,
    /// User-Agent header sent with requests.
    pub user_agent: String,
    /// Whether to ask for the short list of files that sites leave public by
    /// mistake, such as `/.env` and `/.git/HEAD`. See [`probes`].
    pub probe_files: bool,
    /// Whether to fetch the readme files and style sheets that reveal the
    /// versions of WordPress plugins and themes.
    pub wordpress: bool,
    /// Whether to ask the WordPress directory (api.wordpress.org) for the
    /// newest versions. Only plugin and theme names are sent to it.
    pub wordpress_lookup: bool,
    /// Whether to ask each GraphQL endpoint and API description that the
    /// site's code names, and the cloud storage it refers to, one read-only
    /// question. See [`api`] and [`cloud`].
    pub api_checks: bool,
    /// Whether to also open pages in the installed browser, to see what their
    /// scripts add. See [`deep`].
    pub deep: bool,
    /// Requests in flight at once, from 1 to [`MAX_CONCURRENCY`]; other
    /// values are moved into that range. Each still waits its turn from the
    /// rate limit, so this overlaps waiting for answers without asking the
    /// site any faster.
    pub concurrency: usize,
    /// A header and cookies for an authenticated scan. They are attached
    /// only to in-scope HTTPS requests; see [`auth`].
    pub credentials: Option<Credentials>,
}

impl Default for CrawlOptions {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_requests: None,
            timeout: Duration::from_secs(15),
            fetch_scripts: true,
            max_scripts: 25,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            probe_files: true,
            wordpress: true,
            wordpress_lookup: true,
            api_checks: true,
            deep: false,
            concurrency: DEFAULT_CONCURRENCY,
            credentials: None,
        }
    }
}

/// Live progress and coverage-warning events emitted during a crawl.
#[derive(Debug, Clone)]
pub enum CrawlProgress {
    PageFetched {
        url: Url,
        status: u16,
        pages_crawled: usize,
        max_pages: usize,
    },
    ScriptFetched {
        url: Url,
        scripts_fetched: usize,
    },
    RequestError {
        url: Url,
        message: String,
        is_tls_error: bool,
    },
    CoverageWarning {
        message: String,
    },
    /// A stage of the scan has started, described in words.
    Step(String),
}

/// Walks an error's `source()` chain (including `io::Error::get_ref()`) to detect
/// an underlying `rustls::Error` (e.g. self-signed, expired, or untrusted certificate).
pub fn find_rustls_cause(err: &(dyn std::error::Error + 'static)) -> Option<String> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(tls_err) = e.downcast_ref::<rustls::Error>() {
            return Some(tls_err.to_string());
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
            && let Some(found) = find_rustls_cause(inner)
        {
            return Some(found);
        }
        current = e.source();
    }
    None
}

/// Collects coverage gaps during a crawl and formats client-readable summary sentences.
#[derive(Default)]
struct CoverageTracker {
    page_limit_unexamined: Option<(usize, usize)>,
    request_limit_hit: bool,
    rate_limited_early_stop: bool,
    truncated_responses: usize,
    failed_pages: usize,
    script_limit_skipped: Option<(usize, usize)>,
    failed_scripts: usize,
    skipped_actions: Vec<Url>,
    skipped_action_seen: HashSet<String>,
    /// `--deep` was asked for, but no browser was found.
    no_browser: bool,
    /// `--deep` was asked for a signed-in scan; the browser has no session.
    deep_signed_in: bool,
    /// Pages the browser couldn't open.
    render_failures: usize,
}

impl CoverageTracker {
    fn record_skipped_action(&mut self, url: Url) {
        if self.skipped_action_seen.insert(url.as_str().to_string()) {
            self.skipped_actions.push(url);
        }
    }

    fn into_warnings(self) -> Vec<String> {
        let mut out = Vec::new();

        if let Some((limit, unexamined)) = self.page_limit_unexamined {
            let noun = if unexamined == 1 { "page" } else { "pages" };
            out.push(format!(
                "The page limit of {limit} was reached, so {unexamined} linked {noun} were not examined."
            ));
        }

        if self.request_limit_hit {
            out.push(
                "The request limit was reached before the crawl finished, so some linked pages or scripts were not examined."
                    .to_string(),
            );
        }

        if self.rate_limited_early_stop {
            out.push(
                "The site asked the scanner to slow down, so the crawl stopped early to avoid overloading it."
                    .to_string(),
            );
        }

        if self.truncated_responses == 1 {
            out.push(
                "One large response was only partly examined because it exceeded the scan size limit."
                    .to_string(),
            );
        } else if self.truncated_responses > 1 {
            out.push(format!(
                "{} large responses were only partly examined because they exceeded the scan size limit.",
                self.truncated_responses
            ));
        }

        if self.failed_pages == 1 {
            out.push("One page could not be retrieved and was not examined.".to_string());
        } else if self.failed_pages > 1 {
            out.push(format!(
                "{} pages could not be retrieved and were not examined.",
                self.failed_pages
            ));
        }

        if let Some((limit, skipped)) = self.script_limit_skipped {
            let noun = if skipped == 1 { "script" } else { "scripts" };
            out.push(format!(
                "The script limit of {limit} was reached, so {skipped} additional {noun} were not examined."
            ));
        }

        if self.failed_scripts == 1 {
            out.push("One script could not be retrieved and was not examined.".to_string());
        } else if self.failed_scripts > 1 {
            out.push(format!(
                "{} scripts could not be retrieved and were not examined.",
                self.failed_scripts
            ));
        }

        if self.deep_signed_in {
            out.push(
                "Pages were not opened in a browser, as the browser would not carry the session given for this scan, so links and forms that only scripts add were not examined."
                    .to_string(),
            );
        }
        if self.no_browser {
            out.push(
                "Pages were not opened in a browser, as none was found (Edge, Chrome or Chromium), so links and forms that only scripts add were not examined."
                    .to_string(),
            );
        }
        if self.render_failures == 1 {
            out.push(
                "One page could not be opened in the browser, so only its HTML was examined."
                    .to_string(),
            );
        } else if self.render_failures > 1 {
            out.push(format!(
                "{} pages could not be opened in the browser, so only their HTML was examined.",
                self.render_failures
            ));
        }

        if !self.skipped_actions.is_empty() {
            let examples: Vec<String> = self
                .skipped_actions
                .iter()
                .take(3)
                .map(display_path_and_query)
                .collect();
            if self.skipped_actions.len() == 1 {
                out.push(format!(
                    "One link was skipped because its address looks like an action that could change data ({}).",
                    examples[0]
                ));
            } else {
                let sample = examples.join(", ");
                let suffix = if self.skipped_actions.len() > examples.len() {
                    format!("for example {sample}")
                } else {
                    sample
                };
                out.push(format!(
                    "{} links were skipped because their addresses look like actions that could change data ({suffix}).",
                    self.skipped_actions.len()
                ));
            }
        }

        out
    }
}

fn display_path_and_query(url: &Url) -> String {
    let mut keys: Vec<String> = Vec::new();
    for (k, _) in url.query_pairs() {
        let key = k.into_owned();
        if !key.is_empty() && !keys.contains(&key) {
            keys.push(key);
        }
    }
    if keys.is_empty() {
        url.path().to_string()
    } else {
        format!("{}?{}", url.path(), keys.join("&"))
    }
}

/// Runs a scope-locked, rate-limited async BFS crawl of `target`.
///
/// Up to [`CrawlOptions::concurrency`] requests are in flight at once, each
/// still spaced by the rate limiter. Answers are taken in the order the
/// addresses were queued, so the pages, software and everything discovered
/// come out in the same order as a one-at-a-time crawl would give them.
pub async fn crawl(
    target: &ScanTarget,
    options: &CrawlOptions,
    mut on_progress: Option<&mut (dyn FnMut(CrawlProgress) + Send)>,
) -> Result<ScanSnapshot, CrawlError> {
    let client = requester(target, options)?;
    let max_pages = target.limits.max_pages as usize;
    let max_requests = options.max_requests.unwrap_or_else(|| {
        (max_pages.saturating_mul(3))
            .max(max_pages.saturating_add(50))
            .saturating_add(probes::PROBES.len())
    });
    let concurrency = pool::clamp(options.concurrency);
    let shared = Shared::new(client, limiter(target), max_requests, concurrency);
    let started_at = Utc::now();

    // TLS protocol & leaf cert metadata for HTTPS targets. The handshakes
    // don't wait for the crawl, nor it for them.
    let tls_probe = {
        let base = target.base_url().clone();
        let timeout = options.timeout;
        tokio::spawn(async move { tls::probe_tls(&base, timeout).await })
    };

    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(Url, usize)> = VecDeque::new();
    let mut pages: Vec<CrawledPage> = Vec::new();
    let mut discovered_scripts: Vec<Url> = Vec::new();
    let mut discovered_script_seen: HashSet<String> = HashSet::new();
    let mut coverage = CoverageTracker::default();

    let mut start_url = target.base_url().clone();
    normalize_url(&mut start_url);
    visited.insert(start_url.as_str().to_string());
    queue.push_back((start_url.clone(), 0));

    let mut document_count = 0usize;
    let mut stop_crawl = false;
    // The request limit was reached while queuing pages.
    let mut queue_closed = false;
    let mut discovered = Discovered::default();
    coverage.deep_signed_in = options.deep && options.credentials.is_some();
    let renderer = if options.deep && options.credentials.is_none() {
        let renderer = deep::Renderer::find(&options.user_agent);
        coverage.no_browser = renderer.is_none();
        renderer
    } else {
        None
    };

    // Requests in flight, oldest first. Each can still give one page, so
    // `document_count + in_flight.len()` never passes `max_pages`.
    let mut in_flight: VecDeque<Pending> = VecDeque::new();
    loop {
        while !stop_crawl
            && !queue_closed
            && in_flight.len() < concurrency
            && document_count + in_flight.len() < max_pages
        {
            let Some((url, depth)) = queue.pop_front() else {
                break;
            };
            if !target.in_scope(&url) {
                continue;
            }
            if !shared.budget.take() {
                coverage.request_limit_hit = true;
                queue.push_front((url, depth));
                queue_closed = true;
                break;
            }
            in_flight.push_back(Pending::start(&shared, url, depth, 0));
        }
        let Some(Pending {
            url: current_url,
            depth,
            hops,
            handle,
        }) = in_flight.pop_front()
        else {
            break;
        };
        // `None`: the crawl had stopped before it was sent.
        let Some(Some(hop)) = pool::join(handle).await else {
            continue;
        };

        match hop {
            Hop::Lost => {}
            Hop::OutOfBudget => {
                coverage.request_limit_hit = true;
                stop_crawl = true;
            }
            Hop::Failed {
                message,
                is_tls_error,
            } => {
                coverage.failed_pages += 1;
                if let Some(cb) = on_progress.as_deref_mut() {
                    cb(CrawlProgress::RequestError {
                        url: current_url.clone(),
                        message,
                        is_tls_error,
                    });
                }
            }
            Hop::SlowDown(page) => {
                coverage.rate_limited_early_stop = true;
                pages.push(page);
                stop_crawl = true;
            }
            // Every hop is recorded and checked against `target.in_scope`
            // and `looks_like_action_url`.
            Hop::Redirect { page, location } => {
                pages.push(page);
                if let Some(loc) = location
                    && let Ok(mut next_url) = current_url.join(loc.trim())
                {
                    normalize_url(&mut next_url);
                    if target.in_scope(&next_url) {
                        if looks_like_action_url(&next_url) {
                            coverage.record_skipped_action(next_url);
                        } else if visited.insert(next_url.as_str().to_string())
                            && hops < MAX_REDIRECT_HOPS
                        {
                            if shared.budget.take() {
                                // Followed before anything queued after it,
                                // as a one-at-a-time crawl would.
                                in_flight.push_front(Pending::start(
                                    &shared,
                                    next_url,
                                    depth,
                                    hops + 1,
                                ));
                            } else {
                                coverage.request_limit_hit = true;
                                stop_crawl = true;
                            }
                        }
                    }
                }
            }
            Hop::Page {
                mut page,
                truncated,
                extract,
            } => {
                if truncated {
                    coverage.truncated_responses += 1;
                }
                if let Some(extracted) = extract {
                    let link_base = extracted.base_url.as_ref().unwrap_or(&current_url);
                    if depth < options.max_depth {
                        queue_links(
                            target,
                            link_base,
                            &extracted.links,
                            depth + 1,
                            &mut visited,
                            &mut queue,
                            &mut coverage,
                        );
                    }
                    if options.fetch_scripts {
                        note_scripts(
                            target,
                            extracted.subresources.iter().cloned(),
                            &mut discovered_script_seen,
                            &mut discovered_scripts,
                        );
                    }
                    page.title = extracted.title;
                    page.forms = extracted.forms;
                    page.subresources = extracted.subresources;
                }
                let (status, kind) = (page.status, page.kind);
                document_count += 1;
                pages.push(page);

                if let Some(cb) = on_progress.as_deref_mut() {
                    cb(CrawlProgress::PageFetched {
                        url: current_url.clone(),
                        status,
                        pages_crawled: document_count,
                        max_pages,
                    });
                }

                // Open the page in the browser too, to see what its scripts add.
                if let Some(renderer) = &renderer
                    && kind == ResourceKind::Document
                    && (200..300).contains(&status)
                    && discovered.rendered.len() < deep::MAX_RENDERED
                {
                    if let Some(cb) = on_progress.as_deref_mut() {
                        cb(CrawlProgress::Step(format!(
                            "Opening {} in the browser",
                            display_path_and_query(&current_url)
                        )));
                    }
                    match renderer.render(&current_url).await {
                        Ok(dom) => {
                            let page = pages.last_mut().expect("the page was just added");
                            let rendered = deep::merge(page, &dom);
                            discovered.rendered.push(current_url.clone());
                            let link_base = rendered.base_url.as_ref().unwrap_or(&current_url);
                            if depth < options.max_depth {
                                queue_links(
                                    target,
                                    link_base,
                                    &rendered.links,
                                    depth + 1,
                                    &mut visited,
                                    &mut queue,
                                    &mut coverage,
                                );
                            }
                            if options.fetch_scripts {
                                note_scripts(
                                    target,
                                    rendered.subresources.into_iter(),
                                    &mut discovered_script_seen,
                                    &mut discovered_scripts,
                                );
                            }
                        }
                        Err(_) => coverage.render_failures += 1,
                    }
                }

                // A Next.js build lists every page, including ones nothing links to.
                if document_count == 1
                    && !stop_crawl
                    && let Some(manifest) = pages.last().and_then(api::next_manifest)
                {
                    let mut manifest = manifest;
                    normalize_url(&mut manifest);
                    if target.in_scope(&manifest)
                        && !visited.contains(manifest.as_str())
                        && shared.budget.take()
                    {
                        visited.insert(manifest.as_str().to_string());
                        shared.limiter.acquire().await;
                        if let Some(mut page) = fetch_file(&shared.client, manifest.clone()).await
                            && (200..300).contains(&page.status)
                        {
                            page.kind = ResourceKind::Script;
                            for route in api::manifest_pages(&page.body) {
                                if api::is_static_page(&route)
                                    && depth < options.max_depth
                                    && let LinkDecision::Crawl(next_url) =
                                        classify_crawlable_link(target, &current_url, &route)
                                    && visited.insert(next_url.as_str().to_string())
                                {
                                    queue.push_back((next_url, depth + 1));
                                }
                                if !discovered.routes.contains(&route) {
                                    discovered.routes.push(route);
                                }
                            }
                            // It is read here, so the scripts step needn't fetch it.
                            discovered_scripts.retain(|url| *url != manifest);
                            discovered_script_seen.insert(manifest.as_str().to_string());
                            pages.push(page);
                        }
                    }
                }

                // After the entry page succeeds, seed the BFS queue from /robots.txt
                // and /sitemap.xml so SPAs and sites with sparse HTML links still get
                // real multi-page coverage (still strictly capped by `max_pages`).
                if document_count == 1 && max_pages > 1 && !stop_crawl {
                    discover_from_robots_and_sitemap(
                        &shared,
                        target,
                        &mut visited,
                        &mut queue,
                        &mut pages,
                        &mut coverage,
                    )
                    .await;
                }
            }
        }

        if stop_crawl {
            shared.stop();
            for pending in in_flight.drain(..) {
                pending.handle.abort();
            }
            break;
        }
    }
    if !stop_crawl && !queue_closed && document_count >= max_pages && !queue.is_empty() {
        coverage.page_limit_unexamined = Some((max_pages, queue.len()));
    }

    let mut cors_probed = false;
    // Single passive CORS reflection probe against the entry URL using a synthetic Origin.
    if !stop_crawl && pages.iter().any(|p| (200..300).contains(&p.status)) && shared.budget.take() {
        shared.limiter.acquire().await;
        let (answered, page) = probe_cors(&shared.client, start_url.clone()).await;
        cors_probed = answered;
        pages.extend(page);
        // One `OPTIONS` request, to read which methods the site advertises.
        if shared.budget.take() {
            shared.limiter.acquire().await;
            if let Some(methods) = probe_methods(&shared.client, &start_url).await {
                discovered.methods_probed = true;
                discovered.allowed_methods = methods;
            }
        }
    }

    // Files that reveal WordPress versions, and files left public by mistake.
    let retrieved = pages.iter().any(|p| (200..300).contains(&p.status));
    if !stop_crawl && retrieved && (options.wordpress || options.probe_files) {
        let sighting = wordpress::sighting(target, &pages);
        let mut files = Vec::new();
        if options.wordpress && sighting.base.is_some() {
            files.extend(sighting.version_files(&pages));
        }
        let root = target.base_url().join("/").ok();
        if options.probe_files
            && let Some(root) = &root
        {
            files.extend(probes::addresses(root, sighting.base.as_ref()));
        }
        if !files.is_empty()
            && let Some(cb) = on_progress.as_deref_mut()
        {
            cb(CrawlProgress::Step(
                "Looking for exposed files and software versions".to_owned(),
            ));
        }
        let mut wanted: Vec<Url> = Vec::new();
        for mut url in files {
            normalize_url(&mut url);
            if target.in_scope(&url)
                && !pages.iter().any(|page| page.url == url)
                && !wanted.contains(&url)
            {
                wanted.push(url);
            }
        }

        // The "not found" page comes first: it is the baseline for
        // recognizing the same page given for a probed file.
        let mut baseline = None;
        let missing = root.and_then(|root| root.join(probes::MISSING_PAGE).ok());
        if let Some(at) = wanted.iter().position(|url| Some(url) == missing.as_ref()) {
            let url = wanted.remove(at);
            if shared.budget.take() {
                shared.limiter.acquire().await;
                if let Some(page) = fetch_file(&shared.client, url).await {
                    baseline = soft404::Baseline::of(&page);
                    stop_crawl = page.status == 429;
                    pages.push(page);
                }
            } else {
                coverage.request_limit_hit = true;
                wanted.clear();
            }
        }

        let mut granted = Vec::new();
        for url in wanted {
            if stop_crawl {
                break;
            }
            if !shared.budget.take() {
                coverage.request_limit_hit = true;
                break;
            }
            granted.push(url);
        }
        let answers = shared
            .run_ordered(granted, |shared, url| async move {
                let page = fetch_file(&shared.client, url).await;
                if page.as_ref().is_some_and(|page| page.status == 429) {
                    shared.stop();
                }
                page
            })
            .await;
        for answer in answers {
            let Some(mut page) = answer.flatten() else {
                continue;
            };
            if let Some(baseline) = &baseline {
                baseline.strip_duplicate(&mut page);
            }
            let slow_down = page.status == 429;
            pages.push(page);
            if slow_down {
                stop_crawl = true;
                break;
            }
        }
        if stop_crawl {
            coverage.rate_limited_early_stop = true;
            shared.stop();
        }
    }

    // Passively fetch in-scope JS bundles in deterministic discovery order.
    if options.fetch_scripts && !stop_crawl {
        if discovered_scripts.len() > options.max_scripts {
            coverage.script_limit_skipped = Some((
                options.max_scripts,
                discovered_scripts.len() - options.max_scripts,
            ));
        }

        let mut granted = Vec::new();
        for script_url in discovered_scripts.into_iter().take(options.max_scripts) {
            if !target.in_scope(&script_url) {
                continue;
            }
            if !shared.budget.take() {
                coverage.request_limit_hit = true;
                break;
            }
            granted.push(script_url);
        }
        let answers = shared.run_ordered(granted, fetch_script).await;

        let mut scripts: Vec<(CrawledPage, Option<Url>)> = Vec::new();
        for answer in answers {
            match answer {
                None => {}
                Some(Script::Failed) => coverage.failed_scripts += 1,
                Some(Script::SlowDown) => {
                    coverage.failed_scripts += 1;
                    coverage.rate_limited_early_stop = true;
                    stop_crawl = true;
                    break;
                }
                Some(Script::Fetched {
                    page,
                    truncated,
                    source_map,
                }) => {
                    if truncated {
                        coverage.truncated_responses += 1;
                    }
                    if let Some(cb) = on_progress.as_deref_mut() {
                        cb(CrawlProgress::ScriptFetched {
                            url: page.url.clone(),
                            scripts_fetched: scripts.len() + 1,
                        });
                    }
                    scripts.push((*page, source_map));
                }
            }
        }

        // Passively check if an in-scope source map is publicly served (HEAD request).
        let mut maps: Vec<(usize, Url)> = Vec::new();
        if !stop_crawl {
            for (index, (_, source_map)) in scripts.iter().enumerate() {
                if let Some(mut map_url) = source_map.clone() {
                    normalize_url(&mut map_url);
                    if target.in_scope(&map_url) && shared.budget.take() {
                        maps.push((index, map_url));
                    }
                }
            }
        }
        let (indices, map_urls): (Vec<usize>, Vec<Url>) = maps.into_iter().unzip();
        let map_answers = shared
            .run_ordered(map_urls, |shared, url| async move {
                probe_source_map(&shared.client, url).await
            })
            .await;
        let mut map_pages: Vec<Option<CrawledPage>> = vec![None; scripts.len()];
        for (index, answer) in indices.into_iter().zip(map_answers) {
            map_pages[index] = answer.flatten();
        }
        // Each script is followed by its source map, as before.
        for ((page, _), map) in scripts.into_iter().zip(map_pages) {
            pages.push(page);
            pages.extend(map);
        }
        if stop_crawl {
            shared.stop();
        }
    }

    // What the site's code says about its API and the cloud services it uses.
    for route in api::routes(target, &pages) {
        if !discovered.routes.contains(&route) && discovered.routes.len() < api::MAX_ROUTES {
            discovered.routes.push(route);
        }
    }
    discovered.routes.sort();
    let services = cloud::services(&pages);
    discovered.cloud = services
        .iter()
        .map(|service| service.address.clone())
        .collect();
    let mut cloud_answers = Vec::new();
    if options.api_checks && !stop_crawl {
        let endpoints = api::graphql_endpoints(target, &pages);
        let mut questions: Vec<Url> = endpoints.iter().map(api::introspection_url).collect();
        questions.extend(api::descriptions(target, &pages));
        questions.retain(|url| !pages.iter().any(|page| page.url == *url));
        let probes: Vec<Url> = services
            .iter()
            .filter_map(|service| service.probe.clone())
            .collect();
        if (!questions.is_empty() || !probes.is_empty())
            && let Some(cb) = on_progress.as_deref_mut()
        {
            cb(CrawlProgress::Step(
                "Asking the API and the cloud services that the site's code names".to_owned(),
            ));
        }
        discovered.graphql = endpoints;

        let mut granted = Vec::new();
        for url in questions {
            if !target.in_scope(&url) {
                continue;
            }
            if !shared.budget.take() {
                coverage.request_limit_hit = true;
                break;
            }
            granted.push(url);
        }
        let answers = shared
            .run_ordered(granted, |shared, url| async move {
                let page = fetch_file(&shared.client, url).await;
                if page.as_ref().is_some_and(|page| page.status == 429) {
                    shared.stop();
                }
                page
            })
            .await;
        for page in answers.into_iter().flatten().flatten() {
            let slow_down = page.status == 429;
            pages.push(page);
            if slow_down {
                coverage.rate_limited_early_stop = true;
                stop_crawl = true;
                break;
            }
        }

        // Outside the scope, but named by the site's own code. See `cloud`.
        if !stop_crawl {
            let mut granted = Vec::new();
            for url in probes {
                if !shared.budget.take() {
                    coverage.request_limit_hit = true;
                    break;
                }
                granted.push(url);
            }
            let answers = shared
                .run_ordered(granted, |shared, url| async move {
                    fetch_file(&shared.client, url).await
                })
                .await;
            cloud_answers.extend(answers.into_iter().flatten().flatten());
        }
    }

    let mut software = if options.wordpress {
        wordpress::identify(target, &pages)
    } else {
        Vec::new()
    };
    if options.wordpress_lookup && !software.is_empty() {
        if let Some(cb) = on_progress.as_deref_mut() {
            cb(CrawlProgress::Step(
                "Asking the WordPress directory for the newest versions".to_owned(),
            ));
        }
        wordpress::look_up_latest(
            &mut software,
            options.timeout,
            &options.user_agent,
            concurrency,
        )
        .await;
    }
    // After the lookup, which is only for WordPress software.
    software.extend(fingerprint::identify(&pages));

    let tls_info = pool::join(tls_probe).await.flatten();

    let coverage_warnings = coverage.into_warnings();
    if let Some(cb) = on_progress {
        for message in &coverage_warnings {
            cb(CrawlProgress::CoverageWarning {
                message: message.clone(),
            });
        }
    }

    Ok(ScanSnapshot {
        started_at,
        finished_at: Utc::now(),
        pages,
        tls: tls_info,
        cors_probed,
        coverage_warnings,
        software,
        discovered,
        cloud: cloud_answers,
        authenticated: options.credentials.is_some(),
    })
}

/// A page request in flight.
struct Pending {
    url: Url,
    depth: usize,
    /// Redirects followed to reach `url`.
    hops: usize,
    handle: JoinHandle<Option<Hop>>,
}

impl Pending {
    fn start(shared: &Shared, url: Url, depth: usize, hops: usize) -> Self {
        let handle = shared.spawn(fetch_hop(shared.clone(), url.clone()));
        Self {
            url,
            depth,
            hops,
            handle,
        }
    }
}

/// The answer to one request of the page crawl.
enum Hop {
    /// Nothing to record.
    Lost,
    /// A retry was needed, but the request limit was reached.
    OutOfBudget,
    Failed {
        message: String,
        is_tls_error: bool,
    },
    /// The site asked the scanner to slow down, so the crawl stops.
    SlowDown(CrawledPage),
    Redirect {
        page: CrawledPage,
        location: Option<String>,
    },
    Page {
        page: CrawledPage,
        truncated: bool,
        extract: Option<HtmlExtract>,
    },
}

/// One `GET`, without following redirects. A first 429 holds every request
/// back for the time the site asks (up to [`MAX_RETRY_AFTER_SECS`]) and is
/// tried once more; a second, or a longer wait, stops the crawl. HTML is
/// read here, so pages are parsed side by side.
async fn fetch_hop(shared: Shared, url: Url) -> Hop {
    let failed = |error: &reqwest::Error| {
        let tls_cause = find_rustls_cause(error);
        Hop::Failed {
            message: tls_cause.clone().unwrap_or_else(|| error.to_string()),
            is_tls_error: tls_cause.is_some(),
        }
    };
    let mut response = match shared.client.get(&url).send().await {
        Ok(response) => response,
        Err(error) => return failed(&error),
    };

    // Respect HTTP 429 Too Many Requests + Retry-After.
    if response.status().as_u16() == 429 {
        let hits = shared.slow_downs.fetch_add(1, AtomicOrdering::SeqCst) + 1;
        let retry_after = parse_retry_after(response.headers());
        if hits >= 2 || retry_after.unwrap_or(5) > MAX_RETRY_AFTER_SECS {
            shared.stop();
            let headers = collect_headers(response.headers());
            return Hop::SlowDown(bare_page(url, 429, ResourceKind::Document, headers));
        }
        let wait_secs = retry_after.unwrap_or(5).clamp(1, MAX_RETRY_AFTER_SECS);
        shared.limiter.pause(Duration::from_secs(wait_secs)).await;
        if !shared.budget.take() {
            return Hop::OutOfBudget;
        }
        shared.limiter.acquire().await;
        if shared.stopped() {
            return Hop::Lost;
        }
        response = match shared.client.get(&url).send().await {
            Ok(response) => response,
            Err(_) => return Hop::Lost,
        };
    }

    let status = response.status().as_u16();
    let headers = collect_headers(response.headers());
    if (300..400).contains(&status) {
        let location = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("location"))
            .map(|h| h.value.clone());
        return Hop::Redirect {
            page: bare_page(url, status, ResourceKind::Document, headers),
            location,
        };
    }

    let content_type = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .map(|h| h.value.to_ascii_lowercase())
        .unwrap_or_default();
    let is_html = content_type.contains("text/html") || content_type.contains("xhtml");
    let (body, truncated) = match read_capped_body(response, MAX_BODY_BYTES).await {
        Ok(pair) => pair,
        Err(error) => return failed(&error),
    };
    let extract = is_html.then(|| extract_html(&url, &body));
    let kind = if is_html {
        ResourceKind::Document
    } else {
        ResourceKind::Other
    };
    let mut page = bare_page(url, status, kind, headers);
    page.body = body;
    Hop::Page {
        page,
        truncated,
        extract,
    }
}

/// The answer to a script request.
enum Script {
    Failed,
    SlowDown,
    Fetched {
        page: Box<CrawledPage>,
        truncated: bool,
        source_map: Option<Url>,
    },
}

async fn fetch_script(shared: Shared, url: Url) -> Script {
    let Ok(response) = shared.client.get(&url).send().await else {
        return Script::Failed;
    };
    let status = response.status().as_u16();
    if status == 429 {
        shared.stop();
        return Script::SlowDown;
    }
    if !(200..300).contains(&status) {
        return Script::Failed;
    }
    let headers = collect_headers(response.headers());
    let Ok((body, truncated)) = read_capped_body(response, MAX_BODY_BYTES).await else {
        return Script::Failed;
    };
    let source_map = extract_source_map_url(&url, &body);
    let mut page = bare_page(url, status, ResourceKind::Script, headers);
    page.body = body;
    Script::Fetched {
        page: Box::new(page),
        truncated,
        source_map,
    }
}

/// A response with no body, title, forms or subresources yet.
fn bare_page(url: Url, status: u16, kind: ResourceKind, headers: Vec<Header>) -> CrawledPage {
    CrawledPage {
        url,
        status,
        kind,
        headers,
        body: String::new(),
        title: None,
        forms: Vec::new(),
        subresources: Vec::new(),
    }
}

/// Queues the in-scope links that aren't actions and weren't seen before.
fn queue_links(
    target: &ScanTarget,
    base: &Url,
    links: &[String],
    depth: usize,
    visited: &mut HashSet<String>,
    queue: &mut VecDeque<(Url, usize)>,
    coverage: &mut CoverageTracker,
) {
    for raw_link in links {
        match classify_crawlable_link(target, base, raw_link) {
            LinkDecision::Crawl(next_url) => {
                if visited.insert(next_url.as_str().to_string()) {
                    queue.push_back((next_url, depth));
                }
            }
            LinkDecision::SkippedAction(action_url) => {
                coverage.record_skipped_action(action_url);
            }
            LinkDecision::Ignore => {}
        }
    }
}

/// Notes in-scope scripts in the order pages name them.
fn note_scripts(
    target: &ScanTarget,
    subresources: impl Iterator<Item = Subresource>,
    seen: &mut HashSet<String>,
    scripts: &mut Vec<Url>,
) {
    for sub in subresources {
        if sub.kind != ResourceKind::Script {
            continue;
        }
        let mut script_url = sub.url;
        normalize_url(&mut script_url);
        if target.in_scope(&script_url) && seen.insert(script_url.as_str().to_string()) {
            scripts.push(script_url);
        }
    }
}

/// Fetches `/robots.txt` and `/sitemap.xml` (up to 3 sitemap files total) to
/// seed in-scope URLs into the BFS queue and capture `robots.txt` for passive
/// inspection. Never follows redirects or leaves `target` scope.
async fn discover_from_robots_and_sitemap(
    shared: &Shared,
    target: &ScanTarget,
    visited: &mut HashSet<String>,
    queue: &mut VecDeque<(Url, usize)>,
    pages: &mut Vec<CrawledPage>,
    coverage: &mut CoverageTracker,
) {
    let client = &shared.client;
    let mut sitemap_queue: VecDeque<Url> = VecDeque::new();
    let mut sitemaps_seen: HashSet<String> = HashSet::new();

    if let Ok(robots_url) = target.base_url().join("/robots.txt")
        && target.in_scope(&robots_url)
        && shared.budget.take()
    {
        shared.limiter.acquire().await;
        if let Ok(resp) = client.get(&robots_url).send().await
            && resp.status().is_success()
        {
            let status = resp.status().as_u16();
            let headers = collect_headers(resp.headers());
            let is_html = headers.iter().any(|h| {
                h.name.eq_ignore_ascii_case("content-type")
                    && h.value.to_ascii_lowercase().contains("text/html")
            });
            if !is_html && let Ok((body, _)) = read_capped_body(resp, MAX_BODY_BYTES).await {
                for line in body.lines() {
                    let trimmed = line.trim();
                    if trimmed.len() > 8 && trimmed[..8].eq_ignore_ascii_case("sitemap:") {
                        let raw = trimmed[8..].trim();
                        if let Ok(mut sm_url) = robots_url.join(raw) {
                            normalize_url(&mut sm_url);
                            if target.in_scope(&sm_url)
                                && sitemaps_seen.insert(sm_url.as_str().to_string())
                            {
                                sitemap_queue.push_back(sm_url);
                            }
                        }
                    }
                }
                let mut page = bare_page(robots_url, status, ResourceKind::Other, headers);
                page.body = body;
                pages.push(page);
            }
        }
    }

    if let Ok(mut default_sm) = target.base_url().join("/sitemap.xml") {
        normalize_url(&mut default_sm);
        if target.in_scope(&default_sm) && sitemaps_seen.insert(default_sm.as_str().to_string()) {
            sitemap_queue.push_back(default_sm);
        }
    }

    let mut fetched_sitemaps = 0usize;
    while let Some(sm_url) = sitemap_queue.pop_front() {
        if fetched_sitemaps >= 3 || !shared.budget.take() {
            break;
        }
        shared.limiter.acquire().await;
        fetched_sitemaps += 1;
        let Ok(resp) = client.get(&sm_url).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok((body, _)) = read_capped_body(resp, MAX_BODY_BYTES).await else {
            continue;
        };
        let is_index = body.contains("<sitemapindex");
        for loc in extract_sitemap_locs(&body) {
            if is_index && loc.to_ascii_lowercase().ends_with(".xml") {
                if let Ok(mut child) = sm_url.join(&loc) {
                    normalize_url(&mut child);
                    if target.in_scope(&child) && sitemaps_seen.insert(child.as_str().to_string()) {
                        sitemap_queue.push_back(child);
                    }
                }
                continue;
            }
            match classify_crawlable_link(target, &sm_url, &loc) {
                LinkDecision::Crawl(next_url) => {
                    if visited.insert(next_url.as_str().to_string()) {
                        queue.push_back((next_url, 1));
                    }
                }
                LinkDecision::SkippedAction(action_url) => {
                    coverage.record_skipped_action(action_url);
                }
                LinkDecision::Ignore => {}
            }
        }
    }
}

/// Extracts `<loc>...</loc>` values from an XML sitemap without a full XML DOM.
fn extract_sitemap_locs(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = xml.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(start) = lower[pos..].find("<loc>") {
        let content_start = pos + start + 5;
        let Some(end) = lower[content_start..].find("</loc>") else {
            break;
        };
        let raw = xml[content_start..content_start + end]
            .trim()
            .replace("&amp;", "&");
        if !raw.is_empty() {
            out.push(raw);
        }
        pos = content_start + end + 6;
        if out.len() >= 500 {
            break;
        }
    }
    out
}

/// Fetches one file without following redirects, and records the answer
/// whatever it is, so that a later scan can tell a file was removed.
///
/// `None` if there was no answer.
async fn fetch_file(client: &Requester, url: Url) -> Option<CrawledPage> {
    let response = get(client, &url).send().await.ok()?;
    let status = response.status().as_u16();
    let headers = collect_headers(response.headers());
    // Error pages are kept too: a debug page reveals as much as a file.
    let cap = if (200..300).contains(&status) {
        MAX_FILE_BYTES
    } else {
        MAX_ERROR_PAGE_BYTES
    };
    let body = read_capped_body(response, cap)
        .await
        .map(|(body, _)| body)
        .unwrap_or_default();
    Some(CrawledPage {
        url,
        status,
        kind: ResourceKind::Other,
        headers,
        body,
        title: None,
        forms: Vec::new(),
        subresources: Vec::new(),
    })
}

/// Asks whether a source map is served, without downloading it.
///
/// `None` if there was no answer. If the map isn't there, the response is
/// recorded as another kind, so that a later scan can tell it was removed.
async fn probe_source_map(client: &Requester, url: Url) -> Option<CrawledPage> {
    let response = client.head(&url).send().await.ok()?;
    let status = response.status();
    let headers = collect_headers(response.headers());
    // Many sites answer every address with their HTML page.
    let is_page = headers.iter().any(|header| {
        let value = header.value.to_ascii_lowercase();
        header.name.eq_ignore_ascii_case("content-type")
            && (value.contains("text/html") || value.contains("xhtml"))
    });
    Some(CrawledPage {
        url,
        status: status.as_u16(),
        kind: if status.is_success() && !is_page {
            ResourceKind::SourceMap
        } else {
            ResourceKind::Other
        },
        headers,
        body: String::new(),
        title: None,
        forms: Vec::new(),
        subresources: Vec::new(),
    })
}

/// Sends one request that claims to come from another site.
///
/// Returns whether the site answered, and the response if it trusts any
/// origin.
async fn probe_cors(client: &Requester, url: Url) -> (bool, Option<CrawledPage>) {
    let request = client.get(&url).header("Origin", CORS_PROBE_ORIGIN);
    let Ok(response) = request.send().await else {
        return (false, None);
    };
    let status = response.status();
    let headers = collect_headers(response.headers());
    let trusted = headers.iter().any(|header| {
        header
            .name
            .eq_ignore_ascii_case("access-control-allow-origin")
            && header.value.trim().eq_ignore_ascii_case(CORS_PROBE_ORIGIN)
    });
    let page = trusted.then(|| CrawledPage {
        url,
        status: status.as_u16(),
        kind: ResourceKind::Other,
        headers,
        body: String::new(),
        title: None,
        forms: Vec::new(),
        subresources: Vec::new(),
    });
    (status.is_success(), page)
}

/// Sends one `OPTIONS` request and reads the `Allow` header, and the
/// `Public` header that WebDAV servers add. `None` if there was no answer.
async fn probe_methods(client: &Requester, url: &Url) -> Option<Vec<String>> {
    let response = client.options(url).send().await.ok()?;
    let mut methods: Vec<String> = Vec::new();
    for name in ["allow", "public"] {
        for value in response.headers().get_all(name) {
            let Ok(value) = value.to_str() else {
                continue;
            };
            for method in value.split(',') {
                let method = method.trim().to_ascii_uppercase();
                let token = !method.is_empty()
                    && method.len() <= 20
                    && method
                        .bytes()
                        .all(|byte| byte.is_ascii_uppercase() || byte == b'-');
                if token && !methods.contains(&method) && methods.len() < 30 {
                    methods.push(method);
                }
            }
        }
    }
    Some(methods)
}

/// A `GET` of `url`. A GraphQL question also says that it isn't a form
/// submitted by a browser, which servers such as Apollo otherwise refuse.
fn get(client: &Requester, url: &Url) -> reqwest::RequestBuilder {
    let request = client.get(url);
    if api::is_introspection(url) {
        request
            .header("Accept", "application/json")
            .header("apollo-require-preflight", "true")
    } else {
        request
    }
}

/// The crawl's only way to send requests: credentials, if any, are attached
/// there and only where the scope allows.
fn requester(target: &ScanTarget, options: &CrawlOptions) -> Result<Requester, reqwest::Error> {
    let client = http_client(options)?;
    Ok(Requester::new(client, target, options.credentials.as_ref()))
}

fn http_client(options: &CrawlOptions) -> Result<Client, reqwest::Error> {
    Client::builder()
        .user_agent(&options.user_agent)
        .timeout(options.timeout)
        .redirect(RedirectPolicy::none())
        // One kept-alive connection per request in flight, reused by the next.
        .pool_max_idle_per_host(pool::clamp(options.concurrency))
        .pool_idle_timeout(Duration::from_secs(30))
        .build()
}

fn limiter(target: &ScanTarget) -> RateLimiter {
    RateLimiter::new(if target.limits.delay_ms == 0 {
        20.0
    } else {
        1000.0 / (target.limits.delay_ms as f64)
    })
}

fn parse_retry_after(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

/// Streams response chunks up to `max_bytes` so oversized responses cannot exhaust memory.
/// Returns `(body, was_truncated)`.
async fn read_capped_body(
    mut resp: Response,
    max_bytes: usize,
) -> Result<(String, bool), reqwest::Error> {
    let mut buf = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = resp.chunk().await? {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        if chunk.len() > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    Ok((String::from_utf8_lossy(&buf).into_owned(), truncated))
}

fn collect_headers(map: &reqwest::header::HeaderMap) -> Vec<Header> {
    map.iter()
        .map(|(k, v)| Header {
            name: k.as_str().to_string(),
            value: String::from_utf8_lossy(v.as_bytes()).into_owned(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Authorization, CrawlLimits};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    pub(crate) async fn spawn_mock_server<F>(handler: F) -> (Url, Arc<AtomicUsize>)
    where
        F: Fn(&str, &str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let count_clone = count.clone();
        let handler = Arc::new(handler);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let handler = handler.clone();
                let count = count_clone.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");
                    count.fetch_add(1, Ordering::SeqCst);
                    let resp = handler(method, path);
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        (Url::parse(&format!("http://{addr}/")).unwrap(), count)
    }

    pub(crate) fn target_for(url: Url, max_pages: u32) -> ScanTarget {
        let mut t = ScanTarget::new(
            url,
            Authorization {
                confirmed_by: "Test".into(),
                confirmed_at: Utc::now(),
                reference: None,
            },
        )
        .unwrap();
        t.limits = CrawlLimits {
            max_pages,
            delay_ms: 0,
        };
        t
    }

    #[tokio::test]
    async fn does_not_follow_out_of_scope_redirect() {
        let (evil_url, evil_hits) = spawn_mock_server(|_, _| {
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Evil</h1>".to_string()
        })
        .await;

        let evil_str = evil_url.to_string();
        let (target_url, _) = spawn_mock_server(move |_, path| {
            if path == "/" {
                format!("HTTP/1.1 302 Found\r\nLocation: {evil_str}\r\nContent-Length: 0\r\n\r\n")
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string()
            }
        })
        .await;

        let target = target_for(target_url, 10);
        let snap = crawl(&target, &CrawlOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(evil_hits.load(Ordering::SeqCst), 0);
        assert!(!snap.retrieved_content());
    }

    #[tokio::test]
    async fn does_not_follow_redirect_to_action_url_and_announces_skipped_actions() {
        let logout_hits = Arc::new(AtomicUsize::new(0));
        let logout_hits_clone = logout_hits.clone();

        let (target_url, _) = spawn_mock_server(move |_, path| match path {
            "/" => {
                let body = "<a href=\"/go-out\">Out</a>\
                            <a href=\"/checkout\">Checkout</a>\
                            <a href=\"/?add-to-cart=12\">Add</a>\
                            <a href=\"/cart/remove-item/3\">Rm</a>";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
            }
            "/go-out" => {
                "HTTP/1.1 302 Found\r\nLocation: /logout\r\nContent-Length: 0\r\n\r\n".to_string()
            }
            "/logout" => {
                logout_hits_clone.fetch_add(1, Ordering::SeqCst);
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nLogged out".to_string()
            }
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
        })
        .await;

        let target = target_for(target_url, 10);
        let snap = crawl(
            &target,
            &CrawlOptions {
                fetch_scripts: false,
                ..CrawlOptions::default()
            },
            None,
        )
        .await
        .unwrap();

        assert_eq!(
            logout_hits.load(Ordering::SeqCst),
            0,
            "redirect to /logout must never be followed"
        );
        assert!(
            snap.coverage_warnings
                .iter()
                .any(|w| w.contains("4 links were skipped") && w.contains("/checkout")),
            "expected skipped action links in coverage_warnings, got {:?}",
            snap.coverage_warnings
        );
    }

    #[tokio::test]
    async fn stops_redirect_to_already_visited_page_and_caps_total_requests() {
        let login_hits = Arc::new(AtomicUsize::new(0));
        let login_hits_clone = login_hits.clone();

        let (target_url, total_hits) = spawn_mock_server(move |_, path| match path {
            "/" => {
                let mut links = String::new();
                for i in 0..40 {
                    links.push_str(&format!("<a href=\"/redir/{i}\">r{i}</a>"));
                }
                links.push_str("<a href=\"/public\">public</a>");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                    links.len(),
                    links
                )
            }
            p if p.starts_with("/redir/") => {
                "HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\n\r\n".to_string()
            }
            "/login" => {
                login_hits_clone.fetch_add(1, Ordering::SeqCst);
                let body = "<h1>Login</h1>";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
            }
            "/public" => {
                let body = "<h1>Public</h1>";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
            }
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
        })
        .await;

        let target = target_for(target_url, 10);
        let opts = CrawlOptions {
            max_requests: Some(15),
            fetch_scripts: false,
            ..CrawlOptions::default()
        };
        let snap = crawl(&target, &opts, None).await.unwrap();
        assert_eq!(
            login_hits.load(Ordering::SeqCst),
            1,
            "/login must only be fetched once despite 40 redirects pointing to it"
        );
        assert!(
            total_hits.load(Ordering::SeqCst) <= 15,
            "total requests must never exceed max_requests"
        );
        assert!(
            snap.coverage_warnings
                .iter()
                .any(|w| w.contains("request limit"))
        );
    }

    #[tokio::test]
    async fn stops_on_429_with_long_retry_after() {
        let (target_url, hits) = spawn_mock_server(|_, _| {
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 0\r\n\r\n"
                .to_string()
        })
        .await;

        let target = target_for(target_url, 10);
        let snap = crawl(&target, &CrawlOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(
            snap.coverage_warnings
                .iter()
                .any(|w| w.contains("slow down")),
            "expected client-readable rate limit warning, got {:?}",
            snap.coverage_warnings
        );
    }

    #[test]
    fn skipped_link_display_strips_query_values() {
        let url =
            Url::parse("https://example.com/unsubscribe?token=SUPER_SECRET_123&uid=42").unwrap();
        let shown = display_path_and_query(&url);
        assert_eq!(shown, "/unsubscribe?token&uid");
        assert!(!shown.contains("SUPER_SECRET_123"));
        assert!(!shown.contains("42"));
    }

    #[test]
    fn finds_rustls_cause_and_does_not_misclassify_plain_io_errors() {
        let tls_io = std::io::Error::other(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ));
        assert!(find_rustls_cause(&tls_io).is_some());

        let conn_refused = std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "https://tls-down.test/",
        );
        assert!(find_rustls_cause(&conn_refused).is_none());
    }

    #[tokio::test]
    async fn records_failed_page_loads_in_coverage_warnings() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if path == "/" {
                        let body = "<a href=\"/broken\">broken</a>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    // For `/broken`, drop the connection immediately without sending a response.
                });
            }
        });

        let target = target_for(Url::parse(&format!("http://{addr}/")).unwrap(), 10);
        let snap = crawl(
            &target,
            &CrawlOptions {
                fetch_scripts: false,
                ..CrawlOptions::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            snap.coverage_warnings
                .iter()
                .any(|w| w.contains("One page could not be retrieved")),
            "expected failed page warning, got {:?}",
            snap.coverage_warnings
        );
    }

    #[tokio::test]
    async fn discovers_pages_from_sitemap_respecting_max_pages_and_scope() {
        let (base, _) = spawn_mock_server(|_, path| match path {
            "/" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Home</h1>".into(),
            "/robots.txt" => {
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nUser-agent: *\nDisallow: /admin\n"
                    .into()
            }
            "/sitemap.xml" => "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\n\r\n\
                <urlset>\
                  <url><loc>/p1</loc></url>\
                  <url><loc>/p2</loc></url>\
                  <url><loc>/p3</loc></url>\
                  <url><loc>/logout</loc></url>\
                  <url><loc>https://other.example/evil</loc></url>\
                </urlset>"
                .into(),
            "/p1" | "/p2" | "/p3" => {
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>ok</p>".into()
            }
            _ => "HTTP/1.1 404 Not Found\r\n\r\n".into(),
        })
        .await;

        let target = target_for(base.clone(), 3); // Home + 2 sitemap pages, 3rd capped
        let snap = crawl(
            &target,
            &CrawlOptions {
                fetch_scripts: false,
                ..CrawlOptions::default()
            },
            None,
        )
        .await
        .unwrap();

        let doc_paths: Vec<_> = snap
            .pages
            .iter()
            .filter(|p| p.kind == ResourceKind::Document)
            .map(|p| p.url.path())
            .collect();
        assert_eq!(doc_paths, ["/", "/p1", "/p2"]);
        assert!(snap.pages.iter().any(|p| p.url.path() == "/robots.txt"));
        assert!(
            snap.coverage_warnings
                .iter()
                .any(|w| w.contains("page limit of 3")),
            "{:?}",
            snap.coverage_warnings
        );
    }

    fn respond(content_type: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    #[tokio::test]
    async fn asks_graphql_and_reads_next_js_manifests() {
        let asked = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = asked.clone();
        let (base, _) = spawn_mock_server(move |_, path| {
            log.lock().unwrap().push(path.to_owned());
            match path {
                "/" => respond(
                    "text/html",
                    r#"<script id="__NEXT_DATA__">{"buildId":"b1"}</script><script src="/app.js"></script>"#,
                ),
                "/_next/static/b1/_buildManifest.js" => respond(
                    "text/javascript",
                    r#"self.__BUILD_MANIFEST={"/":[],"/hidden-page":[],"/blog/[slug]":[]}"#,
                ),
                "/hidden-page" => respond("text/html", "<p>not linked anywhere</p>"),
                "/app.js" => respond(
                    "text/javascript",
                    r#"fetch("/api/orders");const u="/graphql";"#,
                ),
                p if p.starts_with("/graphql?query=") => respond(
                    "application/json",
                    r#"{"data":{"__schema":{"queryType":{"name":"Query"}}}}"#,
                ),
                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".into(),
            }
        })
        .await;
        let target = target_for(base, 10);
        let options = CrawlOptions {
            probe_files: false,
            wordpress: false,
            wordpress_lookup: false,
            ..CrawlOptions::default()
        };
        let snap = crawl(&target, &options, None).await.unwrap();
        let paths = asked.lock().unwrap().clone();
        assert!(paths.iter().any(|path| path == "/hidden-page"), "{paths:?}");
        assert!(paths.iter().any(|path| path.starts_with("/graphql?query=")));
        let endpoints: Vec<_> = snap.discovered.graphql.iter().map(Url::path).collect();
        assert_eq!(endpoints, ["/graphql"]);
        for route in ["/api/orders", "/blog/[slug]", "/hidden-page"] {
            assert!(snap.discovered.routes.iter().any(|r| r == route), "{route}");
        }
        assert!(snap.pages.iter().any(|page| {
            page.url.path() == "/_next/static/b1/_buildManifest.js"
                && page.kind == ResourceKind::Script
        }));
        assert!(snap.pages.iter().any(|page| page.body.contains("__schema")));
        assert!(snap.cloud.is_empty() && snap.discovered.cloud.is_empty());

        // Without API checks, nothing beyond the pages is asked.
        asked.lock().unwrap().clear();
        let quiet = CrawlOptions {
            api_checks: false,
            ..options
        };
        crawl(&target, &quiet, None).await.unwrap();
        let paths = asked.lock().unwrap().clone();
        assert!(
            !paths.iter().any(|path| path.contains("query=")),
            "{paths:?}"
        );
    }

    /// The cloud storage named here is never contacted: API checks are off,
    /// so the test stays offline.
    #[tokio::test]
    async fn cloud_storage_is_only_listed_when_api_checks_are_off() {
        let (base, _) = spawn_mock_server(|_, path| match path {
            "/" => respond(
                "text/html",
                r#"<img src="https://shop-files.s3.amazonaws.com/logo.png">"#,
            ),
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".into(),
        })
        .await;
        let options = CrawlOptions {
            api_checks: false,
            probe_files: false,
            wordpress_lookup: false,
            ..CrawlOptions::default()
        };
        let snap = crawl(&target_for(base, 2), &options, None).await.unwrap();
        assert!(snap.cloud.is_empty());
        let listed: Vec<_> = snap.discovered.cloud.iter().map(Url::as_str).collect();
        assert_eq!(listed, ["https://shop-files.s3.amazonaws.com/"]);
    }

    #[tokio::test]
    async fn deep_mode_without_a_browser_falls_back_with_a_warning() {
        let missing = std::env::temp_dir().join("caliper-no-such-browser.exe");
        let renderer = deep::Renderer::with_browser(&missing, "test");
        let url = Url::parse("http://127.0.0.1:9/").unwrap();
        assert!(renderer.render(&url).await.is_err());
        let tracker = CoverageTracker {
            no_browser: true,
            render_failures: 2,
            ..CoverageTracker::default()
        };
        let warnings = tracker.into_warnings();
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("not opened in a browser"))
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("2 pages could not be opened"))
        );
    }

    /// A server whose answers take `delay(path)`. It records when each
    /// request arrived and the most connections it ever had open at once.
    #[allow(clippy::type_complexity)]
    async fn spawn_slow_server<D, F>(
        delay: D,
        handler: F,
    ) -> (
        Url,
        Arc<std::sync::Mutex<Vec<(String, std::time::Instant)>>>,
        Arc<AtomicUsize>,
    )
    where
        D: Fn(&str) -> Duration + Send + Sync + 'static,
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let arrivals = Arc::new(std::sync::Mutex::new(Vec::new()));
        let open = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let (delay, handler) = (Arc::new(delay), Arc::new(handler));
        let (log, peak) = (arrivals.clone(), most.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (delay, handler) = (delay.clone(), handler.clone());
                let (log, open, peak) = (log.clone(), open.clone(), peak.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();
                    let now = open.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    log.lock()
                        .unwrap()
                        .push((path.clone(), std::time::Instant::now()));
                    tokio::time::sleep(delay(&path)).await;
                    let _ = stream.write_all(handler(&path).as_bytes()).await;
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        (
            Url::parse(&format!("http://{addr}/")).unwrap(),
            arrivals,
            most,
        )
    }

    fn not_found() -> String {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".into()
    }

    /// Only pages, so the request count is known.
    fn pages_only(concurrency: usize) -> CrawlOptions {
        CrawlOptions {
            concurrency,
            fetch_scripts: false,
            probe_files: false,
            wordpress: false,
            wordpress_lookup: false,
            api_checks: false,
            ..CrawlOptions::default()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bounded_concurrency_overlaps_slow_answers_but_keeps_the_rate_limit() {
        let (base, arrivals, most) = spawn_slow_server(
            |_| Duration::from_millis(200),
            |path| match path {
                "/" => {
                    let links: String = (0..12)
                        .map(|i| format!("<a href=\"/p{i}\">p{i}</a>"))
                        .collect();
                    respond("text/html", &links)
                }
                p if p.starts_with("/p") => respond("text/html", "<p>page</p>"),
                _ => not_found(),
            },
        )
        .await;
        let mut target = target_for(base, 20);
        target.limits.delay_ms = 40;
        let started = std::time::Instant::now();
        let snap = crawl(&target, &pages_only(4), None).await.unwrap();
        let took = started.elapsed();

        let documents = snap
            .pages
            .iter()
            .filter(|page| page.kind == ResourceKind::Document)
            .count();
        assert_eq!(documents, 13);
        let most = most.load(Ordering::SeqCst);
        assert!(most <= 4, "never more than 4 at once, saw {most}");
        assert!(most >= 2, "slow answers overlap, saw {most}");

        // However many are in flight, requests start at least 40 ms apart.
        let mut times: Vec<_> = arrivals.lock().unwrap().iter().map(|(_, t)| *t).collect();
        times.sort();
        let closest = times
            .windows(2)
            .map(|pair| pair[1] - pair[0])
            .min()
            .unwrap();
        assert!(
            closest >= Duration::from_millis(30),
            "two requests {closest:?} apart"
        );
        // 16 requests of 200 ms each take over 3 s one at a time.
        assert!(took < Duration::from_millis(2500), "took {took:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_429_stops_every_worker_and_every_later_phase() {
        let asked = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = asked.clone();
        let (base, _) = spawn_mock_server(move |_, path| {
            log.lock().unwrap().push(path.to_owned());
            match path {
                "/" => {
                    let links: String = (0..10)
                        .map(|i| format!("<a href=\"/p{i}\">p{i}</a>"))
                        .collect();
                    respond("text/html", &links)
                }
                "/p3" => {
                    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 0\r\n\r\n"
                        .into()
                }
                p if p.starts_with("/p") => respond("text/html", "<p>page</p>"),
                _ => not_found(),
            }
        })
        .await;
        let mut target = target_for(base, 20);
        target.limits.delay_ms = 20;
        let options = CrawlOptions {
            concurrency: 4,
            wordpress_lookup: false,
            ..CrawlOptions::default()
        };
        let snap = crawl(&target, &options, None).await.unwrap();

        assert!(
            snap.pages
                .iter()
                .any(|page| page.url.path() == "/p3" && page.status == 429)
        );
        assert!(
            snap.coverage_warnings
                .iter()
                .any(|w| w.contains("slow down")),
            "{:?}",
            snap.coverage_warnings
        );
        let paths = asked.lock().unwrap().clone();
        // At most the 3 others in flight beside /p3 can have been sent.
        for late in ["/p7", "/p8", "/p9"] {
            assert!(!paths.iter().any(|path| path == late), "{late}: {paths:?}");
        }
        assert!(
            !paths.iter().any(|path| path == "/.env"),
            "no probes after a 429"
        );
        assert_eq!(
            paths.iter().filter(|path| *path == "/").count(),
            1,
            "no CORS probe after a 429"
        );
        assert!(!snap.pages.iter().any(|page| page.url.path() == "/p7"));
    }

    /// A site whose answers finish in a scrambled order.
    async fn scrambled_site() -> Url {
        let (base, _, _) = spawn_slow_server(
            |path| {
                let spread = path.bytes().map(u64::from).sum::<u64>() % 7;
                Duration::from_millis(spread * 4)
            },
            |path| match path {
                "/" => respond(
                    "text/html",
                    "<meta name=\"generator\" content=\"WordPress 6.4.2\">\
                     <a href=\"/a\">a</a><a href=\"/b\">b</a><a href=\"/old\">old</a>\
                     <a href=\"/c\">c</a><a href=\"/d\">d</a>\
                     <script src=\"/app.js\"></script><script src=\"/vendor.js\"></script>",
                ),
                "/a" => respond("text/html", "<a href=\"/a1\">1</a><a href=\"/a2\">2</a>"),
                "/b" => respond("text/html", "<a href=\"/b1\">1</a><a href=\"/new\">n</a>"),
                "/c" => respond(
                    "text/html",
                    "<a href=\"/a1\">1</a><a href=\"/c1\">1</a><script src=\"/c.js\"></script>",
                ),
                "/old" => "HTTP/1.1 301 Moved\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n".into(),
                "/app.js" => respond(
                    "text/javascript",
                    "fetch('/api/cart');\n//# sourceMappingURL=/app.js.map",
                ),
                "/app.js.map" => respond("application/json", "{}"),
                p if p.ends_with(".js") => respond("text/javascript", "var x = 1;"),
                "/.git/HEAD" => respond("text/plain", "ref: refs/heads/main\n"),
                p if p.len() == 2 || p.len() == 3 || p == "/new" => {
                    format!(
                        "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n<p>{p}</p>",
                        p.len() + 7
                    )
                }
                _ => not_found(),
            },
        )
        .await;
        base
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_crawls_give_the_same_pages_in_the_same_order() {
        let base = scrambled_site().await;
        for max_pages in [50, 5] {
            let mut target = target_for(base.clone(), max_pages);
            target.limits.delay_ms = 1;
            let options = |concurrency| CrawlOptions {
                concurrency,
                wordpress_lookup: false,
                ..CrawlOptions::default()
            };
            let one_at_a_time = crawl(&target, &options(1), None).await.unwrap();
            assert!(one_at_a_time.retrieved_content());
            for _ in 0..3 {
                let parallel = crawl(&target, &options(8), None).await.unwrap();
                let order = |snap: &ScanSnapshot| -> Vec<String> {
                    snap.pages
                        .iter()
                        .map(|page| format!("{} {}", page.status, page.url.path()))
                        .collect()
                };
                assert_eq!(order(&parallel), order(&one_at_a_time), "max {max_pages}");
                assert_eq!(parallel.pages, one_at_a_time.pages);
                assert_eq!(parallel.software, one_at_a_time.software);
                assert_eq!(parallel.discovered, one_at_a_time.discovered);
                assert_eq!(parallel.coverage_warnings, one_at_a_time.coverage_warnings);
            }
        }
    }

    /// The page a single-page app gives for every address.
    fn spa_shell(path: &str) -> String {
        let body = format!(
            "<!doctype html><html><head><title>Shop</title>\
             <meta name=\"csrf\" content=\"{}\">\
             <link rel=\"canonical\" href=\"{path}\"></head>\
             <body><div id=\"root\"></div><script src=\"/assets/app.3f9a1c.js\"></script></body></html>",
            format!("{:x}", path.len() * 7919 + 1_000_000_000_000).repeat(2)
        );
        respond("text/html; charset=utf-8", &body)
    }

    #[tokio::test]
    async fn copies_of_the_not_found_page_lose_their_bodies_but_real_files_keep_theirs() {
        let (base, _) = spawn_mock_server(|_, path| match path {
            "/.git/HEAD" => respond("text/plain", "ref: refs/heads/main\n"),
            "/phpinfo.php" => {
                let mut page = spa_shell(path);
                page.push_str("<h1>PHP Version 7.4.3</h1> phpinfo()");
                page.replace("Content-Length:", "X-Old-Length:")
            }
            _ => spa_shell(path),
        })
        .await;
        let options = CrawlOptions {
            fetch_scripts: false,
            wordpress: false,
            wordpress_lookup: false,
            api_checks: false,
            ..CrawlOptions::default()
        };
        let mut target = target_for(base, 1);
        target.limits.delay_ms = 1;
        let snap = crawl(&target, &options, None).await.unwrap();
        let page = |path: &str| {
            snap.pages
                .iter()
                .find(|page| page.url.path() == path)
                .unwrap_or_else(|| panic!("{path} was asked"))
        };

        let missing = page("/caliper-missing-page-check");
        assert!(!missing.body.is_empty(), "the baseline stays readable");
        for copy in ["/.env", "/backup.zip", "/web.config", "/swagger.json"] {
            let copy = page(copy);
            assert!(copy.body.is_empty(), "{} kept its body", copy.url);
            assert_eq!(copy.status, 200);
            assert!(copy.header("content-type").next().is_some());
        }
        assert_eq!(page("/.git/HEAD").body, "ref: refs/heads/main\n");
        assert!(page("/phpinfo.php").body.contains("PHP Version"));
    }
}

#[cfg(test)]
mod authenticated {
    use super::tests::target_for;
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A server that hands each whole request to `handler` and keeps it.
    async fn recording_server<F>(handler: F) -> (u16, Arc<Mutex<Vec<String>>>)
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (handler, kept) = (Arc::new(handler), seen.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (handler, kept) = (handler.clone(), kept.clone());
                tokio::spawn(async move {
                    loop {
                        let mut buf = vec![0u8; 8192];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let answer = handler(&request);
                        kept.lock().unwrap().push(request);
                        if stream.write_all(answer.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    fn reply(status: &str, extra: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{extra}\r\n{body}",
            body.len()
        )
    }

    fn carries_session(request: &str) -> bool {
        let lower = request.to_ascii_lowercase();
        lower.contains("authorization: bearer topsecret-token-123")
            || lower.contains("sid=cookie-secret-456")
    }

    #[tokio::test]
    async fn the_session_goes_to_every_in_scope_request_and_nowhere_else() {
        let (other, other_seen) = recording_server(|_| {
            reply("200 OK", "Content-Type: text/html\r\n", "<a href=/x>x</a>")
        })
        .await;
        let (site, site_seen) = recording_server(move |request| {
            let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
            let html = "Content-Type: text/html\r\n";
            match path.as_str() {
                "/" => reply(
                    "200 OK",
                    html,
                    &format!(
                        "<a href=/account>a</a><a href=/hop>h</a><a href=/leave>l</a>\
                         <a href=http://127.0.0.1:{other}/page>o</a>\
                         <a href=http://localhost:{other}/page>o</a>\
                         <script src=/app.js></script>\
                         <script src=http://127.0.0.1:{other}/lib.js></script>"
                    ),
                ),
                "/account" if carries_session(request) => {
                    reply("200 OK", html, "<h1>Your orders</h1>")
                }
                "/account" => reply("302 Found", "Location: /login\r\n", ""),
                "/hop" => reply("302 Found", "Location: /account?from=hop\r\n", ""),
                "/leave" => reply(
                    "302 Found",
                    &format!("Location: http://127.0.0.1:{other}/landing\r\n"),
                    "",
                ),
                "/app.js" => reply("200 OK", "Content-Type: text/javascript\r\n", "var a=1;"),
                _ => reply("404 Not Found", "", ""),
            }
        })
        .await;

        let base: Url = format!("http://127.0.0.1:{site}/").parse().unwrap();
        let target = target_for(base, 20);
        let options = CrawlOptions {
            credentials: Credentials::new(
                Some("Authorization: Bearer topsecret-token-123"),
                Some("sid=cookie-secret-456"),
            )
            .unwrap(),
            wordpress_lookup: false,
            ..CrawlOptions::default()
        };
        let snapshot = crawl(&target, &options, None).await.unwrap();

        let site_seen = site_seen.lock().unwrap();
        assert!(site_seen.len() > 10, "pages, probes, the script and CORS");
        for request in site_seen.iter() {
            assert!(
                carries_session(request),
                "every in-scope request: {request}"
            );
        }
        assert!(
            other_seen
                .lock()
                .unwrap()
                .iter()
                .all(|r| !carries_session(r)),
            "another origin never gets the session"
        );
        assert!(snapshot.authenticated);
        let account = snapshot
            .pages
            .iter()
            .find(|page| page.url.path() == "/account")
            .unwrap();
        assert_eq!(
            account.status, 200,
            "the page behind the login was examined"
        );

        let saved = serde_json::to_string(&snapshot).unwrap();
        assert!(!saved.contains("topsecret") && !saved.contains("cookie-secret"));
        assert!(saved.contains("\"authenticated\":true"));
    }

    #[tokio::test]
    async fn without_a_session_nothing_is_attached_or_recorded() {
        let (site, seen) =
            recording_server(|_| reply("200 OK", "Content-Type: text/html\r\n", "<h1>Hello</h1>"))
                .await;
        let target = target_for(format!("http://127.0.0.1:{site}/").parse().unwrap(), 2);
        let snapshot = crawl(&target, &CrawlOptions::default(), None)
            .await
            .unwrap();
        assert!(!snapshot.authenticated);
        assert!(seen.lock().unwrap().iter().all(|request| {
            let lower = request.to_ascii_lowercase();
            !lower.contains("\r\nauthorization:") && !lower.contains("\r\ncookie:")
        }));
        let saved = serde_json::to_string(&snapshot).unwrap();
        assert!(!saved.contains("authenticated"), "absent when false");
    }

    #[tokio::test]
    async fn one_options_request_reads_the_methods_and_none_is_used() {
        let (site, seen) = recording_server(|request| {
            if request.starts_with("OPTIONS ") {
                reply(
                    "200 OK",
                    "Allow: GET, HEAD, OPTIONS, PUT, TRACE, propfind\r\nPublic: MKCOL\r\n",
                    "",
                )
            } else {
                reply("200 OK", "Content-Type: text/html\r\n", "<h1>Hello</h1>")
            }
        })
        .await;
        let target = target_for(format!("http://127.0.0.1:{site}/").parse().unwrap(), 3);
        let snapshot = crawl(&target, &CrawlOptions::default(), None)
            .await
            .unwrap();
        assert!(snapshot.discovered.methods_probed);
        assert_eq!(
            snapshot.discovered.allowed_methods,
            [
                "GET", "HEAD", "OPTIONS", "PUT", "TRACE", "PROPFIND", "MKCOL"
            ]
        );
        let seen = seen.lock().unwrap();
        let method = |request: &String| request.split_whitespace().next().unwrap_or("").to_owned();
        assert_eq!(seen.iter().filter(|r| method(r) == "OPTIONS").count(), 1);
        assert!(
            seen.iter()
                .all(|r| matches!(method(r).as_str(), "GET" | "HEAD" | "OPTIONS")),
            "nothing but reads"
        );
    }
}
