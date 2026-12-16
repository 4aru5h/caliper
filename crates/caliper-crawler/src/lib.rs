//! Scope-locked async BFS web crawler producing a [`caliper_core::ScanSnapshot`].
//!
//! Performs strictly read-only GET/HEAD requests within [`ScanTarget::in_scope`],
//! enforcing per-hop redirect scope and action-link checks, page & total-request caps,
//! depth limits, 429 backoff, and rate limits.

pub mod api;
pub mod cloud;
pub mod deep;
pub mod extract;
pub mod fingerprint;
pub mod probes;
pub mod rate_limit;
mod revisit;
pub mod scope;
pub mod tls;
pub mod wordpress;

use std::collections::{HashSet, VecDeque};
use std::time::Duration;

use caliper_core::{CrawledPage, Discovered, Header, ResourceKind, ScanSnapshot, ScanTarget};
use chrono::Utc;
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Client, Response};
use thiserror::Error;
use url::Url;

use crate::extract::{extract_html, extract_source_map_url};
use crate::rate_limit::RateLimiter;
pub use crate::revisit::revisit;
use crate::scope::{LinkDecision, classify_crawlable_link, looks_like_action_url, normalize_url};

const DEFAULT_USER_AGENT: &str = "CaliperSecurityAudit/0.3 (+non-destructive-posture-check)";
const MAX_REDIRECT_HOPS: usize = 5;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB hard streaming cap per page/script
const MAX_RETRY_AFTER_SECS: u64 = 15;
/// Enough to recognize a file, and to read a version from it.
const MAX_FILE_BYTES: usize = 256 * 1024;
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
pub async fn crawl(
    target: &ScanTarget,
    options: &CrawlOptions,
    mut on_progress: Option<&mut (dyn FnMut(CrawlProgress) + Send)>,
) -> Result<ScanSnapshot, CrawlError> {
    let client = http_client(options)?;
    let limiter = limiter(target);
    let max_pages = target.limits.max_pages as usize;
    let max_requests = options
        .max_requests
        .unwrap_or_else(|| (max_pages.saturating_mul(3)).max(max_pages.saturating_add(50)));
    let started_at = Utc::now();

    // Capture TLS protocol & leaf cert metadata for HTTPS targets.
    let tls_info = tls::probe_tls(target.base_url(), options.timeout).await;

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
    let mut total_requests = 0usize;
    let mut rate_limit_hits = 0usize;
    let mut stop_crawl = false;
    let mut discovered = Discovered::default();
    let renderer = if options.deep {
        let renderer = deep::Renderer::find(&options.user_agent);
        coverage.no_browser = renderer.is_none();
        renderer
    } else {
        None
    };

    while let Some((initial_url, depth)) = queue.pop_front() {
        if stop_crawl {
            break;
        }
        if document_count >= max_pages {
            // Count this popped URL plus everything still queued.
            coverage.page_limit_unexamined = Some((max_pages, queue.len() + 1));
            break;
        }
        if total_requests >= max_requests {
            coverage.request_limit_hit = true;
            break;
        }

        // Follow redirects manually so every hop is recorded and checked against `target.in_scope`
        // and `looks_like_action_url`.
        let mut current_url = initial_url;
        for _hop in 0..=MAX_REDIRECT_HOPS {
            if !target.in_scope(&current_url) || stop_crawl {
                break;
            }
            if total_requests >= max_requests {
                coverage.request_limit_hit = true;
                stop_crawl = true;
                break;
            }

            limiter.acquire().await;
            total_requests += 1;
            let mut resp = match client.get(current_url.clone()).send().await {
                Ok(r) => r,
                Err(e) => {
                    coverage.failed_pages += 1;
                    let tls_cause = find_rustls_cause(&e);
                    if let Some(cb) = on_progress.as_deref_mut() {
                        cb(CrawlProgress::RequestError {
                            url: current_url.clone(),
                            message: tls_cause.clone().unwrap_or_else(|| e.to_string()),
                            is_tls_error: tls_cause.is_some(),
                        });
                    }
                    break;
                }
            };

            // Respect HTTP 429 Too Many Requests + Retry-After.
            if resp.status().as_u16() == 429 {
                rate_limit_hits += 1;
                let retry_after = parse_retry_after(resp.headers());
                if rate_limit_hits >= 2 || retry_after.unwrap_or(5) > MAX_RETRY_AFTER_SECS {
                    coverage.rate_limited_early_stop = true;
                    pages.push(CrawledPage {
                        url: current_url.clone(),
                        status: 429,
                        kind: ResourceKind::Document,
                        headers: collect_headers(resp.headers()),
                        body: String::new(),
                        title: None,
                        forms: Vec::new(),
                        subresources: Vec::new(),
                    });
                    stop_crawl = true;
                    break;
                }
                let wait_secs = retry_after.unwrap_or(5).clamp(1, MAX_RETRY_AFTER_SECS);
                tokio::time::sleep(Duration::from_secs(wait_secs)).await;
                if total_requests >= max_requests {
                    coverage.request_limit_hit = true;
                    stop_crawl = true;
                    break;
                }
                total_requests += 1;
                resp = match client.get(current_url.clone()).send().await {
                    Ok(r) => r,
                    Err(_) => break,
                };
            }

            let status = resp.status().as_u16();
            let headers = collect_headers(resp.headers());
            let is_redirect = (300..400).contains(&status);
            let location = headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("location"))
                .map(|h| h.value.clone());

            if is_redirect {
                pages.push(CrawledPage {
                    url: current_url.clone(),
                    status,
                    kind: ResourceKind::Document,
                    headers,
                    body: String::new(),
                    title: None,
                    forms: Vec::new(),
                    subresources: Vec::new(),
                });

                if let Some(loc) = location
                    && let Ok(mut next_url) = current_url.join(loc.trim())
                {
                    normalize_url(&mut next_url);
                    if target.in_scope(&next_url) {
                        if looks_like_action_url(&next_url) {
                            coverage.record_skipped_action(next_url);
                            break;
                        }
                        if !visited.insert(next_url.as_str().to_string()) {
                            break;
                        }
                        current_url = next_url;
                        continue;
                    }
                }
                break;
            }

            let content_type = headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                .map(|h| h.value.to_ascii_lowercase())
                .unwrap_or_default();

            let is_html = content_type.contains("text/html") || content_type.contains("xhtml");
            let (body, truncated) = match read_capped_body(resp, MAX_BODY_BYTES).await {
                Ok(pair) => pair,
                Err(e) => {
                    coverage.failed_pages += 1;
                    let tls_cause = find_rustls_cause(&e);
                    if let Some(cb) = on_progress.as_deref_mut() {
                        cb(CrawlProgress::RequestError {
                            url: current_url.clone(),
                            message: tls_cause.clone().unwrap_or_else(|| e.to_string()),
                            is_tls_error: tls_cause.is_some(),
                        });
                    }
                    break;
                }
            };
            if truncated {
                coverage.truncated_responses += 1;
            }

            let (kind, title, forms, subresources) = if is_html {
                let extracted = extract_html(&current_url, &body);
                let link_base = extracted.base_url.as_ref().unwrap_or(&current_url);
                if depth < options.max_depth {
                    for raw_link in &extracted.links {
                        match classify_crawlable_link(target, link_base, raw_link) {
                            LinkDecision::Crawl(next_url) => {
                                if visited.insert(next_url.as_str().to_string()) {
                                    queue.push_back((next_url, depth + 1));
                                }
                            }
                            LinkDecision::SkippedAction(action_url) => {
                                coverage.record_skipped_action(action_url);
                            }
                            LinkDecision::Ignore => {}
                        }
                    }
                }

                if options.fetch_scripts {
                    for sub in &extracted.subresources {
                        if sub.kind == ResourceKind::Script {
                            let mut script_url = sub.url.clone();
                            normalize_url(&mut script_url);
                            if target.in_scope(&script_url)
                                && discovered_script_seen.insert(script_url.as_str().to_string())
                            {
                                discovered_scripts.push(script_url);
                            }
                        }
                    }
                }

                (
                    ResourceKind::Document,
                    extracted.title,
                    extracted.forms,
                    extracted.subresources,
                )
            } else {
                (ResourceKind::Other, None, Vec::new(), Vec::new())
            };

            document_count += 1;
            pages.push(CrawledPage {
                url: current_url.clone(),
                status,
                kind,
                headers,
                body,
                title,
                forms,
                subresources,
            });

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
                            for raw_link in &rendered.links {
                                match classify_crawlable_link(target, link_base, raw_link) {
                                    LinkDecision::Crawl(next_url) => {
                                        if visited.insert(next_url.as_str().to_string()) {
                                            queue.push_back((next_url, depth + 1));
                                        }
                                    }
                                    LinkDecision::SkippedAction(action_url) => {
                                        coverage.record_skipped_action(action_url);
                                    }
                                    LinkDecision::Ignore => {}
                                }
                            }
                        }
                        if options.fetch_scripts {
                            for sub in rendered.subresources {
                                let mut script_url = sub.url;
                                normalize_url(&mut script_url);
                                if sub.kind == ResourceKind::Script
                                    && target.in_scope(&script_url)
                                    && discovered_script_seen
                                        .insert(script_url.as_str().to_string())
                                {
                                    discovered_scripts.push(script_url);
                                }
                            }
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
                    && total_requests < max_requests
                    && visited.insert(manifest.as_str().to_string())
                {
                    limiter.acquire().await;
                    total_requests += 1;
                    if let Some(mut page) = fetch_file(&client, manifest.clone()).await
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
                    &client,
                    &limiter,
                    target,
                    &mut total_requests,
                    max_requests,
                    &mut visited,
                    &mut queue,
                    &mut pages,
                    &mut coverage,
                )
                .await;
            }
            break;
        }
    }

    let mut cors_probed = false;
    // Single passive CORS reflection probe against the entry URL using a synthetic Origin.
    if !stop_crawl
        && total_requests < max_requests
        && pages.iter().any(|p| (200..300).contains(&p.status))
    {
        limiter.acquire().await;
        total_requests += 1;
        let (answered, page) = probe_cors(&client, start_url).await;
        cors_probed = answered;
        pages.extend(page);
    }

    // Files that reveal WordPress versions, and files left public by mistake.
    let retrieved = pages.iter().any(|p| (200..300).contains(&p.status));
    if !stop_crawl && retrieved && (options.wordpress || options.probe_files) {
        let sighting = wordpress::sighting(target, &pages);
        let mut files = Vec::new();
        if options.wordpress && sighting.base.is_some() {
            files.extend(sighting.version_files(&pages));
        }
        if options.probe_files
            && let Ok(root) = target.base_url().join("/")
        {
            files.extend(probes::addresses(&root, sighting.base.as_ref()));
        }
        if !files.is_empty()
            && let Some(cb) = on_progress.as_deref_mut()
        {
            cb(CrawlProgress::Step(
                "Looking for exposed files and software versions".to_owned(),
            ));
        }
        for mut url in files {
            normalize_url(&mut url);
            if !target.in_scope(&url) || pages.iter().any(|page| page.url == url) {
                continue;
            }
            if total_requests >= max_requests {
                coverage.request_limit_hit = true;
                break;
            }
            limiter.acquire().await;
            total_requests += 1;
            let Some(page) = fetch_file(&client, url).await else {
                continue;
            };
            let slow_down = page.status == 429;
            pages.push(page);
            if slow_down {
                coverage.rate_limited_early_stop = true;
                stop_crawl = true;
                break;
            }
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

        let mut scripts_fetched = 0usize;
        for script_url in discovered_scripts.into_iter().take(options.max_scripts) {
            if !target.in_scope(&script_url) {
                continue;
            }
            if total_requests >= max_requests {
                coverage.request_limit_hit = true;
                break;
            }
            limiter.acquire().await;
            total_requests += 1;
            let resp = match client.get(script_url.clone()).send().await {
                Ok(r) => r,
                Err(_) => {
                    coverage.failed_scripts += 1;
                    continue;
                }
            };
            let status = resp.status().as_u16();
            if !(200..300).contains(&status) {
                coverage.failed_scripts += 1;
                continue;
            }
            let headers = collect_headers(resp.headers());
            let Ok((body, truncated)) = read_capped_body(resp, MAX_BODY_BYTES).await else {
                coverage.failed_scripts += 1;
                continue;
            };
            if truncated {
                coverage.truncated_responses += 1;
            }
            let source_map_url = extract_source_map_url(&script_url, &body);

            pages.push(CrawledPage {
                url: script_url.clone(),
                status,
                kind: ResourceKind::Script,
                headers,
                body,
                title: None,
                forms: Vec::new(),
                subresources: Vec::new(),
            });
            scripts_fetched += 1;

            if let Some(cb) = on_progress.as_deref_mut() {
                cb(CrawlProgress::ScriptFetched {
                    url: script_url,
                    scripts_fetched,
                });
            }

            // Passively check if an in-scope source map is publicly served (HEAD request).
            if let Some(mut map_url) = source_map_url {
                normalize_url(&mut map_url);
                if target.in_scope(&map_url) && total_requests < max_requests {
                    limiter.acquire().await;
                    total_requests += 1;
                    pages.extend(probe_source_map(&client, map_url).await);
                }
            }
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
        for url in questions {
            if !target.in_scope(&url) {
                continue;
            }
            if total_requests >= max_requests {
                coverage.request_limit_hit = true;
                break;
            }
            limiter.acquire().await;
            total_requests += 1;
            if let Some(page) = fetch_file(&client, url).await {
                pages.push(page);
            }
        }
        // Outside the scope, but named by the site's own code. See `cloud`.
        for url in probes {
            if total_requests >= max_requests {
                coverage.request_limit_hit = true;
                break;
            }
            limiter.acquire().await;
            total_requests += 1;
            if let Some(page) = fetch_file(&client, url).await {
                cloud_answers.push(page);
            }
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
        wordpress::look_up_latest(&mut software, options.timeout, &options.user_agent).await;
    }
    // After the lookup, which is only for WordPress software.
    software.extend(fingerprint::identify(&pages));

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
    })
}

/// Fetches `/robots.txt` and `/sitemap.xml` (up to 3 sitemap files total) to
/// seed in-scope URLs into the BFS queue and capture `robots.txt` for passive
/// inspection. Never follows redirects or leaves `target` scope.
#[allow(clippy::too_many_arguments)]
async fn discover_from_robots_and_sitemap(
    client: &Client,
    limiter: &RateLimiter,
    target: &ScanTarget,
    total_requests: &mut usize,
    max_requests: usize,
    visited: &mut HashSet<String>,
    queue: &mut VecDeque<(Url, usize)>,
    pages: &mut Vec<CrawledPage>,
    coverage: &mut CoverageTracker,
) {
    let mut sitemap_queue: VecDeque<Url> = VecDeque::new();
    let mut sitemaps_seen: HashSet<String> = HashSet::new();

    if let Ok(robots_url) = target.base_url().join("/robots.txt")
        && target.in_scope(&robots_url)
        && *total_requests < max_requests
    {
        limiter.acquire().await;
        *total_requests += 1;
        if let Ok(resp) = client.get(robots_url.clone()).send().await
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
                pages.push(CrawledPage {
                    url: robots_url,
                    status,
                    kind: ResourceKind::Other,
                    headers,
                    body,
                    title: None,
                    forms: Vec::new(),
                    subresources: Vec::new(),
                });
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
        if fetched_sitemaps >= 3 || *total_requests >= max_requests {
            break;
        }
        limiter.acquire().await;
        *total_requests += 1;
        fetched_sitemaps += 1;
        let Ok(resp) = client.get(sm_url.clone()).send().await else {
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
async fn fetch_file(client: &Client, url: Url) -> Option<CrawledPage> {
    let response = get(client, &url).send().await.ok()?;
    let status = response.status().as_u16();
    let headers = collect_headers(response.headers());
    let body = if (200..300).contains(&status) {
        read_capped_body(response, MAX_FILE_BYTES)
            .await
            .map(|(body, _)| body)
            .unwrap_or_default()
    } else {
        String::new()
    };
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
async fn probe_source_map(client: &Client, url: Url) -> Option<CrawledPage> {
    let response = client.head(url.clone()).send().await.ok()?;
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
async fn probe_cors(client: &Client, url: Url) -> (bool, Option<CrawledPage>) {
    let request = client.get(url.clone()).header("Origin", CORS_PROBE_ORIGIN);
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

/// A `GET` of `url`. A GraphQL question also says that it isn't a form
/// submitted by a browser, which servers such as Apollo otherwise refuse.
fn get(client: &Client, url: &Url) -> reqwest::RequestBuilder {
    let request = client.get(url.clone());
    if api::is_introspection(url) {
        request
            .header("Accept", "application/json")
            .header("apollo-require-preflight", "true")
    } else {
        request
    }
}

fn http_client(options: &CrawlOptions) -> Result<Client, reqwest::Error> {
    Client::builder()
        .user_agent(&options.user_agent)
        .timeout(options.timeout)
        .redirect(RedirectPolicy::none())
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
}
