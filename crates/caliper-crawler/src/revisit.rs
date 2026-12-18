//! Fetches chosen pages again, without following anything.

use std::collections::{BTreeSet, HashMap};

use caliper_core::{CrawledPage, ResourceKind, ScanSnapshot, ScanTarget};
use chrono::Utc;
use url::Url;

use crate::extract::extract_html;
use crate::scope::looks_like_action_url;
use crate::{
    CrawlError, CrawlOptions, CrawlProgress, MAX_BODY_BYTES, collect_headers, fetch_file,
    find_rustls_cause, fingerprint, get, limiter, probe_cors, probe_methods, probe_source_map,
    read_capped_body, requester, tls, wordpress,
};

/// Requests each of `urls` once, and repeats the TLS and CORS probes.
///
/// Links, scripts and redirects are not followed, and addresses outside the
/// scope are skipped, except the cloud services that the earlier scan asked.
/// `earlier` tells pages from scripts, source maps and cloud answers.
pub async fn revisit(
    target: &ScanTarget,
    options: &CrawlOptions,
    urls: impl IntoIterator<Item = Url>,
    earlier: Option<&ScanSnapshot>,
    on_progress: &mut (dyn FnMut(CrawlProgress) + Send),
) -> Result<ScanSnapshot, CrawlError> {
    let client = requester(target, options)?;
    let limiter = limiter(target);
    let started_at = Utc::now();
    let known: HashMap<&Url, ResourceKind> = earlier
        .into_iter()
        .flat_map(|scan| &scan.pages)
        .map(|page| (&page.url, page.kind))
        .collect();
    // The site's own code named these, so they may be asked again.
    let cloud: BTreeSet<&Url> = earlier
        .into_iter()
        .flat_map(|scan| &scan.cloud)
        .map(|page| &page.url)
        .collect();
    let urls: BTreeSet<Url> = urls
        .into_iter()
        .filter(|url| (target.in_scope(url) || cloud.contains(url)) && !looks_like_action_url(url))
        .collect();

    let tls = tls::probe_tls(target.base_url(), options.timeout).await;
    let mut pages = Vec::new();
    let mut cloud_answers = Vec::new();
    let mut failed = 0_usize;
    let mut slow_down = false;
    for url in &urls {
        limiter.acquire().await;
        if cloud.contains(url) {
            match fetch_file(&client, url.clone()).await {
                Some(page) => cloud_answers.push(page),
                None => failed += 1,
            }
            continue;
        }
        if known.get(url) == Some(&ResourceKind::SourceMap) {
            match probe_source_map(&client, url.clone()).await {
                Some(page) => pages.push(page),
                None => failed += 1,
            }
            continue;
        }
        let page = match get(&client, url).send().await {
            Ok(response) => read_page(url, known.get(url).copied(), response).await,
            Err(error) => Err(error),
        };
        match page {
            Ok(page) => {
                slow_down = page.status == 429;
                pages.push(page);
                let page = &pages[pages.len() - 1];
                on_progress(CrawlProgress::PageFetched {
                    url: page.url.clone(),
                    status: page.status,
                    pages_crawled: pages.len(),
                    max_pages: urls.len(),
                });
            }
            Err(error) => {
                failed += 1;
                let cause = find_rustls_cause(&error);
                on_progress(CrawlProgress::RequestError {
                    url: url.clone(),
                    is_tls_error: cause.is_some(),
                    message: cause.unwrap_or_else(|| error.to_string()),
                });
            }
        }
        if slow_down {
            break;
        }
    }

    let mut cors_probed = false;
    let mut discovered = caliper_core::Discovered::default();
    if !slow_down
        && (!pages.is_empty() || !cloud_answers.is_empty())
        && !urls.iter().all(|url| cloud.contains(url))
    {
        limiter.acquire().await;
        let (answered, page) = probe_cors(&client, target.base_url().clone()).await;
        cors_probed = answered;
        pages.extend(page);
        limiter.acquire().await;
        if let Some(methods) = probe_methods(&client, target.base_url()).await {
            discovered.methods_probed = true;
            discovered.allowed_methods = methods;
        }
    }

    let mut coverage_warnings = Vec::new();
    if slow_down {
        coverage_warnings.push(
            "The site asked the scanner to slow down, so the check stopped early.".to_owned(),
        );
    }
    if failed > 0 {
        let noun = if failed == 1 { "address" } else { "addresses" };
        coverage_warnings.push(format!("{failed} {noun} could not be retrieved."));
    }
    for message in &coverage_warnings {
        on_progress(CrawlProgress::CoverageWarning {
            message: message.clone(),
        });
    }
    let mut software = if options.wordpress {
        wordpress::identify(target, &pages)
    } else {
        Vec::new()
    };
    if options.wordpress_lookup && !software.is_empty() {
        wordpress::look_up_latest(
            &mut software,
            options.timeout,
            &options.user_agent,
            options.concurrency,
        )
        .await;
    }
    software.extend(fingerprint::identify(&pages));
    Ok(ScanSnapshot {
        started_at,
        finished_at: Utc::now(),
        pages,
        tls,
        cors_probed,
        coverage_warnings,
        software,
        discovered,
        cloud: cloud_answers,
        authenticated: options.credentials.is_some(),
    })
}

/// Reads an answer. `known` is what the address held in the earlier scan:
/// files that were fetched as such stay files, even if they are now pages.
async fn read_page(
    url: &Url,
    known: Option<ResourceKind>,
    response: reqwest::Response,
) -> Result<CrawledPage, reqwest::Error> {
    let is_script = known == Some(ResourceKind::Script);
    let status = response.status();
    let mut page = CrawledPage {
        url: url.clone(),
        status: status.as_u16(),
        kind: ResourceKind::Other,
        headers: collect_headers(response.headers()),
        body: String::new(),
        title: None,
        forms: Vec::new(),
        subresources: Vec::new(),
    };
    if status.is_redirection() {
        page.kind = ResourceKind::Document;
        return Ok(page);
    }
    let is_html = page.header("content-type").any(|value| {
        let value = value.to_ascii_lowercase();
        value.contains("text/html") || value.contains("xhtml")
    });
    page.body = read_capped_body(response, MAX_BODY_BYTES).await?.0;
    if known == Some(ResourceKind::Other) {
        return Ok(page);
    }
    if is_html {
        let extracted = extract_html(url, &page.body);
        page.kind = ResourceKind::Document;
        page.title = extracted.title;
        page.forms = extracted.forms;
        page.subresources = extracted.subresources;
    } else if is_script && status.is_success() {
        page.kind = ResourceKind::Script;
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{spawn_mock_server, target_for};
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn fetches_only_what_it_was_given() {
        let (url, hits) = spawn_mock_server(|_, path| match path {
            "/a" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href='/c'>c</a><script src='/x.js'></script>".into(),
            "/b" => "HTTP/1.1 302 Found\r\nLocation: /c\r\nContent-Length: 0\r\n\r\n".into(),
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned(),
        })
        .await;
        let (other, other_hits) = spawn_mock_server(|_, _| String::new()).await;
        let target = target_for(url.clone(), 1);
        let at = |path: &str| url.join(path).unwrap();
        let urls = [
            at("/a"),
            at("/a"),
            at("/b"),
            at("/gone"),
            at("/logout"),
            other,
        ];
        let mut events = 0;
        let scan = revisit(&target, &CrawlOptions::default(), urls, None, &mut |_| {
            events += 1
        })
        .await
        .unwrap();

        let seen: Vec<_> = scan
            .pages
            .iter()
            .map(|page| (page.url.path(), page.status))
            .collect();
        assert_eq!(seen, [("/a", 200), ("/b", 302), ("/gone", 404)]);
        assert_eq!(scan.pages[0].subresources.len(), 1);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            5,
            "three pages, the CORS probe and the OPTIONS probe"
        );
        assert_eq!(other_hits.load(Ordering::SeqCst), 0);
        assert_eq!(events, 3);
    }

    #[tokio::test]
    async fn a_removed_source_map_is_seen_to_be_gone() {
        let (url, _) = spawn_mock_server(|_, _| {
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned()
        })
        .await;
        let target = target_for(url.clone(), 1);
        let map = url.join("/app.js.map").unwrap();
        let mut earlier = revisit(
            &target,
            &CrawlOptions::default(),
            [map.clone()],
            None,
            &mut |_| {},
        )
        .await
        .unwrap();
        earlier.pages[0].kind = ResourceKind::SourceMap;
        let scan = revisit(
            &target,
            &CrawlOptions::default(),
            [map],
            Some(&earlier),
            &mut |_| {},
        )
        .await
        .unwrap();
        assert_eq!(scan.pages[0].status, 404);
        assert_eq!(scan.pages[0].kind, ResourceKind::Other);
    }
}
