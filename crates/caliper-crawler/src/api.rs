//! What the site's own pages and scripts say about its API: the paths they
//! call, GraphQL endpoints, API descriptions and the pages a Next.js build
//! lists.
//!
//! Everything here reads text that was already fetched. The only requests
//! that follow from it are made by the crawler, to the same site: the Next.js
//! build manifest, one read-only GraphQL question per endpoint, and API
//! descriptions the code names.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use caliper_core::{CrawledPage, ResourceKind, ScanTarget};
use regex::Regex;
use url::Url;

/// How many routes are kept, so a huge bundle can't flood the project.
pub const MAX_ROUTES: usize = 200;
/// How many GraphQL endpoints are asked, and API descriptions fetched.
pub const MAX_GRAPHQL: usize = 3;
pub const MAX_DESCRIPTIONS: usize = 3;

/// The question asked of a GraphQL endpoint: the names of its root query
/// type and of its types. It reads the schema and changes nothing.
pub const INTROSPECTION: &str = "{__schema{queryType{name}types{name}}}";

/// A quoted same-site path that looks like an API call.
static API_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"["'`](/(?:[A-Za-z0-9_-]+/){0,2}(?:api|graphql|gql|rest)(?:/[A-Za-z0-9_.{}:$-]+)*/?)["'`?#]"#,
    )
    .expect("valid pattern")
});
/// A quoted absolute address.
static ABSOLUTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["'`](https?://[^"'`\s<>\\]{4,300})["'`]"#).expect("valid"));
static BUILD_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""buildId"\s*:\s*"([A-Za-z0-9_-]{1,64})""#).expect("valid pattern")
});
/// A page in a Next.js build manifest, such as `"/blog/[slug]":[`.
static MANIFEST_PAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""(/[A-Za-z0-9_./\[\]-]{0,200})"\s*:\s*\["#).expect("valid pattern")
});
/// Addresses that name an OpenAPI or Swagger description.
static DESCRIPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)["'`](/[A-Za-z0-9_./-]{0,120}(?:swagger|openapi|api-docs)[A-Za-z0-9_./-]{0,60}\.(?:json|ya?ml))["'`]"#,
    )
    .expect("valid pattern")
});

/// Pages and scripts whose text is the site's own code.
fn own_code(page: &CrawledPage) -> bool {
    matches!(page.kind, ResourceKind::Document | ResourceKind::Script)
        && (200..300).contains(&page.status)
        && !page.body.is_empty()
}

/// Same-site API paths that the site's code refers to, sorted and capped.
pub fn routes(target: &ScanTarget, pages: &[CrawledPage]) -> Vec<String> {
    let mut found = BTreeSet::new();
    for page in pages.iter().filter(|page| own_code(page)) {
        // Scripts often hold addresses written as `https:\/\/...`.
        let text = page.body.replace("\\/", "/");
        for capture in API_PATH.captures_iter(&text) {
            let path = &capture[1];
            if !path.contains("${") && !path.contains("//") {
                found.insert(path.to_owned());
            }
        }
        for capture in ABSOLUTE.captures_iter(&text) {
            if let Ok(url) = Url::parse(&capture[1])
                && target.in_scope(&url)
                && API_PATH.is_match(&format!("\"{}\"", url.path()))
            {
                found.insert(url.path().to_owned());
            }
        }
        if found.len() >= MAX_ROUTES * 2 {
            break;
        }
    }
    found.into_iter().take(MAX_ROUTES).collect()
}

/// Same-site GraphQL endpoints that the code refers to.
pub fn graphql_endpoints(target: &ScanTarget, pages: &[CrawledPage]) -> Vec<Url> {
    let mut found: Vec<Url> = Vec::new();
    let is_graphql = |path: &str| {
        let path = path.trim_end_matches('/').to_ascii_lowercase();
        path.ends_with("/graphql") || path.ends_with("/gql")
    };
    for page in pages.iter().filter(|page| own_code(page)) {
        let text = page.body.replace("\\/", "/");
        let relative = API_PATH
            .captures_iter(&text)
            .filter_map(|capture| page.url.join(&capture[1]).ok());
        let absolute = ABSOLUTE
            .captures_iter(&text)
            .filter_map(|capture| Url::parse(&capture[1]).ok());
        for mut url in relative.chain(absolute) {
            url.set_query(None);
            url.set_fragment(None);
            if is_graphql(url.path())
                && target.in_scope(&url)
                && !found.contains(&url)
                && found.len() < MAX_GRAPHQL
            {
                found.push(url);
            }
        }
    }
    found
}

/// The read-only question to ask a GraphQL endpoint, as a `GET` address.
pub fn introspection_url(endpoint: &Url) -> Url {
    let mut url = endpoint.clone();
    url.query_pairs_mut().append_pair("query", INTROSPECTION);
    url
}

/// Whether `url` is a GraphQL question that Caliper asks.
pub fn is_introspection(url: &Url) -> bool {
    url.query_pairs()
        .any(|(key, value)| key == "query" && value.contains("__schema"))
}

/// API descriptions that the code names, on the same site.
pub fn descriptions(target: &ScanTarget, pages: &[CrawledPage]) -> Vec<Url> {
    let mut found: Vec<Url> = Vec::new();
    for page in pages.iter().filter(|page| own_code(page)) {
        let text = page.body.replace("\\/", "/");
        for capture in DESCRIPTION.captures_iter(&text) {
            if let Ok(url) = page.url.join(&capture[1])
                && target.in_scope(&url)
                && !found.contains(&url)
                && found.len() < MAX_DESCRIPTIONS
            {
                found.push(url);
            }
        }
    }
    found
}

/// The Next.js build manifest of a page, if the page comes from a Next.js
/// build. It lists every page of the site.
pub fn next_manifest(page: &CrawledPage) -> Option<Url> {
    if let Some(script) = page
        .subresources
        .iter()
        .find(|resource| resource.url.path().ends_with("/_buildManifest.js"))
    {
        return Some(script.url.clone());
    }
    if !page.body.contains("__NEXT_DATA__") {
        return None;
    }
    let build = BUILD_ID.captures(&page.body)?;
    page.url
        .join(&format!("/_next/static/{}/_buildManifest.js", &build[1]))
        .ok()
}

/// The pages a Next.js build manifest lists, such as `/about` and
/// `/blog/[slug]`. Internal pages such as `/_app` are left out.
pub fn manifest_pages(manifest: &str) -> Vec<String> {
    let mut pages = BTreeSet::new();
    for capture in MANIFEST_PAGE.captures_iter(manifest) {
        let page = &capture[1];
        if !page.starts_with("/_") && !page.contains("..") {
            pages.insert(page.to_owned());
        }
    }
    pages.into_iter().take(MAX_ROUTES).collect()
}

/// Whether a page can be requested as it is, without filling in a part such
/// as `[slug]`.
pub fn is_static_page(page: &str) -> bool {
    !page.contains('[')
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Authorization, Header, Subresource};

    fn target() -> ScanTarget {
        ScanTarget::new(
            Url::parse("https://shop.example/").unwrap(),
            Authorization::now("Test", None).unwrap(),
        )
        .unwrap()
    }

    fn code(url: &str, kind: ResourceKind, body: &str) -> CrawledPage {
        CrawledPage {
            url: Url::parse(url).unwrap(),
            status: 200,
            kind,
            headers: vec![Header {
                name: "content-type".into(),
                value: "text/javascript".into(),
            }],
            body: body.into(),
            title: None,
            forms: Vec::new(),
            subresources: Vec::new(),
        }
    }

    #[test]
    fn finds_api_paths_and_graphql_endpoints_on_the_same_site_only() {
        let bundle = code(
            "https://shop.example/app.js",
            ResourceKind::Script,
            r#"fetch("/api/v1/orders");fetch('/api/users/'+id);x="/api/${id}";
               const c = new Client({uri:"https:\/\/shop.example\/graphql"});
               y="https://evil.example/graphql"; z="/static/app.css"; w=`/v2/api/cart?x=1`"#,
        );
        let pages = [bundle];
        assert_eq!(
            routes(&target(), &pages),
            ["/api/users/", "/api/v1/orders", "/graphql", "/v2/api/cart"]
        );
        let endpoints = graphql_endpoints(&target(), &pages);
        assert_eq!(
            endpoints.iter().map(Url::as_str).collect::<Vec<_>>(),
            ["https://shop.example/graphql"]
        );
        let question = introspection_url(&endpoints[0]);
        assert!(is_introspection(&question));
        assert!(
            question
                .as_str()
                .starts_with("https://shop.example/graphql?query=")
        );
    }

    #[test]
    fn reads_next_js_manifests() {
        let mut page = code(
            "https://shop.example/",
            ResourceKind::Document,
            r#"<script id="__NEXT_DATA__">{"page":"/","buildId":"abc_123"}</script>"#,
        );
        assert_eq!(
            next_manifest(&page).unwrap().as_str(),
            "https://shop.example/_next/static/abc_123/_buildManifest.js"
        );
        page.subresources.push(Subresource {
            url: Url::parse("https://shop.example/_next/static/xyz/_buildManifest.js").unwrap(),
            kind: ResourceKind::Script,
            integrity: None,
        });
        assert!(next_manifest(&page).unwrap().path().contains("/xyz/"));

        let manifest = r#"self.__BUILD_MANIFEST=function(s){return{__rewrites:{},"/":[s],"/about":[s],"/blog/[slug]":[s],"/_error":[s],sortedPages:["/","/_app"]}}(1);"#;
        let pages = manifest_pages(manifest);
        assert_eq!(pages, ["/", "/about", "/blog/[slug]"]);
        assert!(!is_static_page("/blog/[slug]"));
    }

    #[test]
    fn finds_api_descriptions_named_in_code() {
        let page = code(
            "https://shop.example/docs/",
            ResourceKind::Document,
            r#"SwaggerUIBundle({url: "/internal/openapi.yaml"}); x="https://evil.example/swagger.json""#,
        );
        let found = descriptions(&target(), &[page]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path(), "/internal/openapi.yaml");
    }
}
