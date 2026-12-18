//! API descriptions and GraphQL schemas that anyone can read.
//!
//! A response counts only if its contents prove what it is: an OpenAPI or
//! Swagger document with a list of paths, or a GraphQL answer that holds the
//! schema. Many sites answer every address with their home page.

use caliper_core::{Check, CrawledPage, Evidence, Finding, ResourceKind, ScanSnapshot, ScanTarget};
use serde_json::Value;

/// Reading a schema that makes other attacks easier.
const LEAKS_DETAILS: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N";

fn readable(page: &CrawledPage) -> bool {
    (200..300).contains(&page.status) && page.kind == ResourceKind::Other && !page.body.is_empty()
}

/// What an API description says about itself.
#[derive(Debug, PartialEq, Eq)]
pub struct Description {
    /// Such as "OpenAPI 3.0.1" or "Swagger 2.0".
    pub format: String,
    pub paths: Vec<String>,
    /// Whether it describes any way to log in.
    pub authentication: bool,
}

/// Reads an OpenAPI or Swagger document in JSON or YAML. `None` if it isn't
/// one, or lists no paths.
pub fn description(body: &str) -> Option<Description> {
    let trimmed = body.trim_start();
    if trimmed.starts_with('{') {
        let json: Value = serde_json::from_str(trimmed).ok()?;
        let format = match (json["openapi"].as_str(), json["swagger"].as_str()) {
            (Some(version), _) if version.starts_with('3') => format!("OpenAPI {version}"),
            (_, Some(version)) if version.starts_with('2') => format!("Swagger {version}"),
            _ => return None,
        };
        let mut paths: Vec<String> = json["paths"].as_object()?.keys().cloned().collect();
        paths.sort();
        let authentication = json["components"]["securitySchemes"]
            .as_object()
            .is_some_and(|schemes| !schemes.is_empty())
            || json["securityDefinitions"]
                .as_object()
                .is_some_and(|schemes| !schemes.is_empty());
        return (!paths.is_empty()).then_some(Description {
            format,
            paths,
            authentication,
        });
    }
    // YAML, read line by line: the version at the top level, then the keys
    // under `paths:`.
    let mut format = None;
    let mut paths = Vec::new();
    let mut in_paths = false;
    let mut authentication = false;
    for line in body.lines().take(20_000) {
        let top_level = !line.starts_with([' ', '\t']) && !line.trim().is_empty();
        if top_level {
            in_paths = line.trim_end() == "paths:";
            let value = |key: &str| {
                line.strip_prefix(key)
                    .map(|rest| rest.trim().trim_matches(['"', '\'']).to_owned())
            };
            if let Some(version) = value("openapi:").filter(|v| v.starts_with('3')) {
                format = Some(format!("OpenAPI {version}"));
            } else if let Some(version) = value("swagger:").filter(|v| v.starts_with('2')) {
                format = Some(format!("Swagger {version}"));
            } else if line.starts_with("securityDefinitions:") {
                authentication = true;
            }
            continue;
        }
        if line.trim_start().starts_with("securitySchemes:") {
            authentication = true;
        }
        if in_paths {
            let indent = line.len() - line.trim_start().len();
            let key = line.trim().trim_end_matches(':').trim_matches(['"', '\'']);
            if indent <= 4 && key.starts_with('/') && line.trim_end().ends_with(':') {
                paths.push(key.to_owned());
            }
        }
    }
    let format = format?;
    (!paths.is_empty()).then_some(Description {
        format,
        paths,
        authentication,
    })
}

/// Publicly readable OpenAPI and Swagger descriptions.
pub struct OpenApiExposureCheck;

impl Check for OpenApiExposureCheck {
    fn id(&self) -> &'static str {
        "api.openapi-exposed"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence = Vec::new();
        let mut without_login = false;
        for page in scan.pages.iter().filter(|page| readable(page)) {
            let Some(found) = description(&page.body) else {
                continue;
            };
            without_login |= !found.authentication;
            let examples: Vec<&str> = found.paths.iter().take(3).map(String::as_str).collect();
            let login = if found.authentication {
                "It describes how to log in."
            } else {
                "It describes no way to log in."
            };
            evidence.push(Evidence::automated(
                page.url.clone(),
                format!(
                    "{} description of {} API addresses, such as `{}`. {login}",
                    found.format,
                    found.paths.len(),
                    examples.join("`, `")
                ),
            ));
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut finding =
            Finding::automated(self.id(), None, "A full description of the API is public");
        finding.description = format!(
            "An OpenAPI (Swagger) description of the site's API can be downloaded without logging in. It lists every address the API accepts, with its parameters and data formats, which tells an attacker exactly where to look for weaknesses.{} This is sometimes intended for a public API; confirm whether it should be.",
            if without_login {
                " The description doesn't mention any login, so some addresses may need none."
            } else {
                ""
            }
        );
        finding.cwe = Some(200);
        finding.references = vec![
            "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"
                .into(),
        ];
        finding.evidence = evidence;
        vec![finding]
    }
}

/// GraphQL endpoints that describe their whole schema to anyone.
pub struct GraphqlIntrospectionCheck;

/// The type names in an answer to Caliper's question, without GraphQL's own.
pub fn schema_types(body: &str) -> Option<Vec<String>> {
    let json: Value = serde_json::from_str(body).ok()?;
    let schema = json["data"]["__schema"].as_object()?;
    let types = schema
        .get("types")
        .and_then(Value::as_array)
        .map(|types| {
            types
                .iter()
                .filter_map(|item| item["name"].as_str())
                .filter(|name| !name.starts_with("__"))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Some(types)
}

impl Check for GraphqlIntrospectionCheck {
    fn id(&self) -> &'static str {
        "api.graphql-introspection"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence = Vec::new();
        for page in scan.pages.iter().filter(|page| readable(page)) {
            let asked = page
                .url
                .query_pairs()
                .any(|(key, value)| key == "query" && value.contains("__schema"));
            if !asked {
                continue;
            }
            let Some(types) = schema_types(&page.body) else {
                continue;
            };
            let mut endpoint = page.url.clone();
            endpoint.set_query(None);
            let examples: Vec<&str> = types.iter().take(5).map(String::as_str).collect();
            let detail = if types.is_empty() {
                "Answered a question about its own schema without a login.".to_owned()
            } else {
                format!(
                    "Answered a question about its own schema without a login, naming {} types, such as {}.",
                    types.len(),
                    examples.join(", ")
                )
            };
            evidence.push(Evidence::automated(page.url.clone(), detail));
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut finding = Finding::automated(
            self.id(),
            None,
            "The GraphQL API describes its whole schema to anyone",
        );
        finding.description = "The GraphQL endpoint answers introspection questions without a login. Anyone can list every type of data, field and action it offers, including ones the site itself never uses, such as administrative actions. Caliper asked only for the names of the types.".into();
        finding.cwe = Some(200);
        finding.cvss = LEAKS_DETAILS.parse().ok();
        finding.references =
            vec!["https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html".into()];
        finding.evidence = evidence;
        vec![finding]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::Authorization;
    use chrono::Utc;
    use url::Url;

    fn target() -> ScanTarget {
        ScanTarget::new(
            Url::parse("https://shop.example/").unwrap(),
            Authorization::now("Test", None).unwrap(),
        )
        .unwrap()
    }

    fn scan(pages: &[(&str, &str)]) -> ScanSnapshot {
        ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: pages
                .iter()
                .map(|(url, body)| CrawledPage {
                    url: Url::parse(url).unwrap(),
                    status: 200,
                    kind: ResourceKind::Other,
                    headers: Vec::new(),
                    body: (*body).into(),
                    title: None,
                    forms: Vec::new(),
                    subresources: Vec::new(),
                })
                .collect(),
            tls: None,
            cors_probed: true,
            coverage_warnings: Vec::new(),
            software: Vec::new(),
            discovered: Default::default(),
            cloud: Vec::new(),
            authenticated: false,
        }
    }

    #[test]
    fn reads_openapi_documents_in_json_and_yaml() {
        let json = r#"{"openapi":"3.0.1","paths":{"/api/users":{},"/api/orders":{}}}"#;
        let found = description(json).unwrap();
        assert_eq!(found.format, "OpenAPI 3.0.1");
        assert_eq!(found.paths, ["/api/orders", "/api/users"]);
        assert!(!found.authentication);

        let yaml = "swagger: \"2.0\"\ninfo:\n  title: Shop\npaths:\n  /users:\n    get:\n      summary: x\n  /orders/{id}:\n    get: {}\nsecurityDefinitions:\n  key: {}\n";
        let found = description(yaml).unwrap();
        assert_eq!(found.format, "Swagger 2.0");
        assert_eq!(found.paths, ["/users", "/orders/{id}"]);
        assert!(found.authentication);

        for not_a_description in [
            "<html><title>Shop</title></html>",
            r#"{"openapi":"3.0.0","paths":{}}"#,
            r#"{"swagger":"1.2","paths":{"/a":{}}}"#,
            "openapi: 3.0.0\ninfo: {}\n",
        ] {
            assert!(
                description(not_a_description).is_none(),
                "{not_a_description}"
            );
        }
    }

    #[test]
    fn reports_public_descriptions_and_introspection_only_from_proof() {
        let scan = scan(&[
            (
                "https://shop.example/v3/api-docs",
                r#"{"openapi":"3.0.1","paths":{"/api/users":{}},"components":{"securitySchemes":{"jwt":{}}}}"#,
            ),
            (
                "https://shop.example/swagger.json",
                "<html>home page</html>",
            ),
            (
                "https://shop.example/graphql?query=%7B__schema%7BqueryType%7Bname%7Dtypes%7Bname%7D%7D%7D",
                r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query"},{"name":"User"},{"name":"__Type"}]}}}"#,
            ),
            (
                "https://shop.example/api/graphql?query=%7B__schema%7D",
                r#"{"errors":[{"message":"introspection is disabled"}]}"#,
            ),
        ]);
        let openapi = OpenApiExposureCheck.run(&target(), &scan);
        assert_eq!(openapi.len(), 1);
        assert_eq!(openapi[0].evidence.len(), 1);
        assert!(
            openapi[0].evidence[0]
                .detail
                .contains("describes how to log in")
        );
        assert_eq!(openapi[0].cvss, None);

        let graphql = GraphqlIntrospectionCheck.run(&target(), &scan);
        assert_eq!(graphql.len(), 1);
        assert_eq!(graphql[0].evidence.len(), 1);
        assert!(
            graphql[0].evidence[0]
                .detail
                .contains("2 types, such as Query, User")
        );
        assert!(graphql[0].cvss.is_some());
    }
}
