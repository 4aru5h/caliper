//! Cloud storage and databases that the site's own code refers to, and that
//! anyone can read: Firebase Realtime Database, S3, Google Cloud Storage and
//! Azure Blob containers that list their files, and Supabase master keys.
//!
//! The crawler asked each service one read-only question and kept the
//! answers in [`ScanSnapshot::cloud`]. Supabase keys are only decoded here,
//! never used.

use std::sync::LazyLock;

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use caliper_core::{
    Check, CrawledPage, Evidence, Finding, ResourceKind, ScanSnapshot, ScanTarget, mask_secret,
};
use regex::Regex;
use serde_json::Value;

/// Anyone can read the data.
const READABLE: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
/// Anyone can read, change and delete the data.
const FULL_CONTROL: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";

fn answered(page: &CrawledPage) -> bool {
    (200..300).contains(&page.status) && !page.body.is_empty()
}

fn host(page: &CrawledPage) -> &str {
    page.url.host_str().unwrap_or_default()
}

/// Shortens a name taken from someone's data, for evidence.
fn short(text: &str) -> String {
    let text: String = text.chars().filter(|c| !c.is_control()).take(60).collect();
    text.replace('`', "'")
}

/// Firebase Realtime Databases that anyone can read.
pub struct FirebaseOpenCheck;

impl Check for FirebaseOpenCheck {
    fn id(&self) -> &'static str {
        "cloud.firebase-open"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence = Vec::new();
        for page in scan.cloud.iter().filter(|page| answered(page)) {
            let host = host(page);
            if !host.ends_with(".firebaseio.com") && !host.ends_with(".firebasedatabase.app") {
                continue;
            }
            // `shallow=true` gives only the names at the top, as `true`.
            let Ok(Value::Object(top)) = serde_json::from_str::<Value>(&page.body) else {
                continue;
            };
            if top.is_empty() || top.contains_key("error") {
                continue;
            }
            let names: Vec<String> = top.keys().take(5).map(|name| short(name)).collect();
            evidence.push(Evidence::automated(
                page.url.clone(),
                format!(
                    "Answered without a login, listing {} top-level entries, such as `{}`",
                    top.len(),
                    names.join("`, `")
                ),
            ));
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut finding = Finding::automated(
            self.id(),
            None,
            "The site's Firebase database can be read without logging in",
        );
        finding.description = "The site's code names a Firebase Realtime Database whose security rules let anyone read it. Caliper asked only for the names at its top level, and got them without logging in. Anyone can download the rest the same way.".into();
        finding.cwe = Some(284);
        finding.cvss = READABLE.parse().ok();
        finding.references = vec!["https://firebase.google.com/docs/database/security".into()];
        finding.evidence = evidence;
        vec![finding]
    }
}

/// A file in an S3 or Google Cloud Storage listing.
static BUCKET_FILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<Key>([^<]{1,300})</Key>").expect("valid"));
/// A file in an Azure listing.
static BLOB_FILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<Blob>\s*<Name>([^<]{1,300})</Name>").expect("valid"));

/// Cloud storage that lists its files to anyone.
pub struct BucketListingCheck;

impl Check for BucketListingCheck {
    fn id(&self) -> &'static str {
        "cloud.bucket-listing"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence = Vec::new();
        for page in scan.cloud.iter().filter(|page| answered(page)) {
            let head: String = page.body.chars().take(2000).collect();
            // Firebase Storage answers in JSON: `items` are files and
            // `prefixes` are folders.
            if host(page) == "firebasestorage.googleapis.com"
                && let Ok(Value::Object(listing)) = serde_json::from_str::<Value>(&page.body)
                && (listing.contains_key("items") || listing.contains_key("prefixes"))
            {
                let names: Vec<String> = ["items", "prefixes"]
                    .iter()
                    .flat_map(|key| {
                        listing
                            .get(*key)
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default()
                    })
                    .filter_map(|entry| match entry {
                        Value::Object(item) => item.get("name")?.as_str().map(short),
                        Value::String(name) => Some(short(&name)),
                        _ => None,
                    })
                    .take(3)
                    .collect();
                let detail = match names.is_empty() {
                    true => "The Firebase Storage bucket answered a request to list its files without a login".to_owned(),
                    false => format!(
                        "The Firebase Storage bucket listed its files without a login, such as `{}`",
                        names.join("`, `")
                    ),
                };
                evidence.push(Evidence::automated(page.url.clone(), detail));
                continue;
            }
            let (service, files) = if head.contains("<ListBucketResult") {
                let service = if host(page).ends_with("googleapis.com") {
                    "Google Cloud Storage bucket"
                } else {
                    "Amazon S3 bucket"
                };
                (service, &*BUCKET_FILE)
            } else if head.contains("<EnumerationResults") {
                ("Azure Blob container", &*BLOB_FILE)
            } else {
                continue;
            };
            let names: Vec<String> = files
                .captures_iter(&page.body)
                .map(|capture| short(&capture[1]))
                .take(3)
                .collect();
            let detail = if names.is_empty() {
                format!("The {service} answered a request to list its files without a login")
            } else {
                format!(
                    "The {service} listed its files without a login, such as `{}`",
                    names.join("`, `")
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
            "Cloud storage used by the site lists its files to anyone",
        );
        finding.description = "The site's code refers to cloud storage that lists its contents to anyone who asks. Files that are never linked from the site, such as exports, invoices or backups, can be found and downloaded this way. Caliper asked for at most five names and downloaded no files.".into();
        finding.cwe = Some(284);
        finding.cvss = READABLE.parse().ok();
        finding.evidence = evidence;
        vec![finding]
    }
}

static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
        .expect("valid")
});

/// The claims of a JSON Web Token, read without checking its signature.
pub fn jwt_claims(token: &str) -> Option<Value> {
    let payload = token.split('.').nth(1)?;
    let bytes = BASE64_URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Supabase `service_role` keys in the site's code. They skip every access
/// rule of the database. The key is decoded here and never sent anywhere.
pub struct SupabaseServiceRoleCheck;

impl Check for SupabaseServiceRoleCheck {
    fn id(&self) -> &'static str {
        "cloud.supabase-service-role"
    }

    fn run(&self, _target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence = Vec::new();
        let own_code = scan.pages.iter().filter(|page| {
            matches!(page.kind, ResourceKind::Document | ResourceKind::Script)
                && (200..300).contains(&page.status)
        });
        for page in own_code {
            for token in JWT.find_iter(&page.body).take(20) {
                let Some(claims) = jwt_claims(token.as_str()) else {
                    continue;
                };
                if claims["role"].as_str() != Some("service_role") {
                    continue;
                }
                let project = claims["ref"]
                    .as_str()
                    .map(|reference| format!(" for project `{}`", short(reference)))
                    .unwrap_or_default();
                evidence.push(Evidence::automated(
                    page.url.clone(),
                    format!(
                        "A Supabase key with the `service_role` role{project}: `{}`",
                        mask_secret(token.as_str())
                    ),
                ));
            }
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut finding = Finding::automated(
            self.id(),
            None,
            "The Supabase master key is in the site's code",
        );
        finding.description = "The site sends every visitor a Supabase key with the `service_role` role. This key skips row level security, so whoever has it can read, change and delete all of the project's data. Caliper only decoded the key to read its role, and never used it.".into();
        finding.cwe = Some(798);
        finding.cvss = FULL_CONTROL.parse().ok();
        finding.references = vec!["https://supabase.com/docs/guides/api/api-keys".into()];
        finding.evidence = evidence;
        vec![finding]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::Authorization;
    use caliper_core::cvss::Severity;
    use chrono::Utc;
    use url::Url;

    fn page(url: &str, kind: ResourceKind, status: u16, body: &str) -> CrawledPage {
        CrawledPage {
            url: Url::parse(url).unwrap(),
            status,
            kind,
            headers: Vec::new(),
            body: body.into(),
            title: None,
            forms: Vec::new(),
            subresources: Vec::new(),
        }
    }

    fn scan(pages: Vec<CrawledPage>, cloud: Vec<CrawledPage>) -> ScanSnapshot {
        ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages,
            tls: None,
            cors_probed: true,
            coverage_warnings: Vec::new(),
            software: Vec::new(),
            discovered: Default::default(),
            cloud,
            authenticated: false,
        }
    }

    fn target() -> ScanTarget {
        ScanTarget::new(
            Url::parse("https://shop.example/").unwrap(),
            Authorization::now("Test", None).unwrap(),
        )
        .unwrap()
    }

    fn token(claims: &str) -> String {
        let header = BASE64_URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let claims = BASE64_URL_SAFE_NO_PAD.encode(claims);
        format!("{header}.{claims}.c2lnbmF0dXJlLW5vdC1jaGVja2Vk")
    }

    #[test]
    fn open_firebase_databases_are_reported_and_locked_ones_are_not() {
        let open = page(
            "https://shop-1.firebaseio.com/.json?shallow=true",
            ResourceKind::Other,
            200,
            r#"{"users":true,"orders":true}"#,
        );
        let locked = page(
            "https://shop-2.firebaseio.com/.json?shallow=true",
            ResourceKind::Other,
            401,
            r#"{"error":"Permission denied"}"#,
        );
        let empty = page(
            "https://shop-3.firebaseio.com/.json?shallow=true",
            ResourceKind::Other,
            200,
            "null",
        );
        let found = FirebaseOpenCheck.run(&target(), &scan(vec![], vec![open, locked, empty]));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].evidence.len(), 1);
        assert!(found[0].evidence[0].detail.contains("2 top-level entries"));
        assert_eq!(found[0].severity(), Severity::High);
    }

    #[test]
    fn listings_are_recognized_by_their_contents() {
        let s3 = page(
            "https://files.s3.amazonaws.com/?list-type=2&max-keys=5",
            ResourceKind::Other,
            200,
            "<?xml?><ListBucketResult><Name>files</Name><Contents><Key>invoices/2026-01.pdf</Key></Contents></ListBucketResult>",
        );
        let azure = page(
            "https://acct.blob.core.windows.net/docs?restype=container&comp=list&maxresults=5",
            ResourceKind::Other,
            200,
            "<EnumerationResults ContainerName=\"docs\"><Blobs><Blob><Name>a.csv</Name></Blob></Blobs></EnumerationResults>",
        );
        let denied = page(
            "https://private.s3.amazonaws.com/?list-type=2&max-keys=5",
            ResourceKind::Other,
            403,
            "<Error><Code>AccessDenied</Code></Error>",
        );
        let found = BucketListingCheck.run(&target(), &scan(vec![], vec![s3, azure, denied]));
        assert_eq!(found.len(), 1);
        let details: Vec<_> = found[0]
            .evidence
            .iter()
            .map(|e| e.detail.as_str())
            .collect();
        assert!(
            details[0].contains("Amazon S3 bucket") && details[0].contains("invoices/2026-01.pdf")
        );
        assert!(
            !details[0].contains("`files`"),
            "the bucket's own name isn't a file"
        );
        assert!(details[1].contains("Azure Blob container") && details[1].contains("a.csv"));
    }

    #[test]
    fn only_service_role_keys_are_reported_and_never_shown_whole() {
        let service =
            token(r#"{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"service_role"}"#);
        let anon = token(r#"{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"anon"}"#);
        let script = page(
            "https://shop.example/app.js",
            ResourceKind::Script,
            200,
            &format!("createClient(url, '{anon}'); const admin = '{service}';"),
        );
        let found = SupabaseServiceRoleCheck.run(&target(), &scan(vec![script], vec![]));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].evidence.len(), 1);
        let detail = &found[0].evidence[0].detail;
        assert!(detail.contains("abcdefghijklmnopqrst"));
        assert!(!detail.contains(&service));
        assert_eq!(found[0].severity(), Severity::Critical);
        assert_eq!(jwt_claims("not.a.token"), None);
    }

    #[test]
    fn cloud_answers_in_pages_are_not_judged() {
        // Only `scan.cloud` holds answers from cloud services.
        let misplaced = page(
            "https://shop-1.firebaseio.com/.json?shallow=true",
            ResourceKind::Other,
            200,
            r#"{"users":true}"#,
        );
        assert!(
            FirebaseOpenCheck
                .run(&target(), &scan(vec![misplaced], vec![]))
                .is_empty()
        );
    }

    #[test]
    fn a_firebase_storage_listing_is_recognized_and_a_refusal_is_not() {
        let listed = page(
            "https://firebasestorage.googleapis.com/v0/b/shop-prod.appspot.com/o?maxResults=5",
            ResourceKind::Other,
            200,
            r#"{"prefixes":["invoices/"],"items":[{"name":"exports/customers.csv","bucket":"shop-prod.appspot.com"}]}"#,
        );
        let refused = page(
            "https://firebasestorage.googleapis.com/v0/b/locked.appspot.com/o?maxResults=5",
            ResourceKind::Other,
            403,
            r#"{"error":{"code":403,"message":"Permission denied."}}"#,
        );
        let found = BucketListingCheck.run(&target(), &scan(vec![], vec![listed, refused]));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].evidence.len(), 1);
        let detail = &found[0].evidence[0].detail;
        assert!(
            detail.contains("Firebase Storage") && detail.contains("exports/customers.csv"),
            "{detail}"
        );
    }
}
