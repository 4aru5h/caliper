//! Cloud storage and databases that the site's own pages and scripts refer
//! to: Firebase Realtime Database, Amazon S3, Google Cloud Storage, Azure Blob
//! Storage, Firebase Storage and Supabase.
//!
//! These are the only addresses outside the scope that Caliper ever asks
//! anything, and only because the site itself sends every visitor's browser
//! there. Each gets one `GET` that lists at most a few names, as any visitor
//! could send. Nothing is written, and redirects aren't followed.

use std::sync::LazyLock;

use caliper_core::{CrawledPage, ResourceKind};
use regex::Regex;
use url::Url;

/// How many cloud services are asked, at most.
pub const MAX_SERVICES: usize = 5;

/// A cloud service the site refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub kind: Kind,
    /// Where the site's code points.
    pub address: Url,
    /// The read-only question to ask, if there is one.
    pub probe: Option<Url>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Firebase,
    S3,
    GoogleCloudStorage,
    AzureBlob,
    /// The storage bucket of a Firebase project, asked through Firebase's
    /// own API, which obeys the project's storage rules.
    FirebaseStorage,
    /// Only noted: its keys are checked in the code, never used.
    Supabase,
}

static FIREBASE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https://([a-z0-9-]{1,63}\.firebaseio\.com|[a-z0-9-]{1,80}\.[a-z0-9-]{1,40}\.firebasedatabase\.app)\b")
        .expect("valid pattern")
});
static S3_HOSTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-](?:[a-z]{2}-[a-z]+-\d|external-1|dualstack))?\.amazonaws\.com\b")
        .expect("valid pattern")
});
static S3_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://s3(?:[.-][a-z]{2}-[a-z]+-\d)?\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\b")
        .expect("valid pattern")
});
static GCS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:https?://(?:storage\.googleapis\.com|storage\.cloud\.google\.com)/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])|https?://([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\.storage\.googleapis\.com|\bgs://([a-z0-9][a-z0-9._-]{1,61}[a-z0-9]))\b")
        .expect("valid pattern")
});
/// Firebase Storage, by its API address or the `storageBucket` of a
/// Firebase configuration.
static FIREBASE_STORAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:https://firebasestorage\.googleapis\.com/v0/b/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])/|\bstorageBucket["']?\s*:\s*["']([a-z0-9][a-z0-9-]{0,61}\.(?:appspot\.com|firebasestorage\.app))["'])"#)
        .expect("valid pattern")
});
static AZURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://([a-z0-9]{3,24})\.blob\.core\.windows\.net/([a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?)\b")
        .expect("valid pattern")
});
static SUPABASE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https://([a-z0-9]{20})\.supabase\.co\b").expect("valid pattern")
});

/// The cloud services that the site's own pages and scripts refer to, in
/// the order first seen, at most [`MAX_SERVICES`].
pub fn services(pages: &[CrawledPage]) -> Vec<Service> {
    let mut found: Vec<Service> = Vec::new();
    let mut add = |service: Service| {
        if found.len() < MAX_SERVICES && !found.iter().any(|known| known.address == service.address)
        {
            found.push(service);
        }
    };
    for page in pages {
        let own = matches!(page.kind, ResourceKind::Document | ResourceKind::Script)
            && (200..300).contains(&page.status);
        if !own {
            continue;
        }
        let mut text = page.body.replace("\\/", "/");
        for resource in &page.subresources {
            text.push('\n');
            text.push_str(resource.url.as_str());
        }
        for capture in FIREBASE.captures_iter(&text) {
            let host = capture[1].to_ascii_lowercase();
            if let (Ok(address), Ok(probe)) = (
                Url::parse(&format!("https://{host}/")),
                Url::parse(&format!("https://{host}/.json?shallow=true")),
            ) {
                add(Service {
                    kind: Kind::Firebase,
                    address,
                    probe: Some(probe),
                });
            }
        }
        let buckets = S3_HOSTED
            .captures_iter(&text)
            .chain(S3_PATH.captures_iter(&text))
            .map(|capture| capture[1].to_ascii_lowercase());
        for bucket in buckets.collect::<Vec<_>>() {
            // Buckets with dots don't match Amazon's certificate as hosts.
            let address = if bucket.contains('.') {
                format!("https://s3.amazonaws.com/{bucket}/")
            } else {
                format!("https://{bucket}.s3.amazonaws.com/")
            };
            if let Ok(address) = Url::parse(&address) {
                let mut probe = address.clone();
                probe.set_query(Some("list-type=2&max-keys=5"));
                add(Service {
                    kind: Kind::S3,
                    address,
                    probe: Some(probe),
                });
            }
        }
        for capture in FIREBASE_STORAGE.captures_iter(&text) {
            let bucket = capture
                .get(1)
                .or_else(|| capture.get(2))
                .map(|bucket| bucket.as_str().to_ascii_lowercase());
            let Some(bucket) = bucket else { continue };
            let address = format!("https://firebasestorage.googleapis.com/v0/b/{bucket}/o");
            if let Ok(address) = Url::parse(&address) {
                let mut probe = address.clone();
                probe.set_query(Some("maxResults=5"));
                add(Service {
                    kind: Kind::FirebaseStorage,
                    address,
                    probe: Some(probe),
                });
            }
        }
        for capture in GCS.captures_iter(&text) {
            let bucket = capture
                .get(1)
                .or_else(|| capture.get(2))
                .or_else(|| capture.get(3))
                .map(|bucket| bucket.as_str().to_ascii_lowercase());
            let Some(bucket) = bucket else { continue };
            if let Ok(address) = Url::parse(&format!("https://storage.googleapis.com/{bucket}/")) {
                let mut probe = address.clone();
                probe.set_query(Some("max-keys=5"));
                add(Service {
                    kind: Kind::GoogleCloudStorage,
                    address,
                    probe: Some(probe),
                });
            }
        }
        for capture in AZURE.captures_iter(&text) {
            let (account, container) = (
                capture[1].to_ascii_lowercase(),
                capture[2].to_ascii_lowercase(),
            );
            let address = format!("https://{account}.blob.core.windows.net/{container}");
            if let Ok(address) = Url::parse(&address) {
                let mut probe = address.clone();
                probe.set_query(Some("restype=container&comp=list&maxresults=5"));
                add(Service {
                    kind: Kind::AzureBlob,
                    address,
                    probe: Some(probe),
                });
            }
        }
        for capture in SUPABASE.captures_iter(&text) {
            let host = capture[1].to_ascii_lowercase();
            if let Ok(address) = Url::parse(&format!("https://{host}.supabase.co/")) {
                add(Service {
                    kind: Kind::Supabase,
                    address,
                    probe: None,
                });
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn script(body: &str) -> CrawledPage {
        CrawledPage {
            url: Url::parse("https://shop.example/app.js").unwrap(),
            status: 200,
            kind: ResourceKind::Script,
            headers: Vec::new(),
            body: body.into(),
            title: None,
            forms: Vec::new(),
            subresources: Vec::new(),
        }
    }

    #[test]
    fn finds_each_kind_of_cloud_service_once() {
        let page = script(
            r#"databaseURL:"https://shop-1a2b.firebaseio.com",
               img="https://shop-uploads.s3.ap-south-1.amazonaws.com/a.png",
               b="https://shop-uploads.s3.amazonaws.com/b.png",
               c="https://s3.amazonaws.com/my.dotted.bucket/x",
               g="https://storage.googleapis.com/shop-assets/logo.png",
               a="https://shopfiles.blob.core.windows.net/invoices/1.pdf",
               s="https://abcdefghijklmnopqrst.supabase.co""#,
        );
        let found = services(&[page]);
        let addresses: Vec<_> = found.iter().map(|s| s.address.as_str()).collect();
        assert_eq!(
            addresses,
            [
                "https://shop-1a2b.firebaseio.com/",
                "https://shop-uploads.s3.amazonaws.com/",
                "https://s3.amazonaws.com/my.dotted.bucket/",
                "https://storage.googleapis.com/shop-assets/",
                "https://shopfiles.blob.core.windows.net/invoices",
            ],
            "at most {MAX_SERVICES}, so Supabase is left out here"
        );
        assert_eq!(
            found[0].probe.as_ref().unwrap().as_str(),
            "https://shop-1a2b.firebaseio.com/.json?shallow=true"
        );
        assert!(
            found[4]
                .probe
                .as_ref()
                .unwrap()
                .as_str()
                .ends_with("?restype=container&comp=list&maxresults=5")
        );
    }

    #[test]
    fn only_the_sites_own_code_counts() {
        let mut page = script("x='https://a-bucket.s3.amazonaws.com/'");
        page.status = 404;
        assert!(services(&[page]).is_empty());
        let mut other = script("x='https://a-bucket.s3.amazonaws.com/'");
        other.kind = ResourceKind::Other;
        assert!(services(&[other]).is_empty());
        let supabase = services(&[script("https://abcdefghijklmnopqrst.supabase.co")]);
        assert_eq!(supabase[0].kind, Kind::Supabase);
        assert_eq!(supabase[0].probe, None);
    }

    #[test]
    fn finds_firebase_storage_and_every_way_of_naming_a_google_bucket() {
        let page = script(
            r#"const firebaseConfig={apiKey:"AIzaSyA-not-a-secret",storageBucket:"shop-prod.appspot.com"};
               u="https://firebasestorage.googleapis.com/v0/b/shop-media.firebasestorage.app/o/a.png?alt=media";
               v="https://storage.cloud.google.com/shop-exports/x.csv"; w='gs://shop-backups/db.gz';"#,
        );
        let found = services(&[page]);
        let pairs: Vec<_> = found
            .iter()
            .map(|s| (s.kind, s.probe.as_ref().unwrap().as_str().to_owned()))
            .collect();
        assert_eq!(
            pairs,
            [
                (Kind::FirebaseStorage, "https://firebasestorage.googleapis.com/v0/b/shop-prod.appspot.com/o?maxResults=5".to_owned()),
                (Kind::FirebaseStorage, "https://firebasestorage.googleapis.com/v0/b/shop-media.firebasestorage.app/o?maxResults=5".to_owned()),
                (Kind::GoogleCloudStorage, "https://storage.googleapis.com/shop-exports/?max-keys=5".to_owned()),
                (Kind::GoogleCloudStorage, "https://storage.googleapis.com/shop-backups/?max-keys=5".to_owned()),
            ]
        );
    }
}
