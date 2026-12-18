//! Credentials for an authenticated scan, and the one place that attaches
//! them to requests.
//!
//! The rules, each tested:
//! - Credentials go only to addresses that [`ScanTarget::in_scope`] allows,
//!   and only over HTTPS (plain HTTP only to the machine itself, for tests).
//!   Redirects are followed by hand, so each hop is judged again. Cloud
//!   storage, api.wordpress.org, the browser in `--deep` and every other
//!   host never get them.
//! - They are never printed: `Debug` shows only that they are set, and the
//!   engine passes everything it saves or shows through [`Credentials::redact`].
//! - Only the fact that a scan was authenticated is recorded.

use std::fmt;
use std::sync::Arc;

use caliper_core::ScanTarget;
use reqwest::header::{COOKIE, HeaderName, HeaderValue};
use reqwest::{Client, RequestBuilder};
use thiserror::Error;
use url::{Host, Url};

/// What stands in for a credential in anything saved or shown.
pub const REDACTED: &str = "REDACTED-CREDENTIAL";

/// Pieces shorter than this aren't searched for when redacting, as they
/// would match ordinary text. Every piece of a real session token is longer.
const MIN_SECRET_LEN: usize = 6;

/// Request headers that would change what a request is, not who sends it.
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "origin",
    "cookie",
    "user-agent",
    "accept-encoding",
    "proxy-authorization",
    "keep-alive",
    "expect",
    "range",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CredentialError {
    #[error("write the header as `Name: value`, such as `Authorization: Bearer …`")]
    HeaderShape,
    #[error("that header name isn't valid")]
    HeaderName,
    #[error("the `{0}` header can't carry credentials; use --cookie for cookies")]
    ForbiddenHeader(String),
    #[error("the credential holds characters a request header can't carry")]
    Value,
    #[error("write cookies as `name=value`, separated by `;`")]
    CookieShape,
    #[error("credentials are only sent over HTTPS, and {0} isn't HTTPS")]
    NotHttps(String),
}

/// A request header and cookies to send with in-scope requests.
#[derive(Clone)]
pub struct Credentials {
    header: Option<(HeaderName, HeaderValue)>,
    cookie: Option<HeaderValue>,
    /// Every piece worth redacting, longest first.
    secrets: Vec<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials([redacted])")
    }
}

impl Credentials {
    /// Reads a header written as `Name: value` and cookies written as
    /// `a=1; b=2`. `None` if neither is given or both are blank.
    pub fn new(
        header: Option<&str>,
        cookie: Option<&str>,
    ) -> Result<Option<Self>, CredentialError> {
        let header = header.map(str::trim).filter(|text| !text.is_empty());
        let cookie = cookie.map(str::trim).filter(|text| !text.is_empty());
        if header.is_none() && cookie.is_none() {
            return Ok(None);
        }
        let mut secrets = Vec::new();
        let header = match header {
            None => None,
            Some(text) => {
                let (name, value) = text.split_once(':').ok_or(CredentialError::HeaderShape)?;
                let (name, value) = (name.trim(), value.trim());
                if name.is_empty() || value.is_empty() {
                    return Err(CredentialError::HeaderShape);
                }
                let name: HeaderName = name.parse().map_err(|_| CredentialError::HeaderName)?;
                if FORBIDDEN_HEADERS.contains(&name.as_str()) {
                    return Err(CredentialError::ForbiddenHeader(name.as_str().to_owned()));
                }
                let mut parsed =
                    HeaderValue::from_str(value).map_err(|_| CredentialError::Value)?;
                parsed.set_sensitive(true);
                secrets.push(value.to_owned());
                // `Bearer abc`, `Basic abc`, `Token abc`: the token alone too.
                secrets.extend(value.split_whitespace().map(str::to_owned));
                Some((name, parsed))
            }
        };
        let cookie = match cookie {
            None => None,
            Some(text) => {
                let mut pairs = Vec::new();
                for pair in text
                    .split(';')
                    .map(str::trim)
                    .filter(|pair| !pair.is_empty())
                {
                    let (name, value) = pair.split_once('=').ok_or(CredentialError::CookieShape)?;
                    if name.trim().is_empty() {
                        return Err(CredentialError::CookieShape);
                    }
                    secrets.push(value.trim().trim_matches('"').to_owned());
                    pairs.push(pair);
                }
                if pairs.is_empty() {
                    return Err(CredentialError::CookieShape);
                }
                let mut parsed =
                    HeaderValue::from_str(&pairs.join("; ")).map_err(|_| CredentialError::Value)?;
                parsed.set_sensitive(true);
                Some(parsed)
            }
        };
        secrets.retain(|secret| secret.len() >= MIN_SECRET_LEN);
        secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        secrets.dedup();
        Ok(Some(Self {
            header,
            cookie,
            secrets,
        }))
    }

    /// Fails unless every origin of `target` may carry credentials.
    pub fn check_target(&self, target: &ScanTarget) -> Result<(), CredentialError> {
        std::iter::once(target.base_url())
            .chain(target.extra_origins())
            .try_for_each(|url| match may_carry(url) {
                true => Ok(()),
                false => Err(CredentialError::NotHttps(
                    url.origin().ascii_serialization(),
                )),
            })
    }

    /// `text` with every credential replaced by [`REDACTED`].
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for secret in &self.secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), REDACTED);
            }
        }
        out
    }

    /// Whether `text` holds any credential.
    pub fn appears_in(&self, text: &str) -> bool {
        self.secrets
            .iter()
            .any(|secret| text.contains(secret.as_str()))
    }
}

/// HTTPS, or plain HTTP to this machine only.
fn may_carry(url: &Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => match url.host() {
            Some(Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
            Some(Host::Ipv4(address)) => address.is_loopback(),
            Some(Host::Ipv6(address)) => address.is_loopback(),
            None => false,
        },
        _ => false,
    }
}

/// Builds every request of a crawl, so credentials are attached in exactly
/// one place and only where the scope allows.
#[derive(Clone)]
pub struct Requester {
    client: Client,
    scope: Arc<ScanTarget>,
    credentials: Option<Arc<Credentials>>,
}

impl Requester {
    pub fn new(client: Client, scope: &ScanTarget, credentials: Option<&Credentials>) -> Self {
        Self {
            client,
            scope: Arc::new(scope.clone()),
            credentials: credentials.cloned().map(Arc::new),
        }
    }

    pub fn get(&self, url: &Url) -> RequestBuilder {
        self.sign(self.client.get(url.clone()), url)
    }

    pub fn head(&self, url: &Url) -> RequestBuilder {
        self.sign(self.client.head(url.clone()), url)
    }

    pub fn options(&self, url: &Url) -> RequestBuilder {
        self.sign(
            self.client.request(reqwest::Method::OPTIONS, url.clone()),
            url,
        )
    }

    /// Whether a request to `url` would carry the credentials.
    pub fn signs(&self, url: &Url) -> bool {
        self.credentials.is_some() && self.scope.in_scope(url) && may_carry(url)
    }

    fn sign(&self, request: RequestBuilder, url: &Url) -> RequestBuilder {
        let Some(credentials) = self.credentials.as_deref() else {
            return request;
        };
        if !self.signs(url) {
            return request;
        }
        let mut request = request;
        if let Some((name, value)) = &credentials.header {
            request = request.header(name.clone(), value.clone());
        }
        if let Some(cookie) = &credentials.cookie {
            request = request.header(COOKIE, cookie.clone());
        }
        request
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::Authorization;

    fn target(url: &str) -> ScanTarget {
        let auth = Authorization::now("Owner", None).unwrap();
        ScanTarget::new(url.parse().unwrap(), auth).unwrap()
    }

    fn credentials() -> Credentials {
        Credentials::new(
            Some("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpart"),
            Some("session=s3cr3t-session-value; theme=dark"),
        )
        .unwrap()
        .unwrap()
    }

    fn carried(requester: &Requester, url: &str) -> (bool, bool) {
        let request = requester.get(&url.parse().unwrap()).build().unwrap();
        (
            request.headers().contains_key("authorization"),
            request.headers().contains_key("cookie"),
        )
    }

    #[test]
    fn credentials_go_only_to_the_scope_over_https() {
        let mut scope = target("https://app.example.com/");
        scope
            .allow_origin("https://api.example.com".parse().unwrap())
            .unwrap();
        let requester = Requester::new(Client::new(), &scope, Some(&credentials()));
        assert_eq!(
            carried(&requester, "https://app.example.com/account"),
            (true, true)
        );
        assert_eq!(
            carried(&requester, "https://api.example.com/v1/me"),
            (true, true)
        );
        for elsewhere in [
            "http://app.example.com/account",
            "https://app.example.com:8443/",
            "https://evil.example.com/",
            "https://example.com/",
            "https://bucket.s3.amazonaws.com/?list-type=2&max-keys=5",
            "https://acct.blob.core.windows.net/c?restype=container&comp=list",
            "https://storage.googleapis.com/bucket",
            "https://firebasestorage.googleapis.com/v0/b/x.appspot.com/o?maxResults=5",
            "https://api.wordpress.org/plugins/info/1.2/",
            "https://app.example.com.evil.test/",
        ] {
            assert_eq!(
                carried(&requester, elsewhere),
                (false, false),
                "{elsewhere}"
            );
        }
        assert!(!requester.signs(&"https://evil.example.com/".parse().unwrap()));
    }

    #[test]
    fn plain_http_carries_credentials_only_to_this_machine() {
        let credentials = credentials();
        assert!(
            credentials
                .check_target(&target("http://127.0.0.1:8080/"))
                .is_ok()
        );
        assert!(
            credentials
                .check_target(&target("http://localhost:3000/"))
                .is_ok()
        );
        assert_eq!(
            credentials.check_target(&target("http://shop.example.com/")),
            Err(CredentialError::NotHttps("http://shop.example.com".into()))
        );
        let mut mixed = target("https://shop.example.com/");
        mixed
            .allow_origin("http://cdn.example.com".parse().unwrap())
            .unwrap();
        assert!(credentials.check_target(&mixed).is_err());
    }

    #[test]
    fn credentials_are_never_printed() {
        let credentials = credentials();
        let shown = format!("{credentials:?} {:?}", Some(&credentials));
        assert!(
            !shown.contains("s3cr3t") && !shown.contains("eyJ"),
            "{shown}"
        );
        let redacted = credentials
            .redact("token=eyJhbGciOiJIUzI1NiJ9.secretpart cookie s3cr3t-session-value theme dark");
        assert_eq!(
            redacted,
            format!("token={REDACTED} cookie {REDACTED} theme dark"),
            "short values such as `dark` are left alone"
        );
        assert!(credentials.appears_in("x s3cr3t-session-value y"));
        assert!(!credentials.appears_in(&redacted));
    }

    #[test]
    fn badly_written_credentials_are_refused() {
        assert_eq!(Credentials::new(None, Some("  ")).unwrap().map(drop), None);
        assert_eq!(
            Credentials::new(Some("Bearer abc"), None).unwrap_err(),
            CredentialError::HeaderShape
        );
        for name in [
            "Host",
            "Cookie",
            "Origin",
            "Content-Length",
            "Transfer-Encoding",
        ] {
            assert!(matches!(
                Credentials::new(Some(&format!("{name}: x")), None),
                Err(CredentialError::ForbiddenHeader(_))
            ));
        }
        assert_eq!(
            Credentials::new(Some("Bad Name: x"), None).unwrap_err(),
            CredentialError::HeaderName
        );
        assert_eq!(
            Credentials::new(Some("X-Api-Key: a\nb"), None).unwrap_err(),
            CredentialError::Value
        );
        assert_eq!(
            Credentials::new(None, Some("novalue")).unwrap_err(),
            CredentialError::CookieShape
        );
        assert!(Credentials::new(Some("X-Api-Key: abcdef123456"), None).is_ok());
    }
}
