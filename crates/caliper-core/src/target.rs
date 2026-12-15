use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// A record of who confirmed that the target may be scanned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorization {
    pub confirmed_by: String,
    pub confirmed_at: DateTime<Utc>,
    /// Where the permission is written down, such as a contract or email.
    pub reference: Option<String>,
}

impl Authorization {
    /// Records that `confirmed_by` authorizes a scan now.
    pub fn now(confirmed_by: &str, reference: Option<String>) -> Result<Self, TargetError> {
        let confirmed_by = confirmed_by.trim().to_owned();
        if confirmed_by.is_empty() {
            return Err(TargetError::MissingAuthorization);
        }
        Ok(Self {
            confirmed_by,
            confirmed_at: Utc::now(),
            reference: reference
                .map(|text| text.trim().to_owned())
                .filter(|text| !text.is_empty()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlLimits {
    pub max_pages: u32,
    /// The pause between requests, in milliseconds.
    pub delay_ms: u64,
}

impl Default for CrawlLimits {
    fn default() -> Self {
        Self {
            max_pages: 200,
            delay_ms: 250,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TargetError {
    #[error("{0} is not an http or https URL")]
    UnsupportedScheme(Url),
    #[error("target URLs must not contain a username or password")]
    EmbeddedCredentials,
    #[error("a scan needs the name of the person who confirmed authorization")]
    MissingAuthorization,
}

/// What may be scanned, and on whose authority.
///
/// The fields that define scope are private, and loading from JSON runs the
/// same validation as [`ScanTarget::new`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawTarget")]
pub struct ScanTarget {
    base_url: Url,
    /// Origins in scope besides that of `base_url`.
    extra_origins: Vec<Url>,
    authorization: Authorization,
    pub limits: CrawlLimits,
}

#[derive(Deserialize)]
struct RawTarget {
    base_url: Url,
    extra_origins: Vec<Url>,
    authorization: Authorization,
    limits: CrawlLimits,
}

impl TryFrom<RawTarget> for ScanTarget {
    type Error = TargetError;

    fn try_from(raw: RawTarget) -> Result<Self, TargetError> {
        let mut target = Self::new(raw.base_url, raw.authorization)?;
        for origin in raw.extra_origins {
            target.allow_origin(origin)?;
        }
        target.limits = raw.limits;
        Ok(target)
    }
}

impl ScanTarget {
    pub fn new(base_url: Url, authorization: Authorization) -> Result<Self, TargetError> {
        validate(&base_url)?;
        if authorization.confirmed_by.trim().is_empty() {
            return Err(TargetError::MissingAuthorization);
        }
        Ok(Self {
            base_url,
            extra_origins: Vec::new(),
            authorization,
            limits: CrawlLimits::default(),
        })
    }

    /// The same scope, authorized anew for another scan.
    pub fn reauthorized(&self, authorization: Authorization) -> Self {
        Self {
            authorization,
            ..self.clone()
        }
    }

    /// Adds another origin to the scope. Only the scheme, host and port of
    /// `url` matter.
    pub fn allow_origin(&mut self, url: Url) -> Result<(), TargetError> {
        validate(&url)?;
        if !self.in_scope(&url) {
            self.extra_origins.push(url);
        }
        Ok(())
    }

    /// Whether `url` may be requested.
    ///
    /// The scheme, host and port must all match an allowed origin, so
    /// subdomains and `http`/`https` variants are out of scope until added.
    /// Check every redirect hop with this, not only the first URL.
    pub fn in_scope(&self, url: &Url) -> bool {
        let origin = url.origin();
        origin.is_tuple()
            && std::iter::once(&self.base_url)
                .chain(&self.extra_origins)
                .any(|allowed| allowed.origin() == origin)
    }

    /// The scheme, host and port of `base_url`, which identify the website
    /// within a project.
    pub fn origin(&self) -> String {
        self.base_url.origin().ascii_serialization()
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    pub fn extra_origins(&self) -> &[Url] {
        &self.extra_origins
    }

    pub fn authorization(&self) -> &Authorization {
        &self.authorization
    }
}

fn validate(url: &Url) -> Result<(), TargetError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(TargetError::UnsupportedScheme(url.clone()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(TargetError::EmbeddedCredentials);
    }
    Ok(())
}
