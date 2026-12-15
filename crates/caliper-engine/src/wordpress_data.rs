//! Installs the data that the WordPress checks match versions against.
//!
//! It comes from Wordfence Intelligence, whose feed needs a free API key from
//! <https://www.wordfence.com/products/wordfence-intelligence/>. The feed is
//! large, so only what the checks use is kept, in
//! [`caliper_auditor::wordpress::database_path`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use caliper_auditor::wordpress::{VulnDatabase, database_path, installed_database};
use caliper_core::write_atomically;
use chrono::{DateTime, Utc};
use thiserror::Error;

/// The full feed, with scores and references.
pub const FEED: &str = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production";

/// Where people get a key.
pub const KEY_PAGE: &str = "https://www.wordfence.com/products/wordfence-intelligence/";

#[derive(Debug, Error)]
pub enum DataError {
    #[error("enter a Wordfence Intelligence API key; get one free at {KEY_PAGE}")]
    NoKey,
    #[error("Wordfence refused the API key (HTTP {0}); check it at {KEY_PAGE}")]
    Refused(u16),
    #[error("Wordfence answered with HTTP {0}")]
    Status(u16),
    #[error("could not download the data: {0}")]
    Download(#[from] reqwest::Error),
    #[error("the data isn't in the expected format: {0}")]
    Format(#[from] serde_json::Error),
    #[error("the data held no vulnerabilities; it may be in a format this version doesn't read")]
    Empty,
    #[error("could not read or save {path}: {source}")]
    File {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// What is installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub path: PathBuf,
    pub updated: Option<DateTime<Utc>>,
    pub software: usize,
    pub advisories: usize,
}

/// What is installed now, if anything.
pub fn status() -> Option<Installed> {
    let database = installed_database()?;
    Some(Installed {
        path: database_path(),
        updated: database.updated,
        software: database.software.len(),
        advisories: database.advisory_count(),
    })
}

/// Downloads the feed with `key` and installs it.
pub async fn download(key: &str) -> Result<Installed, DataError> {
    let key = key.trim();
    if key.is_empty() {
        return Err(DataError::NoKey);
    }
    let client = reqwest::Client::builder()
        .user_agent(concat!("Caliper/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(600))
        .build()?;
    let response = client.get(FEED).bearer_auth(key).send().await?;
    let status = response.status().as_u16();
    if matches!(status, 401 | 403) {
        return Err(DataError::Refused(status));
    }
    if !response.status().is_success() {
        return Err(DataError::Status(status));
    }
    let bytes = response.bytes().await?;
    install(&serde_json::from_slice(&bytes)?)
}

/// Installs a feed that was downloaded some other way.
pub fn import(path: &Path) -> Result<Installed, DataError> {
    let bytes = std::fs::read(path).map_err(|source| DataError::File {
        path: path.to_owned(),
        source,
    })?;
    install(&serde_json::from_slice(&bytes)?)
}

fn install(feed: &serde_json::Value) -> Result<Installed, DataError> {
    let database = VulnDatabase::from_wordfence(feed, Utc::now());
    if database.advisory_count() == 0 {
        return Err(DataError::Empty);
    }
    let path = database_path();
    let file_error = |source| DataError::File {
        path: path.clone(),
        source,
    };
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder).map_err(file_error)?;
    }
    let json = serde_json::to_vec(&database)?;
    write_atomically(&path, &json).map_err(file_error)?;
    Ok(Installed {
        path,
        updated: database.updated,
        software: database.software.len(),
        advisories: database.advisory_count(),
    })
}
