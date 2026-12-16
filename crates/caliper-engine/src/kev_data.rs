//! Installs CISA's catalog of Known Exploited Vulnerabilities, which marks
//! findings whose CVEs are used in real attacks. It is public and needs no
//! key. Only what reports show is kept, in
//! [`caliper_auditor::kev::catalog_path`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use caliper_auditor::kev::{FEED, KevCatalog, catalog_path, installed_catalog};
use caliper_core::write_atomically;
use chrono::{DateTime, Utc};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum KevError {
    #[error("CISA answered with HTTP {0}")]
    Status(u16),
    #[error("could not download the catalog: {0}")]
    Download(#[from] reqwest::Error),
    #[error("the catalog isn't in the expected format: {0}")]
    Format(#[from] serde_json::Error),
    #[error(
        "the catalog listed no vulnerabilities; it may be in a format this version doesn't read"
    )]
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
    pub version: Option<String>,
    pub updated: Option<DateTime<Utc>>,
    pub vulnerabilities: usize,
}

fn describe(catalog: &KevCatalog, path: PathBuf) -> Installed {
    Installed {
        path,
        version: catalog.version.clone(),
        updated: catalog.updated,
        vulnerabilities: catalog.entries.len(),
    }
}

/// What is installed now, if anything.
pub fn status() -> Option<Installed> {
    let catalog = installed_catalog()?;
    Some(describe(&catalog, catalog_path()))
}

/// Downloads the catalog from CISA and installs it.
pub async fn download() -> Result<Installed, KevError> {
    let client = reqwest::Client::builder()
        .user_agent(concat!("Caliper/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(120))
        .build()?;
    let response = client.get(FEED).send().await?;
    if !response.status().is_success() {
        return Err(KevError::Status(response.status().as_u16()));
    }
    let bytes = response.bytes().await?;
    install(&serde_json::from_slice(&bytes)?)
}

/// Installs a copy of the catalog that was downloaded some other way.
pub fn import(path: &Path) -> Result<Installed, KevError> {
    let bytes = std::fs::read(path).map_err(|source| KevError::File {
        path: path.to_owned(),
        source,
    })?;
    install(&serde_json::from_slice(&bytes)?)
}

fn install(feed: &serde_json::Value) -> Result<Installed, KevError> {
    let catalog = KevCatalog::from_cisa(feed, Utc::now());
    if catalog.entries.is_empty() {
        return Err(KevError::Empty);
    }
    let path = catalog_path();
    let file_error = |source| KevError::File {
        path: path.clone(),
        source,
    };
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder).map_err(file_error)?;
    }
    let json = serde_json::to_vec(&catalog)?;
    write_atomically(&path, &json).map_err(file_error)?;
    Ok(describe(&catalog, path))
}
