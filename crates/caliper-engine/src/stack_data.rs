//! Installs the data that the server software checks read beside their
//! built-in tables: when each release series stopped getting security fixes,
//! from endoflife.date, and the published vulnerabilities of server software
//! and frameworks, from OSV. Both are public and need no key. Only product
//! and package names are sent.

use std::path::{Path, PathBuf};
use std::time::Duration;

use caliper_auditor::stack::{
    EOL_API, EOL_PRODUCTS, EolData, OSV_PACKAGES, StackCatalog, eol_path, installed_eol,
    installed_stack, stack_path,
};
use caliper_core::write_atomically;
use chrono::Utc;
use serde::Serialize;
use thiserror::Error;

/// OSV's query address.
const OSV_QUERY: &str = "https://api.osv.dev/v1/query";

#[derive(Debug, Error)]
pub enum StackDataError {
    #[error("could not download: {0}")]
    Download(#[from] reqwest::Error),
    #[error("the answer isn't in the expected format: {0}")]
    Format(#[from] serde_json::Error),
    #[error("no product could be read; the service may have changed its format")]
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
    /// Products or packages read.
    pub products: usize,
    /// Release series, or advisories.
    pub entries: usize,
    /// Products or packages that couldn't be read, by name.
    pub missing: Vec<String>,
}

/// What is installed now: the release dates, then the vulnerabilities.
pub fn status() -> (Option<Installed>, Option<Installed>) {
    let eol = installed_eol().map(|data| Installed {
        path: eol_path(),
        products: data.products.len(),
        entries: data.products.values().map(Vec::len).sum(),
        missing: Vec::new(),
    });
    let stack = installed_stack().map(|catalog| Installed {
        path: stack_path(),
        products: count_slugs(&catalog),
        entries: catalog.advisories.len(),
        missing: Vec::new(),
    });
    (eol, stack)
}

fn count_slugs(catalog: &StackCatalog) -> usize {
    let mut slugs: Vec<&str> = catalog.advisories.iter().map(|a| a.slug.as_str()).collect();
    slugs.sort_unstable();
    slugs.dedup();
    slugs.len()
}

fn client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .user_agent(concat!("Caliper/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(60))
        .build()
}

/// Downloads every product's release series from endoflife.date. A product
/// that can't be read is listed in [`Installed::missing`]; the rest install.
pub async fn download_eol() -> Result<Installed, StackDataError> {
    let client = client()?;
    let mut data = EolData {
        updated: Some(Utc::now()),
        ..EolData::default()
    };
    let mut missing = Vec::new();
    for (slug, product) in EOL_PRODUCTS {
        let answer = async {
            let response = client
                .get(format!("{EOL_API}/{product}.json"))
                .send()
                .await?
                .error_for_status()?;
            response.bytes().await
        };
        let read = match answer.await {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(|answer| data.add_endoflife(slug, &answer))
                .unwrap_or(0),
            Err(_) => 0,
        };
        if read == 0 {
            missing.push((*product).to_owned());
        }
    }
    install_eol(data, missing)
}

/// Downloads the advisories of every package from OSV.
pub async fn download_stack() -> Result<Installed, StackDataError> {
    let client = client()?;
    let mut catalog = StackCatalog {
        updated: Some(Utc::now()),
        ..StackCatalog::default()
    };
    let mut missing = Vec::new();
    for (slug, ecosystem, package) in OSV_PACKAGES {
        let query = serde_json::json!({ "package": { "name": package, "ecosystem": ecosystem } });
        let answer = async {
            let response = client
                .post(OSV_QUERY)
                .header("content-type", "application/json")
                .body(query.to_string())
                .send()
                .await?
                .error_for_status()?;
            response.bytes().await
        };
        match answer.await {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(answer) => {
                    catalog.add_osv(slug, ecosystem, package, &answer);
                }
                Err(_) => missing.push((*package).to_owned()),
            },
            Err(_) => missing.push((*package).to_owned()),
        }
    }
    install_stack(catalog, missing)
}

/// Installs release dates saved by another Caliper, such as on a machine
/// without internet access.
pub fn import_eol(path: &Path) -> Result<Installed, StackDataError> {
    install_eol(serde_json::from_slice(&read(path)?)?, Vec::new())
}

/// Installs a vulnerability catalog saved by another Caliper.
pub fn import_stack(path: &Path) -> Result<Installed, StackDataError> {
    install_stack(serde_json::from_slice(&read(path)?)?, Vec::new())
}

fn read(path: &Path) -> Result<Vec<u8>, StackDataError> {
    std::fs::read(path).map_err(|source| StackDataError::File {
        path: path.to_owned(),
        source,
    })
}

fn install_eol(data: EolData, missing: Vec<String>) -> Result<Installed, StackDataError> {
    if data.products.is_empty() {
        return Err(StackDataError::Empty);
    }
    let path = eol_path();
    save(&path, &data)?;
    Ok(Installed {
        path,
        products: data.products.len(),
        entries: data.products.values().map(Vec::len).sum(),
        missing,
    })
}

fn install_stack(catalog: StackCatalog, missing: Vec<String>) -> Result<Installed, StackDataError> {
    if catalog.advisories.is_empty() {
        return Err(StackDataError::Empty);
    }
    let path = stack_path();
    save(&path, &catalog)?;
    Ok(Installed {
        path,
        products: count_slugs(&catalog),
        entries: catalog.advisories.len(),
        missing,
    })
}

fn save(path: &Path, value: &impl Serialize) -> Result<(), StackDataError> {
    let file_error = |source| StackDataError::File {
        path: path.to_owned(),
        source,
    };
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder).map_err(file_error)?;
    }
    write_atomically(path, &serde_json::to_vec(value)?).map_err(file_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_data_is_never_installed_over_good_data() {
        assert!(matches!(
            install_eol(EolData::default(), Vec::new()),
            Err(StackDataError::Empty)
        ));
        assert!(matches!(
            install_stack(StackCatalog::default(), Vec::new()),
            Err(StackDataError::Empty)
        ));
        let missing = Path::new("definitely-not-here/eol-data.json");
        assert!(matches!(
            import_eol(missing),
            Err(StackDataError::File { .. })
        ));
    }
}
