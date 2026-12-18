//! The data model shared by every Caliper crate.
//!
//! A scan of a website, domain or network fills a snapshot, checks turn it
//! into [`Finding`]s, and an [`AssessmentProject`] keeps the results together
//! with the auditor's edits. [`advice`] explains findings in plain language,
//! and [`chains`] groups findings that make an attack together.

pub mod advice;
pub mod browser;
pub mod chains;
pub mod compliance;
mod domain;
mod finding;
mod location;
mod monthly;
mod network;
mod project;
mod scan;
pub mod score;
mod target;

pub use caliper_cvss as cvss;
pub use chains::AttackChain;
pub use domain::{
    CertificateSummary, DnsAnswer, DnsLookup, Domain, DomainName, InvalidDomain, ReconSnapshot,
    WebAnswer,
};
pub use finding::{Evidence, Finding, Presence, Source, Status, mask_secret};
pub use location::{InvalidLocation, Location, RecordKind};
pub use monthly::{InvalidMonth, Month, MonthlyNotes};
pub use network::{
    Certificate, Device, InvalidRange, MAX_ADDRESSES, Network, NetworkRange, NetworkSnapshot,
    Service,
};
pub use project::{
    AssessmentProject, Asset, AssetScan, Change, ProjectError, ReportSettings, SCHEMA_VERSION,
    Website, write_atomically,
};
pub use scan::{
    Check, CrawledPage, Discovered, Form, FormInput, Header, ResourceKind, ScanSnapshot, Software,
    SoftwareKind, Subresource, TlsInfo,
};
pub use score::{Grade, Pillar, Posture};

/// The exact finding kinds (no `*` patterns) that attack chains, scores and
/// compliance controls name, so the crates that report findings can test
/// that each one is a kind they really give.
#[doc(hidden)]
pub fn named_kinds() -> Vec<&'static str> {
    let mut kinds: Vec<&'static str> = chains::named_kinds()
        .chain(compliance::named_kinds())
        .chain(score::SECRETS.iter().copied())
        .filter(|kind| !kind.ends_with('*'))
        .collect();
    kinds.sort_unstable();
    kinds.dedup();
    kinds
}
pub use target::{Authorization, CrawlLimits, ScanTarget, TargetError};
