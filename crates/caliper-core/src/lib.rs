//! The data model shared by every Caliper crate.
//!
//! A scan of a website, domain or network fills a snapshot, checks turn it
//! into [`Finding`]s, and an [`AssessmentProject`] keeps the results together
//! with the auditor's edits. [`advice`] explains findings in plain language,
//! and [`chains`] groups findings that make an attack together.

pub mod advice;
pub mod browser;
pub mod chains;
mod domain;
mod finding;
mod location;
mod monthly;
mod network;
mod project;
mod scan;
mod target;

pub use caliper_cvss as cvss;
pub use chains::AttackChain;
pub use domain::{
    DnsAnswer, DnsLookup, Domain, DomainName, InvalidDomain, ReconSnapshot, WebAnswer,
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
pub use target::{Authorization, CrawlLimits, ScanTarget, TargetError};
