//! Non-destructive security posture checks implementing [`caliper_core::Check`].
//!
//! Every check operates purely on a captured [`caliper_core::ScanSnapshot`] and
//! never issues network requests. The WordPress checks also read a local copy
//! of published vulnerabilities, if one is installed, and [`kev`] reads CISA's
//! catalog of vulnerabilities that are exploited in real attacks.

pub mod api;
pub mod cloud;
pub mod cookies;
pub mod cors;
pub mod emails;
pub mod errors;
pub mod exposure;
pub mod forms;
pub mod headers;
pub mod kev;
pub mod libraries;
pub mod scripts;
pub mod stack;
pub mod subresources;
pub mod tls;
pub mod uploads;
pub mod wordpress;

use caliper_core::{Check, Finding, ScanSnapshot, ScanTarget};

/// Returns the default suite of non-destructive posture checks.
pub fn default_checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(tls::TlsPostureCheck),
        Box::new(headers::CleartextTransportCheck),
        Box::new(headers::HstsCheck),
        Box::new(headers::CspCheck),
        Box::new(headers::CspBypassCheck),
        Box::new(headers::CrossOriginIsolationCheck),
        Box::new(headers::HttpMethodsCheck),
        Box::new(headers::ClickjackingCheck),
        Box::new(headers::ContentTypeOptionsCheck),
        Box::new(headers::ReferrerPolicyCheck),
        Box::new(headers::PermissionsPolicyCheck),
        Box::new(headers::CoopCheck),
        Box::new(headers::SensitiveCacheControlCheck),
        Box::new(headers::RobotsSensitivePathsCheck),
        Box::new(headers::ServerDisclosureCheck),
        Box::new(cookies::CookieFlagsCheck),
        Box::new(cors::CorsCheck),
        Box::new(forms::FormHygieneCheck),
        Box::new(subresources::SubresourceCheck),
        Box::new(subresources::UnregisteredHostCheck),
        Box::new(scripts::SourceMapExposureCheck),
        Box::new(scripts::HardcodedSecretCheck),
        Box::new(scripts::HydrationLeakCheck),
        Box::new(scripts::EmbeddedJwtCheck),
        Box::new(libraries::VulnerableLibraryCheck),
        Box::new(exposure::ExposedFileCheck),
        Box::new(errors::DebugErrorCheck),
        Box::new(uploads::FileUploadCheck),
        Box::new(wordpress::VulnerableSoftwareCheck::default()),
        Box::new(wordpress::OutdatedSoftwareCheck::default()),
        Box::new(wordpress::WithdrawnSoftwareCheck),
        Box::new(wordpress::UserListCheck),
        Box::new(wordpress::XmlRpcCheck),
        Box::new(api::OpenApiExposureCheck),
        Box::new(api::GraphqlIntrospectionCheck),
        Box::new(cloud::FirebaseOpenCheck),
        Box::new(cloud::BucketListingCheck),
        Box::new(cloud::SupabaseServiceRoleCheck),
        Box::new(emails::EmailAddressCheck),
        Box::new(stack::StackVulnerabilityCheck),
        Box::new(stack::EndOfLifeCheck),
    ]
}

/// Runs all default posture checks against `scan` and returns the collected findings.
pub fn run_all(target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
    let mut findings = Vec::new();
    for check in default_checks() {
        findings.extend(check.run(target, scan));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn all_default_check_ids_are_unique() {
        let checks = default_checks();
        let mut ids = HashSet::new();
        for check in &checks {
            assert!(ids.insert(check.id()), "duplicate check id: {}", check.id());
        }
        assert!(checks.len() >= 10);
    }
}
