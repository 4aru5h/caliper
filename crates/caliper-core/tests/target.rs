use caliper_core::{Authorization, ScanTarget, TargetError, mask_secret};
use chrono::Utc;

fn authorized_by(name: &str) -> Authorization {
    Authorization {
        confirmed_by: name.into(),
        confirmed_at: Utc::now(),
        reference: None,
    }
}

fn target(url: &str) -> Result<ScanTarget, TargetError> {
    ScanTarget::new(url.parse().unwrap(), authorized_by("Test Auditor"))
}

#[test]
fn scope_is_locked_to_the_exact_origin() {
    let target = target("https://example.com/app").unwrap();
    let in_scope = |url: &str| target.in_scope(&url.parse().unwrap());

    assert!(in_scope("https://example.com/elsewhere?q=1#top"));
    assert!(in_scope("https://EXAMPLE.com:443/"));

    assert!(!in_scope("http://example.com/"));
    assert!(!in_scope("https://example.com:8443/"));
    assert!(!in_scope("https://sub.example.com/"));
    assert!(!in_scope("https://example.com.evil.test/"));
    assert!(!in_scope("https://example.com@evil.test/"));
    assert!(!in_scope("data:text/html,hello"));
    assert!(!in_scope("file:///etc/passwd"));
}

#[test]
fn extra_origins_widen_the_scope() {
    let mut target = target("https://example.com/").unwrap();
    let api = "https://api.example.com/v1";
    target.allow_origin(api.parse().unwrap()).unwrap();
    target.allow_origin(api.parse().unwrap()).unwrap();

    assert!(target.in_scope(&"https://api.example.com/v2".parse().unwrap()));
    assert_eq!(target.extra_origins().len(), 1);
}

#[test]
fn unsafe_targets_are_rejected() {
    assert!(matches!(
        target("ftp://example.com/"),
        Err(TargetError::UnsupportedScheme(_))
    ));
    assert_eq!(
        target("https://user:pass@example.com/"),
        Err(TargetError::EmbeddedCredentials)
    );
    assert_eq!(
        ScanTarget::new("https://example.com".parse().unwrap(), authorized_by("  ")),
        Err(TargetError::MissingAuthorization)
    );
}

#[test]
fn loading_a_target_repeats_the_validation() {
    let json = serde_json::to_string(&target("https://example.com/").unwrap()).unwrap();
    assert!(serde_json::from_str::<ScanTarget>(&json).is_ok());

    let unauthorized = json.replace("Test Auditor", "");
    assert!(serde_json::from_str::<ScanTarget>(&unauthorized).is_err());
}

#[test]
fn masked_secrets_are_unusable() {
    assert_eq!(mask_secret("AKIAIOSFODNN7EXAMPLE"), "AKIA...[redacted]");
    assert_eq!(mask_secret("hunter2"), "[redacted]");
    assert_eq!(mask_secret("éééééééééééééééé"), "éééé...[redacted]");
}
