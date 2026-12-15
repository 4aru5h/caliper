//! CVSS v3.1 base metrics: vector parsing and score calculation.
//!
//! Follows the FIRST.org specification:
//! <https://www.first.org/cvss/v3.1/specification-document>
//!
//! ```
//! use caliper_cvss::{BaseVector, Severity};
//!
//! let vector: BaseVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N".parse()?;
//! assert_eq!(vector.score().to_string(), "6.1");
//! assert_eq!(vector.severity(), Severity::Medium);
//! # Ok::<(), caliper_cvss::ParseError>(())
//! ```

mod score;
mod vector;

pub use score::{Score, Severity};
pub use vector::{
    AttackComplexity, AttackVector, BaseVector, Impact, ParseError, PrivilegesRequired, Scope,
    UserInteraction,
};
