use std::fmt;

use crate::{
    AttackComplexity, AttackVector, BaseVector, Impact, PrivilegesRequired, Scope, UserInteraction,
};

/// A CVSS score from 0.0 to 10.0.
///
/// Held as a whole number of tenths so scores compare and sort exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Score(u8);

impl Score {
    pub const ZERO: Self = Self(0);

    pub fn value(self) -> f64 {
        f64::from(self.0) / 10.0
    }

    pub const fn severity(self) -> Severity {
        match self.0 {
            0 => Severity::None,
            1..=39 => Severity::Low,
            40..=69 => Severity::Medium,
            70..=89 => Severity::High,
            _ => Severity::Critical,
        }
    }
}

impl fmt::Display for Score {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.0 / 10, self.0 % 10)
    }
}

/// The specification's qualitative rating, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::None => "None",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        })
    }
}

impl BaseVector {
    /// The base score, per section 7.1 of the specification.
    pub fn score(&self) -> Score {
        let changed = self.scope == Scope::Changed;

        let iss = 1.0
            - (1.0 - impact_weight(self.confidentiality))
                * (1.0 - impact_weight(self.integrity))
                * (1.0 - impact_weight(self.availability));
        let impact = if changed {
            7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
        } else {
            6.42 * iss
        };
        if impact <= 0.0 {
            return Score::ZERO;
        }

        let exploitability =
            8.22 * match self.attack_vector {
                AttackVector::Network => 0.85,
                AttackVector::Adjacent => 0.62,
                AttackVector::Local => 0.55,
                AttackVector::Physical => 0.2,
            } * match self.attack_complexity {
                AttackComplexity::Low => 0.77,
                AttackComplexity::High => 0.44,
            } * match (self.privileges_required, self.scope) {
                (PrivilegesRequired::None, _) => 0.85,
                (PrivilegesRequired::Low, Scope::Unchanged) => 0.62,
                (PrivilegesRequired::Low, Scope::Changed) => 0.68,
                (PrivilegesRequired::High, Scope::Unchanged) => 0.27,
                (PrivilegesRequired::High, Scope::Changed) => 0.5,
            } * match self.user_interaction {
                UserInteraction::None => 0.85,
                UserInteraction::Required => 0.62,
            };

        let combined = impact + exploitability;
        round_up(if changed { 1.08 * combined } else { combined }.min(10.0))
    }

    pub fn severity(&self) -> Severity {
        self.score().severity()
    }
}

fn impact_weight(impact: Impact) -> f64 {
    match impact {
        Impact::High => 0.56,
        Impact::Low => 0.22,
        Impact::None => 0.0,
    }
}

/// The specification's `Roundup` (Appendix A): the smallest tenth that is not
/// below `value`, ignoring differences past the fifth decimal place so that
/// floating-point noise cannot push a score up by 0.1.
fn round_up(value: f64) -> Score {
    // `value` is between 0 and 10, so the scaled result is at most 100.
    let hundred_thousandths = (value * 100_000.0).round() as u32;
    Score(hundred_thousandths.div_ceil(10_000) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_up_matches_the_specification() {
        assert_eq!(round_up(4.02), Score(41));
        assert_eq!(round_up(4.0), Score(40));
        // The specification's example of noise that must not round up.
        assert_eq!(round_up(4.000_002), Score(40));
        assert_eq!(round_up(4.000_01), Score(41));
    }

    #[test]
    fn severity_changes_at_the_specified_boundaries() {
        let expected = [
            (0, Severity::None),
            (1, Severity::Low),
            (39, Severity::Low),
            (40, Severity::Medium),
            (69, Severity::Medium),
            (70, Severity::High),
            (89, Severity::High),
            (90, Severity::Critical),
            (100, Severity::Critical),
        ];
        for (tenths, severity) in expected {
            assert_eq!(Score(tenths).severity(), severity, "{tenths} tenths");
        }
    }
}
