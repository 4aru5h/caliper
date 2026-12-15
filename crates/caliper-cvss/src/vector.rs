use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

const PREFIX: &str = "CVSS:3.1/";

/// Defines a metric enum along with its one-letter vector codes.
macro_rules! metric {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $code:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $($variant),+ }

        impl $name {
            /// Every value, in specification order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The code used in a vector string.
            pub const fn code(self) -> &'static str {
                match self { $(Self::$variant => $code),+ }
            }

            fn from_code(code: &str) -> Option<Self> {
                match code { $($code => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

metric!(
    /// AV: how close the attacker must be.
    AttackVector { Network = "N", Adjacent = "A", Local = "L", Physical = "P" }
);
metric!(
    /// AC: whether success depends on conditions outside the attacker's control.
    AttackComplexity { Low = "L", High = "H" }
);
metric!(
    /// PR: the privileges needed before the attack.
    PrivilegesRequired { None = "N", Low = "L", High = "H" }
);
metric!(
    /// UI: whether someone other than the attacker must take part.
    UserInteraction { None = "N", Required = "R" }
);
metric!(
    /// S: whether the impact reaches beyond the vulnerable component.
    Scope { Unchanged = "U", Changed = "C" }
);
metric!(
    /// The level of a confidentiality, integrity or availability impact.
    Impact { High = "H", Low = "L", None = "N" }
);

/// A complete set of CVSS v3.1 base metrics.
///
/// Parses from, displays as and serializes to a vector string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BaseVector {
    pub attack_vector: AttackVector,
    pub attack_complexity: AttackComplexity,
    pub privileges_required: PrivilegesRequired,
    pub user_interaction: UserInteraction,
    pub scope: Scope,
    pub confidentiality: Impact,
    pub integrity: Impact,
    pub availability: Impact,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseError {
    #[error("vector must start with \"CVSS:3.1/\"")]
    Prefix,
    #[error("\"{0}\" is not a metric:value pair")]
    Malformed(String),
    #[error("unknown metric \"{0}\"")]
    UnknownMetric(String),
    #[error("\"{0}\" is a temporal or environmental metric; only base metrics are supported")]
    NotBaseMetric(String),
    #[error("\"{value}\" is not a valid value for {metric}")]
    InvalidValue { metric: &'static str, value: String },
    #[error("metric {0} appears more than once")]
    Duplicate(&'static str),
    #[error("metric {0} is missing")]
    Missing(&'static str),
}

/// Stores a metric the first time it is seen.
fn set<T>(
    slot: &mut Option<T>,
    metric: &'static str,
    parsed: Option<T>,
    value: &str,
) -> Result<(), ParseError> {
    let parsed = parsed.ok_or_else(|| ParseError::InvalidValue {
        metric,
        value: value.to_owned(),
    })?;
    if slot.replace(parsed).is_some() {
        return Err(ParseError::Duplicate(metric));
    }
    Ok(())
}

impl FromStr for BaseVector {
    type Err = ParseError;

    /// Accepts metrics in any order, as the specification requires.
    fn from_str(input: &str) -> Result<Self, ParseError> {
        let metrics = input.strip_prefix(PREFIX).ok_or(ParseError::Prefix)?;
        let (mut av, mut ac, mut pr, mut ui) = (None, None, None, None);
        let (mut s, mut c, mut i, mut a) = (None, None, None, None);

        for part in metrics.split('/') {
            let (metric, value) = part
                .split_once(':')
                .ok_or_else(|| ParseError::Malformed(part.to_owned()))?;
            match metric {
                "AV" => set(&mut av, "AV", AttackVector::from_code(value), value)?,
                "AC" => set(&mut ac, "AC", AttackComplexity::from_code(value), value)?,
                "PR" => set(&mut pr, "PR", PrivilegesRequired::from_code(value), value)?,
                "UI" => set(&mut ui, "UI", UserInteraction::from_code(value), value)?,
                "S" => set(&mut s, "S", Scope::from_code(value), value)?,
                "C" => set(&mut c, "C", Impact::from_code(value), value)?,
                "I" => set(&mut i, "I", Impact::from_code(value), value)?,
                "A" => set(&mut a, "A", Impact::from_code(value), value)?,
                // Ignoring these would silently report a different score.
                "E" | "RL" | "RC" | "CR" | "IR" | "AR" | "MAV" | "MAC" | "MPR" | "MUI" | "MS"
                | "MC" | "MI" | "MA" => return Err(ParseError::NotBaseMetric(metric.to_owned())),
                _ => return Err(ParseError::UnknownMetric(metric.to_owned())),
            }
        }

        Ok(Self {
            attack_vector: av.ok_or(ParseError::Missing("AV"))?,
            attack_complexity: ac.ok_or(ParseError::Missing("AC"))?,
            privileges_required: pr.ok_or(ParseError::Missing("PR"))?,
            user_interaction: ui.ok_or(ParseError::Missing("UI"))?,
            scope: s.ok_or(ParseError::Missing("S"))?,
            confidentiality: c.ok_or(ParseError::Missing("C"))?,
            integrity: i.ok_or(ParseError::Missing("I"))?,
            availability: a.ok_or(ParseError::Missing("A"))?,
        })
    }
}

impl fmt::Display for BaseVector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{PREFIX}AV:{}/AC:{}/PR:{}/UI:{}/S:{}/C:{}/I:{}/A:{}",
            self.attack_vector.code(),
            self.attack_complexity.code(),
            self.privileges_required.code(),
            self.user_interaction.code(),
            self.scope.code(),
            self.confidentiality.code(),
            self.integrity.code(),
            self.availability.code(),
        )
    }
}

impl Serialize for BaseVector {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for BaseVector {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}
