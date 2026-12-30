//! The switch every protection takes (`mode = "off" | "detect" | "block"`):
//! the WAF and each part of API protection, globally and per site.

use serde::{Deserialize, Serialize};

/// Ordered by what it enforces: `off` < `detect` < `block` (a floor holds
/// a scope at or above its mode).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Not evaluated.
    Off,
    /// Evaluated and recorded (audit log, metrics, reputation), never
    /// refused.
    #[default]
    Detect,
    /// Refused.
    Block,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Detect => "detect",
            Mode::Block => "block",
        }
    }

    pub fn is_on(self) -> bool {
        self != Mode::Off
    }

    pub fn blocks(self) -> bool {
        self == Mode::Block
    }
}
