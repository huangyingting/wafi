//! Semantic detection: does a value, placed where an application might put
//! it, form a working attack in that language? (docs/waf-semantic-engine.md)
//!
//! Pure and I/O-free: byte slices in, at most one [`Finding`] out. Every
//! analyser is linear in its input and uses no recursion.
#![forbid(unsafe_code)]

pub mod sql;

/// How sure and how dangerous a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// Suspicious tokens only.
    Low,
    /// A valid injection fragment.
    Medium,
    /// A complete, dangerous construct.
    High,
}

/// What an analyser found in one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub tier: Tier,
    /// Stable name of the construct, such as `sql.union_select`.
    pub construct: &'static str,
    /// Where the value was assumed to be spliced, such as `single_quoted`.
    pub context: &'static str,
    /// The bytes of the input that hold the injected part.
    pub span: std::ops::Range<usize>,
}
