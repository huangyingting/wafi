//! The interface every inspector implements: CRS rules, semantic analysers,
//! an ML scorer, schema validation, the LLM guard, response checks
//! (docs/performance-architecture.md §4).

use std::ops::Range;

use crate::decode::Decoding;
use crate::ir::{Ir, Source};
use crate::stream::Chunk;

/// How sure a finding is that the request is an attack (docs/waf-semantic-
/// engine.md step 4; issue #114).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Suspicious tokens.
    Low,
    /// A valid fragment of an attack.
    Medium,
    /// A complete, dangerous construct.
    High,
}

/// Which parts of the IR a stage reads, so unread parts are never built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reads {
    /// Query, body and cookie values (and their names).
    pub values: bool,
    /// Header fields.
    pub headers: bool,
    /// Decoded variants of values.
    pub decoded: bool,
    /// The raw body.
    pub body: bool,
}

/// Which stage's decision wins when several would decide: lower runs, and
/// answers, first. Cost orders stages only within one precedence, so the
/// order operators see (which status, audit event and log outcome a request
/// gets when two stages would refuse it) never depends on costs
/// (docs/performance-architecture.md §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Precedence(pub u8);

/// What a stage expects to spend on a request, in the units the compute
/// scheduler places work by (docs/performance-architecture.md §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Cost(pub u64);

/// Where a finding's evidence is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// The value's source and name, when the finding is about one value.
    pub source: Option<Source>,
    pub name: Option<String>,
    /// The bytes of the value (or variant) that matched.
    pub span: Option<Range<usize>>,
    /// The decodings of the variant that matched (empty: the value itself).
    pub path: Vec<Decoding>,
    /// A short excerpt for logs.
    pub excerpt: String,
}

impl Evidence {
    /// Evidence about the value `name` from `source`.
    pub fn value(source: Source, name: &str) -> Self {
        Evidence {
            source: Some(source),
            name: Some(name.to_string()),
            span: None,
            path: Vec::new(),
            excerpt: String::new(),
        }
    }
}

/// One thing a stage found.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    /// What was found (`sqli`, `xss`, `crs:942100`, `schema`, ...).
    pub kind: String,
    pub tier: Tier,
    pub evidence: Evidence,
    /// 0.0..=1.0.
    pub confidence: f32,
}

/// What a stage returns.
pub type Findings = Vec<Finding>;

/// What a stage may read besides the IR while it runs.
#[derive(Debug, Default)]
pub struct StageCtx {
    /// The highest tier found so far by earlier stages.
    pub tier_so_far: Option<Tier>,
    /// The score so far.
    pub score_so_far: f32,
}

/// An inspector.
pub trait Stage: Send + Sync {
    /// A stable id (`crs`, `semantic.sql`, `guard`, ...).
    fn id(&self) -> &str;

    /// The stage's version: part of every cached result's key, so a changed
    /// stage never reuses old results.
    fn version(&self) -> u32;

    /// Which IR parts it reads.
    fn reads(&self) -> Reads;

    /// What it expects to spend on `ir` (only the request's sizes should be
    /// needed: building IR parts to estimate is not free).
    fn cost(&self, ir: &Ir<'_>) -> Cost;

    /// Its precedence ([`Precedence`]); stages of one precedence run
    /// cheapest first.
    fn precedence(&self) -> Precedence {
        Precedence::default()
    }

    /// The highest tier it can report: once the verdict holds a finding of
    /// this tier or higher, running it cannot change the decision.
    fn max_tier(&self) -> Tier {
        Tier::High
    }

    /// Whether it inspects bodies chunk by chunk ([`Stage::inspect_chunk`]).
    fn streaming(&self) -> bool {
        false
    }

    /// Inspect the whole request.
    fn inspect(&self, ir: &Ir<'_>, ctx: &StageCtx) -> Findings;

    /// Whether it judges each value on its own ([`Stage::inspect_value`]),
    /// so its results can be cached by value (`sched::ResultCache`) and the
    /// cascade calls `inspect_value` instead of `inspect`.
    fn per_value(&self) -> bool {
        false
    }

    /// Inspect one value (per-value stages). The findings' evidence may
    /// leave source and name empty: the cascade fills them in, as a cached
    /// result serves values of other names.
    fn inspect_value(&self, _value: crate::ir::Value<'_>, _ir: &Ir<'_>) -> Findings {
        Vec::new()
    }

    /// Inspect one chunk of a streamed body. `state` is this stage's state
    /// for the stream, created by [`Stage::stream_state`]; it must stay
    /// within the bound that function promises.
    fn inspect_chunk(
        &self,
        _chunk: &Chunk,
        _state: &mut (dyn std::any::Any + Send),
        _ctx: &StageCtx,
    ) -> Findings {
        Vec::new()
    }

    /// A new per-stream state for [`Stage::inspect_chunk`], and the most
    /// bytes it may hold.
    fn stream_state(&self) -> (Box<dyn std::any::Any + Send>, usize) {
        (Box::new(()), 0)
    }
}
