//! WaFi's compute scheduler (docs/performance/architecture.md §3; #138).
//!
//! The gateway serves every core from one single-threaded runtime, so CPU
//! work done there holds up every connection of that core. Modules that
//! spend CPU per request (the WAF on large bodies, the prompt-injection
//! classifier, decompression, and the coming inspection stages) hand it
//! to one place instead of each bringing a pool of its own:
//!
//! * [`pool`]: one compute pool. Priority classes, a fair share per key
//!   within a class, deadlines, bounded admission ([`Rejected`]), and
//!   metrics per module and class. A module states the cost of its work
//!   and the pool decides where it runs ([`Module::place`]): small work
//!   inline on the calling core, large work on the pool.
//! * [`arena`]: per-request memory for analysis data, freed at once and
//!   bounded by a budget (`wafi_common::arena`, where the WAF engine uses
//!   it without the pool).
//! * [`cache`]: a result cache shared by stages, keyed by stage, version,
//!   configuration snapshot and the value's bytes.
//! * [`lane`]: threads of the pool reserved for one module, gathering
//!   waiting work into batches (the prompt-injection classifier), and the
//!   gathering rules any module can use ([`GatherQueue`]).

#![forbid(unsafe_code)]

pub use wafi_common::arena;
pub mod cache;
pub mod lane;
pub mod pool;

pub use arena::{
    Arena, ArenaPool, Budget, Moved, OverBudget, PooledArena, PooledText, Span, TextArena,
    TypedArena,
};
pub use cache::{ResultCache, StageKey};
pub use lane::{
    GatherItem, GatherLimits, GatherQueue, Lane, LaneConfig, LaneWork, Refusal, round_robin_gather,
};
pub use pool::{Class, ComputePool, Job, Module, ModuleConfig, Place, PoolConfig, Rejected};
