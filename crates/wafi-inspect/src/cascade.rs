//! The orchestrator: runs stages in a cascade and combines their findings
//! into one verdict (docs/performance/architecture.md §4).
//!
//! - Stages run by [`Precedence`](crate::stage::Precedence), then cheapest
//!   first (their declared [`Cost`] on this request) within one precedence.
//! - A stage runs only while it can still change the outcome: once the
//!   verdict is decided (blocked), or already holds a finding at or above
//!   the stage's [`Stage::max_tier`], the rest is skipped.
//! - A disabled stage, or one not configured at all, costs nothing.
//! - Per-value stages ([`Stage::inspect_value`]) consult the shared
//!   [`ResultCache`] value by value.

use std::sync::Arc;

use crate::ir::Ir;
use crate::sched::{InlinePlacer, NoCache, Placement, Placer, ResultCache};
use crate::stage::{Cost, Findings, Stage, StageCtx, Tier};

/// How findings become a decision.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VerdictPolicy {
    /// Points per finding of each tier (times its confidence).
    pub low: f32,
    pub medium: f32,
    pub high: f32,
    /// Block at this score or above.
    pub block_score: f32,
    /// Block on any finding at this tier or above, whatever the score
    /// (`None`: by score only). "Block high only" is `Some(Tier::High)`
    /// with an unreachable `block_score`.
    pub block_tier: Option<Tier>,
}

impl Default for VerdictPolicy {
    fn default() -> Self {
        VerdictPolicy {
            low: 1.0,
            medium: 3.0,
            high: 5.0,
            block_score: 5.0,
            block_tier: Some(Tier::High),
        }
    }
}

/// The decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Allow,
    Block,
}

/// What the cascade decided, and how.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub outcome: Outcome,
    pub score: f32,
    pub highest: Option<Tier>,
    pub findings: Findings,
    /// Stage ids that ran, in order.
    pub ran: Vec<String>,
    /// Stage ids skipped because they could no longer change the outcome.
    pub skipped: Vec<String>,
    /// Per-value results taken from the cache.
    pub cache_hits: usize,
}

impl Verdict {
    fn ctx(&self) -> StageCtx {
        StageCtx {
            tier_so_far: self.highest,
            score_so_far: self.score,
        }
    }
}

/// A configured stage.
pub struct Entry {
    pub stage: Arc<dyn Stage>,
    pub enabled: bool,
}

/// The stages of a configuration snapshot, and how they decide.
pub struct Cascade {
    entries: Vec<Entry>,
    policy: VerdictPolicy,
    placer: Arc<dyn Placer>,
    cache: Arc<dyn ResultCache>,
}

impl Cascade {
    pub fn new(policy: VerdictPolicy) -> Self {
        Cascade {
            entries: Vec::new(),
            policy,
            placer: Arc::new(InlinePlacer),
            cache: Arc::new(NoCache),
        }
    }

    /// Add a stage, enabled or not.
    pub fn stage(mut self, stage: Arc<dyn Stage>, enabled: bool) -> Self {
        self.entries.push(Entry { stage, enabled });
        self
    }

    /// The compute scheduler's placer (default: everything inline).
    pub fn placer(mut self, placer: Arc<dyn Placer>) -> Self {
        self.placer = placer;
        self
    }

    /// The shared per-value result cache (default: none).
    pub fn cache(mut self, cache: Arc<dyn ResultCache>) -> Self {
        self.cache = cache;
        self
    }

    pub fn policy(&self) -> &VerdictPolicy {
        &self.policy
    }

    /// The enabled stages' total cost on `ir`.
    pub fn cost(&self, ir: &Ir<'_>) -> Cost {
        Cost(
            self.entries
                .iter()
                .filter(|e| e.enabled)
                .map(|e| e.stage.cost(ir).0)
                .sum(),
        )
    }

    /// Where the whole cascade should run for `ir`: inline or on the pool.
    pub fn placement(&self, ir: &Ir<'_>) -> Placement {
        self.placer.place("inspect", self.cost(ir))
    }

    /// Run the cascade on `ir`.
    pub fn run(&self, ir: &Ir<'_>) -> Verdict {
        let mut order: Vec<(crate::stage::Precedence, Cost, usize)> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.enabled)
            .map(|(i, e)| (e.stage.precedence(), e.stage.cost(ir), i))
            .collect();
        order.sort();
        let mut verdict = Verdict::empty();
        for (_, _, i) in order {
            let stage = &self.entries[i].stage;
            let max_weight = match stage.max_tier() {
                Tier::Low => self.policy.low,
                Tier::Medium => self.policy.medium,
                Tier::High => self.policy.high,
            };
            // Skip a stage only when already blocked, or when the stage can
            // provably neither raise the highest tier nor add positive score
            // toward a finite `block_score`.
            let score_cannot_block = !self.policy.block_score.is_finite() || max_weight <= 0.0;
            let tier_cannot_raise = verdict.highest.is_some_and(|t| t >= stage.max_tier());
            if verdict.outcome == Outcome::Block || (score_cannot_block && tier_cannot_raise) {
                verdict.skipped.push(stage.id().to_string());
                continue;
            }
            let ctx = verdict.ctx();
            let findings = match self.per_value(stage.as_ref(), ir, &mut verdict.cache_hits) {
                Some(findings) => findings,
                None => stage.inspect(ir, &ctx),
            };
            verdict.ran.push(stage.id().to_string());
            verdict.add_findings(&self.policy, findings);
        }
        verdict
    }

    /// A per-value stage's findings over every value, through the cache;
    /// `None` if the stage is not per-value.
    fn per_value(&self, stage: &dyn Stage, ir: &Ir<'_>, hits: &mut usize) -> Option<Findings> {
        if !stage.per_value() {
            return None;
        }
        let snapshot = ir.config().snapshot;
        let mut all = Vec::new();
        for value in ir.values() {
            let bytes = value.bytes();
            let key = self
                .cache
                .key(stage.id(), stage.version(), snapshot, &bytes);
            let findings = match self.cache.get(&key, &bytes) {
                Some(found) => {
                    *hits += 1;
                    found
                }
                None => {
                    let found = stage.inspect_value(value, ir);
                    self.cache.put(key, &bytes, &found);
                    found
                }
            };
            // A cached finding may come from a value of another name:
            // name this one.
            all.extend(findings.into_iter().map(|mut f| {
                f.evidence.source = Some(value.source);
                f.evidence.name = Some(value.name.to_string());
                f
            }));
        }
        Some(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{Config, Request, Source, Value};
    use crate::sched::SimpleCache;
    use crate::stage::{Evidence, Finding, Reads};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Contains {
        id: &'static str,
        needle: &'static str,
        tier: Tier,
        cost: u64,
        calls: AtomicUsize,
        per_value: bool,
    }

    impl Contains {
        fn new(
            id: &'static str,
            needle: &'static str,
            tier: Tier,
            cost: u64,
            per_value: bool,
        ) -> Arc<Self> {
            Arc::new(Contains {
                id,
                needle,
                tier,
                cost,
                calls: AtomicUsize::new(0),
                per_value,
            })
        }
        fn found(&self, v: Value<'_>) -> Findings {
            if v.text.contains(self.needle) {
                vec![Finding {
                    kind: self.id.into(),
                    tier: self.tier,
                    evidence: Evidence::value(v.source, v.name),
                    confidence: 1.0,
                }]
            } else {
                vec![]
            }
        }
    }

    impl Stage for Contains {
        fn id(&self) -> &str {
            self.id
        }
        fn version(&self) -> u32 {
            1
        }
        fn reads(&self) -> Reads {
            Reads {
                values: true,
                ..Default::default()
            }
        }
        fn cost(&self, _ir: &Ir<'_>) -> Cost {
            Cost(self.cost)
        }
        fn max_tier(&self) -> Tier {
            self.tier
        }
        fn inspect(&self, ir: &Ir<'_>, _ctx: &StageCtx) -> Findings {
            self.calls.fetch_add(1, Ordering::Relaxed);
            ir.values().flat_map(|v| self.found(v)).collect()
        }
        fn per_value(&self) -> bool {
            self.per_value
        }
        fn inspect_value(&self, v: Value<'_>, _ir: &Ir<'_>) -> Findings {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.found(v)
        }
    }

    fn ir(target: &str) -> Ir<'static> {
        let request: &'static Request = Box::leak(Box::new(Request {
            method: "GET".into(),
            target: target.into(),
            protocol: "HTTP/1.1".into(),
            ..Default::default()
        }));
        Ir::new(Arc::new(Config::default()), request)
    }

    #[test]
    fn cheap_first_and_early_exit() {
        let cheap = Contains::new("cheap", "union", Tier::High, 1, false);
        let costly = Contains::new("costly", "select", Tier::High, 100, false);
        let cascade = Cascade::new(VerdictPolicy::default())
            .stage(costly.clone(), true)
            .stage(cheap.clone(), true);
        let v = cascade.run(&ir("/?q=union+select"));
        assert_eq!(v.outcome, Outcome::Block);
        assert_eq!(v.ran, ["cheap"]);
        assert_eq!(v.skipped, ["costly"]);
        assert_eq!(costly.calls.load(Ordering::Relaxed), 0);
        let v = cascade.run(&ir("/?q=hello"));
        assert_eq!(v.outcome, Outcome::Allow);
        assert_eq!(v.ran, ["cheap", "costly"]);
    }

    #[test]
    fn a_stage_that_cannot_raise_the_tier_is_skipped_and_disabled_costs_nothing() {
        let medium = Contains::new("medium", "a", Tier::Medium, 1, false);
        let low = Contains::new("low", "a", Tier::Low, 2, false);
        let off = Contains::new("off", "a", Tier::High, 0, false);
        let cascade = Cascade::new(VerdictPolicy {
            block_score: f32::INFINITY,
            block_tier: None,
            ..Default::default()
        })
        .stage(low.clone(), true)
        .stage(medium.clone(), true)
        .stage(off.clone(), false);
        let v = cascade.run(&ir("/?x=a"));
        assert_eq!(v.outcome, Outcome::Allow);
        assert_eq!(v.highest, Some(Tier::Medium));
        assert_eq!(v.ran, ["medium"]);
        assert_eq!(v.skipped, ["low"]);
        assert_eq!(off.calls.load(Ordering::Relaxed), 0);
        assert_eq!(cascade.cost(&ir("/")), Cost(3));
    }

    #[test]
    fn cumulative_scoring_runs_same_and_lower_tier_stages() {
        // Default policy: block_score = 5.0, medium = 3.0, low = 1.0.
        // Medium + Medium (6.0 >= 5.0) must not skip the second Medium stage.
        let m1 = Contains::new("m1", "a", Tier::Medium, 1, false);
        let m2 = Contains::new("m2", "b", Tier::Medium, 2, false);
        let cascade = Cascade::new(VerdictPolicy::default())
            .stage(m1.clone(), true)
            .stage(m2.clone(), true);
        let v = cascade.run(&ir("/?x=ab"));
        assert_eq!(v.outcome, Outcome::Block);
        assert_eq!(v.ran, ["m1", "m2"]);
        assert!(v.skipped.is_empty());

        // Medium + Low + Low (3.0 + 1.0 + 1.0 = 5.0 >= 5.0) must not skip Low stages.
        let m = Contains::new("m", "a", Tier::Medium, 1, false);
        let l1 = Contains::new("l1", "b", Tier::Low, 2, false);
        let l2 = Contains::new("l2", "c", Tier::Low, 3, false);
        let cascade = Cascade::new(VerdictPolicy::default())
            .stage(m, true)
            .stage(l1, true)
            .stage(l2, true);
        let v = cascade.run(&ir("/?x=abc"));
        assert_eq!(v.outcome, Outcome::Block);
        assert_eq!(v.ran, ["m", "l1", "l2"]);
        assert!(v.skipped.is_empty());
    }

    #[test]
    fn per_value_results_come_from_the_cache_the_second_time() {
        let stage = Contains::new("pv", "evil", Tier::Medium, 1, true);
        let cache = Arc::new(SimpleCache::new(64));
        let cascade = Cascade::new(VerdictPolicy {
            block_score: 100.0,
            block_tier: None,
            ..Default::default()
        })
        .stage(stage.clone(), true)
        .cache(cache.clone());
        let first = cascade.run(&ir("/?a=evil&b=fine"));
        assert_eq!(first.findings.len(), 1);
        assert_eq!(first.findings[0].evidence.name.as_deref(), Some("a"));
        let calls = stage.calls.load(Ordering::Relaxed);
        // The same values under other names: cached, renamed.
        let second = cascade.run(&ir("/?c=evil&d=fine"));
        assert_eq!(
            stage.calls.load(Ordering::Relaxed),
            calls,
            "every value was cached"
        );
        assert_eq!(second.findings[0].evidence.name.as_deref(), Some("c"));
        assert_eq!(second.findings[0].evidence.source, Some(Source::Query));
        assert!(second.cache_hits >= 1);
        // Another snapshot never sees them.
        let request = Request {
            method: "GET".into(),
            target: "/?c=evil".into(),
            ..Default::default()
        };
        let config = Arc::new(Config {
            snapshot: 7,
            ..Config::default()
        });
        let other = Ir::new(config, &request);
        assert_eq!(cascade.run(&other).cache_hits, 0);
    }
}
