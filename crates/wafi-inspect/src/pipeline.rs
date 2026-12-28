//! Checks that decide: stages that may await (an antivirus over the network,
//! work placed on the compute pool) and answer with a typed decision the
//! caller turns into its own response, audit event and log outcome
//! (docs/performance-architecture.md §10).
//!
//! A [`Check`] is the deciding counterpart of a scoring [`Stage`]: where a
//! stage returns findings a [`VerdictPolicy`] scores, a check returns a
//! [`Decision`]. A [`Pipeline`] runs the enabled checks of a request by
//! [`Precedence`], cheapest first within one precedence; the first refusal
//! answers and the rest do not run. Findings a check returns are scored as
//! the cascade scores them, and a score that blocks ends the run too.
//!
//! The pipeline is generic over the check type, so a caller's checks are
//! one enum dispatched statically: nothing is boxed or allocated per
//! request for a check that never awaits.
//!
//! [`Stage`]: crate::stage::Stage

use std::future::Future;

use crate::cascade::{Outcome, Verdict, VerdictPolicy};
use crate::stage::{Cost, Findings, Precedence};

/// What a check decided.
#[derive(Debug)]
pub enum Decision<R> {
    /// Nothing to object to.
    Allow,
    /// Refuse the request with `R` (the caller's answer: response, audit
    /// event, log outcome). The checks after it do not run.
    Refuse(R),
    /// Something to act on after the rest have run (e.g. a violation that
    /// refuses in block mode and is only recorded in detect mode); the
    /// checks after it still run.
    Note(R),
    /// Findings to score with the pipeline's [`VerdictPolicy`].
    Findings(Findings),
}

/// A deciding check over a caller's request context `C`.
pub trait Check<C: ?Sized> {
    /// The caller's answer when the check refuses or notes.
    type Refusal;

    /// A stable id (for logs and metrics).
    fn id(&self) -> &'static str;

    /// Which check's decision wins when several would decide.
    fn precedence(&self) -> Precedence;

    /// Whether the check is configured for this request; a check that is
    /// not costs nothing.
    fn enabled(&self, cx: &C) -> bool;

    /// What it expects to spend on this request (orders checks of one
    /// precedence, cheapest first).
    fn cost(&self, _cx: &C) -> Cost {
        Cost::default()
    }

    /// Decide on the request.
    fn check(&self, cx: &mut C) -> impl Future<Output = Decision<Self::Refusal>> + Send;
}

/// What a pipeline run decided.
#[derive(Debug)]
pub struct Run<R> {
    /// The check that refused, and its answer.
    pub refused: Option<(&'static str, R)>,
    /// Notes, in the order the checks ran.
    pub notes: Vec<(&'static str, R)>,
    /// The scored findings (blocked: [`Outcome::Block`] with no refusal
    /// means the score blocked).
    pub verdict: Verdict,
    /// The checks that ran, by their position in the pipeline (bit `i`:
    /// check `i`).
    pub ran: u64,
}

impl<R> Run<R> {
    /// Whether nothing refused and the score did not block.
    pub fn allowed(&self) -> bool {
        self.refused.is_none() && self.verdict.outcome == Outcome::Allow
    }

    /// Whether check `i` ran.
    pub fn ran(&self, i: usize) -> bool {
        i < 64 && self.ran & (1 << i) != 0
    }
}

/// The checks of a configuration, and how their findings are scored.
#[derive(Debug, Clone)]
pub struct Pipeline<S> {
    checks: Vec<S>,
    policy: VerdictPolicy,
}

/// The most checks a pipeline holds (a run records which ran in a `u64`).
pub const MAX_CHECKS: usize = 64;

impl<S> Pipeline<S> {
    /// # Panics
    /// With more than [`MAX_CHECKS`] checks.
    pub fn new(checks: Vec<S>, policy: VerdictPolicy) -> Self {
        assert!(
            checks.len() <= MAX_CHECKS,
            "a pipeline holds at most {MAX_CHECKS} checks"
        );
        Pipeline { checks, policy }
    }

    pub fn checks(&self) -> &[S] {
        &self.checks
    }

    /// The enabled checks' positions for this request, in the order they
    /// run: by precedence, then cost, then declaration order. A plain
    /// function, so the sort keys never live in the (async) run's state:
    /// the run keeps only the positions.
    fn order<C: ?Sized>(&self, cx: &C) -> ([u8; MAX_CHECKS], usize)
    where
        S: Check<C>,
    {
        let mut keys = [(Precedence::default(), Cost::default(), 0u8); MAX_CHECKS];
        let mut n = 0;
        for (i, check) in self.checks.iter().enumerate() {
            if check.enabled(cx) {
                keys[n] = (check.precedence(), check.cost(cx), i as u8);
                n += 1;
            }
        }
        keys[..n].sort_unstable();
        let mut order = [0u8; MAX_CHECKS];
        for (slot, key) in order.iter_mut().zip(&keys[..n]) {
            *slot = key.2;
        }
        (order, n)
    }

    /// Run the enabled checks on the request `cx`.
    pub async fn run<C: ?Sized>(&self, cx: &mut C) -> Run<S::Refusal>
    where
        S: Check<C>,
    {
        let mut run = Run {
            refused: None,
            notes: Vec::new(),
            verdict: Verdict::empty(),
            ran: 0,
        };
        let (order, n) = self.order(cx);
        for &i in &order[..n] {
            let check = &self.checks[usize::from(i)];
            run.ran |= 1 << i;
            match check.check(cx).await {
                Decision::Allow => {}
                Decision::Refuse(answer) => {
                    run.refused = Some((check.id(), answer));
                    return run;
                }
                Decision::Note(answer) => run.notes.push((check.id(), answer)),
                Decision::Findings(findings) => {
                    run.verdict.add_findings(&self.policy, findings);
                    if run.verdict.outcome == Outcome::Block {
                        return run;
                    }
                }
            }
        }
        run
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stage::{Evidence, Finding, Tier};

    /// A request context: what the checks saw, in order.
    #[derive(Default)]
    struct Cx {
        body: &'static str,
        seen: Vec<&'static str>,
    }

    #[derive(Clone)]
    enum Probe {
        /// Refuses when the body contains the needle.
        Refuse {
            id: &'static str,
            needle: &'static str,
            precedence: u8,
            cost: u64,
        },
        /// Notes when the body contains the needle.
        Note {
            id: &'static str,
            needle: &'static str,
        },
        /// A high finding when the body contains the needle.
        Score {
            id: &'static str,
            needle: &'static str,
        },
        /// Not configured.
        Off,
    }

    impl Check<Cx> for Probe {
        type Refusal = &'static str;
        fn id(&self) -> &'static str {
            match self {
                Probe::Refuse { id, .. } | Probe::Note { id, .. } | Probe::Score { id, .. } => id,
                Probe::Off => "off",
            }
        }
        fn precedence(&self) -> Precedence {
            match self {
                Probe::Refuse { precedence, .. } => Precedence(*precedence),
                _ => Precedence(9),
            }
        }
        fn enabled(&self, _cx: &Cx) -> bool {
            !matches!(self, Probe::Off)
        }
        fn cost(&self, _cx: &Cx) -> Cost {
            match self {
                Probe::Refuse { cost, .. } => Cost(*cost),
                _ => Cost(0),
            }
        }
        async fn check(&self, cx: &mut Cx) -> Decision<&'static str> {
            // An await point, as a check doing I/O has.
            std::future::ready(()).await;
            cx.seen.push(self.id());
            match self {
                Probe::Refuse { id, needle, .. } if cx.body.contains(needle) => {
                    Decision::Refuse(id)
                }
                Probe::Note { id, needle } if cx.body.contains(needle) => Decision::Note(id),
                Probe::Score { needle, .. } if cx.body.contains(needle) => {
                    Decision::Findings(vec![Finding {
                        kind: "probe".into(),
                        tier: Tier::High,
                        evidence: Evidence {
                            source: None,
                            name: None,
                            span: None,
                            path: Vec::new(),
                            excerpt: String::new(),
                        },
                        confidence: 1.0,
                    }])
                }
                _ => Decision::Allow,
            }
        }
    }

    fn run(
        pipeline: &Pipeline<Probe>,
        body: &'static str,
    ) -> (Run<&'static str>, Vec<&'static str>) {
        let mut cx = Cx {
            body,
            ..Cx::default()
        };
        let run = block_on(pipeline.run(&mut cx));
        (run, cx.seen)
    }

    /// Poll a future that never waits on anything external to completion.
    fn block_on<F: Future>(f: F) -> F::Output {
        use std::task::{Context, Poll, Waker};
        let mut f = std::pin::pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(out) = f.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    #[test]
    fn precedence_decides_and_cost_orders_within_it() {
        let pipeline = Pipeline::new(
            vec![
                // Declared first, but of a later precedence: never answers
                // before the earlier one, however cheap.
                Probe::Refuse {
                    id: "late",
                    needle: "x",
                    precedence: 2,
                    cost: 0,
                },
                Probe::Refuse {
                    id: "dear",
                    needle: "x",
                    precedence: 1,
                    cost: 100,
                },
                Probe::Refuse {
                    id: "cheap",
                    needle: "y",
                    precedence: 1,
                    cost: 1,
                },
                Probe::Off,
            ],
            VerdictPolicy::default(),
        );
        let (r, seen) = run(&pipeline, "x");
        assert_eq!(r.refused.map(|(id, _)| id), Some("dear"));
        assert_eq!(
            seen,
            ["cheap", "dear"],
            "cheapest first within precedence 1; later precedence never ran"
        );
        let (r, seen) = run(&pipeline, "y");
        assert_eq!(r.refused.map(|(id, _)| id), Some("cheap"));
        assert_eq!(seen, ["cheap"]);
        let (r, seen) = run(&pipeline, "z");
        assert!(r.allowed());
        assert_eq!(
            seen,
            ["cheap", "dear", "late"],
            "the disabled check costs nothing"
        );
    }

    #[test]
    fn notes_do_not_stop_the_run_and_scores_can() {
        let pipeline = Pipeline::new(
            vec![
                Probe::Note {
                    id: "note",
                    needle: "n",
                },
                Probe::Score {
                    id: "score",
                    needle: "s",
                },
                Probe::Refuse {
                    id: "last",
                    needle: "",
                    precedence: 10,
                    cost: 0,
                },
            ],
            VerdictPolicy::default(),
        );
        let (r, seen) = run(&pipeline, "n");
        assert_eq!(
            r.notes.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            ["note"]
        );
        assert_eq!(r.refused.map(|(id, _)| id), Some("last"));
        assert_eq!(seen, ["note", "score", "last"]);
        // A high finding blocks under the default policy: the run ends
        // there, blocked by score, with no refusal.
        let (r, seen) = run(&pipeline, "s");
        assert!(r.refused.is_none());
        assert_eq!(r.verdict.outcome, Outcome::Block);
        assert!(!r.allowed());
        assert_eq!(seen, ["note", "score"]);
    }
}
