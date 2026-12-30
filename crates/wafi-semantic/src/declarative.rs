//! Spec-driven analysers on `wafi-grammar` (docs/waf/declarative-engine.md).
//!
//! The pilot: LDAP and XPath described as data (`specs/*.wsg`), run beside
//! the hand-written `ldap` and `xpath` analysers and compared with them. Each
//! spec is compiled once, on first use; the shipped specs are compiled and
//! their `expect` corpora run by this module's tests, so compiling cannot fail
//! at request time.

use std::cell::RefCell;
use std::sync::OnceLock;

pub use wafi_grammar::Presence;
use wafi_grammar::{Outcome, Scratch, Spec, SpecSet};

use crate::profile::ByteProfile;
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};

/// An [`Analyser`] whose language is a `wafi-grammar` spec.
pub struct SpecAnalyser {
    language: Language,
    /// The spec's index in [`SPECS`].
    index: usize,
}

/// The spec languages, in the order of [`spec_set`]'s specs.
pub const SPECS: [(Language, &str); 2] = [
    (Language::Ldap, include_str!("../specs/ldap.wsg")),
    (Language::XPath, include_str!("../specs/xpath.wsg")),
];

/// LDAP filters (`specs/ldap.wsg`).
pub static LDAP: SpecAnalyser = SpecAnalyser::new(Language::Ldap, 0);
/// XPath expressions (`specs/xpath.wsg`).
pub static XPATH: SpecAnalyser = SpecAnalyser::new(Language::XPath, 1);

static SET: OnceLock<SpecSet> = OnceLock::new();

/// Every spec language, compiled once, on first use.
pub fn spec_set() -> &'static SpecSet {
    SET.get_or_init(|| {
        SpecSet::new(
            SPECS
                .iter()
                .map(|(lang, src)| match Spec::compile(src) {
                    Ok(s) => s,
                    Err(e) => panic!("built-in spec {}: {e}", lang.as_str()),
                })
                .collect(),
        )
    })
}

fn outcome(language: Language, out: Outcome<'static>) -> AnalysisOutcome {
    AnalysisOutcome {
        finding: out.best.map(|m| Finding {
            tier: tier(m.tier),
            construct: m.construct,
            context: m.context,
            span: m.span,
        }),
        incomplete: out.incomplete.map(|i| IncompleteInspection {
            language: Some(language),
            reason: i.reason,
            scanned_bytes: i.scanned_bytes,
            input_bytes: i.input_bytes,
        }),
    }
}

/// Every spec language on one value, whose byte presence is `presence`: one
/// byte-class gate and one literal scan for all of them. Calls `found` with
/// each language that has a finding or an incomplete inspection.
pub fn inspect_all(
    input: &[u8],
    presence: &Presence,
    mut found: impl FnMut(Language, AnalysisOutcome),
) {
    let set = spec_set();
    let Some(gate) = set.gate(input, presence) else {
        return;
    };
    let mut outs: [Outcome<'static>; SPECS.len()] = Default::default();
    SCRATCH.with(|s| set.inspect(input, &gate, &mut s.borrow_mut(), &mut outs));
    for (i, o) in outs.into_iter().enumerate() {
        if o.best.is_some() || o.incomplete.is_some() {
            found(SPECS[i].0, outcome(SPECS[i].0, o));
        }
    }
}

thread_local! {
    static SCRATCH: RefCell<Scratch> = RefCell::new(Scratch::default());
}

fn tier(t: wafi_grammar::Tier) -> Tier {
    match t {
        wafi_grammar::Tier::Low => Tier::Low,
        wafi_grammar::Tier::Medium => Tier::Medium,
        wafi_grammar::Tier::High => Tier::High,
    }
}

impl SpecAnalyser {
    const fn new(language: Language, index: usize) -> Self {
        SpecAnalyser { language, index }
    }

    /// The compiled spec.
    pub fn spec(&'static self) -> &'static Spec {
        &spec_set().specs()[self.index]
    }

    /// Inspect `input` given its byte presence (computed once per value and
    /// shared by every spec language).
    pub fn inspect_with_presence(
        &'static self,
        input: &[u8],
        presence: &Presence,
    ) -> AnalysisOutcome {
        let spec = self.spec();
        let out = SCRATCH.with(|s| spec.inspect(input, presence, &mut s.borrow_mut()));
        outcome(self.language, out)
    }

    /// Inspect `input` on its own.
    pub fn inspect(&'static self, input: &[u8]) -> AnalysisOutcome {
        self.inspect_with_presence(input, &Presence::of(input))
    }
}

impl Analyser for &'static SpecAnalyser {
    fn language(&self) -> Language {
        self.language
    }

    /// The derived prefilter needs the byte presence, which the profile does
    /// not carry; it runs inside `inspect_with_profile`.
    fn maybe_matches(&self, _profile: &ByteProfile) -> bool {
        true
    }

    fn detect(&self, input: &[u8]) -> Option<Finding> {
        SpecAnalyser::inspect(self, input).finding
    }

    fn inspect_with_profile(&self, input: &[u8], _profile: &ByteProfile) -> AnalysisOutcome {
        SpecAnalyser::inspect(self, input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs_are_in_their_slots() {
        for a in [&LDAP, &XPATH] {
            assert_eq!(SPECS[a.index].0, a.language);
            assert_eq!(a.spec().name(), a.language.as_str());
        }
    }

    #[test]
    fn languages_together_judge_as_each_alone() {
        let mut values: Vec<Vec<u8>> = Vec::new();
        for (_, src) in SPECS {
            for line in src.lines().filter(|l| l.starts_with("expect ")) {
                if let Some(q) = line.find('"') {
                    values.push(line.as_bytes()[q + 1..line.len() - 1].to_vec());
                }
            }
        }
        values.push(b"x' or count(//user)>0 or 'a'='b)(uid=*))".to_vec());
        values.push(b"*)(&".repeat(3000));
        // Every corpus line behind and before other lines' bytes.
        let n = values.len();
        for i in 0..n {
            for j in 0..n {
                let mut v = values[i].clone();
                v.extend_from_slice(b" ");
                v.extend_from_slice(&values[j]);
                values.push(v);
            }
        }
        for v in &values {
            let p = Presence::of(v);
            let mut together = Vec::new();
            inspect_all(v, &p, |_, o| together.push(o));
            let alone: Vec<AnalysisOutcome> = [&LDAP, &XPATH]
                .map(|a| a.inspect(v))
                .into_iter()
                .filter(|o| o.finding.is_some() || o.incomplete.is_some())
                .collect();
            let key = |o: &AnalysisOutcome| {
                (
                    o.finding
                        .as_ref()
                        .map(|f| (f.tier, f.construct, f.context, f.span.clone())),
                    o.incomplete
                        .as_ref()
                        .map(|i| (i.language, i.reason, i.scanned_bytes)),
                )
            };
            assert_eq!(
                together.iter().map(key).collect::<Vec<_>>(),
                alone.iter().map(key).collect::<Vec<_>>(),
                "{:?}",
                String::from_utf8_lossy(&v[..v.len().min(80)])
            );
            // The prefilters and the token DFA never change a finding.
            for a in [&LDAP, &XPATH] {
                let mut s = Scratch::default();
                assert_eq!(
                    a.spec().inspect(v, &p, &mut s).best,
                    a.spec().inspect_unfiltered(v, &mut s).best
                );
            }
        }
    }

    #[test]
    fn shipped_specs_compile_and_pass_their_corpus() {
        for a in [&LDAP, &XPATH] {
            let failures = a.spec().check_expects();
            assert!(
                failures.is_empty(),
                "{}:\n{}",
                a.language.as_str(),
                failures.join("\n")
            );
        }
    }

    #[test]
    fn xpath_ldap_scans_stay_linear_and_tail_padding_cannot_evade() {
        // Alert 1: O(N) on 256 KiB + 1 B `where bytes` XPath payload (was 11.6s).
        let mut dos = Vec::with_capacity(262_200);
        dos.extend_from_slice(b" node() ");
        for _ in 0..32_750 {
            dos.extend_from_slice(b"name(");
        }
        dos.resize(262_140, b' ');
        dos.extend_from_slice(b"|/*!x");
        let t0 = std::time::Instant::now();
        let mut xpath_finding = None;
        inspect_all(&dos, &Presence::of(&dos), |lang, out| {
            if lang == Language::XPath {
                xpath_finding = out.finding;
            }
        });
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(150),
            "256 KiB XPath where-bytes payload took {:?}",
            t0.elapsed()
        );
        assert!(xpath_finding.is_none());

        // Alert 2: tail evasion at 65 KiB and 300 KiB under `limit tokens < limit scan`.
        for n in [65_536usize, 300_000] {
            let mut ldap_buf = vec![b'*'; n];
            ldap_buf.extend_from_slice(b")(|(uid=*))");
            let o = LDAP.inspect(&ldap_buf);
            assert_eq!(
                o.finding.map(|f| f.tier),
                Some(Tier::High),
                "LDAP tail bypass at pad={n}"
            );
        }
        for n in [32_768usize, 150_000] {
            let mut xp_buf = b"1+".repeat(n);
            xp_buf.extend_from_slice(b" | //user/password");
            let o = XPATH.inspect(&xp_buf);
            assert_eq!(
                o.finding.map(|f| f.tier),
                Some(Tier::High),
                "XPath tail bypass at pad={n}"
            );
        }

        // Alert 3: 90-byte 32-paren XPath union with predicate must still fire High.
        let nested_xp = format!(
            "{}a | //user[1]/password | b{}",
            "(".repeat(32),
            ")".repeat(32)
        );
        assert_eq!(
            XPATH.inspect(nested_xp.as_bytes()).finding.map(|f| f.tier),
            Some(Tier::High)
        );
    }
}
