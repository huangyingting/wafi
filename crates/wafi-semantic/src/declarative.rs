//! Spec-driven analysers on `wafi-grammar` (docs/semantic-declarative-engine.md).
//!
//! The pilot: LDAP and XPath described as data (`specs/*.wsg`), run beside
//! the hand-written `ldap` and `xpath` analysers and compared with them. Each
//! spec is compiled once, on first use; the shipped specs are compiled and
//! their `expect` corpora run by this module's tests, so compiling cannot fail
//! at request time.

use std::cell::RefCell;
use std::sync::OnceLock;

pub use wafi_grammar::Presence;
use wafi_grammar::{Scratch, Spec};

use crate::profile::ByteProfile;
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};

/// An [`Analyser`] whose language is a `wafi-grammar` spec.
pub struct SpecAnalyser {
    language: Language,
    src: &'static str,
    spec: OnceLock<Spec>,
}

/// LDAP filters (`specs/ldap.wsg`).
pub static LDAP: SpecAnalyser =
    SpecAnalyser::new(Language::Ldap, include_str!("../specs/ldap.wsg"));
/// XPath expressions (`specs/xpath.wsg`).
pub static XPATH: SpecAnalyser =
    SpecAnalyser::new(Language::XPath, include_str!("../specs/xpath.wsg"));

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
    pub const fn new(language: Language, src: &'static str) -> Self {
        SpecAnalyser {
            language,
            src,
            spec: OnceLock::new(),
        }
    }

    /// The compiled spec.
    pub fn spec(&'static self) -> &'static Spec {
        self.spec.get_or_init(|| match Spec::compile(self.src) {
            Ok(s) => s,
            Err(e) => panic!("built-in spec {}: {e}", self.language.as_str()),
        })
    }

    /// Inspect `input` given its byte presence (computed once per value and
    /// shared by every spec language).
    pub fn inspect_with_presence(
        &'static self,
        input: &[u8],
        presence: &Presence,
    ) -> AnalysisOutcome {
        let spec = self.spec();
        let out = SCRATCH.with(|s| {
            let mut s = s.borrow_mut();
            spec.inspect(input, presence, &mut s)
        });
        AnalysisOutcome {
            finding: out.best.map(|m| Finding {
                tier: tier(m.tier),
                construct: m.construct,
                context: m.context,
                span: m.span,
            }),
            incomplete: out.incomplete.map(|i| IncompleteInspection {
                language: Some(self.language),
                reason: i.reason,
                scanned_bytes: i.scanned_bytes,
                input_bytes: i.input_bytes,
            }),
        }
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
}
