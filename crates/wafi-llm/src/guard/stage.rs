//! The detectors of one direction (prompts or completions), and what they
//! find in a text.

use super::detectors::{self, Class, Detector, Finding};
use super::stitch::Automaton;
use super::{LlmConfig, Mode, Scope, StageConfig};
use anyhow::Context;

pub(super) struct Stage {
    pub(super) detectors: Vec<(Detector, Mode)>,
    /// Each detector's automaton, for splits across texts.
    pub(super) splits: Vec<Automaton>,
}

impl Stage {
    pub(super) fn compile(
        stage: &StageConfig,
        config: &LlmConfig,
        scope: Scope,
    ) -> anyhow::Result<Self> {
        let pii_types = config
            .pii_types
            .clone()
            .unwrap_or_else(detectors::default_pii);
        let mut out = Vec::new();
        if stage.pii != Mode::Off {
            out.extend(
                detectors::builtin(&pii_types, false)?
                    .into_iter()
                    .map(|d| (d, stage.pii)),
            );
        }
        if stage.secrets != Mode::Off {
            out.extend(
                detectors::builtin(&[], true)?
                    .into_iter()
                    .filter(|d| d.class == Class::Secret)
                    .map(|d| (d, stage.secrets)),
            );
        }
        for p in &config.patterns {
            if p.mode != Mode::Off && (p.scope == Scope::Both || p.scope == scope) {
                out.push((detectors::custom(&p.name, &p.regex, Class::Secret)?, p.mode));
            }
        }
        let splits = out
            .iter()
            .map(|(d, _)| {
                let automaton = Automaton::new(d.pattern(), d.bounded())
                    .with_context(|| format!("pattern {}", d.name))?;
                if !automaton.is_built() {
                    tracing::debug!(
                        pattern = d.name,
                        "its automaton is too large to build ahead: splits across texts are \
                         looked for more slowly"
                    );
                }
                Ok(automaton)
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            detectors: out,
            splits,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.detectors.is_empty()
    }

    /// Findings with the mode that applies to each.
    /// Higher-enforcement modes (`Block` > `Redact` > `Log`), secret detectors,
    /// and longer enclosing spans take precedence over overlapping matches so a
    /// weaker-mode PII hit (e.g. an email inside a PEM private key) can never
    /// suppress a stronger `Block` or enclosing `Redact` finding.
    pub(super) fn scan(&self, text: &str) -> Vec<(Finding, Mode)> {
        self.scan_as(text, |_, mode| mode)
    }

    /// [`scan`](Self::scan), each match taking its place among the others in
    /// the mode `applies` gives it for its detector's.
    pub(super) fn scan_as(
        &self,
        text: &str,
        applies: impl Fn(&Finding, Mode) -> Mode,
    ) -> Vec<(Finding, Mode)> {
        fn mode_rank(mode: Mode) -> u8 {
            match mode {
                Mode::Block => 3,
                Mode::Redact => 2,
                Mode::Detect => 1,
                Mode::Off => 0,
            }
        }
        let mut candidates: Vec<(Finding, Mode, bool)> = Vec::new();
        for (detector, mode) in &self.detectors {
            let is_secret = detector.class == Class::Secret;
            for f in detectors::scan(std::slice::from_ref(detector), text) {
                let mode = applies(&f, *mode);
                candidates.push((f, mode, is_secret));
            }
        }
        candidates.sort_by(|(a, ma, sa), (b, mb, sb)| {
            mode_rank(*mb)
                .cmp(&mode_rank(*ma))
                .then_with(|| sb.cmp(sa))
                .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
                .then_with(|| a.start.cmp(&b.start))
        });
        // Kept findings, by position. They do not overlap, so only the last to
        // start before `f` ends can reach into it.
        let mut found = std::collections::BTreeMap::new();
        for (f, mode, _) in candidates {
            let last = found.range(..(f.end, 0)).next_back();
            if last.is_some_and(|(&(_, end), _)| f.start < end) {
                continue;
            }
            found.insert((f.start, f.end), (f, mode));
        }
        found.into_values().collect()
    }

    /// Pull `cut` backward past any raw `Mode::Block` or `Mode::Redact` span
    /// (including spans that `Stage::scan` deduplicated in favor of an inner
    /// finding, e.g. an email inside a PEM private key) so streaming release
    /// never exposes an unredacted prefix of an enclosing secret/PII match.
    pub(super) fn earliest_crossing_span(&self, text: &str, mut cut: usize) -> usize {
        cut = cut.min(text.len());
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut == 0 {
            return 0;
        }
        let mut raw_spans: Vec<(usize, usize)> = Vec::new();
        for (detector, mode) in &self.detectors {
            if matches!(mode, Mode::Block | Mode::Redact) {
                for f in detectors::scan(std::slice::from_ref(detector), text) {
                    raw_spans.push((f.start, f.end));
                }
            }
        }
        loop {
            let mut changed = false;
            for &(start, end) in &raw_spans {
                if start < cut && end > cut {
                    cut = start;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        cut
    }
}
