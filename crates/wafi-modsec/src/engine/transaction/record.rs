//! What a transaction keeps of a match until somebody reads it.
//!
//! A matched rule's id and its message are copies of what the ruleset
//! already holds. A transaction keeps where the rule sits instead and makes
//! the copies when [`Transaction::matched_rules`] or
//! [`Transaction::messages`] is first called, so a caller that reads neither
//! pays for neither.
//!
//! [`Transaction::matched_rules`]: super::Transaction::matched_rules
//! [`Transaction::messages`]: super::Transaction::messages

use super::MatchedData;
use crate::engine::intervention::RuleMessage;
use crate::engine::phase::Phase;
use crate::engine::ruleset::{CompiledRule, CompiledRuleset};
use crate::engine::text::Text;
use std::sync::{Mutex, OnceLock};
use wafi_common::arena::TextArena;

/// Where a rule sits in its ruleset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::engine) struct RuleAt {
    pub(super) phase: Phase,
    pub(super) index: usize,
}

impl RuleAt {
    fn rule(self, ruleset: &CompiledRuleset) -> Option<&CompiledRule> {
        ruleset.rules_for_phase(self.phase).get(self.index)
    }
}

/// Something a transaction records for a match and publishes on demand.
pub(in crate::engine) trait Record: Clone {
    /// What a caller reads.
    type Published;

    /// What a caller reads for this record, made from the rule in `ruleset`.
    fn publish(&self, ruleset: &CompiledRuleset) -> Option<Self::Published>;
}

impl Records<RuleAt> {
    /// The matched rules' ids in order, without publishing them.
    #[inline]
    pub(super) fn ids<'a>(&'a self, ruleset: &'a CompiledRuleset) -> impl Iterator<Item = &'a str> {
        let published = self.published.get();
        let pending = published.is_none().then_some(&self.pending);
        let published = published.into_iter().flatten().map(String::as_str);
        // A phase's rules are looked up by hash: once for each run of its
        // records rather than for every one.
        let mut last = None;
        published.chain(pending.into_iter().flatten().filter_map(move |r| {
            let rules = match last {
                Some((phase, rules)) if phase == r.phase => rules,
                _ => {
                    let rules = ruleset.rules_for_phase(r.phase);
                    last = Some((r.phase, rules));
                    rules
                }
            };
            rules.get(r.index)?.id.as_deref()
        }))
    }
}

/// A matched rule, published as its id.
impl Record for RuleAt {
    type Published = String;

    fn publish(&self, ruleset: &CompiledRuleset) -> Option<String> {
        self.rule(ruleset)?.id.clone()
    }
}

/// The message of a matched rule: the rule, and those of its texts that had
/// macros to expand at the match. A text without one is as the rule has it.
#[derive(Debug, Clone)]
pub(in crate::engine) struct MessageRecord {
    pub(super) rule: RuleAt,
    pub(super) msg: Option<String>,
    pub(super) data: Option<String>,
    pub(super) matched_var_name: Option<String>,
}

impl Record for MessageRecord {
    type Published = RuleMessage;

    fn publish(&self, ruleset: &CompiledRuleset) -> Option<RuleMessage> {
        let rule = &self.rule.rule(ruleset)?.metadata;
        Some(RuleMessage {
            rule_id: rule.id.clone(),
            rev: rule.rev.clone(),
            msg: self.msg.clone().or_else(|| rule.msg.clone()),
            data: self.data.clone().or_else(|| rule.logdata.clone()),
            matched_var_name: self.matched_var_name.clone(),
            severity: rule.severity,
            ver: rule.ver.clone(),
            maturity: rule.maturity,
            accuracy: rule.accuracy,
            tags: rule.tags.clone(),
            no_audit_log: rule.no_audit_log,
            rule_at: crate::engine::intervention::RulePlace(Some((
                self.rule.phase,
                self.rule.index,
            ))),
        })
    }
}

/// The records of a transaction, in order, and what was published of them.
pub(in crate::engine) struct Records<R: Record> {
    /// The records nobody has read yet. Unused once `published` is set.
    pending: Vec<R>,
    /// Every record as published, from the first read on.
    published: OnceLock<Vec<R::Published>>,
}

impl<R: Record> Default for Records<R> {
    fn default() -> Self {
        Self {
            pending: Vec::new(),
            published: OnceLock::new(),
        }
    }
}

impl<R: Record> Records<R> {
    /// Add a record of a rule of `ruleset`.
    pub(super) fn push(&mut self, record: R, ruleset: &CompiledRuleset) {
        match self.published.get_mut() {
            Some(published) => published.extend(record.publish(ruleset)),
            None => self.pending.push(record),
        }
    }

    /// Every record so far, published.
    pub(super) fn as_slice(&self, ruleset: &CompiledRuleset) -> &[R::Published] {
        self.published.get_or_init(|| {
            let mut published = Vec::with_capacity(self.pending.len());
            published.extend(
                self.pending
                    .iter()
                    .filter_map(|record| record.publish(ruleset)),
            );
            published
        })
    }

    /// The records of a transaction nobody has read from.
    pub(super) fn into_pending(self) -> Vec<R> {
        debug_assert!(self.published.get().is_none());
        self.pending
    }

    /// Add copies of `records`, of rules of `ruleset`, after the others.
    pub(super) fn extend(&mut self, records: &[R], ruleset: &CompiledRuleset) {
        match self.published.get_mut() {
            Some(published) => published.extend(records.iter().filter_map(|r| r.publish(ruleset))),
            None => self.pending.extend_from_slice(records),
        }
    }

    /// How many records there are, of a transaction nobody has read from.
    pub(super) fn pending_len(&self) -> usize {
        debug_assert!(self.published.get().is_none());
        self.pending.len()
    }
}

/// What of its value a match hit, as [`MatchedData::matched_portion`]
/// reports it.
#[derive(Debug, Clone)]
pub(in crate::engine) enum Portion {
    /// Nothing the operator reported.
    None,
    /// The whole value (a comparison, `@rx ^.*$`): copied only if the
    /// records are read.
    Value,
    /// Part of it.
    Part(Text),
}

/// What a rule matched, as [`MatchedData`] reports it, with the rule held by
/// its position: its id is copied only if the records are read.
#[derive(Debug, Clone)]
pub(in crate::engine) struct DataRecord {
    /// The rule whose id the record carries, if it has one.
    pub(super) rule: Option<RuleAt>,
    /// In the arena of the transaction's texts, unless the record is the
    /// ruleset's (detached).
    pub(super) variable: Text,
    pub(super) value: Text,
    pub(super) matched_portion: Portion,
}

impl DataRecord {
    /// `texts` is the arena of the transaction that made the record.
    fn publish(self, ruleset: &CompiledRuleset, texts: &TextArena) -> MatchedData {
        let value = self.value.into_string(texts);
        let matched_portion = match self.matched_portion {
            Portion::None => None,
            Portion::Value => Some(value.clone()),
            Portion::Part(portion) => Some(portion.into_string(texts)),
        };
        MatchedData {
            rule_id: self.rule.and_then(|at| at.rule(ruleset)?.id.clone()),
            variable: self.variable.into_string(texts),
            value,
            matched_portion,
        }
    }
}

/// Completed records from phase initialization live in the ruleset. A transaction
/// owns the unfinished last record and every record produced by later rules.
#[derive(Default)]
pub(super) struct MatchDataLog {
    /// The initial state the shared records come from
    /// (CompiledRuleset::initial_state).
    state: usize,
    prefix_len: usize,
    suffix: Mutex<MatchDataSuffix>,
    published: OnceLock<Vec<MatchedData>>,
}

#[derive(Default)]
struct MatchDataSuffix {
    owned: Vec<DataRecord>,
    /// Prepared records interleave with owned ones. The index is the number
    /// of owned records preceding this one.
    prepared: Vec<(usize, Shared)>,
}

/// A record the ruleset holds, which a transaction refers to instead of
/// copying it.
#[derive(Clone, Copy)]
enum Shared {
    /// That of a shared comparison (super::super::plan::SharedComparison).
    Comparison(RuleAt),
    /// Record `i` of the transaction's initial state, past those it begins
    /// with ([`MatchDataLog::restore`]).
    Initial(usize),
}

impl Shared {
    fn publish(self, ruleset: &CompiledRuleset, state: usize, texts: &TextArena) -> MatchedData {
        match self {
            Self::Comparison(at) => at.prepared_data(ruleset, state).clone(),
            // Detached: `texts` holds none of it.
            Self::Initial(i) => ruleset
                .initial_state(state)
                .expect("prepared match data")
                .matched_data[i]
                .clone()
                .publish(ruleset, texts),
        }
    }
}

impl RuleAt {
    fn prepared_data(self, ruleset: &CompiledRuleset, state: usize) -> &MatchedData {
        ruleset.plans_for_phase(self.phase)[self.index]
            .shared_comparison(state)
            .and_then(|comparison| comparison.record.as_ref())
            .expect("matched shared comparison")
    }
}

impl MatchDataLog {
    /// The log of a transaction of initial state `state`.
    pub(super) fn of_state(state: usize) -> Self {
        Self {
            state,
            ..Self::default()
        }
    }

    pub(super) fn restore(&mut self, prepared: &[DataRecord], last_is_open: bool) {
        self.prefix_len = prepared.len() - usize::from(last_is_open);
        self.published.take();
        let suffix = self.suffix.get_mut().unwrap();
        suffix.prepared.clear();
        suffix.owned.clear();
        suffix.owned.extend_from_slice(&prepared[self.prefix_len..]);
    }

    /// Add a record after the others.
    pub(super) fn push(
        &mut self,
        record: DataRecord,
        ruleset: &CompiledRuleset,
        texts: &TextArena,
    ) {
        match self.published.get_mut() {
            Some(records) => records.push(record.publish(ruleset, texts)),
            None => self.suffix.get_mut().unwrap().owned.push(record),
        }
    }

    /// Add `records` after the others, leaving it empty.
    pub(super) fn append(
        &mut self,
        records: &mut Vec<DataRecord>,
        ruleset: &CompiledRuleset,
        texts: &TextArena,
    ) {
        match self.published.get_mut() {
            Some(published) => published.extend(
                records
                    .drain(..)
                    .map(|record| record.publish(ruleset, texts)),
            ),
            None => self.suffix.get_mut().unwrap().owned.append(records),
        }
    }

    /// Whether the records were read, so that one added now is published at
    /// once, its variable and value still to be filled in (`get_mut`).
    pub(super) fn is_published(&self) -> bool {
        self.published.get().is_some()
    }

    /// Whether the transaction recorded anything yet, of its own or shared.
    pub(super) fn is_empty(&mut self) -> bool {
        self.prefix_len == 0
            && match self.published.get_mut() {
                Some(records) => records.is_empty(),
                None => {
                    let suffix = self.suffix.get_mut().unwrap();
                    suffix.owned.is_empty() && suffix.prepared.is_empty()
                }
            }
    }

    /// How many records the transaction holds of its own.
    pub(super) fn len(&mut self) -> usize {
        match self.published.get_mut() {
            Some(records) => records.len(),
            None => self.suffix.get_mut().unwrap().owned.len(),
        }
    }

    /// Fill in the variable and value of record `at` (counted as
    /// [`len`](Self::len) counts); `texts` is the transaction's.
    pub(super) fn fill(&mut self, at: usize, variable: Text, value: Text, texts: &TextArena) {
        match self.published.get_mut() {
            Some(records) => {
                if let Some(record) = records.get_mut(at) {
                    record.variable = variable.into_string(texts);
                    record.value = value.into_string(texts);
                }
            }
            None => {
                if let Some(record) = self.suffix.get_mut().unwrap().owned.get_mut(at) {
                    record.variable = variable;
                    record.value = value;
                }
            }
        }
    }

    /// The records a transaction that published none made, taken.
    pub(super) fn take_owned(&mut self) -> Vec<DataRecord> {
        debug_assert!(self.published.get().is_none());
        std::mem::take(&mut self.suffix.get_mut().unwrap().owned)
    }

    pub(super) fn push_prepared(
        &mut self,
        at: RuleAt,
        ruleset: &CompiledRuleset,
        texts: &TextArena,
    ) {
        self.push_shared(Shared::Comparison(at), ruleset, texts);
    }

    /// Add the records `range` of the transaction's initial state after the
    /// others, as a run of its prepared rules left them; the last one copied
    /// when it is open, for the transaction to complete.
    pub(super) fn append_initial(
        &mut self,
        range: std::ops::Range<usize>,
        last_is_open: bool,
        ruleset: &CompiledRuleset,
        texts: &TextArena,
    ) {
        let shared = range.start..range.end - usize::from(last_is_open && !range.is_empty());
        if self.published.get().is_none() {
            self.suffix
                .get_mut()
                .unwrap()
                .prepared
                .reserve(shared.len());
        }
        for i in shared.clone() {
            self.push_shared(Shared::Initial(i), ruleset, texts);
        }
        if shared.end < range.end {
            let record = ruleset
                .initial_state(self.state)
                .expect("prepared match data")
                .matched_data[shared.end]
                .clone();
            self.push(record, ruleset, texts);
        }
    }

    fn push_shared(&mut self, shared: Shared, ruleset: &CompiledRuleset, texts: &TextArena) {
        if let Some(records) = self.published.get_mut() {
            records.push(shared.publish(ruleset, self.state, texts));
        } else {
            let suffix = self.suffix.get_mut().unwrap();
            suffix.prepared.push((suffix.owned.len(), shared));
        }
    }

    pub(super) fn as_slice(&self, ruleset: &CompiledRuleset, texts: &TextArena) -> &[MatchedData] {
        self.published.get_or_init(|| {
            // Readers share &Transaction. Only the first one takes ownership of
            // the suffix, and subsequent phases append to the published vector.
            let suffix = std::mem::take(&mut *self.suffix.lock().unwrap());
            let mut records =
                Vec::with_capacity(self.prefix_len + suffix.owned.len() + suffix.prepared.len());
            if self.prefix_len != 0 {
                let initial = ruleset
                    .initial_state(self.state)
                    .expect("prepared match data");
                records.extend(
                    initial.matched_data[..self.prefix_len]
                        .iter()
                        .map(|record| record.clone().publish(ruleset, texts)),
                );
            }
            let mut owned = suffix
                .owned
                .into_iter()
                .map(|record| record.publish(ruleset, texts));
            let mut consumed = 0;
            for (before, shared) in suffix.prepared {
                records.extend(owned.by_ref().take(before - consumed));
                records.push(shared.publish(ruleset, self.state, texts));
                consumed = before;
            }
            records.extend(owned);
            records
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::ModSecurity;

    #[test]
    fn matched_rule_ids_are_the_published_ids() {
        let msc = ModSecurity::from_string(
            "SecRuleEngine On\n\
             SecAction \"id:1,phase:1,pass\"\n\
             SecAction \"id:2,phase:1,pass\"\n\
             SecRule ARGS \"@streq x\" \"id:3,phase:1,pass\"\n\
             SecAction \"id:4,phase:2,pass\"\n\
             SecAction \"id:5,phase:3,pass\"\n",
        )
        .expect("rules should load");
        let mut tx = msc.new_transaction();
        tx.process_uri("/?a=x", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        // Before anything is published, and after more matched since.
        let before: Vec<String> = tx.matched_rule_ids(1).map(str::to_string).collect();
        let count = tx.matched_rule_ids(0).count();
        assert_eq!(before, &tx.matched_rules()[1..]);
        assert_eq!(count, tx.matched_rules().len());
        tx.process_response_headers().unwrap();
        let all: Vec<String> = tx.matched_rule_ids(0).map(str::to_string).collect();
        assert_eq!(all, tx.matched_rules());
        assert_eq!(all, ["1", "2", "3", "4", "5"]);
    }
}
