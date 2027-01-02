//! Running a phase's rules: the rule loop, a rule's evaluation over its
//! targets, and the gates that rule a target out before the operator runs.

use std::borrow::Cow;
use std::sync::Arc;

use crate::actions::{named_status, DisruptiveOutcome, FlowOutcome, SetVarOp};
use crate::error::Result;
use crate::operators::{compile_operator, Operator};
use crate::parser::{OperatorSpec, VariableSpec};
use crate::transformations::TransformationPipeline;
use crate::variables::{ResolvedName, RuleContext, VariableResolver};

use super::Classes;
use super::{
    decimal, operand_macro, AllowType, ChainState, CompiledRule, CtlDirective, DataRecord, Effect,
    InitialState, Intervention, MatchedVariable, MessageRecord, OpenRecord, Phase, PhaseHeads,
    Planned, Portion, RuleAt, RuleEngineMode, RuleMatch, RulePlan, TargetName, TargetPlan, Text,
    Transaction, ValueCache, Widths,
};
use crate::engine::control::RuleAction;
use crate::engine::finding_classes::{
    finding_language, record_finding, FindingActions, FINDING_TAG,
};
use crate::parser::OperatorName;
use wafi_semantic::LanguageSet;

/// What a `ctl:wafiRuleAction…=block` does to a rule that does not refuse.
const BLOCK_RULE_ACTION: DisruptiveOutcome = DisruptiveOutcome::Deny(403);

/// Whether a `setvar` changes a score (CRS's anomaly scores): what a rule
/// whose action is `log` or `challenge` leaves out.
fn scores(op: &SetVarOp) -> bool {
    op.name.to_ascii_lowercase().contains("score")
}

impl Transaction {
    /// Run rules for a specific phase.
    pub(super) fn run_phase(&mut self, phase: Phase) -> Result<()> {
        crate::engine::cross::forget_dropped();
        crate::pcre::set_match_limit(self.ruleset.pcre_match_limit());
        crate::pcre::take_error();
        let mut open_record = None;
        let result = self.run_rules(phase, &mut open_record);
        self.close_rule(&mut open_record);
        result
    }

    /// Whether a phase 2 rule that reads protocol values (`GQL_ARGS`,
    /// `GQL_VARS`, `GRPC_FIELDS`) could match those added. Only those rules
    /// (chain links) are asked, on those targets alone, and no action runs:
    /// when none could, no rule answers differently with these values than
    /// without them, so a request already evaluated without them needs no
    /// evaluation again.
    pub fn protocol_values_could_match(&mut self) -> bool {
        let ruleset = Arc::clone(&self.ruleset);
        let (rules, unfiltered) = ruleset.protocol_rules();
        if unfiltered {
            return true;
        }
        crate::pcre::set_match_limit(ruleset.pcre_match_limit());
        crate::pcre::take_error();
        self.vars.regex_error.set(false);
        self.widths = Widths::of(&self.request);
        let mut matches = Vec::new();
        let mut fresh = crate::engine::text::arena();
        let mut values = ValueCache::take();
        values.start(ruleset.chains());
        let could = rules.iter().any(|rule| {
            let evaluated = self.evaluate_rule(
                rule,
                rule,
                None,
                None,
                (&mut matches, &mut fresh),
                &mut values,
            );
            // A search cut short is an answer only the whole evaluation gives.
            evaluated.is_err()
                || !matches.is_empty()
                || crate::pcre::take_error().is_some()
                || self.vars.regex_error.get()
        });
        values.give_back();
        could
    }

    /// A rule (or a chain, links and all) is over: as ModSecurity v3 clears
    /// MATCHED_VAR, MATCHED_VARS and their names after each rule
    /// (`RulesSet::cleanMatchedVars`), the rule's record takes its first
    /// match's variable and value from them, and they are emptied. Most
    /// rules matched nothing, which leaves nothing to do.
    #[inline]
    fn close_rule(&mut self, open_record: &mut Option<OpenRecord>) {
        if open_record.is_some() || !self.matched_vars.is_empty() {
            self.close_matched_rule(open_record);
        }
    }

    /// [`close_rule`](Self::close_rule) of a rule that matched.
    #[inline(never)]
    fn close_matched_rule(&mut self, open_record: &mut Option<OpenRecord>) {
        if let Some(OpenRecord::Recorded(at)) = *open_record {
            if let Some((name, matched)) = self.matched_vars.first_mut() {
                let (name, matched) = (std::mem::take(name), std::mem::take(matched));
                self.matched_data.fill(at, name, matched, &self.texts);
            }
            *open_record = None;
        }
        self.matched_vars.clear();
    }

    /// Run the rules of a phase. `open_record` is set while the last record
    /// still waits for its variable and value (see [`OpenRecord`]).
    fn run_rules(&mut self, phase: Phase, open_record: &mut Option<OpenRecord>) -> Result<()> {
        let untouched = std::mem::take(&mut self.untouched);
        // As in ModSecurity v3 (src/rules_set.cc:131-144): an allow leaves
        // the phases it covers unevaluated, and is over once a phase it does
        // not cover begins.
        if self.allow.is_some_and(|allow| allow.covers(phase)) {
            return Ok(());
        }
        self.allow = None;
        // The logging phase runs for a transaction a rule intervened in: v3
        // clears the intervention when the connector reads it
        // (src/transaction.cc:1386) and evaluates the logging phase
        // regardless (src/transaction.cc:1312). A rule that intervenes there
        // ends the phase and leaves the transaction's answer as it is.
        if self.intervention.is_some() && phase != Phase::Logging {
            return Ok(());
        }

        // ctl:ruleEngine overrides the ruleset's mode for this transaction, so
        // the effective mode has to be re-read rather than captured once: a
        // rule in an earlier phase may have switched it off.
        if self.engine_mode() == RuleEngineMode::Off {
            return Ok(());
        }

        // Keep the immutable ruleset alive independently of mutable transaction state.
        let ruleset = Arc::clone(&self.ruleset);
        let rules = ruleset.rules_for_phase(phase);
        let plans = ruleset.plans_for_phase(phase);
        let heads = ruleset.heads_for_phase(phase);
        self.widths = Widths::of(&self.request);

        // The leading rules of phase 1 that read only TX leave the same state
        // behind in every transaction that starts them with nothing in it, so
        // that state was prepared when the ruleset loaded, and is taken over
        // where those rules stand. A caller that wants the `setvar` effects
        // gets them from the rules themselves.
        let initial = ruleset
            .initial_state(self.state)
            .filter(|_| phase == Phase::RequestHeaders && untouched && !self.record_setvar_effects);
        let mut values = ValueCache::take();
        values.start(ruleset.chains());
        if let Some((generation, slots)) = ruleset.cross_cache() {
            values.start_cross(generation, slots);
        }
        let result = self.run_rules_from(
            rules,
            plans,
            heads,
            0,
            phase,
            open_record,
            &mut values,
            initial,
        );
        values.give_back();
        result
    }

    /// The action a `ctl:wafiRuleAction…` gives the rule at `index`.
    #[inline(never)]
    fn rule_action_of(
        &self,
        rules: &[CompiledRule],
        heads: &PhaseHeads,
        index: usize,
    ) -> Option<RuleAction> {
        let rule = &rules[index];
        self.controls.rule_action(
            heads.key(index).id_number,
            rule.metadata.severity.is_some(),
            || rule.tags(),
        )
    }

    /// `owner` when the findings of `rule` are of the class `owner` is
    /// tagged with and `ctl:` may treat classes apart.
    #[cold]
    #[inline(never)]
    fn finding_owner<'r>(&self, owner: &'r CompiledRule) -> Option<&'r CompiledRule> {
        ((self.controls.removes_targets() || self.controls.has_rule_actions())
            && owner.tags().any(|tag| tag == FINDING_TAG))
        .then_some(owner)
    }

    /// What `ctl:` does with classes for the semantic rule whose chain's
    /// starter (or itself) is `owner`, if it treats any apart.
    #[cold]
    #[inline(never)]
    fn classes_of(&self, owner: &CompiledRule) -> Option<Classes> {
        let owner = self.finding_owner(owner)?;
        let weakened = if self.controls.has_rule_actions() {
            self.controls.weakened_languages(owner.id_number)
        } else {
            LanguageSet::EMPTY
        };
        let removes = self.controls.removes_classes();
        (removes || !weakened.is_empty()).then_some(Classes { removes, weakened })
    }

    /// Whether the rule at `index` adds nothing to a score.
    fn is_silenced(&self, rules: &[CompiledRule], heads: &PhaseHeads, index: usize) -> bool {
        matches!(
            self.rule_action_of(rules, heads, index),
            Some(RuleAction::Log | RuleAction::Challenge)
        )
    }

    /// Run `rules`, the rules of `phase`, from the one at `start`. `plans`
    /// holds their plans by position, and `heads` what the loop reads of
    /// each rule (one per rule; a rule whose head has no plan runs without
    /// one).
    ///
    /// `initial`, the state prepared for phase 1, stands for the prepared
    /// rules: each run of them is taken over where it begins, instead of
    /// being evaluated.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_rules_from(
        &mut self,
        rules: &[CompiledRule],
        plans: &[RulePlan],
        heads: &PhaseHeads,
        start: usize,
        phase: Phase,
        open_record: &mut Option<OpenRecord>,
        values: &mut ValueCache,
        initial: Option<&InitialState>,
    ) -> Result<()> {
        // The first run of prepared rules not yet taken over.
        let mut segment = 0;
        let mut chain_state = ChainState::new();
        // A chain is one logical rule: the starter's actions fire only when
        // every link matches, so matched link indices are held here until the
        // chain completes. The starter provides the disruptive action, flow and
        // metadata, while `setenv`, `expirevar`, and `ctl:` run for every link
        // in chain order.
        let mut pending_chain_links: Vec<usize> = Vec::new();
        // The actions of the findings of the rule or chain running.
        let mut findings = FindingActions::default();
        // What each link matched, held with the starter's id: a chain that
        // fails part-way did not match, so it leaves nothing in matched_data.
        let mut pending_chain_data: Vec<DataRecord> = Vec::new();
        let mut skip_count: u32 = 0;
        // Set by a matched `skipAfter`: where to resume, which is `None` when
        // the marker does not exist. Resolved at load time
        // (`CompiledRule::skip_after_index`).
        let mut skip_after: Option<Option<usize>> = None;

        // Every match is consumed before advancing the rule cursor. Reuse
        // the allocation for later rules that match several values.
        let mut matches = Vec::new();
        // The texts of a rule's matches while it runs, which reads the
        // transaction's (`MATCHED_VARS`); moved there after.
        let mut fresh = super::text::arena();
        let mut idx = start;
        while idx < rules.len() {
            // Each rule starts with no MATCHED_VARS but its own; a chain's
            // links add theirs to the starter's.
            if !chain_state.in_chain {
                findings = FindingActions::default();
                self.close_rule(open_record);
            }

            // Handle skip. A chain is one rule, as in ModSecurity v3, whose
            // links are children of their starter: its links are passed over
            // with it.
            if skip_count > 0 {
                skip_count -= 1;
                idx += 1;
                while idx < rules.len() && heads.linked(idx - 1) {
                    idx += 1;
                }
                continue;
            }

            // Handle skipAfter
            if let Some(target) = skip_after {
                if let Some(marker_idx) = target {
                    // `idx` is already the rule after the one that jumped, so
                    // a marker directly behind that rule sits exactly here.
                    if marker_idx >= idx {
                        idx = marker_idx;
                        skip_after = None;
                        continue;
                    }
                }
                // The marker is unknown, or sits behind the rule that jumped:
                // ModSecurity does not jump backwards, so the rest of the
                // phase is skipped.
                idx += 1;
                continue;
            }

            // A ctl:ruleEngine=Off from an earlier rule stops this phase where
            // it stands, rather than only taking effect from the next phase.
            if self.engine_mode() == RuleEngineMode::Off {
                return Ok(());
            }

            // A run of prepared rules: what it leaves behind is taken over,
            // and the rules after it go on from there.
            if let Some(run) = initial.and_then(|initial| initial.segment_at(segment, idx)) {
                idx = initial
                    .expect("segment of the initial state")
                    .splice(run, self, open_record);
                segment += 1;
                continue;
            }

            let rule = &rules[idx];
            let head = heads.head(idx);

            // ctl:ruleRemoveById or ctl:ruleRemoveByTag excluded this rule for
            // this transaction. Skip it as though it were not in the ruleset --
            // including its chain links, which cannot fire without their
            // starter. A removal selects a chain by its starter: the id or a
            // tag of a link takes nothing out of a chain that is running. A
            // rule of another preset (super::ruleset::PRESET_TAG) is not in
            // this transaction's rules either.
            if !chain_state.in_chain
                && (head
                    .preset()
                    .is_some_and(|preset| usize::from(preset) + 1 != self.state)
                    || self.controls.removes_rules() && {
                        let key = heads.key(idx);
                        self.controls.removes_rule(
                            key.id_number,
                            key.tag_bloom,
                            || rule.tags(),
                            || rule.metadata.msg.as_deref(),
                        )
                    })
            {
                if head.is_chain() {
                    chain_state.reset();
                    pending_chain_links.clear();
                    pending_chain_data.clear();
                    open_record.take_if(|open| matches!(open, OpenRecord::Held(_)));
                    idx += 1;
                    while idx < rules.len() && heads.linked(idx - 1) {
                        idx += 1;
                    }
                    continue;
                }
                idx += 1;
                continue;
            }

            // Handle chain continuation
            if chain_state.in_chain && !head.is_chain() && !head.linked() {
                // End of chain, check if previous rules in chain matched
                if !chain_state.chain_matched {
                    chain_state.reset();
                    pending_chain_links.clear();
                    idx += 1;
                    continue;
                }
            }

            // Evaluate rule
            // The plan is read only for a rule that has a shared comparison
            // or that its head does not rule out.
            let comparison = head
                .shares()
                .then(|| plans[idx].shared_comparison(self.state))
                .flatten()
                .filter(|comparison| {
                    !chain_state.in_chain
                        && self
                            .ruleset
                            .initial_state(self.state)
                            .is_some_and(|initial| {
                                self.tx.uses_default(initial.tx(), comparison.position)
                            })
                        && !(self.controls.removes_targets()
                            && (self.controls.has_target_removals(rule.id.as_deref())
                                || self
                                    .controls
                                    .may_remove_targets_by_tag(heads.key(idx).tag_bloom)
                                    && self.controls.has_tag_target_removals(rule.tags())
                                || self
                                    .controls
                                    .has_msg_target_removals(rule.metadata.msg.as_deref())))
                });
            if comparison.is_none() && !(head.planned() && head.rules_out_rule(&self.widths)) {
                // A rule none of whose targets can matter, by its gates, is
                // passed over before anything is set up for it, if it leaves
                // nothing behind (`RulePlan::passable`): what the steps
                // after the evaluation do for a rule that did not match.
                // Otherwise the evaluation starts at the first target that
                // may matter.
                let planned = heads.planned(plans, idx);
                let mut first = None;
                if let Some(planned) = planned.filter(|planned| {
                    planned.head.passable() && !chain_state.in_chain && !self.widths.ungated
                }) {
                    let unset = planned.head.tx_keys()
                        && self.tx_keys_unset(planned.plan, rule.variables.len());
                    if !unset {
                        first = self.first_target(rule, &planned, values);
                    }
                    if first.is_none() {
                        if head.is_chain() {
                            chain_state.reset();
                            pending_chain_links.clear();
                            pending_chain_data.clear();
                            open_record.take_if(|open| matches!(open, OpenRecord::Held(_)));
                            while idx < rules.len() && heads.linked(idx) {
                                idx += 1;
                            }
                        }
                        idx += 1;
                        continue;
                    }
                }
                // `%{rule.*}` in the operator's argument names this rule; a
                // match records the acting rule itself (below).
                if head.operand_has_macro() {
                    self.running_rule = Some(RuleAt { phase, index: idx });
                }
                // A link's exclusions are its starter's.
                let owner = match chain_state.chain_start {
                    Some(start) if chain_state.in_chain => &rules[start],
                    _ => rule,
                };
                // Empty: a rule's texts are moved out once it matched.
                debug_assert!(fresh.is_empty());
                self.evaluate_rule(
                    rule,
                    owner,
                    planned.as_ref(),
                    first,
                    (&mut matches, &mut fresh),
                    values,
                )?;
                if head.operator_effects() {
                    self.store_effects(values);
                }
                if head.operand_has_macro() && self.vars.regex_error.get() {
                    self.tx.set_str("MSC_PCRE_ERROR", "1".to_string());
                }
                // A backtracking search that stopped without an answer (v3's
                // reportRegexSearchError): MSC_PCRE_ERROR, and for its limits
                // MSC_PCRE_LIMITS_EXCEEDED, with their TX copies.
                if let Some(error) = crate::pcre::take_error() {
                    self.vars.regex_error.set(true);
                    self.tx.set_str("MSC_PCRE_ERROR", "1".to_string());
                    if error == crate::pcre::MatchError::Limit {
                        self.vars.pcre_limits_exceeded.set(true);
                        self.tx.set_str("MSC_PCRE_LIMITS_EXCEEDED", "1".to_string());
                    }
                }
            }
            let prepared = comparison.and_then(|comparison| comparison.record.as_ref());
            let matched = prepared.is_some() || !matches.is_empty();
            // What the rule left behind for the chain: the last match's captures.
            let mut captures = Vec::new();

            if matched {
                // MATCHED_VARS hold the matches of this rule, and of the
                // links before it in a chain (`close_rule` empties them when
                // a rule is over).
                if let Some(record) = prepared {
                    self.matched_data.push_prepared(
                        RuleAt { phase, index: idx },
                        &self.ruleset,
                        &self.texts,
                    );
                    // Read by none but the rule's own actions: the rule is no
                    // chain, and they are emptied once it is over.
                    if comparison.is_some_and(|comparison| comparison.reads_matched) {
                        self.matched_vars.push((
                            Text::copy(&mut self.texts, &record.variable),
                            Text::copy(&mut self.texts, &record.value),
                        ));
                    }
                }

                // What a match does was worked out when the rules loaded.
                let on_match = &rule.on_match;
                let capture = head.captures();
                let link_rule_id = rule.id.as_deref().or_else(|| {
                    pending_chain_links
                        .first()
                        .and_then(|&start| rules[start].id.as_deref())
                });
                // The rule whose id that is, for the records.
                let link_rule = if rule.id.is_some() {
                    Some(RuleAt { phase, index: idx })
                } else {
                    pending_chain_links
                        .first()
                        .copied()
                        .filter(|&start| rules[start].id.is_some())
                        .map(|start| RuleAt {
                            phase,
                            index: start,
                        })
                };

                // `capture` and `setvar` run once for each variable the
                // operator matched, in order, as libmodsecurity does
                // (`rule_with_operator.cc:255-317`; the TX:N stores are in
                // `operators/rx.cc:104-113`): CRS 920450 sets
                // `tx.header_name_920450_<name>` for every request header so
                // that its chained `@within` can look the restricted ones up.
                // `setvar` runs as soon as its own link matches, whether or
                // not the rest of the chain does (`executeActionsIndependent
                // OfChainedRuleResult`), and CRS relies on it (a starter's
                // `setvar:tx.x=%{MATCHED_VAR}` is read by the links after it).
                // Every other action waits for the whole chain. A continuation
                // link has no id; its effects belong to the chain's starter.
                // The rule's texts, into the transaction's: one copy for all
                // of them, or past the budget a String each.
                let moved = if fresh.is_empty() {
                    None
                } else {
                    let moved = self.texts.take_from(&mut fresh);
                    if moved.is_err() {
                        for m in &mut matches {
                            if let Some(var) = &mut m.matched_variable {
                                var.detach(&fresh);
                            }
                        }
                        fresh.reset();
                    }
                    moved.ok()
                };
                // A semantic rule's findings take the rule actions of their
                // own class.
                let semantic = rule.operator_spec.name == OperatorName::DetectSemantic;
                let finding_owner = if semantic && self.controls.has_rule_actions() {
                    self.finding_owner(match pending_chain_links.first() {
                        Some(&start) if chain_state.in_chain => &rules[start],
                        _ => rule,
                    })
                } else {
                    None
                };
                for (n, m) in matches.drain(..).enumerate() {
                    let finding = finding_owner.and_then(|owner| {
                        let language = finding_language(&m.captures)?;
                        let action = self.controls.finding_action(owner.id_number, language);
                        findings.add(action);
                        Some(action)
                    });
                    // What the match hit, for TX:0: its text, or (`Some(None)`)
                    // the value the match leaves last in `matched_vars`.
                    let mut whole = None;
                    if let Some(mut var) = m.matched_variable {
                        if let Some(moved) = moved {
                            var.moved(moved);
                        }
                        if semantic && !rule.operator_negated {
                            let construct = match &var.portion {
                                Portion::Part(part) => part,
                                _ => &var.value,
                            };
                            record_finding(
                                &mut self.findings,
                                link_rule_id,
                                var.name.get(&self.texts),
                                construct.get(&self.texts),
                                &m.captures,
                            );
                        }
                        // The record keeps the first match's portion; TX:0
                        // takes the text, a copy only of one the record keeps.
                        let (portion, hit) = match (var.portion, capture) {
                            (portion, false) => (portion, None),
                            (Portion::Value, true) => (Portion::Value, Some(None)),
                            (Portion::Part(part), true) if n == 0 => {
                                (Portion::Part(part.clone()), Some(Some(part)))
                            }
                            (Portion::Part(part), true) => (Portion::None, Some(Some(part))),
                            (Portion::None, true) => (Portion::None, None),
                        };
                        whole = hit;
                        // The audit record keeps the first match only: one
                        // entry per rule, however many values it hit. A rule's
                        // or a chain starter's variable and value stay in
                        // `matched_vars` until the rule is over
                        // (`OpenRecord`); a later link's are copied.
                        // A chain link's entry waits for the chain to complete.
                        if n == 0 {
                            let link = chain_state.in_chain;
                            let entry = DataRecord {
                                rule: link_rule,
                                variable: if link {
                                    var.name.clone()
                                } else {
                                    Text::default()
                                },
                                value: if link {
                                    var.value.clone()
                                } else {
                                    Text::default()
                                },
                                // Records read already publish this one
                                // now, before its value is filled in.
                                matched_portion: match portion {
                                    Portion::Value if !link && self.matched_data.is_published() => {
                                        Portion::Part(var.value.clone())
                                    }
                                    portion => portion,
                                },
                            };
                            if link {
                                pending_chain_data.push(entry);
                            } else if rule.is_chain {
                                pending_chain_data.push(entry);
                                *open_record = Some(OpenRecord::Held(pending_chain_data.len() - 1));
                            } else {
                                let at = self.matched_data.len();
                                self.matched_data.push(entry, &self.ruleset, &self.texts);
                                *open_record = Some(OpenRecord::Recorded(at));
                            }
                        }
                        self.matched_vars.push((var.name, var.value));
                    }
                    // TX:0 (the whole match) and TX:1..TX:9, before any setvar
                    // reads `%{tx.N}` (`TxCollection::store_captures`).
                    if capture {
                        let whole = match &whole {
                            Some(Some(part)) => Some(part.get(&self.texts)),
                            Some(None) => self
                                .matched_vars
                                .last()
                                .map(|(_, value)| value.get(&self.texts)),
                            None => None,
                        };
                        match whole {
                            Some(whole) if m.captures.is_empty() && !head.has_groups() => {
                                self.tx.store_whole_capture(whole)
                            }
                            whole => self.tx.store_captures(whole, &m.captures),
                        }
                    }
                    if !on_match.setvar_ops.is_empty() {
                        // `%{rule.*}` in a setvar names this rule.
                        self.running_rule = Some(RuleAt { phase, index: idx });
                    }
                    // A rule's initcol and setsid name the records its own
                    // setvars write to.
                    if !on_match.collection_ops.is_empty() {
                        self.name_collections(&on_match.collection_ops);
                    }
                    let setvars = if head.planned() {
                        &plans[idx].setvars[..]
                    } else {
                        &[]
                    };
                    let silent = self.controls.has_rule_actions()
                        && self.is_silenced(
                            rules,
                            heads,
                            pending_chain_links
                                .first()
                                .copied()
                                .filter(|_| chain_state.in_chain)
                                .unwrap_or(idx),
                        );
                    // A finding only logged or challenged is not recorded for
                    // the verdict rules.
                    let dropped =
                        matches!(finding, Some(Some(RuleAction::Log | RuleAction::Challenge)));
                    for (n, op) in on_match.setvar_ops.iter().enumerate() {
                        if !(dropped || silent && scores(op)) {
                            self.apply_setvar(op, setvars.get(n), link_rule_id);
                        }
                    }
                    captures = m.captures;
                }

                if head.is_chain() {
                    if head.linked() {
                        // A link that expects more links after it. Hold the
                        // starter's remaining actions: nothing else may fire until
                        // the whole chain has matched. The starter's id is held
                        // back too, so a chain that later fails does not count as
                        // a match.
                        if !chain_state.in_chain {
                            chain_state.start_chain(idx);
                            pending_chain_links.clear();
                        }
                        pending_chain_links.push(idx);
                        chain_state.continue_chain(true, &captures);
                    } else {
                        // Dangling `chain` with no following link (e.g. before
                        // `SecAction`, `SecMarker`, a phase change, or EOF): the
                        // chain can never complete, so drop held actions and do
                        // not let the next unrelated rule inherit `chain_state`.
                        chain_state.reset();
                        pending_chain_links.clear();
                        pending_chain_data.clear();
                        open_record.take_if(|open| matches!(open, OpenRecord::Held(_)));
                    }
                    idx += 1;
                    continue;
                }

                // Either a standalone rule, or the final link of a chain that
                // has now matched in full. A completed chain keeps the
                // starter's disruptive action, flow and metadata, and runs the
                // `setenv`, `expirevar`, and `ctl:` of every link.
                let record_id = !chain_state.in_chain || !pending_chain_links.is_empty();
                let acting_index = if chain_state.in_chain {
                    chain_state.reset();
                    let base = self.matched_data.len();
                    self.matched_data
                        .append(&mut pending_chain_data, &self.ruleset, &self.texts);
                    if let Some(OpenRecord::Held(at)) = *open_record {
                        *open_record = Some(OpenRecord::Recorded(base + at));
                    }
                    pending_chain_links.push(idx);
                    pending_chain_links[0]
                } else {
                    idx
                };
                let acting_rule = &rules[acting_index];
                let acting_at = RuleAt {
                    phase,
                    index: acting_index,
                };
                // `ctl:wafiRuleAction…`, by the rule the match is of.
                let action = if self.controls.has_rule_actions() && record_id {
                    findings
                        .action()
                        .unwrap_or_else(|| self.rule_action_of(rules, heads, acting_index))
                } else {
                    None
                };
                let silent = matches!(action, Some(RuleAction::Log | RuleAction::Challenge));
                if record_id && acting_rule.id.is_some() {
                    if let Some(action) = action {
                        let at = self.matched_rules().len();
                        self.rule_action_matches.push((at, action));
                    }
                    self.matched_rules.push(acting_at, &self.ruleset);
                }
                self.after_full_match(acting_at, acting_rule);
                if !pending_chain_links.is_empty() {
                    for &link_idx in &pending_chain_links[1..] {
                        self.after_full_match_link(&rules[link_idx]);
                    }
                }
                // An update's setvar runs once the rule has matched, before
                // its message is expanded (`executeActionsAfterFullMatch`,
                // `src/rule_with_actions.cc`).
                let setvars = if heads.head(acting_index).planned() {
                    &plans[acting_index].full_match_setvars[..]
                } else {
                    &[]
                };
                for (n, op) in acting_rule.full_match_setvars.iter().enumerate() {
                    if !(silent && scores(op)) {
                        self.apply_setvar(op, setvars.get(n), acting_rule.id.as_deref());
                    }
                }

                // The acting rule's metadata, prepared at load, with its
                // message's macros expanded now, while MATCHED_VAR and TX:0 are
                // this match's: for a match that logs (every rule but a nolog
                // one, as v3's m_saveMessage) or intervenes, and the
                // intervention below carries the same text
                let prepared = &acting_rule.metadata;
                let logs = !prepared.nolog;
                let disruptive =
                    acting_rule.on_match.disruptive.is_some() || action == Some(RuleAction::Block);
                // A text without a macro is the rule's own and is not copied.
                let expand = |text: &Option<String>| {
                    text.as_ref()
                        .filter(|text| operand_macro::has_open(text))
                        .map(|text| self.expand_operator_macros(text).into_owned())
                };
                let mut texts = (logs || disruptive)
                    .then(|| (expand(&prepared.msg), expand(&prepared.logdata)));
                if logs {
                    // The texts are copied only when an intervention may
                    // carry them too.
                    let (msg, data) = if disruptive {
                        texts.clone()
                    } else {
                        texts.take()
                    }
                    .unwrap_or_default();
                    let record = MessageRecord {
                        rule: acting_at,
                        msg,
                        data,
                        // A shared comparison fills `MATCHED_VARS` only for a
                        // rule that reads them.
                        matched_var_name: self
                            .matched()
                            .last()
                            .map(|(name, _)| name.to_string())
                            .or_else(|| Some(comparison?.record.as_ref()?.variable.clone())),
                    };
                    self.messages.push(record, &self.ruleset);
                }
                // What an intervention carries, made only if there is one.
                let metadata = move || {
                    let mut meta = prepared.clone();
                    if let Some((msg, logdata)) = texts {
                        meta.msg = msg.or(meta.msg);
                        meta.logdata = logdata.or(meta.logdata);
                    }
                    meta
                };

                // Apply ctl: overrides before the disruptive action below, so
                // that ctl:ruleEngine=DetectionOnly on the same rule governs
                // whether that rule blocks. For a chain, run every link's ctl
                // in chain order.
                if pending_chain_links.is_empty() {
                    for ctl in &on_match.control_ops {
                        self.apply_control(CtlDirective::parse(ctl));
                    }
                } else {
                    for link_idx in pending_chain_links.drain(..) {
                        for ctl in &rules[link_idx].on_match.control_ops {
                            self.apply_control(CtlDirective::parse(ctl));
                        }
                    }
                }

                // Handle flow control
                match &acting_rule.on_match.flow {
                    FlowOutcome::Chain => {
                        if !chain_state.in_chain {
                            chain_state.start_chain(idx);
                        }
                        chain_state.continue_chain(true, &captures);
                    }
                    FlowOutcome::Skip(n) => {
                        skip_count = *n;
                    }
                    FlowOutcome::SkipAfter(_) => {
                        // The flow outcome is the last flow action of the
                        // rule it came from, which is the one resolved.
                        skip_after = Some(acting_rule.skip_after_index);
                    }
                    FlowOutcome::Continue => {}
                }

                // Handle disruptive action: none for a silenced rule, a
                // refusal for one whose action is `block`.
                let outcome = match action {
                    Some(RuleAction::Log | RuleAction::Challenge) => None,
                    Some(RuleAction::Block) => Some(match &acting_rule.on_match.disruptive {
                        Some(
                            own @ (DisruptiveOutcome::Deny(_)
                            | DisruptiveOutcome::Redirect(_)
                            | DisruptiveOutcome::Drop),
                        ) => own,
                        _ => &BLOCK_RULE_ACTION,
                    }),
                    None => acting_rule.on_match.disruptive.as_ref(),
                };
                if let Some(outcome) = outcome {
                    // Only apply if not in detection-only mode
                    let should_block = self.engine_mode() == RuleEngineMode::On;

                    match outcome {
                        DisruptiveOutcome::Deny(status) => {
                            if should_block {
                                let mut intervention =
                                    Intervention::deny(*status, phase, rule.id.clone());
                                intervention.add_metadata(metadata());
                                self.intervention.get_or_insert(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Block => {
                            if should_block {
                                let mut intervention =
                                    Intervention::deny(self.default_status, phase, rule.id.clone());
                                intervention.add_metadata(metadata());
                                self.intervention.get_or_insert(intervention);
                                return Ok(());
                            }
                        }
                        // An allow is disruptive, so it runs only while the
                        // engine is On (src/rule_with_actions.cc:315-323),
                        // and ends the phase whatever its scope
                        // (src/rules_set.cc:162).
                        DisruptiveOutcome::Allow => {
                            if should_block {
                                self.allow = Some(AllowType::of(&acting_rule.actions));
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Redirect(url) => {
                            if should_block {
                                let mut intervention =
                                    Intervention::redirect(url.clone(), phase, rule.id.clone());
                                // ModSecurity v3 keeps a redirect status the
                                // rule names (actions/disruptive/redirect.cc).
                                if let Some(status) = named_status(&acting_rule.actions)
                                    .filter(|status| (301..=307).contains(status))
                                {
                                    intervention.status = status;
                                }
                                intervention.add_metadata(metadata());
                                self.intervention.get_or_insert(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Drop => {
                            if should_block {
                                let mut intervention = Intervention::drop(phase, rule.id.clone());
                                // ModSecurity v3 keeps any status the rule
                                // names but 200 (actions/disruptive/drop.cc).
                                if let Some(status) = named_status(&acting_rule.actions)
                                    .filter(|&status| status != 200)
                                {
                                    intervention.status = status;
                                }
                                intervention.add_metadata(metadata());
                                self.intervention.get_or_insert(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Pass => {
                            // Continue processing
                        }
                    }
                }
            } else {
                // Rule didn't match. If it belongs to a chain, the chain as a
                // whole cannot match: drop the starter's held actions and skip
                // past the remaining links so they are never evaluated on
                // their own.
                if chain_state.in_chain || head.is_chain() {
                    chain_state.reset();
                    pending_chain_links.clear();
                    pending_chain_data.clear();
                    open_record.take_if(|open| matches!(open, OpenRecord::Held(_)));
                    while idx < rules.len() && heads.linked(idx) {
                        idx += 1;
                    }
                    idx += 1;
                    continue;
                }
            }

            // End chain if this is the last rule in chain
            if chain_state.in_chain && !head.is_chain() {
                chain_state.end_chain();
            }

            idx += 1;
        }

        Ok(())
    }

    /// Evaluate a single rule.
    ///
    /// Inlined into the loop over a phase's rules: preparing the initial
    /// state at load calls it too, and a second caller would otherwise make
    /// it a function of its own on the request path (a plain `#[inline]` is
    /// no longer followed for a function this size: about 6,000 instructions
    /// per CRS request).
    #[inline(always)]
    pub(super) fn evaluate_rule(
        &self,
        rule: &CompiledRule,
        owner: &CompiledRule,
        planned: Option<&Planned<'_>>,
        first: Option<usize>,
        (matches, fresh): (&mut Vec<RuleMatch>, &mut wafi_common::arena::TextArena),
        values: &mut ValueCache,
    ) -> Result<()> {
        if rule.operator_negated && rule.operator_spec.name == OperatorName::DetectSemantic {
            if let Some(classes) = self.classes_of(owner) {
                self.evaluate_classed(rule, owner, classes, matches, fresh);
                return Ok(());
            }
        }

        // A rule with no variable specs at all (i.e. SecAction) runs its
        // operator unconditionally — this is how CRS sets up TX thresholds.
        if rule.variables.is_empty() {
            let result = rule.operator.execute("");
            let matched = if rule.operator_negated {
                !result.matched
            } else {
                result.matched
            };
            // A SecAction has no variable, so there is nothing to report
            // as the match target.
            if matched {
                matches.push(RuleMatch {
                    captures: result.captures,
                    matched_variable: None,
                });
            }
            return Ok(());
        }

        // The targets no value of which can matter to the rule, up to the
        // first one that may, are passed over before anything is set up for
        // the rule; a rule none of whose targets can matter ends here. Each
        // is asked what the loop below asks of it (`rules_out_by_gate`), at
        // the same point: no value of the rule was visited before.
        // `first` when the caller found it already.
        let plan = planned.map(|planned| planned.plan);
        let first = match (first, planned.filter(|_| !self.widths.ungated)) {
            (Some(first), _) => first,
            (None, Some(planned)) => match self.first_target(rule, planned, values) {
                Some(first) => first,
                None => return Ok(()),
            },
            (None, None) => 0,
        };

        let context = RuleContext {
            vars: &self.vars,
            rule: Some(rule.vars_metadata()),
            web_app: self.ruleset.web_app_id(),
            document_tree: rule.operator_spec.name == crate::parser::OperatorName::ValidateDtd,
            xml_doc: Some(&self.xml_doc),
            xmlns: &rule.xmlns,
        };
        let resolver = VariableResolver::new(
            &self.request,
            &self.response,
            &self.tx,
            self.matched(),
            &self.captures,
        )
        .with_context(&context);

        // If the operator argument references runtime macros (e.g.
        // `@ge %{tx.inbound_anomaly_score_threshold}`), expand them against the
        // current TX state and recompile the operator so the comparison runs
        // against the resolved value. Otherwise use the precompiled operator,
        // which for an operand the engine cannot resolve is one that never
        // matches. The expansion waits for the first value: a rule whose
        // targets resolve to nothing never runs its operator.
        let expands_operand = !rule.operand_unresolvable && rule.operand_has_macro;
        let mut within_list = None;
        let mut dynamic_operator: Option<Option<Arc<dyn Operator>>> = None;
        // A numeric comparison is built in place rather than compiled.
        let mut numeric_operator: Option<Option<crate::operators::comparison::Numeric>> = None;

        // Apply transformations and match every value, as the resolver
        // produces it: no target's values are gathered first.
        //
        // Variables that resolve to nothing (e.g. an absent header) leave
        // nothing to test. ModSecurity does not run the operator when there
        // is no value to run it against, so the rule does not match --
        // including when the operator is negated. Reporting a negated
        // operator as a match there inverts "this variable is absent" into
        // "every request matches", which is how an unimplemented variable
        // turned CRS 920100 (`REQUEST_LINE "!@rx ..."`) into a rule that
        // denied all traffic. Absence is tested with `&VAR "@eq 0"`, which
        // always has a value, the count. The same holds for a rule whose
        // targets `ctl:` exclusions removed entirely.
        let too_short = plan.and_then(|plan| plan.too_short.as_ref());
        let chain = rule.transformations.id();
        let literal_slot = plan
            .and_then(|plan| plan.literal_slot)
            .and_then(|(group, slot)| Some((self.ruleset.chain_literals(group)?, slot)));
        // The rule's slot in the verdicts kept across requests, for a rule
        // whose verdict depends on nothing but the value (super::cross).
        let cross_slot = plan.and_then(|plan| plan.cross_slot);
        // The last value (by where the request holds it) the rule did not
        // match.
        let mut last_miss: Option<(usize, usize)> = None;
        // An argument that is one `%{tx.<key>}` expands to the variable's
        // first value, read where the shared variables hold it.
        let operand_tx = plan.and_then(|plan| plan.operand_tx.as_ref());
        let operand_value = |operand: &super::plan::OperandTx| {
            self.tx
                .values_at(&operand.lowered, operand.position(self.state))
                .first()
                .map_or("", String::as_str)
        };
        let mut test = |name: TargetName<'_>,
                        spec: &crate::parser::VariableSpec,
                        value: Cow<'_, str>,
                        cacheable: bool,
                        values: &mut ValueCache| {
            let operator: &dyn Operator = if !expands_operand {
                rule.operator.as_ref()
            } else if let Some(operand) = operand_tx
                .filter(|_| rule.operator_spec.name == crate::parser::OperatorName::Within)
            {
                within_list.get_or_insert_with(|| {
                    crate::operators::WithinList::new(operand_value(operand))
                })
            } else if let Some(numeric) = numeric_operator.get_or_insert_with(|| {
                use crate::parser::OperatorName::{Eq, Ge, Gt, Le, Lt};
                matches!(rule.operator_spec.name, Eq | Gt | Lt | Ge | Le)
                    .then(|| match operand_tx {
                        Some(operand) => crate::operators::comparison::Numeric::new(
                            rule.operator_spec.name,
                            operand_value(operand),
                        ),
                        None => {
                            let expanded =
                                self.expand_operator_macros(&rule.operator_spec.argument);
                            crate::operators::comparison::Numeric::new(
                                rule.operator_spec.name,
                                &expanded,
                            )
                        }
                    })
                    .flatten()
            }) {
                numeric.as_operator()
            } else {
                let compiled = dynamic_operator.get_or_insert_with(|| {
                    let expanded = self.expand_operator_macros(&rule.operator_spec.argument);
                    compile_operator(&OperatorSpec {
                        negated: rule.operator_spec.negated,
                        name: rule.operator_spec.name,
                        argument: expanded.into_owned(),
                    })
                    // An expanded argument can come from the request
                    // (`@rx %{request_headers.x}`), so it may not compile.
                    // ModSecurity v3 treats that as neither a match nor a
                    // mismatch: the rule does not fire, negated or not, and
                    // evaluation goes on (operators/rx.cc,
                    // owasp-modsecurity/ModSecurity#3123). Returning the
                    // error instead would end the phase, and the rules after
                    // this one, the blocking evaluation among them, would
                    // never run.
                    .map_err(|err| {
                        // MSC_PCRE_ERROR, and TX:MSC_PCRE_ERROR after the
                        // rule (v3's reportRegexCompileError).
                        self.vars.regex_error.set(true);
                        tracing::debug!(
                            rule_id = rule.id.as_deref().unwrap_or("-"),
                            error = %err,
                            "expanded operator argument does not compile; the rule does not match"
                        );
                    })
                    .ok()
                });
                match compiled.as_deref() {
                    Some(operator) => operator,
                    None => return,
                }
            };

            // What the operator made of the value, transformed: the match is
            // recorded with the variable's name and that text.
            // Whether the value matched (and was recorded).
            let mut record = |transformed: &str, result: crate::operators::OperatorResult| {
                if result.matched == rule.operator_negated {
                    return false;
                }
                // The classes `ctl:` treats apart matter only for a value that
                // matches with all of them (transaction::classed).
                if rule.operator_spec.name == OperatorName::DetectSemantic {
                    if let Some(classes) = self.classes_of(owner) {
                        let (first, last) = self.match_classed(
                            operator,
                            classes,
                            spec,
                            &name.rendered(),
                            transformed,
                            result,
                        );
                        for result in first.into_iter().chain(Some(last)) {
                            if result.matched != rule.operator_negated {
                                push_match(matches, fresh, &name, transformed, result);
                            }
                        }
                        // No miss, whatever was recorded.
                        return true;
                    }
                }
                push_match(matches, fresh, &name, transformed, result);
                true
            };

            // The operators the engine runs itself, tested for once per value.
            if matches!(
                rule.operator_spec.name,
                crate::parser::OperatorName::RestPath
                    | crate::parser::OperatorName::Rbl
                    | crate::parser::OperatorName::GeoLookup
                    | crate::parser::OperatorName::ValidateDtd
            ) {
                // `@restpath` reads the variable's value with the request's raw
                // target and stores what its placeholders took (ARGS_PATH).
                if let Some(rest_path) = (rule.operator_spec.name
                    == crate::parser::OperatorName::RestPath)
                    .then(|| operator.as_rest_path())
                    .flatten()
                {
                    let transformed = rule.transformations.apply(&value);
                    let found = rest_path.evaluate(
                        spec.name,
                        &transformed,
                        &self.request.uri_raw,
                        &self.request.method,
                    );
                    let result = match found {
                        Some(args) => {
                            self.pending_effects
                                .borrow_mut()
                                .extend(args.into_iter().map(|(k, v)| Effect::PathArgument(k, v)));
                            crate::operators::OperatorResult::whole(true, &transformed)
                        }
                        None => crate::operators::OperatorResult::no_match(),
                    };
                    record(&transformed, result);
                    return;
                }

                // `@rbl` asks the engine's resolver whether the value is listed
                // (as v3: no answer, no match; TX:0 the value with `capture`).
                if let Some(rbl) = (rule.operator_spec.name == crate::parser::OperatorName::Rbl)
                    .then(|| operator.as_rbl())
                    .flatten()
                {
                    let transformed = rule.transformations.apply(&value);
                    let listed = rbl
                        .query(&transformed, self.ruleset.httpbl_key())
                        .zip(self.ruleset.dns())
                        .is_some_and(|(name, dns)| dns.resolve_ipv4(&name).is_some());
                    let result = if listed {
                        crate::operators::OperatorResult::whole(true, &transformed)
                    } else {
                        crate::operators::OperatorResult::no_match()
                    };
                    record(&transformed, result);
                    return;
                }

                // `@geoLookup` finds the value, an address, in the
                // SecGeoLookupDb database and fills GEO (as v3: no database, no
                // match).
                if rule.operator_spec.name == crate::parser::OperatorName::GeoLookup {
                    let transformed = rule.transformations.apply(&value);
                    let found = self
                        .ruleset
                        .geo_db()
                        .and_then(|db| crate::operators::geo_lookup(db, &transformed));
                    let result = match found {
                        Some(fields) => {
                            self.pending_effects
                                .borrow_mut()
                                .extend(fields.into_iter().map(|(k, v)| Effect::Geo(k, v)));
                            crate::operators::OperatorResult::whole(true, &transformed)
                        }
                        None => crate::operators::OperatorResult::no_match(),
                    };
                    record(&transformed, result);
                    return;
                }

                // `@validateDTD` validates the XML document the body processor
                // read, whatever the value (as v3: no document, or one read
                // with an error, is a match).
                if let Some(dtd) = (rule.operator_spec.name
                    == crate::parser::OperatorName::ValidateDtd)
                    .then(|| operator.as_validate_dtd())
                    .flatten()
                {
                    let body = &self.request.body;
                    let document = self
                        .request
                        .xml_document
                        .then(|| body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body));
                    let result = if dtd.rejects(document) {
                        crate::operators::OperatorResult::whole(true, &value)
                    } else {
                        crate::operators::OperatorResult::no_match()
                    };
                    record(&value, result);
                    return;
                }
            }

            // A value the request holds is transformed once per chain in a
            // phase, and the profile of what that made of it answers the
            // operator's checks for every rule with the chain
            // (super::values).
            // A value the request holds that this rule found no match in
            // before (the same string, as a repeated argument name is) is
            // not tested again: its result is the same.
            let place = match &value {
                Cow::Borrowed(value) if cacheable => Some((value.as_ptr() as usize, value.len())),
                _ => None,
            };
            if place.is_some() && place == last_miss {
                return;
            }
            // The value's number in the cache, looked up once for what the
            // rule asks of it below; none when the cache is full.
            let held = match &value {
                Cow::Borrowed(value) if cacheable => values.held(value).map(|held| (held, *value)),
                _ => None,
            };
            // A value an earlier request held, which this rule did not match
            // then: the same bytes, the same verdict (super::cross).
            let cross = held.zip(cross_slot);
            if let Some(((held, value), slot)) = cross {
                if values.known_miss(held, value, slot) {
                    last_miss = place;
                    return;
                }
            }

            // multiMatch: see `match_stages`.
            if let (Some((held, value)), true) = (held, rule.multi_match) {
                match match_stages(values, held, value, rule, operator, too_short) {
                    Ok(Some((stage, result))) => {
                        record(values.get(stage, value).0, result);
                        return;
                    }
                    Ok(None) => {
                        last_miss = place;
                        if let Some(((held, value), slot)) = cross {
                            values.note_miss(held, value, slot);
                        }
                        return;
                    }
                    // The cache is full: every stage again, uncached.
                    Err(()) => {}
                }
            }

            if let (Some((held, value)), false) = (held, rule.multi_match) {
                let entry = match values.find(held, chain) {
                    Some(entry) => entry,
                    None => {
                        // A value the rule's regex cannot match whatever the
                        // transformations make of it is not transformed.
                        if let Some(bounds) = too_short {
                            let ruled_out = match values.untransformed(held, value) {
                                Some(profile) => bounds.rules_out_profile(profile),
                                None => bounds.rules_out(value.as_bytes()),
                            };
                            if ruled_out {
                                last_miss = place;
                                if let Some(((held, value), slot)) = cross {
                                    values.note_miss(held, value, slot);
                                }
                                return;
                            }
                        }
                        match values.transform(held, value, &rule.transformations) {
                            Ok(entry) => entry,
                            Err(transformed) => {
                                let result =
                                    operator.execute_for_rule(&transformed, rule.operator_negated);
                                if !record(&transformed, result) {
                                    last_miss = place;
                                    if let Some(((held, value), slot)) = cross {
                                        values.note_miss(held, value, slot);
                                    }
                                }
                                return;
                            }
                        }
                    }
                };
                // A rule whose regex needs a string the value does not hold
                // does not match (super::literals). The strings are looked
                // for once a rule's own checks leave the value in question.
                let profile = *values.get(entry, value).1;
                let ruled_out = operator.rules_out_profile(&profile)
                    || literal_slot.is_some_and(|(literals, slot)| {
                        !values.has_literal(entry, value, literals, slot)
                    });
                let (transformed, profile) = values.get(entry, value);
                let hit = record(
                    transformed,
                    if ruled_out {
                        crate::operators::OperatorResult::no_match()
                    } else {
                        operator.execute_profiled(transformed, rule.operator_negated, profile)
                    },
                );
                if !hit {
                    last_miss = place;
                    if let Some(((held, value), slot)) = cross {
                        values.note_miss(held, value, slot);
                    }
                }
                return;
            }

            // A value the rule's regex cannot match whatever the
            // transformations make of it is not transformed.
            if too_short.is_some_and(|bounds| bounds.rules_out(value.as_bytes())) {
                return;
            }

            // multiMatch: the operator at every stage of the pipeline, the
            // first stage that matches being the match (CRS 930110 finds
            // `..\` before t:cmdLine deletes the backslash)
            let (transformed, result) = if rule.multi_match {
                let Some(hit) = rule.transformations.find_stage(&value, |stage| {
                    let result = operator.execute_for_rule(stage, rule.operator_negated);
                    (result.matched != rule.operator_negated).then_some(result)
                }) else {
                    return;
                };
                hit
            } else {
                let transformed = rule.transformations.apply(&value);
                let result = operator.execute_for_rule(&transformed, rule.operator_negated);
                (transformed, result)
            };
            record(&transformed, result);
        };

        // A spec in count mode (`&VAR`) contributes the *number* of matching
        // values as a single value — 0 when the variable is absent — rather
        // than the values themselves. This matches ModSecurity's `&VARIABLE`
        // semantics and is what CRS's `SecRule &TX:x "@eq 0"` initialization
        // relies on.
        //
        // ctl:ruleRemoveTargetById, ByTag and ByMsg drop individual targets
        // from this rule for this transaction; a chain's links are named by
        // its starter (`owner`), as Coraza names them. The checks are hoisted
        // so rules with no exclusion -- effectively all of them -- pay one
        // comparison rather than a scan per variable.
        let owner_msg = owner.metadata.msg.as_deref();
        let removes = self.controls.removes_targets();
        let filter_by_id = removes && self.controls.has_target_removals(owner.id.as_deref());
        let filter_by_tag = removes
            && self.controls.may_remove_targets_by_tag(owner.tag_bloom)
            && self.controls.has_tag_target_removals(owner.tags());
        let filter_by_msg = removes && self.controls.has_msg_target_removals(owner_msg);
        let rule_has_removals = filter_by_id || filter_by_tag || filter_by_msg;

        for (position, spec) in rule.variables.iter().enumerate().skip(first) {
            // An exclusion reduces the count, which is what a rule like
            // `SecRule &ARGS:x "@eq 0"` is asking about.
            let mut count = 0usize;
            // A target no value of which can matter is passed over: by the
            // presence and widths of the request's collections, before its
            // values are transformed by what earlier requests showed of
            // them (super::cross), or by what the values hold together. The
            // first target that may matter was found above.
            if position > first
                && planned.is_some_and(|planned| {
                    planned
                        .gates
                        .get(position)
                        .is_some_and(|gate| self.rules_out_by_gate(rule, planned, gate, values))
                })
            {
                continue;
            }
            // An exclusion names one variable, so it can only take values of
            // a target with that variable: the others are not filtered.
            // One naming the variable whole leaves no value to look at.
            let filter_targets = rule_has_removals
                && self.controls.removes_from_variable(
                    owner.id.as_deref(),
                    owner.tags(),
                    owner_msg,
                    spec,
                );
            let removed = filter_targets
                && self.controls.removes_variable(
                    owner.id.as_deref(),
                    owner.tags(),
                    owner_msg,
                    spec,
                );
            let cacheable = chain != 0 && super::values::holds_request_data(spec.name);
            let each = |name: ResolvedName<'_>, value: Cow<'_, str>| {
                // Rendered only for a target a `ctl:` exclusion can concern.
                if filter_targets && self.removes_value(owner, spec, &name.rendered()) {
                    return;
                }
                if spec.count_mode {
                    count += 1;
                } else {
                    test(TargetName::Value(name), spec, value, cacheable, values);
                }
            };
            // A target the plan prepared is read where the plan says; the
            // resolver finds any other, and every target without a plan.
            match plan.map(|plan| plan.target(position)) {
                _ if removed => {}
                Some(TargetPlan::TxKey {
                    key,
                    lowered,
                    positions,
                }) => resolver.visit_tx_key(
                    key,
                    lowered,
                    positions.get(self.state).copied().flatten(),
                    each,
                ),
                Some(TargetPlan::TxRegex { pattern, positions }) => resolver.visit_tx_regex(
                    spec,
                    pattern,
                    positions.get(self.state).map_or(&[], |positions| positions),
                    self.ruleset
                        .initial_state(self.state)
                        .map(|state| state.tx()),
                    each,
                ),
                Some(TargetPlan::HeaderKey { key, lowered }) => {
                    resolver.visit_header_key(key, lowered, each)
                }
                Some(TargetPlan::Resolver) | None => resolver.visit(spec, each),
            }
            if spec.count_mode {
                let mut digits = [0u8; 20];
                test(
                    TargetName::Count(spec),
                    spec,
                    Cow::Borrowed(decimal(count, &mut digits)),
                    false,
                    values,
                );
            }
        }

        Ok(())
    }

    /// Whether no value of the target of `rule` whose gate is `gate` can
    /// matter to the rule, by what `plan` and the phase know of it
    /// ([`Gate`](super::plan::Gate)):
    /// - the presence and widths of the request's collections;
    /// - a target all of whose values earlier requests showed this rule does
    ///   not match, by what the values were shown together (super::cross);
    /// - a rule that no value of the target can match, by what the values
    ///   hold together: its operator's checks of the values' profiles, and
    ///   the strings its regex needs (super::literals). A negated one would
    ///   match every value, and a count counts them.
    #[inline]
    fn rules_out_by_gate(
        &self,
        rule: &CompiledRule,
        planned: &Planned<'_>,
        gate: &super::plan::Gate,
        values: &mut ValueCache,
    ) -> bool {
        planned.head.rules_out_gate(gate, &self.widths)
            || !self.widths.ungated
                && gate.by_misses()
                && self.rules_out_by_values(rule, planned.plan, gate, values)
    }

    /// The first target of `rule` that may matter, by its gates.
    #[inline(always)]
    fn first_target(
        &self,
        rule: &CompiledRule,
        planned: &Planned<'_>,
        values: &mut ValueCache,
    ) -> Option<usize> {
        planned
            .gates
            .iter()
            .position(|gate| !self.rules_out_by_gate(rule, planned, gate, values))
    }

    /// Whether the transaction holds none of the keys of a rule whose targets
    /// are all `TX:key`s ([`RuleHead::tx_keys`]): with no value, no operator
    /// runs, a negated one included.
    #[inline(never)]
    fn tx_keys_unset(&self, plan: &RulePlan, targets: usize) -> bool {
        (0..targets).all(|at| {
            matches!(
                plan.target(at),
                TargetPlan::TxKey { lowered, positions, .. }
                    if self
                        .tx
                        .values_at(lowered, positions.get(self.state).copied().flatten())
                        .is_empty()
            )
        })
    }

    /// [`rules_out_by_gate`](Self::rules_out_by_gate), by what the phase
    /// knows of the target's values: out of line, as most targets are
    /// settled by the request's collections.
    #[inline(never)]
    fn rules_out_by_values(
        &self,
        rule: &CompiledRule,
        plan: &RulePlan,
        gate: &super::plan::Gate,
        values: &mut ValueCache,
    ) -> bool {
        // Every value of the variable, for the first rule to ask in a phase.
        let visit = |visit: &mut dyn FnMut(Cow<'_, str>)| {
            let context = RuleContext {
                vars: &self.vars,
                rule: Some(rule.vars_metadata()),
                web_app: self.ruleset.web_app_id(),
                document_tree: rule.operator_spec.name == crate::parser::OperatorName::ValidateDtd,
                xml_doc: Some(&self.xml_doc),
                xmlns: &rule.xmlns,
            };
            VariableResolver::new(
                &self.request,
                &self.response,
                &self.tx,
                self.matched(),
                &self.captures,
            )
            .with_context(&context)
            .visit_all(gate.variable, |_, value| visit(value));
        };
        if let Some(slot) = plan.cross_slot {
            if values.every_value_missed(gate.variable, slot, visit) {
                return true;
            }
        }
        if !gate.by_summary() {
            return false;
        }
        let literal_slot = plan
            .literal_slot
            .and_then(|(group, slot)| Some((self.ruleset.chain_literals(group)?, slot)));
        let summary = values.summary(
            gate.variable,
            gate.union,
            &rule.transformations,
            literal_slot.map(|(literals, _)| literals),
            visit,
        );
        summary.is_some_and(|summary| {
            literal_slot.is_some_and(|(_, slot)| !summary.holds(slot))
                || summary
                    .profile
                    .is_some_and(|profile| rule.operator.rules_out_profile(profile))
        })
    }

    /// Whether a `ctl:` target removal by the id, a tag or the message of
    /// `owner` (a rule, or the starter of the chain a link is in) takes the
    /// value named `name` of target `spec`.
    #[inline(never)]
    pub(super) fn removes_value(
        &self,
        owner: &CompiledRule,
        spec: &VariableSpec,
        name: &str,
    ) -> bool {
        let controls = &self.controls;
        controls.is_target_removed(owner.id.as_deref(), spec, name)
            || controls.may_remove_targets_by_tag(owner.tag_bloom)
                && controls.is_target_removed_by_tag(owner.tags(), spec, name)
            || controls.is_target_removed_by_msg(owner.metadata.msg.as_deref(), spec, name)
    }
}

/// Record a value's match: the variable's name and value (transformed), and
/// the portion of it the operator hit.
#[inline(always)]
fn push_match(
    matches: &mut Vec<RuleMatch>,
    fresh: &mut wafi_common::arena::TextArena,
    name: &TargetName<'_>,
    transformed: &str,
    result: crate::operators::OperatorResult,
) {
    // ModSecurity's MATCHED_VAR is the *variable's* value,
    // not the portion the operator hit. The portion is
    // reported separately, since an audit log wants both:
    // the value to judge the match, the portion to see
    // what triggered it. A portion that is the whole value
    // (a comparison, `@rx ^.*$`) is that text, made once.
    let (value, portion) = match (result.matched_value, result.matched_range) {
        (Some(portion), _) if portion == transformed => (Text::Own(portion), Portion::Value),
        (Some(portion), _) => (
            Text::copy(fresh, transformed),
            Portion::Part(Text::Own(portion)),
        ),
        // Where it is in the value, which the operator did
        // not copy.
        (None, Some((0, end))) if end == transformed.len() => {
            (Text::copy(fresh, transformed), Portion::Value)
        }
        (None, Some((start, end))) => {
            let part = transformed.get(start..end);
            debug_assert!(part.is_some(), "a range of the value");
            let part = Text::copy(fresh, part.unwrap_or_default());
            (Text::copy(fresh, transformed), Portion::Part(part))
        }
        (None, None) => (Text::copy(fresh, transformed), Portion::None),
    };
    let matched = MatchedVariable {
        name: name.text(fresh),
        value,
        portion,
    };
    matches.push(RuleMatch {
        captures: result.captures,
        matched_variable: Some(matched),
    });
}

/// The first stage of `value` at which `rule`'s `operator` (with the rule's
/// negation) matches, a `multiMatch` rule's match, as
/// `TransformationPipeline::find_stage` finds it: the value before any
/// transformation, then after each transformation that changed it. Each
/// stage is the entry of the chain of the transformations so far
/// (`CompiledRule::stage_pipelines`), made from the stage before and kept for
/// the other rules with that chain. The entry of the stage that matched and
/// the operator's result; `Err` when the cache is full.
#[inline(never)]
fn match_stages(
    values: &mut ValueCache,
    held: super::values::Held,
    value: &str,
    rule: &CompiledRule,
    operator: &dyn Operator,
    too_short: Option<&super::plan::TooShort>,
) -> std::result::Result<Option<(usize, crate::operators::OperatorResult)>, ()> {
    if too_short.is_some_and(|bounds| {
        values
            .untransformed(held, value)
            .is_some_and(|profile| bounds.rules_out_profile(profile))
    }) {
        return Ok(None);
    }
    let mut stage = values.untransformed_entry(held, value).ok_or(())?;
    let mut changed = true;
    let mut stages = rule
        .stage_pipelines
        .get(1..)
        .unwrap_or_default()
        .iter()
        .map(TransformationPipeline::id)
        .zip(rule.transformations.transformations());
    // The shortest value the operator can match, when a value too short
    // means no match (not for a negated operator, where it means a hit).
    let mut consumed = 0;
    let min_len = if rule.operator_negated {
        0
    } else {
        operator.minimum_match_len()
    };
    loop {
        if changed {
            let (text, profile) = values.get(stage, value);
            // A stage holding none of the strings the operator needs is
            // not searched.
            let result = if operator.rules_out_profile(profile)
                || operator.rules_out_bytes(&profile.bytes(text))
            {
                crate::operators::OperatorResult::no_match()
            } else {
                operator.execute_profiled(text, rule.operator_negated, profile)
            };
            if result.matched != rule.operator_negated {
                return Ok(Some((stage, result)));
            }
        }
        // No stage left can match once the next transformation makes the
        // value shorter than any match and none after it lengthens it
        // (`Transformation::max_len`): a short value is not base64-decoded
        // for a regex that needs more.
        if min_len > 0 {
            let len = values.get(stage, value).1.len();
            let rest = rule.transformations.transformations().skip(consumed);
            if rest_cannot_match(len, rest, min_len) {
                return Ok(None);
            }
        }
        let Some((chain, transformation)) = stages.next() else {
            return Ok(None);
        };
        consumed += 1;
        let (next, stage_changed) = values
            .derive(held, value, stage, chain, transformation)
            .ok_or(())?;
        changed = stage_changed;
        stage = next;
    }
}

/// Whether no value the transformations `rest` make, one after another, of a
/// value of `len` bytes can be `min_len` bytes long: the first makes it
/// shorter than that, and none after it makes a value longer.
fn rest_cannot_match<'t>(
    len: usize,
    mut rest: impl Iterator<Item = &'t dyn crate::transformations::Transformation>,
    min_len: usize,
) -> bool {
    let Some(first) = rest.next() else {
        return false;
    };
    first
        .max_len(len)
        .is_some_and(|bound| bound < min_len && rest.all(|t| t.max_len(bound).is_some()))
}
