//! The state the leading rules of phase 1 leave behind when they read
//! nothing of the request, worked out once when the ruleset loads.
//!
//! CRS opens phase 1 with rules such as `SecAction "setvar:tx.x=1"` and
//! `SecRule &TX:x "@eq 0" "setvar:tx.x=1"`. `TX` is empty when a transaction
//! starts, so those rules match the same way and leave the same variables,
//! matched rules and messages behind in every transaction. The engine runs
//! them once at load, with the interpreter that would run them for a request,
//! and a transaction that starts with nothing in it takes the result over.
//!
//! Configurations put rules of the request among them: ModSecurity's
//! recommended settings open with the rules that choose the XML and JSON body
//! processors, and a site's own tuning may come between `crs-setup.conf` and
//! the rules. A rule that neither reads nor writes `TX`, nor jumps, nor
//! intervenes ([`independent`]) cannot change what the `TX` rules do, nor
//! they what it does, so they are prepared around it: the prepared rules form
//! runs ([`Segment`]) between such rules, a transaction runs those rules
//! itself and takes each run's records over where the run begins, so every
//! record keeps its place.
//!
//! A rule that only removes rules or targets (`ctl:ruleRemove…`) is
//! prepared as well: the rules prepared after it run without what it
//! removed, and a transaction takes its removals over with its run. A rule of
//! the request whose removals concern no rule that could be prepared is
//! independent too, so a site's exclusions, written before a rule set's
//! initialization, leave that initialization prepared.
//!
//! Rules of a preset (super::super::ruleset::PRESET_TAG) are prepared for
//! that preset alone: the ruleset prepares a state for transactions of no
//! preset and one for each preset, and each treats the other presets' rules
//! as absent.

use super::record::{DataRecord, MessageRecord, Portion, RuleAt};
use super::{OpenRecord, Transaction};
use crate::actions::{DisruptiveOutcome, FlowOutcome, SetVarOperation};
use crate::engine::control::{CtlDirective, TransactionControls};
use crate::engine::operand_macro;
use crate::engine::phase::Phase;
use crate::engine::plan::PhaseHeads;
use crate::engine::ruleset::CompiledRule;
use crate::engine::text::Text;
use crate::engine::values::ValueCache;
use crate::parser::{OperatorName, VariableName};
use crate::variables::HashMapCollection;
use std::sync::Arc;

/// A run of prepared rules, rules `start..end` of phase 1, with where the
/// records of the runs up to it end.
#[derive(Debug, Clone, Copy)]
struct Segment {
    start: usize,
    end: usize,
    rules_to: usize,
    messages_to: usize,
    data_to: usize,
    controls_to: usize,
}

/// What a transaction holds once the leading rules of phase 1 have run.
pub(in crate::engine) struct InitialState {
    /// The runs of prepared rules, in order: where each is in phase 1 and
    /// where its records end in `matched_rules`, `messages` and
    /// `matched_data`.
    segments: Vec<Segment>,
    tx: Arc<HashMapCollection>,
    /// The capture slots `tx` holds, a bit for each.
    capture_slots: u16,
    matched_rules: Vec<RuleAt>,
    /// Detached from the arena of the transaction that made them.
    matched_vars: Vec<(Text, Text)>,
    messages: Vec<MessageRecord>,
    captures: Vec<String>,
    pub(super) matched_data: Vec<DataRecord>,
    /// The `ctl:` removals of the prepared rules that matched, in order.
    controls: Vec<CtlDirective>,
    /// How many rules were prepared.
    prepared: usize,
    /// Whether the last record still waits for its variable and value.
    open_record: Option<OpenRecord>,
}

impl InitialState {
    /// Run the leading rules of `rules`, the rules of phase 1, for as long as
    /// they read only `TX`, and keep what they leave behind, for a
    /// transaction of `preset` (the rules of other presets are not its
    /// rules). `None` when the first rule already reads more.
    pub(in crate::engine) fn prepare(rules: &[CompiledRule], preset: Option<u16>) -> Option<Self> {
        // The rules are handed over directly, so the transaction's own
        // ruleset stays empty. Its default status goes unused: no rule that
        // can intervene is run here once it matches.
        let mut scratch = Transaction::with_preset(Arc::default(), 0, preset);
        let mut open_record = None;
        let mut count = 0;
        let mut segments: Vec<Segment> = Vec::new();
        let mut controls = Vec::new();
        let mut matches = Vec::new();
        let mut values = ValueCache::default();
        let mut fresh = crate::engine::text::arena();
        // The rules run here without plans.
        let heads = PhaseHeads::new(rules, &[]);
        let mine = |rule: &CompiledRule| rule.preset.is_none() || rule.preset == preset;
        let mut index = 0;
        while let Some(rule) = rules.get(index) {
            if !mine(rule) {
                // Not this transaction's rule: a run goes on over it.
                if let Some(segment) = segments.last_mut().filter(|run| run.end == index) {
                    segment.end = index + 1;
                }
                index += 1;
                continue;
            }
            if !decides_on_tx(rule) {
                // A rule of the request that cannot affect the prepared
                // rules, nor they it, is left to the transaction, with the
                // links of its chain.
                let end = chain_end(rules, index);
                if independent(&rules[index..=end], &rules[end + 1..], preset) {
                    index = end + 1;
                    continue;
                }
                break;
            }
            // A rule an earlier one removed does not run, whatever it does.
            let removed = scratch.controls.removes_rules()
                && scratch.controls.removes_rule(
                    rule.id_number,
                    rule.tag_bloom,
                    || rule.tags(),
                    || rule.metadata.msg.as_deref(),
                );
            // A rule whose action is replaced is left to the transaction.
            if !removed
                && scratch.controls.has_rule_actions()
                && scratch
                    .controls
                    .rule_action(rule.id_number, rule.metadata.severity.is_some(), || {
                        rule.tags()
                    })
                    .is_some()
            {
                break;
            }
            // A rule that does not match does nothing, whatever its actions.
            matches.clear();
            fresh.reset();
            if !removed {
                if scratch
                    .evaluate_rule(
                        rule,
                        rule,
                        None,
                        None,
                        (&mut matches, &mut fresh),
                        &mut values,
                    )
                    .is_err()
                {
                    break;
                }
                if !matches.is_empty() && !acts_on_tx(rule) {
                    if independent(std::slice::from_ref(rule), &rules[index + 1..], preset) {
                        index += 1;
                        continue;
                    }
                    break;
                }
            }
            // One rule at a time: none of them is part of a chain or jumps,
            // so the interpreter carries nothing from one to the next but
            // the transaction and the open record.
            scratch
                .run_rules_from(
                    &rules[..index + 1],
                    &[],
                    &heads,
                    index,
                    Phase::RequestHeaders,
                    &mut open_record,
                    &mut values,
                    None,
                )
                .ok()?;
            if !removed {
                if !matches.is_empty() {
                    controls.extend(rule.on_match.control_ops.iter().map(CtlDirective::parse));
                }
                count += 1;
            }
            match segments.last_mut() {
                Some(segment) if segment.end == index => segment.end = index + 1,
                _ => segments.push(Segment {
                    start: index,
                    end: index + 1,
                    rules_to: 0,
                    messages_to: 0,
                    data_to: 0,
                    controls_to: 0,
                }),
            }
            let segment = segments.last_mut().expect("just pushed");
            segment.rules_to = scratch.matched_rules.pending_len();
            segment.messages_to = scratch.messages.pending_len();
            segment.data_to = scratch.matched_data.len();
            segment.controls_to = controls.len();
            index += 1;
        }
        if count == 0 {
            return None;
        }
        let (tx, capture_slots) = scratch.tx.into_shared();
        let mut matched_data = scratch.matched_data.take_owned();
        // Their texts outlive the transaction that made them.
        let texts = &scratch.texts;
        for record in &mut matched_data {
            record.variable.detach(texts);
            record.value.detach(texts);
            if let Portion::Part(part) = &mut record.matched_portion {
                part.detach(texts);
            }
        }
        for (name, value) in &mut scratch.matched_vars {
            name.detach(texts);
            value.detach(texts);
        }
        // The open last record's value is filled in later, by the
        // transaction: a portion that is that value is copied now, so that
        // the record reads the same however soon it is published.
        if let (Some(OpenRecord::Recorded(at)), Some((_, value))) =
            (open_record, scratch.matched_vars.first())
        {
            if let Some(record) = matched_data.get_mut(at) {
                if matches!(record.matched_portion, Portion::Value) {
                    record.matched_portion = Portion::Part(Text::Own(value.get(texts).to_owned()));
                }
            }
        }
        Some(Self {
            segments,
            tx,
            capture_slots,
            matched_rules: scratch.matched_rules.into_pending(),
            matched_vars: scratch.matched_vars,
            messages: scratch.messages.into_pending(),
            captures: scratch.captures,
            matched_data,
            controls,
            prepared: count,
            open_record,
        })
    }

    /// The `TX` variables a transaction that takes this state over shares.
    pub(in crate::engine) fn tx(&self) -> &HashMapCollection {
        &self.tx
    }

    /// How many rules of phase 1 this stands for (a diagnostic: a rule that
    /// reads the request and writes `TX` before a rule set's initialization
    /// cuts it short).
    pub(in crate::engine) fn prepared_rules(&self) -> usize {
        self.prepared
    }

    /// The run of prepared rules that begins with rule `index` of phase 1,
    /// if one does: `segment` is the first run not yet taken over.
    #[inline]
    pub(super) fn segment_at(&self, segment: usize, index: usize) -> Option<usize> {
        self.segments
            .get(segment)
            .is_some_and(|run| run.start == index)
            .then_some(segment)
    }

    /// Take run `segment` over into `transaction`, which has run every rule
    /// of phase 1 before it (rules [`independent`] of the prepared ones) and
    /// none of the prepared ones: their records go after the transaction's,
    /// and the first run brings `TX`, which those rules leave untouched.
    /// Returns the index of the rule phase 1 goes on with.
    pub(super) fn splice(
        &self,
        segment: usize,
        transaction: &mut Transaction,
        open_record: &mut Option<OpenRecord>,
    ) -> usize {
        let run = self.segments[segment];
        let (rules_from, messages_from, data_from, controls_from) = match segment {
            0 => (0, 0, 0, 0),
            _ => {
                let before = self.segments[segment - 1];
                (
                    before.rules_to,
                    before.messages_to,
                    before.data_to,
                    before.controls_to,
                )
            }
        };
        let last = segment + 1 == self.segments.len();
        // The last record of an earlier run was completed when the run after
        // it began, as the rule after it in a transaction completes it.
        let open = last && self.open_record.is_some();
        if segment == 0 {
            transaction.tx.share(&self.tx, self.capture_slots);
            transaction.captures.clone_from(&self.captures);
        }
        for control in &self.controls[controls_from..run.controls_to] {
            transaction.apply_control(control.clone());
        }
        let ruleset = Arc::clone(&transaction.ruleset);
        transaction
            .matched_rules
            .extend(&self.matched_rules[rules_from..run.rules_to], &ruleset);
        transaction
            .messages
            .extend(&self.messages[messages_from..run.messages_to], &ruleset);
        if segment == 0 && transaction.matched_data.is_empty() {
            // The records lead: the transaction shares them with the
            // ruleset, all but an open last one.
            let records = &self.matched_data[data_from..run.data_to];
            transaction.matched_data.restore(records, open);
        } else {
            // Shared as well, after the transaction's own.
            transaction.matched_data.append_initial(
                data_from..run.data_to,
                open,
                &ruleset,
                &transaction.texts,
            );
        }
        if open {
            *open_record = Some(OpenRecord::Recorded(transaction.matched_data.len() - 1));
            transaction.matched_vars.clone_from(&self.matched_vars);
        } else {
            *open_record = None;
            transaction.matched_vars.clear();
        }
        run.end
    }
}

/// The last link of the chain that starts at `index` (`index` itself for a
/// rule that is no chain).
fn chain_end(rules: &[CompiledRule], mut index: usize) -> usize {
    while index + 1 < rules.len() && rules[index].chain_next.is_some() {
        index += 1;
    }
    index
}

/// Whether `chain`, a rule or a chain's links, can run before, among or
/// after the prepared rules without changing what they do or they what it
/// does: no link reads `TX` (not even through a macro, which would read `TX`
/// as it stood at the rule), or writes any (no `setvar`, no capture), the
/// chain takes every rule after it in turn (no jump or intervention), and
/// its `ctl:`s only choose how the body is read, remove targets other than
/// `TX` from rules, which the prepared rules, whose targets are `TX`, do not
/// notice, or remove rules or targets that are none of the rules after it
/// (`later`) that could be prepared for `preset`.
fn independent(chain: &[CompiledRule], later: &[CompiledRule], preset: Option<u16>) -> bool {
    let mut removals = TransactionControls::default();
    let mut removes = false;
    let last = chain.len() - 1;
    for (link, rule) in chain.iter().enumerate() {
        if !link_independent(rule, link < last) {
            return false;
        }
        for ctl in &rule.on_match.control_ops {
            let directive = CtlDirective::parse(ctl);
            // A rule action changes what later rules do when they match.
            if matches!(
                directive,
                CtlDirective::RuleActionById(..) | CtlDirective::RuleActionByTag(..)
            ) {
                return false;
            }
            if removes_tx_rules(&directive) {
                removals.apply(directive);
                removes = true;
            }
        }
    }
    !removes
        || !later
            .iter()
            .filter(|rule| rule.preset.is_none() || rule.preset == preset)
            .filter(|rule| decides_on_tx(rule))
            .any(|rule| {
                let msg = rule.metadata.msg.as_deref();
                removals.removes_rule(rule.id_number, rule.tag_bloom, || rule.tags(), || msg)
                    || removals.removes_targets()
                        && (removals.has_target_removals(rule.id.as_deref())
                            || removals.has_tag_target_removals(rule.tags())
                            || removals.has_msg_target_removals(msg))
            })
}

/// Whether `directive` removes rules, or `TX` targets from rules: what can
/// change the prepared rules.
fn removes_tx_rules(directive: &CtlDirective) -> bool {
    match directive {
        CtlDirective::RuleRemoveById(_)
        | CtlDirective::RuleRemoveByTag(_)
        | CtlDirective::RuleRemoveByMsg(_) => true,
        CtlDirective::RuleRemoveTargetById { target, .. }
        | CtlDirective::RuleRemoveTargetByTag { target, .. }
        | CtlDirective::RuleRemoveTargetByMsg { target, .. } => {
            crate::parser::parse_single_variable(target)
                .is_ok_and(|spec| spec.name == VariableName::Tx)
        }
        _ => false,
    }
}

/// Whether a removal's target, if it has one, is one the engine can parse
/// and matches without a search that can end without an answer (which sets
/// MSC_PCRE_ERROR in `TX`).
fn plain_removal(directive: &CtlDirective) -> bool {
    match directive {
        CtlDirective::RuleRemoveById(_)
        | CtlDirective::RuleRemoveByTag(_)
        | CtlDirective::RuleRemoveByMsg(_)
        | CtlDirective::RuleActionById(..)
        | CtlDirective::RuleActionByTag(..)
        | CtlDirective::RuleActionKeep(_)
        | CtlDirective::RuleActionRecordOnly(_) => true,
        CtlDirective::RuleRemoveTargetById { target, .. }
        | CtlDirective::RuleRemoveTargetByTag { target, .. }
        | CtlDirective::RuleRemoveTargetByMsg { target, .. } => {
            crate::parser::parse_single_variable(target).is_ok_and(|spec| {
                !matches!(
                    &spec.selection,
                    Some(crate::parser::Selection::Regex(re)) if re.backtracks()
                ) && spec.exclusions.iter().all(|ex| !ex.backtracks())
            })
        }
        _ => false,
    }
}

/// [`independent`] for one rule, a link of a chain when `chained` (which
/// goes on to the next link when it matches) or a chain's last link or a
/// rule on its own; its removals are left to the caller.
fn link_independent(rule: &CompiledRule, chained: bool) -> bool {
    let on_match = &rule.on_match;
    let no_macro = |text: &str| !text.contains("%{");
    rule.is_chain == chained
        && (rule.chain_next.is_some() == chained)
        && rule.variables.iter().all(|spec| {
            // TX, and what earlier rules matched or how severe they were.
            !matches!(
                spec.name,
                VariableName::Tx
                    | VariableName::MatchedVar
                    | VariableName::MatchedVars
                    | VariableName::MatchedVarName
                    | VariableName::MatchedVarsNames
                    | VariableName::HighestSeverity
            )
        })
        && no_macro(&rule.operator_spec.argument)
        && !rule.operand_has_macro
        // A regex search that ends without an answer sets MSC_PCRE_ERROR in
        // TX: a pattern on the backtracking matcher, as operator or key.
        && !rule.operator.may_report_regex_error()
        && rule.variables.iter().all(|spec| {
            !matches!(&spec.selection, Some(crate::parser::Selection::Regex(re)) if re.backtracks())
                && spec.exclusions.iter().all(|exclusion| !exclusion.backtracks())
        })
        && !rule.actions.iter().any(|a| {
            matches!(
                a,
                crate::parser::Action::Data(crate::parser::DataAction::Capture)
            )
        })
        && on_match.setvar_ops.is_empty()
        && rule.full_match_setvars.is_empty()
        && on_match.env_ops.is_empty()
        && on_match.collection_ops.is_empty()
        && on_match.flow == if chained { FlowOutcome::Chain } else { FlowOutcome::Continue }
        && matches!(on_match.disruptive, None | Some(DisruptiveOutcome::Pass))
        && [&rule.metadata.msg, &rule.metadata.logdata]
            .into_iter()
            .flatten()
            .all(|text| no_macro(text))
        && on_match.control_ops.iter().all(|ctl| {
            no_macro(&ctl.value)
                && match CtlDirective::parse(ctl) {
                    CtlDirective::RequestBodyProcessor(_)
                    | CtlDirective::ForceRequestBodyVariable(_)
                    | CtlDirective::RequestBodyAccess(_) => true,
                    removal => plain_removal(&removal),
                }
        })
}

/// Whether `rule` matches or not depends on nothing but `TX` and the rule
/// itself: its targets are `TX`, the macros of its operand are
/// `%{tx.<name>}`, and its operator only compares its argument with the
/// value. A chain is left to the interpreter.
fn decides_on_tx(rule: &CompiledRule) -> bool {
    !rule.is_chain
        && rule.chain_next.is_none()
        && rule
            .variables
            .iter()
            .all(|spec| spec.name == VariableName::Tx && spec.exclusions.is_empty())
        && compares_its_argument(rule.operator_spec.name)
        && !rule.operand_unresolvable
        && operand_macro::reads_only_tx(&rule.operator_spec.argument)
}

/// Whether a match of `rule` reads and writes nothing but `TX`, and leaves
/// the rules after it to run in order: it may set `TX` variables, capture and
/// log, and remove rules or targets. Any other `ctl:`, a jump, an action that
/// can intervene, and a macro of the request in a `setvar` or in the logged
/// message are not that.
fn acts_on_tx(rule: &CompiledRule) -> bool {
    let on_match = &rule.on_match;
    let only_tx = operand_macro::reads_only_tx;
    // `@restpath` and `@geoLookup` store into ARGS_PATH and GEO.
    !matches!(
        rule.operator_spec.name,
        crate::parser::OperatorName::RestPath | crate::parser::OperatorName::GeoLookup
    )
        // Removals are taken over with the run (InitialState::splice), and
        // the rules prepared after this one run without what they remove.
        && on_match.control_ops.iter().all(|ctl| {
            !ctl.value.contains("%{") && plain_removal(&CtlDirective::parse(ctl))
        })
        && on_match.env_ops.is_empty()
        // initcol, setsid, expirevar: persistent collections, not TX.
        && on_match.collection_ops.is_empty()
        // sanitise* modifies Transaction::sanitise for audit-log redaction.
        && on_match.sanitise_ops.is_empty()
        // HIGHEST_SEVERITY is transaction state too.
        && rule.metadata.severity.is_none()
        && rule.full_match_setvars.is_empty()
        && on_match.flow == FlowOutcome::Continue
        && matches!(on_match.disruptive, None | Some(DisruptiveOutcome::Pass))
        && on_match.setvar_ops.iter().all(|op| {
            op.collection.eq_ignore_ascii_case("tx")
                && only_tx(&op.name)
                && match &op.operation {
                    SetVarOperation::Macro(raw) => only_tx(raw),
                    _ => true,
                }
        })
        && (rule.metadata.nolog
            || [&rule.metadata.msg, &rule.metadata.logdata]
                .into_iter()
                .flatten()
                .all(|text| only_tx(text)))
}

/// Whether the operator's result is a function of its argument and the value
/// alone: no file, no lookup, no state of its own.
fn compares_its_argument(operator: OperatorName) -> bool {
    use OperatorName::*;
    matches!(
        operator,
        Rx | Pm
            | StreQ
            | Contains
            | ContainsWord
            | BeginsWith
            | EndsWith
            | Within
            | StrMatch
            | Eq
            | Ne
            | Gt
            | Ge
            | Lt
            | Le
            | NoMatch
            | UnconditionalMatch
    )
}

#[cfg(test)]
mod tests {
    use crate::engine::ruleset::CompiledRuleset;

    /// How many leading rules of phase 1 the ruleset prepared.
    fn prepared(rules: &str) -> usize {
        CompiledRuleset::from_string(rules)
            .expect("rules load")
            .initial_state(0)
            .map_or(0, |initial| initial.prepared_rules())
    }

    const SETUP: &str = "SecAction \"id:1,phase:1,pass,nolog,setvar:'tx.a=1'\"\n";

    /// `SETUP`, then `rule`, then a rule that could be prepared.
    fn after_setup(rule: &str) -> usize {
        prepared(&format!(
            "{SETUP}{rule}\nSecAction \"id:90,phase:1,pass,nolog,setvar:'tx.z=1'\""
        ))
    }

    #[test]
    fn rules_that_read_and_write_only_tx_are_prepared() {
        for rule in [
            r#"SecAction "id:2,phase:1,pass,log,msg:'setup %{tx.a}',logdata:'%{TX.a}',tag:'t',setvar:'tx.b=%{tx.a}'""#,
            r#"SecAction "id:2,phase:1,nolog,setvar:'tx.b=+1',setvar:'!tx.a',setvar:'tx.c_%{tx.a}=-%{tx.b}'""#,
            r#"SecRule &TX:b "@eq 0" "id:2,phase:1,pass,nolog,setvar:'tx.b=1'""#,
            r#"SecRule TX:a|TX:/^b/|&TX "@rx ^(\d)$" "id:2,phase:1,pass,nolog,capture,t:trim,multiMatch""#,
            r#"SecRule TX:a "!@lt %{tx.a}" "id:2,phase:1,pass,nolog""#,
            r#"SecRule TX "@pm 1 2" "phase:1,pass,nolog""#,
            r#"SecRule TX:a "@eq 1" "id:2,phase:1,pass,nolog,msg:'%{MATCHED_VAR}',logdata:'%{REQUEST_URI}'""#,
        ] {
            assert_eq!(after_setup(rule), 3, "{rule}");
        }
    }

    #[test]
    fn a_rule_that_may_read_the_request_ends_the_prepared_rules() {
        for rule in [
            r#"SecRule TX:a|ARGS "@eq 1" "id:2,phase:1,pass,nolog""#,
            r#"SecRule MATCHED_VAR "@eq 1" "id:2,phase:1,pass,nolog""#,
            r#"SecRule MATCHED_VARS_NAMES "@rx ." "id:2,phase:1,pass,nolog""#,
            r#"SecRule HIGHEST_SEVERITY "@lt 9" "id:2,phase:1,pass,nolog""#,
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,setvar:'tx.m=1'""#,
            r#"SecRule REQUEST_METHOD "@rx ^(G)" "id:2,phase:1,pass,nolog,capture""#,
            r#"SecRule REQUEST_METHOD "@streq %{tx.a}" "id:2,phase:1,pass,nolog""#,
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,log,msg:'%{tx.a}'""#,
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,setenv:m=1""#,
            // A removal that concerns a rule after it that reads only TX.
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,ctl:ruleRemoveById=90""#,
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,ctl:ruleRemoveTargetById=90;TX:z""#,
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,ctl:ruleRemoveById=80-99""#,
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,ctl:auditEngine=On""#,
            // A search on the backtracking matcher may end without an
            // answer, which sets MSC_PCRE_ERROR in TX.
            r#"SecRule ARGS:q "@rx ^(?=a)(a+)+$" "id:2,phase:1,pass,nolog""#,
            r#"SecRule ARGS:/^(?!safe)/ "@streq bad" "id:2,phase:1,pass,nolog""#,
            r#"SecRule ARGS|!ARGS:/^(?!safe)/ "@streq bad" "id:2,phase:1,pass,nolog""#,
            r#"SecRule ARGS "@verifyCC (?<=x)\d{16}" "id:2,phase:1,pass,nolog""#,
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,chain"
    SecRule REQUEST_URI "@rx ." "t:none,setvar:'tx.m=1'""#,
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,chain"
    SecRule REQUEST_URI "@rx ." "t:none,chain"
    SecRule TX:a "@eq 1" "t:none""#,
            r#"SecRule TX|!TX:a "@eq 1" "id:2,phase:1,pass,nolog""#,
            r#"SecRule TX:a "@streq %{REQUEST_METHOD}" "id:2,phase:1,pass,nolog""#,
            r#"SecRule TX:a "@streq %{request_headers.host}" "id:2,phase:1,pass,nolog""#,
            r#"SecRule TX:a "@streq %{matched_var}" "id:2,phase:1,pass,nolog""#,
            r#"SecRule TX:a "@streq %{a}" "id:2,phase:1,pass,nolog""#,
            r#"SecRule TX:a "@gt %{env.limit}" "id:2,phase:1,pass,nolog""#,
            r#"SecRule TX:a "@detectSQLi" "id:2,phase:1,pass,nolog""#,
            r#"SecRule TX:a "@ipMatch 192.0.2.0/24" "id:2,phase:1,pass,nolog""#,
            r#"SecAction "id:2,phase:1,pass,nolog,setvar:'tx.b=%{REQUEST_METHOD}'""#,
            r#"SecAction "id:2,phase:1,pass,nolog,setvar:'tx.b=+%{ARGS.n}'""#,
            r#"SecAction "id:2,phase:1,pass,nolog,setvar:'tx.b_%{unique_id}=1'""#,
            r#"SecAction "id:2,phase:1,pass,nolog,setvar:'tx.b=%{MATCHED_VAR_NAME}'""#,
            r#"SecAction "id:2,phase:1,pass,log,msg:'at %{REQUEST_URI}'""#,
            r#"SecAction "id:2,phase:1,pass,log,logdata:'%{MATCHED_VAR}'""#,
        ] {
            assert_eq!(after_setup(rule), 1, "{rule}");
        }
    }

    #[test]
    fn rules_of_the_request_that_cannot_affect_them_are_prepared_around() {
        // They are left to the transaction; the rules on either side are
        // prepared.
        for rule in [
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog""#,
            r#"SecRule &ARGS "@eq 0" "id:2,phase:1,pass,nolog""#,
            r#"SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:2,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON""#,
            r#"SecRule REQUEST_FILENAME "@rx ^/v1/" "id:2,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS,ctl:ruleRemoveTargetById=942100;ARGS:q|REQUEST_COOKIES""#,
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,log,msg:'a get',tag:'t',severity:'NOTICE'""#,
            // Removals that concern none of the rules after it that read
            // only TX, and a chain of the request.
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=t;TX:a""#,
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,ctl:ruleRemoveById=942100-942999,ctl:ruleRemoveByTag=attack-sqli""#,
            "SecRule REQUEST_FILENAME \"!@contains ;\" \"id:2,phase:1,pass,nolog,chain,ctl:ruleRemoveTargetById=942100;ARGS:q\"\n    SecRule REQUEST_FILENAME \"@rx ^/a\" \"t:none\"",
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,chain"
    SecRule REQUEST_URI "@rx ." "t:none""#,
        ] {
            assert_eq!(after_setup(rule), 2, "{rule}");
        }
    }

    #[test]
    fn a_rule_that_only_removes_rules_is_prepared_and_its_removals_kept() {
        // Rule 90 is removed: the prepared rules run without it, and it is
        // not counted.
        assert_eq!(
            after_setup(r#"SecAction "id:2,phase:1,pass,nolog,ctl:ruleRemoveById=90""#),
            2
        );
        let rules = format!(
            "{SETUP}SecAction \"id:2,phase:1,pass,nolog,ctl:ruleRemoveById=90,ctl:ruleRemoveById=95\"\n\
             SecAction \"id:90,phase:1,pass,nolog,setvar:'tx.z=1'\"\n\
             SecRule REQUEST_METHOD \"@rx .\" \"id:91,phase:1,pass,nolog\"\n\
             SecAction \"id:95,phase:1,pass,nolog,setvar:'tx.y=1'\"\n\
             SecAction \"id:96,phase:1,pass,nolog,setvar:'tx.x=1'\""
        );
        let ruleset = std::sync::Arc::new(CompiledRuleset::from_string(&rules).unwrap());
        let mut tx = crate::engine::Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        // The removals hold for the transaction too: 95, after a rule the
        // transaction runs itself, is gone.
        let mut keys: Vec<_> = tx.tx().iter().map(|(key, _)| key.to_string()).collect();
        keys.sort();
        assert_eq!(keys, ["a", "x"]);
        assert_eq!(prepared(&rules), 3);
    }

    #[test]
    fn a_rule_that_changes_which_rules_run_ends_the_prepared_rules() {
        for rule in [
            r#"SecAction "id:2,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly""#,
            r#"SecAction "id:2,phase:1,pass,nolog,skip:1""#,
            r#"SecAction "id:2,phase:1,pass,nolog,skipAfter:END""#,
            r#"SecAction "id:2,phase:1,deny,nolog""#,
            r#"SecAction "id:2,phase:1,block,nolog""#,
            r#"SecAction "id:2,phase:1,allow,nolog""#,
            r#"SecAction "id:2,phase:1,drop,nolog""#,
            r#"SecAction "id:2,phase:1,redirect:https://example.org/,nolog""#,
            "SecRule TX:a \"@eq 1\" \"id:2,phase:1,pass,nolog,chain\"\n    SecRule TX:a \"@eq 1\" \"setvar:'tx.b=1'\"",
        ] {
            assert_eq!(after_setup(rule), 1, "{rule}");
        }
    }

    #[test]
    fn a_rule_that_does_not_match_is_prepared_whatever_its_actions() {
        for rule in [
            r#"SecRule &TX:a "@eq 0" "id:2,phase:1,deny,status:500,log,msg:'no setup at %{REQUEST_URI}'""#,
            r#"SecRule TX:a "@eq 9" "id:2,phase:1,pass,nolog,skipAfter:END,ctl:ruleEngine=Off""#,
            r#"SecRule TX:a "@gt %{tx.a}" "id:2,phase:1,allow,nolog,setvar:'tx.b=%{REQUEST_METHOD}'""#,
            r#"SecRule TX:missing "!@eq 1" "id:2,phase:1,drop,nolog""#,
        ] {
            assert_eq!(after_setup(rule), 3, "{rule}");
        }
    }

    #[test]
    fn only_the_leading_rules_of_phase_1_are_prepared() {
        // A marker is no rule, and rules of other phases are not in the way.
        assert_eq!(
            prepared(
                r#"
                SecAction "id:20,phase:2,pass,nolog,setvar:'tx.late=1'"
                SecAction "id:1,phase:1,pass,nolog,setvar:'tx.a=1'"
                SecMarker "BEGIN"
                SecRule REQUEST_URI "@rx ." "id:21,phase:2,pass,nolog"
                SecAction "id:2,phase:1,pass,nolog,setvar:'tx.b=1'"
                SecAction "id:3,pass,nolog,setvar:'tx.c=1'"
                SecRule REQUEST_URI "@rx ." "id:4,phase:1,pass,nolog,setvar:'tx.uri=1'"
                SecAction "id:5,phase:1,pass,nolog,setvar:'tx.d=1'"
                "#
            ),
            2
        );
        assert_eq!(prepared(""), 0);
        assert_eq!(
            prepared(r#"SecAction "id:20,phase:2,pass,nolog,setvar:'tx.late=1'""#),
            0
        );
    }

    #[test]
    fn rules_are_prepared_as_load_time_directives_leave_them() {
        let rules = |directive: &str| {
            prepared(&format!(
                r#"
                SecAction "id:1,phase:1,pass,nolog,setvar:'tx.a=1'"
                SecRule TX:a "@eq 1" "id:2,phase:1,pass,nolog,tag:'optional'"
                SecRule REQUEST_URI "@rx ." "id:3,phase:1,pass,nolog,tag:'reader',setvar:'tx.uri=1'"
                SecAction "id:4,phase:1,pass,nolog,setvar:'tx.d=1'"
                {directive}
                "#
            ))
        };
        assert_eq!(rules(""), 2);
        assert_eq!(rules("SecRuleRemoveById 2"), 1);
        assert_eq!(rules("SecRuleRemoveById 3"), 3);
        assert_eq!(rules("SecRuleRemoveByTag \"reader\""), 3);
        assert_eq!(rules("SecRuleUpdateTargetById 2 \"ARGS:n\""), 1);
        assert_eq!(rules("SecRuleUpdateTargetById 2 \"!TX:a\""), 1);
        assert_eq!(rules("SecRuleEngine DetectionOnly"), 2);
        // Nothing runs when the engine is off, so nothing is prepared.
        assert_eq!(rules("SecRuleEngine Off"), 0);
    }
}
