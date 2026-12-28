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

use super::record::{DataRecord, MessageRecord, RuleAt};
use super::{OpenRecord, Transaction};
use crate::actions::{DisruptiveOutcome, FlowOutcome, SetVarOperation};
use crate::engine::operand_macro;
use crate::engine::phase::Phase;
use crate::engine::ruleset::CompiledRule;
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
    matched_vars: Vec<(String, String)>,
    messages: Vec<MessageRecord>,
    captures: Vec<String>,
    pub(super) matched_data: Vec<DataRecord>,
    /// Whether the last record still waits for its variable and value.
    open_record: Option<OpenRecord>,
}

impl InitialState {
    /// Run the leading rules of `rules`, the rules of phase 1, for as long as
    /// they read only `TX`, and keep what they leave behind. `None` when the
    /// first rule already reads more.
    pub(in crate::engine) fn prepare(rules: &[CompiledRule]) -> Option<Self> {
        // The rules are handed over directly, so the transaction's own
        // ruleset stays empty. Its default status goes unused: no rule that
        // can intervene is run here once it matches.
        let mut scratch = Transaction::new(Arc::default(), 0);
        let mut open_record = None;
        let mut count = 0;
        let mut segments: Vec<Segment> = Vec::new();
        let mut matches = Vec::new();
        let mut values = ValueCache::default();
        for (index, rule) in rules.iter().enumerate() {
            if !decides_on_tx(rule) {
                // A rule of the request that cannot affect the prepared
                // rules, nor they it, is left to the transaction.
                if independent(rule) {
                    continue;
                }
                break;
            }
            // A rule that does not match does nothing, whatever its actions.
            matches.clear();
            if scratch
                .evaluate_rule(rule, rule, None, &mut matches, &mut values)
                .is_err()
            {
                break;
            }
            if !matches.is_empty() && !acts_on_tx(rule) {
                break;
            }
            // One rule at a time: none of them is part of a chain or jumps,
            // so the interpreter carries nothing from one to the next but
            // the transaction and the open record.
            scratch
                .run_rules_from(
                    &rules[..index + 1],
                    &[],
                    index,
                    Phase::RequestHeaders,
                    &mut open_record,
                    &mut values,
                    None,
                )
                .ok()?;
            count += 1;
            match segments.last_mut() {
                Some(segment) if segment.end == index => segment.end = index + 1,
                _ => segments.push(Segment {
                    start: index,
                    end: index + 1,
                    rules_to: 0,
                    messages_to: 0,
                    data_to: 0,
                }),
            }
            let segment = segments.last_mut().expect("just pushed");
            segment.rules_to = scratch.matched_rules.pending_len();
            segment.messages_to = scratch.messages.pending_len();
            segment.data_to = scratch.matched_data.len();
        }
        if count == 0 {
            return None;
        }
        let (tx, capture_slots) = scratch.tx.into_shared();
        Some(Self {
            segments,
            tx,
            capture_slots,
            matched_rules: scratch.matched_rules.into_pending(),
            matched_vars: scratch.matched_vars,
            messages: scratch.messages.into_pending(),
            captures: scratch.captures,
            matched_data: scratch.matched_data.take_owned(),
            open_record,
        })
    }

    /// The `TX` variables a transaction that takes this state over shares.
    /// How many phase-1 rules the prepared runs cover (a diagnostic: rules
    /// placed before CRS's initialization can cut it short).
    pub(in crate::engine) fn prepared_rules(&self) -> usize {
        self.segments.iter().map(|s| s.end - s.start).sum()
    }

    pub(in crate::engine) fn tx(&self) -> &HashMapCollection {
        &self.tx
    }

    /// How many rules of phase 1 this stands for.
    #[cfg(test)]
    fn rules(&self) -> usize {
        self.segments.iter().map(|run| run.end - run.start).sum()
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
        let (rules_from, messages_from, data_from) = match segment {
            0 => (0, 0, 0),
            _ => {
                let before = self.segments[segment - 1];
                (before.rules_to, before.messages_to, before.data_to)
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
        let ruleset = Arc::clone(&transaction.ruleset);
        transaction
            .matched_rules
            .extend(&self.matched_rules[rules_from..run.rules_to], &ruleset);
        transaction
            .messages
            .extend(&self.messages[messages_from..run.messages_to], &ruleset);
        let records = &self.matched_data[data_from..run.data_to];
        if segment == 0 && transaction.matched_data.is_empty() {
            // The records lead: the transaction shares them with the
            // ruleset, all but an open last one.
            transaction.matched_data.restore(records, open);
        } else {
            transaction
                .matched_data
                .append(&mut records.to_vec(), &ruleset);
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

/// Whether `rule` can run before, among or after the prepared rules without
/// changing what they do or they what it does: it reads no `TX` (not even
/// through a macro, which would read `TX` as it stood at the rule), writes
/// none (no `setvar`, no capture), takes every rule after it in turn (no
/// chain, jump or intervention), and its `ctl:`s only choose how the body is
/// read or remove targets other than `TX` from rules, which the prepared
/// rules, whose targets are `TX`, do not notice.
fn independent(rule: &CompiledRule) -> bool {
    let on_match = &rule.on_match;
    let no_macro = |text: &str| !text.contains("%{");
    !rule.is_chain
        && rule.chain_next.is_none()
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
        && on_match.flow == FlowOutcome::Continue
        && matches!(on_match.disruptive, None | Some(DisruptiveOutcome::Pass))
        && [&rule.metadata.msg, &rule.metadata.logdata]
            .into_iter()
            .flatten()
            .all(|text| no_macro(text))
        && on_match.control_ops.iter().all(|ctl| {
            no_macro(&ctl.value)
                && match crate::engine::control::CtlDirective::parse(ctl) {
                    crate::engine::control::CtlDirective::RequestBodyProcessor(_)
                    | crate::engine::control::CtlDirective::ForceRequestBodyVariable(_)
                    | crate::engine::control::CtlDirective::RequestBodyAccess(_) => true,
                    crate::engine::control::CtlDirective::RuleRemoveTargetById {
                        target, ..
                    }
                    | crate::engine::control::CtlDirective::RuleRemoveTargetByTag {
                        target, ..
                    }
                    | crate::engine::control::CtlDirective::RuleRemoveTargetByMsg {
                        target, ..
                    } => crate::parser::parse_single_variable(&target).is_ok_and(|spec| {
                        spec.name != VariableName::Tx
                            && !matches!(
                                &spec.selection,
                                Some(crate::parser::Selection::Regex(re)) if re.backtracks()
                            )
                            && spec.exclusions.iter().all(|ex| !ex.backtracks())
                    }),
                    _ => false,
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
/// log. A `ctl:`, a jump, an action that can intervene, and a macro of the
/// request in a `setvar` or in the logged message are not that.
fn acts_on_tx(rule: &CompiledRule) -> bool {
    let on_match = &rule.on_match;
    let only_tx = operand_macro::reads_only_tx;
    // `@restpath` and `@geoLookup` store into ARGS_PATH and GEO.
    !matches!(
        rule.operator_spec.name,
        crate::parser::OperatorName::RestPath | crate::parser::OperatorName::GeoLookup
    )
        && on_match.control_ops.is_empty()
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
            .initial_state()
            .map_or(0, |initial| initial.rules())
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
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=t;TX:a""#,
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,ctl:auditEngine=On""#,
            // A search on the backtracking matcher may end without an
            // answer, which sets MSC_PCRE_ERROR in TX.
            r#"SecRule ARGS:q "@rx ^(?=a)(a+)+$" "id:2,phase:1,pass,nolog""#,
            r#"SecRule ARGS:/^(?!safe)/ "@streq bad" "id:2,phase:1,pass,nolog""#,
            r#"SecRule ARGS|!ARGS:/^(?!safe)/ "@streq bad" "id:2,phase:1,pass,nolog""#,
            r#"SecRule ARGS "@verifyCC (?<=x)\d{16}" "id:2,phase:1,pass,nolog""#,
            r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,chain"
    SecRule REQUEST_URI "@rx ." "t:none""#,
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
        ] {
            assert_eq!(after_setup(rule), 2, "{rule}");
        }
    }

    #[test]
    fn a_rule_that_changes_which_rules_run_ends_the_prepared_rules() {
        for rule in [
            r#"SecAction "id:2,phase:1,pass,nolog,ctl:ruleRemoveById=90""#,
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
