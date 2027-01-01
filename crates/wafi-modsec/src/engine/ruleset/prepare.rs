//! Preparing the directives: operators compiled ahead, the Unicode map and
//! transformations, and the reports of what a rule set uses that this
//! engine cannot run.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use crate::error::{Error, Result};
use crate::operators::{
    compile_operator, InvalidByteRange, Operator, PmOperator, ValidateByteRangeOperator,
};
use crate::parser::{
    Action, DataAction, Directive, FlowAction, MetadataAction, OperatorName, OperatorSpec,
    Selection, UnicodeMapFile, VariableName, VariableSpec, XmlTarget,
};
use crate::transformations::{TransformationPipeline, UnicodeMap};

use super::operand_macro;

/// Compile a rule's operator, reporting an unusable `@rx` pattern rather than
/// failing the whole load.
///
/// An invalid regex used to be discovered lazily at match time and swallowed
/// into a no-match, so the rule was dead and nothing said so. Rejecting the
/// pattern outright would fix the silence but introduce a worse failure: a
/// single pattern this engine cannot parse — a PCRE construct the `regex`
/// crate does not implement, say — would stop the entire ruleset from
/// loading, and with it the WAF.
///
/// So the rule is kept and can never match, exactly as before, but the
/// operator is told at load time which rule is dead and why. Every other
/// operator keeps failing the load, as it did before: those arguments come
/// from the same config the operator is editing, not from a third-party
/// ruleset.
/// Warn about rule targets this engine parses but cannot resolve.
///
/// Such a variable always resolves to nothing, so the rule is dead. Under a
/// negated operator it used to be worse than dead: an empty result was reported
/// as a match, so `SecRule REQUEST_LINE "!@rx ..."` -- CRS 920100 -- denied
/// every request. The evaluator no longer inverts absence into a match, but a
/// rule that can never fire is still worth saying out loud at load time rather
/// than leaving it to be inferred from traffic that was never inspected.
///
/// Only rules whose targets are *all* unresolvable are reported. CRS routinely
/// writes `ARGS|ARGS_NAMES|XML:/*`, where the unsupported target costs nothing
/// because the rule still inspects the others.
pub(super) fn report_unimplemented_variables(variables: &[VariableSpec], rule_id: &Option<String>) {
    report_unsupported_xml_selectors(variables, rule_id);

    if variables.is_empty() || variables.iter().any(|v| v.name.is_implemented()) {
        return;
    }
    let targets: Vec<String> = variables.iter().map(|v| format!("{:?}", v.name)).collect();
    tracing::warn!(
        rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
        targets = %targets.join("|"),
        "rule targets only variables this engine does not implement and can \
         never match; the rest of the ruleset was loaded"
    );
}

/// Warn about a key selection whose regular expression does not compile.
///
/// It matches no key, as in ModSecurity v3, whose `VariableRegex` and
/// `KeyExclusionRegex` keep an expression PCRE refused and never find a key
/// with it. A target (`ARGS:/bad(/`) then inspects nothing, and an exclusion
/// (`!ARGS:/bad(/`) leaves nothing out: worth saying at load rather than
/// leaving to be inferred from traffic.
pub(super) fn report_invalid_key_regexes(variables: &[VariableSpec], rule_id: &Option<String>) {
    let mut reported = std::collections::BTreeSet::new();
    for var in variables {
        if let Some(Selection::Regex(re)) = &var.selection {
            if let Some(error) = re.error() {
                tracing::warn!(
                    rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
                    target = ?var.name,
                    expression = %re.as_str(),
                    error = %error,
                    "rule selects keys with a regular expression that does not \
                     compile; this target inspects nothing"
                );
            }
        }
        for exclusion in &var.exclusions {
            if reported.insert(exclusion.text.as_str()) {
                report_invalid_exclusion(exclusion, rule_id);
            }
        }
    }
}

/// Warn about an exclusion whose regular expression does not compile: it
/// leaves nothing out ([`report_invalid_key_regexes`]).
pub(super) fn report_invalid_exclusion(
    exclusion: &crate::parser::TargetExclusion,
    rule_id: &Option<String>,
) {
    if let Some(error) = exclusion.key_regex().and_then(|re| re.error()) {
        tracing::warn!(
            rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
            exclusion = %exclusion.text,
            error = %error,
            "rule excludes keys with a regular expression that does not \
             compile; the exclusion leaves nothing out"
        );
    }
}

/// The `ctl:ruleRemoveTarget{ById,ByTag,ByMsg}` actions whose target can name
/// no value of a rule, as `directive=selector;target` with the reason.
///
/// ModSecurity v3 compares the target as written with each value's
/// `COLLECTION:key` (`RuleWithOperator::evaluate`, `src/rule_with_operator.cc`),
/// so a target that is no variable or lists several targets takes nothing out
/// there either; here such a target is refused (`target_matches_resolved` in
/// `src/engine/control.rs`). A key regex is taken, as Coraza takes it, unless
/// it does not compile.
fn ineffective_control_targets(actions: &[crate::parser::Action]) -> Vec<(String, String)> {
    use super::control::CtlDirective;
    let mut found = Vec::new();
    for action in actions {
        let crate::parser::Action::Control(ctl) = action else {
            continue;
        };
        let (directive, selector, target) = match CtlDirective::parse(ctl) {
            CtlDirective::RuleRemoveTargetById { rule_id, target } => {
                ("ruleRemoveTargetById", rule_id, target)
            }
            CtlDirective::RuleRemoveTargetByTag { tag, target } => {
                ("ruleRemoveTargetByTag", tag, target)
            }
            CtlDirective::RuleRemoveTargetByMsg { msg, target } => {
                ("ruleRemoveTargetByMsg", msg, target)
            }
            _ => continue,
        };
        let reason = match crate::parser::parse_single_variable(&target) {
            Err(_) => "the target is not a variable this engine knows".to_string(),
            Ok(spec) => match &spec.selection {
                Some(Selection::Regex(re)) => match re.error() {
                    Some(error) => format!(
                        "the target selects keys with a regular expression that \
                         does not compile: {error}"
                    ),
                    // Taken as Coraza takes it (v3 takes no regex here).
                    None => continue,
                },
                Some(Selection::Key(key)) if key.contains('|') => {
                    "the target is a list; a ctl: target exclusion names one target".to_string()
                }
                _ => continue,
            },
        };
        found.push((format!("{directive}={selector};{target}"), reason));
    }
    found
}

/// Warn about `XML:` targets that name an XPath expression this engine cannot
/// express.
///
/// `XML:/*` and `XML://@*` are answered from the flattened body and cover every
/// `XML:` target in the stock OWASP CRS; other expressions are evaluated over
/// the document's tree (crate::variables::xpath). One outside that subset
/// inspects nothing through that target -- worth saying at load time rather
/// than leaving to be inferred from traffic.
fn report_unsupported_xml_selectors(variables: &[VariableSpec], rule_id: &Option<String>) {
    for var in variables {
        if !matches!(var.name, VariableName::Xml | VariableName::RequestXml) {
            continue;
        }
        if XmlTarget::from_selection(var.selection.as_ref()).is_some()
            || matches!(&var.selection, Some(Selection::Key(k))
                if crate::variables::xpath::XPath::parse(k).is_some())
        {
            continue;
        }
        let selector = match &var.selection {
            Some(Selection::Key(k)) => k.clone(),
            Some(Selection::Regex(r)) => format!("/{}/", r.as_str()),
            None => String::new(),
        };
        tracing::warn!(
            rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
            selector = %selector,
            "rule selects XML with an XPath expression outside the subset this \
             engine evaluates; this target will match nothing"
        );
    }
}

/// The `@rx` operators and `@pmFromFile` phrase sets of the rules, prepared
/// on several threads before the rules are compiled in order. Preparing a
/// pattern (its syntax tree, and the requirements and literals the
/// prefilters use; the automaton is built at first use) or a phrase file
/// depends on nothing else, and was most of a ruleset's load time (CRS 4.32:
/// 220 of 245 ms for the patterns, the longest 10-17 ms each; 13 ms for the
/// phrase files). Only what prepares cleanly is kept: anything else is
/// compiled again in order, where its error is reported as before. Rules
/// writing the same pattern or file share one operator, as it depends on
/// that alone.
#[derive(Default)]
pub(super) struct Prepared {
    pub(super) patterns: HashMap<String, Arc<dyn Operator>>,
    pub(super) phrase_files: HashMap<String, Arc<crate::operators::PmOperator>>,
}

enum Preparing {
    Pattern(Arc<dyn Operator>),
    PhraseFile(Arc<crate::operators::PmOperator>),
}

pub(super) fn prepare_operators(directives: &[Directive]) -> Prepared {
    let mut jobs: Vec<(bool, &str)> = directives
        .iter()
        .filter_map(|directive| match directive {
            Directive::SecRule(rule) if !rule.operator.expands_macros() => match rule.operator.name
            {
                OperatorName::Rx => Some((false, rule.operator.argument.as_str())),
                OperatorName::PmFromFile | OperatorName::Pmf => {
                    Some((true, rule.operator.argument.as_str()))
                }
                _ => None,
            },
            _ => None,
        })
        .collect();
    jobs.sort_unstable();
    jobs.dedup();
    // Longest first, so the slow ones do not end up last on one thread.
    jobs.sort_by_key(|&(_, argument)| std::cmp::Reverse(argument.len()));
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(16)
        .min(jobs.len() / 8);
    if threads <= 1 {
        return Prepared::default();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let done: Vec<(String, Preparing)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let mut prepared = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(&(file, argument)) = jobs.get(i) else {
                            break;
                        };
                        let result = if file {
                            crate::operators::PmOperator::from_file(argument)
                                .ok()
                                .map(|pm| Preparing::PhraseFile(Arc::new(pm)))
                        } else {
                            compile_operator(&OperatorSpec {
                                negated: false,
                                name: OperatorName::Rx,
                                argument: argument.to_string(),
                            })
                            .ok()
                            .map(Preparing::Pattern)
                        };
                        if let Some(result) = result {
                            prepared.push((argument.to_string(), result));
                        }
                    }
                    prepared
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap_or_default())
            .collect()
    });
    let mut prepared = Prepared::default();
    for (argument, result) in done {
        match result {
            Preparing::Pattern(operator) => {
                prepared.patterns.insert(argument, operator);
            }
            Preparing::PhraseFile(operator) => {
                prepared.phrase_files.insert(argument, operator);
            }
        }
    }
    prepared
}

pub(super) fn compile_operator_reporting(
    spec: &OperatorSpec,
    rule_id: &Option<String>,
    phrase_files: &HashMap<String, Arc<PmOperator>>,
) -> Result<(Arc<dyn Operator>, bool)> {
    if matches!(spec.name, OperatorName::PmFromFile | OperatorName::Pmf) {
        let operator = match phrase_files.get(&spec.argument) {
            Some(operator) => Arc::clone(operator),
            None => Arc::new(PmOperator::from_file(&spec.argument)?),
        };
        if operator.is_empty() {
            // Loaded as ModSecurity v3 loads it, but a deployment that left
            // the file empty most likely did not mean the rule to be dead.
            tracing::warn!(
                rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
                file = %spec.argument,
                "phrase file holds no phrase, so the operator matches no value"
            );
        }
        return Ok((operator, spec.negated));
    }
    if spec.name == OperatorName::ValidateByteRange {
        let (operator, invalid) = ValidateByteRangeOperator::parse(&spec.argument);
        for InvalidByteRange { entry, reason } in invalid {
            // ModSecurity v3 rejects the rule (`ValidateByteRange::init`,
            // src/operators/validate_byte_range.cc). The entry is skipped
            // instead, as it was before, so the configuration still loads.
            tracing::warn!(
                rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
                entry = %entry,
                reason = %reason,
                "@validateByteRange entry is no byte or byte range, so it is \
                 skipped; ModSecurity v3 rejects the rule"
            );
        }
        return Ok((Arc::new(operator), spec.negated));
    }
    match compile_operator(spec) {
        Ok(operator) => Ok((operator, spec.negated)),
        Err(e)
            if matches!(
                spec.name,
                OperatorName::Rx
                    | OperatorName::VerifyCc
                    | OperatorName::VerifySsn
                    | OperatorName::VerifyCpf
            ) =>
        {
            tracing::error!(
                rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
                operator = ?spec.name,
                pattern = %spec.argument,
                error = %e,
                "rule has an invalid regular expression and can never match; \
                 the rest of the ruleset was loaded"
            );
            let never = compile_operator(&OperatorSpec {
                negated: false,
                name: OperatorName::NoMatch,
                argument: String::new(),
            })?;
            // Negation is dropped deliberately. `!@rx <invalid>` with the
            // negation preserved would invert "never matches" into "matches
            // every request", turning a dead rule into one that blocks all
            // traffic -- far worse than the silence being fixed here.
            Ok((never, false))
        }
        Err(e) => Err(e),
    }
}

/// Whether a numeric operator's argument holds a macro the engine cannot
/// resolve, counting each such macro in `seen`.
///
/// libmodsecurity would resolve the macro. Here it expands to an empty string,
/// which a numeric operator reads as 0: `@gt %{env.MAX_LEN}` would compare
/// against a limit of 0 and match every non-empty value. The rule is left
/// unable to match instead, and [`report_unresolvable_operands`] says so.
///
/// A bare name that is no variable the engine resolves is the same case:
/// libmodsecurity reads the variable of that name. One it resolves
/// (`%{REMOTE_PORT}`) is read as libmodsecurity reads it.
///
/// A macro that can be resolved but has no value (`%{tx.unset}`) is not this
/// case: it is 0 in libmodsecurity too.
pub(super) fn note_unresolvable_operand(
    spec: &OperatorSpec,
    seen: &mut BTreeMap<String, usize>,
) -> bool {
    if !spec.name.reads_argument_as_integer() {
        return false;
    }
    // A set, so a rule naming one macro twice is counted once.
    let macros: BTreeSet<&str> = operand_macro::unresolvable(&spec.argument).collect();
    for written in &macros {
        *seen.entry(written.to_string()).or_default() += 1;
    }
    !macros.is_empty()
}

/// Warn once per distinct macro that left a numeric operator unable to match.
///
/// Deduplicated by the macro as written, with the number of rules using it,
/// like [`report_unsupported_controls`]: a ruleset that reads one limit from
/// `%{env.MAX_LEN}` in many rules has one thing to fix.
/// The preset of a transaction of `state` (see [`CompiledRuleset::initial_state`]).
pub(super) fn preset_of_state(state: usize) -> Option<u16> {
    state.checked_sub(1).map(|preset| preset as u16)
}

pub(super) fn report_unresolvable_operands(seen: &BTreeMap<String, usize>) {
    for (operand, count) in seen {
        tracing::warn!(
            macro = %operand,
            rules_affected = count,
            "numeric operator argument uses a macro this engine cannot \
             resolve; the operator will never match"
        );
    }
}

/// Warn once per distinct unsupported `ctl:` directive found in a ruleset.
///
/// Deduplicated by `directive=value`: CRS applies the same `ctl:` to hundreds
/// of rules, and one line per rule would bury the message it is trying to
/// deliver.
pub(super) fn report_unsupported_controls(directives: &[Directive]) {
    let mut seen: std::collections::BTreeMap<String, (&'static str, usize)> =
        std::collections::BTreeMap::new();
    let mut ineffective_targets: std::collections::BTreeMap<String, (String, usize)> =
        std::collections::BTreeMap::new();

    for directive in directives {
        let actions = match directive {
            Directive::SecRule(rule) => &rule.actions,
            Directive::SecAction(action) => &action.actions,
            Directive::SecRuleUpdateActionById { actions, .. } => actions,
            _ => continue,
        };
        for (name, value, reason) in super::control::unsupported_controls(actions) {
            let key = if value.is_empty() {
                name
            } else {
                format!("{name}={value}")
            };
            let entry = seen.entry(key).or_insert((reason, 0));
            entry.1 += 1;
        }
        for (spec, reason) in ineffective_control_targets(actions) {
            let entry = ineffective_targets.entry(spec).or_insert((reason, 0));
            entry.1 += 1;
        }
    }

    for (spec, (reason, count)) in ineffective_targets {
        tracing::warn!(
            directive = %spec,
            rules_affected = count,
            reason = %reason,
            "ctl: target exclusion will leave nothing out"
        );
    }

    for (spec, (reason, count)) in seen {
        tracing::warn!(
            directive = %spec,
            rules_affected = count,
            reason = %reason,
            "ctl: directive is not implemented and will have no effect"
        );
    }
}

/// Drop every `setvar` that writes outside TX, warning once per collection.
///
/// libmodsecurity keeps IP, SESSION, USER, GLOBAL and RESOURCE as persistent
/// collections; this engine has only TX. A write to another collection used to
/// land in TX under the same member name, so `setvar:ip.score=1` overwrote
/// `TX:score`. Rejecting it would make any ruleset that uses a persistent
/// collection unloadable, so the setvar is removed and the rest of the rule
/// keeps working.
///
/// Deduplicated by collection, like [`report_unsupported_controls`]: a ruleset
/// that tracks state per IP does so from many rules.
pub(super) fn skip_unsupported_setvars(directives: &mut [Directive]) {
    let mut skipped: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();

    for directive in directives {
        let actions = match directive {
            Directive::SecRule(rule) => &mut rule.actions,
            Directive::SecAction(action) => &mut action.actions,
            Directive::SecRuleUpdateActionById { actions, .. } => actions,
            _ => continue,
        };
        actions.retain(|action| match action {
            Action::Data(DataAction::SetVar(spec))
                if spec.collection != "tx"
                    && super::persistent::Persistent::named(&spec.collection).is_none() =>
            {
                *skipped.entry(spec.collection.clone()).or_default() += 1;
                false
            }
            _ => true,
        });
    }

    for (collection, count) in skipped {
        tracing::warn!(
            collection = %collection,
            setvars_skipped = count,
            "setvar writes to a collection this engine does not implement and \
             was skipped; setvar writes TX, IP, SESSION, USER, GLOBAL and RESOURCE"
        );
    }
}

pub(super) fn extract_id(actions: &[Action]) -> Option<String> {
    for action in actions {
        if let Action::Metadata(MetadataAction::Id(id)) = action {
            return Some(id.to_string());
        }
    }
    None
}

/// Check if chain action is present.
pub(super) fn has_chain(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::Flow(FlowAction::Chain)))
}

/// Load the map of the last `SecUnicodeMapFile`, as v3's
/// `ConfigUnicodeMap::loadConfig` does (`src/rules_set_properties.cc`). A
/// file that cannot be read or is empty is an error, as in v3.
pub(super) fn load_unicode_map(directives: &[Directive]) -> Result<Option<Arc<UnicodeMap>>> {
    let mut unicode_map = None;
    for directive in directives {
        let Directive::SecUnicodeMapFile(UnicodeMapFile {
            path,
            code_page,
            location,
        }) = directive
        else {
            continue;
        };
        let loaded = UnicodeMap::load(path, *code_page).map_err(|source| {
            Error::parse(
                format!(
                    "SecUnicodeMapFile: cannot read {}: {source}",
                    path.display()
                ),
                location.to_string(),
            )
        })?;
        if loaded.map.is_none() {
            tracing::warn!(
                path = %path.display(),
                code_page,
                %location,
                "SecUnicodeMapFile: ModSecurity v3 consults the map only for a \
                 positive code page; t:urlDecodeUni uses no map"
            );
        } else if !loaded.code_page_found {
            tracing::warn!(
                path = %path.display(),
                code_page,
                %location,
                "SecUnicodeMapFile: the file has no section for the code page; \
                 only the full stops of RFC 3490 are mapped"
            );
        }
        unicode_map = loaded.map.map(Arc::new);
    }
    Ok(unicode_map)
}

/// Extract and compile transformation pipeline.
pub(super) fn extract_transformations(
    actions: &[Action],
    unicode_map: Option<&Arc<UnicodeMap>>,
) -> Result<TransformationPipeline> {
    let mut names = Vec::new();
    for action in actions {
        if let Action::Transformation(t) = action {
            names.push(t.clone());
        }
    }
    if names.is_empty() {
        Ok(TransformationPipeline::new())
    } else {
        TransformationPipeline::from_names_with_unicode_map(&names, unicode_map)
    }
}
