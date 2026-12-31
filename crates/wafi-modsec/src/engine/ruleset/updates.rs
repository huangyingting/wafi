//! The load-time directives that change compiled rules: removals
//! (`SecRuleRemoveBy*`) and `SecRuleUpdateTargetBy*` / `SecRuleUpdateActionById`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use crate::actions::{execute_actions_without_metadata, rule_metadata_after_defaults};
use crate::error::Result;
use crate::parser::{
    Action, DataAction, Directive, DisruptiveAction, FlowAction, MetadataAction, RuleIdSelector,
    Selection, UpdateTargetById, UpdateTargetByMetadata, VariableSpec,
};
use crate::transformations::UnicodeMap;

use super::prepare::{
    extract_id, extract_transformations, has_chain, report_invalid_exclusion,
    report_invalid_key_regexes,
};
use super::{explicit_phase, extract_phase, extract_xmlns, CompiledRule, CompiledRuleset, Phase};

/// Mark the rules removed by `SecRuleRemoveById`, `SecRuleRemoveByTag` and
/// `SecRuleRemoveByMsg`, indexed like `directives`.
///
/// Like ModSecurity v3, which consults its exclusions whenever a rule is
/// evaluated, a removal applies to the whole ruleset wherever it is declared.
/// The selector is matched against the chain starter, and the continuation
/// rules are removed with it.
pub(super) fn excluded_rules(directives: &[Directive]) -> Vec<bool> {
    let mut ids: Vec<&RuleIdSelector> = Vec::new();
    let mut tags = Vec::new();
    let mut msgs = Vec::new();
    for directive in directives {
        match directive {
            Directive::SecRuleRemoveById(selectors) => ids.extend(selectors),
            Directive::SecRuleRemoveByTag(tag) => tags.push(tag),
            Directive::SecRuleRemoveByMsg(msg) => msgs.push(msg),
            _ => {}
        }
    }

    let mut excluded = vec![false; directives.len()];
    if ids.is_empty() && tags.is_empty() && msgs.is_empty() {
        return excluded;
    }
    let matches_removal = |actions: &[Action]| -> bool {
        extract_id(actions)
            .and_then(|id| id.parse::<u64>().ok())
            .is_some_and(|id| ids.iter().any(|selector| selector.matches(id)))
            || actions
                .iter()
                .any(|a| matches!(a, Action::Metadata(MetadataAction::Tag(t)) if tags.contains(&t)))
            || actions
                .iter()
                .rev()
                .find_map(|a| match a {
                    Action::Metadata(MetadataAction::Msg(m)) => Some(m),
                    _ => None,
                })
                .is_some_and(|m| msgs.contains(&m))
    };
    let mut chain_phase: Option<Phase> = None;
    let mut remove = false;
    for (directive, excluded) in directives.iter().zip(&mut excluded) {
        match directive {
            Directive::SecMarker(_) => {
                chain_phase = None;
                remove = false;
            }
            Directive::SecAction(action) => {
                // `SecAction` terminates any preceding dangling chain and never
                // starts a chain of its own.
                chain_phase = None;
                remove = matches_removal(&action.actions);
                *excluded = remove;
                remove = false;
            }
            Directive::SecRule(rule) => {
                if let Some(cp) = chain_phase {
                    if explicit_phase(&rule.actions).is_some_and(|p| p != cp) {
                        chain_phase = None;
                        remove = false;
                    }
                }
                let phase = chain_phase.unwrap_or_else(|| extract_phase(&rule.actions));
                if chain_phase.is_none() {
                    remove = matches_removal(&rule.actions);
                }
                *excluded = remove;
                if has_chain(&rule.actions) {
                    chain_phase = Some(phase);
                } else {
                    chain_phase = None;
                    remove = false;
                }
            }
            _ => {}
        }
    }
    excluded
}

/// Apply `SecRuleUpdateTargetById`, `SecRuleUpdateTargetByTag` and
/// `SecRuleUpdateTargetByMsg` directives to the compiled rules.
///
/// ModSecurity semantics, as CRS exclusion files rely on them:
///
/// - `SecRuleUpdateTargetById 942100 "!ARGS:password"` adds a target exclusion,
///   so the rule stops inspecting that target. The exclusion is pushed onto
///   every variable of the rule, because the resolver applies exclusions
///   per-variable when expanding collections.
/// - `SecRuleUpdateTargetById 942100 "ARGS:foo"` appends a target.
/// - `SecRuleUpdateTargetById 942100 "ARGS:foo" "ARGS:bar"` replaces the
///   `ARGS:bar` target with `ARGS:foo`.
///
/// The update applies to the rule carrying the ID, the tag or the message. For a chained
/// rule that is the chain starter, matching ModSecurity, which identifies a
/// chain by the starter's ID.
pub(super) fn apply_target_updates(ruleset: &mut CompiledRuleset, updates: &[TargetUpdate]) {
    if updates.is_empty() {
        return;
    }
    for update in updates {
        let rule = Some(update.label());
        report_invalid_key_regexes(update.additions(), &rule);
        for exclusion in update.exclusions() {
            report_invalid_exclusion(&crate::parser::TargetExclusion::parse(exclusion), &rule);
        }
    }
    for rules in ruleset.rules.by_phase.values_mut() {
        for rule in rules.iter_mut() {
            for update in updates {
                if !update.selects(rule) {
                    continue;
                }
                if let TargetUpdate::Id(UpdateTargetById {
                    replaced: Some(replaced),
                    ..
                }) = update
                {
                    rule.variables
                        .retain(|var| !variable_matches_target(var, replaced));
                }
                for exclusion in update.exclusions() {
                    let parsed = crate::parser::TargetExclusion::parse(exclusion);
                    for var in rule.variables.iter_mut() {
                        if !var.exclusions.iter().any(|e| e.text == *exclusion) {
                            var.exclusions.push(parsed.clone());
                        }
                    }
                }
                rule.variables.extend(update.additions().iter().cloned());
            }
        }
    }
}

/// The `SecRuleUpdateActionById` directives: the ids and ranges each names
/// and its actions, in the order they were written.
///
/// ModSecurity v3 drops the actions that configure a rule (`id`, `phase`,
/// `chain`, `rev`, `ver`, `maturity`, `accuracy`) from an update with a
/// message (`RulesExceptions::loadUpdateActionById`,
/// `src/rules_exceptions.cc:34-56`). They are dropped here too, with a
/// warning.
pub(super) fn collect_action_updates(
    directives: &[Directive],
) -> Vec<(Vec<RuleIdSelector>, Vec<Action>)> {
    let mut updates = Vec::new();
    let mut ignored: BTreeMap<&'static str, usize> = BTreeMap::new();
    for directive in directives {
        let Directive::SecRuleUpdateActionById { ids, actions } = directive else {
            continue;
        };
        let mut update = Vec::new();
        for action in actions {
            match configuration_action(action) {
                Some(name) => *ignored.entry(name).or_default() += 1,
                None => update.push(action.clone()),
            }
        }
        updates.push((ids.clone(), update));
    }
    for (action, count) in ignored {
        tracing::warn!(
            action,
            occurrences = count,
            "SecRuleUpdateActionById cannot change the `{action}` of a rule; \
             the action was ignored, as ModSecurity v3 does"
        );
    }
    updates
}

/// The name of an action ModSecurity v3 applies when the rule is loaded
/// (`Action::Kind::ConfigurationKind`), or `None` for one it runs with the
/// rule.
fn configuration_action(action: &Action) -> Option<&'static str> {
    Some(match action {
        Action::Metadata(MetadataAction::Id(_)) => "id",
        Action::Metadata(MetadataAction::Phase(_)) => "phase",
        Action::Metadata(MetadataAction::Rev(_)) => "rev",
        Action::Metadata(MetadataAction::Ver(_)) => "ver",
        Action::Metadata(MetadataAction::Maturity(_)) => "maturity",
        Action::Metadata(MetadataAction::Accuracy(_)) => "accuracy",
        Action::Flow(FlowAction::Chain) => "chain",
        _ => return None,
    })
}

/// A compiled rule a `SecRuleUpdateActionById` names.
pub(super) struct UpdatedRule {
    id: u64,
    phase: Phase,
    index: usize,
    update: Vec<Action>,
    /// The `SecDefaultAction` of the rule's phase when it was declared.
    defaults: Vec<Action>,
    /// Whether the parser merged `defaults` into the rule's actions, as it
    /// does for `SecRule` but not for `SecAction`.
    inherits_defaults: bool,
}

/// Remember `rule`, about to be stored at `index` of its phase, if an update
/// names it: the actions of every directive one of whose ids or ranges takes
/// its id, each directive once, in the order they were written.
pub(super) fn note_updated_rule(
    rule: &CompiledRule,
    index: usize,
    updates: &[(Vec<RuleIdSelector>, Vec<Action>)],
    defaults: &HashMap<Phase, Vec<Action>>,
    inherits_defaults: bool,
    updated: &mut Vec<UpdatedRule>,
) {
    if updates.is_empty() {
        return;
    }
    let Some(id) = rule.id.as_ref().and_then(|id| id.parse::<u64>().ok()) else {
        return;
    };
    let update: Vec<Action> = updates
        .iter()
        .filter(|(ids, _)| ids.iter().any(|selector| selector.matches(id)))
        .flat_map(|(_, actions)| actions.iter().cloned())
        .collect();
    if update.is_empty() {
        return;
    }
    updated.push(UpdatedRule {
        id,
        phase: rule.phase,
        index,
        update,
        defaults: defaults.get(&rule.phase).cloned().unwrap_or_default(),
        inherits_defaults,
    });
}

/// Warn about each id, or range, of a `SecRuleUpdateActionById` that names
/// no rule.
///
/// ModSecurity v3 says nothing here, as it looks the update up by the ID of
/// each rule it evaluates (`executeActionsAfterFullMatch`,
/// `src/rule_with_actions.cc`). Now that the update takes effect, a
/// mistyped ID is worth reporting.
pub(super) fn report_unmatched_action_updates(
    updates: &[(Vec<RuleIdSelector>, Vec<Action>)],
    updated: &[UpdatedRule],
) {
    let matched: HashSet<u64> = updated.iter().map(|rule| rule.id).collect();
    let mut unmatched: Vec<String> = Vec::new();
    for selector in updates.iter().flat_map(|(ids, _)| ids) {
        if !matched.iter().any(|id| selector.matches(*id)) {
            unmatched.push(match *selector {
                RuleIdSelector::Single(id) => id.to_string(),
                RuleIdSelector::Range(start, end) => format!("{start}-{end}"),
            });
        }
    }
    unmatched.sort();
    unmatched.dedup();
    for rule_id in unmatched {
        tracing::warn!(
            rule_id = %rule_id,
            "SecRuleUpdateActionById names rule {rule_id}, but no rule has that \
             id or the rule was removed; the update does nothing for it"
        );
    }
}

/// Apply `SecRuleUpdateActionById` to the rules it names.
///
/// ModSecurity v3 keeps an update apart from the rule and runs it with the
/// rule (`src/rule_with_actions.cc`), wherever the directive is written:
///
/// - transformations run after the rule's own; a `t:none` in the update
///   drops only the update's transformations before it
///   (`executeTransformations`, 403-427);
/// - a disruptive action in the update replaces the rule's, `block`
///   included; an update without one keeps the rule's. v3 marks the rule's
///   disruptive action as already run whenever the update has any action
///   that runs after the match (`executeActionsAfterFullMatch`, 265-295), so
///   `SecRuleUpdateActionById 949110 "nolog"` took CRS's blocking away: here
///   it does not (as Coraza and ModSecurity v2);
/// - the other actions run after the defaults' and before the rule's own
///   (250-291), so the rule's own `msg`, `severity`, `logdata`, `status`,
///   `log` or `nolog` wins over the update's, which wins over a
///   `SecDefaultAction`'s;
/// - tags are reported after the rule's own, but do not select the rule
///   (`containsTag` reads the rule's own);
/// - `setvar` runs once the rule, with its whole chain, has matched;
/// - `capture` and `multiMatch` do nothing, as v3 reads them from the rule's
///   own actions only (`RuleWithActions::RuleWithActions`, 96-102).
///
/// `unicode_map` is the rule set's, which a `t:urlDecodeUni` in an update
/// consults as the rule's own does.
pub(super) fn apply_action_updates(
    ruleset: &mut CompiledRuleset,
    updated: Vec<UpdatedRule>,
    unicode_map: Option<&Arc<UnicodeMap>>,
) {
    for updated in updated {
        let Some(rule) = ruleset
            .rules
            .by_phase
            .get_mut(&updated.phase)
            .and_then(|rules| rules.get_mut(updated.index))
        else {
            continue;
        };
        if let Err(error) = apply_action_update(rule, &updated, unicode_map) {
            tracing::warn!(
                rule_id = rule.id.as_deref().unwrap_or_default(),
                %error,
                "SecRuleUpdateActionById was skipped"
            );
        }
    }
}

fn apply_action_update(
    rule: &mut CompiledRule,
    updated: &UpdatedRule,
    unicode_map: Option<&Arc<UnicodeMap>>,
) -> Result<()> {
    let defaults = &updated.defaults;
    let mut actions = rule.actions.clone();
    let mut own_actions = Vec::new();
    let mut disruptive = Vec::new();
    let mut transformations = Vec::new();
    let mut setvars = Vec::new();
    let mut tags = Vec::new();
    for action in &updated.update {
        match action {
            Action::Transformation(name) if name.eq_ignore_ascii_case("none") => {
                transformations.clear()
            }
            Action::Transformation(_) => transformations.push(action.clone()),
            // `Block::evaluate` (`src/actions/block.cc`) runs the disruptive
            // action of the phase's `SecDefaultAction`, resolved here as the
            // parser resolves a rule's own `block`.
            Action::Disruptive(DisruptiveAction::Block) => disruptive.push(
                defaults
                    .iter()
                    .find(|a| {
                        matches!(a, Action::Disruptive(d) if !matches!(d, DisruptiveAction::Block))
                    })
                    .unwrap_or(action)
                    .clone(),
            ),
            Action::Disruptive(_) => disruptive.push(action.clone()),
            Action::Data(DataAction::SetVar(_)) => setvars.push(action.clone()),
            Action::Metadata(MetadataAction::Tag(tag)) => tags.push(tag.clone()),
            Action::Data(DataAction::Capture) | Action::Flow(FlowAction::MultiMatch) => {}
            _ => own_actions.push(action.clone()),
        }
    }

    // Only a disruptive action in the update replaces the rule's: one
    // without keeps the rule blocking (v3 drops it, failing open).
    if !disruptive.is_empty() {
        let id = updated.id;
        let reason = match disruptive.as_slice() {
            [Action::Disruptive(resolved)]
                if !is_blocking(resolved)
                    && updated
                        .update
                        .contains(&Action::Disruptive(DisruptiveAction::Block)) =>
            {
                Some(format!(
                    "has a `block` that resolves to `{}` through SecDefaultAction",
                    disruptive_name(resolved)
                ))
            }
            _ => None,
        };
        if let Some(reason) = reason {
            warn_blocking_action_removed(rule, id, &reason);
        }
        actions.retain(|action| !matches!(action, Action::Disruptive(_)));
    }

    // Where the rule's own actions start, after those it inherited. The
    // parser puts the defaults the rule does not override first, in their
    // order, so they are the longest run of `defaults`, in order, at the
    // start of the list. A rule's own action equal to a default it overrides,
    // written before the first that is not a default (usually `id`), is
    // taken for inherited.
    let own_start = if updated.inherits_defaults {
        let mut remaining = defaults.iter();
        actions
            .iter()
            .take_while(|action| remaining.any(|default| default == *action))
            .count()
    } else {
        0
    };
    actions.splice(own_start..own_start, own_actions);
    actions.extend(disruptive);
    actions.extend(transformations);

    rule.transformations = extract_transformations(&actions, unicode_map)?;
    rule.on_match = execute_actions_without_metadata(&actions, None);
    let inherited = if updated.inherits_defaults {
        &[][..]
    } else {
        defaults
    };
    rule.metadata = rule_metadata_after_defaults(inherited, &actions);
    rule.metadata.tags.extend(tags);
    rule.full_match_setvars = execute_actions_without_metadata(&setvars, None).setvar_ops;
    rule.xmlns = extract_xmlns(&actions);
    rule.actions = actions;
    Ok(())
}

/// Warn that an update takes away the blocking action of rule `id`, its own
/// or the one it inherited from `SecDefaultAction`, which the parser has
/// merged into its actions: its `block` resolves to a phase default that does
/// not block (`pass` in CRS's anomaly scoring mode), so a ruleset with such
/// a line would stop blocking unnoticed.
fn warn_blocking_action_removed(rule: &CompiledRule, id: u64, reason: &str) {
    for action in &rule.actions {
        let Action::Disruptive(action) = action else {
            continue;
        };
        if !is_blocking(action) {
            continue;
        }
        let action = disruptive_name(action);
        tracing::warn!(
            rule_id = id,
            action,
            "SecRuleUpdateActionById {reason}, so it takes away the rule's \
             `{action}`, as ModSecurity v3 does; the rule no longer blocks"
        );
    }
}

/// Whether `action` interrupts the transaction. An unresolved `block` counts,
/// as the rule's own `block` is reported with the action it names.
fn is_blocking(action: &DisruptiveAction) -> bool {
    matches!(
        action,
        DisruptiveAction::Deny
            | DisruptiveAction::Drop
            | DisruptiveAction::Redirect(_)
            | DisruptiveAction::Block
    )
}

/// The SecLang name of `action`.
fn disruptive_name(action: &DisruptiveAction) -> &'static str {
    match action {
        DisruptiveAction::Deny => "deny",
        DisruptiveAction::Block => "block",
        DisruptiveAction::Pass => "pass",
        DisruptiveAction::Allow => "allow",
        DisruptiveAction::AllowPhase => "allow:phase",
        DisruptiveAction::AllowRequest => "allow:request",
        DisruptiveAction::Redirect(_) => "redirect",
        DisruptiveAction::Drop => "drop",
    }
}

/// A `SecRuleUpdateTargetById`, `SecRuleUpdateTargetByTag` or
/// `SecRuleUpdateTargetByMsg` directive.
pub(super) enum TargetUpdate {
    Id(UpdateTargetById),
    Tag(UpdateTargetByMetadata),
    Msg(UpdateTargetByMetadata),
}

impl TargetUpdate {
    fn additions(&self) -> &[VariableSpec] {
        match self {
            Self::Id(update) => &update.additions,
            Self::Tag(update) | Self::Msg(update) => &update.additions,
        }
    }

    fn exclusions(&self) -> &[String] {
        match self {
            Self::Id(update) => &update.exclusions,
            Self::Tag(update) | Self::Msg(update) => &update.exclusions,
        }
    }

    /// Whether the directive names `rule`: by its ID, by one of its tags or by
    /// its message, compared exactly as `RuleWithActions::containsTag` and
    /// `containsMsg` compare them (`src/rule_with_actions.cc`).
    fn selects(&self, rule: &CompiledRule) -> bool {
        match self {
            Self::Id(update) => rule
                .id
                .as_ref()
                .and_then(|id| id.parse::<u64>().ok())
                .is_some_and(|id| update.ids.iter().any(|selector| selector.matches(id))),
            Self::Tag(update) => rule.tags().any(|tag| tag == update.value),
            Self::Msg(update) => rule.metadata.msg.as_ref() == Some(&update.value),
        }
    }

    /// The directive and its selector, for a diagnostic.
    fn label(&self) -> String {
        match self {
            Self::Id(update) => {
                let ids: Vec<String> = update.ids.iter().map(|id| format!("{id:?}")).collect();
                format!("SecRuleUpdateTargetById {}", ids.join(","))
            }
            Self::Tag(update) => format!("SecRuleUpdateTargetByTag {}", update.value),
            Self::Msg(update) => format!("SecRuleUpdateTargetByMsg {}", update.value),
        }
    }
}

/// Whether a rule variable refers to the target named by a directive argument
/// such as `ARGS:bar` or `REQUEST_HEADERS`.
fn variable_matches_target(var: &VariableSpec, target: &str) -> bool {
    // Parse the directive's target with the same parser used for rule
    // variables, so collection names round-trip correctly. Comparing the
    // enum's Debug output instead would work only for single-word names:
    // SecLang writes REQUEST_HEADERS where the variant renders as
    // "RequestHeaders".
    let Ok(parsed) = crate::parser::parse_single_variable(target) else {
        return false;
    };
    if var.name != parsed.name {
        return false;
    }
    match (&var.selection, &parsed.selection) {
        (None, None) => true,
        (Some(Selection::Key(existing)), Some(Selection::Key(wanted))) => {
            existing.eq_ignore_ascii_case(wanted.as_str())
        }
        _ => false,
    }
}
