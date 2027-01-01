//! What can be worked out about a rule's targets when the ruleset loads.
//!
//! The plans sit beside the compiled rules, one per rule by phase and
//! position, and leave the rules as they were parsed. A target a plan says
//! nothing about is resolved from its parsed form, as every target is when a
//! rule runs without a plan.

use super::ruleset::CompiledRule;
use crate::actions::SanitiseOp;
use crate::operators::{is_dotted, is_token};
use crate::parser::{OperatorName, Selection, VariableName, VariableSpec, XmlTarget};
use crate::variables::{HashMapCollection, RequestData};

/// How one target of a rule finds its values.
pub(super) enum TargetPlan {
    /// From the parsed target, by the resolver.
    Resolver,
    /// `TX:key`: the key as the rule wrote it and as `TX` stores it, and
    /// where the variables a transaction shares hold it, if they do, for
    /// each initial state (CompiledRuleset::initial_state).
    TxKey {
        key: String,
        lowered: String,
        positions: Box<[Option<usize>]>,
    },
    /// Shared TX keys selected by a regex, for each initial state. Local keys
    /// are checked at evaluation.
    TxRegex {
        pattern: crate::variables::KeyRegex,
        positions: Box<[Box<[usize]>]>,
    },
    /// `REQUEST_HEADERS:key`: the key as the rule wrote it and as the
    /// headers store it.
    HeaderKey { key: String, lowered: String },
}

/// What can rule out one target of a rule before its values are visited,
/// laid out together for all the rule's targets: the request collections
/// whose presence or width can, and whether what the phase learns of the
/// variable's values as a whole can (the values' summary of the rule's
/// chain, their misses across requests), which holds for a target that
/// reads every value of a variable the request holds, as it is, for a rule
/// that tests each value on its own.
#[derive(Clone, Copy)]
pub(super) struct Gate {
    presence: u64,
    widths: u8,
    /// [`SUMMARY`] and [`CROSS`].
    flags: u8,
    pub(super) variable: VariableName,
    /// The number of the target's variable and the rule's transformation
    /// chain among the ruleset's ([`number_unions`]), for its summary.
    pub(super) union: u16,
}

/// The target may be passed over by the summary of its values
/// (`ValueCache::summary`).
const SUMMARY: u8 = 1;
/// The target may be passed over by its values' misses across requests
/// (`ValueCache::every_value_missed`), if the rule has a slot there.
const CROSS: u8 = 2;

impl Gate {
    fn of(rule: &CompiledRule, spec: &VariableSpec) -> Self {
        let expands_operand = !rule.operand_unresolvable && rule.operand_has_macro;
        // `XML:/*` and `XML://@*` select from the flattened body, so what the
        // values of a bare `XML` hold together covers them.
        let every_value = match spec.name {
            VariableName::Xml | VariableName::RequestXml => {
                matches!(
                    XmlTarget::from_selection(spec.selection.as_ref()),
                    Some(XmlTarget::Elements | XmlTarget::Attributes)
                ) && rule.operator_spec.name != OperatorName::ValidateDtd
            }
            _ => spec.selection.is_none(),
        };
        let whole = rule.transformations.id() != 0
            && super::values::holds_request_data(spec.name)
            && every_value
            && !spec.count_mode
            && !expands_operand;
        let mut flags = 0;
        if whole {
            flags |= CROSS;
            if !rule.operator_negated && !rule.multi_match {
                flags |= SUMMARY;
            }
        }
        Self {
            presence: presence_source(spec),
            widths: sources(spec),
            flags,
            variable: spec.name,
            union: u16::MAX,
        }
    }

    /// Whether no value of the target can match, going by the presence and
    /// widths of the request's collections, for a rule whose operator needs
    /// values of the lengths `shortest` ([`TooShort::shortest`]).
    #[inline]
    pub(super) fn rules_out(&self, shortest: &[u16; 4], widths: &Widths) -> bool {
        self.presence & widths.present == 0
            || self.widths != 0 && widths.all_too_short(self.widths, shortest)
    }

    /// Whether the values' summary may pass over the target.
    #[inline]
    pub(super) fn by_summary(&self) -> bool {
        self.flags & SUMMARY != 0 && self.union != u16::MAX
    }

    /// Whether the values' misses across requests may pass over the target.
    #[inline]
    pub(super) fn by_misses(&self) -> bool {
        self.flags & CROSS != 0
    }
}

/// Number each pair of a variable and a transformation chain whose summary
/// a target may ask for, so that a phase keeps summaries by number
/// (`ValueCache::summary`). Pairs past `u16::MAX - 1` get none, and their
/// targets are not passed over by summary.
pub(super) fn number_unions<'a>(
    plans: impl Iterator<Item = (&'a CompiledRule, &'a mut RulePlan)>,
) -> u32 {
    let mut numbers = std::collections::HashMap::new();
    for (rule, plan) in plans {
        for gate in plan.gates.iter_mut() {
            if gate.flags & SUMMARY == 0 {
                continue;
            }
            let next = numbers.len();
            let number = *numbers
                .entry((gate.variable, rule.transformations.id()))
                .or_insert(next);
            gate.union = u16::try_from(number).unwrap_or(u16::MAX);
        }
    }
    numbers.len().min(usize::from(u16::MAX)) as u32
}

/// The result of comparing a shared TX default, valid while the transaction
/// still reads that value from the ruleset.
pub(super) struct SharedComparison {
    pub(super) position: usize,
    pub(super) record: Option<super::transaction::MatchedData>,
    /// Whether the rule's actions name `MATCHED_VAR` or its relatives (in a
    /// macro): only then does a match put its variable and value where they
    /// read them, for the rest of the rule.
    pub(super) reads_matched: bool,
}

impl SharedComparison {
    fn prepare(rule: &CompiledRule, shared: Option<&HashMapCollection>) -> Option<Box<Self>> {
        use crate::parser::{Action, DataAction, OperatorName::*};
        let [target] = rule.variables.as_slice() else {
            return None;
        };
        let Some(Selection::Key(key)) = &target.selection else {
            return None;
        };
        if target.name != VariableName::Tx
            || target.count_mode
            || !target.exclusions.is_empty()
            || !matches!(rule.operator_spec.name, Eq | Lt | Le | Gt | Ge)
            || rule.operand_has_macro
            || rule.operand_unresolvable
            || rule.is_chain
            || !rule.transformations.is_empty()
            || !rule.on_match.setvar_ops.is_empty()
            || !rule.full_match_setvars.is_empty()
            || rule
                .actions
                .iter()
                .any(|action| matches!(action, Action::Data(DataAction::Capture)))
        {
            return None;
        }
        let (position, values) = shared?.find(&key.to_ascii_lowercase())?;
        let [value] = values else { return None };
        // Bound the amount of default text retained per rule.
        if value.len() > 64 {
            return None;
        }
        let result = rule.operator.execute(value);
        let record =
            (result.matched != rule.operator_negated).then(|| super::transaction::MatchedData {
                rule_id: rule.id.clone(),
                variable: format!("TX:{key}"),
                value: value.clone(),
                matched_portion: result.matched_value,
            });
        // Every text an action holds is in its debug form: a name of the
        // matched variables anywhere in it, in any case, counts.
        // `sanitiseMatched` / `sanitiseMatchedBytes` also read `matched_vars`
        // to redact the matched secret in audit logs.
        let reads_matched = rule
            .on_match
            .sanitise_ops
            .iter()
            .any(|op| matches!(op, SanitiseOp::Matched | SanitiseOp::MatchedBytes(_, _)))
            || format!("{:?}", rule.actions)
                .to_ascii_lowercase()
                .contains("matched_var");
        Some(Box::new(Self {
            position,
            record,
            reads_matched,
        }))
    }
}

/// A `%{tx.<key>}` operator argument: the key, lowercased as `TX` stores
/// it, and where the variables a transaction shares hold it, if they do,
/// for each initial state (as [`TargetPlan::TxKey`]).
pub(super) struct OperandTx {
    pub(super) lowered: Box<str>,
    positions: Box<[Option<usize>]>,
}

impl OperandTx {
    fn of(rule: &CompiledRule, shared_txs: &[Option<&HashMapCollection>]) -> Option<Self> {
        use OperatorName::{Eq, Ge, Gt, Le, Lt, Within};
        if !matches!(rule.operator_spec.name, Within | Eq | Gt | Lt | Ge | Le) {
            return None;
        }
        Some(Self::key(
            super::operand_macro::tx_key(&rule.operator_spec.argument)?,
            shared_txs,
        ))
    }

    /// The `TX` variable `key`, as a rule writes it.
    fn key(key: &str, shared_txs: &[Option<&HashMapCollection>]) -> Self {
        let lowered = key.to_ascii_lowercase();
        let positions = shared_txs
            .iter()
            .map(|shared| {
                shared
                    .and_then(|tx| tx.find(&lowered))
                    .map(|(position, _)| position)
            })
            .collect();
        Self {
            lowered: lowered.into_boxed_str(),
            positions,
        }
    }

    /// Where the variables initial state `state` shares hold the key.
    #[inline]
    pub(super) fn position(&self, state: usize) -> Option<usize> {
        self.positions.get(state).copied().flatten()
    }
}

/// What can be worked out of one `setvar` on `TX` when the ruleset loads:
/// the variable it writes, unless a macro makes its name, and the variable
/// its value reads, if that is one `%{tx.<key>}` (after the sign of an
/// increment or a decrement).
#[derive(Default)]
pub(super) struct SetVarPlan {
    pub(super) name: Option<OperandTx>,
    pub(super) operand: Option<OperandTx>,
}

impl SetVarPlan {
    fn of(op: &crate::actions::SetVarOp, shared_txs: &[Option<&HashMapCollection>]) -> Self {
        use crate::actions::SetVarOperation;
        if op.collection != "tx" {
            return Self::default();
        }
        Self {
            name: (!super::operand_macro::has_open(&op.name))
                .then(|| OperandTx::key(&op.name, shared_txs)),
            operand: match &op.operation {
                SetVarOperation::Macro(raw) => {
                    super::operand_macro::tx_key(raw.strip_prefix(['+', '-']).unwrap_or(raw))
                        .map(|key| OperandTx::key(key, shared_txs))
                }
                _ => None,
            },
        }
    }

    fn of_all(
        ops: &[crate::actions::SetVarOp],
        shared_txs: &[Option<&HashMapCollection>],
    ) -> Box<[Self]> {
        ops.iter().map(|op| Self::of(op, shared_txs)).collect()
    }
}

/// The plan of one rule.
pub(super) struct RulePlan {
    /// For each initial state, the comparison of its shared TX default;
    /// empty when there is none in any.
    shared_comparisons: Box<[Option<Box<SharedComparison>>]>,
    possible_sources: u64,
    /// The TX variable an operator argument that is one `%{tx.<key>}`
    /// names, for `@within` and the numeric comparisons: what the argument
    /// expands to is that variable's first value.
    pub(super) operand_tx: Option<OperandTx>,
    /// Union of the width sources for every target. Zero if any target
    /// cannot be ruled out by width, including count and scalar targets.
    all_width_sources: u8,
    targets: Vec<TargetPlan>,
    /// What can rule out each target, in rule order.
    gates: Box<[Gate]>,
    /// Lengths below which a value of a narrow alphabet cannot match, as it
    /// stands before the rule's transformations.
    pub(super) too_short: Option<TooShort>,
    /// The rule's group, the rules of its phase with its transformation
    /// chain whose operators need a string, and its slot in the group
    /// (super::literals).
    pub(super) literal_slot: Option<(u32, u32)>,
    /// The rule's slot in the cache of verdicts across requests
    /// (super::cross), if its verdict depends on nothing but the value.
    pub(super) cross_slot: Option<u32>,
    /// Whether the rule, if none of its targets can matter (by its gates),
    /// leaves nothing behind, so that it is passed over without being set
    /// up: it has targets, no macro in its operator's argument (which names
    /// the running rule and copies a regex error into `TX`), and an
    /// operator with no effect of its own (`@restPath`, `@geoLookup`).
    pub(super) passable: bool,
    /// The plans of the rule's `setvar`s on a match, in order
    /// (`on_match.setvar_ops`), and of those on a full match
    /// (`full_match_setvars`).
    pub(super) setvars: Box<[SetVarPlan]>,
    pub(super) full_match_setvars: Box<[SetVarPlan]>,
}

/// What a rule's operator needs of a value made only of token bytes (letters,
/// digits and `-./:_`), of dotted words, or only of letters and digits. Zero where the rule's
/// transformations could turn such a value into something else.
pub(super) struct TooShort {
    token: usize,
    dotted: usize,
    alphanumeric: usize,
    /// For each [`Alphabet`], by its number, the length below which no value
    /// of a collection written in it can match, at most `u16::MAX`: a shorter
    /// bound rules out less, and keeps a rule's [`RuleHead`] small.
    shortest: [u16; 4],
}

impl TooShort {
    /// Whether `value`, as resolved, cannot match once transformed.
    #[inline]
    pub(super) fn rules_out(&self, value: &[u8]) -> bool {
        let len = value.len();
        len <= 64
            && (len < self.token && value.iter().copied().all(is_token)
                || len < self.alphanumeric && value.iter().all(u8::is_ascii_alphanumeric))
    }

    /// Whether a value whose bytes have `profile` cannot match once
    /// transformed: what [`rules_out`](Self::rules_out) checks, for a value
    /// of any length.
    #[inline]
    pub(super) fn rules_out_profile(&self, profile: &crate::bytes::Profile) -> bool {
        use crate::operators::requirements::{ALPHANUMERIC, DOTTED, TOKEN};
        let len = profile.len();
        len < self.token && profile.within(&TOKEN)
            || len < self.dotted && profile.within(&DOTTED)
            || len < self.alphanumeric && profile.within(&ALPHANUMERIC)
    }

    fn new(token: usize, dotted: usize, alphanumeric: usize) -> Self {
        let bound = |length: usize| u16::try_from(length).unwrap_or(u16::MAX);
        let mut shortest = [0; 4];
        shortest[Alphabet::Alphanumeric as usize] = bound(token.max(dotted).max(alphanumeric));
        shortest[Alphabet::Dotted as usize] = bound(token.max(dotted));
        shortest[Alphabet::Token as usize] = bound(token);
        shortest[Alphabet::Any as usize] = 0;
        Self {
            token,
            dotted,
            alphanumeric,
            shortest,
        }
    }

    fn of(rule: &CompiledRule) -> Option<Self> {
        if rule.operator_negated || rule.operand_has_macro || rule.operand_unresolvable {
            return None;
        }
        let (token, dotted, alphanumeric) = rule.operator.minimum_match_widths()?;
        let keeps = |kept: &[&str]| {
            rule.transformations
                .names()
                .all(|name| kept.iter().any(|k| k.eq_ignore_ascii_case(name)))
        };
        let keeps_dotted_words = keeps(KEEP_ALPHANUMERICS);
        let (token, dotted, alphanumeric) = (
            if keeps(KEEP_TOKENS) { token } else { 0 },
            if keeps_dotted_words { dotted } else { 0 },
            if keeps_dotted_words { alphanumeric } else { 0 },
        );
        let bounds = Self::new(token, dotted, alphanumeric);
        (bounds.token > 1 || bounds.dotted > 1 || bounds.alphanumeric > 1).then_some(bounds)
    }
}

/// Transformations that turn a value of token bytes into one of token bytes
/// that is no longer.
const KEEP_TOKENS: &[&str] = &[
    "none",
    "lowercase",
    "uppercase",
    "urlDecode",
    "urlDecodeUni",
    "htmlEntityDecode",
    "jsDecode",
    "cssDecode",
    "removeNulls",
    "replaceNulls",
    "removeWhitespace",
    "compressWhitespace",
    "trim",
    "trimLeft",
    "trimRight",
    "escapeSeqDecode",
    "utf8toUnicode",
    "replaceComments",
];

/// The same for a value of letters and digits.
const KEEP_ALPHANUMERICS: &[&str] = &[
    "none",
    "lowercase",
    "uppercase",
    "urlDecode",
    "urlDecodeUni",
    "htmlEntityDecode",
    "jsDecode",
    "cssDecode",
    "removeNulls",
    "replaceNulls",
    "removeWhitespace",
    "compressWhitespace",
    "trim",
    "trimLeft",
    "trimRight",
    "escapeSeqDecode",
    "utf8toUnicode",
    "replaceComments",
    "removeComments",
    "removeCommentsChar",
    "cmdLine",
    "normalizePath",
    "normalisePath",
    "normalizePathWin",
    "normalisePathWin",
];

impl RulePlan {
    /// Plan the targets of `rule`. `shared_txs` holds, for each initial
    /// state, the `TX` variables a transaction takes over from the ruleset,
    /// if it prepared any.
    pub(super) fn prepare(rule: &CompiledRule, shared_txs: &[Option<&HashMapCollection>]) -> Self {
        let mut shared_comparisons: Box<[_]> = shared_txs
            .iter()
            .map(|shared_tx| SharedComparison::prepare(rule, *shared_tx))
            .collect();
        if shared_comparisons.iter().all(Option::is_none) {
            shared_comparisons = Box::default();
        }
        let gates: Box<[_]> = rule
            .variables
            .iter()
            .map(|spec| Gate::of(rule, spec))
            .collect();
        let all_width_sources = gates
            .iter()
            .try_fold(0, |mask, source| {
                (source.widths != 0).then_some(mask | source.widths)
            })
            .unwrap_or(0);
        Self {
            operand_tx: OperandTx::of(rule, shared_txs),
            all_width_sources,
            shared_comparisons,
            possible_sources: if gates.is_empty() {
                ALWAYS
            } else {
                gates.iter().fold(0, |mask, gate| mask | gate.presence)
            },
            gates,
            too_short: TooShort::of(rule),
            literal_slot: None,
            cross_slot: None,
            passable: !rule.variables.is_empty()
                && !rule.operand_has_macro
                && !matches!(
                    rule.operator_spec.name,
                    OperatorName::RestPath | OperatorName::GeoLookup
                ),
            setvars: SetVarPlan::of_all(&rule.on_match.setvar_ops, shared_txs),
            full_match_setvars: SetVarPlan::of_all(&rule.full_match_setvars, shared_txs),
            targets: rule
                .variables
                .iter()
                .map(|spec| plan_target(spec, shared_txs))
                .collect(),
        }
    }

    /// Whether no value of the target at `position` can match, going by the
    /// presence and widths of the request's collections.
    #[cfg(test)]
    pub(super) fn rules_out_target(&self, position: usize, widths: &Widths) -> bool {
        self.gates
            .get(position)
            .is_some_and(|gate| gate.rules_out(&self.shortest(), widths))
    }

    /// [`TooShort::shortest`], or no bound at all.
    fn shortest(&self) -> [u16; 4] {
        self.too_short
            .as_ref()
            .map_or([0; 4], |bounds| bounds.shortest)
    }

    /// The comparison of the shared TX default of initial state `state`.
    #[inline]
    pub(super) fn shared_comparison(&self, state: usize) -> Option<&SharedComparison> {
        self.shared_comparisons.get(state)?.as_deref()
    }

    /// The plan of the target at `position` in the rule.
    pub(super) fn target(&self, position: usize) -> &TargetPlan {
        self.targets.get(position).unwrap_or(&TargetPlan::Resolver)
    }
}

/// What the loop over a phase's rules reads of every rule before it
/// evaluates one, for each rule in the order the phase runs them: the
/// rules' heads, 32 bytes each, and their gates, one after the other. A
/// transaction streams through these instead of visiting each rule's
/// [`CompiledRule`] and [`RulePlan`], which it reads only for a rule it
/// evaluates or that matches. Built when the plans are final.
pub(super) struct PhaseHeads {
    heads: Vec<RuleHead>,
    gates: Vec<Gate>,
    /// What removes a rule, read only for a transaction whose `ctl:`s remove
    /// rules or targets.
    keys: Vec<RuleKey>,
}

/// A rule's plan, with its head and gates in [`PhaseHeads`].
#[derive(Clone, Copy)]
pub(super) struct Planned<'a> {
    pub(super) plan: &'a RulePlan,
    pub(super) head: &'a RuleHead,
    pub(super) gates: &'a [Gate],
}

/// One rule's [`PhaseHeads`] entry.
#[derive(Clone, Copy)]
pub(super) struct RuleHead {
    /// [`RulePlan`]'s `possible_sources`, or every source without a plan.
    possible_sources: u64,
    /// [`TooShort::shortest`], zero without bounds.
    shortest: [u16; 4],
    /// The rule's gates in [`PhaseHeads::gates`], from and to.
    gates: u32,
    gates_end: u32,
    /// The rule's preset, with [`PRESET`].
    preset: u16,
    flags: u16,
    all_width_sources: u8,
}

/// The rule has a plan.
const PLANNED: u16 = 1;
/// [`RulePlan::passable`].
const PASSABLE: u16 = 1 << 1;
/// The plan has a shared comparison for some initial state.
const SHARED: u16 = 1 << 2;
/// `CompiledRule::is_chain`.
const CHAIN: u16 = 1 << 3;
/// A link follows the rule (`CompiledRule::chain_next`).
const LINKED: u16 = 1 << 4;
/// The rule's actions include `capture`.
const CAPTURE: u16 = 1 << 5;
/// `CompiledRule::operand_has_macro`.
const MACRO: u16 = 1 << 6;
/// The operator has effects of its own (`@restPath`, `@geoLookup`).
const EFFECTS: u16 = 1 << 7;
/// The rule belongs to a preset (`CompiledRule::preset`).
const PRESET: u16 = 1 << 8;
/// The operator captures groups (`@rx`, `@rxGlobal`).
const GROUPS: u16 = 1 << 9;
/// Every target is a `TX:key` read from the plan, none counted
/// (`&TX:key`): a rule on keys the transaction does not hold tests nothing.
const TX_KEYS: u16 = 1 << 10;

/// What `ctl:ruleRemoveById` and `ctl:ruleRemoveByTag` check of a rule first.
#[derive(Clone, Copy)]
pub(super) struct RuleKey {
    pub(super) id_number: Option<u64>,
    pub(super) tag_bloom: u64,
}

impl PhaseHeads {
    /// The heads of no rules.
    pub(super) const EMPTY: Self = Self {
        heads: Vec::new(),
        gates: Vec::new(),
        keys: Vec::new(),
    };

    /// The heads of `rules`, whose plans by position are `plans`: a rule
    /// past its end has none.
    pub(super) fn new(rules: &[CompiledRule], plans: &[RulePlan]) -> Self {
        use crate::parser::{Action, DataAction};
        let mut heads = Vec::with_capacity(rules.len());
        let mut gates = Vec::new();
        let mut keys = Vec::with_capacity(rules.len());
        for (index, rule) in rules.iter().enumerate() {
            let plan = plans.get(index);
            let mut flags = 0;
            let mut set = |flag, on: bool| {
                if on {
                    flags |= flag;
                }
            };
            set(PLANNED, plan.is_some());
            set(PASSABLE, plan.is_some_and(|plan| plan.passable));
            set(
                SHARED,
                plan.is_some_and(|plan| !plan.shared_comparisons.is_empty()),
            );
            set(CHAIN, rule.is_chain);
            set(LINKED, rule.chain_next.is_some());
            set(
                CAPTURE,
                rule.actions
                    .iter()
                    .any(|a| matches!(a, Action::Data(DataAction::Capture))),
            );
            set(
                GROUPS,
                matches!(
                    rule.operator_spec.name,
                    OperatorName::Rx | OperatorName::RxGlobal
                ),
            );
            set(MACRO, rule.operand_has_macro);
            set(
                EFFECTS,
                matches!(
                    rule.operator_spec.name,
                    OperatorName::RestPath | OperatorName::GeoLookup
                ),
            );
            set(PRESET, rule.preset.is_some());
            set(
                TX_KEYS,
                plan.is_some_and(|plan| {
                    !rule.variables.is_empty()
                        && rule.variables.iter().enumerate().all(|(at, spec)| {
                            !spec.count_mode && matches!(plan.target(at), TargetPlan::TxKey { .. })
                        })
                }),
            );
            let start = gates.len();
            if let Some(plan) = plan {
                gates.extend_from_slice(&plan.gates);
            }
            heads.push(RuleHead {
                possible_sources: plan.map_or(u64::MAX, |plan| plan.possible_sources),
                shortest: plan.map_or([0; 4], RulePlan::shortest),
                gates: u32::try_from(start).expect("gates of a phase"),
                gates_end: u32::try_from(gates.len()).expect("gates of a phase"),
                preset: rule.preset.unwrap_or(0),
                flags,
                all_width_sources: plan.map_or(0, |plan| plan.all_width_sources),
            });
            keys.push(RuleKey {
                id_number: rule.id_number,
                tag_bloom: rule.tag_bloom,
            });
        }
        Self { heads, gates, keys }
    }

    /// The head of the rule at `index`.
    #[inline]
    pub(super) fn head(&self, index: usize) -> &RuleHead {
        &self.heads[index]
    }

    /// What removes the rule at `index`.
    #[inline]
    pub(super) fn key(&self, index: usize) -> &RuleKey {
        &self.keys[index]
    }

    /// The gates of the rule whose head is `head`, in rule order.
    #[inline]
    pub(super) fn gates(&self, head: &RuleHead) -> &[Gate] {
        &self.gates[head.gates as usize..head.gates_end as usize]
    }

    /// Whether a link follows the rule at `index`.
    #[inline]
    pub(super) fn linked(&self, index: usize) -> bool {
        self.heads[index].flags & LINKED != 0
    }

    /// The plan of the rule at `index`, among `plans`, with its head and
    /// gates, if it has one.
    #[inline]
    pub(super) fn planned<'a>(
        &'a self,
        plans: &'a [RulePlan],
        index: usize,
    ) -> Option<Planned<'a>> {
        let head = &self.heads[index];
        head.planned().then(|| Planned {
            plan: &plans[index],
            head,
            gates: self.gates(head),
        })
    }
}

impl RuleHead {
    #[inline]
    fn has(&self, flag: u16) -> bool {
        self.flags & flag != 0
    }

    /// Whether the rule has a plan.
    #[inline]
    pub(super) fn planned(&self) -> bool {
        self.has(PLANNED)
    }

    /// [`RulePlan::passable`].
    #[inline]
    pub(super) fn passable(&self) -> bool {
        self.has(PASSABLE)
    }

    /// Every target is a `TX:key` that is not counted.
    #[inline]
    pub(super) fn tx_keys(&self) -> bool {
        self.has(TX_KEYS)
    }

    /// Whether the plan holds a shared comparison for some initial state.
    #[inline]
    pub(super) fn shares(&self) -> bool {
        self.has(SHARED)
    }

    /// `CompiledRule::is_chain`.
    #[inline]
    pub(super) fn is_chain(&self) -> bool {
        self.has(CHAIN)
    }

    /// Whether a link follows the rule (`CompiledRule::chain_next`).
    #[inline]
    pub(super) fn linked(&self) -> bool {
        self.has(LINKED)
    }

    /// Whether the rule's actions include `capture`.
    #[inline]
    pub(super) fn captures(&self) -> bool {
        self.has(CAPTURE)
    }

    /// Whether the operator is one that captures groups.
    #[inline]
    pub(super) fn has_groups(&self) -> bool {
        self.has(GROUPS)
    }

    /// `CompiledRule::operand_has_macro`.
    #[inline]
    pub(super) fn operand_has_macro(&self) -> bool {
        self.has(MACRO)
    }

    /// Whether the operator has effects of its own (`@restPath`,
    /// `@geoLookup`).
    #[inline]
    pub(super) fn operator_effects(&self) -> bool {
        self.has(EFFECTS)
    }

    /// `CompiledRule::preset`.
    #[inline]
    pub(super) fn preset(&self) -> Option<u16> {
        self.has(PRESET).then_some(self.preset)
    }

    /// Whether presence or width rules out every target before evaluation.
    #[inline]
    pub(super) fn rules_out_rule(&self, widths: &Widths) -> bool {
        self.possible_sources & widths.present == 0
            || self.all_width_sources != 0
                && widths.all_too_short(self.all_width_sources, &self.shortest)
    }

    /// Whether no value of the target whose gate is `gate` can match, going
    /// by the presence and widths of the request's collections.
    #[inline]
    pub(super) fn rules_out_gate(&self, gate: &Gate, widths: &Widths) -> bool {
        gate.rules_out(&self.shortest, widths)
    }
}

/// Prepare unrestricted key lookups and sparse regex selections on shared TX keys.
fn plan_target(spec: &VariableSpec, shared_txs: &[Option<&HashMapCollection>]) -> TargetPlan {
    if !spec.exclusions.is_empty() {
        return TargetPlan::Resolver;
    }
    if let (VariableName::Tx, Some(Selection::Regex(pattern))) = (spec.name, &spec.selection) {
        // Keep plans for sparse selections. Broad patterns can use the normal
        // scan without storing another copy of the collection's positions.
        const MAX_POSITIONS: usize = 16;
        let positions: Option<Box<[Box<[usize]>]>> = shared_txs
            .iter()
            .map(|shared| {
                let positions: Vec<_> = shared
                    .iter()
                    .flat_map(|shared| shared.entries().enumerate())
                    .filter(|(_, (key, _))| pattern.is_match(key))
                    .map(|(position, _)| position)
                    .take(MAX_POSITIONS + 1)
                    .collect();
                (positions.len() <= MAX_POSITIONS).then(|| positions.into_boxed_slice())
            })
            .collect();
        if let Some(positions) = positions.filter(|_| shared_txs.iter().any(Option::is_some)) {
            return TargetPlan::TxRegex {
                pattern: pattern.clone(),
                positions,
            };
        }
    }
    let Some(Selection::Key(key)) = &spec.selection else {
        return TargetPlan::Resolver;
    };
    let key = key.clone();
    let lowered = key.to_ascii_lowercase();
    match spec.name {
        VariableName::Tx => {
            let positions = shared_txs
                .iter()
                .map(|shared| {
                    shared
                        .and_then(|tx| tx.find(&lowered))
                        .map(|(position, _)| position)
                })
                .collect();
            TargetPlan::TxKey {
                key,
                lowered,
                positions,
            }
        }
        VariableName::RequestHeaders => TargetPlan::HeaderKey { key, lowered },
        _ => TargetPlan::Resolver,
    }
}

const QUERY: u64 = 1;
const BODY: u64 = 1 << 1;
const COOKIE: u64 = 1 << 2;
const FILE: u64 = 1 << 3;
const PART_HEADER: u64 = 1 << 4;
const XML: u64 = 1 << 5;
const ALWAYS: u64 = 1 << 63;

// A collision only sends the rule to the ordinary resolver.
const HEADER_BITS: u64 = (ALWAYS - 1) & !0xff;
fn header_bit(key: &str) -> u64 {
    let bytes = key.as_bytes();
    let first = bytes
        .first()
        .copied()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let last = bytes
        .last()
        .copied()
        .unwrap_or_default()
        .to_ascii_lowercase();
    1 << (8 + (17 * usize::from(first) + usize::from(last) + bytes.len()) % 55)
}

fn presence_source(spec: &VariableSpec) -> u64 {
    use VariableName::*;
    if spec.count_mode {
        return ALWAYS;
    }
    match spec.name {
        Args | ArgsNames => QUERY | BODY,
        ArgsGet | ArgsGetNames => QUERY,
        ArgsPost | ArgsPostNames => BODY,
        // Bare, v3's one value: the document tree.
        Xml | RequestXml if spec.selection.is_none() => ALWAYS,
        Xml | RequestXml => XML,
        RequestCookies | RequestCookiesNames => COOKIE,
        Files | FilesNames => FILE,
        MultipartPartHeaders => PART_HEADER,
        RequestHeaders => match &spec.selection {
            Some(Selection::Key(key)) => header_bit(key),
            _ => ALWAYS,
        },
        _ => ALWAYS,
    }
}

const SOURCES: usize = 7;
const GET_VALUES: u8 = 1;
const GET_NAMES: u8 = 2;
const POST_VALUES: u8 = 4;
const POST_NAMES: u8 = 8;
const COOKIE_VALUES: u8 = 16;
const COOKIE_NAMES: u8 = 32;
const FILENAME: u8 = 64;

/// The request collections every value of `spec` comes from.
fn sources(spec: &VariableSpec) -> u8 {
    if spec.count_mode {
        return 0;
    }
    match spec.name {
        VariableName::Args => GET_VALUES | POST_VALUES,
        VariableName::ArgsGet => GET_VALUES,
        // `XML:` is pruned by its presence only; it could get a width slot
        // if XML-heavy rulesets show up in profiles.
        VariableName::ArgsPost => POST_VALUES,
        VariableName::ArgsNames => GET_NAMES | POST_NAMES,
        VariableName::ArgsGetNames => GET_NAMES,
        VariableName::ArgsPostNames => POST_NAMES,
        VariableName::RequestCookies => COOKIE_VALUES,
        VariableName::RequestCookiesNames => COOKIE_NAMES,
        VariableName::RequestFilename => FILENAME,
        _ => 0,
    }
}

/// What the texts of a collection are made of.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Alphabet {
    /// Letters and digits only, as is a collection with no text.
    #[default]
    Alphanumeric,
    /// Letters, digits and dots, as in JSON argument paths.
    Dotted,
    /// Letters, digits and `-./:_`.
    Token,
    /// Any byte, or a text too long to be worth scanning.
    Any,
}

/// The longest text of a collection and the narrowest alphabet all its texts
/// are written in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Width {
    longest: usize,
    alphabet: Alphabet,
}

impl Width {
    fn extend(&mut self, text: &str) {
        if self.alphabet == Alphabet::Any {
            return;
        }
        let bytes = text.as_bytes();
        if bytes.len() > 64 || !bytes.iter().copied().all(is_token) {
            self.alphabet = Alphabet::Any;
            return;
        }
        if self.alphabet != Alphabet::Token && !bytes.iter().all(u8::is_ascii_alphanumeric) {
            self.alphabet = if bytes.iter().copied().all(is_dotted) {
                Alphabet::Dotted
            } else {
                Alphabet::Token
            };
        }
        self.longest = self.longest.max(bytes.len());
    }

    fn of<'a>(texts: impl Iterator<Item = &'a str>) -> Self {
        let mut width = Self::default();
        for text in texts {
            width.extend(text);
            if width.alphabet == Alphabet::Any {
                break;
            }
        }
        width
    }

    fn of_names<'a>(texts: impl Iterator<Item = &'a str>, include_php_aliases: bool) -> Self {
        let mut width = Self::default();
        for text in texts {
            width.extend(text);
            if include_php_aliases && width.alphabet != Alphabet::Any {
                if let Some(alias) = crate::variables::php_name(text) {
                    width.extend(&alias);
                }
            }
            if width.alphabet == Alphabet::Any {
                break;
            }
        }
        width
    }
}

/// The widths of the names and values of the request's arguments and
/// cookies, taken once per phase.
#[derive(Clone, Copy, Default)]
pub(super) struct Widths {
    collections: [Width; SOURCES],
    present: u64,
    /// No target is passed over before its values are visited
    /// ([`set_target_gates`]).
    pub(super) ungated: bool,
}

thread_local! {
    static TARGET_GATES: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

/// Whether this thread's transactions pass over targets and rules before
/// visiting their values, by what can rule them out ([`Gate`]): on unless
/// a test that compares outcomes with and without turns it off.
pub(super) fn set_target_gates(on: bool) {
    TARGET_GATES.with(|gates| gates.set(on));
}

impl Widths {
    /// Whether no value of the collections selected by the mask can match,
    /// by the lengths below which none can ([`TooShort::shortest`]).
    fn all_too_short(&self, mut mask: u8, shortest: &[u16; 4]) -> bool {
        while mask != 0 {
            let width = self.collections[mask.trailing_zeros() as usize];
            if width.longest >= usize::from(shortest[width.alphabet as usize]) {
                return false;
            }
            mask &= mask - 1;
        }
        true
    }

    pub(super) fn of(request: &RequestData) -> Self {
        if !TARGET_GATES.with(std::cell::Cell::get) {
            return Self {
                collections: [Width {
                    longest: usize::MAX,
                    alphabet: Alphabet::Any,
                }; SOURCES],
                present: u64::MAX,
                ungated: true,
            };
        }
        let values = |c: &'_ HashMapCollection| Width::of(c.iter().map(|(_, value)| value));
        // Bound the work for requests with many headers by treating every
        // header key as potentially present.
        let mut present = ALWAYS
            | if request.headers.keys() > 32 {
                HEADER_BITS
            } else {
                request
                    .headers
                    .entries()
                    .fold(0, |mask, (key, _)| mask | header_bit(key))
            };
        for (collection, bit) in [
            (&request.args_get, QUERY),
            // Path arguments (`@restpath`) are counted with the query's:
            // `ARGS` and `ARGS_NAMES` hold them, and a rule on `ARGS_GET`
            // is then only kept that may have been passed over.
            (&request.args_path, QUERY),
            (&request.args_post, BODY),
            (&request.cookies, COOKIE),
            (&request.files, FILE),
            (&request.multipart_part_headers, PART_HEADER),
            (&request.xml, XML),
        ] {
            if collection.keys() != 0 {
                present |= bit;
            }
        }
        if request.xml_document {
            present |= XML;
        }
        let mut get_names = Width::of_names(request.args_get.entries().map(|(name, _)| name), true);
        for (name, _) in request.args_path.entries() {
            get_names.extend(name);
            if get_names.alphabet == Alphabet::Any {
                break;
            }
        }
        Self {
            present,
            ungated: false,
            collections: [
                Width::of(
                    request
                        .args_get
                        .iter()
                        .chain(request.args_path.iter())
                        .map(|(_, value)| value),
                ),
                get_names,
                values(&request.args_post),
                Width::of_names(
                    request.args_post.entries().map(|(name, _)| name),
                    request.php_post_names(),
                ),
                values(&request.cookies),
                Width::of_names(request.cookies.entries().map(|(name, _)| name), true),
                Width::of(std::iter::once(request.path.as_str())),
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::ruleset::CompiledRuleset;
    use crate::engine::transaction::Transaction;
    use crate::variables::Collection;
    use std::sync::Arc;

    /// Two leading rules that read only `TX`, so the ruleset prepares their
    /// variables and transactions share them.
    const SETUP: &str = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:'tx.level=2',setvar:'tx.Score=0'"
        SecRule &TX:limit "@eq 0" "id:2,phase:1,pass,nolog,setvar:'tx.limit=5'"
    "#;

    /// A request: its URI, more headers, and its body.
    struct Request {
        uri: &'static str,
        headers: &'static [(&'static str, &'static str)],
        body: &'static str,
    }

    const REQUEST: Request = Request {
        uri: "/shop?item=book&ITEM=pen&p=%41%42%43%44%45%46",
        headers: &[],
        body: "",
    };

    /// Everything a caller can read of a transaction that ran `rules` on
    /// `request`. `touch` takes `TX` before phase 1, so nothing is shared.
    fn outcome(ruleset: CompiledRuleset, touch: bool, request: &Request) -> String {
        let mut tx = Transaction::new(Arc::new(ruleset), 403);
        if touch {
            tx.tx_mut();
        }
        tx.process_uri(request.uri, "POST", "HTTP/1.1").unwrap();
        let headers = [
            ("Host", "shop.example"),
            ("User-Agent", "curl/8"),
            ("X-Trace", "one"),
            ("x-trace", "two"),
        ];
        for (name, value) in headers.iter().chain(request.headers) {
            tx.add_request_header(name, value).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(request.body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        format!(
            "{:?}\n{:?}\n{:?}\n{:?}\n{:?}",
            tx.matched_rules(),
            tx.matched_data(),
            tx.messages(),
            tx.intervention(),
            tx.tx().all(),
        )
    }

    /// Run `rules` after `SETUP` with plans and without, and expect the same
    /// outcome and the rule ids in `matched` among the matched rules.
    fn same_with_and_without_plans(rules: &str, matched: &[&str]) {
        same_on(&REQUEST, rules, matched);
    }

    /// As [`same_with_and_without_plans`], on `request`.
    fn same_on(request: &Request, rules: &str, matched: &[&str]) {
        let load = || CompiledRuleset::from_string(&format!("{SETUP}{rules}")).expect("rules load");
        for touch in [false, true] {
            let planned = outcome(load(), touch, request);
            assert_eq!(
                planned,
                outcome(load().without_plans(), touch, request),
                "{}",
                request.uri
            );
            let ids = planned.lines().next().unwrap();
            for id in matched {
                assert!(ids.contains(&format!("\"{id}\"")), "{id} in {ids}");
            }
        }
    }

    /// The plan of the last rule of phase 1 in `rules` after `SETUP`, target
    /// by target.
    fn planned(rules: &str, targets: usize) -> Vec<String> {
        let ruleset = CompiledRuleset::from_string(&format!("{SETUP}{rules}")).unwrap();
        let plan = ruleset
            .plans_for_phase(crate::engine::phase::Phase::RequestHeaders)
            .last()
            .unwrap();
        (0..targets)
            .map(|position| match plan.target(position) {
                TargetPlan::TxRegex { positions, .. } => format!("tx regex {:?}", positions[0]),
                TargetPlan::Resolver => "resolver".to_string(),
                TargetPlan::TxKey {
                    key,
                    lowered,
                    positions,
                } => format!("tx {key} {lowered} {:?}", positions[0]),
                TargetPlan::HeaderKey { key, lowered } => format!("header {key} {lowered}"),
            })
            .collect()
    }

    #[test]
    fn key_and_shared_tx_regex_selections_are_prepared() {
        assert_eq!(
            planned(
                r#"SecRule TX:Level|TX:later|&TX:limit|TX:/^l/|TX|REQUEST_HEADERS:User-Agent|REQUEST_HEADERS|ARGS:item "@eq 1" "id:10,phase:1,pass""#,
                9
            ),
            [
                "tx Level level Some(0)",
                "tx later later None",
                "tx limit limit Some(2)",
                "tx regex [0, 2]",
                "resolver",
                "header User-Agent user-agent",
                "resolver",
                "resolver",
                // Past the rule's targets.
                "resolver",
            ]
        );
        // A rule that leaves a target out has the resolver apply that.
        assert_eq!(
            planned(
                r#"SecRule TX:level|REQUEST_HEADERS:Host|!REQUEST_HEADERS:Host "@eq 1" "id:10,phase:1,pass""#,
                2
            ),
            ["resolver", "resolver"]
        );
    }

    #[test]
    fn shared_tx_variables_read_the_same() {
        same_with_and_without_plans(
            r#"
            SecRule TX:LEVEL "@eq 2" "id:10,phase:1,pass,log,msg:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}'"
            SecRule TX:level|TX:Score|TX:limit "@ge 0" "id:11,phase:2,pass,log,logdata:'%{MATCHED_VAR_NAME}'"
            SecRule &TX:level "@eq 1" "id:12,phase:2,pass"
            SecRule &TX:missing "@eq 0" "id:13,phase:2,pass"
            SecRule TX:missing "@unconditionalMatch" "id:14,phase:2,pass"
            "#,
            &["10", "11", "12", "13"],
        );
    }

    #[test]
    fn regex_selected_tx_keys_follow_transaction_changes() {
        same_with_and_without_plans(
            r#"
            SecRule REQUEST_METHOD "POST" "id:10,phase:1,pass,setvar:'tx.limit=6',setvar:'!tx.level',setvar:'tx.local=8'"
            SecRule &TX:/^L/ "@eq 2" "id:11,phase:1,pass"
            SecRule REQUEST_METHOD "POST" "id:12,phase:2,pass,setvar:'tx.level=7'"
            SecRule TX:/^L/ "@ge 0" "id:13,phase:2,pass,log,msg:'%{MATCHED_VAR_NAME}'"
            SecRule &TX:/^L/ "@eq 3" "id:14,phase:2,pass"
            "#,
            &["10", "11", "12", "13", "14"],
        );
    }

    #[test]
    fn tx_regex_uses_the_current_collections_defaults_after_replacement() {
        let load = |extra: &str| {
            let rules = format!(
                r#"
                SecAction "id:1,phase:1,pass,nolog,setvar:'tx.{extra}=1'"
                SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass"
                SecRule TX:/^selected/ "@eq 1" "id:3,phase:2,pass"
            "#
            );
            let mut tx =
                Transaction::new(Arc::new(CompiledRuleset::from_string(&rules).unwrap()), 403);
            tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
            tx.process_request_headers().unwrap();
            tx
        };
        let mut source = load("selected");
        let mut destination = load("different");
        std::mem::swap(source.tx_mut(), destination.tx_mut());
        destination.process_request_body().unwrap();
        assert!(destination.matched_rules().iter().any(|id| id == "3"));
    }

    #[test]
    fn shared_comparisons_keep_audit_order_and_follow_tx_edits() {
        let rules = r#"
            SecRule REQUEST_METHOD "@streq POST" "id:10,phase:1,pass"
            SecRule TX:LEVEL "@lt 3" "id:11,phase:1,pass,log,msg:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}'"
            SecRule TX:limit "@gt 4" "id:12,phase:1,pass,log,msg:'%{MATCHED_VARS_NAMES}'"
            SecRule MATCHED_VAR "@unconditionalMatch" "id:20,phase:1,pass"
            SecRule TX:limit "@streq 5" "id:13,phase:1,pass,setvar:'tx.level=9'"
            SecRule TX:Level "@lt 3" "id:14,phase:2,pass"
            SecRule TX:Level "@gt 3" "id:15,phase:2,pass,setvar:'!tx.level'"
            SecRule TX:LEVEL "@gt 3" "id:16,phase:2,pass"
            SecRule TX:limit "!@eq 6" "id:17,phase:2,pass"
            SecRule REQUEST_METHOD "@streq POST" "id:18,phase:2,pass,ctl:ruleRemoveTargetById=19;TX:limit"
            SecRule TX:limit "@eq 5" "id:19,phase:2,pass"
        "#;
        same_with_and_without_plans(rules, &["10", "11", "12", "13", "15", "17", "18"]);
        // A rule's matches are gone when the next rule starts, as in
        // ModSecurity v3.
        let ruleset = CompiledRuleset::from_string(&format!("{SETUP}{rules}")).unwrap();
        assert!(!outcome(ruleset, false, &REQUEST)
            .lines()
            .next()
            .unwrap()
            .contains("\"20\""));
    }

    #[test]
    fn published_comparisons_append_in_order_and_replaced_defaults_are_resolved() {
        let make_tx = |level: u8| {
            let rules = format!(
                r#"
                SecAction "id:1,phase:1,pass,nolog,setvar:tx.level={level}"
                SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass"
                SecRule TX:LEVEL "@eq 1" "id:3,phase:1,pass"
                SecRule TX:LEVEL "@eq 1" "id:4,phase:2,pass"
                SecRule REQUEST_METHOD "@streq GET" "id:5,phase:2,pass"
                SecRule TX:LEVEL "@eq 2" "id:6,phase:2,pass"
            "#
            );
            let mut tx =
                Transaction::new(Arc::new(CompiledRuleset::from_string(&rules).unwrap()), 403);
            tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
            tx.process_request_headers().unwrap();
            tx
        };
        let ids = |tx: &Transaction| {
            tx.matched_data()
                .iter()
                .filter_map(|data| data.rule_id.clone())
                .collect::<Vec<_>>()
        };
        let mut tx = make_tx(1);
        assert_eq!(ids(&tx), ["2", "3"]);
        tx.process_request_body().unwrap();
        assert_eq!(ids(&tx), ["2", "3", "4", "5"]);
        let mut swapped = make_tx(1);
        *swapped.tx_mut() = make_tx(2).tx().clone();
        swapped.process_request_body().unwrap();
        assert_eq!(ids(&swapped), ["2", "3", "5", "6"]);
    }

    #[test]
    fn changed_and_deleted_tx_variables_read_the_same() {
        same_with_and_without_plans(
            r#"
            SecRule REQUEST_METHOD "POST" "id:10,phase:1,pass,setvar:'tx.score=+3',setvar:'!tx.level',setvar:'tx.own=1'"
            SecRule TX:score "@eq 3" "id:11,phase:1,pass"
            SecRule &TX:level "@eq 0" "id:12,phase:1,pass"
            SecRule TX:level "@unconditionalMatch" "id:13,phase:1,pass"
            SecRule TX:OWN "@eq 1" "id:14,phase:1,pass"
            SecRule REQUEST_METHOD "POST" "id:15,phase:2,pass,setvar:'tx.level=7',setvar:'!tx.own'"
            SecRule TX:level "@eq 7" "id:16,phase:2,pass"
            SecRule &TX:own "@eq 0" "id:17,phase:2,pass"
            "#,
            &["10", "11", "12", "14", "15", "16", "17"],
        );
    }

    #[test]
    fn captures_read_the_same() {
        same_with_and_without_plans(
            r#"
            SecRule REQUEST_URI "@rx ^/(\w+)" "id:10,phase:1,pass,capture"
            SecRule TX:1 "@streq shop" "id:11,phase:1,pass"
            SecRule TX:0|TX:2 "@contains shop" "id:12,phase:1,pass"
            "#,
            &["10", "11", "12"],
        );
    }

    #[test]
    fn request_headers_read_the_same() {
        same_with_and_without_plans(
            r#"
            SecRule REQUEST_HEADERS:User-Agent "@contains curl" "id:10,phase:1,pass,log,msg:'%{MATCHED_VAR_NAME}'"
            SecRule REQUEST_HEADERS:X-TRACE "@rx ^t" "id:11,phase:1,pass,log,logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}'"
            SecRule &REQUEST_HEADERS:x-trace "@eq 2" "id:12,phase:1,pass"
            SecRule &REQUEST_HEADERS:Missing "@eq 0" "id:13,phase:1,pass"
            SecRule REQUEST_HEADERS:Missing "@unconditionalMatch" "id:14,phase:1,pass"
            SecRule REQUEST_HEADERS:host "@streq shop.example" "id:15,phase:2,pass,chain"
                SecRule TX:limit "@eq 5" "chain"
                SecRule REQUEST_HEADERS:User-Agent "!@contains wget" ""
            "#,
            &["10", "11", "12", "13", "15"],
        );
    }

    #[test]
    fn target_removals_apply_the_same() {
        same_with_and_without_plans(
            r#"
            SecRule REQUEST_METHOD "POST" "id:10,phase:1,pass,ctl:ruleRemoveTargetById=11;TX:level,ctl:ruleRemoveTargetById=12;REQUEST_HEADERS:User-Agent,ctl:ruleRemoveTargetByTag=quiet;REQUEST_HEADERS:x-trace"
            SecRule TX:level|TX:limit "@ge 1" "id:11,phase:1,pass,log,logdata:'%{MATCHED_VAR_NAME}'"
            SecRule REQUEST_HEADERS:User-Agent|REQUEST_HEADERS:Host "@rx ." "id:12,phase:1,pass,log,logdata:'%{MATCHED_VAR_NAME}'"
            SecRule &REQUEST_HEADERS:X-Trace "@eq 0" "id:13,phase:1,pass,tag:'quiet'"
            SecRule &REQUEST_HEADERS:X-Trace "@eq 2" "id:14,phase:1,pass"
            "#,
            &["10", "11", "12", "13", "14"],
        );
    }

    /// Every text of up to three of `letters`, and `more`.
    fn texts(letters: &str, more: &[&str]) -> Vec<String> {
        let mut texts = vec![String::new()];
        let mut last = texts.clone();
        for _ in 0..3 {
            last = last
                .iter()
                .flat_map(|text| letters.chars().map(move |c| format!("{text}{c}")))
                .collect();
            texts.extend(last.iter().cloned());
        }
        texts.extend(more.iter().map(|text| text.to_string()));
        texts
    }

    #[test]
    fn the_kept_transformations_keep_the_alphabet_and_the_length() {
        let more = [
            "0x41",
            "0X4a4b",
            "4142",
            "aGVsbG8",
            "cGVu",
            "a--b",
            "--",
            "..",
            "./a",
            "a/../b",
            "/x/",
            "a//b",
            "a/./b",
            "x:/y",
            "C:/a/../b",
            "_-_",
            "a.b.c",
            "A/B/../../c",
        ];
        type Within = fn(u8) -> bool;
        let cases: [(&[&str], &str, Within); 3] = [
            (KEEP_TOKENS, "aZ0-./:_", is_token),
            (KEEP_ALPHANUMERICS, "aZ09xf.", is_dotted),
            (KEEP_ALPHANUMERICS, "aZ09xf", |b| b.is_ascii_alphanumeric()),
        ];
        for (kept, letters, alphabet) in cases {
            let inputs: Vec<String> = texts(letters, &more)
                .into_iter()
                .filter(|text| text.bytes().all(alphabet))
                .collect();
            assert!(inputs.len() > 250);
            for name in kept {
                let transformation = crate::transformations::create_transformation(name)
                    .unwrap_or_else(|_| panic!("{name} exists"));
                for input in &inputs {
                    let output = transformation.transform(input);
                    assert!(
                        output.len() <= input.len() && output.bytes().all(alphabet),
                        "{name} turns {input:?} into {output:?}"
                    );
                }
            }
        }
    }

    /// The bounds of a rule with this operator and these transformations.
    fn too_short(operator: &str, actions: &str) -> Option<(usize, usize)> {
        let rule = format!(r#"SecRule ARGS "{operator}" "id:10,phase:1,pass{actions}""#);
        let ruleset = CompiledRuleset::from_string(&rule).unwrap();
        let plan = &ruleset.plans_for_phase(crate::engine::phase::Phase::RequestHeaders)[0];
        plan.too_short
            .as_ref()
            .map(|bounds| (bounds.token, bounds.alphanumeric))
    }

    #[test]
    fn a_rule_gets_bounds_only_where_its_values_keep_their_alphabet() {
        assert_eq!(too_short("@rx ^[a-z]{6,}$", ""), Some((6, 6)));
        assert_eq!(
            too_short("@rx ^[a-z]{6,}$", ",t:urlDecodeUni,t:lowercase"),
            Some((6, 6))
        );
        // `../` is made of token bytes, not of letters and digits.
        assert_eq!(too_short(r"@rx \.\./etc", ""), Some((6, usize::MAX)));
        // Cleaning a path can change a value with dots and slashes.
        assert_eq!(
            too_short("@rx ^[a-z]{6,}$", ",t:normalizePath"),
            Some((0, 6))
        );
        // These can make a short value long, or letters out of digits.
        for actions in [",t:hexEncode", ",t:base64Decode", ",t:lowercase,t:sha1"] {
            assert_eq!(too_short("@rx ^[a-z]{6,}$", actions), None, "{actions}");
        }
        // Nothing to gain, a negated operator, an operand read per request,
        // another operator.
        assert_eq!(too_short("@rx a", ""), None);
        assert_eq!(too_short("!@rx ^[a-z]{6,}$", ""), None);
        assert_eq!(too_short("@rx ^%{tx.pattern}[a-z]{6}$", ""), None);
        assert_eq!(too_short("@contains abcdefgh", ""), None);
    }

    #[test]
    fn bounds_rule_out_short_values_of_a_narrow_alphabet_only() {
        let bounds = TooShort::new(4, 4, 6);
        for (value, out) in [
            ("", true),
            ("abc", true),
            ("abcde", true),
            ("abcdef", false),
            ("a.c", true),
            ("a.cd", false),
            ("a c", false),
            ("a%41", false),
            ("é", false),
        ] {
            assert_eq!(bounds.rules_out(value.as_bytes()), out, "{value:?}");
        }
        // A long value is not scanned.
        assert!(!bounds.rules_out("a".repeat(65).as_bytes()));
        let letters_only = TooShort::new(0, 0, 80);
        assert!(letters_only.rules_out("a".repeat(64).as_bytes()));
    }

    #[test]
    fn values_ruled_out_early_match_the_same() {
        same_with_and_without_plans(
            r#"
            SecRule ARGS "@rx ^[a-z]{6,}$" "id:10,phase:1,pass"
            SecRule ARGS "@rx ^[a-z]{3,}$" "id:11,phase:1,pass,t:lowercase,log,logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}'"
            SecRule ARGS "!@rx ^[a-z]{6,}$" "id:12,phase:1,pass"
            # A key selects regardless of case: item and ITEM both.
            SecRule ARGS:ITEM "@rx ^[0-9a-f]{6}$" "id:13,phase:1,pass,t:hexEncode"
            SecRule ARGS:p "@rx ^[A-Z]{6}$" "id:14,phase:1,pass,t:urlDecodeUni"
            SecRule ARGS:p "@rx ^[a-z]{6}$" "id:15,phase:1,pass,t:urlDecodeUni,t:lowercase,multiMatch"
            SecRule &ARGS:item "@rx ^2$" "id:16,phase:1,pass"
            SecRule &ARGS:item "@rx ^[0-9]{2}$" "id:17,phase:1,pass"
            SecRule ARGS_NAMES|REQUEST_HEADERS:User-Agent "@rx ^[a-z/0-9]{6}$" "id:18,phase:2,pass"
            SecRule ARGS "@rx ^(\w)\w{3}$" "id:19,phase:2,pass,capture,chain"
                SecRule TX:1 "@rx ^b$" ""
            "#,
            &["11", "12", "13", "14", "15", "16", "18", "19"],
        );
    }

    #[test]
    fn a_width_is_the_longest_text_and_the_alphabet_of_all() {
        let width = |texts: &[&str]| {
            let width = Width::of(texts.iter().copied());
            (width.longest, width.alphabet)
        };
        assert_eq!(width(&[]), (0, Alphabet::Alphanumeric));
        assert_eq!(width(&["", "abc", "Z9"]), (3, Alphabet::Alphanumeric));
        assert_eq!(width(&["abc", "a.b/c:d_e-f", "x"]), (11, Alphabet::Token));
        assert_eq!(width(&["a.b", "abcdef"]), (6, Alphabet::Dotted));
        assert_eq!(width(&["a-b", "a.b"]), (3, Alphabet::Token));
        assert_eq!(width(&["a.b", "a-b"]), (3, Alphabet::Token));
        for other in ["a b", "a%41", "é", "a=b", "a\0"] {
            assert_eq!(width(&["abc", other, "a.b"]).1, Alphabet::Any, "{other:?}");
        }
        let long = "a".repeat(65);
        assert_eq!(width(&[&long[..64]]), (64, Alphabet::Alphanumeric));
        assert_eq!(width(&["abc", &long]).1, Alphabet::Any);
    }

    /// Which targets of the one rule in `rule` the widths of a request with
    /// this URI and `Cookie` header rule out.
    fn ruled_out(rule: &str, uri: &str, cookie: &str) -> Vec<bool> {
        let ruleset = CompiledRuleset::from_string(rule).unwrap();
        let phase = crate::engine::phase::Phase::RequestHeaders;
        let plan = &ruleset.plans_for_phase(phase)[0];
        let mut request = RequestData::new();
        request.set_uri(uri);
        request.add_header("Cookie", cookie);
        let widths = Widths::of(&request);
        (0..ruleset.rules_for_phase(phase)[0].variables.len())
            .map(|position| plan.rules_out_target(position, &widths))
            .collect()
    }

    #[test]
    fn a_target_is_ruled_out_when_no_value_of_its_collections_can_match() {
        let rule = |targets: &str, actions: &str| {
            format!(r#"SecRule {targets} "@rx ^[a-z]{{6,}}$" "id:10,phase:1,pass{actions}""#)
        };
        let all = "ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|ARGS_GET_NAMES|ARGS_POST_NAMES\
                   |REQUEST_COOKIES|REQUEST_COOKIES_NAMES|XML:/*";
        // Short letters and digits everywhere.
        assert_eq!(
            ruled_out(&rule(all, ""), "/?item=book&n=1", "sid=abc12"),
            [true; 9]
        );
        // One value long enough, one name long enough, a cookie with a space.
        assert_eq!(
            ruled_out(&rule(all, ""), "/?item=booked&author=x", "sid=a b"),
            [false, false, true, false, false, true, false, true, true]
        );
        // Path normalization preserves the dotted alphabet and cannot lengthen a dotted word.
        let uri = "/?a=b.c&d=e";
        assert_eq!(ruled_out(&rule("ARGS", ""), uri, ""), [true]);
        assert_eq!(ruled_out(&rule("ARGS", ",t:lowercase"), uri, ""), [true]);
        assert_eq!(
            ruled_out(&rule("ARGS", ",t:normalizePath"), uri, ""),
            [true]
        );
        assert_eq!(ruled_out(&rule("ARGS", ",t:hexEncode"), uri, ""), [false]);
        // A selection takes values of the same collections; a count is not a
        // value of them, and other variables are not looked at.
        assert_eq!(
            ruled_out(
                &rule(
                    "ARGS:item|ARGS:/^it/|&ARGS|&ARGS:item|REQUEST_HEADERS|REQUEST_URI",
                    ""
                ),
                "/?item=book",
                ""
            ),
            [true, true, false, false, false, false]
        );
    }

    #[test]
    fn filename_bounds_preserve_matches_for_paths_and_counted_targets() {
        let rules = r#"
            SecRule REQUEST_FILENAME "@rx ^/[a-z]{6}$" "id:10,phase:1,pass"
            SecRule REQUEST_FILENAME "!@rx ^/[a-z]{6}$" "id:11,phase:1,pass"
            SecRule &REQUEST_FILENAME "@rx ^1$" "id:12,phase:1,pass"
            SecRule REQUEST_FILENAME "@rx ^/[a-z]{6}$" "id:13,phase:2,pass,t:lowercase,multiMatch"
        "#;
        for (uri, ids) in [
            ("/abc?longquery=abcdef", &["11", "12"][..]),
            ("/abcdef", &["10", "12", "13"][..]),
            ("/ABCDEF", &["11", "12", "13"][..]),
            ("/a+b", &["11", "12"][..]),
            ("/%61bcdef", &["10", "12", "13"][..]),
            ("/%61bc", &["11", "12"][..]),
        ] {
            same_on(&Request { uri, ..REQUEST }, rules, ids);
        }
    }

    #[test]
    fn whole_rule_width_checks_preserve_mixed_targets_and_chain_flow() {
        let rules = r#"
            SecRule ARGS|REQUEST_COOKIES "@rx ^[a-z]{6}$" "id:10,phase:1,pass,chain"
                SecRule REQUEST_METHOD "@streq POST" "setvar:'tx.chain=1'"
            SecRule ARGS|REQUEST_METHOD "@rx ^POST$" "id:11,phase:1,pass"
            SecRule ARGS|&REQUEST_COOKIES "@rx ^0$" "id:12,phase:1,pass"
            SecRule TX:chain "@eq 1" "id:13,phase:1,pass"
            SecRule ARGS|REQUEST_COOKIES "!@rx ^[a-z]{6}$" "id:14,phase:1,pass"
        "#;
        for (uri, headers, ids) in [
            ("/?x=abc", &[][..], &["11", "12", "14"][..]),
            ("/?x=abcdef", &[][..], &["10", "11", "12", "13"][..]),
            (
                "/?x=abc",
                &[("Cookie", "sid=abcdef")][..],
                &["10", "11", "13", "14"][..],
            ),
        ] {
            same_on(
                &Request {
                    uri,
                    headers,
                    ..REQUEST
                },
                rules,
                ids,
            );
        }
    }

    #[test]
    fn dotted_names_can_match_a_dot_and_cannot_match_a_slash() {
        let request = Request {
            uri: "/?json.items.0.sku=book",
            ..REQUEST
        };
        same_on(
            &request,
            r#"
            SecRule ARGS_NAMES "@rx [./]sku$" "id:10,phase:1,pass,t:lowercase"
            SecRule ARGS_NAMES "@rx /sku$" "id:11,phase:1,pass,t:normalizePath"
            SecRule ARGS_NAMES "@pm .sku /name" "id:12,phase:1,pass"
            SecRule ARGS_NAMES "!@pm /sku" "id:13,phase:1,pass"
        "#,
            &["10", "12", "13"],
        );
    }

    #[test]
    fn phrase_bounds_keep_matching_inputs_and_unsafe_transforms() {
        let rules = r#"
            SecRule ARGS "@pm longphrase ab.cd" "id:10,phase:1,pass"
            SecRule ARGS "!@pm longphrase" "id:11,phase:1,pass"
            SecRule ARGS "@pm 626f6f6b" "id:12,phase:1,pass,t:hexEncode"
            SecRule ARGS "@pm ab.cd" "id:13,phase:1,pass,multiMatch,t:lowercase"
        "#;
        same_on(
            &Request {
                uri: "/?q=book&x=AB.CD",
                ..REQUEST
            },
            rules,
            &["10", "11", "12", "13"],
        );
    }

    #[test]
    fn targets_ruled_out_by_the_request_match_the_same() {
        let rules = r#"
            SecParseXmlIntoArgs On
            SecRule ARGS "@rx ^[a-z]{6,}$" "id:10,phase:1,pass"
            SecRule ARGS "@rx ^[a-z]{6,}$" "id:11,phase:2,pass,log,logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}'"
            SecRule ARGS_GET|ARGS_POST "@rx ^[a-z ]{8,}$" "id:12,phase:2,pass"
            SecRule ARGS_NAMES "@rx ^[a-z.]{7,}$" "id:13,phase:2,pass"
            SecRule ARGS_GET_NAMES|ARGS_POST_NAMES "@rx ^[a-z]{4}$" "id:14,phase:2,pass"
            SecRule REQUEST_COOKIES "@rx ^[a-z]{4}$" "id:15,phase:1,pass"
            SecRule REQUEST_COOKIES_NAMES "@rx ^[a-z]{5}$" "id:16,phase:1,pass"
            SecRule XML:/* "@rx ^[a-z]{6}$" "id:17,phase:2,pass"
            SecRule &ARGS "@rx ^[0-9]{2}$" "id:18,phase:2,pass"
            SecRule &ARGS "@rx ^[0-9]$" "id:19,phase:2,pass"
            SecRule ARGS|REQUEST_HEADERS:User-Agent "@rx ^[a-z/0-9]{6}$" "id:20,phase:2,pass"
            SecRule ARGS "@rx <script" "id:21,phase:2,pass,t:lowercase"
            SecRule ARGS|!ARGS:item "@rx ^[a-z]{3,4}$" "id:22,phase:2,pass"
            SecRule ARGS:/^it/ "@rx ^[a-z]{3,4}$" "id:23,phase:2,pass,multiMatch"
            SecRule ARGS "!@rx ^[a-z]{6,}$" "id:24,phase:2,pass"
            SecRule ARGS "@rx ^[0-9a-f]{6}$" "id:25,phase:2,pass,t:hexEncode"
            SecRule ARGS "@rx ^(\\w)\\w{5}$" "id:26,phase:2,pass,capture,chain"
                SecRule TX:1 "@rx ^[a-z]$" ""
        "#;
        const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");
        let cases: [(Request, &[&str]); 6] = [
            (
                Request {
                    uri: "/shop?item=book&ITEM=pen",
                    headers: &[("Cookie", "sid=abc; theme=dark")],
                    body: "",
                },
                &["14", "15", "16", "20", "23", "24", "25"],
            ),
            (
                Request {
                    uri: "/shop?item=book",
                    headers: &[FORM],
                    body: "comment=hello+world&n=1&author=anyone&tag=new",
                },
                &["11", "12", "13", "14", "20", "22", "23", "24", "26"],
            ),
            (
                Request {
                    uri: "/shop?n=1&ref=search",
                    headers: &[("Content-Type", "application/json")],
                    body: r#"{"user":{"name":"visitor","tags":["a","bcdefg"]}}"#,
                },
                &["10", "11", "13", "20", "24", "26"],
            ),
            (
                Request {
                    uri: "/shop",
                    headers: &[("Content-Type", "application/xml")],
                    body: r#"<order id="123456"><item>widget</item><n>1</n></order>"#,
                },
                &["11", "13", "17", "20", "24", "26"],
            ),
            (
                Request {
                    uri: "/shop?q=%3CScript%3Ealert(1)&x=1",
                    headers: &[("Cookie", "a b=c d")],
                    body: "",
                },
                &["19", "20", "21", "24"],
            ),
            (
                Request {
                    uri: "/shop",
                    headers: &[],
                    body: "",
                },
                &["19", "20"],
            ),
        ];
        for (request, matched) in &cases {
            same_on(request, rules, matched);
        }
    }
}
