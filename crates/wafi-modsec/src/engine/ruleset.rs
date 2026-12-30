//! Compiled ruleset for efficient rule matching.

use super::control::tag_bloom;
use super::literals::ChainLiterals;
use super::values::UNTRANSFORMED;
use crate::actions::{
    apply_logging, execute_actions_without_metadata, named_status, rule_metadata,
    rule_metadata_after_defaults, ActionResult, DisruptiveOutcome, RuleMetadata, SetVarOp,
};
use crate::error::{Error, Result};
use crate::operators::{
    compile_operator, InvalidByteRange, NoMatchOperator, Operator, PmOperator,
    ValidateByteRangeOperator,
};
use crate::parser::{
    Action, DataAction, Directive, DisruptiveAction, FlowAction, MetadataAction, OperatorName,
    OperatorSpec, Parser, RuleEngineMode as ParserRuleEngineMode, RuleIdSelector, Selection,
    UnicodeMapFile, UpdateTargetById, UpdateTargetByMetadata, VariableName, VariableSpec,
    XmlTarget,
};
use crate::transformations::{TransformationPipeline, UnicodeMap};

use super::operand_macro;
use super::phase::Phase;
use super::plan::{PhaseHeads, RulePlan};
use super::transaction::InitialState;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// A parsed SecRule ready for execution.
#[derive(Clone)]
pub struct CompiledRule {
    /// The rule's file and line, for the audit log.
    pub(crate) source: Option<(Arc<str>, usize)>,
    /// Rule ID.
    pub id: Option<String>,
    /// Rule phase.
    pub phase: Phase,
    /// Variable specifications.
    pub variables: Vec<VariableSpec>,
    /// Compiled operator.
    pub operator: Arc<dyn Operator>,
    /// Original operator specification (retained for runtime macro expansion).
    pub operator_spec: OperatorSpec,
    /// Whether operator is negated.
    pub operator_negated: bool,
    /// Whether a numeric operator's argument holds a macro the engine cannot
    /// resolve. `operator` then never matches and the argument is not
    /// expanded. Decided at load time, so evaluation only tests this flag.
    pub operand_unresolvable: bool,
    /// Whether the operator argument holds a `%{...}` macro to expand at each
    /// evaluation. Decided at load time, as the argument can be long.
    pub operand_has_macro: bool,
    /// Transformation pipeline.
    pub transformations: TransformationPipeline,
    /// Actions to execute on match.
    pub actions: Vec<Action>,
    /// The `tag:` values among `actions`, in the order they were written.
    /// Collected at load time: once a `ctl:ruleRemoveTargetByTag` has fired,
    /// every rule evaluated after it is asked for its tags.
    pub tags: Vec<String>,
    /// The `xmlns:prefix=uri` bindings declared on this rule for XPath
    /// namespace resolution.
    pub xmlns: Vec<(String, String)>,
    /// The tags hashed into one word ([`tag_bloom`]): a transaction whose
    /// `ctl:` removed rules or targets by tag compares the strings only of a
    /// rule whose word shares a bit with the removed tags'.
    pub(crate) tag_bloom: u64,
    /// The id as a number, as `ctl:ruleRemoveById` ranges compare it.
    pub(crate) id_number: Option<u64>,
    /// For a `multiMatch` rule, the chain of each stage of its
    /// transformations, numbered: none, the first transformation, the first
    /// two, and so on (super::values). Empty for any other rule.
    pub(crate) stage_pipelines: Box<[TransformationPipeline]>,
    /// Whether the operator runs at every stage of the transformation
    /// pipeline (`multiMatch`), not only on the transformed value. Collected
    /// at load time with the tags.
    pub multi_match: bool,
    /// Where a match of this rule resumes when its last flow action is
    /// `skipAfter`: the marker's position in the rule's phase, or `None` for a
    /// marker that does not exist. Resolved once every marker is known, so a
    /// jump does not look the name up.
    pub skip_after_index: Option<usize>,
    /// What a match does: `actions` as `execute_actions_without_metadata`
    /// reads them. Worked out at load time, as the actions are fixed by then,
    /// so a match copies neither its `setvar`s nor its `ctl:`s.
    pub on_match: ActionResult,
    /// The `setvar` actions a `SecRuleUpdateActionById` adds. ModSecurity v3
    /// runs them once the rule, with its whole chain, has matched, rather than
    /// for each value the rule matched as it does the rule's own.
    pub full_match_setvars: Vec<SetVarOp>,
    /// What a match reports: `actions` as `rule_metadata` reads them, its
    /// `msg` and `logdata` with their macros unexpanded, which a match
    /// expands. Worked out at load time, so a match that logs nothing and
    /// does not intervene reads no metadata at all.
    pub metadata: RuleMetadata,
    /// Whether this rule is part of a chain.
    pub is_chain: bool,
    /// Index of next rule in chain (if any).
    pub chain_next: Option<usize>,
    /// The preset the rule belongs to, numbered from 0 in the order the
    /// presets first appear ([`PRESET_TAG`]); a chain's links belong to its
    /// starter's. A rule of a preset runs only in a transaction of that
    /// preset; a rule of none runs in every transaction.
    pub(crate) preset: Option<u16>,
}

/// The tag prefix that makes a rule part of a preset: `tag:'wafi-preset/x'`
/// puts it in preset `x`. A transaction started with a preset
/// ([`super::ModSecurity::new_transaction_with_preset`]) runs the rules of
/// that preset and the rules of none, in rule order; any other transaction
/// runs only the rules of none. Each preset's leading rules of phase 1 are
/// prepared on their own (super::transaction::InitialState), so a site's
/// tuning written before a rule set's initialization keeps that
/// initialization prepared.
pub const PRESET_TAG: &str = "wafi-preset/";

impl CompiledRule {
    /// The rule's `tag:` values, in the order they were written.
    pub fn tags(&self) -> impl Iterator<Item = &str> + Clone {
        self.tags.iter().map(String::as_str)
    }
}

impl std::fmt::Debug for CompiledRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRule")
            .field("id", &self.id)
            .field("phase", &self.phase)
            .field("variables", &self.variables)
            .field("operator_negated", &self.operator_negated)
            .field("is_chain", &self.is_chain)
            .finish()
    }
}

/// Rules grouped by phase for efficient processing.
pub struct Rules {
    /// Rules organized by phase.
    by_phase: HashMap<Phase, Vec<CompiledRule>>,
    /// Markers for skipAfter, as the index the marker occupies in *each*
    /// phase's rule list. A marker separates rules in every phase, not only in
    /// the phase of the rules written around it, so a phase-2 `skipAfter` must
    /// be able to resume at the phase-2 position of the same marker.
    markers: HashMap<String, HashMap<Phase, usize>>,
}

impl Rules {
    /// Create empty rules.
    pub fn new() -> Self {
        Self {
            by_phase: HashMap::new(),
            markers: HashMap::new(),
        }
    }

    /// Add a rule to a specific phase.
    pub fn add(&mut self, phase: Phase, rule: CompiledRule) {
        self.by_phase.entry(phase).or_default().push(rule);
    }

    /// Record a marker at the current end of every phase's rule list.
    pub fn add_marker(&mut self, name: String) {
        let positions = Phase::ALL
            .iter()
            .map(|&phase| (phase, self.by_phase.get(&phase).map_or(0, |v| v.len())))
            .collect();
        self.markers.insert(name, positions);
    }

    /// Get rules for a phase.
    pub fn for_phase(&self, phase: Phase) -> &[CompiledRule] {
        self.by_phase
            .get(&phase)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Get a marker's position within one phase.
    pub fn marker(&self, name: &str, phase: Phase) -> Option<usize> {
        self.markers.get(name).and_then(|p| p.get(&phase)).copied()
    }

    /// Get total rule count.
    pub fn count(&self) -> usize {
        self.by_phase.values().map(|v| v.len()).sum()
    }

    /// Set each chain starter's logging flags as v3 leaves them on the
    /// message the chain shares: the links run their actions first, deepest
    /// first, each after the chain's phase's `SecDefaultAction`, and the starter's
    /// actions last, as `RuleWithOperator::evaluate` completes a link's match
    /// before running its parent's `executeActionsAfterFullMatch`
    /// (`src/rule_with_operator.cc`).
    ///
    /// The same order decides the status of the starter's `deny`: a link's
    /// `status` sets it (`Status::evaluate`) unless one run after it, nearer
    /// the starter, does.
    ///
    /// Called once the rules' actions are final, after the action updates.
    fn apply_chain_logging(&mut self) {
        for rules in self.by_phase.values_mut() {
            let links: HashSet<usize> = rules.iter().filter_map(|r| r.chain_next).collect();
            for start in 0..rules.len() {
                if links.contains(&start) || rules[start].chain_next.is_none() {
                    continue;
                }
                let mut chain = Vec::new();
                let mut next = rules[start].chain_next;
                while let Some(link) = next {
                    chain.push(link);
                    next = rules[link].chain_next;
                }
                let mut flags = RuleMetadata::default();
                for &link in chain.iter().rev() {
                    apply_logging(&rules[link].actions, &mut flags);
                }
                apply_logging(&rules[start].actions, &mut flags);
                let link_status = chain
                    .iter()
                    .find_map(|&link| named_status(&rules[link].actions));
                let starter = &mut rules[start];
                starter.metadata.nolog = flags.nolog;
                starter.metadata.no_audit_log = flags.no_audit_log;
                if let Some(status) =
                    link_status.filter(|_| named_status(&starter.actions).is_none())
                {
                    starter
                        .actions
                        .insert(0, Action::Metadata(MetadataAction::Status(status)));
                    if let Some(DisruptiveOutcome::Deny(_) | DisruptiveOutcome::Block) =
                        starter.on_match.disruptive
                    {
                        starter.on_match.disruptive = Some(DisruptiveOutcome::Deny(status));
                    }
                }
            }
        }
    }

    /// Set every rule's [`CompiledRule::skip_after_index`] from the markers
    /// recorded so far.
    ///
    /// Called once the whole ruleset is compiled: a marker is declared after
    /// the rules that jump to it, and a name declared twice resolves to its
    /// last declaration, as [`marker`](Self::marker) answers at request time.
    ///
    /// A name that is no marker but a rule's id (`rule_starts`, where each
    /// rule starts in every phase) resumes with what follows that rule, as
    /// Coraza reads it: in its phase after the rule and its chain, in
    /// another phase where it would be, and where it was for a rule removed
    /// at load. v3 knows markers only, and skips the rest of the phase for
    /// any other name, so this runs more rules, never fewer.
    fn resolve_skip_targets(&mut self, rule_starts: &HashMap<String, [usize; 5]>) {
        let Self { by_phase, markers } = self;
        for (phase, rules) in by_phase.iter_mut() {
            let slot = Phase::ALL.iter().position(|p| p == phase).unwrap_or(0);
            let mut targets = Vec::with_capacity(rules.len());
            for rule in rules.iter() {
                let target =
                    skip_after_marker(&rule.actions).and_then(|name| match markers.get(name) {
                        Some(positions) => positions.get(phase).copied(),
                        None => {
                            let start = rule_starts.get(name.trim())?[slot];
                            Some(rule_end(rules, start, name.trim()))
                        }
                    });
                targets.push(target);
            }
            for (rule, target) in rules.iter_mut().zip(targets) {
                rule.skip_after_index = target;
            }
        }
    }

    /// Number every rule's transformation chain, the same chains alike and
    /// no transformation as [`UNTRANSFORMED`], so that a phase can keep what
    /// a chain made of a value for every rule with that chain
    /// (super::values).
    ///
    /// Called once the rules' actions are final, after the action updates.
    /// Give every rule tagged [`PRESET_TAG`]`<name>`, and the links of its
    /// chain, the number of preset `name`, numbered in the order the presets
    /// first appear (by phase, then rule order). Returns their names.
    fn assign_presets(&mut self) -> Result<Box<[Box<str>]>> {
        let mut names: Vec<Box<str>> = Vec::new();
        for phase in Phase::ALL {
            let Some(rules) = self.by_phase.get_mut(&phase) else {
                continue;
            };
            let mut starter: Option<Option<u16>> = None;
            for rule in rules.iter_mut() {
                let mut own = None;
                for name in rule
                    .tags
                    .iter()
                    .filter_map(|tag| tag.strip_prefix(PRESET_TAG))
                {
                    let number = match names.iter().position(|known| &**known == name) {
                        Some(number) => number,
                        None => {
                            names.push(name.into());
                            names.len() - 1
                        }
                    };
                    let number =
                        u16::try_from(number).map_err(|_| Error::InvalidActionArgument {
                            action: "tag".into(),
                            message: "more than 65535 presets".into(),
                        })?;
                    if own.is_some_and(|own| own != number) || starter.is_some() {
                        return Err(Error::InvalidActionArgument {
                            action: "tag".into(),
                            message: format!(
                                "rule {} is in more than one preset, or is a chain link with a preset tag",
                                rule.id.as_deref().unwrap_or("without an id")
                            ),
                        });
                    }
                    own = Some(number);
                }
                rule.preset = match starter {
                    Some(preset) => preset,
                    None => own,
                };
                starter = rule.chain_next.map(|_| rule.preset);
            }
        }
        Ok(names.into_boxed_slice())
    }

    /// Number the rules' transformation chains; how many numbers there are
    /// (every chain's is below it).
    fn number_chains(&mut self) -> u32 {
        let mut numbers = HashMap::new();
        let mut number = |identity| {
            let next = UNTRANSFORMED + 1 + numbers.len() as u32;
            *numbers.entry(identity).or_insert(next)
        };
        for rules in self.by_phase.values_mut() {
            for rule in rules {
                let pipeline = &rule.transformations;
                let id = if pipeline.is_empty() {
                    UNTRANSFORMED
                } else {
                    number(pipeline.identity())
                };
                if rule.multi_match {
                    rule.stage_pipelines = (0..=pipeline.len())
                        .map(|len| {
                            let mut stage = pipeline.prefix(len);
                            stage.set_id(if len == 0 {
                                UNTRANSFORMED
                            } else {
                                number(pipeline.prefix_identity(len))
                            });
                            stage
                        })
                        .collect();
                }
                rule.transformations.set_id(id);
            }
        }
        UNTRANSFORMED + 1 + numbers.len() as u32
    }
}

impl Default for Rules {
    fn default() -> Self {
        Self::new()
    }
}

/// A fully compiled ruleset ready for transaction processing.
pub struct CompiledRuleset {
    /// Compiled rules.
    rules: Rules,
    /// Rule engine mode.
    engine_mode: RuleEngineMode,
    body_config: super::body::BodyConfig,
    /// What the leading rules of phase 1 leave behind in every transaction,
    /// when they read nothing of the request: for a transaction of no
    /// preset first, then for each preset's.
    initial_states: Box<[Option<InitialState>]>,
    /// The names of the presets, by number.
    presets: Box<[Box<str>]>,
    /// A plan for every rule, by phase and position.
    plans: HashMap<Phase, Vec<RulePlan>>,
    /// What the loop over each phase's rules reads of every rule, from the
    /// rules and their final plans, by phase number.
    heads: [PhaseHeads; 5],
    /// The strings the operators of each group of rules need, a group being
    /// the rules of a phase with one transformation chain (super::literals).
    chain_literals: Vec<Option<ChainLiterals>>,
    /// How many transformation chains the rules have (their numbers are
    /// below this).
    chains: u32,
    /// The `SecComponentSignature` names, in the order written.
    components: Vec<String>,
    /// `SecWebAppId` (empty unless set, as in v3).
    web_app_id: Arc<str>,
    /// `SecCollectionTimeout`, if set.
    collection_timeout: Option<u64>,
    /// `SecPcreMatchLimit`, if set (crate::pcre).
    pcre_match_limit: Option<u64>,
    /// The audit log (`SecAuditEngine` and the others), when on.
    audit_log: Option<Arc<super::audit::AuditLog>>,
    /// The MaxMind DB `SecGeoLookupDb` names, read when the rules load.
    geo_db: Option<Arc<wafi_common::mmdb::Reader>>,
    /// `SecHttpBlKey`: the key httpbl.org's blocklist demands (`@rbl`).
    httpbl_key: Option<String>,
    /// What answers `@rbl`, set by the host (`ModSecurity::with_dns_resolver`).
    pub(crate) dns: std::sync::OnceLock<Arc<dyn super::dns::DnsResolver>>,
    /// This ruleset's identity for the cache of verdicts across requests
    /// (super::cross): unique in the process, so that a reload starts anew.
    cross_generation: u64,
    /// How many rules have a slot in that cache.
    cross_slots: u32,
}

/// Whether `rule`'s verdict on a value depends on nothing but the value's
/// bytes, so that the verdict of an earlier request holds (super::cross):
/// an operand without macros, an operator that reads no state and writes
/// none (no `@restpath`, `@geoLookup`, `@rbl`, files or datasets read at
/// match time), and no search that can end without an answer (which sets
/// MSC_PCRE_ERROR).
fn cacheable_verdict(rule: &CompiledRule) -> bool {
    use crate::parser::OperatorName::*;
    !rule.variables.is_empty()
        && !rule.operand_has_macro
        && !rule.operand_unresolvable
        && !rule.operator.may_report_regex_error()
        && matches!(
            rule.operator_spec.name,
            Rx | RxGlobal
                | Pm
                | PmFromFile
                | Pmf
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
                | DetectSqli
                | DetectXss
                | DetectSqli2
                | DetectXss2
                | DetectLookup
                | DetectPath
                | DetectRce
                | DetectSsti
                | DetectNosql
                | DetectSsrf
                | DetectXxe
                | DetectDeser
                | DetectLdap
                | DetectXpath
                | DetectCode
                | DetectSemantic
                | DetectResponseLeak
                | ValidateUrlEncoding
                | ValidateUtf8Encoding
                | ValidateByteRange
        )
}

/// Rule engine operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuleEngineMode {
    /// Rules are enabled and will block.
    #[default]
    On,
    /// Rules are enabled but will only detect.
    DetectionOnly,
    /// Rules are disabled.
    Off,
}

impl CompiledRuleset {
    /// The configured body inspection policy.
    pub fn body_config(&self) -> &super::body::BodyConfig {
        &self.body_config
    }

    /// Create an empty ruleset.
    pub fn new() -> Self {
        Self {
            rules: Rules::new(),
            engine_mode: RuleEngineMode::default(),
            body_config: super::body::BodyConfig::default(),
            initial_states: Box::new([None]),
            presets: Box::default(),
            plans: HashMap::new(),
            heads: [const { PhaseHeads::EMPTY }; 5],
            chain_literals: Vec::new(),
            chains: 0,
            components: Vec::new(),
            web_app_id: Arc::from(""),
            geo_db: None,
            httpbl_key: None,
            dns: std::sync::OnceLock::new(),
            cross_generation: 0,
            cross_slots: 0,
            collection_timeout: None,
            pcre_match_limit: None,
            audit_log: None,
        }
    }

    /// Load and compile rules from a file.
    pub fn from_file(path: &str) -> Result<Self> {
        let mut parser = Parser::new();
        parser.parse_file(std::path::Path::new(path))?;
        Self::compile(parser.into_directives())
    }

    /// Load and compile rules from a string.
    pub fn from_string(rules: &str) -> Result<Self> {
        let mut parser = Parser::new();
        parser.parse(rules)?;
        Self::compile(parser.into_directives())
    }

    /// Compile parsed directives into a ruleset.
    pub fn compile(mut directives: Vec<Directive>) -> Result<Self> {
        let mut ruleset = Self::new();
        let mut pending_chain: Option<(Phase, usize)> = None;

        // Report ctl: directives this engine cannot honour, once, at load time.
        //
        // This is a warning rather than an error on purpose: CRS ships
        // ctl:requestBodyProcessor=JSON and ctl:auditLogParts, so rejecting
        // them would make CRS unloadable. But an operator has to be told at
        // startup, because the alternative -- finding out from a rule that
        // never fired -- is the failure this reporting exists to prevent.
        report_unsupported_controls(&directives);

        // Likewise for setvar into a collection other than TX. The setvar is
        // taken out of the rule here, so nothing is left to check per request.
        skip_unsupported_setvars(&mut directives);

        // Static removals and target updates are applied against the
        // whole ruleset, wherever they are declared (like ModSecurity, which
        // consults them when a rule is evaluated). Removals are resolved up
        // front so removed rules are never compiled; target updates are
        // applied after the compile loop.
        // The unicode map is the rule set's: `t:urlDecodeUni` in a rule
        // written before `SecUnicodeMapFile` consults it too, as v3 looks it
        // up in the rule set when the transformation runs.
        let unicode_map = load_unicode_map(&directives)?;

        let excluded = excluded_rules(&directives);
        let prepared = prepare_operators(&directives);
        let mut target_updates: Vec<TargetUpdate> = Vec::new();
        let mut unresolvable_operands: BTreeMap<String, usize> = BTreeMap::new();
        // `SecRuleUpdateActionById` is applied once every rule is compiled,
        // as it may name a rule written after it. It needs the defaults each
        // rule inherited, and a `SecAction` its logging actions, so they are
        // followed while compiling.
        let action_updates = collect_action_updates(&directives);
        let mut defaults: HashMap<Phase, Vec<Action>> = HashMap::new();
        let mut updated_rules: Vec<UpdatedRule> = Vec::new();

        // Where each rule (by id) starts in every phase's list, for a
        // `skipAfter` that names a rule (Coraza): kept for a rule removed at
        // load too, whose place still ends the skip.
        let mut rule_starts: HashMap<String, [usize; 5]> = HashMap::new();
        let mut audit_config = super::audit::AuditLogConfig::default();
        let mut chain_phase: Option<Phase> = None;
        for (directive, excluded) in directives.into_iter().zip(excluded) {
            match &directive {
                Directive::SecMarker(_) => {
                    chain_phase = None;
                    pending_chain = None;
                }
                Directive::SecAction(action) => {
                    // `SecAction` never continues or starts a chain (clear
                    // `pending_chain` before `if excluded { continue; }` so an
                    // excluded SecAction cannot let a preceding dangling chain
                    // hijack the following SecRule).
                    chain_phase = None;
                    pending_chain = None;
                    if let Some(id) = extract_id(&action.actions) {
                        let starts = Phase::ALL
                            .map(|phase| ruleset.rules.by_phase.get(&phase).map_or(0, Vec::len));
                        rule_starts.insert(id.trim().to_owned(), starts);
                    }
                }
                Directive::SecRule(rule) => {
                    if let Some(cp) = chain_phase {
                        if explicit_phase(&rule.actions).is_some_and(|p| p != cp) {
                            chain_phase = None;
                            pending_chain = None;
                        }
                    }
                    let phase = chain_phase.unwrap_or_else(|| extract_phase(&rule.actions));
                    if chain_phase.is_none() {
                        if let Some(id) = extract_id(&rule.actions) {
                            let starts = Phase::ALL.map(|phase| {
                                ruleset.rules.by_phase.get(&phase).map_or(0, Vec::len)
                            });
                            rule_starts.insert(id.trim().to_owned(), starts);
                        }
                    }
                    chain_phase = has_chain(&rule.actions).then_some(phase);
                }
                _ => {}
            }
            if excluded {
                continue;
            }
            match directive {
                Directive::SecRuleEngine(mode) => {
                    ruleset.engine_mode = match mode {
                        ParserRuleEngineMode::On => RuleEngineMode::On,
                        ParserRuleEngineMode::Off => RuleEngineMode::Off,
                        ParserRuleEngineMode::DetectionOnly => RuleEngineMode::DetectionOnly,
                    };
                }
                Directive::SecComponentSignature(name) => ruleset.components.push(name),
                Directive::SecWebAppId(name) => ruleset.web_app_id = Arc::from(name),
                Directive::SecHttpBlKey(key) => ruleset.httpbl_key = Some(key),
                Directive::SecUploadDir(dir) => {
                    Arc::make_mut(&mut ruleset.body_config.uploads).dir = Some(dir)
                }
                Directive::SecUploadKeepFiles(keep) => {
                    Arc::make_mut(&mut ruleset.body_config.uploads).keep = keep
                }
                Directive::SecTmpSaveUploadedFiles(on) => {
                    Arc::make_mut(&mut ruleset.body_config.uploads).tmp_save = on
                }
                Directive::SecUploadFileLimit(limit) => {
                    Arc::make_mut(&mut ruleset.body_config.uploads).file_limit = limit
                }
                Directive::SecUploadFileMode(mode) => {
                    Arc::make_mut(&mut ruleset.body_config.uploads).mode = Some(mode)
                }
                // v3 refuses a configuration whose database does not open.
                Directive::SecGeoLookupDb(path) => {
                    let bytes = std::fs::read(&path).map_err(|source| Error::RuleFileLoad {
                        path: path.clone(),
                        source,
                    })?;
                    let reader = wafi_common::mmdb::Reader::from_bytes(bytes).map_err(|e| {
                        Error::parse(
                            format!("SecGeoLookupDb {}: {e}", path.display()),
                            String::new(),
                        )
                    })?;
                    ruleset.geo_db = Some(Arc::new(reader));
                }
                Directive::SecPcreMatchLimit(limit) => ruleset.pcre_match_limit = Some(limit),
                Directive::Audit(directive) => {
                    use crate::parser::AuditDirective as A;
                    let c = &mut audit_config;
                    match directive {
                        A::Engine(mode) => c.engine = Some(mode),
                        A::Log(path) => c.path1 = Some(path),
                        A::Log2(path) => c.path2 = Some(path),
                        A::Parts(parts) => c.parts = Some(parts),
                        A::Type(t) => c.log_type = Some(t),
                        A::Format(f) => c.format = Some(f),
                        A::StorageDir(dir) => c.storage_dir = Some(dir),
                        A::RelevantStatus(status) => c.relevant_status = Some(status),
                        A::DirMode(mode) => c.dir_mode = mode,
                        A::FileMode(mode) => c.file_mode = mode,
                        A::Prefix(prefix) => c.prefix = prefix,
                    }
                }
                Directive::SecCollectionTimeout(seconds) => {
                    ruleset.collection_timeout = Some(seconds)
                }
                Directive::SecRequestBodyAccess(value) => {
                    ruleset.body_config.request_access = value
                }
                Directive::SecResponseBodyAccess(value) => {
                    ruleset.body_config.response_access = value
                }
                Directive::SecRequestBodyLimit(value) => ruleset.body_config.request_limit = value,
                Directive::SecRequestBodyNoFilesLimit(value) => {
                    ruleset.body_config.limits.no_files = Some(value)
                }
                Directive::SecArgumentsLimit(value) => {
                    ruleset.body_config.limits.arguments = Some(value)
                }
                Directive::SecArgumentSeparator(value) => {
                    ruleset.body_config.limits.argument_separator = Some(value)
                }
                Directive::SecResponseBodyJsonDepthLimit(value) => {
                    ruleset.body_config.limits.response_json_depth = Some(value)
                }
                Directive::SecRequestBodyJsonDepthLimit(value) => {
                    ruleset.body_config.limits.json_depth = Some(value)
                }
                Directive::SecResponseBodyLimit(value) => {
                    ruleset.body_config.response_limit = value
                }
                Directive::SecRequestBodyLimitAction(value) => {
                    ruleset.body_config.request_limit_action = Some(value)
                }
                Directive::SecResponseBodyLimitAction(value) => {
                    ruleset.body_config.response_limit_action = Some(value)
                }
                Directive::SecResponseBodyMimeType(values) => ruleset
                    .body_config
                    .response_mime_types
                    .get_or_insert_with(Vec::new)
                    .extend(values),
                Directive::SecResponseBodyMimeTypesClear => {
                    ruleset.body_config.response_mime_types = Some(Vec::new())
                }
                Directive::SecParseXmlIntoArgs(mode) => ruleset.body_config.xml_args = mode,
                Directive::SecJsonArgNames(v2) => ruleset.body_config.json_v2_names = v2,
                Directive::SecRequestBodyVariable(always) => {
                    ruleset.body_config.request_body_variable_always = always
                }
                Directive::SecRequestBodyUnknownArgs(on) => {
                    ruleset.body_config.unknown_body_args = on
                }
                Directive::SecRule(rule) => {
                    // A chained rule inherits the phase of its chain starter
                    // unless it explicitly declares a different phase (which
                    // means the preceding chain starter was dangling and this
                    // rule begins an independent rule in its own phase).
                    if let Some((chain_phase, _)) = pending_chain {
                        if explicit_phase(&rule.actions).is_some_and(|p| p != chain_phase) {
                            pending_chain = None;
                        }
                    }
                    let phase = match pending_chain {
                        Some((chain_phase, _)) => chain_phase,
                        None => extract_phase(&rule.actions),
                    };
                    let id = extract_id(&rule.actions);
                    let is_chain = has_chain(&rule.actions);

                    let transformations =
                        extract_transformations(&rule.actions, unicode_map.as_ref())?;

                    report_unimplemented_variables(&rule.variables, &id);
                    report_invalid_key_regexes(&rule.variables, &id);

                    let operator_spec = rule.operator.clone();
                    let operand_unresolvable =
                        note_unresolvable_operand(&rule.operator, &mut unresolvable_operands);
                    let (operator, operator_negated) = if operand_unresolvable {
                        // Negation is kept: before numeric operators read an
                        // empty argument as 0 this operand was never compared,
                        // so `!@gt %{env.x}` matched, and it still does.
                        let never: Arc<dyn Operator> = Arc::new(NoMatchOperator);
                        (never, rule.operator.negated)
                    } else if operator_spec.expands_macros() {
                        // The argument is expanded and compiled again for
                        // every evaluation, so what it compiles to here is
                        // never used. As written (`@rx %{tx.x}`) it is often
                        // not a valid pattern; reporting that, or dropping the
                        // negation as an invalid fixed pattern does below,
                        // would turn `!@rx %{...}` into `@rx %{...}`.
                        let placeholder = compile_operator(&rule.operator).or_else(|_| {
                            compile_operator(&OperatorSpec {
                                negated: false,
                                name: OperatorName::NoMatch,
                                argument: String::new(),
                            })
                        })?;
                        (placeholder, rule.operator.negated)
                    } else if let Some(operator) = (rule.operator.name == OperatorName::Rx)
                        .then(|| prepared.patterns.get(rule.operator.argument.as_str()))
                        .flatten()
                    {
                        (Arc::clone(operator), rule.operator.negated)
                    } else {
                        compile_operator_reporting(&rule.operator, &id, &prepared.phrase_files)?
                    };

                    let tags = extract_tags(&rule.actions);
                    let xmlns = extract_xmlns(&rule.actions);
                    let compiled = CompiledRule {
                        source: source_of(&rule.location),
                        id_number: id.as_deref().and_then(|id| id.trim().parse().ok()),
                        stage_pipelines: Box::default(),
                        id,
                        phase,
                        variables: rule.variables,
                        operator,
                        operator_negated,
                        operand_unresolvable,
                        operand_has_macro: operator_spec.expands_macros(),
                        operator_spec,
                        transformations,
                        tag_bloom: tags.iter().map(|tag| tag_bloom(tag)).fold(0, |a, b| a | b),
                        tags,
                        xmlns,
                        multi_match: has_multi_match(&rule.actions),
                        skip_after_index: None,
                        on_match: execute_actions_without_metadata(&rule.actions, None),
                        full_match_setvars: Vec::new(),
                        metadata: rule_metadata(&rule.actions),
                        actions: rule.actions,
                        is_chain,
                        chain_next: None,
                        preset: None,
                    };

                    let rules_for_phase = ruleset.rules.by_phase.entry(phase).or_default();
                    let idx = rules_for_phase.len();
                    note_updated_rule(
                        &compiled,
                        idx,
                        &action_updates,
                        &defaults,
                        true,
                        &mut updated_rules,
                    );
                    rules_for_phase.push(compiled);

                    // Handle chaining
                    if let Some((chain_phase, chain_idx)) = pending_chain.take() {
                        if chain_phase == phase {
                            if let Some(prev_rule) = ruleset
                                .rules
                                .by_phase
                                .get_mut(&chain_phase)
                                .and_then(|r| r.get_mut(chain_idx))
                            {
                                prev_rule.chain_next = Some(idx);
                            }
                        }
                    }

                    if is_chain {
                        pending_chain = Some((phase, idx));
                    }
                }
                Directive::SecAction(mut sec_action) => {
                    pending_chain = None;
                    // SecAction is like a rule that always matches
                    let phase = extract_phase(&sec_action.actions);
                    // It runs the phase's `SecDefaultAction` first: a
                    // `status` there is the status of its own `deny`, and its
                    // `block` runs the defaults' disruptive action
                    // (`Block::evaluate`, `src/actions/block.cc`), as the
                    // parser resolves a rule's.
                    let phase_defaults = defaults.get(&phase).map_or(&[][..], Vec::as_slice);
                    if named_status(&sec_action.actions).is_none() {
                        if let Some(status) = named_status(phase_defaults) {
                            sec_action
                                .actions
                                .insert(0, Action::Metadata(MetadataAction::Status(status)));
                        }
                    }
                    if let Some(inherited) = phase_defaults.iter().find(|a| {
                        matches!(a, Action::Disruptive(d) if !matches!(d, DisruptiveAction::Block))
                    }) {
                        for action in &mut sec_action.actions {
                            if *action == Action::Disruptive(DisruptiveAction::Block) {
                                *action = inherited.clone();
                            }
                        }
                    }
                    let id = extract_id(&sec_action.actions);
                    let transformations =
                        extract_transformations(&sec_action.actions, unicode_map.as_ref())?;

                    // Create a rule with unconditional match operator
                    let operator_spec = OperatorSpec {
                        negated: false,
                        name: OperatorName::UnconditionalMatch,
                        argument: String::new(),
                    };
                    let operator = compile_operator(&operator_spec)?;

                    let tags = extract_tags(&sec_action.actions);
                    let xmlns = extract_xmlns(&sec_action.actions);
                    let compiled = CompiledRule {
                        source: source_of(&sec_action.location),
                        id_number: id.as_deref().and_then(|id| id.trim().parse().ok()),
                        stage_pipelines: Box::default(),
                        id,
                        phase,
                        variables: vec![],
                        operator,
                        operator_negated: false,
                        operand_unresolvable: false,
                        operand_has_macro: operator_spec.expands_macros(),
                        operator_spec,
                        transformations,
                        tag_bloom: tags.iter().map(|tag| tag_bloom(tag)).fold(0, |a, b| a | b),
                        tags,
                        xmlns,
                        multi_match: has_multi_match(&sec_action.actions),
                        skip_after_index: None,
                        on_match: execute_actions_without_metadata(&sec_action.actions, None),
                        full_match_setvars: Vec::new(),
                        // `RuleUnconditional::evaluate` runs the phase's
                        // `SecDefaultAction` first (`src/rule_unconditional.cc`),
                        // which the parser does not merge into a `SecAction`.
                        metadata: rule_metadata_after_defaults(
                            defaults.get(&phase).map_or(&[], Vec::as_slice),
                            &sec_action.actions,
                        ),
                        actions: sec_action.actions,
                        is_chain: false,
                        chain_next: None,
                        preset: None,
                    };

                    note_updated_rule(
                        &compiled,
                        ruleset.rules.for_phase(phase).len(),
                        &action_updates,
                        &defaults,
                        false,
                        &mut updated_rules,
                    );
                    ruleset.rules.add(phase, compiled);
                }
                Directive::SecRuleUpdateTargetById(update) => {
                    // Applied after every rule is compiled: the directive may
                    // appear before or after the rule it targets, and CRS
                    // exclusion files are conventionally included last.
                    target_updates.push(TargetUpdate::Id(update));
                }
                Directive::SecRuleUpdateTargetByTag(update) => {
                    // Kept in one list with the updates by ID, in the order
                    // they were written.
                    target_updates.push(TargetUpdate::Tag(update));
                }
                Directive::SecRuleUpdateTargetByMsg(update) => {
                    target_updates.push(TargetUpdate::Msg(update));
                }
                Directive::SecDefaultAction(actions) => {
                    defaults.insert(extract_phase(&actions), actions);
                }
                Directive::SecMarker(marker) => {
                    pending_chain = None;
                    ruleset.rules.add_marker(marker.name);
                }
                _ => {
                    // Other directives handled elsewhere
                }
            }
        }
        let _ = pending_chain.take();

        apply_target_updates(&mut ruleset, &target_updates);
        report_unmatched_action_updates(&action_updates, &updated_rules);
        // After the target updates: v3 selects a rule by its own tags and
        // message only (`containsTag`, `containsMsg`), not by an update's.
        apply_action_updates(&mut ruleset, updated_rules, unicode_map.as_ref());
        ruleset.rules.apply_chain_logging();
        ruleset.rules.resolve_skip_targets(&rule_starts);
        // A rule that turns the audit log on makes it ready even while it
        // is off (v3's m_ctlAuditEngineActive); CRS's `ctl:auditEngine=Off`
        // does not.
        let ctl_audit_engine = Phase::ALL.iter().any(|&phase| {
            ruleset.rules.for_phase(phase).iter().any(|rule| {
                rule.on_match.control_ops.iter().any(|op| {
                    op.directive.trim().eq_ignore_ascii_case("auditEngine")
                        && !op.value.trim().eq_ignore_ascii_case("off")
                })
            })
        });
        ruleset.audit_log =
            super::audit::AuditLog::open(&audit_config, ctl_audit_engine)?.map(Arc::new);
        ruleset.chains = ruleset.rules.number_chains();
        report_unresolvable_operands(&unresolvable_operands);

        // The rules are final now. An engine that is off runs none of them.
        ruleset.presets = ruleset.rules.assign_presets()?;
        let states = ruleset.presets.len() + 1;
        ruleset.initial_states = (0..states)
            .map(|state| {
                (ruleset.engine_mode != RuleEngineMode::Off)
                    .then(|| {
                        InitialState::prepare(
                            ruleset.rules.for_phase(Phase::RequestHeaders),
                            preset_of_state(state),
                        )
                    })
                    .flatten()
            })
            .collect();
        let shared_txs: Vec<_> = ruleset
            .initial_states
            .iter()
            .map(|state| state.as_ref().map(InitialState::tx))
            .collect();
        ruleset.plans = ruleset
            .rules
            .by_phase
            .iter()
            .map(|(phase, rules)| {
                let plans = rules
                    .iter()
                    .map(|rule| RulePlan::prepare(rule, &shared_txs))
                    .collect();
                (*phase, plans)
            })
            .collect();
        // A slot in the cache of verdicts across requests for each rule
        // whose verdict depends on nothing but the value.
        let mut slots = 0u32;
        for (phase, plans) in ruleset.plans.iter_mut() {
            for (rule, plan) in ruleset.rules.for_phase(*phase).iter().zip(plans.iter_mut()) {
                if cacheable_verdict(rule) {
                    plan.cross_slot = Some(slots);
                    slots += 1;
                }
            }
        }
        ruleset.cross_slots = slots;
        let rules = &ruleset.rules;
        super::plan::number_unions(
            ruleset
                .plans
                .iter_mut()
                .flat_map(|(phase, plans)| rules.for_phase(*phase).iter().zip(plans.iter_mut())),
        );
        static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        ruleset.cross_generation = GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let rules = &ruleset.rules;
        ruleset.chain_literals = super::literals::prepare(
            ruleset
                .plans
                .iter_mut()
                .map(|(phase, plans)| (rules.for_phase(*phase), plans.as_mut_slice())),
        );
        ruleset.heads = ruleset.phase_heads();

        Ok(ruleset)
    }

    /// Get rules for a phase.
    pub fn rules_for_phase(&self, phase: Phase) -> &[CompiledRule] {
        self.rules.for_phase(phase)
    }

    /// The plans of a phase's rules, by position.
    pub(super) fn plans_for_phase(&self, phase: Phase) -> &[RulePlan] {
        self.plans.get(&phase).map_or(&[], Vec::as_slice)
    }

    /// What the loop over a phase's rules reads of every rule, by position.
    #[inline]
    pub(super) fn heads_for_phase(&self, phase: Phase) -> &PhaseHeads {
        &self.heads[phase as usize - 1]
    }

    fn phase_heads(&self) -> [PhaseHeads; 5] {
        Phase::ALL
            .map(|phase| PhaseHeads::new(self.rules.for_phase(phase), self.plans_for_phase(phase)))
    }

    /// The ruleset's identity and slot count for the cache of verdicts
    /// across requests, if any rule has a slot.
    #[inline]
    pub(super) fn cross_cache(&self) -> Option<(u64, u32)> {
        (self.cross_slots > 0).then_some((self.cross_generation, self.cross_slots))
    }

    /// How many transformation chains the rules have: their numbers
    /// ([`TransformationPipeline::id`]) are below this.
    ///
    /// [`TransformationPipeline::id`]: crate::transformations::TransformationPipeline::id
    #[inline]
    pub(super) fn chains(&self) -> u32 {
        self.chains
    }

    /// The strings the operators of the rules of group `group` need.
    #[inline]
    pub(super) fn chain_literals(&self, group: u32) -> Option<&ChainLiterals> {
        self.chain_literals.get(group as usize)?.as_ref()
    }

    /// This ruleset with no plans, so that every rule resolves its targets
    /// from their parsed form.
    #[cfg(test)]
    pub(super) fn without_plans(mut self) -> Self {
        self.plans.clear();
        self.heads = self.phase_heads();
        self
    }

    /// Get total rule count.
    pub fn rule_count(&self) -> usize {
        self.rules.count()
    }

    /// Get engine mode.
    pub fn engine_mode(&self) -> RuleEngineMode {
        self.engine_mode
    }

    /// The names `SecComponentSignature` gives the rule set's components, in
    /// the order written, for the audit log's producer section as v3 writes
    /// it (`Transaction::toJSON` in `src/transaction.cc`).
    pub fn components(&self) -> &[String] {
        &self.components
    }

    /// `SecWebAppId`: what persistent collections are kept under.
    pub fn web_app_id(&self) -> &Arc<str> {
        &self.web_app_id
    }

    /// `SecHttpBlKey`, if set.
    pub(crate) fn httpbl_key(&self) -> Option<&str> {
        self.httpbl_key.as_deref()
    }

    /// What answers `@rbl`, if the host gave one.
    pub(crate) fn dns(&self) -> Option<&dyn super::dns::DnsResolver> {
        self.dns.get().map(|resolver| &**resolver)
    }

    /// The database `@geoLookup` reads (`SecGeoLookupDb`), if any.
    pub(crate) fn geo_db(&self) -> Option<&wafi_common::mmdb::Reader> {
        self.geo_db.as_deref()
    }

    /// The audit log, when one is on.
    pub(crate) fn audit_log(&self) -> Option<&super::audit::AuditLog> {
        self.audit_log.as_deref()
    }

    /// `SecPcreMatchLimit`, if set.
    pub fn pcre_match_limit(&self) -> Option<u64> {
        self.pcre_match_limit
    }

    /// `SecCollectionTimeout`, if set.
    pub fn collection_timeout(&self) -> Option<u64> {
        self.collection_timeout
    }

    /// Get a marker's position within one phase.
    pub fn marker(&self, name: &str, phase: Phase) -> Option<usize> {
        self.rules.marker(name, phase)
    }

    /// The state a transaction of `state` (0 for no preset, else its
    /// preset's number plus one) that starts with nothing takes over in
    /// place of running the leading rules of phase 1, if any were prepared.
    pub(super) fn initial_state(&self, state: usize) -> Option<&InitialState> {
        self.initial_states.get(state)?.as_ref()
    }

    /// The number of the preset named `name` ([`PRESET_TAG`]), if a rule
    /// belongs to it.
    pub fn preset(&self, name: &str) -> Option<u16> {
        self.presets
            .iter()
            .position(|preset| &**preset == name)
            .map(|index| index as u16)
    }

    /// The names of the presets, by number.
    pub fn presets(&self) -> impl Iterator<Item = &str> {
        self.presets.iter().map(|name| &**name)
    }
}

impl Default for CompiledRuleset {
    fn default() -> Self {
        Self::new()
    }
}

/// The `tag:` values of a rule's actions, in order.
/// Whether the actions include `multiMatch`.
fn has_multi_match(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::Flow(crate::parser::FlowAction::MultiMatch)))
}

fn extract_tags(actions: &[Action]) -> Vec<String> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Metadata(MetadataAction::Tag(tag)) => Some(tag.clone()),
            _ => None,
        })
        .collect()
}

fn extract_xmlns(actions: &[Action]) -> Vec<(String, String)> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Data(DataAction::Xmlns { prefix, uri }) => Some((prefix.clone(), uri.clone())),
            _ => None,
        })
        .collect()
}

/// The marker a match of these actions skips to, if any.
///
/// The last flow action of a rule decides what a match does next (see
/// `execute_actions_without_metadata`), so an earlier `skipAfter` followed by
/// `skip` or `chain` names no marker.
/// Where the rule `id` that starts at `start` of a phase's `rules` ends,
/// with its chain; `start` when it is not there (another phase's rule, or
/// one removed at load).
fn rule_end(rules: &[CompiledRule], start: usize, id: &str) -> usize {
    let here = rules
        .get(start)
        .and_then(|rule| rule.id.as_deref())
        .is_some_and(|own| own.trim() == id);
    if !here {
        return start;
    }
    let mut end = start + 1;
    while end < rules.len() && rules[end - 1].chain_next.is_some() {
        end += 1;
    }
    end
}

/// A rule's file and line, as the audit log names them.
fn source_of(location: &crate::error::SourceLocation) -> Option<(Arc<str>, usize)> {
    let file = location.file.as_ref().map_or_else(
        || Arc::from(""),
        |f| Arc::from(f.to_string_lossy().as_ref()),
    );
    Some((file, location.line))
}

fn skip_after_marker(actions: &[Action]) -> Option<&str> {
    let last_flow = actions.iter().rev().find_map(|action| match action {
        Action::Flow(flow) => Some(flow),
        _ => None,
    })?;
    match last_flow {
        FlowAction::SkipAfter(marker) => Some(marker),
        _ => None,
    }
}

/// Extract the effective explicit `phase:` action from `actions` (last-wins,
/// matching `merge_default_actions`), if one is present.
fn explicit_phase(actions: &[Action]) -> Option<Phase> {
    actions.iter().rev().find_map(|action| match action {
        Action::Metadata(MetadataAction::Phase(p)) => {
            Some(Phase::from_number(*p).unwrap_or(Phase::RequestBody))
        }
        _ => None,
    })
}

/// Extract phase from actions, defaulting to Phase 2.
fn extract_phase(actions: &[Action]) -> Phase {
    explicit_phase(actions).unwrap_or(Phase::RequestBody)
}

/// Mark the rules removed by `SecRuleRemoveById`, `SecRuleRemoveByTag` and
/// `SecRuleRemoveByMsg`, indexed like `directives`.
///
/// Like ModSecurity v3, which consults its exclusions whenever a rule is
/// evaluated, a removal applies to the whole ruleset wherever it is declared.
/// The selector is matched against the chain starter, and the continuation
/// rules are removed with it.
fn excluded_rules(directives: &[Directive]) -> Vec<bool> {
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
fn apply_target_updates(ruleset: &mut CompiledRuleset, updates: &[TargetUpdate]) {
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
fn collect_action_updates(directives: &[Directive]) -> Vec<(Vec<RuleIdSelector>, Vec<Action>)> {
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
struct UpdatedRule {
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
fn note_updated_rule(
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
fn report_unmatched_action_updates(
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
fn apply_action_updates(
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
enum TargetUpdate {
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
fn report_unimplemented_variables(variables: &[VariableSpec], rule_id: &Option<String>) {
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
fn report_invalid_key_regexes(variables: &[VariableSpec], rule_id: &Option<String>) {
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
fn report_invalid_exclusion(exclusion: &crate::parser::TargetExclusion, rule_id: &Option<String>) {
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
struct Prepared {
    patterns: HashMap<String, Arc<dyn Operator>>,
    phrase_files: HashMap<String, Arc<crate::operators::PmOperator>>,
}

enum Preparing {
    Pattern(Arc<dyn Operator>),
    PhraseFile(Arc<crate::operators::PmOperator>),
}

fn prepare_operators(directives: &[Directive]) -> Prepared {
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

fn compile_operator_reporting(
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
fn note_unresolvable_operand(spec: &OperatorSpec, seen: &mut BTreeMap<String, usize>) -> bool {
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

fn report_unresolvable_operands(seen: &BTreeMap<String, usize>) {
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
fn report_unsupported_controls(directives: &[Directive]) {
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
fn skip_unsupported_setvars(directives: &mut [Directive]) {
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

fn extract_id(actions: &[Action]) -> Option<String> {
    for action in actions {
        if let Action::Metadata(MetadataAction::Id(id)) = action {
            return Some(id.to_string());
        }
    }
    None
}

/// Check if chain action is present.
fn has_chain(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::Flow(FlowAction::Chain)))
}

/// Load the map of the last `SecUnicodeMapFile`, as v3's
/// `ConfigUnicodeMap::loadConfig` does (`src/rules_set_properties.cc`). A
/// file that cannot be read or is empty is an error, as in v3.
fn load_unicode_map(directives: &[Directive]) -> Result<Option<Arc<UnicodeMap>>> {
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
fn extract_transformations(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compile_simple_rule() {
        let rules = r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        assert_eq!(ruleset.rule_count(), 1);

        let phase1_rules = ruleset.rules_for_phase(Phase::RequestHeaders);
        assert_eq!(phase1_rules.len(), 1);
        assert_eq!(phase1_rules[0].id, Some("1".to_string()));
    }

    #[test]
    fn test_compile_multiple_phases() {
        let rules = r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
            SecRule REQUEST_BODY "@rx attack" "id:2,phase:2,deny"
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        assert_eq!(ruleset.rule_count(), 2);

        assert_eq!(ruleset.rules_for_phase(Phase::RequestHeaders).len(), 1);
        assert_eq!(ruleset.rules_for_phase(Phase::RequestBody).len(), 1);
    }

    #[test]
    fn test_tags_are_collected_in_order() {
        let rules = r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,pass,tag:'b',msg:'m',tag:'a',chain"
                SecRule REQUEST_METHOD "@streq GET" "tag:'link'"
            SecAction "id:2,phase:1,pass"
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        let rules = ruleset.rules_for_phase(Phase::RequestHeaders);
        assert_eq!(rules[0].tags().collect::<Vec<_>>(), ["b", "a"]);
        assert_eq!(rules[1].tags().collect::<Vec<_>>(), ["link"]);
        assert_eq!(rules[2].tags().count(), 0);
    }

    #[test]
    fn test_skip_after_index_is_the_marker_position_in_the_rule_phase() {
        let rules = r#"
            SecAction "id:1,phase:1,pass,skipAfter:M"
            SecAction "id:2,phase:2,pass,skipAfter:M"
            SecAction "id:3,phase:2,pass,skipAfter:NOWHERE"
            SecAction "id:4,phase:2,pass,skipAfter:M,skip:1"
            SecAction "id:5,phase:2,pass"
            SecMarker M
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        let phase1 = ruleset.rules_for_phase(Phase::RequestHeaders);
        let phase2 = ruleset.rules_for_phase(Phase::RequestBody);
        assert_eq!(phase1[0].skip_after_index, Some(1));
        assert_eq!(phase2[0].skip_after_index, Some(4));
        assert_eq!(
            phase2[0].skip_after_index,
            ruleset.marker("M", Phase::RequestBody)
        );
        // An unknown marker, a `skipAfter` that is not the last flow action,
        // and a rule without one.
        assert_eq!(phase2[1].skip_after_index, None);
        assert_eq!(phase2[2].skip_after_index, None);
        assert_eq!(phase2[3].skip_after_index, None);
    }

    #[test]
    fn test_engine_mode() {
        let rules = r#"
            SecRuleEngine DetectionOnly
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        assert_eq!(ruleset.engine_mode(), RuleEngineMode::DetectionOnly);
    }
}
