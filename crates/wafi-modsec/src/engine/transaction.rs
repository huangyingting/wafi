//! Transaction processing for ModSecurity.

use std::sync::Arc;
use std::time::Instant;

mod audit;
mod initial;
mod record;

mod classed;
mod effects;
use classed::Classes;
mod evaluate;

pub(crate) use effects::leading_int;

pub(super) use initial::InitialState;
use record::{DataRecord, MatchDataLog, MessageRecord, Portion, Records, RuleAt};

use super::chain::ChainState;
use super::control::{CtlDirective, RuleAction, TransactionControls};
use super::intervention::{Intervention, RuleMessage};
use super::operand_macro::{self, OperandMacro};
use super::phase::Phase;
use super::plan::{PhaseHeads, Planned, RulePlan, TargetPlan, Widths};
use super::ruleset::{CompiledRule, CompiledRuleset, RuleEngineMode};
use super::scoring::ANOMALY_SCORE;
use super::text::{MatchedVars, Text};
use super::values::ValueCache;
use super::{persistent, plan, text, values};
use crate::error::{Error, Result};
use crate::parser::{Action, DisruptiveAction, VariableSpec};
use crate::variables::{
    since_epoch, Collection, MutableCollection, RequestData, ResolvedName, ResponseData,
    TransactionVars, TxCollection,
};

// Content-Type helpers: moved to wafi-inspect with the request model.
use wafi_inspect::model::content_type::{
    has_ambiguous_or_malformed_response_content_type, has_malformed_media_type_prefix,
    is_json_content_type, is_media_type, is_multipart_content_type, is_urlencoded_content_type,
    is_xml_content_type, media_type_essence, split_quote_aware_commas, split_unquoted_commas,
};

/// A ModSecurity transaction for processing a single request.
pub struct Transaction {
    /// Compiled ruleset reference.
    ruleset: Arc<CompiledRuleset>,
    /// Request data.
    request: RequestData,
    /// Response data.
    response: ResponseData,
    /// TX collection (mutable variables).
    tx: TxCollection,
    /// Current phase.
    phase: Phase,
    /// Intervention (if any).
    intervention: Option<Intervention>,
    /// Default block status.
    default_status: u16,
    /// The rules that matched, published as their ids.
    matched_rules: Records<RuleAt>,
    /// Matches whose action a `ctl:wafiRuleAction…` replaced: the index in
    /// `matched_rules`, and the action.
    rule_action_matches: Vec<(usize, RuleAction)>,
    /// What the semantic rules found.
    findings: Vec<crate::engine::SemanticFinding>,
    /// What an `allow` that matched leaves unevaluated, until a phase it
    /// does not cover begins.
    allow: Option<AllowType>,
    /// Matched variables for current rule evaluation, their names and
    /// values in `texts`.
    matched_vars: Vec<(Text, Text)>,
    /// The texts of the transaction's matches (`super::text`).
    texts: wafi_common::arena::PooledText,
    /// The messages of the rules that matched (`RuleMessage`).
    messages: Records<MessageRecord>,
    /// Regex captures from last match.
    captures: Vec<String>,
    /// What `@restpath` and `@geoLookup` found while a rule ran, stored
    /// once it is over (the rule reads the request, so it cannot store
    /// into it).
    pending_effects: std::cell::RefCell<Vec<Effect>>,
    /// Lazily parsed XML document tree for XPath rules, parsed at most once
    /// per transaction instead of once per XPath rule.
    xml_doc: std::cell::OnceCell<crate::variables::xpath::Document>,
    /// The headers as sent, names in their case and in order, kept only
    /// for an audit log (whose records list them so).
    audit_headers: Option<Box<audit::AuditHeaders>>,
    /// Fields masked with `*` in the audit log by `sanitise*` actions.
    sanitise: Option<Box<audit::AuditSanitise>>,
    /// ENV (what `setenv` set), HIGHEST_SEVERITY and the persistent
    /// collections named.
    vars: TransactionVars,
    /// Where the persistent collections are kept: the engine's.
    store: Option<Arc<super::persistent::CollectionStore>>,
    /// The rule being evaluated, or acting for its chain (`RULE`,
    /// `%{rule.id}`).
    running_rule: Option<RuleAt>,
    /// A rule's `msg` or `logdata` is being expanded for `%{rule.msg}`:
    /// a macro in it naming them again expands to the text as written.
    expanding_rule_text: std::cell::Cell<bool>,
    /// Per-transaction `ctl:` overrides.
    controls: TransactionControls,
    /// Every variable that caused a rule to match, in order.
    ///
    /// Separate from `matched_vars`, which ModSecurity scopes to the current
    /// rule so that `MATCHED_VARS` reads correctly. This accumulates for the
    /// whole transaction, because audit logging wants to answer "what did
    /// rule 942100 actually see" after the fact.
    matched_data: MatchDataLog,
    /// What each `setvar` that ran did, in order. See [`SetVarEffect`].
    setvar_effects: Vec<SetVarEffect>,
    /// Whether `setvar_effects` is filled. Off by default.
    record_setvar_effects: bool,
    /// Whether no phase has run yet and the embedding application has not
    /// asked for `TX` to write to. Only then is the transaction in the state
    /// the ruleset's [`InitialState`] was prepared from.
    untouched: bool,
    /// The transaction's initial state: 0 for no preset, else its preset's
    /// number plus one (CompiledRuleset::initial_state). Rules of another
    /// preset do not run.
    state: usize,
    /// The widths of the request's collections as the current phase found them.
    widths: Widths,
}

/// The variable a rule matched on.
#[derive(Debug, Clone)]
struct MatchedVariable {
    name: Text,
    value: Text,
    portion: Portion,
}

impl MatchedVariable {
    /// Its texts in the rule's arena, moved to the transaction's.
    #[inline]
    fn moved(&mut self, moved: wafi_common::arena::Moved) {
        self.name.moved(moved);
        self.value.moved(moved);
        if let Portion::Part(part) = &mut self.portion {
            part.moved(moved);
        }
    }

    /// Its texts in the rule's arena, `fresh`, made its own.
    #[cold]
    fn detach(&mut self, fresh: &wafi_common::arena::TextArena) {
        self.name.detach(fresh);
        self.value.detach(fresh);
        if let Portion::Part(part) = &mut self.portion {
            part.detach(fresh);
        }
    }
}

/// What an operator that stores into the transaction found, kept until
/// its rule is over.
enum Effect {
    /// An `ARGS_PATH` argument (`@restpath`).
    PathArgument(String, String),
    /// A `GEO` key (`@geoLookup`).
    Geo(&'static str, String),
}

/// The name of a value a rule tests, rendered only when the value matches.
enum TargetName<'a> {
    /// A resolved variable value.
    Value(ResolvedName<'a>),
    /// The count of a `&VARIABLE` target.
    Count(&'a VariableSpec),
}

impl TargetName<'_> {
    /// The name rendered.
    fn rendered(&self) -> String {
        match self {
            Self::Value(name) => name.rendered(),
            Self::Count(spec) => spec.counted_name(),
        }
    }

    /// The name rendered, in `texts` where it can be.
    fn text(&self, texts: &mut wafi_common::arena::TextArena) -> Text {
        match self {
            Self::Value(name) => name.text(texts),
            Self::Count(spec) => Text::Own(spec.counted_name()),
        }
    }
}

/// One variable value a rule's operator matched.
struct RuleMatch {
    captures: Vec<String>,
    matched_variable: Option<MatchedVariable>,
}

/// Where the record of the rule (or chain starter) that matched last is while
/// its variable and value are still only in `matched_vars`, the rule's first
/// match: an entry of the transaction's records, or of those held for a chain
/// that has not completed. It takes them when the rule is over
/// (`Transaction::close_rule`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenRecord {
    Recorded(usize),
    Held(usize),
}

/// The scope of an `allow`, as ModSecurity v3 names it
/// (`actions::disruptive::AllowType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AllowType {
    /// `allow`: every phase but logging.
    FromNowOn,
    /// `allow:request`: the request phases.
    Request,
    /// `allow:phase`: the rest of the phase it matched in.
    Phase,
}

impl AllowType {
    /// The scope of the allow among a rule's actions: its last disruptive
    /// action, which is the one that runs.
    fn of(actions: &[Action]) -> Self {
        let last = actions.iter().rev().find_map(|action| match action {
            Action::Disruptive(disruptive) => Some(disruptive),
            _ => None,
        });
        match last {
            Some(DisruptiveAction::AllowRequest) => Self::Request,
            Some(DisruptiveAction::AllowPhase) => Self::Phase,
            _ => Self::FromNowOn,
        }
    }

    /// Whether the allow leaves `phase` unevaluated when the phase begins.
    fn covers(self, phase: Phase) -> bool {
        match self {
            Self::FromNowOn => phase != Phase::Logging,
            Self::Request => phase <= Phase::RequestBody,
            Self::Phase => false,
        }
    }
}

/// What a rule matched on.
///
/// `matched_rules()` gives rule IDs, which says a rule fired but not why.
/// Without the variable and value there is no way to tell a true positive
/// from a false one, or to write a useful audit log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedData {
    /// ID of the rule that matched, if it has one.
    pub rule_id: Option<String>,
    /// Name of the variable that matched, e.g. `ARGS:json.q`.
    pub variable: String,
    /// The variable's value, after transformations were applied.
    ///
    /// This is what `MATCHED_VAR` resolves to -- the whole value, not the
    /// portion the operator hit.
    pub value: String,
    /// The portion of the value the operator matched, when it reports one.
    ///
    /// `@contains evil` against `something-evil-here` gives `evil` here and
    /// the full string in `value`. Operators that match the whole value, or
    /// do not report a portion, leave this `None`.
    pub matched_portion: Option<String>,
}

/// What a `setvar` did to a collection.
///
/// The values are the ones that were applied: any `%{...}` macro in the rule
/// has been expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetVarChange {
    /// `setvar:tx.name=value`
    Set(String),
    /// `setvar:tx.name=+n`
    Increment(i64),
    /// `setvar:tx.name=-n`
    Decrement(i64),
    /// `setvar:!tx.name`
    Delete,
}

/// One `setvar` that ran, with the rule it belongs to.
///
/// The engine records these without interpreting them: it does not know which
/// variables a ruleset uses for scoring. A caller that wants "the rules that
/// raised the anomaly score" filters on `key` and `op` itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetVarEffect {
    /// ID of the rule, or for a chain link without an id of its own, of the
    /// chain's starter.
    pub rule_id: String,
    /// Collection named by the rule, lowercased: `"tx"`.
    pub collection: String,
    /// Variable name as written in the rule, e.g. `inbound_anomaly_score_pl1`.
    pub key: String,
    /// The operation, with macros already expanded.
    pub op: SetVarChange,
}

impl Transaction {
    /// The rules this transaction runs.
    pub fn ruleset(&self) -> &CompiledRuleset {
        &self.ruleset
    }

    /// The audit mode selected by the last `ctl:auditEngine` action, if any.
    /// The embedding application is responsible for writing the audit log.
    pub fn audit_engine_override(&self) -> Option<super::control::AuditEngineMode> {
        self.controls.audit_engine()
    }

    /// Apply this transaction's `ctl:auditLogParts` actions to the writer's
    /// configured parts. No files are opened and no log is emitted by the engine.
    pub fn audit_log_parts(&self, base: &str) -> String {
        self.controls.audit_log_parts(base)
    }

    /// Create a new transaction.
    pub fn new(ruleset: Arc<CompiledRuleset>, default_status: u16) -> Self {
        Self::with_preset(ruleset, default_status, None)
    }

    /// Create a new transaction of `preset` (a number from
    /// [`CompiledRuleset::preset`]): it runs the rules of that preset and
    /// the rules of none ([`super::ruleset::PRESET_TAG`]). A number no rule
    /// has runs only the rules of none.
    pub fn with_preset(
        ruleset: Arc<CompiledRuleset>,
        default_status: u16,
        preset: Option<u16>,
    ) -> Self {
        let state = preset.map_or(0, |preset| usize::from(preset) + 1);
        let mut request = RequestData::new();
        request.started = Some(Instant::now());
        request.unique_id = generate_unique_id(since_epoch());
        // Under v2 body semantics REQBODY_PROCESSOR is empty, not absent,
        // when no processor ran: CRS 901340 (`!@rx`) relies on it to force
        // REQUEST_BODY for unknown content types.
        request.body_processor_empty_present = !ruleset.body_config().request_body_variable_always;
        request.limits = ruleset.body_config().limits;
        request.limits.no_files_partial = ruleset.body_config().request_limit_action
            == Some(super::body::BodyLimitAction::ProcessPartial);
        let uploads = &ruleset.body_config().uploads;
        if uploads.writes_files() {
            request.uploads = Some(Box::new(crate::variables::uploads::Uploads::new(
                Arc::clone(uploads),
            )));
        }
        Self {
            ruleset,
            request,
            response: ResponseData::new(),
            tx: TxCollection::new(),
            phase: Phase::RequestHeaders,
            intervention: None,
            default_status,
            matched_rules: Records::default(),
            rule_action_matches: Vec::new(),
            findings: Vec::new(),
            allow: None,
            matched_vars: Vec::new(),
            texts: super::text::arena(),
            messages: Records::default(),
            captures: Vec::new(),
            pending_effects: Default::default(),
            xml_doc: std::cell::OnceCell::new(),
            audit_headers: None,
            sanitise: None,
            vars: TransactionVars::default(),
            store: None,
            running_rule: None,
            expanding_rule_text: std::cell::Cell::new(false),
            controls: TransactionControls::default(),
            matched_data: MatchDataLog::of_state(state),
            setvar_effects: Vec::new(),
            record_setvar_effects: false,
            untouched: true,
            state,
            widths: Widths::default(),
        }
    }

    /// The identifier of this transaction, backing `UNIQUE_ID`.
    ///
    /// Generated when the transaction is created; see
    /// [`set_unique_id`](Self::set_unique_id) to use the embedding
    /// application's own request ID instead.
    pub fn unique_id(&self) -> &str {
        &self.request.unique_id
    }

    /// Replace the generated `UNIQUE_ID` with the caller's own request ID,
    /// so that rule logs and the application's logs share one identifier.
    ///
    /// Call it before processing the request: rules already evaluated have
    /// seen the previous value. An empty `id` is ignored.
    ///
    /// # Security
    ///
    /// The ID must not be under the client's control: do not pass a request
    /// header such as `X-Request-ID` taken as received. CRS derives its
    /// sampling decision from `UNIQUE_ID` (rule 901410), so with
    /// `tx.sampling_percentage` below 100 a client that chooses the ID can
    /// pick values that fall outside the sample and skip the CRS entirely.
    /// Use an ID the application or proxy generated itself, and that differs
    /// between requests.
    pub fn set_unique_id(&mut self, id: &str) {
        if !id.is_empty() {
            self.request.unique_id = id.to_string();
        }
    }

    /// Set the client address, backing `REMOTE_ADDR` and `REMOTE_PORT`.
    ///
    /// Without this there is no way for a caller to populate them, so every
    /// IP-based rule -- `@ipMatch`, CRS IP reputation, allow and deny lists --
    /// evaluated against an empty string and never matched.
    pub fn set_client_addr(&mut self, ip: &str, port: u16) {
        self.request.client_ip = ip.to_string();
        self.request.client_port = port;
    }

    /// Set the local address, backing `SERVER_ADDR` and `SERVER_PORT`.
    pub fn set_server_addr(&mut self, ip: &str, port: u16) {
        self.request.server_addr = ip.to_string();
        self.request.server_port = port;
    }

    /// Set the server name, backing `SERVER_NAME`.
    pub fn set_server_name(&mut self, name: &str) {
        self.request.server_name = name.to_string();
    }

    /// Every variable that caused a rule to match, in order.
    ///
    /// Pairs with [`matched_rules`](Self::matched_rules): that says which
    /// rules fired, this says what they saw.
    pub fn matched_data(&self) -> &[MatchedData] {
        self.matched_data.as_slice(&self.ruleset, &self.texts)
    }

    /// Record what every `setvar` does, for [`setvar_effects`](Self::setvar_effects).
    ///
    /// Off by default: a rule that matches many values runs its `setvar` for
    /// each, so a request with hundreds of arguments records thousands of
    /// entries (about 250 KB with stock CRS at paranoia 1 for 200 arguments
    /// that each trip several rules). Call this before processing the request.
    pub fn set_record_setvar_effects(&mut self, enabled: bool) {
        self.record_setvar_effects = enabled;
    }

    /// Every `setvar` that ran in this transaction, in order of execution.
    ///
    /// Empty unless [`set_record_setvar_effects`](Self::set_record_setvar_effects)
    /// was enabled first. A rule over several values (`ARGS`, request headers)
    /// runs its `setvar` once per matching value, as libmodsecurity does, and
    /// each run is an entry.
    ///
    /// A `setvar` on a chain link runs when that link matches, so a chain that
    /// fails later still leaves the effects of its earlier links here; they are
    /// attributed to the chain's starter. A `setvar` of a rule with no id is
    /// not listed.
    ///
    /// Pairs with [`matched_rules`](Self::matched_rules) and
    /// [`matched_data`](Self::matched_data): those say which rules fired and
    /// what they saw, this says what they did to TX.
    pub fn setvar_effects(&self) -> &[SetVarEffect] {
        &self.setvar_effects
    }

    /// Process the request URI.
    ///
    /// `protocol` is recorded as `REQUEST_PROTOCOL` as given, so pass it as
    /// v3 records it, `HTTP/1.1`. v3's `processURI` takes the bare version a
    /// connector reads (`1.1`) and prefixes `HTTP/` itself
    /// (`Transaction::processURI`, `src/transaction.cc`); CRS 920430 checks
    /// the result against `tx.allowed_http_versions`.
    pub fn process_uri(&mut self, uri: &str, method: &str, protocol: &str) -> Result<()> {
        // The request's own text (crate::bytes)
        self.request.set_method(&crate::bytes::text_str(method));
        self.request.set_uri(&crate::bytes::text_str(uri));
        self.request.set_protocol(&crate::bytes::text_str(protocol));
        Ok(())
    }

    /// Process the request line supplied as HTTP bytes, as v3's
    /// `processURI(const char *uri, const char *method, const char *http_version)`,
    /// except that `protocol` already carries `HTTP/`, as for
    /// [`process_uri`](Self::process_uri).
    ///
    /// Invalid UTF-8 is retained with the engine's existing byte representation,
    /// so byte-aware operators inspect it without replacement characters, as
    /// with [`add_request_header_bytes`](Self::add_request_header_bytes).
    pub fn process_uri_bytes(&mut self, uri: &[u8], method: &[u8], protocol: &[u8]) -> Result<()> {
        // Made text once: process_uri would escape the stand-ins again
        self.request.set_method(&crate::bytes::text_cow(method));
        self.request.set_uri(&crate::bytes::text_cow(uri));
        self.request.set_protocol(&crate::bytes::text_cow(protocol));
        Ok(())
    }

    /// Add a request header.
    pub fn add_request_header(&mut self, name: &str, value: &str) -> Result<()> {
        // The request's own text (crate::bytes)
        let (name, value) = (crate::bytes::text_str(name), crate::bytes::text_str(value));
        self.keep_audit_header(true, &name, &value);
        self.request.add_header(&name, &value);
        Ok(())
    }

    /// Add a request header supplied as HTTP bytes.
    ///
    /// Invalid UTF-8 is retained with the engine's existing byte representation,
    /// so byte-aware operators inspect it without replacement characters. This
    /// has the same matching semantics and limitations as body byte input; it
    /// does not change the engine's internal string-based collections.
    pub fn add_request_header_bytes(&mut self, name: &[u8], value: &[u8]) -> Result<()> {
        // Made text once: add_request_header would escape the stand-ins again
        let (name, value) = (crate::bytes::text_cow(name), crate::bytes::text_cow(value));
        self.keep_audit_header(true, &name, &value);
        self.request.add_header(&name, &value);
        Ok(())
    }

    /// Process request headers (Phase 1).
    pub fn process_request_headers(&mut self) -> Result<()> {
        self.phase = Phase::RequestHeaders;
        // v3 chooses the multipart and urlencoded processors from the
        // Content-Type while processing headers (Transaction::
        // processRequestHeaders), so phase-1 rules see REQBODY_PROCESSOR:
        // CRS 920400 limits multipart uploads by Content-Length there.
        if self
            .controls
            .request_body_access_with_default(self.ruleset.body_config().request_access)
        {
            let all_cts = self.request.headers.values("content-type");
            let ct_parts: Vec<&str> = all_cts
                .iter()
                .flat_map(|ct| split_unquoted_commas(ct).0)
                .collect();
            if ct_parts.iter().any(|p| is_multipart_content_type(p)) {
                self.request.body_processor = "MULTIPART".to_string();
            } else if ct_parts.iter().any(|p| is_urlencoded_content_type(p)) {
                self.request.body_processor = "URLENCODED".to_string();
            }
        }
        self.run_phase(Phase::RequestHeaders)?;
        Ok(())
    }

    /// Append data to request body.
    pub fn append_request_body(&mut self, data: &[u8]) -> Result<()> {
        self.append_limited_body(data, true);
        Ok(())
    }

    /// A value the host's GraphQL or gRPC guard projected from the request
    /// (#151), for phase 2's rules: `GQL_ARG:<field>.<argument>` goes to
    /// `GQL_ARGS`, `GQL_VAR:<path>` to `GQL_VARS`, `GRPC_FIELD:<path>` to
    /// `GRPC_FIELDS`, keyed by what follows the prefix. Call it before
    /// [`process_request_body`](Self::process_request_body). Another name
    /// is an error.
    pub fn add_protocol_value(&mut self, name: &str, value: &str) -> Result<()> {
        let (collection, key) = if let Some(key) = name.strip_prefix("GQL_ARG:") {
            (&mut self.request.gql_args, key)
        } else if let Some(key) = name.strip_prefix("GQL_VAR:") {
            (&mut self.request.gql_vars, key)
        } else if let Some(key) = name.strip_prefix("GRPC_FIELD:") {
            (&mut self.request.grpc_fields, key)
        } else {
            return Err(Error::UnknownVariable {
                name: name.to_string(),
            });
        };
        collection.add_ref(key, value.to_string());
        Ok(())
    }

    /// Read the request body with the JSON processor whatever its
    /// Content-Type, as `ctl:requestBodyProcessor=JSON` does: for a host that
    /// hands over a message it took out of the request (gRPC's JSON codec).
    /// Call it before [`process_request_body`](Self::process_request_body).
    pub fn force_json_body(&mut self) {
        self.apply_control(CtlDirective::RequestBodyProcessor("JSON".to_string()));
    }

    /// Drop the protocol values, to ask about another message's
    /// ([`protocol_values_could_match`](Self::protocol_values_could_match)).
    pub fn clear_protocol_values(&mut self) {
        self.request.gql_args.clear();
        self.request.gql_vars.clear();
        self.request.grpc_fields.clear();
    }

    /// Process request body (Phase 2).
    pub fn process_request_body(&mut self) -> Result<()> {
        self.phase = Phase::RequestBody;

        let all_cts: Vec<String> = self.request.headers.values("content-type").to_vec();
        let content_type = all_cts.first().cloned();
        let mut ct_parts: Vec<&str> = Vec::new();
        let mut has_malformed_quotes = false;
        let mut has_folded_media_type = false;
        for ct in &all_cts {
            let (parts, malformed) = split_unquoted_commas(ct);
            has_malformed_quotes |= malformed;
            has_folded_media_type |= parts.iter().skip(1).any(|p| is_media_type(p));
            ct_parts.extend(parts);
        }
        let has_malformed_media_prefix =
            all_cts.iter().any(|ct| has_malformed_media_type_prefix(ct));
        // Ambiguous: several Content-Type headers, unclosed quotes, or one
        // folding a second media type in after a comma. A comma inside a
        // parameter, such as an unquoted multipart boundary (RFC 2046 allows
        // it there), is not folding: the multipart parser flags its quoting,
        // and v3 reports no request body error for it.
        let has_ambiguous_ct = all_cts.len() > 1 || has_folded_media_type || has_malformed_quotes;

        // ctl:requestBodyAccess=Off, typically set in phase 1, suppresses body
        // parsing entirely. Phase 2 rules still run; they just find no ARGS_POST
        // or FILES, which is what disabling body access means.
        let body_access = self
            .controls
            .request_body_access_with_default(self.ruleset.body_config().request_access);
        self.request.full_request = Some(body_access);
        if !body_access {
            self.decide_body_variable();
            self.run_phase(Phase::RequestBody)?;
            return Ok(());
        }

        // ctl:requestBodyProcessor overrides Content-Type sniffing. CRS relies
        // on this to force a processor when the header is absent or lying.
        if let Some(forced) = self.controls.request_body_processor() {
            match forced {
                "MULTIPART" => {
                    let mut extras: Vec<&str> = Vec::new();
                    let mp_ct: Option<&str> = if all_cts.len() == 1 && !has_ambiguous_ct {
                        content_type.as_deref()
                    } else {
                        for &part in &ct_parts {
                            let t = part.trim();
                            if !t.is_empty() && !extras.contains(&t) {
                                extras.push(t);
                            }
                        }
                        for ct in &all_cts {
                            let t = ct.as_str();
                            if !t.is_empty() && !extras.contains(&t) {
                                extras.push(t);
                            }
                        }
                        ct_parts
                            .iter()
                            .copied()
                            .find(|p| is_multipart_content_type(p))
                            .map(str::trim)
                            .or(content_type.as_deref())
                    };
                    self.process_multipart_body(mp_ct, &extras);
                }
                "URLENCODED" => {
                    self.request.parse_form_body_with_limit(true);
                    self.request.body_processor = "URLENCODED".to_string();
                }
                "JSON" => self.process_json_body(),
                "XML" => self.process_xml_body(),
                // CtlDirective::parse admits no other value.
                other => debug_assert!(false, "unsupported forced body processor: {other}"),
            }
            if !all_cts.is_empty()
                && (has_ambiguous_ct || has_malformed_media_prefix)
                && !self.request.body.is_empty()
            {
                self.request.body_error.get_or_insert_with(|| {
                    "Request body error: ambiguous or malformed Content-Type header.".to_string()
                });
                if let Some(flags) = self.request.multipart.as_mut() {
                    flags.fatal = true;
                }
            }
            self.decide_body_variable();
            self.run_phase(Phase::RequestBody)?;
            self.reject_uninspected_body();
            return Ok(());
        }

        if let Some(&mp_part) = ct_parts.iter().find(|p| is_multipart_content_type(p)) {
            // Multipart body processor: populates ARGS_POST, FILES,
            // MULTIPART_PART_HEADERS and the MULTIPART_* flags. Never fall
            // back to the urlencoded parser for multipart payloads — that
            // would produce bogus ARGS.
            // One header: the parser gets all of it, so a comma in an
            // unquoted boundary is its to flag (MULTIPART_INVALID_QUOTING,
            // as v3); a folded media type or malformed header still raises
            // REQBODY_ERROR below.
            let mut extras: Vec<&str> = Vec::new();
            let mp_ct: Option<&str> = if all_cts.len() == 1 && !has_ambiguous_ct {
                content_type.as_deref()
            } else {
                for &part in &ct_parts {
                    let t = part.trim();
                    if !t.is_empty() && !extras.contains(&t) {
                        extras.push(t);
                    }
                }
                for ct in &all_cts {
                    let t = ct.as_str();
                    if !t.is_empty() && !extras.contains(&t) {
                        extras.push(t);
                    }
                }
                Some(mp_part.trim())
            };
            self.process_multipart_body(mp_ct, &extras);
            if has_ambiguous_ct || has_malformed_media_prefix {
                self.request.body_error.get_or_insert_with(|| {
                    "Multipart parsing error: ambiguous or malformed Content-Type header."
                        .to_string()
                });
                if let Some(flags) = self.request.multipart.as_mut() {
                    flags.fatal = true;
                }
            }
        } else if ct_parts
            .iter()
            .any(|p| is_xml_content_type(&media_type_essence(p)))
        {
            self.process_xml_body();
        } else if ct_parts
            .iter()
            .any(|p| is_json_content_type(&media_type_essence(p)))
        {
            // JSON bodies previously fell through to the urlencoded parser,
            // which extracts nothing usable from them -- so ARGS was empty and
            // rules like CRS 942100 (`SecRule ARGS "@detectSQLi"`) had nothing
            // to inspect. An injection payload was blocked in a form body and
            // passed unexamined in a JSON body.
            self.process_json_body();
        } else if ct_parts.iter().any(|p| is_urlencoded_content_type(p)) {
            self.request.parse_form_body_with_limit(true);
            self.request.body_processor = "URLENCODED".to_string();
        } else {
            // No processor takes this type. Parsing it anyway
            // (`SecRequestBodyUnknownArgs On`) inspects an attack sent under
            // a type the application parses regardless: one JSON document as
            // JSON (with no media type, also its strings as forms), anything
            // else as a form (`RequestData::parse_unknown_body`). v3 leaves
            // ARGS empty.
            self.request.body_processor.clear();
            let config = self.ruleset.body_config();
            if config.unknown_body_args {
                self.request.parse_unknown_body(config.json_v2_names);
            }
        }

        // Enforce REQBODY_ERROR uniformly across all non-multipart branches
        // (XML, JSON, URLENCODED, and fallback) when an ambiguous or malformed
        // Content-Type header accompanies a non-empty body so comma-folding or
        // CFWS/stray-quote parser differentials never pass with REQBODY_ERROR=0.
        if (has_ambiguous_ct || has_malformed_media_prefix) && !self.request.body.is_empty() {
            self.request.body_error.get_or_insert_with(|| {
                "Request body error: ambiguous or malformed Content-Type header.".to_string()
            });
        }

        self.decide_body_variable();
        self.run_phase(Phase::RequestBody)?;
        self.reject_uninspected_body();
        Ok(())
    }

    /// A urlencoded, JSON or XML body over SecRequestBodyNoFilesLimit is not
    /// parsed (v3), so no rule saw its arguments; v3 leaves the decision to a
    /// rule on REQBODY_ERROR (200002 in modsecurity.conf-recommended), and
    /// without one the body passed unexamined. Once the body's rules have
    /// run and none decided, this engine applies SecRequestBodyLimitAction
    /// to it as to SecRequestBodyLimit (as ModSecurity v2 and Coraza do):
    /// Reject, also when unset, refuses it; ProcessPartial had the first
    /// bytes parsed (`RequestData::over_no_files_limit`). A rule that
    /// decided keeps its own status.
    fn reject_uninspected_body(&mut self) {
        use super::body::BodyLimitAction;
        if self.request.no_files_skipped
            && self
                .ruleset
                .body_config()
                .request_limit_action
                .unwrap_or(BodyLimitAction::Reject)
                == BodyLimitAction::Reject
            && self.engine_mode() == RuleEngineMode::On
            && self.intervention.is_none()
        {
            let mut intervention = Intervention::new(403, Phase::RequestBody);
            intervention.log = Some(
                "Request body no files data length is larger than the configured limit".into(),
            );
            self.intervention = Some(intervention);
        }
    }

    /// Under `SecRequestBodyVariable Processor`, expose `REQUEST_BODY` as
    /// ModSecurity v2 does: for the URLENCODED processor, or when no
    /// processor ran and `ctl:forceRequestBodyVariable=On`.
    fn decide_body_variable(&mut self) {
        if self.ruleset.body_config().request_body_variable_always {
            return;
        }
        let processor = self.request.body_processor.as_str();
        let exposed = processor == "URLENCODED"
            || (processor.is_empty() && self.controls.force_request_body_variable());
        self.request.body_variable_hidden = !exposed;
    }

    /// Run the multipart body processor, recording any failure.
    ///
    /// As with JSON and XML, a failure is not fatal: phase 2 still runs so
    /// rules testing `REQBODY_ERROR` or `MULTIPART_STRICT_ERROR` can act on
    /// it. Not a warning: the client chooses the body, per request.
    fn process_multipart_body(&mut self, content_type: Option<&str>, extra_cts: &[&str]) {
        if !self
            .request
            .parse_multipart_body_with_extra_cts(content_type.unwrap_or_default(), extra_cts)
        {
            tracing::debug!(
                error = ?self.request.body_error,
                "multipart body could not be processed; REQBODY_ERROR is set"
            );
        }
        if self.request.multipart_filename_mismatch {
            self.tx
                .set("MSC_MULTIPART_FILENAME_MISMATCH".to_owned(), "1".to_owned());
        }
    }

    /// Run the XML body processor, recording any failure.
    ///
    /// As with JSON, a failure is not fatal: phase 2 still runs so a rule
    /// testing `REQBODY_ERROR` can act on it.
    fn process_xml_body(&mut self) {
        let mode = self
            .controls
            .xml_args_with_default(self.ruleset.body_config().xml_args);
        if let Err(e) = self.request.parse_xml_body(mode) {
            tracing::debug!(
                error = %e,
                "request body could not be processed as XML; REQBODY_ERROR is set"
            );
        }
    }

    /// Run the JSON body processor, recording any failure.
    ///
    /// A failure is deliberately not fatal: the request still goes through
    /// phase 2 so that rules testing `REQBODY_ERROR` can act on it, which is
    /// how CRS rule 200002 blocks bodies it could not parse. Dropping the
    /// request here instead would take that decision away from the ruleset.
    fn process_json_body(&mut self) {
        let v2_names = self.ruleset.body_config().json_v2_names;
        if let Err(e) = self.request.parse_json_body(v2_names) {
            tracing::debug!(
                error = %e,
                "request body could not be processed as JSON; REQBODY_ERROR is set"
            );
        }
    }

    /// Set the response's status code and protocol (`RESPONSE_STATUS`,
    /// `RESPONSE_PROTOCOL`), before `process_response_headers`.
    pub fn set_response_status(&mut self, status: u16, protocol: &str) {
        self.response.set_status(status);
        self.response.set_protocol(protocol);
    }

    /// Add a response header.
    pub fn add_response_header(&mut self, name: &str, value: &str) -> Result<()> {
        // The response's own text (crate::bytes)
        let (name, value) = (crate::bytes::text_str(name), crate::bytes::text_str(value));
        self.keep_audit_header(false, &name, &value);
        self.response.add_header(&name, &value);
        Ok(())
    }

    /// Add a response header supplied as HTTP bytes.
    ///
    /// Invalid UTF-8 is retained with the engine's existing byte representation,
    /// so byte-aware operators inspect it without replacement characters. This
    /// has the same matching semantics and limitations as body byte input; it
    /// does not change the engine's internal string-based collections.
    pub fn add_response_header_bytes(&mut self, name: &[u8], value: &[u8]) -> Result<()> {
        // Made text once: add_response_header would escape the stand-ins again
        let invalid_utf8 = std::str::from_utf8(value).is_err();
        let (name, value) = (crate::bytes::text_cow(name), crate::bytes::text_cow(value));
        self.keep_audit_header(false, &name, &value);
        self.response.add_header_raw(&name, &value, invalid_utf8);
        Ok(())
    }

    /// Process response headers (Phase 3).
    pub fn process_response_headers(&mut self) -> Result<()> {
        self.phase = Phase::ResponseHeaders;
        self.run_phase(Phase::ResponseHeaders)?;
        Ok(())
    }

    /// Append data to response body.
    pub fn append_response_body(&mut self, data: &[u8]) -> Result<()> {
        self.append_limited_body(data, false);
        Ok(())
    }

    /// Whether the response body is inspected: SecResponseBodyAccess, and
    /// a media type SecResponseBodyMimeType lists (or no list set, or one
    /// that cannot be told: several Content-Types, or one not UTF-8).
    fn inspects_response_body(&self) -> bool {
        let config = self.ruleset.body_config();
        let listed = |media: &str| {
            config
                .response_mime_types
                .as_ref()
                .is_some_and(|types| types.iter().any(|t| t.eq_ignore_ascii_case(media)))
        };
        let mime_allowed = config.response_mime_types.is_none()
            || self.response.has_invalid_content_type
            || self.response.content_types.len() > 1
            || self.response.content_types.iter().any(|ct| {
                has_ambiguous_or_malformed_response_content_type(ct)
                    || listed(&media_type_essence(ct))
            })
            || (self.response.content_types.is_empty()
                && !self.response.content_type.is_empty()
                && (has_ambiguous_or_malformed_response_content_type(&self.response.content_type)
                    || listed(&media_type_essence(&self.response.content_type))));
        self.controls
            .response_body_access_with_default(config.response_access)
            && (mime_allowed || self.controls.force_response_body_variable())
    }

    fn append_limited_body(&mut self, data: &[u8], request: bool) {
        use super::body::BodyLimitAction;
        let config = self.ruleset.body_config();
        let (body, flag, limit, action, phase) = if request {
            if !self
                .controls
                .request_body_access_with_default(config.request_access)
            {
                return;
            }
            (
                &mut self.request.body,
                &mut self.request.inbound_data_error,
                self.controls
                    .request_body_limit()
                    .unwrap_or(config.request_limit),
                config.request_limit_action,
                Phase::RequestBody,
            )
        } else {
            if !self.inspects_response_body() {
                return;
            }
            (
                &mut self.response.body,
                &mut self.response.outbound_data_error,
                self.controls
                    .response_body_limit()
                    .unwrap_or(config.response_limit),
                config.response_limit_action,
                Phase::ResponseBody,
            )
        };
        let remaining = if limit == 0 {
            usize::MAX
        } else {
            limit.saturating_sub(body.len())
        };
        if data.len() > remaining {
            *flag = true;
            // The body up to the limit is inspected whatever the action;
            // without one, v3 rejects (`RulesSetProperties`).
            body.extend_from_slice(&data[..remaining]);
            if action.unwrap_or(BodyLimitAction::Reject) == BodyLimitAction::Reject
                && self.engine_mode() == RuleEngineMode::On
                && self.intervention.is_none()
            {
                let mut intervention = Intervention::new(403, phase);
                intervention.log = Some(
                    if request {
                        "Request body limit exceeded"
                    } else {
                        "Response body limit exceeded"
                    }
                    .into(),
                );
                self.intervention = Some(intervention);
            }
        } else {
            body.extend_from_slice(data);
        }
    }

    /// Process response body (Phase 4).
    pub fn process_response_body(&mut self) -> Result<()> {
        self.phase = Phase::ResponseBody;
        // RESPONSE_CONTENT_LENGTH is the inspected body's, as v3 sets it.
        self.response.inspected_length = self
            .inspects_response_body()
            .then_some(self.response.body.len());
        // The response body processor (Coraza's), on an inspected body: its
        // arguments have SecArgumentsLimit to themselves.
        if self.response.inspected_length.is_some() {
            let limits = &self.ruleset.body_config().limits;
            let room = limits.arguments.unwrap_or(usize::MAX);
            if self.response.process_body(room, limits.response_json_depth) {
                self.request.arguments_limit_reached = true;
            }
        }
        self.run_phase(Phase::ResponseBody)?;
        Ok(())
    }

    /// Process logging phase (Phase 5).
    pub fn process_logging(&mut self) -> Result<()> {
        self.phase = Phase::Logging;
        self.run_phase(Phase::Logging)?;
        // The audit log, as v3's processLogging writes it, but with the
        // rule engine off.
        if self.engine_mode() != RuleEngineMode::Off {
            self.write_audit_log();
        }
        Ok(())
    }

    /// [`process_logging`](Self::process_logging) for a message of a stream,
    /// judged as a request of its own: the audit log keeps it only where a
    /// rule matched it (with a message for the audit log) or intervened, so
    /// that a stream does not write a record for every message.
    pub fn process_message_logging(&mut self) -> Result<()> {
        self.phase = Phase::Logging;
        self.run_phase(Phase::Logging)?;
        if self.engine_mode() != RuleEngineMode::Off
            && self.ruleset.audit_log().is_some()
            && (self.intervention.is_some() || self.messages().iter().any(|m| !m.no_audit_log))
        {
            self.write_audit_log();
        }
        Ok(())
    }

    /// Get current intervention (if any).
    pub fn intervention(&self) -> Option<&Intervention> {
        self.intervention.as_ref()
    }

    /// Check if there's an intervention.
    pub fn has_intervention(&self) -> bool {
        self.intervention.is_some()
    }

    /// Clear any pending intervention (used when replaying an already-admitted
    /// request through Phases 1-2 before inspecting response Phases 3-4).
    pub fn clear_intervention(&mut self) {
        self.intervention = None;
    }

    /// The messages of the rules that matched, in order, as ModSecurity logs
    /// them (`RuleMessage::log_line`).
    pub fn messages(&self) -> &[RuleMessage] {
        self.messages.as_slice(&self.ruleset)
    }

    /// Why the request body processor could not process the body
    /// (`REQBODY_ERROR_MSG`), if it could not.
    pub fn request_body_error(&self) -> Option<&str> {
        self.request.body_error.as_deref()
    }

    /// Get matched rule IDs.
    pub fn matched_rules(&self) -> &[String] {
        self.matched_rules.as_slice(&self.ruleset)
    }

    /// What the `@detectSemantic` rules found, at most eight findings.
    pub fn findings(&self) -> &[crate::engine::SemanticFinding] {
        &self.findings
    }

    /// [`matched_rules`](Self::matched_rules) from index `from` on, without
    /// building that list (a refusal asks only for a few of them).
    #[inline]
    pub fn matched_rule_ids(&self, from: usize) -> impl Iterator<Item = &str> {
        self.matched_rules.ids(&self.ruleset).skip(from)
    }

    /// The rules matched from index `from` of
    /// [`matched_rules`](Self::matched_rules) on whose action a
    /// `ctl:wafiRuleAction…` replaced, with it.
    pub fn rule_actions_since(&self, from: usize) -> impl Iterator<Item = (&str, RuleAction)> {
        self.rule_action_matches
            .iter()
            .filter(move |(at, _)| *at >= from)
            .filter_map(move |(at, action)| {
                Some((self.matched_rules().get(*at)?.as_str(), *action))
            })
    }

    /// Whether any match so far had the rule action `action`.
    pub fn has_rule_action(&self, action: RuleAction) -> bool {
        self.rule_action_matches.iter().any(|(_, a)| *a == action)
    }

    /// `ARGS` as this transaction parsed them, in order (`ARGS_GET`, then
    /// `ARGS_POST`), before PHP-name aliases: what the inspection IR reads
    /// from the same parsers (crates/wafi-inspect/src/model), so a test can
    /// check that both stay wired to them.
    pub fn arguments(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.request
            .args_get
            .iter()
            .chain(self.request.args_post.iter())
    }

    /// The request model this transaction parsed (arguments, cookies, body
    /// arguments and errors, files, multipart flags), given up so the
    /// inspection IR can adopt it (`wafi_inspect::Ir::with_model`) instead
    /// of parsing the request again: the WAF's parse, with every
    /// `ctl:requestBodyProcessor`, limit and body-error decision it made, is
    /// the one later stages read (docs/performance/architecture.md §10).
    pub fn into_request_model(self) -> crate::variables::RequestData {
        self.request
    }

    /// Get the anomaly score: the value of `TX:anomaly_score`, or 0 when no
    /// rule has set it.
    pub fn anomaly_score(&self) -> i32 {
        self.tx
            .get(ANOMALY_SCORE)
            .and_then(|values| values.first()?.parse().ok())
            .unwrap_or(0)
    }

    /// Get the TX collection.
    pub fn tx(&self) -> &TxCollection {
        &self.tx
    }

    /// Get mutable TX collection.
    pub fn tx_mut(&mut self) -> &mut TxCollection {
        self.untouched = false;
        &mut self.tx
    }

    /// The engine mode in force for this transaction, as v3's
    /// `Transaction::getRuleEngineState` (`src/transaction.cc`) gives it to an
    /// audit log writer.
    ///
    /// `ctl:ruleEngine` overrides the ruleset's configured mode for the
    /// remainder of the transaction; with no override this is the ruleset's
    /// own mode.
    pub fn engine_mode(&self) -> RuleEngineMode {
        self.controls.engine_mode(self.ruleset.engine_mode())
    }
}

/// `n` in decimal, written into `digits`.
fn decimal(mut n: usize, digits: &mut [u8; 20]) -> &str {
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    std::str::from_utf8(&digits[at..]).expect("ASCII digits")
}

impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transaction")
            .field("phase", &self.phase)
            .field("has_intervention", &self.intervention.is_some())
            .field("anomaly_score", &self.anomaly_score())
            .field("matched_rules", &self.matched_rules())
            .finish()
    }
}

/// A fresh identifier for a new transaction, backing `UNIQUE_ID`.
///
/// Three parts: the creation time `now` in microseconds, so IDs stay distinct
/// across restarts; a process-wide sequence number, so two transactions
/// created in the same microsecond still differ; and a random part, so the
/// value cannot be predicted. CRS hashes it to decide which requests fall
/// inside its sampling percentage (rule 901410), and a client able to
/// predict it could choose to fall outside the sample.
///
/// The random part comes from the standard library's per-process hash seed,
/// which avoids a dependency on a random number crate for a value that does
/// not need to be cryptographically strong.
fn generate_unique_id(now: std::time::Duration) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(seq);
    hasher.write_u128(now.as_nanos());
    format!(
        "{}{:06}-{:x}-{:016x}",
        now.as_secs(),
        now.subsec_micros(),
        seq,
        hasher.finish()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::variables::Collection;

    #[test]
    fn counts_are_written_in_decimal() {
        for n in [0, 7, 10, 4096, usize::MAX] {
            assert_eq!(super::decimal(n, &mut [0; 20]), n.to_string());
        }
    }

    fn make_ruleset(rules: &str) -> Arc<CompiledRuleset> {
        Arc::new(CompiledRuleset::from_string(rules).unwrap())
    }

    /// A request whose matches name more text than a transaction's arena
    /// holds: the arena stops at its budget, and the texts past it are
    /// Strings of their own, the same texts, for every reader.
    #[test]
    fn match_texts_stay_within_the_arena_budget() {
        let ruleset = make_ruleset(
            r#"
            SecRule ARGS "@rx ^x$" "id:1,phase:1,pass,setvar:tx.last=%{MATCHED_VAR_NAME}"
            SecRule ARGS "@rx ^x$" "id:2,phase:1,pass,chain"
                SecRule MATCHED_VARS_NAMES "@rx _699$" "setvar:tx.chained=%{MATCHED_VAR}"
        "#,
        );
        let name = |i: usize| format!("{}_{i}", "a".repeat(500));
        let query: Vec<String> = (0..700).map(|i| format!("{}=x", name(i))).collect();
        let uri = format!("/?{}", query.join("&"));
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri(&uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();

        assert!(
            700 * name(699).len() > super::super::text::TEXT_BUDGET,
            "the names alone are past the budget"
        );
        let held = tx.texts.len();
        assert!(held <= super::super::text::TEXT_BUDGET, "{held} bytes");
        assert!(held > super::super::text::TEXT_BUDGET / 2, "filled: {held}");
        assert_eq!(tx.texts.budget().limit(), super::super::text::TEXT_BUDGET);
        let last = format!("ARGS:{}", name(699));
        let read = |key: &str| {
            tx.tx()
                .get(key)
                .and_then(|v| v.first().map(|s| s.to_string()))
        };
        assert_eq!(read("last"), Some(last.clone()));
        assert_eq!(read("chained"), Some(format!("ARGS:{}", name(699))));
        let data = tx.matched_data();
        assert_eq!(data[0].variable, format!("ARGS:{}", name(0)));
        assert_eq!(data[0].value, "x");
        assert!(data
            .iter()
            .any(|d| d.variable == last || d.variable.ends_with("_699")));
    }

    /// A match an operator reports by where it is in the value
    /// (`OperatorResult::matched_range`) is recorded, and captured, as the
    /// text its copy would have been; a value with bytes that are not
    /// UTF-8 is copied as before.
    #[test]
    fn matches_left_in_the_value_read_as_their_copies() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_HEADERS:a "@rx b+c" "id:1,phase:1,pass,capture,setvar:tx.a=%{TX.0}"
            SecRule REQUEST_HEADERS:b "@rx b+c" "id:2,phase:1,pass,capture,setvar:tx.b=%{TX.0}"
            SecRule REQUEST_HEADERS:c "@rx b+c" "id:3,phase:1,pass,capture,setvar:tx.c=%{TX.0}"
            SecRule REQUEST_HEADERS:n "@ge 5" "id:4,phase:1,pass,capture,setvar:tx.n=%{TX.0}"
            SecRule REQUEST_HEADERS:a "@within xxabbcyy" "id:5,phase:1,pass"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("a", "xxabbcyy").unwrap();
        tx.add_request_header("b", "\u{e9}abbc\u{e9}").unwrap();
        tx.add_request_header_bytes(b"c", b"\xffbbc\xfe").unwrap();
        tx.add_request_header("n", "7").unwrap();
        tx.process_request_headers().unwrap();

        let read = |key: &str| {
            tx.tx()
                .get(key)
                .and_then(|v| v.first().map(|s| s.to_string()))
        };
        for key in ["a", "b", "c"] {
            assert_eq!(read(key).as_deref(), Some("bbc"), "TX:0 of {key}");
        }
        assert_eq!(read("n").as_deref(), Some("7"));
        let data = tx.matched_data();
        let got: Vec<_> = data
            .iter()
            .map(|d| {
                (
                    d.variable.as_str(),
                    d.value.as_str(),
                    d.matched_portion.as_deref(),
                )
            })
            .collect();
        let c = crate::bytes::text(b"\xffbbc\xfe");
        assert_eq!(
            got,
            [
                ("REQUEST_HEADERS:a", "xxabbcyy", Some("bbc")),
                ("REQUEST_HEADERS:b", "\u{e9}abbc\u{e9}", Some("bbc")),
                ("REQUEST_HEADERS:c", c.as_str(), Some("bbc")),
                ("REQUEST_HEADERS:n", "7", Some("7")),
                ("REQUEST_HEADERS:a", "xxabbcyy", Some("xxabbcyy")),
            ]
        );
    }

    #[test]
    fn test_basic_match() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/admin/dashboard", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        assert!(tx.has_intervention());
        let intervention = tx.intervention().unwrap();
        assert_eq!(intervention.status, 403);
    }

    #[test]
    fn test_no_match() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/public/index.html", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        assert!(!tx.has_intervention());
    }

    #[test]
    fn test_setvar() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /test" "id:1,phase:1,pass,setvar:TX.score=5"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/test/page", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();

        assert!(!tx.has_intervention());
        let score = tx
            .tx()
            .get("score")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(score, Some("5".to_string()));
    }

    #[test]
    fn test_operator_arg_macro_ge_threshold() {
        // @ge with a %{tx.*} argument must compare against the resolved value.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=10"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.has_intervention(),
            "score 10 >= threshold 5 should block"
        );
    }

    #[test]
    fn test_operator_arg_macro_ge_below_threshold() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=3"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            !tx.has_intervention(),
            "score 3 < threshold 5 should not block"
        );
    }

    #[test]
    fn test_negated_within_macro_does_not_block_allowed() {
        // Regression for the 911100 case: a negated @within whose argument is a
        // resolvable macro must not block when the value IS in the list.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.allowed=GET"
            SecRule REQUEST_METHOD "!@within %{tx.allowed}" "id:2,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(!tx.has_intervention(), "GET is allowed, must not block");
    }

    #[test]
    fn test_negated_within_macro_blocks_disallowed() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.allowed=GET"
            SecRule REQUEST_METHOD "!@within %{tx.allowed}" "id:2,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(tx.has_intervention(), "POST is not allowed, must block");
    }

    #[test]
    fn test_secaction_sets_tx_and_macro_resolves() {
        // CRS-style: SecAction (no variables) seeds a TX threshold that a later
        // rule's operator macro resolves against.
        let ruleset = make_ruleset(
            r#"
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=10"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let threshold = tx
            .tx()
            .get("threshold")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(
            threshold,
            Some("5".to_string()),
            "SecAction setvar must apply"
        );
        assert!(tx.has_intervention(), "10 >= 5 should block");
    }

    #[test]
    fn test_request_header_named_selector_matches() {
        // REQUEST_HEADERS:User-Agent must match regardless of header-name case.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("User-Agent", "sqlmap/1.0").unwrap();
        tx.process_request_headers().unwrap();
        assert!(tx.has_intervention(), "User-Agent selector should match");
    }

    #[test]
    fn test_setvar_value_macro_accumulates() {
        // CRS-style score accumulation: setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'
        // must add the resolved delta (5), and twice must yield 10.
        let ruleset = make_ruleset(
            r#"
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.critical_anomaly_score=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'"
            SecRule REQUEST_URI "@contains /" "id:3,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let score = tx
            .tx()
            .get("anomaly_score")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(
            score,
            Some("10".to_string()),
            "two +5 macro increments should total 10"
        );
    }

    #[test]
    fn test_setvar_value_macro_unresolved_is_noop() {
        // An unresolved macro delta must not silently increment by 1.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.missing}'"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let score = tx
            .tx()
            .get("anomaly_score")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(
            score,
            Some("0".to_string()),
            "unresolved macro increment should be a no-op"
        );
    }

    #[test]
    fn test_detection_only_mode() {
        let _ruleset = make_ruleset(
            r#"
            SecRuleEngine DetectionOnly
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(
            Arc::new(
                CompiledRuleset::from_string(
                    r#"
                SecRuleEngine DetectionOnly
                SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
            "#,
                )
                .unwrap(),
            ),
            403,
        );
        tx.process_uri("/admin/dashboard", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        // Should match but not block
        assert!(!tx.has_intervention());
        assert!(tx.matched_rules().contains(&"1".to_string()));
    }
}
