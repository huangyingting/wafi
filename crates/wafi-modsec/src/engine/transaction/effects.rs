//! What a match does: `ctl:`, macro expansion, persistent collections,
//! `setenv` and `setvar`.

use std::borrow::Cow;
use std::sync::Arc;

use crate::actions::{SetVarOp as RuleSetVar, SetVarOperation};
use crate::variables::{MutableCollection, RuleContext, VariableResolver};

use super::{
    operand_macro, CompiledRule, CtlDirective, Effect, MatchedVars, OperandMacro, Phase, RuleAt,
    SetVarChange, SetVarEffect, Transaction, ValueCache, Widths,
};

impl Transaction {
    /// Apply a `ctl:` action. v3's `ctl:requestBodyProcessor` sets
    /// REQBODY_PROCESSOR at once, so later phase-1 rules see the choice. A
    /// body setting changes only before its body is read, as Coraza takes
    /// it: the request's in phase 1, the response's up to phase 3.
    pub(super) fn apply_control(&mut self, directive: CtlDirective) {
        let too_late = match directive {
            CtlDirective::RequestBodyAccess(_)
            | CtlDirective::RequestBodyLimit(_)
            | CtlDirective::RequestBodyProcessor(_) => self.phase > Phase::RequestHeaders,
            CtlDirective::ResponseBodyAccess(_)
            | CtlDirective::ResponseBodyLimit(_)
            | CtlDirective::ResponseBodyProcessor(_) => self.phase > Phase::ResponseHeaders,
            _ => false,
        };
        if too_late {
            tracing::debug!(?directive, "a body ctl: after its body was read is ignored");
            return;
        }
        if let CtlDirective::RequestBodyProcessor(processor) = &directive {
            self.request.body_processor = processor.to_string();
        }
        if let CtlDirective::ResponseBodyProcessor(processor) = &directive {
            self.response.processor.get_or_insert_default().name = processor.to_string();
        }
        self.controls.apply(directive);
    }

    /// Store what `@restpath` and `@geoLookup` found in the rule just run:
    /// `ARGS_PATH` and `GEO` (a key at a time, as v3 sets them). When the
    /// request's arguments changed, their widths are taken again and the
    /// values transformed so far are forgotten: both describe `ARGS`.
    pub(super) fn store_effects(&mut self, values: &mut ValueCache) {
        let found = std::mem::take(&mut *self.pending_effects.borrow_mut());
        if found.is_empty() {
            return;
        }
        let mut added = false;
        for effect in found {
            match effect {
                Effect::PathArgument(name, value) => {
                    added |= self.request.add_path_argument(&name, &value);
                }
                Effect::Geo(key, value) => {
                    self.request.geo.get_or_insert_default().set_ref(key, value);
                }
            }
        }
        if added {
            self.widths = Widths::of(&self.request);
            values.clear();
        }
    }

    /// `MATCHED_VARS` as the rule running now reads them.
    pub(super) fn matched(&self) -> MatchedVars<'_> {
        MatchedVars::new(&self.matched_vars, &self.texts)
    }

    /// The macro after `found within ` in `logdata`, expanded
    /// ([`RuleMessage::found_within`](crate::engine::RuleMessage)).
    pub(super) fn expand_found_within(&self, logdata: &str) -> Option<String> {
        let (_, rest) = logdata.split_once("found within ")?;
        let end = rest.starts_with("%{").then(|| rest.find('}'))??;
        Some(self.expand_operator_macros(&rest[..=end]).into_owned())
    }

    /// Expand `%{...}` macros in an operator argument, or a rule's message,
    /// against the transaction as it is now.
    ///
    /// Any variable expands, as in libmodsecurity: `MATCHED_VAR` and
    /// `MATCHED_VAR_NAME`, the `TX` collection (thresholds,
    /// `tx.allowed_methods`), `REQUEST_HEADERS.<name>`, a member of any other
    /// collection (CRS 920650 compares REQUEST_METHOD with `%{ARGS._method}`)
    /// and a bare variable name (`%{REQUEST_METHOD}`), else a TX key of that
    /// name. A variable this engine does not resolve expands to nothing.
    pub(super) fn expand_operator_macros<'a>(&'a self, arg: &'a str) -> Cow<'a, str> {
        let tx =
            |name: &str| Cow::Borrowed(self.tx.values(name).first().map_or("", String::as_str));
        operand_macro::expand(arg, |operand| match operand {
            OperandMacro::MatchedVar => Cow::Borrowed(self.matched().last().map_or("", |(_, v)| v)),
            OperandMacro::MatchedVarName => {
                Cow::Borrowed(self.matched().last().map_or("", |(n, _)| n))
            }
            OperandMacro::Tx(name) => tx(name),
            OperandMacro::Bare(name) => self
                .macro_variable(&name.to_ascii_uppercase())
                .map(Cow::Owned)
                .unwrap_or_else(|| tx(name)),
            OperandMacro::RequestHeader(name) => Cow::Borrowed(
                self.request
                    .headers
                    .values(&name.to_ascii_lowercase())
                    .first()
                    .map_or("", String::as_str),
            ),
            OperandMacro::Member(collection, name) if collection.eq_ignore_ascii_case("rule") => {
                Cow::Owned(self.rule_field(name))
            }
            OperandMacro::Member(collection, name) => Cow::Owned(
                self.macro_variable(&format!("{}:{}", collection.to_ascii_uppercase(), name))
                    .unwrap_or_default(),
            ),
        })
    }

    /// The first value of a variable written as a rule target (`ARGS:_method`,
    /// `REQUEST_METHOD`), for a macro. `None` when the name is not a variable
    /// this engine resolves.
    fn macro_variable(&self, target: &str) -> Option<String> {
        let spec = crate::parser::parse_single_variable(target).ok()?;
        if !spec.name.is_implemented() {
            return None;
        }
        let context = RuleContext {
            vars: &self.vars,
            rule: self.running_metadata(),
            web_app: self.ruleset.web_app_id(),
            document_tree: false,
            xml_doc: Some(&self.xml_doc),
            xmlns: &[],
        };
        let resolver = VariableResolver::new(
            &self.request,
            &self.response,
            &self.tx,
            self.matched(),
            &self.captures,
        )
        .with_context(&context);
        Some(
            resolver
                .resolve(&spec)
                .into_iter()
                .next()
                .map(|(_, v)| v)
                .unwrap_or_default(),
        )
    }

    /// v3's actions after a full match that this engine keeps on the
    /// transaction: the running rule (for `%{rule.*}`), the severity (so
    /// the rule's own message sees HIGHEST_SEVERITY with it), then
    /// `setenv`. Out of line: the rule loop stays as small as it was.
    #[inline(never)]
    pub(super) fn after_full_match(&mut self, at: RuleAt, rule: &CompiledRule) {
        self.running_rule = Some(at);
        if let Some(severity) = rule.metadata.severity {
            self.vars.highest_severity = self.vars.highest_severity.min(severity);
        }
        self.after_full_match_link(rule);
    }

    #[inline(never)]
    pub(super) fn after_full_match_link(&mut self, rule: &CompiledRule) {
        for text in &rule.on_match.env_ops {
            self.apply_setenv(text);
        }
        if !rule.on_match.collection_ops.is_empty() {
            self.name_collections(&rule.on_match.collection_ops);
            self.expire_variables(&rule.on_match.collection_ops);
        }
        if !rule.on_match.sanitise_ops.is_empty() {
            self.record_sanitise(&rule.on_match.sanitise_ops);
        }
    }

    /// Give the transaction its store of persistent collections: the
    /// engine's, or one of the caller's to keep its writes apart (mirrored
    /// traffic).
    pub fn set_collection_store(&mut self, store: Arc<super::persistent::CollectionStore>) {
        self.store = Some(store);
    }

    /// `initcol`, `setsid`, `setuid`, `setrsc`: the record each collection
    /// uses from now on, its variables loaded. Naming the record it already
    /// uses does nothing.
    pub(super) fn name_collections(&mut self, ops: &[crate::actions::CollectionOp]) {
        use crate::actions::CollectionOp;
        for op in ops {
            let CollectionOp::Name(collection, raw) = op else {
                continue;
            };
            let key = if operand_macro::has_open(raw) {
                self.expand_operator_macros(raw).into_owned()
            } else {
                raw.clone()
            };
            let persistent = self.vars.persistent.get_or_insert_default();
            let slot = collection.index();
            if persistent.keys[slot].as_deref() == Some(key.as_str()) {
                continue;
            }
            let mut values = crate::variables::HashMapCollection::default();
            if let Some(store) = &self.store {
                for (name, value) in store.load(*collection, self.ruleset.web_app_id(), &key) {
                    values.add(name, value);
                }
            }
            let persistent = self.vars.persistent.get_or_insert_default();
            persistent.keys[slot] = Some(key);
            persistent.values[slot] = values;
        }
    }

    /// `expirevar:ip.hits=60`: in a collection this transaction named.
    fn expire_variables(&mut self, ops: &[crate::actions::CollectionOp]) {
        use crate::actions::CollectionOp;
        for op in ops {
            let CollectionOp::Expire(var, seconds) = op else {
                continue;
            };
            let expand = |text: &str| {
                if operand_macro::has_open(text) {
                    self.expand_operator_macros(text).into_owned()
                } else {
                    text.to_string()
                }
            };
            let (var, seconds) = (expand(var), expand(seconds));
            let Some((collection, name)) = var.split_once('.') else {
                continue;
            };
            let Some(collection) = super::persistent::Persistent::named(collection) else {
                continue;
            };
            let seconds = leading_int(&seconds).max(0) as u64;
            let (Some(store), Some(key)) = (
                &self.store,
                self.vars
                    .persistent
                    .as_deref()
                    .and_then(|p| p.keys[collection.index()].as_deref()),
            ) else {
                continue;
            };
            store.expire(
                collection,
                self.ruleset.web_app_id(),
                key,
                &name.to_ascii_lowercase(),
                seconds,
            );
        }
    }

    /// A setvar on a persistent collection: applied to its record in the
    /// store, under the record's lock, and to this transaction's copy. A
    /// collection no rule named takes nothing (as ModSecurity v2; v3 would
    /// write to one record every request shares).
    fn apply_persistent_setvar(
        &mut self,
        collection: super::persistent::Persistent,
        name: &str,
        change: SetVarChange,
    ) {
        use super::persistent::Change;
        let slot = collection.index();
        let Some(key) = self
            .vars
            .persistent
            .as_deref()
            .and_then(|p| p.keys[slot].clone())
        else {
            tracing::debug!(
                collection = collection.name(),
                variable = name,
                "setvar on a collection no rule named (initcol, setsid, setuid); skipped"
            );
            return;
        };
        let name = name.to_ascii_lowercase();
        let change = match change {
            SetVarChange::Set(value) => Change::Set(value),
            SetVarChange::Increment(n) => Change::Add(n),
            SetVarChange::Decrement(n) => Change::Add(n.saturating_neg()),
            SetVarChange::Delete => Change::Delete,
        };
        let value = match &self.store {
            Some(store) => store.apply(collection, self.ruleset.web_app_id(), &key, &name, change),
            // A transaction made without an engine: kept in the
            // transaction.
            None => {
                let current = self
                    .vars
                    .persistent
                    .as_deref()
                    .and_then(|p| p.values[slot].values(&name).first().cloned());
                match change {
                    Change::Set(value) => Some(value),
                    Change::Add(n) => Some(
                        current
                            .as_deref()
                            .map_or(0, leading_int)
                            .saturating_add(n)
                            .to_string(),
                    ),
                    Change::Delete => None,
                }
            }
        };
        let Some(persistent) = self.vars.persistent.as_deref_mut() else {
            return;
        };
        let values = &mut persistent.values[slot];
        match value {
            Some(value) => values.set(name, value),
            None => values.delete(&name),
        }
    }

    /// The running rule's metadata, if a rule is running.
    fn running_metadata(&self) -> Option<&crate::actions::RuleMetadata> {
        let at = self.running_rule?;
        self.ruleset
            .rules_for_phase(at.phase)
            .get(at.index)
            .map(|rule| rule.vars_metadata())
    }

    /// `%{rule.<name>}`: the running rule's `id`, `rev`, `severity`, and its
    /// `msg` and `logdata` with their own macros expanded, as v3 gives them.
    fn rule_field(&self, name: &str) -> String {
        let Some(meta) = self.running_metadata() else {
            return String::new();
        };
        let text = match name.to_ascii_lowercase().as_str() {
            "id" => return meta.id.clone().unwrap_or_default(),
            "rev" => return meta.rev.clone().unwrap_or_default(),
            "severity" => return meta.severity.map(|s| s.to_string()).unwrap_or_default(),
            "msg" => meta.msg.as_deref(),
            "logdata" => meta.logdata.as_deref(),
            _ => return String::new(),
        };
        let text = text.unwrap_or_default();
        if !operand_macro::has_open(text) || self.expanding_rule_text.replace(true) {
            return text.to_string();
        }
        let expanded = self.expand_operator_macros(text).into_owned();
        self.expanding_rule_text.set(false);
        expanded
    }

    /// `setenv:name=value`: `ENV:name` for the rest of the transaction.
    /// Without a `=` nothing is set (v3 returns early too).
    fn apply_setenv(&mut self, text: &str) {
        let text = if operand_macro::has_open(text) {
            self.expand_operator_macros(text).into_owned()
        } else {
            text.to_string()
        };
        if let Some((name, value)) = text.split_once('=') {
            self.vars
                .env
                .get_or_insert_default()
                .set(name.to_string(), value.to_string());
        }
    }

    /// Apply a setvar operation.
    /// `plan` is what the ruleset worked out of it, if it did.
    pub(super) fn apply_setvar(
        &mut self,
        op: &RuleSetVar,
        plan: Option<&super::plan::SetVarPlan>,
        rule_id: Option<&str>,
    ) {
        // The variable name may carry a macro too (CRS 920450:
        // `tx.header_name_920450_%{tx.0}`, one variable per request header);
        // without expanding it every header would overwrite one variable.
        let name = if operand_macro::has_open(&op.name) {
            Cow::Owned(self.expand_operator_macros(&op.name).into_owned())
        } else {
            Cow::Borrowed(op.name.as_str())
        };
        // A macro that expands to nothing names no variable (Coraza).
        if name.is_empty() {
            return;
        }
        // A macro-bearing value (e.g. `+%{tx.critical_anomaly_score}`) is
        // resolved here, where TX state is available. Which operation it is
        // comes from the text as written, before any expansion.
        let change = match &op.operation {
            SetVarOperation::Macro(raw) => {
                let (kind, operand) = split_setvar_rhs(raw);
                // One `%{tx.<key>}` is read where the variable is.
                let operand = match plan.and_then(|plan| plan.operand.as_ref()) {
                    Some(tx) => Cow::Borrowed(
                        self.tx
                            .values_at(&tx.lowered, tx.position(self.state))
                            .first()
                            .map_or("", String::as_str),
                    ),
                    None => self.expand_operator_macros(operand),
                };
                match kind {
                    SetVarKind::Set => SetVarChange::Set(operand.into_owned()),
                    SetVarKind::Add => SetVarChange::Increment(leading_int(&operand)),
                    SetVarKind::Subtract => SetVarChange::Decrement(leading_int(&operand)),
                }
            }
            SetVarOperation::Set(value) => SetVarChange::Set(value.clone()),
            SetVarOperation::Increment(n) => SetVarChange::Increment(*n),
            SetVarOperation::Decrement(n) => SetVarChange::Decrement(*n),
            SetVarOperation::Delete => SetVarChange::Delete,
        };

        if let Some(rule_id) = rule_id.filter(|_| self.record_setvar_effects) {
            self.setvar_effects.push(SetVarEffect {
                rule_id: rule_id.to_string(),
                collection: op.collection.to_ascii_lowercase(),
                key: name.to_string(),
                op: change.clone(),
            });
        }

        // Collection names are lower case from the parser.
        if op.collection != "tx" {
            if let Some(collection) = super::persistent::Persistent::named(&op.collection) {
                self.apply_persistent_setvar(collection, &name, change);
            }
            return;
        }
        // A name without a macro was looked up when the ruleset loaded.
        if let Some(key) = plan.and_then(|plan| plan.name.as_ref()) {
            let position = key.position(self.state);
            match change {
                SetVarChange::Set(value) => self.tx.set_at(&key.lowered, position, value),
                SetVarChange::Increment(n) => self.tx.add_at(&key.lowered, position, n, false),
                SetVarChange::Decrement(n) => self.tx.add_at(&key.lowered, position, n, true),
                SetVarChange::Delete => self.tx.delete(&key.lowered),
            }
            return;
        }
        // The rule's own text is copied only where TX has to own it.
        match change {
            // A name a macro made is TX's to keep, not to copy.
            SetVarChange::Set(value) => match name {
                Cow::Owned(name) => self.tx.set(name, value),
                Cow::Borrowed(name) => self.tx.set_str(name, value),
            },
            SetVarChange::Increment(n) => self.tx.increment(&name, n),
            SetVarChange::Decrement(n) => self.tx.decrement(&name, n),
            SetVarChange::Delete => self.tx.delete(&name),
        }
    }
}

/// How a `setvar` right-hand side changes its variable.
enum SetVarKind {
    /// `setvar:tx.x=value`
    Set,
    /// `setvar:tx.x=+n`
    Add,
    /// `setvar:tx.x=-n`
    Subtract,
}

/// Split a `setvar` right-hand side, as written in the rule, into the
/// operation and the text of its operand.
///
/// libmodsecurity fixes the operation when it parses the rule: `=+` and `=-`
/// are tokens of their own (`seclang-scanner.ll:489-490`, `726-728`, mapped
/// to `sumAndSetOperation` and `substractAndSetOperation` at
/// `seclang-parser.yy:3145-3152`), and only the operand after them is a
/// run-time string. So `setvar:tx.x=%{tx.0}` is an assignment even when
/// `TX:0` expands to `-7`; reading the sign after expansion would turn it into
/// a decrement.
fn split_setvar_rhs(raw: &str) -> (SetVarKind, &str) {
    if let Some(rest) = raw.strip_prefix('+') {
        (SetVarKind::Add, rest)
    } else if let Some(rest) = raw.strip_prefix('-') {
        (SetVarKind::Subtract, rest)
    } else {
        (SetVarKind::Set, raw)
    }
}

/// The integer at the start of an expanded operand, or 0 when there is none.
///
/// libmodsecurity reads the operand with `stoi` and takes 0 if that throws
/// (`set_var.cc:93-100`), so `5abc` is 5, `abc` and the empty string are 0,
/// and a sign belongs to the number: `=+%{tx.0}` with `TX:0` = `-7` adds -7.
/// (Not identical to `stoi`: that is 32-bit, this is 64-bit, and `trim_start`
/// skips Unicode whitespace where `stoi` skips the C locale's `isspace`.)
pub(crate) fn leading_int(s: &str) -> i64 {
    let s = s.trim_start();
    let digits = s
        .strip_prefix(['+', '-'])
        .unwrap_or(s)
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    let sign = s.len() - s.strip_prefix(['+', '-']).unwrap_or(s).len();
    // Past 64 bits the number saturates, as in the comparisons: a score
    // raised by it stays high instead of not rising at all.
    s[..sign + digits].parse().unwrap_or_else(|_| match digits {
        0 => 0,
        _ if s.starts_with('-') => i64::MIN,
        _ => i64::MAX,
    })
}
