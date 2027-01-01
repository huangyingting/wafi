//! Evaluating a semantic rule whose classes `ctl:` treats apart
//! (engine::finding_classes), out of the way of every other rule's: nothing of
//! it is kept for other values or requests.

use crate::operators::OperatorResult;
use crate::variables::{ResolvedName, RuleContext, VariableResolver};
use wafi_semantic::LanguageSet;

use super::{CompiledRule, MatchedVariable, Portion, RuleMatch, Text, Transaction};
use crate::engine::finding_classes::finding_language;

/// What `ctl:` does with classes for a semantic rule.
#[derive(Clone, Copy)]
pub(super) struct Classes {
    /// Some are excluded from targets.
    pub(super) removes: bool,
    /// Those whose findings are only logged or challenged.
    pub(super) weakened: LanguageSet,
}

impl Transaction {
    /// The matches of `rule` (`owner` its chain's starter, or itself): each
    /// value without the classes excluded from it and, before those only
    /// logged or challenged, for a finding that refuses.
    #[cold]
    #[inline(never)]
    pub(super) fn evaluate_classed(
        &self,
        rule: &CompiledRule,
        owner: &CompiledRule,
        classes: Classes,
        matches: &mut Vec<RuleMatch>,
        fresh: &mut wafi_common::arena::TextArena,
    ) {
        let context = RuleContext {
            vars: &self.vars,
            rule: Some(rule.vars_metadata()),
            web_app: self.ruleset.web_app_id(),
            document_tree: false,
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
        let negated = rule.operator_negated;
        let mut record = |name: &ResolvedName<'_>, value: &str, result: OperatorResult| {
            if result.matched == negated {
                return;
            }
            let (value, portion) = match result.matched_value {
                Some(portion) if portion == value => (Text::Own(portion), Portion::Value),
                Some(portion) => (Text::copy(fresh, value), Portion::Part(Text::Own(portion))),
                None => (Text::copy(fresh, value), Portion::None),
            };
            matches.push(RuleMatch {
                captures: result.captures,
                matched_variable: Some(MatchedVariable {
                    name: name.text(fresh),
                    value,
                    portion,
                }),
            });
        };
        for spec in &rule.variables {
            resolver.visit(spec, |name, value| {
                // Rendered only where a `ctl:` exclusion may concern it.
                let mut excluded = LanguageSet::EMPTY;
                if self.controls.removes_targets() {
                    let rendered = name.rendered();
                    if self.removes_value(owner, spec, &rendered) {
                        return;
                    }
                    if classes.removes {
                        excluded = self.controls.excluded_languages(spec, &rendered);
                    }
                }
                let value = rule.transformations.apply(&value);
                let weakened = classes.weakened;
                let mut result =
                    rule.operator
                        .execute_excluding(&value, negated, excluded.union(weakened));
                if !weakened.is_empty() && finding_language(&result.captures).is_none() {
                    let other = rule.operator.execute_excluding(&value, negated, excluded);
                    if finding_language(&other.captures).is_some() || !result.matched {
                        // An inspection cut short counts besides it.
                        record(&name, &value, result);
                        result = other;
                    }
                }
                record(&name, &value, result);
            });
        }
    }
}
