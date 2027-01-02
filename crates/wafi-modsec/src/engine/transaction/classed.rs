//! A semantic rule whose classes `ctl:` treats apart
//! (engine::finding_classes). It is evaluated as any rule, with every language;
//! only a value it matches is looked at again without the classes, so that a
//! clean value is analysed once and its verdict kept as usual. A negated rule
//! matches what it does not find, and asks every value without them.

use crate::operators::{Operator, OperatorResult};
use crate::parser::VariableSpec;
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
    /// The matches of a negated `rule` (`owner` its chain's starter, or
    /// itself): it matches what it does not find, so leaving languages out
    /// adds matches, and every value is asked without them.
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
                let (first, last) = without_classes(classes.weakened, excluded, &mut |languages| {
                    rule.operator.execute_excluding(&value, negated, languages)
                });
                if let Some(first) = first {
                    record(&name, &value, first);
                }
                record(&name, &value, last);
            });
        }
    }

    /// The results to record of a `value` of the target `spec` that a rule,
    /// with every language enabled, matched (`full`), once `ctl:` has its say:
    /// the classes excluded from the value left out and, before those only
    /// logged or challenged, a finding that refuses (a result that matched
    /// nothing is not recorded). Only matched values come here: with fewer
    /// languages, no clean value has a finding.
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn match_classed(
        &self,
        operator: &dyn Operator,
        classes: Classes,
        spec: &VariableSpec,
        name: &str,
        value: &str,
        full: OperatorResult,
    ) -> (Option<OperatorResult>, OperatorResult) {
        let excluded = if classes.removes && self.controls.removes_targets() {
            self.controls.excluded_languages(spec, name)
        } else {
            LanguageSet::EMPTY
        };
        without_classes(classes.weakened, excluded, &mut |languages| {
            if languages.is_empty() {
                full.clone()
            } else {
                operator.execute_excluding(value, false, languages)
            }
        })
    }
}

/// The results to record of a value: `run` without the languages `excluded`
/// from it, and before it without the `weakened` ones, whose findings only log
/// or challenge, for a finding that refuses.
fn without_classes(
    weakened: LanguageSet,
    excluded: LanguageSet,
    run: &mut dyn FnMut(LanguageSet) -> OperatorResult,
) -> (Option<OperatorResult>, OperatorResult) {
    let mut result = run(excluded.union(weakened));
    let mut first = None;
    if !weakened.is_empty() && finding_language(&result.captures).is_none() {
        let other = run(excluded);
        if finding_language(&other.captures).is_some() || !result.matched {
            // An inspection cut short counts besides it.
            first = Some(std::mem::replace(&mut result, other));
        }
    }
    (first, result)
}

#[cfg(test)]
mod tests {
    use crate::engine::ModSecurity;
    use crate::operators::counting::ANALYSES;

    /// With a class excluded from a target and another only logged, a clean
    /// value is analysed once and its verdict kept; a value with a finding is
    /// looked at again without the classes.
    #[test]
    fn classes_are_looked_at_only_for_values_with_a_finding() {
        let rules = r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=attack-xss;ARGS:html,ctl:wafiRuleActionByTag=log;attack-sqli"
SecRule ARGS "@detectSemantic medium" "id:100,phase:2,pass,log,capture,tag:'attack-%{TX.1}'"
"#;
        let engine = ModSecurity::from_string(rules).unwrap();
        let run = |query: &str| {
            let mut tx = engine.new_transaction();
            tx.process_uri(&format!("/?{query}"), "GET", "HTTP/1.1")
                .unwrap();
            tx.process_request_headers().unwrap();
            tx.process_request_body().unwrap();
            let matched = tx.matched_rules().iter().any(|id| id == "100");
            (ANALYSES.replace(0), matched)
        };
        ANALYSES.set(0);
        assert_eq!(run("html=hello+there&q=plain+words"), (2, false));
        assert_eq!(run("html=hello+there&q=plain+words"), (0, false));
        // The excluded class: found with every language, not without it (nor
        // without the logged one).
        let xss = "html=%3Cscript%3Ealert(1)%3C%2Fscript%3E";
        assert_eq!(run(xss), (3, false));
        // The logged class, on another value: found, and recorded.
        let (analyses, matched) = run("q=1%27+UNION+SELECT+password+FROM+users--");
        assert_eq!((analyses, matched), (2, true));
    }
}
