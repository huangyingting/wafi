//! The rules of a loaded set that can never match. The load warns about each
//! cause and goes on, so that one rule does not stop a whole set; this lists
//! them for a check of the configuration to report.

use std::collections::{BTreeSet, HashSet};

use crate::operators::compile_operator;
use crate::parser::{OperatorName, Selection, VariableName, VariableSpec, XmlTarget};

use super::{CompiledRule, CompiledRuleset};
use crate::engine::phase::Phase;

/// A rule that can never match, or a directive whose rules were not loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadRule {
    /// The rule's id, or its chain starter's.
    pub id: Option<String>,
    /// The file it is written in, empty for a string.
    pub file: String,
    /// The line it is written on, 0 where unknown.
    pub line: usize,
    /// Why it cannot match.
    pub reason: String,
}

impl std::fmt::Display for DeadRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.id.is_none() && self.line == 0 {
            return f.write_str(&self.reason);
        }
        let id = self.id.as_deref().unwrap_or("(no id)");
        // Rules the application builds are parsed from a string.
        let file = if self.file.is_empty() {
            "generated rules"
        } else {
            &self.file
        };
        write!(
            f,
            "rule {id} ({file}:{}) can never match: {}",
            self.line, self.reason
        )
    }
}

impl CompiledRuleset {
    /// The rules that can never match: by the operator (a regular expression
    /// that does not compile, an operator or macro the engine does not have)
    /// or by the targets (none it can read), and the directives whose rules
    /// it does not load. A chain is reported once, for its first such link.
    /// Builds every regular expression, which evaluation does at first use.
    pub fn dead_rules(&self) -> Vec<DeadRule> {
        let mut dead: Vec<DeadRule> = self
            .unloaded
            .iter()
            .map(|directive| DeadRule {
                id: None,
                file: String::new(),
                line: 0,
                reason: format!("{directive} is not implemented: its rules are not loaded"),
            })
            .collect();
        // Rules of several presets may be copies of one: report a place once.
        let mut seen = BTreeSet::new();
        for phase in Phase::ALL {
            let rules = self.rules.for_phase(phase);
            let links: HashSet<usize> = rules.iter().filter_map(|rule| rule.chain_next).collect();
            for (start, starter) in rules.iter().enumerate() {
                if links.contains(&start) {
                    continue;
                }
                let mut next = Some(start);
                while let Some(rule) = next.and_then(|index| rules.get(index)) {
                    if let Some(reason) = reason(rule) {
                        let (file, line) = rule
                            .source
                            .as_ref()
                            .map_or((String::new(), 0), |(f, l)| (f.to_string(), *l));
                        if seen.insert((file.clone(), line, reason.clone())) {
                            dead.push(DeadRule {
                                id: starter.id.clone(),
                                file,
                                line,
                                reason,
                            });
                        }
                        break;
                    }
                    next = rule.chain_next;
                }
            }
        }
        dead
    }
}

fn reason(rule: &CompiledRule) -> Option<String> {
    // A count of an unreadable target is 0, which a rule can match.
    if !rule.variables.is_empty()
        && rule
            .variables
            .iter()
            .all(|v| !v.count_mode && reads_nothing(v))
    {
        return Some("it targets no variable this engine can read".to_string());
    }
    // Its argument is compiled anew for every value.
    if rule.operand_has_macro && !rule.operand_unresolvable {
        return None;
    }
    let spec = &rule.operator_spec;
    let never = rule.operator.name() == "noMatch"
        && !matches!(spec.name, OperatorName::NoMatch | OperatorName::GeoLookup);
    if !never {
        return rule
            .operator
            .compile_error()
            .map(|error| format!("its regular expression does not compile: {error}"));
    }
    if rule.operator_negated {
        return None;
    }
    if rule.operand_unresolvable {
        return Some(format!(
            "its argument {} names a macro this engine cannot resolve",
            spec.argument
        ));
    }
    Some(match spec.name {
        OperatorName::ValidateHash
        | OperatorName::ValidateSchema
        | OperatorName::Rsub
        | OperatorName::GsbLookup => {
            let mut name = format!("{:?}", spec.name);
            name[..1].make_ascii_lowercase();
            format!("@{name} is not implemented")
        }
        _ => match compile_operator(spec) {
            Err(error) => format!("its operator does not compile: {error}"),
            Ok(_) => return None,
        },
    })
}

/// Whether a target resolves to nothing whatever the request.
fn reads_nothing(variable: &VariableSpec) -> bool {
    if !variable.name.is_implemented() {
        return true;
    }
    match &variable.selection {
        Some(Selection::Regex(pattern)) if pattern.error().is_some() => true,
        selection if matches!(variable.name, VariableName::Xml | VariableName::RequestXml) => {
            XmlTarget::from_selection(selection.as_ref()).is_none()
                && !matches!(selection, Some(Selection::Key(key))
                    if crate::variables::xpath::XPath::parse(key).is_some())
        }
        _ => false,
    }
}
