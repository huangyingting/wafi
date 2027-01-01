//! The attack class of a semantic finding, as the CRS names classes by tag.
//!
//! A rule tagged [`FINDING_TAG`] (semantic.conf's inspection rules) has the
//! class of what it found. A `ctl:ruleRemoveTargetByTag` of a class leaves
//! that class's languages out of the inspection of the target, and a
//! `ctl:wafiRuleActionByTag` of one decides what such a finding does.

use wafi_semantic::{Language, LanguageSet};

use super::control::{target_matches_resolved, RuleAction, TransactionControls};
use crate::parser::VariableSpec;

/// The tag that gives a rule the class of its finding (`TX.1`, the language).
pub(super) const FINDING_TAG: &str = "attack-%{TX.1}";

/// The tags of the class of a finding in `language`: the language's own and
/// the CRS's tag of the same attack.
pub(super) fn class_tags(language: Language) -> &'static [&'static str] {
    match language {
        Language::Sql => &["attack-sql", "attack-sqli"],
        Language::Lookup => &["attack-lookup"],
        Language::Path => &["attack-path", "attack-lfi"],
        Language::Xss => &["attack-xss"],
        Language::Shell => &["attack-shell", "attack-rce"],
        Language::Template => &["attack-template", "attack-ssti"],
        Language::NoSql => &["attack-nosql"],
        Language::Ssrf => &["attack-ssrf"],
        Language::Xml => &["attack-xml"],
        Language::Deser => &["attack-deser"],
        Language::Ldap => &["attack-ldap"],
        Language::XPath => &["attack-xpath"],
        Language::Code => &["attack-code", "attack-injection-php"],
    }
}

/// What a `@detectSemantic` rule found in one value: what a refusal was for,
/// without the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticFinding {
    /// The rule's id (a chain's starter's).
    pub rule_id: Option<String>,
    /// The variable, as `ARGS:html`.
    pub variable: String,
    /// The construct found, as `xss.script_tag`, or the budget exceeded.
    pub construct: String,
    /// The language.
    pub language: &'static str,
    /// The tag of its attack class, which an exclusion or rule action names.
    pub class: &'static str,
    /// The decoding steps to where it was found (empty: as sent).
    pub decode: String,
}

/// The language of a match with these captures (language, tier, ...), if it
/// is a finding the verdict rules act on: not an inspection cut short, nor a
/// tier that is only logged.
pub(super) fn finding_language(captures: &[String]) -> Option<Language> {
    let [language, tier, ..] = captures else {
        return None;
    };
    matches!(tier.as_str(), "high" | "medium").then_some(())?;
    Language::parse(language)
}

/// How many findings a transaction keeps.
const FINDINGS: usize = 8;

/// Keep the finding of a match: its variable, the construct it matched and
/// the captures the operator gave (language, tier, decode path). Findings of
/// a tier that refuses nothing are left out.
#[cold]
#[inline(never)]
pub(super) fn record_finding(
    findings: &mut Vec<SemanticFinding>,
    rule_id: Option<&str>,
    variable: &str,
    construct: &str,
    captures: &[String],
) {
    let (Some(language), Some(decode)) = (finding_language(captures), captures.get(2)) else {
        return;
    };
    if findings.len() == FINDINGS {
        return;
    }
    let class = class_tags(language);
    let finding = SemanticFinding {
        rule_id: rule_id.map(str::to_string),
        variable: variable.to_string(),
        construct: construct.to_string(),
        language: language.as_str(),
        class: class[class.len() - 1],
        decode: decode.clone(),
    };
    if !findings.contains(&finding) {
        findings.push(finding);
    }
}

/// Whether a semantic finding can be of the class `tag` names.
pub fn is_finding_class(tag: &str) -> bool {
    !languages_of(tag).is_empty()
}

/// The languages of the class `tag` names.
fn languages_of(tag: &str) -> LanguageSet {
    Language::ALL
        .into_iter()
        .filter(|&language| class_tags(language).contains(&tag))
        .fold(LanguageSet::EMPTY, LanguageSet::with)
}

impl TransactionControls {
    /// Whether any tag exclusion names an attack class.
    pub(super) fn removes_classes(&self) -> bool {
        self.tag_target_removals()
            .iter()
            .any(|(tag, _, _)| tag.starts_with("attack-"))
    }

    /// The languages whose class a tag exclusion takes the value `name` of
    /// the target `variable` from.
    pub(super) fn excluded_languages(&self, variable: &VariableSpec, name: &str) -> LanguageSet {
        self.tag_target_removals()
            .iter()
            .filter(|(_, _, target)| target_matches_resolved(variable, target, name))
            .fold(LanguageSet::EMPTY, |set, (tag, _, _)| {
                set.union(languages_of(tag))
            })
    }

    /// What the rule action of rule `id` does with a finding in `language`.
    pub(super) fn finding_action(&self, id: Option<u64>, language: Language) -> Option<RuleAction> {
        self.rule_action(id, true, || class_tags(language).iter().copied())
    }

    /// The languages whose findings rule `id` only logs or challenges.
    pub(super) fn weakened_languages(&self, id: Option<u64>) -> LanguageSet {
        Language::ALL
            .into_iter()
            .filter(|&language| {
                matches!(
                    self.finding_action(id, language),
                    Some(RuleAction::Log | RuleAction::Challenge)
                )
            })
            .fold(LanguageSet::EMPTY, LanguageSet::with)
    }
}

/// What the findings of one rule (a chain's links included) do, for the
/// action of the rule as a whole.
#[derive(Default)]
pub(super) struct FindingActions {
    seen: bool,
    refusing: bool,
    strictest: Option<RuleAction>,
}

impl FindingActions {
    pub(super) fn add(&mut self, action: Option<RuleAction>) {
        self.seen = true;
        self.refusing |= action.is_none();
        self.strictest = self.strictest.max(action);
    }

    /// The rule's action, if it had findings: `block` over all; none while a
    /// finding is left to refuse the request as the rules say; else the
    /// strictest of the findings' own.
    pub(super) fn action(&self) -> Option<Option<RuleAction>> {
        self.seen.then_some(match self.strictest {
            Some(RuleAction::Block) => Some(RuleAction::Block),
            _ if self.refusing => None,
            strictest => strictest,
        })
    }
}
