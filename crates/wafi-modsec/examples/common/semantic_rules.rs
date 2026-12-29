//! What the shipped semantic rule file (`scripts/bench/eval/semantic-rules.conf`)
//! runs, for the evaluators that model it (`semantic_eval`, `crs_vs_semantic`).

use std::sync::OnceLock;
use wafi_semantic::{Language, LanguageSet};

/// The languages rule 210003 of the shipped rule file runs on
/// `REQUEST_BODY` (its `langs=`, expanded as the operator expands it), so
/// the evaluator's raw-body check of a structured body is the rule's.
pub fn raw_body_doc_langs() -> LanguageSet {
    static LANGS: OnceLock<LanguageSet> = OnceLock::new();
    *LANGS.get_or_init(parse_raw_body_doc_langs)
}

fn parse_raw_body_doc_langs() -> LanguageSet {
    const RULES: &str = include_str!("../../../../scripts/bench/eval/semantic-rules.conf");
    let rule = RULES
        .split("SecRule ")
        .find(|r| r.starts_with("REQUEST_BODY "))
        .expect("semantic-rules.conf has no REQUEST_BODY rule");
    let list = rule
        .split(|c: char| c.is_whitespace() || c == '"')
        .find_map(|t| t.strip_prefix("langs="))
        .expect("the REQUEST_BODY rule of semantic-rules.conf has no langs=");
    let mut langs = LanguageSet::EMPTY;
    let mut excluded = LanguageSet::EMPTY;
    for item in list.split(',').filter(|i| !i.is_empty()) {
        if let Some(neg) = item.strip_prefix('!') {
            excluded = excluded.with(Language::parse(neg).expect("unknown language"));
        } else {
            langs = langs.union(Language::parse_compat(item).expect("unknown language").0);
        }
    }
    for lang in excluded.iter() {
        langs = langs.without(lang);
    }
    langs
}
