//! `ctl:wafiRuleAction…` (WaFi): a matched rule's action replaced with `log`
//! (no score, no refusal), `challenge` (the same, reported) or `block`.

use wafi_modsec::engine::{RuleAction, Transaction};
use wafi_modsec::ModSecurity;

const RULES: &str = r#"
SecRuleEngine On
SecAction "id:900000,phase:1,pass,nolog,setvar:tx.threshold=5,setvar:tx.anomaly_score=0"
SecRule ARGS "@contains attack" "id:942100,phase:2,pass,log,severity:'CRITICAL',tag:'attack-sqli',setvar:'tx.anomaly_score=+5'"
SecRule ARGS "@contains other" "id:941100,phase:2,pass,log,severity:'WARNING',tag:'attack-xss',setvar:'tx.anomaly_score=+3'"
SecRule ARGS "@contains chained" "id:930100,phase:2,pass,log,severity:'CRITICAL',tag:'attack-lfi',chain,setvar:'tx.seen=1'"
    SecRule ARGS "@contains chain" "setvar:'tx.anomaly_score=+5'"
SecRule ARGS "@contains plain" "id:900100,phase:2,pass,log,tag:'attack-sqli',setvar:'tx.anomaly_score=+5'"
SecRule TX:anomaly_score "@ge %{tx.threshold}" "id:949110,phase:2,deny,status:403,log"
"#;

/// The transaction of a request with `q` under the preset rule's `ctls`.
fn run(ctls: &str, q: &str) -> Transaction {
    let preset = if ctls.is_empty() {
        String::new()
    } else {
        format!("SecAction \"id:9000100,phase:1,pass,nolog,{ctls}\"\n")
    };
    let text = RULES.replacen(
        "SecRuleEngine On\n",
        &format!("SecRuleEngine On\n{preset}"),
        1,
    );
    let engine = ModSecurity::from_string(&text).unwrap();
    // Twice: the second transaction takes the prepared state.
    let mut out = None;
    for _ in 0..2 {
        let mut tx = engine.new_transaction();
        tx.process_uri(&format!("/?q={q}"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        out = Some(tx);
    }
    out.unwrap()
}

fn actions(tx: &Transaction) -> Vec<(String, RuleAction)> {
    tx.rule_actions_since(0)
        .map(|(id, a)| (id.to_string(), a))
        .collect()
}

#[test]
fn log_adds_no_score_and_others_still_count() {
    assert!(run("", "attack").intervention().is_some());
    let tx = run("ctl:wafiRuleActionById=log;942100", "attack");
    assert!(tx.intervention().is_none());
    assert_eq!(actions(&tx), [("942100".to_string(), RuleAction::Log)]);
    assert!(tx.matched_rules().iter().any(|id| id == "942100"));
    // The rules not named still add theirs: 3 + 5 from the chain.
    let tx = run(
        "ctl:wafiRuleActionById=log;942100",
        "attack+other+chained+chain",
    );
    assert!(tx.intervention().is_some());
}

#[test]
fn challenge_by_tag_and_chain() {
    let tx = run(
        "ctl:wafiRuleActionByTag=challenge;attack-lfi",
        "chained+chain",
    );
    assert!(tx.intervention().is_none());
    assert!(tx.has_rule_action(RuleAction::Challenge));
    assert_eq!(
        actions(&tx),
        [("930100".to_string(), RuleAction::Challenge)]
    );
    // A tag reaches detection rules (those with a severity) only; an id any.
    let tx = run("ctl:wafiRuleActionByTag=log;attack-sqli", "plain");
    assert!(tx.intervention().is_some());
    assert!(actions(&tx).is_empty());
    let tx = run("ctl:wafiRuleActionById=log;900100", "plain");
    assert!(tx.intervention().is_none());
}

#[test]
fn block_refuses_below_the_threshold() {
    assert!(run("", "other").intervention().is_none());
    let tx = run("ctl:wafiRuleActionById=block;941100", "other");
    let i = tx.intervention().expect("refused");
    assert_eq!(
        (i.status, i.rule_ids.as_slice()),
        (403, &["941100".to_string()][..])
    );
}

#[test]
fn an_id_wins_over_a_tag_and_the_strictest_over_the_rest() {
    let tx = run(
        "ctl:wafiRuleActionByTag=block;attack-sqli,ctl:wafiRuleActionById=log;942100",
        "attack",
    );
    assert!(tx.intervention().is_none());
    let tx = run(
        "ctl:wafiRuleActionById=log;942100,ctl:wafiRuleActionById=block;942000-942999",
        "attack",
    );
    assert!(tx.intervention().is_some());
}

#[test]
fn kept_and_record_only_rules() {
    let keep = "ctl:wafiRuleActionById=log;942100,ctl:wafiRuleActionKeep=942000-942999";
    assert!(run(keep, "attack").intervention().is_some());
    let record = "ctl:wafiRuleActionById=block;941100,ctl:wafiRuleActionRecordOnly=941000-941999";
    assert!(run(record, "other").intervention().is_none());
    let record = "ctl:wafiRuleActionById=challenge;942100,ctl:wafiRuleActionRecordOnly=942100";
    let tx = run(record, "attack");
    assert!(actions(&tx).is_empty() && tx.intervention().is_some());
}
