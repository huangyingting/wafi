//! What a transaction keeps of the matches it saw: the matched rules, the
//! variable and value each one matched on, `MATCHED_VAR` and its relatives
//! for the rule's own actions and later links, captures, and rule messages.

use wafi_modsec::engine::transaction::{MatchedData, Transaction};
use wafi_modsec::ModSecurity;

fn transaction(rules: &str, uri: &str) -> Transaction {
    let engine = ModSecurity::from_string(rules).expect("rules load");
    let mut tx = engine.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "shop.example").unwrap();
    tx
}

fn run(rules: &str, uri: &str) -> Transaction {
    let mut tx = transaction(rules, uri);
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx
}

fn entry(rule_id: &str, variable: &str, value: &str, portion: Option<&str>) -> MatchedData {
    MatchedData {
        rule_id: Some(rule_id.to_string()),
        variable: variable.to_string(),
        value: value.to_string(),
        matched_portion: portion.map(str::to_string),
    }
}

fn tx_value(tx: &Transaction, key: &str) -> Option<String> {
    use wafi_modsec::variables::Collection;
    tx.tx()
        .get(key)
        .and_then(|v| v.first().map(|s| s.to_string()))
}

#[test]
fn each_matching_rule_leaves_its_first_match_in_order() {
    let tx = run(
        r#"
        SecRuleEngine On
        SecRule ARGS "@contains a" "id:1,phase:1,pass,nolog"
        SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog"
        SecRule ARGS:c "@rx ^(x)(y)$" "id:3,phase:2,pass,nolog"
        SecRule ARGS:b "@streq nothing" "id:4,phase:2,pass,nolog"
        SecRule &ARGS "@eq 3" "id:5,phase:2,pass,nolog"
        "#,
        "/?a=banana&b=avocado&c=xy",
    );
    assert_eq!(tx.matched_rules(), ["1", "2", "3", "5"]);
    assert_eq!(
        tx.matched_data(),
        [
            entry("1", "ARGS:a", "banana", Some("a")),
            entry("2", "REQUEST_METHOD", "GET", Some("GET")),
            entry("3", "ARGS:c", "xy", Some("xy")),
            entry("5", "ARGS", "3", Some("3")),
        ]
    );
}

#[test]
fn a_completed_chain_reports_every_link_and_a_failed_one_nothing() {
    let tx = run(
        r#"
        SecRuleEngine On
        SecRule ARGS:a "@streq one" "id:1,phase:2,pass,nolog"
        SecRule ARGS:a "@streq one" "id:2,phase:2,pass,nolog,chain"
            SecRule ARGS:b "@streq two" "chain"
            SecRule ARGS:c "@streq nope"
        SecRule ARGS:b "@streq two" "id:3,phase:2,pass,nolog,chain"
            SecRule ARGS:c "@streq three" "chain"
            SecRule ARGS:a "@contains n"
        SecRule ARGS:c "@streq three" "id:4,phase:2,pass,nolog"
        "#,
        "/?a=one&b=two&c=three",
    );
    assert_eq!(tx.matched_rules(), ["1", "3", "4"]);
    assert_eq!(
        tx.matched_data(),
        [
            entry("1", "ARGS:a", "one", Some("one")),
            entry("3", "ARGS:b", "two", Some("two")),
            entry("3", "ARGS:c", "three", Some("three")),
            entry("3", "ARGS:a", "one", Some("n")),
            entry("4", "ARGS:c", "three", Some("three")),
        ]
    );
}

#[test]
fn matched_vars_hold_every_value_of_the_rule_and_its_links_so_far() {
    let tx = run(
        r#"
        SecRuleEngine On
        SecRule ARGS "@contains a" "id:1,phase:2,pass,nolog,chain"
            SecRule &MATCHED_VARS "@eq 2" ""
        SecRule ARGS "@contains a" "id:3,phase:2,pass,nolog,chain"
            SecRule MATCHED_VARS_NAMES "@streq ARGS:b" "setvar:tx.name=%{MATCHED_VAR}"
        SecRule ARGS "@contains a" "id:5,phase:2,pass,nolog,chain"
            SecRule MATCHED_VAR "@streq avocado" "setvar:tx.last=%{MATCHED_VAR_NAME}"
        SecRule ARGS:c "@streq xy" "id:7,phase:2,pass,nolog,chain"
            SecRule ARGS:a "@streq banana" "chain"
            SecRule MATCHED_VARS "@rx ^(?:xy|banana)$" ""
        "#,
        "/?a=banana&b=avocado&c=xy",
    );
    assert_eq!(tx.matched_rules(), ["1", "3", "5", "7"]);
    assert_eq!(tx_value(&tx, "name").as_deref(), Some("ARGS:b"));
    assert_eq!(tx_value(&tx, "last").as_deref(), Some("MATCHED_VAR"));
    // The record keeps the first value of each rule and link.
    assert_eq!(
        tx.matched_data(),
        [
            entry("1", "ARGS:a", "banana", Some("a")),
            entry("1", "MATCHED_VARS", "2", Some("2")),
            entry("3", "ARGS:a", "banana", Some("a")),
            entry("3", "MATCHED_VARS_NAMES:ARGS:b", "ARGS:b", Some("ARGS:b")),
            entry("5", "ARGS:a", "banana", Some("a")),
            entry("5", "MATCHED_VAR", "avocado", Some("avocado")),
            entry("7", "ARGS:c", "xy", Some("xy")),
            entry("7", "ARGS:a", "banana", Some("banana")),
            entry("7", "MATCHED_VARS:ARGS:c", "xy", Some("xy")),
        ]
    );
}

/// ModSecurity v3 clears `MATCHED_VAR` and its relatives after each rule
/// (`RulesSet::cleanMatchedVars`), whether it matched or not.
#[test]
fn the_matched_variables_end_with_each_rule() {
    let tx = run(
        r#"
        SecRuleEngine On
        SecRule ARGS:a "@streq one" "id:1,phase:2,pass,nolog"
        SecRule &MATCHED_VARS "@eq 0" "id:2,phase:2,pass,nolog"
        SecRule MATCHED_VAR "@rx ." "id:3,phase:2,pass,nolog"
        SecRule ARGS:b "@streq two" "id:4,phase:2,pass,nolog,chain"
            SecRule ARGS:a "@streq nope"
        SecRule MATCHED_VAR "@streq two" "id:5,phase:2,pass,nolog"
        SecAction "id:6,phase:2,pass,nolog"
        "#,
        "/?a=one&b=two",
    );
    assert_eq!(tx.matched_rules(), ["1", "2", "6"]);
    assert_eq!(
        tx.matched_data(),
        [
            entry("1", "ARGS:a", "one", Some("one")),
            entry("2", "MATCHED_VARS", "0", Some("0")),
        ]
    );
}

#[test]
fn the_records_can_be_read_between_phases_and_again() {
    let mut tx = transaction(
        r#"
        SecRuleEngine On
        SecRule ARGS "@contains a" "id:1,phase:1,pass,nolog"
        SecRule ARGS:b "@streq avocado" "id:2,phase:2,pass,nolog"
        SecRule &MATCHED_VARS "@eq 0" "id:3,phase:2,pass,nolog"
        SecRule ARGS:a "@streq banana" "id:4,phase:5,pass,nolog"
        "#,
        "/?a=banana&b=avocado",
    );
    tx.process_request_headers().unwrap();
    let first = [entry("1", "ARGS:a", "banana", Some("a"))];
    assert_eq!(tx.matched_rules(), ["1"]);
    assert_eq!(tx.matched_data(), first);
    assert_eq!(tx.matched_data(), first);

    // What phase 1 matched is not MATCHED_VARS in phase 2.
    tx.process_request_body().unwrap();
    let second = [
        entry("1", "ARGS:a", "banana", Some("a")),
        entry("2", "ARGS:b", "avocado", Some("avocado")),
        entry("3", "MATCHED_VARS", "0", Some("0")),
    ];
    assert_eq!(tx.matched_rules(), ["1", "2", "3"]);
    assert_eq!(tx.matched_data(), second);

    tx.process_logging().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2", "3", "4"]);
    assert_eq!(tx.matched_data()[..3], second);
    assert_eq!(
        tx.matched_data()[3],
        entry("4", "ARGS:a", "banana", Some("banana"))
    );
    assert_eq!(tx.matched_data().len(), 4);
}

#[test]
fn a_phase_that_ends_early_keeps_the_record_of_the_rule_that_ended_it() {
    let tx = run(
        r#"
        SecRuleEngine On
        SecRule ARGS:a "@streq one" "id:1,phase:2,pass,nolog"
        SecRule ARGS "@contains t" "id:2,phase:2,deny,status:403,msg:'saw %{MATCHED_VAR}',logdata:'%{MATCHED_VAR_NAME}'"
        SecRule ARGS:a "@streq one" "id:3,phase:2,pass,nolog"
        "#,
        "/?a=one&b=two&c=three",
    );
    assert_eq!(tx.matched_rules(), ["1", "2"]);
    assert_eq!(
        tx.matched_data(),
        [
            entry("1", "ARGS:a", "one", Some("one")),
            entry("2", "ARGS:b", "two", Some("t")),
        ]
    );
    // The message is written once every value was seen, so it names the last.
    let message = &tx.messages()[0];
    assert_eq!(message.rule_id.as_deref(), Some("2"));
    assert_eq!(message.msg.as_deref(), Some("saw three"));
    assert_eq!(message.data.as_deref(), Some("ARGS:c"));
    let metadata = &tx.intervention().expect("denied").metadata[0];
    assert_eq!(metadata.msg.as_deref(), Some("saw three"));
    assert_eq!(metadata.logdata.as_deref(), Some("ARGS:c"));
}

#[test]
fn an_allow_keeps_the_record_of_the_rule_that_allowed() {
    let tx = run(
        r#"
        SecRuleEngine On
        SecRule ARGS:a "@streq one" "id:1,phase:1,allow,nolog"
        SecRule ARGS:a "@streq one" "id:2,phase:2,pass,nolog"
        "#,
        "/?a=one",
    );
    assert_eq!(tx.matched_rules(), ["1"]);
    assert_eq!(
        tx.matched_data(),
        [entry("1", "ARGS:a", "one", Some("one"))]
    );
}

#[test]
fn captures_are_those_of_the_last_value_and_reach_the_next_link() {
    let tx = run(
        r#"
        SecRuleEngine On
        SecRule ARGS "@rx ^(\w)(\w+)$" "id:1,phase:2,pass,capture,msg:'whole %{TX.0}',logdata:'%{TX.1}-%{TX.2}',chain"
            SecRule TX:1 "@streq a" "setvar:tx.rest=%{TX.2}"
        "#,
        "/?a=banana&b=avocado",
    );
    assert_eq!(tx.matched_rules(), ["1"]);
    assert_eq!(tx_value(&tx, "rest").as_deref(), Some("vocado"));
    assert_eq!(
        tx.matched_data(),
        [
            entry("1", "ARGS:a", "banana", Some("banana")),
            entry("1", "TX:1", "a", Some("a")),
        ]
    );
    let message = &tx.messages()[0];
    assert_eq!(message.msg.as_deref(), Some("whole avocado"));
    assert_eq!(message.data.as_deref(), Some("a-vocado"));
}

#[test]
fn a_rule_that_logs_leaves_a_message_with_its_metadata() {
    let tx = run(
        r#"
        SecRuleEngine On
        SecRule ARGS:a "@streq one" "id:1,phase:2,pass,rev:'2',ver:'v1',severity:'CRITICAL',tag:'x',tag:'y',msg:'plain',logdata:'%{MATCHED_VAR}'"
        SecRule ARGS:a "@streq one" "id:2,phase:2,pass,nolog,msg:'silent'"
        SecRule ARGS:a "@streq one" "id:3,phase:2,pass"
        "#,
        "/?a=one",
    );
    let messages = tx.messages();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].rule_id.as_deref(), Some("1"));
    assert_eq!(messages[0].rev.as_deref(), Some("2"));
    assert_eq!(messages[0].ver.as_deref(), Some("v1"));
    assert_eq!(messages[0].msg.as_deref(), Some("plain"));
    assert_eq!(messages[0].data.as_deref(), Some("one"));
    assert_eq!(messages[0].tags, ["x", "y"]);
    assert_eq!(messages[1].rule_id.as_deref(), Some("3"));
    assert_eq!(messages[1].msg, None);
}

#[test]
fn a_chain_that_denies_reports_its_links_and_the_message_of_its_starter() {
    let tx = run(
        r#"
        SecRuleEngine On
        SecRule ARGS:a "@streq one" "id:1,phase:2,pass,nolog"
        SecRule ARGS:b "@streq two" "id:2,phase:2,deny,status:403,msg:'chain saw %{MATCHED_VAR}',chain"
            SecRule ARGS "@contains e"
        "#,
        "/?a=one&b=two&c=three",
    );
    assert_eq!(tx.matched_rules(), ["1", "2"]);
    assert_eq!(
        tx.matched_data(),
        [
            entry("1", "ARGS:a", "one", Some("one")),
            entry("2", "ARGS:b", "two", Some("two")),
            entry("2", "ARGS:a", "one", Some("e")),
        ]
    );
    assert_eq!(tx.messages()[0].msg.as_deref(), Some("chain saw three"));
    let metadata = &tx.intervention().expect("denied").metadata[0];
    assert_eq!(metadata.msg.as_deref(), Some("chain saw three"));
}

#[test]
fn a_chain_removed_for_the_transaction_leaves_the_records_around_it_whole() {
    let tx = run(
        r#"
        SecRuleEngine On
        SecRule ARGS:a "@streq one" "id:1,phase:2,pass,nolog,ctl:ruleRemoveById=2"
        SecRule ARGS:b "@streq two" "id:2,phase:2,pass,nolog,chain"
            SecRule ARGS:c "@streq three"
        SecRule ARGS:b "@streq two" "id:3,phase:2,pass,nolog,chain"
            SecRule ARGS:c "@streq nope"
        SecRule ARGS:b "@streq two" "id:4,phase:2,pass,nolog"
        "#,
        "/?a=one&b=two&c=three",
    );
    assert_eq!(tx.matched_rules(), ["1", "4"]);
    assert_eq!(
        tx.matched_data(),
        [
            entry("1", "ARGS:a", "one", Some("one")),
            entry("4", "ARGS:b", "two", Some("two")),
        ]
    );
}

#[test]
fn a_long_member_name_is_reported_in_full() {
    let member = "repeated-key-".repeat(24);
    let tx = run(
        "SecRuleEngine On\nSecRule ARGS \"@streq tea\" \"id:1,phase:2,pass\"\n",
        &format!("/?{member}=tea"),
    );
    assert_eq!(tx.matched_data()[0].variable, format!("ARGS:{member}"));
}

#[test]
fn negated_regex_matches_only_misses_at_each_transformation_stage() {
    let tx = run(
        r#"
        SecRuleEngine On
        SecRule ARGS:a "!@rx ^([A-Z]+)$" "id:1,phase:2,pass,nolog"
        SecRule ARGS:a "!@rx ^([A-Z]+)$" "id:2,phase:2,pass,multiMatch,t:lowercase"
        SecRule ARGS:a "@rx [A-Z]+" "id:3,phase:2,pass"
        "#,
        "/?a=ABC",
    );
    assert_eq!(tx.matched_rules(), ["2", "3"]);
    assert_eq!(
        tx.matched_data(),
        [
            entry("2", "ARGS:a", "abc", None),
            entry("3", "ARGS:a", "ABC", Some("ABC")),
        ]
    );
}

#[test]
fn a_multi_value_match_followed_by_a_miss_leaves_no_stale_results() {
    let tx = run(
        r#"SecRuleEngine On
SecRule ARGS "@contains e" "id:1,phase:2,pass,setvar:tx.hits=+1"
SecRule ARGS "@streq absent" "id:2,phase:2,pass,setvar:tx.hits=+10"
SecRule TX:hits "@eq 2" "id:3,phase:2,pass"
"#,
        "/?a=tea&b=green",
    );
    assert_eq!(tx.matched_rules(), ["1", "3"]);
    assert_eq!(tx_value(&tx, "hits").as_deref(), Some("2"));
}

/// The records of the rules a ruleset prepared (the leading rules of phase
/// 1 that read only TX), in runs around a rule of the request: each in its
/// place, the last open one completed, whether read before the phase or
/// after it.
#[test]
fn records_of_prepared_runs_keep_their_place() {
    let rules = r#"
        SecRuleEngine On
        SecAction "id:1,phase:1,pass,nolog,setvar:'tx.a=1'"
        SecRule TX:a "@eq 1" "id:2,phase:1,pass,nolog,setvar:'tx.b=2'"
        SecRule REQUEST_METHOD "@streq GET" "id:3,phase:1,pass,nolog"
        SecRule TX:b "@eq 2" "id:4,phase:1,pass,nolog,setvar:'tx.c=3'"
        SecRule TX:a "@rx ^(1)$" "id:5,phase:1,pass,nolog,capture,setvar:'tx.d=%{tx.1}'"
        SecRule REQUEST_URI "@rx ^/(x)" "id:6,phase:1,pass,nolog"
        SecRule TX:d "@eq 1" "id:7,phase:2,pass,nolog"
    "#;
    let engine = ModSecurity::from_string(rules).expect("rules load");
    assert!(engine.prepared_rule_count_for(None) >= 4);
    let expected = [
        entry("2", "TX:a", "1", Some("1")),
        entry("3", "REQUEST_METHOD", "GET", Some("GET")),
        entry("4", "TX:b", "2", Some("2")),
        entry("5", "TX:a", "1", Some("1")),
        entry("6", "REQUEST_URI", "/x", Some("/x")),
        entry("7", "TX:d", "1", Some("1")),
    ];
    for read_first in [false, true] {
        let mut tx = engine.new_transaction();
        tx.process_uri("/x", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("Host", "shop.example").unwrap();
        if read_first {
            assert!(tx.matched_data().is_empty());
        }
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.matched_data(),
            &expected[..5],
            "read first: {read_first}"
        );
        tx.process_request_body().unwrap();
        assert_eq!(tx.matched_data(), expected, "read first: {read_first}");
        assert_eq!(tx.matched_rules(), ["1", "2", "3", "4", "5", "6", "7"]);
    }
}

/// A rule comparing a TX value the ruleset prepared (a shared comparison)
/// gives its message `MATCHED_VAR` and `MATCHED_VAR_NAME`, in any case, and
/// one whose actions name neither still leaves its record.
#[test]
fn shared_comparisons_give_their_actions_the_matched_variable() {
    let tx = run(
        r#"
        SecRuleEngine On
        SecAction "id:1,phase:1,pass,nolog,setvar:'tx.a=1'"
        SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,nolog,setvar:'tx.m=1'"
        SecRule TX:a "@eq 1" "id:3,phase:1,pass,log,msg:'%{MATCHED_VAR_NAME}=%{matched_var}'"
        SecRule TX:a "@lt 2" "id:4,phase:1,pass,nolog"
        SecRule TX:a "@gt 0" "id:5,phase:1,pass,log,logdata:'%{Matched_Vars}'"
        "#,
        "/",
    );
    assert_eq!(tx.matched_rules(), ["1", "2", "3", "4", "5"]);
    let messages = tx.messages();
    assert_eq!(messages[0].msg.as_deref(), Some("TX:a=1"));
    assert_eq!(messages[1].data.as_deref(), Some("1"));
    assert_eq!(
        tx.matched_data()[1..],
        [
            entry("3", "TX:a", "1", Some("1")),
            entry("4", "TX:a", "1", Some("1")),
            entry("5", "TX:a", "1", Some("1")),
        ]
    );
}

/// A match whose portion is the whole value (a comparison, `@streq`, a
/// capture of all of it) reports that value as its portion, for a rule, a
/// chain's starter and link, and TX:0, whether the records were read before
/// the phase or not.
#[test]
fn a_portion_that_is_the_whole_value_is_reported_as_it() {
    let rules = r#"
        SecRuleEngine On
        SecRule ARGS:a "@streq banana" "id:1,phase:2,pass,nolog,chain"
            SecRule ARGS:b "@rx ^.*$" "capture,setvar:'tx.seen=%{tx.0}'"
        SecRule &ARGS "@eq 2" "id:2,phase:2,pass,nolog"
        SecRule ARGS "@rx ^(.*)o$" "id:3,phase:2,pass,nolog,capture,setvar:'tx.last=%{tx.0}/%{tx.1}'"
    "#;
    let expected = [
        entry("1", "ARGS:a", "banana", Some("banana")),
        entry("", "ARGS:b", "avocado", Some("avocado")),
        entry("2", "ARGS", "2", Some("2")),
        entry("3", "ARGS:b", "avocado", Some("avocado")),
    ];
    for read_first in [false, true] {
        let mut tx = transaction(rules, "/?a=banana&b=avocado");
        tx.process_request_headers().unwrap();
        if read_first {
            assert!(tx.matched_data().is_empty());
        }
        tx.process_request_body().unwrap();
        let data: Vec<_> = tx
            .matched_data()
            .iter()
            .map(|d| {
                (
                    d.variable.as_str(),
                    d.value.as_str(),
                    d.matched_portion.as_deref(),
                )
            })
            .collect();
        let want: Vec<_> = expected
            .iter()
            .map(|d| {
                (
                    d.variable.as_str(),
                    d.value.as_str(),
                    d.matched_portion.as_deref(),
                )
            })
            .collect();
        assert_eq!(data, want, "read first: {read_first}");
        assert_eq!(tx_value(&tx, "seen").as_deref(), Some("avocado"));
        assert_eq!(tx_value(&tx, "last").as_deref(), Some("avocado/avocad"));
    }
}

#[test]
fn shared_comparison_with_sanitise_matched_redacts_audit_log() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-match-records-sanitise");
    for (idx, (action, expected_mask)) in [
        ("sanitiseMatched", "*********"),
        ("sanitiseMatchedBytes:1/1", "9*******1"),
    ]
    .into_iter()
    .enumerate()
    {
        let log = dir.join(format!("shared-sanitise-{idx}.log"));
        // Use `@gt 0` on a shared TX default so `SharedComparison::prepare`
        // (which covers numeric Eq/Lt/Le/Gt/Ge) is guaranteed to execute.
        let rules = format!(
            "SecRuleEngine On\n\
             SecAuditEngine On\n\
             SecAuditLog {}\n\
             SecAuditLogParts ABCHZ\n\
             SecAction \"id:1,phase:1,pass,nolog,setvar:'tx.secret=987654321'\"\n\
             SecRule REQUEST_METHOD \"@streq GET\" \"id:2,phase:1,pass,nolog\"\n\
             SecRule TX:secret \"@gt 0\" \"id:3,phase:1,pass,auditlog,{action}\"",
            log.display()
        );
        let engine = ModSecurity::from_string(&rules).expect("rules load");
        let mut tx = engine.new_transaction();
        tx.process_uri("/?tok=987654321", "GET", "HTTP/1.1")
            .unwrap();
        tx.add_request_header("Host", "shop.example").unwrap();
        tx.add_request_header("X-Token", "987654321").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let audit = String::from_utf8_lossy(&std::fs::read(&log).unwrap()).into_owned();
        assert!(
            !audit.contains("987654321") && audit.contains(expected_mask),
            "shared comparison with {action} failed to redact secret into {expected_mask}:\n{audit}"
        );
    }
}
