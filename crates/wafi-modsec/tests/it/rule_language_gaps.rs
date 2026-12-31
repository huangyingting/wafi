//! Rule-language corner cases found by Coraza's engine profiles (#107),
//! each of which changed whether a rule matched or acted.

use wafi_modsec::engine::Transaction;
use wafi_modsec::variables::Collection;
use wafi_modsec::ModSecurity;

fn run(rules: &str, uri: &str) -> Transaction {
    let msc = ModSecurity::from_string(rules).expect("rules should load");
    let mut tx = msc.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx
}

fn tx_var(tx: &Transaction, name: &str) -> String {
    tx.tx()
        .get(name)
        .and_then(|v| v.first().map(|s| s.to_string()))
        .unwrap_or_else(|| "-".to_string())
}

fn matched(tx: &Transaction, id: &str) -> bool {
    tx.matched_rules().iter().any(|r| r == id)
}

#[test]
fn a_text_operators_trailing_blank_is_part_of_it() {
    let rules = "SecRule ARGS:v \"@streq foo \" \"id:1,phase:2,pass\"\n\
        SecRule ARGS:h \"!@beginsWith Bearer \" \"id:2,phase:2,pass\"\n\
        SecRule ARGS:n \"@eq 1 \" \"id:3,phase:2,pass\"";
    let tx = run(rules, "/?v=foo%20&h=Bearerx&n=1");
    assert!(matched(&tx, "1") && matched(&tx, "2") && matched(&tx, "3"));
    let tx = run(rules, "/?v=foo&h=Bearer%20x");
    assert!(!matched(&tx, "1") && !matched(&tx, "2"));
}

#[test]
fn a_capture_without_groups_leaves_the_starters_groups() {
    let rules = "SecRule REQUEST_FILENAME \"@rx ^/(guest)/\" \"id:1,phase:2,pass,capture,chain\"\n\
        SecRule ARGS:q \"@pm union select\" \"capture,chain\"\n\
        SecRule TX:1 \"@streq guest\" \"setvar:'tx.kept=%{tx.0}'\"";
    assert_eq!(
        tx_var(&run(rules, "/guest/?q=union+select"), "kept"),
        "union"
    );
}

#[test]
fn an_action_after_a_quoted_value_needs_its_comma() {
    for actions in [
        "id:1,phase:2,msg:'x' deny",
        "id:1,phase:2,msg:'x' status:403",
    ] {
        let rules = format!("SecRule ARGS \"@rx x\" \"{actions}\"");
        assert!(ModSecurity::from_string(&rules).is_err(), "{actions}");
    }
    // Text the lexer unescaped into the value stays the value's.
    for msg in ["prefix \\'UP\\' to User-Agent", "lama\\'s\\'hell web shell"] {
        let rules = format!("SecRule ARGS \"@rx x\" \"id:1,phase:2,pass,msg:'{msg}',log\"");
        assert!(ModSecurity::from_string(&rules).is_ok(), "{msg}");
    }
}

#[test]
fn a_secaction_in_a_chain_is_a_link() {
    // A head: it acts only when its links match.
    let rules = "SecAction \"id:1,phase:2,pass,chain,setvar:'tx.head=1'\"\n\
        SecRule ARGS:q \"@streq go\" \"setvar:'tx.done=1'\"\n\
        SecRule ARGS:q \"@rx .\" \"id:2,phase:2,pass,chain\"\n\
        SecAction \"setvar:'tx.link=1',chain\"\n\
        SecRule MATCHED_VAR \"@streq go\"";
    let tx = run(rules, "/?q=go");
    assert!(matched(&tx, "1") && matched(&tx, "2"));
    assert_eq!(tx_var(&tx, "done"), "1");
    assert_eq!(tx_var(&tx, "link"), "1");
    let tx = run(rules, "/?q=no");
    assert!(!matched(&tx, "1") && !matched(&tx, "2"));
    // A SecAction with an id stays one of its own.
    let rules = "SecAction \"id:5,phase:2,pass,setvar:'tx.a=1'\"";
    assert_eq!(tx_var(&run(rules, "/"), "a"), "1");
}

#[test]
fn a_links_rule_fields_are_its_starters() {
    let rules = "SecRule REQUEST_METHOD \"@streq GET\" \"id:1,phase:2,pass,severity:2,chain\"\n\
        SecRule RULE:severity \"@streq 2\" \"setvar:'tx.link=%{rule.severity}%{rule.id}'\"\n\
        SecRule RULE:severity \"@streq 4\" \"id:2,phase:2,pass,severity:4\"\n\
        SecRule &RULE:severity \"@eq 0\" \"id:3,phase:2,pass\"";
    let tx = run(rules, "/");
    assert_eq!(tx_var(&tx, "link"), "21");
    assert!(matched(&tx, "2") && matched(&tx, "3"));
}

#[test]
fn setvar_names_nothing_for_an_empty_key_and_saturates() {
    let rules = "SecAction \"id:1,phase:2,pass,setvar:'tx.%{tx.unset}=empty'\"\n\
        SecRule TX \"@streq empty\" \"id:2,phase:2,pass\"\n\
        SecRule ARGS:huge \"@rx .\" \"id:3,phase:2,pass,setvar:tx.h=5,setvar:tx.h=+%{ARGS.huge}\"";
    let tx = run(rules, "/?huge=99999999999999999999");
    assert!(!matched(&tx, "2"));
    assert_eq!(tx_var(&tx, "h"), i64::MAX.to_string());
}

#[test]
fn skip_after_finds_a_quoted_marker_name() {
    let rules =
        "SecRule ARGS:s \"@streq 1\" \"id:1,phase:2,pass,nolog,skipAfter:'END_O\\'BRIEN'\"\n\
        SecRule ARGS:s \"@rx .\" \"id:2,phase:2,pass\"\n\
        SecMarker \"END_O'BRIEN\"\n\
        SecRule ARGS:s \"@rx .\" \"id:3,phase:2,pass\"";
    let tx = run(rules, "/?s=1");
    assert!(!matched(&tx, "2") && matched(&tx, "3"));
}

/// v3 reads on to the closing quote; here a missing one fails the load.
#[test]
fn a_quoted_argument_ends_on_its_line() {
    let rules = "SecRule ARGS:v \"@streq 22\r\n2\" \"id:1,phase:2,pass\"";
    assert!(ModSecurity::from_string(rules).is_err());
}
