//! Patterns only PCRE's backtracking runs (look-around, back-references,
//! atomic groups, `\K`): run by the backtracking matcher, bounded by
//! `SecPcreMatchLimit`, past which a rule neither matches nor fails and
//! MSC_PCRE_LIMITS_EXCEEDED and MSC_PCRE_ERROR are set (v3's
//! `reportRegexSearchError`).

use wafi_modsec::ModSecurity;

/// The rules that matched a GET of `uri`.
fn get(rules: &str, uri: &str) -> Vec<String> {
    let waf = ModSecurity::from_string(rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn look_around_and_back_references_match_as_pcre() {
    let rules = r#"SecRule ARGS:x "@rx <\?(?!xml)" "id:1,phase:1,pass"
SecRule ARGS:y "@rx (\w+)=\1" "id:2,phase:1,pass,capture"
SecRule ARGS:z "@rx (?<=admin)/(?>\d+)x" "id:3,phase:1,pass"
SecRule ARGS:/^(?!safe)/ "@streq bad" "id:4,phase:1,pass""#;
    assert_eq!(get(rules, "/?x=%3C%3Fphp"), ["1"]);
    assert!(get(rules, "/?x=%3C%3Fxml").is_empty());
    assert_eq!(get(rules, "/?y=ab%3Dab"), ["2"]);
    assert!(get(rules, "/?y=ab%3Dcd").is_empty());
    assert_eq!(get(rules, "/?z=admin/12x"), ["3"]);
    assert!(get(rules, "/?z=user/12x").is_empty());
    assert_eq!(get(rules, "/?other=bad&safe=bad"), ["4"]);
    assert!(get(rules, "/?safe=bad").is_empty());
}

#[test]
fn a_search_past_the_limit_neither_matches_nor_fails() {
    // Catastrophic backtracking, with a small limit.
    let rules = r#"SecPcreMatchLimit 1000
SecRule ARGS:q "@rx ^(?=a)(a+)+$" "id:1,phase:1,pass"
SecRule ARGS:q "!@rx ^(?=a)(a+)+$" "id:2,phase:1,pass"
SecRule MSC_PCRE_LIMITS_EXCEEDED "@eq 1" "id:3,phase:1,pass"
SecRule MSC_PCRE_ERROR "@eq 1" "id:4,phase:1,pass"
SecRule TX:/^MSC_/ "!@streq 0" "id:5,phase:1,pass""#;
    let evil = format!("/?q={}!", "a".repeat(40));
    assert_eq!(get(rules, &evil), ["3", "4", "5"]);
    // Within the limit: an answer, and no flag.
    assert_eq!(get(rules, "/?q=aaa"), ["1"]);
    assert_eq!(get(rules, "/?q=b"), ["2"]);
}

/// A pattern neither engine takes (subroutine calls, verbs, unbounded
/// look-behind, `\\K` in a look-around) is reported when the rules load and
/// its rule never matches, as any unusable pattern.
#[test]
fn constructs_neither_engine_takes_never_match() {
    for pattern in ["(a)(?1)", "a(*COMMIT)b", "(?<=a+)b", "(?=\\Ka)"] {
        let rule = format!("SecRule ARGS \"@rx {pattern}\" \"id:1,phase:1,pass\"");
        assert!(get(&rule, "/?v=aab").is_empty(), "{pattern}");
    }
}
