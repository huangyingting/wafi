//! Names a PHP backend files under another name (`user.id`, ` user id`,
//! `user[id`: `user_id`) are found by selections on that name, and the
//! `*_NAMES` lists hold both names, each entry named by its own name.
//!
//! Named by the name as sent, an alias entry made a single parameter count
//! twice in CRS's per-name parameter counter (921170), so 921180 (HTTP
//! parameter pollution, PL3) blocked a benign "The parameter 5 is&|." sent
//! as an argument name, where ModSecurity and Coraza pass it.

use wafi_modsec::ModSecurity;

/// CRS's rules 921170 and 921180, as REQUEST-921-PROTOCOL-ATTACK.conf
/// writes them (logging and scoring left out), and selections on an alias.
const RULES: &str = r#"
SecRuleEngine DetectionOnly
SecRule ARGS_NAMES "@rx ." "id:921170,phase:2,pass,nolog,setvar:'TX.paramcounter_%{MATCHED_VAR_NAME}=+1'"
SecRule TX:/paramcounter_.*/ "@gt 1" "id:921180,phase:2,pass,log,msg:'HTTP Parameter Pollution'"
SecRule ARGS_NAMES:user_id "@rx ." "id:1,phase:2,pass"
SecRule ARGS_NAMES:/^user_id$/ "@rx ." "id:2,phase:2,pass"
SecRule ARGS:user_id "@streq 7" "id:3,phase:2,pass"
"#;

fn matched(query: &str) -> Vec<String> {
    let engine = ModSecurity::from_string(RULES).expect("rules should load");
    let mut tx = engine.new_transaction();
    tx.process_uri(&format!("/?{query}"), "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().iter().map(ToString::to_string).collect()
}

#[test]
fn one_parameter_with_a_php_alias_is_one_parameter() {
    for query in [
        "The+parameter+5+is%26%7C.",
        "xq=1&The+parameter+5+is%26%7C.",
        "user.id=7",
        "a%20b=1",
        "x[y=1",
    ] {
        let ids = matched(query);
        assert!(ids.contains(&"921170".to_string()), "{query}: {ids:?}");
        assert!(!ids.contains(&"921180".to_string()), "{query}: {ids:?}");
    }
}

#[test]
fn a_repeated_parameter_is_still_pollution() {
    // The same name twice, and two names PHP files under one.
    for query in ["a=1&a=2", "user.id=1&user_id=2", "user.id=1&user%20id=2"] {
        let ids = matched(query);
        assert!(ids.contains(&"921180".to_string()), "{query}: {ids:?}");
    }
}

#[test]
fn selections_on_the_alias_still_find_the_name_as_sent() {
    let ids = matched("user.id=7");
    for id in ["1", "2", "3"] {
        assert!(ids.contains(&id.to_string()), "rule {id}: {ids:?}");
    }
    // A name without an alias is not found under one.
    let ids = matched("userid=7");
    assert!(
        !ids.iter().any(|id| id == "1" || id == "2" || id == "3"),
        "{ids:?}"
    );
}
