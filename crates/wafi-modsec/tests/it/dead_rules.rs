use wafi_modsec::ModSecurity;

fn dead(rules: &str) -> Vec<(Option<String>, usize, String)> {
    ModSecurity::from_string(rules)
        .unwrap()
        .ruleset()
        .dead_rules()
        .into_iter()
        .map(|rule| (rule.id, rule.line, rule.reason))
        .collect()
}

#[test]
fn a_mistyped_directive_fails_the_load() {
    for rules in [
        "SecRul ARGS \"@contains a\" \"id:1,phase:2,deny\"",
        "SecRuleEngine On\nSecActoin \"id:1,phase:1,pass\"",
        "SecRequestBodyAcess On",
    ] {
        let error = ModSecurity::from_string(rules).unwrap_err().to_string();
        assert!(error.contains("unknown directive"), "{error}");
    }
}

#[test]
fn directives_of_other_engines_are_ignored() {
    // Those modsecurity.conf-recommended writes, and some of v2 and Coraza.
    let engine = ModSecurity::from_string(
        "SecRequestBodyInMemoryLimit 131072\nSecTmpDir /tmp/\nSecDataDir /tmp/\n\
         SecCookieFormat 0\nSecStatusEngine On\nsecdebugloglevel 3\n\
         SecUnicodeCodePage 20127\nSecConnEngine On\n\
         SecAction \"id:1,phase:1,pass\"\n",
    )
    .unwrap();
    assert_eq!(engine.rule_count(), 1);
    assert!(engine.ruleset().dead_rules().is_empty());
}

#[test]
fn every_rule_that_can_never_match_is_listed() {
    let found = dead(
        r#"SecRule ARGS "@rx (?<=a" "id:1,phase:2,deny"
SecRule ARGS "@gsbLookup db" "id:2,phase:2,deny"
SecRule ARGS "@gt %{ENV_LIMIT}" "id:3,phase:2,deny"
SecRule ARGS "@rx a{1000}{1000}{1000}" "id:5,phase:2,deny"
SecRule ARGS "@contains a" "id:6,phase:2,deny,chain"
    SecRule ARGS "@verifyCC (?<=a" "t:none"
"#,
    );
    let ids: Vec<_> = found.iter().map(|(id, ..)| id.as_deref()).collect();
    assert!(
        ids.contains(&Some("1")) && ids.contains(&Some("2")) && ids.contains(&Some("5")),
        "{found:?}"
    );
    // The chain is reported once, by its starter, at the faulty link.
    assert!(
        found
            .iter()
            .any(|(id, line, _)| id.as_deref() == Some("6") && *line == 6),
        "{found:?}"
    );
}

#[test]
fn unreadable_targets_and_unloaded_rules_are_listed() {
    let found = dead(
        r#"SecRuleScript /etc/rule.lua "id:9,deny"
SecRule ARGS:/bad(/ "@contains a" "id:1,phase:2,deny"
SecRule XML:/a/following::b "@contains a" "id:2,phase:2,deny"
"#,
    );
    let ids: Vec<_> = found.iter().map(|(id, ..)| id.as_deref()).collect();
    assert_eq!(ids, [None, Some("1"), Some("2")], "{found:?}");
    assert!(found[0].2.contains("SecRuleScript"), "{found:?}");
}

#[test]
fn rules_that_can_match_are_not_listed() {
    // A count of an unreadable target is 0; a negated placeholder operator
    // matches; one readable target is enough; a macro is compiled per value.
    let found = dead(
        r#"SecRule &ARGS:/bad(/ "@eq 0" "id:1,phase:2,deny"
SecRule ARGS:/bad(/|ARGS:q "@contains a" "id:2,phase:2,deny"
SecRule ARGS "!@gt %{ENV_LIMIT}" "id:3,phase:2,deny"
SecRule ARGS "@rx %{tx.pattern}" "id:4,phase:2,deny"
SecRule ARGS "@noMatch" "id:5,phase:2,deny"
SecRule XML:/* "@contains a" "id:6,phase:2,deny"
"#,
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn the_stock_crs_has_no_rule_that_can_never_match() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../third_party/coreruleset");
    let engine = ModSecurity::from_string(&format!(
        "Include \"{root}/crs-setup.conf.example\"\nInclude \"{root}/rules/*.conf\"\n"
    ))
    .unwrap();
    let found = engine.ruleset().dead_rules();
    assert!(found.is_empty(), "{found:?}");
}
