//! A rule on a `TX` key the transaction does not hold is passed over before
//! it is set up; what it means stays as before: no value, so nothing is
//! tested, while a count is zero and other targets are still read.

use wafi_modsec::ModSecurity;

fn blocked(rules: &str) -> bool {
    let msc =
        ModSecurity::from_string(&format!("SecRuleEngine On\n{rules}")).expect("rules should load");
    let mut tx = msc.new_transaction();
    tx.process_uri("/a", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.has_intervention()
}

#[test]
fn an_unset_key_has_no_value_to_test() {
    assert!(!blocked("SecRule TX:x \"@eq 1\" \"id:1,phase:1,deny\""));
    assert!(!blocked("SecRule TX:x \"!@eq 1\" \"id:1,phase:1,deny\""));
    assert!(blocked("SecRule &TX:x \"@eq 0\" \"id:1,phase:1,deny\""));
}

#[test]
fn a_chain_on_an_unset_key_is_passed_over_whole() {
    let chain = "SecRule TX:x \"@eq 1\" \"id:1,phase:1,deny,chain\"\n\
         SecRule REQUEST_URI \"@rx .\" \"t:none\"";
    assert!(!blocked(chain));
    assert!(blocked(&format!(
        "{chain}\nSecRule REQUEST_URI \"@rx a\" \"id:2,phase:1,deny\""
    )));
}

#[test]
fn a_key_set_earlier_and_other_targets_are_read() {
    assert!(blocked(
        "SecRule REQUEST_URI \"@rx a\" \"id:1,phase:1,pass,setvar:tx.x=1\"\n\
         SecRule TX:x \"@eq 1\" \"id:2,phase:1,deny\""
    ));
    assert!(blocked(
        "SecAction \"id:1,phase:1,pass,setvar:tx.x=1\"\n\
         SecRule TX:x \"@eq 1\" \"id:2,phase:1,deny\""
    ));
    assert!(blocked(
        "SecRule TX:x|REQUEST_URI \"@rx a\" \"id:1,phase:1,deny\""
    ));
}
