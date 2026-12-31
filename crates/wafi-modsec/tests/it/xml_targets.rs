//! `XML:` rule targets, resolved against the flattened XML body.
//!
//! ModSecurity selects XML through XPath. This engine has no XPath evaluator
//! and flattens XML bodies into a collection of its own instead. A rule
//! targeting `XML:` used to resolve to nothing and match nothing, with no
//! complaint at load time, and that is the failure mode this engine should
//! never have.
//!
//! The two selectors CRS actually writes — `XML:/*` (177 occurrences) and
//! `XML://@*` (176) — are exactly the element-text and attribute halves of the
//! flattening, so they need no XPath engine. Anything richer is reported when
//! the rules load rather than silently matching nothing.

use wafi_modsec::ModSecurity;

fn blocks(rules: &str, body: &[u8]) -> bool {
    let m = ModSecurity::from_string(rules).expect("rules load");
    let mut tx = m.new_transaction();
    tx.process_uri("/api", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/xml")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.has_intervention()
}

const SQLI: &str = "1' UNION SELECT password FROM users-- ";

// ---------------------------------------------------------------------------
// The two selectors CRS uses
// ---------------------------------------------------------------------------

#[test]
fn xml_elements_selector_sees_element_text() {
    assert!(blocks(
        "SecRuleEngine On\nSecRule XML:/* \"@detectSQLi\" \"id:1,phase:2,deny\"",
        format!("<o><q>{SQLI}</q></o>").as_bytes()
    ));
}

#[test]
fn xml_elements_selector_does_not_see_attributes() {
    assert!(!blocks(
        "SecRuleEngine On\nSecRule XML:/* \"@detectSQLi\" \"id:1,phase:2,deny\"",
        format!("<o q=\"{SQLI}\"/>").as_bytes()
    ));
}

#[test]
fn xml_attributes_selector_sees_attributes() {
    assert!(blocks(
        "SecRuleEngine On\nSecRule XML://@* \"@detectSQLi\" \"id:1,phase:2,deny\"",
        format!("<o q=\"{SQLI}\"/>").as_bytes()
    ));
}

#[test]
fn xml_attributes_selector_does_not_see_element_text() {
    assert!(!blocks(
        "SecRuleEngine On\nSecRule XML://@* \"@detectSQLi\" \"id:1,phase:2,deny\"",
        format!("<o><q>{SQLI}</q></o>").as_bytes()
    ));
}

#[test]
fn a_bare_xml_target_sees_both() {
    for body in [
        format!("<o><q>{SQLI}</q></o>"),
        format!("<o q=\"{SQLI}\"/>"),
    ] {
        assert!(blocks(
            "SecRuleEngine On\nSecRule XML \"@detectSQLi\" \"id:1,phase:2,deny\"",
            body.as_bytes()
        ));
    }
}

#[test]
fn nested_elements_and_soap_are_reached() {
    assert!(blocks(
        "SecRuleEngine On\nSecRule XML:/* \"@detectSQLi\" \"id:1,phase:2,deny\"",
        format!(
            "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">\
             <soap:Body><q>{SQLI}</q></soap:Body></soap:Envelope>"
        )
        .as_bytes()
    ));
}

// ---------------------------------------------------------------------------
// Ordinary traffic
// ---------------------------------------------------------------------------

#[test]
fn benign_xml_matches_nothing() {
    for target in ["XML:/*", "XML://@*", "XML"] {
        assert!(
            !blocks(
                &format!(
                    "SecRuleEngine On\nSecRule {target} \"@detectSQLi\" \"id:1,phase:2,deny\""
                ),
                br#"<order><item id="7">widget</item><qty>3</qty></order>"#
            ),
            "{target} fired on benign XML"
        );
    }
}

#[test]
fn an_xml_target_is_empty_when_the_body_is_not_xml() {
    let m = ModSecurity::from_string(
        "SecRuleEngine On\nSecRule XML:/* \"@detectSQLi\" \"id:1,phase:2,deny\"",
    )
    .unwrap();
    let mut tx = m.new_transaction();
    tx.process_uri("/api", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(format!("q={SQLI}").as_bytes())
        .unwrap();
    tx.process_request_body().unwrap();
    assert!(!tx.has_intervention());
}

// ---------------------------------------------------------------------------
// The CRS rule shape, and unsupported XPath
// ---------------------------------------------------------------------------

#[test]
fn the_stock_crs_target_list_still_works() {
    // 175 of 176 CRS rules naming XML: also name ARGS. With the default
    // `SecParseXmlIntoArgs Off` the XML: targets alone must catch both.
    let rule = "SecRuleEngine On\n\
        SecRule ARGS|ARGS_NAMES|XML:/*|XML://@* \"@detectSQLi\" \"id:942100,phase:2,deny\"";
    assert!(blocks(rule, format!("<o><q>{SQLI}</q></o>").as_bytes()));
    assert!(blocks(rule, format!("<o q=\"{SQLI}\"/>").as_bytes()));
    assert!(!blocks(
        rule,
        br#"<order><item id="7">widget</item></order>"#
    ));
}

#[test]
fn an_unsupported_xpath_expression_still_loads_the_ruleset() {
    // It cannot match, and says so at load time, but it must not stop the rest
    // of the rules loading — the same posture as an unusable @rx pattern.
    for target in [
        "XML:/order/item[1]",
        "XML://user/@name",
        "XML:/*[position()=1]",
    ] {
        let rules = format!(
            "SecRuleEngine On\nSecRule {target} \"@detectSQLi\" \"id:1,phase:2,deny\"\n\
                     SecRule ARGS \"@detectSQLi\" \"id:2,phase:2,deny\""
        );
        let m = ModSecurity::from_string(&rules)
            .unwrap_or_else(|e| panic!("{target} should still load: {e}"));
        assert_eq!(m.rule_count(), 2, "{target}");
    }
}

/// An XPath expression is evaluated over the document's tree.
#[test]
fn an_xpath_expression_selects_its_nodes() {
    let body = format!("<order><item>ok</item><item>{SQLI}</item></order>");
    assert!(blocks(
        "SecRuleEngine On\nSecRule XML:/order/item[2] \"@detectSQLi\" \"id:1,phase:2,deny\"",
        body.as_bytes()
    ));
    assert!(!blocks(
        "SecRuleEngine On\nSecRule XML:/order/item[1] \"@detectSQLi\" \"id:1,phase:2,deny\"",
        body.as_bytes()
    ));
}

/// One outside the subset evaluated matches nothing (and is reported when
/// the rules load).
#[test]
fn an_unsupported_xpath_expression_matches_nothing() {
    assert!(!blocks(
        "SecRuleEngine On\nSecRule XML:/order/following::item \"@detectSQLi\" \"id:1,phase:2,deny\"",
        format!("<order><item>{SQLI}</item></order>").as_bytes()
    ));
}

#[test]
fn xml_target_selection_is_classified() {
    use wafi_modsec::parser::{Selection, XmlTarget};
    assert_eq!(XmlTarget::from_selection(None), Some(XmlTarget::All));
    assert_eq!(
        XmlTarget::from_selection(Some(&Selection::Key("/*".into()))),
        Some(XmlTarget::Elements)
    );
    assert_eq!(
        XmlTarget::from_selection(Some(&Selection::Key("//@*".into()))),
        Some(XmlTarget::Attributes)
    );
    assert_eq!(
        XmlTarget::from_selection(Some(&Selection::Key("/order/item".into()))),
        None
    );
}

#[test]
fn xml_root_elements_catches_mixed_content_sqli_split_across_tags() {
    let rule = "SecRuleEngine On\nSecRule XML:/* \"@detectSQLi\" \"id:1,phase:2,deny\"";
    let split = br#"<q>1' <b>U</b>NION <b>S</b>ELECT 1,2--</q>"#;
    assert!(blocks(rule, split));
}

#[test]
fn xmlns_action_resolves_prefixed_and_default_namespaces_end_to_end() {
    let rule = "SecRuleEngine On\n\
        SecRule XML:/s:Envelope/s:Body/s:q \"@detectSQLi\" \
        \"id:1,phase:2,deny,xmlns:s=http://schemas.xmlsoap.org/soap/envelope/\"";
    let renamed = format!(
        "<x:Envelope xmlns:x=\"http://schemas.xmlsoap.org/soap/envelope/\">\
         <x:Body><x:q>{SQLI}</x:q></x:Body></x:Envelope>"
    );
    assert!(blocks(rule, renamed.as_bytes()));

    let default_ns = format!(
        "<Envelope xmlns=\"http://schemas.xmlsoap.org/soap/envelope/\">\
         <Body><q>{SQLI}</q></Body></Envelope>"
    );
    assert!(blocks(rule, default_ns.as_bytes()));
}

#[test]
fn xpath_target_inspects_utf16_and_truncated_xml_end_to_end() {
    let rule = "SecRuleEngine On\nSecRule XML:/order/item \"@detectSQLi\" \"id:1,phase:2,deny\"";
    // Truncated XML without closing tags must still be inspected by XPath.
    let truncated = format!("<order><item>{SQLI}");
    assert!(blocks(rule, truncated.as_bytes()));

    // UTF-16LE with BOM must be decoded and inspected by XPath.
    let xml = format!("<order><item>{SQLI}</item></order>");
    let mut utf16le = vec![0xFFu8, 0xFE];
    for u in xml.encode_utf16() {
        utf16le.extend_from_slice(&u.to_le_bytes());
    }
    assert!(blocks(rule, &utf16le));
}

#[test]
fn xml_root_text_survives_standin_expansion_and_empty_doc_runs_xpath() {
    // 25,000 U+F780 chars expand 3x via PUA stand-in encoding; mixed-content
    // SQLi at the tail must still be caught by XML:/*.
    let pad = "\u{F780}".repeat(25_000);
    let body = format!("<r><p>{pad}</p><q>1' <b>U</b>NION <b>S</b>ELECT 1,2--</q></r>");
    assert!(blocks(
        "SecRuleEngine On\nSecRule XML:/* \"@detectSQLi\" \"id:1,phase:2,deny\"",
        body.as_bytes()
    ));

    // Empty/xmlns-only XML document (request.xml is empty, xml_document=true)
    // must still execute XPath rules including namespace-uri() and xmlns:.
    let empty_ns = br#"<x:DeleteAll xmlns:x="http://evil.example/ns"/>"#;
    assert!(blocks(
        "SecRuleEngine On\nSecRule XML:namespace-uri(/*) \"@streq http://evil.example/ns\" \"id:2,phase:2,deny\"",
        empty_ns
    ));
    // Outer-quoted xmlns action and SecRuleUpdateActionById xmlns update.
    assert!(blocks(
        "SecRuleEngine On\nSecRule XML:count(//s:DeleteAll) \"@eq 1\" \"id:3,phase:2,deny,xmlns:'s=http://evil.example/ns'\"",
        empty_ns
    ));
    assert!(blocks(
        "SecRuleEngine On\n\
         SecRule XML:count(//s:DeleteAll) \"@eq 1\" \"id:4,phase:2,deny\"\n\
         SecRuleUpdateActionById 4 \"xmlns:s=http://evil.example/ns\"",
        empty_ns
    ));
}
