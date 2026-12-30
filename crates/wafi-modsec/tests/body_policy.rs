use wafi_modsec::ModSecurity;

fn policy(request_action: &str, mode: &str) -> ModSecurity {
    ModSecurity::from_string(&format!(
        r#"
        SecRuleEngine {mode}
        SecRequestBodyLimit 4
        SecRequestBodyLimitAction {request_action}
        SecResponseBodyAccess On
        SecResponseBodyLimit 4
        SecResponseBodyLimitAction {request_action}
        SecRule INBOUND_DATA_ERROR "@eq 1" "id:1,phase:2,pass"
        SecRule OUTBOUND_DATA_ERROR "@eq 1" "id:2,phase:4,pass"
        SecRule REQUEST_BODY "@streq abcd" "id:3,phase:2,pass"
        SecRule RESPONSE_BODY "@streq abcd" "id:4,phase:4,pass"
    "#
    ))
    .unwrap()
}

#[test]
fn exact_limit_is_allowed_and_partial_overflow_is_visible() {
    let waf = policy("ProcessPartial", "On");
    let mut tx = waf.new_transaction();
    tx.append_request_body(b"ab").unwrap();
    tx.append_request_body(b"cd").unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), &["3"]);
    assert!(!tx.has_intervention());

    let mut tx = waf.new_transaction();
    tx.append_request_body(b"ab").unwrap();
    tx.append_request_body(b"cdef").unwrap();
    tx.append_request_body(b"ignored").unwrap();
    tx.process_request_body().unwrap();
    tx.append_response_body(b"abcdef").unwrap();
    tx.process_response_body().unwrap();
    assert_eq!(tx.matched_rules(), &["1", "3", "2", "4"]);
    assert!(!tx.has_intervention());
}

/// Without `SecRequestBodyLimitAction`, a body over the limit is rejected,
/// as v3 rejects; in `DetectionOnly` the body up to the limit is inspected
/// (ModSecurity's config-body_limits.json).
#[test]
fn an_unset_limit_action_rejects_and_the_body_up_to_the_limit_is_inspected() {
    for mode in ["On", "DetectionOnly"] {
        let waf = ModSecurity::from_string(&format!(
            r#"
            SecRuleEngine {mode}
            SecRequestBodyLimit 10
            SecRule REQUEST_BODY "@streq 12345678ab" "id:1,phase:2,pass"
        "#
        ))
        .unwrap();
        let mut tx = waf.new_transaction();
        for chunk in [&b"12345678"[..], b"abcdef", b"XY"] {
            tx.append_request_body(chunk).unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            if mode == "On" { Some(403) } else { None }
        );
        if mode == "DetectionOnly" {
            tx.process_request_body().unwrap();
            assert_eq!(tx.matched_rules(), &["1"]);
        }
    }
}

#[test]
fn rejection_blocks_only_when_the_engine_is_on() {
    for mode in ["On", "DetectionOnly", "Off"] {
        let waf = policy("Reject", mode);
        let mut tx = waf.new_transaction();
        tx.append_request_body(b"ab").unwrap();
        tx.append_request_body(b"cdef").unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            if mode == "On" { Some(403) } else { None }
        );
        let mut tx = waf.new_transaction();
        tx.append_response_body(b"abcdef").unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            if mode == "On" { Some(403) } else { None }
        );
    }
}

#[test]
fn access_and_mime_settings_control_body_visibility() {
    let waf = ModSecurity::from_string(
        r#"
        SecRequestBodyAccess Off
        SecResponseBodyAccess On
        SecResponseBodyMimeType text/plain
        SecResponseBodyMimeType application/json
        SecRule REQUEST_BODY "@contains secret" "id:1,phase:2,deny"
        SecRule RESPONSE_BODY "@contains secret" "id:2,phase:4,deny"
    "#,
    )
    .unwrap();
    let mut tx = waf.new_transaction();
    tx.append_request_body(b"secret").unwrap();
    tx.process_request_body().unwrap();
    assert!(!tx.has_intervention());
    for (media, blocked) in [
        ("text/plain", true),
        ("application/json; charset=utf-8", true),
        ("image/png", false),
    ] {
        let mut tx = waf.new_transaction();
        tx.add_response_header("Content-Type", media).unwrap();
        tx.append_response_body(b"secret").unwrap();
        tx.process_response_body().unwrap();
        assert_eq!(tx.has_intervention(), blocked, "{media}");
    }
}

#[test]
fn invalid_limits_fail_loading_and_zero_is_unbounded() {
    for directive in [
        "SecRequestBodyLimit -1",
        "SecResponseBodyLimit nonsense",
        "SecRequestBodyLimit 1 extra",
        "SecResponseBodyLimitAction invalid",
    ] {
        assert!(ModSecurity::from_string(directive).is_err(), "{directive}");
    }
    let waf = ModSecurity::from_string("SecRequestBodyLimit 0\nSecRequestBodyLimitAction Reject")
        .unwrap();
    let mut tx = waf.new_transaction();
    tx.append_request_body(b"longer than zero").unwrap();
    assert!(!tx.has_intervention());
}

/// A urlencoded, JSON or XML body over SecRequestBodyNoFilesLimit is not
/// parsed (v3), so no rule sees its arguments. v3 leaves the decision to a
/// rule on REQBODY_ERROR; without one, an injection padded past the limit
/// passed unexamined. SecRequestBodyLimitAction now applies (as in
/// ModSecurity v2 and Coraza): Reject, and an unset action, refuse the body;
/// ProcessPartial inspects its first bytes; DetectionOnly never blocks.
#[test]
fn bodies_over_the_no_files_limit_are_refused_or_inspected_in_part() {
    let rules = |action: &str, mode: &str| {
        let action = if action.is_empty() {
            String::new()
        } else {
            format!("SecRequestBodyLimitAction {action}")
        };
        ModSecurity::from_string(&format!(
            r#"
            SecRuleEngine {mode}
            SecRequestBodyAccess On
            SecRequestBodyNoFilesLimit 64
            {action}
            SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
            SecRule REQUEST_HEADERS:Content-Type "^text/xml" "id:200000,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
            SecRule ARGS|XML:/* "@contains attack" "id:10,phase:2,deny,status:403"
        "#
        ))
        .unwrap()
    };
    let padding = "p".repeat(100);
    let bodies = [
        (
            "application/x-www-form-urlencoded",
            format!("q=attack&pad={padding}"),
        ),
        (
            "application/json",
            format!(r#"{{"q":"attack","pad":"{padding}"}}"#),
        ),
        (
            "text/xml",
            format!("<a><q>attack</q><pad>{padding}</pad></a>"),
        ),
    ];
    let run = |waf: &ModSecurity, content_type: &str, body: &str| {
        let mut tx = waf.new_transaction();
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", content_type).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        (
            tx.intervention().map(|i| i.status),
            tx.matched_rules().to_vec(),
        )
    };
    for (content_type, body) in &bodies {
        // Reject, and no action at all: refused although no rule matched.
        for action in ["Reject", ""] {
            let (status, matched) = run(&rules(action, "On"), content_type, body);
            assert_eq!(status, Some(403), "{content_type} {action:?}");
            assert!(!matched.iter().any(|id| id == "10"), "{content_type}");
        }
        // ProcessPartial: the attack in the first 64 bytes is found.
        let (status, matched) = run(&rules("ProcessPartial", "On"), content_type, body);
        assert_eq!(status, Some(403), "{content_type} ProcessPartial");
        assert!(
            matched.iter().any(|id| id == "10"),
            "{content_type} ProcessPartial"
        );
        // DetectionOnly never blocks.
        let (status, _) = run(&rules("Reject", "DetectionOnly"), content_type, body);
        assert_eq!(status, None, "{content_type} DetectionOnly");
    }
    // Under the limit nothing changes: a clean body passes.
    let waf = rules("Reject", "On");
    let (status, _) = run(&waf, "application/x-www-form-urlencoded", "q=hello&b=world");
    assert_eq!(status, None);
}

/// The refusal is a backstop: a rule on REQBODY_ERROR (200002 of
/// modsecurity.conf-recommended) decides first and keeps its own status.
#[test]
fn a_body_error_rule_decides_before_the_no_files_backstop() {
    let waf = ModSecurity::from_string(
        r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRequestBodyNoFilesLimit 64
        SecRequestBodyLimitAction Reject
        SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,deny,status:400"
    "#,
    )
    .unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(format!("q={}", "p".repeat(100)).as_bytes())
        .unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.intervention().map(|i| i.status), Some(400));
    assert_eq!(tx.matched_rules(), &["200002"]);
}

fn response(rules: &str, content_type: &str, body: &[u8]) -> (Vec<String>, Option<u16>) {
    let waf = ModSecurity::from_string(&format!("SecRuleEngine On\n{rules}")).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.add_response_header("Content-Type", content_type)
        .unwrap();
    tx.process_response_headers().unwrap();
    tx.append_response_body(body).unwrap();
    tx.process_response_body().unwrap();
    let status = tx.intervention().map(|i| i.status);
    (tx.matched_rules().to_vec(), status)
}

/// As v3: a response body is buffered and inspected only with
/// SecResponseBodyAccess On, and of a media type SecResponseBodyMimeType
/// lists once it is set (SecResponseBodyMimeTypesClear sets it empty);
/// OUTBOUND_DATA_ERROR is empty when the body is not inspected.
#[test]
fn a_response_body_is_inspected_only_with_access_and_a_listed_type() {
    let probe = "SecRule RESPONSE_BODY \"@contains need\" \"id:1,phase:4,pass\"\n\
                 SecRule OUTBOUND_DATA_ERROR \"@streq 0\" \"id:2,phase:4,pass\"\n\
                 SecResponseBodyLimitAction Reject";
    let body = b"no need.";
    // Not set, or Off: nothing buffered, so no limit either.
    for access in ["", "SecResponseBodyAccess Off\n"] {
        let rules = format!("{access}SecResponseBodyLimit 5\n{probe}");
        assert_eq!(response(&rules, "text/html", body), (vec![], None));
    }
    let on = format!("SecResponseBodyAccess On\n{probe}");
    assert_eq!(response(&on, "text/html", body).0, ["1", "2"]);
    for types in [
        "SecResponseBodyMimeTypesClear",
        "SecResponseBodyMimeType text/plain",
    ] {
        let rules = format!("SecResponseBodyAccess On\nSecResponseBodyLimit 5\n{types}\n{probe}");
        assert_eq!(
            response(&rules, "text/html", body),
            (vec![], None),
            "{types}"
        );
    }
    let rules = format!(
        "SecResponseBodyAccess On\nSecResponseBodyLimit 5\nSecResponseBodyMimeType text/plain\n{probe}"
    );
    assert_eq!(response(&rules, "text/plain", body).1, Some(403));
}

/// Without SecResponseBodyLimit a response body is limited to v3's 512 KiB:
/// over it, rejected when the action is Reject or unset, the first 512 KiB
/// inspected with ProcessPartial. A response is never buffered without a
/// bound.
#[test]
fn an_unset_response_body_limit_is_512_kib() {
    let body = vec![b'a'; (512 << 10) + 64];
    for action in ["", "SecResponseBodyLimitAction Reject\n"] {
        let rules = format!("SecResponseBodyAccess On\n{action}");
        assert_eq!(
            response(&rules, "text/html", &body).1,
            Some(403),
            "{action}"
        );
    }
    let rules = "SecResponseBodyAccess On\nSecResponseBodyLimitAction ProcessPartial\n\
                 SecRule RESPONSE_CONTENT_LENGTH \"@eq 524288\" \"id:1,phase:4,deny,status:406\"";
    assert_eq!(response(rules, "text/html", &body).1, Some(406));
    let rules = "SecResponseBodyAccess On";
    assert_eq!(response(rules, "text/html", &body[..512 << 10]).1, None);
}
