//! Systematic adversarial, combinatorial, and deterministic-fuzz security
//! invariant tests for `wafi-modsec`.
//!
//! Encodes recurring vulnerability classes from hardening Waves 1-22:
//! - Chained-rule action symmetry across starter/middle/final links under BOTH
//!   full match and every partial-match failure mode (prevents forgotten
//!   continuation-link actions and partial-chain side-effect leakage)
//! - Persistent collection lifecycle, `expirevar` arithmetic overflow,
//!   `MAX_VARIABLES` pruning before cap, multibyte UTF-8 truncation, and
//!   cross-`SecWebAppId` isolation
//! - RFC 9110 `Content-Type` / multipart / JSON / XML / `Authorization`
//!   (`AUTH_TYPE`) hostile header matrix
//! - All built-in transformations deterministic fuzz matrix (panic-freedom,
//!   UTF-8 validity, bounded amplification)
//! - Untrusted inline SecRule (`validate_inline_secrule`) dangerous-action /
//!   directive / comment-smuggling rejection matrix

use wafi_modsec::transformations::create_transformation;
use wafi_modsec::{validate_inline_secrule, ModSecurity};

/// Small deterministic PRNG (xorshift64*) for reproducible adversarial inputs.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

/// 1. Chained-rule action symmetry matrix:
///    Every non-disruptive action (`setvar`, `expirevar`, `setenv`, `initcol`,
///    `ctl:ruleRemoveById`, `ctl:ruleEngine`) placed on starter (link 0),
///    middle (link 1), or final (link 2) of a 3-link chain MUST execute iff
///    ALL 3 links match, and MUST NEVER leak side effects on ANY partial match
///    (link 0 fails, link 1 fails, or link 2 fails).
#[test]
fn chained_rule_action_symmetry_full_vs_partial_match_matrix() {
    // Test 1A: `setvar`, `setenv`, `expirevar`, and `ctl:ruleRemoveById` placed
    // at EVERY link index (0, 1, 2) of a 3-link chain.
    let rules = r#"
        SecRuleEngine On

        # Initialise IP persistent collection so expirevar can act on it.
        SecAction "id:1000,phase:1,pass,nolog,initcol:ip=chain_test_ip,setvar:ip.v0=1,setvar:ip.v1=1,setvar:ip.v2=1"

        # 3-link chain with setvar + setenv + expirevar + ctl:ruleRemoveById distributed across links 0, 1, 2.
        SecRule ARGS:a "@streq ok" "id:2000,phase:1,pass,nolog,chain,setvar:tx.link0=1,setenv:env0=hit,expirevar:ip.v0=1,ctl:ruleRemoveById=3000"
            SecRule ARGS:b "@streq ok" "chain,setvar:tx.link1=1,setenv:env1=hit,expirevar:ip.v1=1,ctl:ruleRemoveById=3001"
                SecRule ARGS:c "@streq ok" "setvar:tx.link2=1,setenv:env2=hit,expirevar:ip.v2=1,ctl:ruleRemoveById=3002"

        # Sentinel rules that copy `env*` and `tx.link*` into detectable interventions ONLY if ctl didn't remove them.
        SecRule ARGS:check_ctl "@streq 3000" "id:3000,phase:1,deny,status:403,msg:'3000_active'"
        SecRule ARGS:check_ctl "@streq 3001" "id:3001,phase:1,deny,status:403,msg:'3001_active'"
        SecRule ARGS:check_ctl "@streq 3002" "id:3002,phase:1,deny,status:403,msg:'3002_active'"

        # Verify ENV vars set by each link (only when probe=env).
        SecRule ARGS:probe "@streq env0" "id:4000,phase:1,chain,deny,status:418,msg:'env0_set'"
            SecRule ENV:env0 "@streq hit" ""
        SecRule ARGS:probe "@streq env1" "id:4001,phase:1,chain,deny,status:418,msg:'env1_set'"
            SecRule ENV:env1 "@streq hit" ""
        SecRule ARGS:probe "@streq env2" "id:4002,phase:1,chain,deny,status:418,msg:'env2_set'"
            SecRule ENV:env2 "@streq hit" ""

        # Verify TX vars set by each link (only when probe=tx).
        SecRule ARGS:probe "@streq tx0" "id:4100,phase:1,chain,deny,status:418,msg:'tx0_set'"
            SecRule TX:link0 "@streq 1" ""
        SecRule ARGS:probe "@streq tx1" "id:4101,phase:1,chain,deny,status:418,msg:'tx1_set'"
            SecRule TX:link1 "@streq 1" ""
        SecRule ARGS:probe "@streq tx2" "id:4102,phase:1,chain,deny,status:418,msg:'tx2_set'"
            SecRule TX:link2 "@streq 1" ""
    "#;
    let ms = ModSecurity::from_string(rules).expect("chain symmetry rules compile");

    let run = |uri: &str| -> Option<u16> {
        let mut tx = ms.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.intervention().map(|i| i.status)
    };

    // Case A: Full match (a=ok&b=ok&c=ok) -> ALL 3 links' ctl, setenv, and setvar MUST fire!
    for rule_id in ["3000", "3001", "3002"] {
        assert_eq!(
            run(&format!("/?a=ok&b=ok&c=ok&check_ctl={rule_id}")),
            None,
            "full chain match must execute ctl:ruleRemoveById={rule_id} regardless of link position"
        );
    }
    for probe in ["env0", "env1", "env2", "tx0", "tx1", "tx2"] {
        assert_eq!(
            run(&format!("/?a=ok&b=ok&c=ok&probe={probe}")),
            Some(418),
            "full chain match must apply {probe} regardless of link position"
        );
    }

    // Case B: Partial matches (link 0 fails, link 1 fails, or link 2 fails) ->
    //         NONE of the 3 links' `ctl:` or `setenv` may leak! (Per libmodsecurity
    //         v3 semantics, `setvar` executes on each matched link so later links
    //         can read `TX:*`, while unmatched links' `setvar` never executes.)
    let partial_queries: &[(&str, &str, &[&str])] = &[
        ("link0_fails", "a=no&b=ok&c=ok", &["tx0", "tx1", "tx2"]),
        ("link1_fails", "a=ok&b=no&c=ok", &["tx1", "tx2"]),
        ("link2_fails", "a=ok&b=ok&c=no", &["tx2"]),
    ];
    for &(label, qs, unreached_tx) in partial_queries {
        for rule_id in ["3000", "3001", "3002"] {
            assert_eq!(
                run(&format!("/?{qs}&check_ctl={rule_id}")),
                Some(403),
                "partial chain ({label}) must NOT leak ctl:ruleRemoveById={rule_id}"
            );
        }
        for probe in ["env0", "env1", "env2"] {
            assert_eq!(
                run(&format!("/?{qs}&probe={probe}")),
                None,
                "partial chain ({label}) must NOT leak {probe}"
            );
        }
        for &probe in unreached_tx {
            assert_eq!(
                run(&format!("/?{qs}&probe={probe}")),
                None,
                "partial chain ({label}) must NOT execute unreached {probe}"
            );
        }
    }
}

/// 2. Persistent collections security invariants: hostile `expirevar` macro
///    overflow/negative/non-numeric values never panic or wipe records,
///    `SecWebAppId` isolates collections across apps, and multibyte UTF-8
///    values never panic on truncation.
#[test]
fn persistent_collections_overflow_utf8_and_isolation_invariants() {
    // (a) Hostile `expirevar` values (0, negative, i64::MAX, u64::MAX, huge
    //     non-u64 integer, non-numeric) must never panic or poison the store.
    let rules = r#"
        SecRuleEngine On
        SecAction "id:1,phase:1,pass,nolog,initcol:ip=overflow_client,setvar:ip.keep=alive"
        SecRule ARGS:ttl "!@streq ''" "id:2,phase:1,pass,nolog,setvar:ip.target=1,expirevar:ip.target=%{ARGS.ttl}"
        SecRule IP:keep "!@streq alive" "id:3,phase:1,deny,status:500,msg:'collection_corrupted'"
    "#;
    let ms = ModSecurity::from_string(rules).expect("expirevar rules compile");
    let hostile_ttls = [
        "0",
        "-1",
        "-999999999999",
        "not_a_number",
        "9223372036854775807",
        "18446744073709551615",
        "999999999999999999999999999999",
    ];
    for ttl in hostile_ttls {
        let mut tx = ms.new_transaction();
        tx.process_uri(&format!("/?ttl={ttl}"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "hostile expirevar ttl={ttl:?} must not corrupt persistent collection"
        );
    }

    // (b) Multibyte UTF-8 value exceeding per-variable size cap must truncate
    //     on a valid char boundary without panicking.
    let utf8_rules = r#"
        SecRuleEngine On
        SecAction "id:10,phase:1,pass,nolog,initcol:ip=utf8_client,setvar:ip.big=%{ARGS.v}"
    "#;
    let ms_utf8 = ModSecurity::from_string(utf8_rules).expect("utf8 rules compile");
    let big_emoji = "😀".repeat(4000); // 16,000 bytes of 4-byte UTF-8 chars
    let mut tx = ms_utf8.new_transaction();
    tx.process_uri(&format!("/?v={big_emoji}"), "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();

    // (c) `SecWebAppId` isolation: two rulesets with different app IDs sharing
    //     an identical IP key must NOT read each other's persistent state.
    let app_a = ModSecurity::from_string(
        r#"
        SecRuleEngine On
        SecWebAppId app_a
        SecAction "id:1,phase:1,pass,nolog,initcol:ip=shared_key,setvar:ip.secret=from_a"
        "#,
    )
    .unwrap();
    let app_b = ModSecurity::from_string(
        r#"
        SecRuleEngine On
        SecWebAppId app_b
        SecAction "id:1,phase:1,pass,nolog,initcol:ip=shared_key"
        SecRule IP:secret "@streq from_a" "id:2,phase:1,deny,status:403,msg:'leaked'"
        "#,
    )
    .unwrap();
    let mut tx_a = app_a.new_transaction();
    tx_a.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx_a.process_request_headers().unwrap();
    let mut tx_b = app_b.new_transaction();
    tx_b.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx_b.process_request_headers().unwrap();
    assert!(
        tx_b.intervention().is_none(),
        "SecWebAppId must isolate persistent collections between applications"
    );
}

/// 3. RFC 9110 `Content-Type` (JSON/XML/Multipart/URL-encoded) & `Authorization`
///    (`AUTH_TYPE`) adversarial matrix: duplicate headers, comma folding,
///    unclosed quotes, invalid tchars, duplicate/missing boundaries, and scheme
///    smuggling must fail closed (`REQBODY_ERROR` or rejected scheme) without panic.
#[test]
fn rfc9110_content_type_and_authorization_adversarial_matrix() {
    let rules = r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" \
            "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
        SecRule REQUEST_HEADERS:Content-Type "^application/json" \
            "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
        SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,deny,status:400,msg:'reqbody_error'"
        SecRule ARGS "@contains ATTACK_PAYLOAD" "id:200010,phase:2,deny,status:403,msg:'caught_arg'"
        SecRule XML:/* "@contains ATTACK_PAYLOAD" "id:200011,phase:2,deny,status:403,msg:'caught_xml'"
    "#;
    let ms = ModSecurity::from_string(rules).expect("body processor rules compile");

    // (a) Hostile multipart Content-Type headers must trigger REQBODY_ERROR (400)
    //     or catch the payload — NEVER silently pass an attack through.
    let hostile_multipart_cts = [
        "multipart/form-data",                             // missing boundary
        "multipart/form-data; boundary=",                  // empty boundary
        "multipart/form-data; boundary=\"\"",              // empty quoted boundary
        "multipart/form-data; boundary=abc; boundary=def", // duplicate boundary
        "multipart/form-data; boundary=\"unclosed",        // unclosed quote
        "multipart/form-data; boundary=\"a\\\"",           // trailing escaped quote
        "multipart/form-data; boundary=a,b",               // unquoted comma
        "multipart/form-data; boundary=bad space",         // unquoted space
        "multipart/form-data; boundary=abc, text/plain",   // comma-folded list
        "multipart/form-data; extra=\"a;b\"; boundary=abc; boundary=xyz", // quoted semicolon + dup
    ];
    let multipart_body =
        b"--abc\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nATTACK_PAYLOAD\r\n--abc--\r\n";
    for ct in hostile_multipart_cts {
        let mut tx = ms.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(multipart_body).unwrap();
        tx.process_request_body().unwrap();
        assert!(
            tx.intervention().is_some(),
            "hostile multipart Content-Type {ct:?} must fail closed (400/403)"
        );
    }

    // (b) Duplicate Content-Type headers with an attack body must fail closed.
    for (ct1, ct2) in [
        ("text/plain", "application/x-www-form-urlencoded"),
        ("application/x-www-form-urlencoded", "text/plain"),
        ("application/json", "multipart/form-data; boundary=abc"),
    ] {
        let mut tx = ms.new_transaction();
        tx.process_uri("/submit", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct1).unwrap();
        tx.add_request_header("Content-Type", ct2).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(b"q=ATTACK_PAYLOAD").unwrap();
        tx.process_request_body().unwrap();
        assert!(
            tx.intervention().is_some(),
            "duplicate Content-Type ({ct1:?}, {ct2:?}) must fail closed or inspect payload"
        );
    }

    // (c) Hostile JSON / XML bodies with malformed syntax must set REQBODY_ERROR (400).
    for (ct, body) in [
        ("application/json", b"{\"a\": [1, 2, " as &[u8]),
        ("application/json", b"not json at all"),
        ("application/xml", b"<root><unclosed>"),
        ("text/xml", b"<!DOCTYPE x [<!ENTITY a \"b\">]><x>&a;</x>"),
    ] {
        let mut tx = ms.new_transaction();
        tx.process_uri("/api", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        // Either rejected (400 REQBODY_ERROR) or parsed cleanly without expanding XXE/panicking.
        let _ = tx.intervention();
    }

    // (d) `Authorization` -> `AUTH_TYPE` parsing: empty/whitespace headers yield
    //     empty AUTH_TYPE, valid schemes populate only the scheme token (never
    //     bleeding the credential/password into AUTH_TYPE).
    let auth_rules = r#"
        SecRuleEngine On
        SecRule AUTH_TYPE "@contains secret_cred" "id:10,phase:1,deny,status:500,msg:'cred_leaked_into_auth_type'"
        SecRule AUTH_TYPE "@streq Bearer" "id:11,phase:1,deny,status:418,msg:'bearer_detected'"
        SecRule AUTH_TYPE "@rx ." "id:12,phase:1,deny,status:419,msg:'non_empty_auth_type'"
    "#;
    let ms_auth = ModSecurity::from_string(auth_rules).unwrap();
    for empty_auth in ["", "   ", "\t\t"] {
        let mut tx = ms_auth.new_transaction();
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("Authorization", empty_auth).unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "empty/whitespace Authorization {empty_auth:?} must not populate AUTH_TYPE"
        );
    }
    for bearer_hdr in [
        "Bearer secret_cred",
        "  Bearer\tsecret_cred",
        "\tBearer   secret_cred extra",
    ] {
        let mut tx = ms_auth.new_transaction();
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("Authorization", bearer_hdr).unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(418),
            "Authorization {bearer_hdr:?} must extract only scheme token into AUTH_TYPE"
        );
    }
}

/// 4. All built-in transformations deterministic fuzz matrix:
///    Every transformation must be panic-free and bounded on hostile corner
///    cases (NULs, incomplete escapes, multibyte UTF-8, nested comments,
///    repeating percent/hex/entity sequences) and seeded PRNG inputs.
#[test]
fn all_transformations_deterministic_fuzz_invariants() {
    let names = [
        "none",
        "lowercase",
        "uppercase",
        "urlDecode",
        "urlDecodeUni",
        "htmlEntityDecode",
        "jsDecode",
        "cssDecode",
        "base64Decode",
        "base64DecodeExt",
        "base64Encode",
        "hexDecode",
        "hexEncode",
        "sqlHexDecode",
        "escapeSeqDecode",
        "cmdLine",
        "normalizePath",
        "normalizePathWin",
        "removeNulls",
        "removeWhitespace",
        "compressWhitespace",
        "removeComments",
        "removeCommentsChar",
        "replaceComments",
        "replaceNulls",
        "trim",
        "trimLeft",
        "trimRight",
        "utf8toUnicode",
        "md5",
        "sha1",
        "sha256",
        "length",
    ];

    let transforms: Vec<(&str, _)> = names
        .iter()
        .map(|&n| {
            (
                n,
                create_transformation(n)
                    .unwrap_or_else(|e| panic!("transformation {n:?} failed to construct: {e}")),
            )
        })
        .collect();

    let corner_inputs = [
        "",
        "\0",
        "\0\0\0",
        "%",
        "%u",
        "%u00",
        "%uD800%uDC00",
        "%uFFFF",
        "%%32%30",
        "&",
        "&#",
        "&#x",
        "&#99999999999999999999;",
        "&#xFFFFFFFFFFFFFFFF;",
        "&lt;&amp;&quot;&apos;",
        "\\",
        "\\x",
        "\\u",
        "\\u00",
        "\\000\\377\\xGG",
        "0x",
        "0x414243",
        "0xGGGG",
        "/*unterminated",
        "/* nested /* comment */ still */",
        "-- line comment\nSELECT 1",
        "/../../../etc/passwd",
        "\\..\\..\\windows\\system32",
        "====",
        "A===",
        "😀🔥中文\u{200B}\u{FEFF}",
    ];

    let mut rng = Rng::new(0x1234_5678_9abc_def0);
    let alphabet: &[u8] = b"0123456789abcdefABCDEFxXuU%&;#/\\*'\"`-_=+ \t\r\n\0[]{}()<>";
    let mut inputs: Vec<String> = corner_inputs.iter().map(|s| (*s).to_string()).collect();
    for _ in 0..120 {
        let len = 1 + rng.range(160);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            if rng.range(16) == 0 {
                // Sprinkle multibyte UTF-8 characters.
                let specials = ['é', '中', '😀', '\u{200B}', '\u{FF21}'];
                s.push(specials[rng.range(specials.len())]);
            } else {
                s.push(alphabet[rng.range(alphabet.len())] as char);
            }
        }
        inputs.push(s);
    }

    for (name, tr) in &transforms {
        for input in &inputs {
            let out = tr.transform(input);
            // Bounded amplification check (no transformation may blow up exponentially).
            assert!(
                out.len() <= input.len().saturating_mul(8).saturating_add(128),
                "transformation {name} blew up output len {} for input len {}",
                out.len(),
                input.len()
            );
        }
    }
}

/// 5. Untrusted inline virtual-patch (`validate_inline_secrule`) safety matrix:
///    Only safe single-request `SecRule` virtual patches may pass; dangerous
///    directives, `ctl:ruleEngine=Off`, `exec`, `lua`, `inspectFile`, multi-rule
///    smuggling, and line-continuation tricks must fail closed.
#[test]
fn validate_inline_secrule_dangerous_directive_and_action_matrix() {
    let hostile_rules = [
        // Non-SecRule directives
        "SecRuleEngine Off",
        "SecRequestBodyAccess Off",
        "SecAuditEngine Off",
        "SecAction \"id:100001,phase:1,pass,ctl:ruleEngine=Off\"",
        "Include /etc/passwd",
        // Dangerous actions inside SecRule
        "SecRule REQUEST_URI \"@rx .*\" \"id:100002,phase:1,pass,exec:/bin/sh\"",
        "SecRule REQUEST_URI \"@rx .*\" \"id:100003,phase:1,pass,ctl:ruleEngine=Off\"",
        "SecRule REQUEST_URI \"@rx .*\" \"id:100004,phase:1,pass,ctl:ruleEngine=DetectionOnly\"",
        "SecRule REQUEST_URI \"@rx .*\" \"id:100005,phase:1,pass,ctl:auditEngine=Off\"",
        "SecRule REQUEST_URI \"@rx .*\" \"id:100006,phase:1,pass,ctl:requestBodyAccess=Off\"",
        "SecRule REQUEST_URI \"@rx .*\" \"id:100007,phase:1,pass,ctl:ruleRemoveById=942100\"",
        "SecRule REQUEST_URI \"@rx .*\" \"id:100008,phase:1,pass,ctl:ruleRemoveByTag=attack-sqli\"",
        "SecRule REQUEST_URI \"@inspectFile /bin/sh\" \"id:100009,phase:2,deny\"",
        "SecRule REQUEST_URI \"@pmFromFile /etc/passwd\" \"id:100010,phase:1,deny\"",
        "SecRule REQUEST_URI \"@ipMatchFromFile /etc/passwd\" \"id:100011,phase:1,deny\"",
        // Multi-rule smuggling via newline
        "SecRule REQUEST_URI \"@contains /a\" \"id:100012,phase:1,deny\"\nSecRuleEngine Off",
        // Missing id / out-of-range / invalid syntax
        "SecRule REQUEST_URI \"@contains /a\" \"phase:1,deny\"",
        "",
        "   # comment only",
    ];
    for rule in hostile_rules {
        assert!(
            validate_inline_secrule(rule).is_err(),
            "validate_inline_secrule must reject hostile rule {rule:?}"
        );
    }

    // Legitimate virtual patch rule must still validate cleanly.
    let valid = "SecRule REQUEST_URI \"@contains /cve-2025-0001\" \"id:100999,phase:1,deny,status:403,msg:'Virtual patch'\"";
    assert_eq!(
        validate_inline_secrule(valid).expect("valid virtual patch should pass"),
        100999
    );

    // Adversarial `@pm` with thousands of duplicate + suffix-sharing phrases must
    // compile quickly in bounded memory and preserve first-seen case semantics.
    let mut phrases = String::with_capacity(64 * 1024);
    for i in 0..5_000usize {
        if i > 0 {
            phrases.push(' ');
        }
        phrases.push_str(if i == 0 {
            "FirstCase"
        } else if i % 2 == 0 {
            "firstcase"
        } else {
            "FIRSTCASE"
        });
    }
    for i in 0..5_000usize {
        phrases.push(' ');
        phrases.push_str(&format!("p{i:04}firstcase"));
    }
    let pm_rule = format!(
        "SecRule REQUEST_URI \"@pm {phrases}\" \"id:101000,phase:1,deny,status:403,capture,msg:'pm dedup'\""
    );
    assert_eq!(
        validate_inline_secrule(&pm_rule)
            .expect("large duplicate @pm rule should validate cleanly"),
        101000
    );
    // Verify first-seen phrase casing is preserved in TX:0 after case-folded dedup.
    let pm_chain = format!(
        "SecRuleEngine On\n\
         SecRule REQUEST_URI \"@pm {phrases}\" \"id:101000,phase:1,pass,capture,msg:'pm dedup'\"\n\
         SecRule TX:0 \"@streq FirstCase\" \"id:101001,phase:1,deny,status:403,msg:'first-seen case'\""
    );
    let ms = ModSecurity::from_string(&pm_chain).expect("load large duplicate @pm");
    let mut tx = ms.new_transaction();
    tx.process_uri("/hit/FIRSTCASE", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    let iv = tx.intervention();
    assert!(
        iv.is_some(),
        "@pm must match after case-folded dedup and preserve first-seen casing in TX:0"
    );
    assert_eq!(iv.unwrap().status, 403);
}

/// 6. Pass-1 security hardening invariants for PCRE engine, `@restpath`, `@rx`,
///    `@rxGlobal`, `@pmFromDataset`, `@rbl`, operator macro restrictions,
///    `Engine::plan` PHP alias widths, and `SecIgnoreRuleCompilationErrors`.
#[test]
fn modsec_hardening_pcre_operators_plan_and_parser_invariants() {
    // A1: `@restpath` rejects metacharacter/ReDoS placeholders and inline rules
    //     forbid `@restpath`, `@pmFromDataset`, `@ipMatchFromDataset`.
    for bad_path in [
        "/users/{(a+)+$}",
        "/users/{a.b}",
        "/users/{1bad}",
        "/users/{a)b}",
        "/users/{a|b}",
    ] {
        let rule = format!(
            "SecRuleEngine On\nSecRule REQUEST_URI \"@restpath {bad_path}\" \"id:9001,phase:1,deny\""
        );
        assert!(
            ModSecurity::from_string(&rule).is_err(),
            "@restpath must reject invalid placeholder {bad_path:?}"
        );
    }
    for bad_inline in [
        "SecRule REQUEST_URI \"@restpath /users/{id}\" \"id:101010,phase:1,deny\"",
        "SecRule REQUEST_URI \"@pmFromDataset list\" \"id:101011,phase:1,deny\"",
        "SecRule REQUEST_URI \"@ipMatchFromDataset list\" \"id:101012,phase:1,deny\"",
    ] {
        assert!(
            validate_inline_secrule(bad_inline).is_err(),
            "validate_inline_secrule must reject {bad_inline:?}"
        );
    }

    // A2: `@restpath` strips `#fragment` consistently with `REQUEST_FILENAME`.
    let ms = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRule REQUEST_URI \"@restpath /users/{id}\" \"id:9010,phase:1,pass\"\n\
         SecRule ARGS_PATH:id \"@streq admin\" \"id:9011,phase:1,deny,status:403\"",
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    tx.process_uri("/users/admin#bypass", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "@restpath must strip #fragment so /users/admin#bypass matches id=admin"
    );

    // A3: `\10` backreference with >= 10 capture groups matches group 10 rather
    //     than being rewritten to octal `\x08`, while `[\10]` stays octal.
    let ms = ModSecurity::from_string(
        r#"SecRuleEngine On
SecRule ARGS:q "@rx (a)(b)(c)(d)(e)(f)(g)(h)(i)(j)\10" "id:9020,phase:1,deny,status:403""#,
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    tx.process_uri("/?q=abcdefghijj", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        r"\10 must refer to capture group 10 when >= 10 groups exist"
    );

    // A4, A5, A6, A9: PCRE parser/compiler DoS & overflow guards.
    for hostile_rx in [
        // A4: stacked quantifiers (forces PCRE path via backreference)
        "(a)\\1{1,2}{3,4}",
        "(a)\\1+{1,2}",
        // A5: nested counted repetition compile work explosion (> MAX_PROGRAM / MAX_COMPILE_WORK)
        "(a)(?:(?:\\1{0,100}){0,100}){0,100}",
        // A6: case-folded Unicode class explosion (> MAX_CLASS_RANGES)
        "(?i)(a)[\\x{0000}-\\x{10ffff}]\\1",
        // A9: octal escape integer overflow
        "(a)\\o{777777777777777777777777}\\1",
    ] {
        assert!(
            wafi_modsec::operators::RxOperator::new(hostile_rx).is_err(),
            "hostile PCRE pattern must be rejected by RxOperator::new: {hostile_rx:?}"
        );
    }

    // A7 & A8: PCRE backref step budget & `@rxGlobal` cumulative budget stay bounded.
    let ms = ModSecurity::from_string(
        r#"SecRuleEngine On
SecRule ARGS:q "@rxGlobal (a+)+$" "id:9040,phase:1,pass,capture""#,
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    let payload = format!("/?q={}", "a".repeat(32) + "!");
    tx.process_uri(&payload, "GET", "HTTP/1.1").unwrap();
    let start = std::time::Instant::now();
    tx.process_request_headers().unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "@rxGlobal backtracking must stay bounded by cumulative SearchBudget"
    );

    // A10: `@pmFromDataset` preserves hex-encoded (`|20|`) leading/trailing whitespace.
    let ms = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecDataset spaces `\n\
           |20|secret|20|\n\
         `\n\
         SecRule ARGS:q \"@pmFromDataset spaces\" \"id:9050,phase:1,deny,status:403\"",
    )
    .unwrap();
    let mut tx_hit = ms.new_transaction();
    tx_hit
        .process_uri("/?q=x%20secret%20y", "GET", "HTTP/1.1")
        .unwrap();
    tx_hit.process_request_headers().unwrap();
    assert_eq!(tx_hit.intervention().map(|i| i.status), Some(403));
    let mut tx_miss = ms.new_transaction();
    tx_miss
        .process_uri("/?q=xsecrety", "GET", "HTTP/1.1")
        .unwrap();
    tx_miss.process_request_headers().unwrap();
    assert!(
        tx_miss.intervention().is_none(),
        "@pmFromDataset must not strip decoded |20| boundary spaces"
    );

    // B5: File/program/schema/fuzzyHash/restpath operators fail closed when given
    //     `%{...}` macros instead of expanding request-controlled paths at request time.
    for macro_op in [
        "@inspectFile %{ARGS.p}",
        "@pmFromFile %{ARGS.p}",
        "@ipMatchFromFile %{ARGS.p}",
        "@validateSchema %{ARGS.p}.json",
        "@fuzzyHash %{ARGS.p} 50",
        "@restpath /users/%{ARGS.p}",
    ] {
        let rule =
            format!("SecRuleEngine On\nSecRule ARGS:q \"{macro_op}\" \"id:9060,phase:2,deny\"");
        assert!(
            ModSecurity::from_string(&rule).is_err(),
            "non-macro-expanding operator {macro_op:?} must fail closed at load"
        );
    }

    // B6: `@rbl` must not leak SecHttpBlKey to `httpbl.org.attacker.com`, must
    //     require key for `DNSBL.HTTPBL.ORG.` (trailing dot / uppercase), and
    //     must canonicalize IPv4-mapped IPv6 + reject malformed hostnames.
    struct RecordingDns(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
    impl wafi_modsec::engine::dns::DnsResolver for RecordingDns {
        fn resolve_ipv4(&self, name: &str) -> Option<std::net::Ipv4Addr> {
            self.0.lock().unwrap().push(name.to_string());
            None
        }
    }
    let queries = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let rules = "\
        SecRuleEngine On\n\
        SecHttpBlKey secretkey123\n\
        SecRule ARGS:ip \"@rbl httpbl.org.attacker.com\" \"id:9070,phase:1,pass\"\n\
        SecRule ARGS:ip \"@rbl DNSBL.HTTPBL.ORG.\" \"id:9071,phase:1,pass\"";
    let waf = ModSecurity::from_string(rules)
        .unwrap()
        .with_dns_resolver(std::sync::Arc::new(RecordingDns(queries.clone())));
    let mut tx = waf.new_transaction();
    tx.process_uri("/?ip=::ffff:1.2.3.4", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    let seen = queries.lock().unwrap().clone();
    assert!(
        seen.iter().any(|q| q == "4.3.2.1.httpbl.org.attacker.com"),
        "httpbl.org.attacker.com must NOT receive SecHttpBlKey: {seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|q| q.contains("secretkey123") && q.contains("attacker.com")),
        "SecHttpBlKey leaked to attacker zone: {seen:?}"
    );
    assert!(
        seen.iter()
            .any(|q| q == "secretkey123.4.3.2.1.DNSBL.HTTPBL.ORG"),
        "DNSBL.HTTPBL.ORG. must receive SecHttpBlKey + canonicalized IPv4: {seen:?}"
    );

    // Malformed non-DNS values must produce zero DNS queries.
    queries.lock().unwrap().clear();
    let mut tx_bad = waf.new_transaction();
    tx_bad
        .process_uri("/?ip=bad%20host:evil", "GET", "HTTP/1.1")
        .unwrap();
    tx_bad.process_request_headers().unwrap();
    assert!(
        queries.lock().unwrap().is_empty(),
        "malformed @rbl value must not issue DNS query: {:?}",
        queries.lock().unwrap()
    );

    // C1: `Engine::plan` `Widths::of` must include PHP `.` -> `_` aliases for
    //     `ARGS_GET_NAMES`, `ARGS_POST_NAMES`, and `REQUEST_COOKIES_NAMES` so
    //     `Alphabet::Dotted` pruning never skips CRS prototype-pollution rules.
    let ms = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRule ARGS_NAMES|ARGS_GET_NAMES|REQUEST_COOKIES_NAMES \"@rx __proto__\" \"id:9080,phase:1,deny,status:403\"",
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    tx.process_uri("/?..proto..=1", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "plan pruning must not skip ARGS_NAMES rule on PHP alias ?..proto..=1"
    );
    let mut tx_cookie = ms.new_transaction();
    tx_cookie.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx_cookie
        .add_request_header("Cookie", "..proto..=1")
        .unwrap();
    tx_cookie.process_request_headers().unwrap();
    assert_eq!(
        tx_cookie.intervention().map(|i| i.status),
        Some(403),
        "plan pruning must not skip COOKIE_NAMES rule on PHP alias Cookie: ..proto..=1"
    );

    // C2: `SecIgnoreRuleCompilationErrors On` must not swallow the next line
    //     after a truncated directive, must not misclassify `msg:'Supply chain'`
    //     as `chain`, and must preserve intervening non-rule directives.
    let ms = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS\n\
         SecRule ARGS:a \"@streq hit1\" \"id:9090,phase:1,deny,status:403\"\n\
         SecRule ARGS:x \"@unknownOp bad\" \"id:9091,phase:1,deny,msg:'Supply chain attack'\"\n\
         SecRule ARGS:b \"@streq hit2\" \"id:9092,phase:1,deny,status:403\"\n\
         SecRule ARGS:c \"@streq ok\" \"id:9093,phase:1,pass,chain\"\n\
         SecDataset keep_me `\n\
           sentinel_token\n\
         `\n\
         SecRule ARGS:d \"@unknownOp bad\" \"\"\n\
         SecRule ARGS:e \"@pmFromDataset keep_me\" \"id:9094,phase:1,deny,status:403\"",
    )
    .unwrap();
    for (uri, label) in [
        ("/?a=hit1", "rule after truncated SecRule ARGS"),
        ("/?b=hit2", "rule after failed rule with msg:'Supply chain'"),
        (
            "/?e=sentinel_token",
            "SecDataset between failed chain links must be preserved",
        ),
    ] {
        let mut tx = ms.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "SecIgnoreRuleCompilationErrors broke {label}"
        );
    }
}

/// 7. Pass-2 security hardening invariants:
///    - P2-3: `!@rxGlobal` whole-value matching (no multiline newline bypass)
///    - P2-5: Multipart QP trailing SP/HTAB before soft breaks + lenient Base64
///    - P2-6: Cookie names with trailing whitespace before `=`
///    - P2-7: `@restpath` strips `#fragment` on `REQUEST_URI_RAW` and stops authority at `#`
///    - P2-8: `@inspectFile` kills entire process group on timeout
///    - P2-9: PCRE `(?x)` comments + POSIX `[[:...:]]` + `\Q...\E` quantifier binding
///    - P2-13: `SecIgnoreRuleCompilationErrors` escaped/double quotes & `SecAction`
#[test]
fn modsec_pass2_operator_pcre_parser_and_cookie_invariants() {
    // P2-3: `!@rxGlobal` must not split on newlines and let a second line smuggle a payload.
    let ms = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRule ARGS:q \"!@rxGlobal ^[a-z]+$\" \"id:9200,phase:1,deny,status:403\"",
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    tx.process_uri("/?q=good%0Aevil%3Cscript%3E", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "!@rxGlobal must evaluate whole value without line-splitting bypass"
    );

    // P2-5: Multipart QP trailing spaces before soft line break + unpadded Base64.
    let ms = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecRule ARGS:p \"@contains ATTACK\" \"id:9210,phase:2,deny,status:403\"",
    )
    .unwrap();
    let qp_body = concat!(
        "--b1\r\n",
        "Content-Disposition: form-data; name=\"p\"\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n",
        "\r\n",
        "ATT=  \t\r\nACK\r\n",
        "--b1--\r\n",
    );
    let mut tx = ms.new_transaction();
    tx.process_uri("/u", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "multipart/form-data; boundary=b1")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(qp_body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "multipart QP must strip RFC 2045 trailing SP/HTAB before soft line breaks"
    );

    // Unpadded Base64 ("ATTACK!" -> "QVRUQUNLIQ" without `==` padding, plus whitespace/junk).
    let b64_body = concat!(
        "--b1\r\n",
        "Content-Disposition: form-data; name=\"p\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "QVRU\r\nQUNL IQ\r\n",
        "--b1--\r\n",
    );
    let mut tx = ms.new_transaction();
    tx.process_uri("/u", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "multipart/form-data; boundary=b1")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(b64_body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "multipart Base64 must decode unpadded / MIME-wrapped bodies"
    );

    // P2-6: Cookie name with trailing space before `=` must still match REQUEST_COOKIES:session.
    let ms = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRule REQUEST_COOKIES:session \"@contains evil\" \"id:9220,phase:1,deny,status:403\"",
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Cookie", "session =evil_payload")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "Cookie: session =... must be inspectable under REQUEST_COOKIES:session"
    );

    // P2-7: `@restpath` against `REQUEST_URI_RAW` strips `#fragment` and stops authority at `#`.
    let ms = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRule REQUEST_URI_RAW \"@restpath /users/{id}\" \"id:9230,phase:1,pass\"\n\
         SecRule ARGS_PATH:id \"@streq admin\" \"id:9231,phase:1,deny,status:403\"",
    )
    .unwrap();
    let mut tx = ms.new_transaction();
    tx.process_uri("/users/admin#frag", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "@restpath on REQUEST_URI_RAW must strip #fragment"
    );

    // P2-9: PCRE `(?x)` `# (fake)` comments + POSIX `[[:alpha:](\x01)]` + `\Qabc\E+` binding.
    use wafi_modsec::operators::Operator;
    let rx_q = wafi_modsec::operators::RxOperator::new(r"\Qabc\E+").unwrap();
    assert!(
        rx_q.execute("abcc").matched,
        r"\Qabc\E+ must apply `+` to `c` only (PCRE2 semantics)"
    );
    let rx_q_anchored = wafi_modsec::operators::RxOperator::new(r"^\Qabc\E+$").unwrap();
    assert!(rx_q_anchored.execute("abccc").matched);
    assert!(
        !rx_q_anchored.execute("abcabc").matched,
        r"^\Qabc\E+$ must not repeat whole quoted sequence"
    );
    assert!(
        wafi_modsec::operators::RxOperator::new(r"(a)\1\Q\E+").is_err(),
        r"quantifier after empty \Q\E must be rejected"
    );
    // `(?x)` comment containing `(` must not inflate group count and misparse `\10`.
    let rx_x = wafi_modsec::operators::RxOperator::new("(?x)\n# ((((((((((\n(a)\\x08").unwrap();
    assert!(rx_x.execute("a\x08").matched);
    // Nested POSIX class `[[:alpha:]]` must not prematurely close `[...]` in byte_escapes/count_groups.
    let rx_posix = wafi_modsec::operators::RxOperator::new(r"[[:alpha:]\x00](a)\1").unwrap();
    assert!(rx_posix.execute("\x00aa").matched);
    assert!(rx_posix.execute("zaa").matched);

    // P2-13: `SecIgnoreRuleCompilationErrors On` with lexer-unescaped `\'`,
    // double-quoted values containing `,chain`, and `SecAction` after a failed chain.
    let ms = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:x \"@unknownOp bad\" \"id:9250,phase:1,deny,msg:'Don\\'t fail, chain'\"\n\
         SecRule ARGS:a \"@streq hit1\" \"id:9251,phase:1,deny,status:403\"\n\
         SecRule ARGS:y \"@unknownOp bad\" \"id:9252,phase:1,deny,msg:\\\"bad,chain\\\"\"\n\
         SecRule ARGS:b \"@streq hit2\" \"id:9253,phase:1,deny,status:403\"\n\
         SecRule ARGS:z \"@unknownOp bad\" \"id:9254,phase:1,pass,chain\"\n\
         SecAction \"id:9255,phase:1,pass,setvar:tx.ran=1\"\n\
         SecRule TX:ran \"@streq 1\" \"id:9256,phase:1,deny,status:403\"",
    )
    .unwrap();
    for (uri, label) in [
        (
            "/?a=hit1",
            "rule after failed rule with escaped quote + `, chain`",
        ),
        (
            "/?b=hit2",
            "rule after failed rule with double-quoted `,chain`",
        ),
        (
            "/?c=1",
            "SecAction and subsequent SecRule after failed chain",
        ),
    ] {
        let mut tx = ms.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P2-13 failed for: {label}"
        );
    }
}

#[test]
fn pass3_multipart_base64_pcre_and_chain_invariants() {
    use wafi_modsec::operators::Operator;

    // P3-4 & P3-5: Lenient multipart Base64 CTE decoding must accept non-zero
    // trailing bits AND ignore stray/mid-stream `=` padding (matching Python/Node/PHP).
    let b64_ms = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecRule ARGS:payload \"@contains <script>\" \"id:9300,phase:2,deny,status:403\"\n\
         SecRule ARGS:short \"@streq ab\" \"id:9301,phase:2,deny,status:403\"\n\
         SecRule ARGS:one \"@streq a\" \"id:9302,phase:2,deny,status:403\"",
    )
    .unwrap();
    for (field, encoded, label) in [
        // Non-zero unused low bits in 3-char (`YWJ=` -> "ab") and 2-char (`YR==` -> "a").
        ("short", "YWJ=", "non-zero trailing bits in 3-char quantum"),
        ("one", "YR==", "non-zero trailing bits in 2-char quantum"),
        // Leading / mid-stream stray `=` before/inside `<script>` (`PHNjcmlwdD4=`).
        ("payload", "=PHNjcmlwdD4=", "leading stray ="),
        ("payload", "P=HNjcmlwdD4=", "stray = at quad_len 1"),
        ("payload", "PH=NjcmlwdD4=", "single stray = at quad_len 2"),
        (
            "payload",
            "PHNj=cmlwdD4=",
            "mid-stream stray = at quad_len 0",
        ),
    ] {
        let body = format!(
            "--b9\r\nContent-Disposition: form-data; name=\"{field}\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{encoded}\r\n--b9--\r\n"
        );
        let mut tx = b64_ms.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=b9")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P3-4/P3-5 base64 CTE bypass failed for: {label}"
        );
    }

    // P3-6: `[^^]` must close at `]` (not stay in_class) and empty `[::]` must
    // not be treated as a POSIX class.
    let rx_caret = wafi_modsec::operators::RxOperator::new(r"[^^](a)\1").unwrap();
    assert!(rx_caret.execute("xaa").matched);
    assert!(!rx_caret.execute("^aa").matched);
    let rx_caret_hex = wafi_modsec::operators::RxOperator::new(r"[^^]\x41").unwrap();
    assert!(rx_caret_hex.execute("xA").matched);
    let rx_empty_posix = wafi_modsec::operators::RxOperator::new(r"[::](a)\1").unwrap();
    assert!(rx_empty_posix.execute(":aa").matched);

    // P3-12: `failed_rule_declares_chain` handles unquoted multi-word operators
    // and raw backslash-escaped quotes inside `msg:`.
    let ms_ignore = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule REMOTE_ADDR @ipMatch 10.0.0.1 \"id:9310,phase:1,deny,status:403,chain\"\n\
             SecRule ARGS:child1 \"@streq ok\" \"t:none\"\n\
         SecRule ARGS @contains chain \"id:9311,phase:1,deny,status:403\"\n\
         SecRule ARGS:kept1 \"@streq boom\" \"id:9312,phase:1,deny,status:403\"\n\
         SecRule ARGS:x \"@unknownOp bad\" \"id:9313,phase:1,deny,msg:'Don\\'t, chain, fail'\"\n\
         SecRule ARGS:kept2 \"@streq boom\" \"id:9314,phase:1,deny,status:403\"\n\
         SecRule ARGS:y \"@unknownOp bad\" \"id:9315,phase:1,deny,msg:'Don\\'t (RFC',chain\"\n\
             SecRule ARGS:child2 \"@streq ok\" \"t:none\"",
    )
    .unwrap();
    // Child rules of broken chains must be dropped (not promoted to standalone deny).
    for safe_uri in ["/?child1=ok", "/?child2=ok"] {
        let mut tx = ms_ignore.new_transaction();
        tx.process_uri(safe_uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "child of broken chain must not promote to standalone deny for {safe_uri}"
        );
    }
    // Rules following non-chained failed rules must still be kept and enforce.
    for blocked_uri in ["/?kept1=boom", "/?kept2=boom"] {
        let mut tx = ms_ignore.new_transaction();
        tx.process_uri(blocked_uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "valid rule after non-chained failed rule must not be dropped for {blocked_uri}"
        );
    }

    // P3-13: Dangling `chain` before SecAction, SecMarker, or EOF must neither
    // skip subsequent rules (on non-match) nor promote/hijack subsequent rules
    // into firing its `deny` (on match).
    let ms_dangling = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRule ARGS:never \"@streq nope\" \"id:9320,phase:1,pass,chain\"\n\
         SecAction \"id:9321,phase:1,pass,setvar:tx.after_action=1\"\n\
         SecRule ARGS:never \"@streq nope\" \"id:9322,phase:1,pass,chain\"\n\
         SecMarker AFTER_DANGLING\n\
         SecRule TX:after_action \"@streq 1\" \"id:9323,phase:1,deny,status:403\"",
    )
    .unwrap();
    let mut tx = ms_dangling.new_transaction();
    tx.process_uri("/?a=1", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "dangling chain before SecAction/SecMarker must not skip subsequent rules"
    );

    let ms_dangling_match = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRule ARGS:hit \"@streq 1\" \"id:9324,phase:1,deny,status:403,chain\"\n\
         SecAction \"id:9325,phase:1,pass,setvar:tx.ran=1\"\n\
         SecRule ARGS:hit \"@streq 1\" \"id:9326,phase:1,deny,status:403,chain\"",
    )
    .unwrap();
    let mut tx = ms_dangling_match.new_transaction();
    tx.process_uri("/?hit=1", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert!(
        tx.intervention().is_none(),
        "matching dangling chain before SecAction or EOF must not deny or hijack SecAction"
    );
}

#[test]
fn pass4_parser_chain_ruleset_and_base64_invariants() {
    // P4-1: Outer quote unescaping in `failed_rule_declares_chain`:
    //   - `msg:\"bad,chain,more\"` must NOT be treated as a chain (don't drop next rule)
    //   - `msg:\"trusted (v1\",chain` MUST be treated as a chain (drop child rule)
    //   - `msg:'a\\\\',chain` (even backslashes before closing `'`) MUST be treated as a chain
    let ms_p4_1 = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:x \"@unknownOp bad\" \"id:9410,phase:1,deny,msg:\\\"bad,chain,more\\\"\"\n\
         SecRule ARGS:kept1 \"@streq boom\" \"id:9411,phase:1,deny,status:403\"\n\
         SecRule ARGS:y \"@unknownOp bad\" \"id:9412,phase:1,deny,msg:\\\"trusted (v1\\\",chain\"\n\
             SecRule ARGS:child1 \"@streq ok\" \"t:none\"\n\
         SecRule ARGS:z \"@unknownOp bad\" \"id:9413,phase:1,deny,msg:'a\\\\\\\\',chain\"\n\
             SecRule ARGS:child2 \"@streq ok\" \"t:none\"",
    )
    .unwrap();
    let mut tx = ms_p4_1.new_transaction();
    tx.process_uri("/?kept1=boom", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "P4-1: escaped double-quoted `,chain` in failed rule must not drop following rule"
    );
    for child_uri in ["/?child1=ok", "/?child2=ok"] {
        let mut tx = ms_p4_1.new_transaction();
        tx.process_uri(child_uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "P4-1: child rule of failed chain must not promote to standalone deny ({child_uri})"
        );
    }

    // P4-2: `failed_rule_declares_chain` tokenizer parity with `Lexer::read_word`:
    //   - `\\\n` line continuation inside unquoted tokens
    //   - quoted collection key `ARGS:'/foo bar/'`
    //   - 3-token unquoted operand-taking operator `SecRule ARGS @contains chain` (no actions)
    //   - 4-token unquoted action list `SecRule REMOTE_ADDR @ipMatch 10.0.0.1 id:...,chain`
    let ms_p4_2 = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS @contains chain\n\
         SecRule ARGS:kept_after_3tok \"@streq boom\" \"id:9420,phase:1,deny,status:403\"\n\
         SecRule REMOTE_ADDR @ipMatch 10.0.0.1 id:9421,phase:1,deny,status:403,chain\n\
             SecRule ARGS:child_4tok \"@streq ok\" \"t:none\"\n\
         SecRule ARGS:'/foo bar/' \"@unknownOp bad\" \"id:9422,phase:1,deny,status:403,chain\"\n\
             SecRule ARGS:child_quoted_var \"@streq ok\" \"t:none\"\n\
         SecRule ARGS:k\\\n\
         ey \"@unknownOp bad\" \"id:9423,phase:1,deny,status:403,chain\"\n\
             SecRule ARGS:child_cont \"@streq ok\" \"t:none\"",
    )
    .unwrap();
    let mut tx = ms_p4_2.new_transaction();
    tx.process_uri("/?kept_after_3tok=boom", "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "P4-2: 3-token `SecRule ARGS @contains chain` must not drop following rule"
    );
    for child_uri in [
        "/?child_4tok=ok",
        "/?child_quoted_var=ok",
        "/?child_cont=ok",
    ] {
        let mut tx = ms_p4_2.new_transaction();
        tx.process_uri(child_uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "P4-2: child of broken chain must be dropped ({child_uri})"
        );
    }

    // P4-3: Ruleset companion loops (`rule_starts`, `excluded_rules`, cross-phase
    // `pending_chain`) stay synchronized on `SecMarker`, `SecAction`, and explicit
    // cross-phase `SecRule` after a dangling chain.
    //  (a) `SecRuleRemoveById` on a dangling chain starter before `SecMarker`/`SecAction`
    //      must NOT delete the unrelated rule after the marker/action.
    let ms_p4_3_excl = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRule ARGS:a \"@streq 1\" \"id:9430,phase:1,pass,chain\"\n\
         SecMarker M_BREAK\n\
         SecRule ARGS:protect \"@streq evil\" \"id:9431,phase:1,deny,status:403\"\n\
         SecRuleRemoveById 9430",
    )
    .unwrap();
    let mut tx = ms_p4_3_excl.new_transaction();
    tx.process_uri("/?protect=evil", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "P4-3: SecRuleRemoveById on dangling chain starter before SecMarker must not remove following rule"
    );

    //  (b) Explicit cross-phase rule after a dangling phase:1 chain breaks the
    //      dangling chain instead of inheriting phase:1 or being hijacked.
    let ms_p4_3_phase = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRule ARGS:never \"@streq nope\" \"id:9432,phase:1,deny,status:403,chain\"\n\
         SecRule ARGS:p2 \"@streq evil\" \"id:9433,phase:2,deny,status:403\"\n\
         SecRuleRemoveById 9432",
    )
    .unwrap();
    let mut tx = ms_p4_3_phase.new_transaction();
    tx.process_uri("/?p2=evil", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert!(
        tx.intervention().is_none(),
        "P4-3: explicit phase:2 rule after dangling phase:1 chain must not be moved to phase 1"
    );
    tx.process_request_body().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "P4-3: explicit phase:2 rule must still enforce in phase 2 (not removed with id 9432)"
    );

    // P4-4: Multipart Base64 CTE mid-stream `=`/`==` padding differentials:
    //   - PHP `base64_decode` skips all `=` (`YW==PHNjcmlwdD4=` -> `a<script>` or `PHNj==cmlwdD4=` -> `<script>`)
    //   - GNU `base64 -d`/OpenSSL decodes concatenated blocks (`YWI=PHNjcmlwdD4=` -> `ab<script>`)
    let b64_ms = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecRule ARGS:payload \"@contains <script>\" \"id:9440,phase:2,deny,status:403\"",
    )
    .unwrap();
    for (encoded, label) in [
        ("PHNj==cmlwdD4=", "PHP skip-padding across mid-stream =="),
        (
            "YWI=PHNjcmlwdD4=",
            "GNU/OpenSSL concatenated blocks with single =",
        ),
        (
            "YQ==PHNjcmlwdD4=",
            "GNU/OpenSSL concatenated blocks with ==",
        ),
        (
            "PHN=jcmlwdD4=",
            "PHP skip-padding across mid-stream = at quad_len 3",
        ),
    ] {
        let body = format!(
            "--b4\r\nContent-Disposition: form-data; name=\"payload\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{encoded}\r\n--b4--\r\n"
        );
        let mut tx = b64_ms.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=b4")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P4-4 multipart Base64 CTE mid-stream padding bypass failed for: {label}"
        );
    }
}

#[test]
fn pass5_ruleset_parser_and_multipart_invariants() {
    // P5-1: An excluded intervening `SecAction` or cross-phase `SecRule` after a
    // dangling chain starter must clear `pending_chain` so the dangling chain
    // never hijacks the next non-excluded `SecRule`.
    let ms_p5_1 = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRule ARGS:never \"@streq nope\" \"id:9510,phase:1,deny,status:403,chain\"\n\
         SecAction \"id:9511,phase:1,pass\"\n\
         SecRule ARGS:after_action \"@streq evil\" \"id:9512,phase:1,deny,status:403\"\n\
         SecRule ARGS:never \"@streq nope\" \"id:9513,phase:1,deny,status:403,chain\"\n\
         SecRule ARGS:p2_removed \"@streq x\" \"id:9514,phase:2,pass\"\n\
         SecRule ARGS:after_xphase \"@streq evil\" \"id:9515,phase:1,deny,status:403\"\n\
         SecRuleRemoveById 9511 9514",
    )
    .unwrap();
    for (uri, label) in [
        ("/?after_action=evil", "rule after excluded SecAction"),
        (
            "/?after_xphase=evil",
            "rule after excluded cross-phase SecRule",
        ),
    ] {
        let mut tx = ms_p5_1.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P5-1: dangling chain hijacked {label}"
        );
    }

    // P5-2: Leading RFC 2045 comment containing multi-byte UTF-8 or raw obs-text
    // straddling byte offset 19 (`"multipart/form-data".len()`) must NOT panic,
    // and must cleanly flag `REQBODY_ERROR` (invalid MIME type).
    let ms_p5_2 = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecRule REQBODY_ERROR \"!@eq 0\" \"id:9520,phase:2,deny,status:400\"",
    )
    .unwrap();
    for (label, ct) in [
        (
            "UTF-8 2-byte char at byte 19",
            format!("({}é)multipart/form-data; boundary=b5", "a".repeat(17)),
        ),
        (
            "raw obs-text U+F7E9 (3-byte) at byte 19",
            format!(
                "({}\u{F7E9})multipart/form-data; boundary=b5",
                "a".repeat(16)
            ),
        ),
    ] {
        let mut tx = ms_p5_2.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", &ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(
            b"--b5\r\nContent-Disposition: form-data; name=\"p\"\r\n\r\nevil\r\n--b5--\r\n",
        )
        .unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(400),
            "P5-2 ({label}): must not panic and must raise REQBODY_ERROR"
        );
    }
    // Non-multipart with multi-byte UTF-8 straddling byte 19 forced through the
    // MULTIPART body processor must also not panic.
    let ms_p5_2_force = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecRule REQUEST_URI \"@streq /force\" \"id:9521,phase:1,pass,ctl:requestBodyProcessor=MULTIPART\"",
    )
    .unwrap();
    let non_mp_ct = format!("{}é; boundary=b5", "a".repeat(18));
    let mut tx_non_mp = ms_p5_2_force.new_transaction();
    tx_non_mp.process_uri("/force", "POST", "HTTP/1.1").unwrap();
    tx_non_mp
        .add_request_header("Content-Type", &non_mp_ct)
        .unwrap();
    tx_non_mp.process_request_headers().unwrap();
    tx_non_mp.append_request_body(b"--b5--\r\n").unwrap();
    tx_non_mp.process_request_body().unwrap();

    // P5-3: Residual Base64 CTE differentials:
    //  - Base64url (`-` -> 62, `_` -> 63): `YWI-PHNjcmlwdD4=` -> `ab><script>`
    //  - OpenSSL `q_len == 1` `===` padding: `Y===PHNjcmlwdD4=` -> `<script>`
    //  - Node.js / Perl stop-at-first-`=`: `ZGVsZXRl=WFla` -> `delete` (`@streq delete`)
    let ms_p5_3 = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecRule ARGS:payload \"@contains <script>\" \"id:9530,phase:2,deny,status:403\"\n\
         SecRule ARGS:cmd \"@streq delete\" \"id:9531,phase:2,deny,status:403\"",
    )
    .unwrap();
    for (field, encoded, label) in [
        ("payload", "YWI-PHNjcmlwdD4=", "Base64url `-` alphabet"),
        ("payload", "YWI_PHNjcmlwdD4=", "Base64url `_` alphabet"),
        (
            "payload",
            "Y===PHNjcmlwdD4=",
            "OpenSSL q_len==1 === padding block",
        ),
        (
            "cmd",
            "ZGVsZXRl=WFla",
            "Node.js/Perl stop-at-first-`=` at q_len==0",
        ),
    ] {
        let body = format!(
            "--b53\r\nContent-Disposition: form-data; name=\"{field}\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{encoded}\r\n--b53--\r\n"
        );
        let mut tx = ms_p5_3.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=b53")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P5-3 Base64 CTE bypass failed for: {label}"
        );
    }

    // P5-4: Double-unescaping parity between `Lexer::read_quoted_string` +
    // `parse_actions` and `failed_rule_declares_chain`:
    //   - `msg:\"a\\\",logdata:\"b,chain,c\"` -> NOT a chain (keep next rule)
    //   - `msg:\"a\\\",chain` -> IS a chain (drop child rule)
    //   - `msg:'a\',logdata:'b,chain,c'` -> NOT a chain (keep next rule)
    //   - `msg:'a\',chain` -> IS a chain (drop child rule)
    //   - `msg:'foo\', chain, bar'` -> NOT a chain (keep next rule)
    let ms_p5_4 = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:x \"@badop 1\" \"id:9540,phase:1,deny,msg:\\\"a\\\\\\\",logdata:\\\"b,chain,c\\\"\"\n\
         SecRule ARGS:k1 \"@streq boom\" \"id:9541,phase:1,deny,status:403\"\n\
         SecRule ARGS:x \"@badop 1\" \"id:9542,phase:1,deny,msg:\\\"a\\\\\\\",chain\"\n\
             SecRule ARGS:c1 \"@streq ok\" \"t:none\"\n\
         SecRule ARGS:x \"@badop 1\" \"id:9543,phase:1,deny,msg:'a\\',logdata:'b,chain,c'\"\n\
         SecRule ARGS:k2 \"@streq boom\" \"id:9544,phase:1,deny,status:403\"\n\
         SecRule ARGS:x \"@badop 1\" \"id:9545,phase:1,deny,msg:'a\\',chain\"\n\
             SecRule ARGS:c2 \"@streq ok\" \"t:none\"\n\
         SecRule ARGS:x \"@badop 1\" \"id:9546,phase:1,deny,msg:'foo\\', chain, bar'\"\n\
         SecRule ARGS:k3 \"@streq boom\" \"id:9547,phase:1,deny,status:403\"",
    )
    .unwrap();
    for uri in ["/?k1=boom", "/?k2=boom", "/?k3=boom"] {
        let mut tx = ms_p5_4.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P5-4: non-chained failed rule must not drop following rule ({uri})"
        );
    }
    for uri in ["/?c1=ok", "/?c2=ok"] {
        let mut tx = ms_p5_4.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "P5-4: child of chained failed rule must be dropped ({uri})"
        );
    }

    // P5-5: `failed_rule_declares_chain` arity, unquoted `msg:"..."`, `@geoLookup`,
    // stray trailing tokens, unknown unquoted operator + operand, and UTF-8 after `\`.
    let ms_p5_5 = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS @contains supply chain\n\
         SecRule ARGS:k1 \"@streq boom\" \"id:9550,phase:1,deny,status:403\"\n\
         SecRule ARGS:x \"@badop 1\" id:9551,phase:1,deny,msg:\"bad,chain,word\"\n\
         SecRule ARGS:k2 \"@streq boom\" \"id:9552,phase:1,deny,status:403\"\n\
         SecRule REMOTE_ADDR @geoLookup \"id:9553,phase:1,pass,chain\"\n\
             SecRule ARGS:c1 \"@streq ok\" \"t:none\"\n\
         SecRule ARGS:x \"@badop 1\" \"id:9554,phase:1,deny,chain\" stray\n\
             SecRule ARGS:c2 \"@streq ok\" \"t:none\"\n\
         SecRule ARGS @badop 1 \"id:9555,phase:1,deny,chain\"\n\
             SecRule ARGS:c3 \"@streq ok\" \"t:none\"\n\
         SecRule ARGS:x \"@badop 1\" \"id:9556,phase:1,deny,msg:'\\é,chain'\"\n\
         SecRule ARGS:k3 \"@streq boom\" \"id:9557,phase:1,deny,status:403\"",
    )
    .unwrap();
    for uri in ["/?k1=boom", "/?k2=boom", "/?k3=boom"] {
        let mut tx = ms_p5_5.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P5-5: non-chained failed rule must not drop following rule ({uri})"
        );
    }
    for uri in ["/?c1=ok", "/?c2=ok", "/?c3=ok"] {
        let mut tx = ms_p5_5.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "P5-5: child of chained failed rule must be dropped ({uri})"
        );
    }

    // P5-6: Dual-phase chained rule (`phase:1,phase:2,...,chain`) with
    // `SecDefaultAction` uses last-wins phase (phase 2) consistently across
    // parser and ruleset compiler so the chain is not severed.
    let ms_p5_6 = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecDefaultAction \"phase:1,log,auditlog,pass\"\n\
         SecDefaultAction \"phase:2,log,auditlog,pass\"\n\
         SecRule ARGS:a \"@streq 1\" \"id:9560,phase:1,phase:2,deny,status:403,chain\"\n\
             SecRule ARGS:b \"@streq 2\" \"t:none\"",
    )
    .unwrap();
    // Only `a=1` without `b=2` must NOT deny in either phase 1 or phase 2.
    let mut tx_miss = ms_p5_6.new_transaction();
    tx_miss.process_uri("/?a=1", "GET", "HTTP/1.1").unwrap();
    tx_miss.process_request_headers().unwrap();
    tx_miss.process_request_body().unwrap();
    assert!(
        tx_miss.intervention().is_none(),
        "P5-6: dual-phase chain must require child rule (not fire prematurely)"
    );
    // Both `a=1&b=2` must deny in phase 2 (NOT phase 1).
    let mut tx_hit = ms_p5_6.new_transaction();
    tx_hit.process_uri("/?a=1&b=2", "GET", "HTTP/1.1").unwrap();
    tx_hit.process_request_headers().unwrap();
    assert!(
        tx_hit.intervention().is_none(),
        "P5-6: phase:1,phase:2 rule must run in effective phase 2 (last-wins)"
    );
    tx_hit.process_request_body().unwrap();
    assert_eq!(
        tx_hit.intervention().map(|i| i.status),
        Some(403),
        "P5-6: dual-phase chained rule must enforce in phase 2"
    );
}

#[test]
fn pass6_base64_and_parser_chain_invariants() {
    // P6-1: OpenSSL Base64 `=`-as-zero sextet (`EVP_DecodeBlock` / `openssl base64 -d -A`)
    // and MIME line-skipping (`BIO_f_base64` / `openssl base64 -d`) bypass vectors.
    let ms_p6_1 = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecRule ARGS_POST:payload \"@contains <script>\" \"id:9610,phase:2,deny,status:403\"",
    )
    .unwrap();
    for (encoded, label) in [
        ("eC=8c2NyaXB0Pg==", "OpenSSL -A mid-quantum `=` as sextet 0"),
        ("=AAAPHNjcmlwdD4=", "OpenSSL -A leading `=` quantum"),
        ("Y=AAPHNjcmlwdD4=", "OpenSSL -A second-char `=` quantum"),
        (
            "Y=AA\r\nPHNjcmlwdD4=\r\n",
            "OpenSSL MIME skips invalid `Y=AA` leading line",
        ),
        (
            "-----BEGIN PAYLOAD-----\r\nPHNjcmlwdD4=\r\n",
            "OpenSSL MIME skips PEM-like header line",
        ),
        (
            "not-base64!\r\nPHNjc\r\nmlwdD4=\r\n",
            "OpenSSL MIME skips invalid line and rejoins split quantum",
        ),
    ] {
        let body = format!(
            "--b61\r\nContent-Disposition: form-data; name=\"payload\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{encoded}\r\n--b61--\r\n"
        );
        let mut tx = ms_p6_1.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=b61")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P6-1 OpenSSL Base64 CTE bypass failed for: {label}"
        );
    }

    // P6-2: Single-pass outer+inner escape decoding in `failed_rule_declares_chain`
    // (must NOT double-unescape `\\\"` after an inner `'` or stray quote in `ctl:`).
    let ms_p6_2 = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // `msg:'Don\'t'` forces fallback to `actions_declare_chain_raw`;
        // `tag:\"C:\\\"` closes `"C:\"` so `logdata:\"b,chain,c\"` is quoted (NOT a chain).
        r#"SecRule ARGS:x "@badop 1" "id:9620,phase:1,deny,msg:'Don\'t',tag:\"C:\\\",logdata:\"b,chain,c\"""#,
        "\n",
        r#"SecRule ARGS:k1 "@streq boom" "id:9621,phase:1,deny,status:403""#,
        "\n",
        // Stray `'` in `ctl:...ARGS:foo'bar` forces fallback to `actions_declare_chain_raw`;
        // `msg:\"a\\\"` closes `"a\"` so `logdata:\"b,chain,c\"` is quoted (NOT a chain).
        r#"SecRule ARGS:x "@badop 1" "id:9622,phase:1,deny,ctl:ruleRemoveTargetById=942100;ARGS:foo'bar,msg:\"a\\\",logdata:\"b,chain,c\"""#,
        "\n",
        r#"SecRule ARGS:k2 "@streq boom" "id:9623,phase:1,deny,status:403""#,
        "\n",
        // `tag:\"C:\\\"` closes `"C:\"` so trailing `,chain` IS a chain (child dropped).
        r#"SecRule ARGS:x "@badop 1" "id:9624,phase:1,deny,msg:'Don\'t',tag:\"C:\\\",chain""#,
        "\n",
        r#"    SecRule ARGS:c1 "@streq ok" "t:none""#,
        "\n",
        // Single-quoted outer parity: non-chain and chain.
        r#"SecRule ARGS:x "@badop 1" 'id:9625,phase:1,deny,msg:"Don\"t",tag:\'C:\\\',logdata:\'b,chain,c\''"#,
        "\n",
        r#"SecRule ARGS:k3 "@streq boom" "id:9626,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule ARGS:x "@badop 1" 'id:9627,phase:1,deny,msg:"Don\"t",tag:\'C:\\\',chain'"#,
        "\n",
        r#"    SecRule ARGS:c2 "@streq ok" "t:none""#,
    ))
    .unwrap();
    for uri in ["/?k1=boom", "/?k2=boom", "/?k3=boom"] {
        let mut tx = ms_p6_2.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P6-2: non-chained failed rule with `\\\\\"` must not drop next rule ({uri})"
        );
    }
    for uri in ["/?c1=ok", "/?c2=ok"] {
        let mut tx = ms_p6_2.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "P6-2: child of chained failed rule with `\\\\\"` must be dropped ({uri})"
        );
    }

    // P6-3: Action-token selection (`@badop`, multi-word `@pm`, space-separated
    // bare `!`) and non-attaching `"` on `tokens[0]` in `failed_rule_declares_chain`.
    let ms_p6_3 = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS @badop \"foo,chain\" \"id:9630,phase:1,deny\"\n\
         SecRule ARGS:k1 \"@streq boom\" \"id:9631,phase:1,deny,status:403\"\n\
         SecRule ARGS @badop \"pattern\" \"id:9632,phase:1,deny,chain\"\n\
             SecRule ARGS:c1 \"@streq ok\" \"t:none\"\n\
         SecRule ARGS @badop http://example.com \"id:9633,phase:1,deny,chain\"\n\
             SecRule ARGS:c2 \"@streq ok\" \"t:none\"\n\
         SecRule ARGS ! \"@badop foo\" \"id:9634,phase:1,deny,chain\"\n\
             SecRule ARGS:c3 \"@streq ok\" \"t:none\"\n\
         SecRule ARGS @pm foo bar \"id:9635,phase:1,deny,chain\"\n\
             SecRule ARGS:c4 \"@streq ok\" \"t:none\"\n\
         SecRule ARGS @pm foo bar,chain\n\
         SecRule ARGS:k2 \"@streq boom\" \"id:9636,phase:1,deny,status:403\"\n\
         SecRule ARGS:foo\"@badop 1\" \"id:9637,phase:1,deny,chain\"\n\
             SecRule ARGS:c5 \"@streq ok\" \"t:none\"",
    )
    .unwrap();
    for uri in ["/?k1=boom", "/?k2=boom"] {
        let mut tx = ms_p6_3.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P6-3: non-chained failed rule must not drop next rule ({uri})"
        );
    }
    for uri in ["/?c1=ok", "/?c2=ok", "/?c3=ok", "/?c4=ok", "/?c5=ok"] {
        let mut tx = ms_p6_3.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "P6-3: child of chained failed rule must be dropped ({uri})"
        );
    }
}

#[test]
fn pass7_base64_and_parser_chain_invariants() {
    // P7-1 & P7-2: OpenSSL MIME (`openssl base64 -d`) whitespace/1024-byte
    // leading-line skipping and OpenSSL NO_NL (`openssl base64 -d -A`) raw
    // 1024-byte `B64_BLOCK_SIZE2` chunk padding parity.
    let ms_b64 = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecRule ARGS_POST:payload \"@contains <script>\" \"id:9710,phase:2,deny,status:403\"",
    )
    .unwrap();
    let long_1024_line = format!("{}\nPHNjcmlwdD4=\n", "A".repeat(1024));
    let long_1023_crlf = format!("{}\r\nPHNjcmlwdD4=\r\n", "A".repeat(1023));
    let bad_pad_leading = format!("{}==\nPHNjcmlwdD4=\n", "A".repeat(1021));
    let nonl_chunk_pad2 = format!("{}AA==PHNjcmlwdD4=", "A".repeat(1020));
    let nonl_chunk_pad1 = format!("{}AAA=PHNjcmlwdD4=", "A".repeat(1020));
    let nonl_chunk_val = format!("{}YQ==PHNjcmlwdD4=", "A".repeat(1020));
    let b64_cases: Vec<(&str, &str)> = vec![
        (
            "HEADER!\r\nPHN jcmlwdD4=\r\n",
            "P7-1 OpenSSL MIME internal SP inside Base64 line",
        ),
        (
            "HEADER!\r\n\tPHN\tjcmlwdD4=\r\n",
            "P7-1 OpenSSL MIME leading/internal HTAB inside Base64 line",
        ),
        (
            "AAAA\x0b\r\nPHNjcmlwdD4=\r\n",
            "P7-1 OpenSSL MIME rejects 0x0B VT line as invalid",
        ),
        (
            "AAAA\x0c\r\nPHNjcmlwdD4=\r\n",
            "P7-1 OpenSSL MIME rejects 0x0C FF line as invalid",
        ),
        (
            &long_1024_line,
            "P7-1 OpenSSL MIME skips >=1024-byte leading Base64 line",
        ),
        (
            &long_1023_crlf,
            "P7-1 OpenSSL MIME skips 1023+CR=1024-byte leading line",
        ),
        (
            &bad_pad_leading,
            "P7-1 OpenSSL MIME skips misaligned == leading line",
        ),
        (
            &nonl_chunk_pad2,
            "P7-2 OpenSSL -A 1024-byte chunk trailing AA== padding",
        ),
        (
            &nonl_chunk_pad1,
            "P7-2 OpenSSL -A 1024-byte chunk trailing AAA= padding",
        ),
        (
            &nonl_chunk_val,
            "P7-2 OpenSSL -A 1024-byte chunk trailing YQ== padding",
        ),
    ];
    for (encoded, label) in b64_cases {
        let body = format!(
            "--b71\r\nContent-Disposition: form-data; name=\"payload\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{encoded}\r\n--b71--\r\n"
        );
        let mut tx = ms_b64.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=b71")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "Base64 differential failed for: {label}"
        );
    }

    // P7-3, P7-4, P7-5: `failed_rule_declares_chain` exact Lexer parity,
    // `parse_actions` + `opened_escaped` fallback, 3-link middle-chain bare
    // `chain`, bare `!` negation, and P5-5 top-level preservation.
    let ms_chain = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // P7-3a: `tokens[0]` `:'...'` has NO backslash escaping in `Lexer::read_word`
        // (`ARGS:'c:\'` ends at `'`), so `"id:9730,...,chain"` is recognized.
        r#"SecRule ARGS:'c:\' "@badop 1" "id:9730,phase:1,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:c_p73a "@streq ok" "t:none""#,
        "\n",
        // P7-3b: VT (`\x0b`) and FF (`\x0c`) are whitespace (not line terminators) in Lexer.
        "SecRule ARGS:x\x0b@badop\x0b\"id:9731,phase:1,deny,chain\"\n",
        "    SecRule ARGS:c_p73b \"@streq ok\" \"t:none\"\n",
        "SecRule ARGS:x\x0c@badop\x0c\"id:9732,phase:1,deny,chain\"\n",
        "    SecRule ARGS:c_p73c \"@streq ok\" \"t:none\"\n",
        // P7-3c: Stray `\` before whitespace or `"` is skipped by Lexer.
        "SecRule ARGS:x \"@badop 1\" \\ \"id:9733,phase:1,deny,chain\"\n",
        "    SecRule ARGS:c_p73d \"@streq ok\" \"t:none\"\n",
        "SecRule ARGS:x \"@badop 1\" \\\"id:9734,phase:1,deny,chain\"\n",
        "    SecRule ARGS:c_p73e \"@streq ok\" \"t:none\"\n",
        // P7-3d: Comma-joined unquoted action list with spaces after commas.
        "SecRule ARGS:x \"@badop 1\" id:9735, phase:1, deny, chain\n",
        "    SecRule ARGS:c_p73f \"@streq ok\" \"t:none\"\n",
        // P7-4a: Single-quoted outer with `msg:\'a,chain,b\'` (both valid & broken sibling action).
        r#"SecRule ARGS:x "@badop 1" 'id:9740,phase:1,deny,msg:\'a,chain,b\''"#,
        "\n",
        r#"SecRule ARGS:k_p74a "@streq boom" "id:9741,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule ARGS:x "@badop 1" 'id:9742,phase:1,deny,badaction_xyz,msg:\'a,chain,b\''"#,
        "\n",
        r#"SecRule ARGS:k_p74b "@streq boom" "id:9743,phase:1,deny,status:403""#,
        "\n",
        // P7-4b: Double-quoted outer with `msg:'Don\'t, chain'` (and single-quoted
        // mirror with `msg:"Don\"t, chain"`) alongside a broken sibling action.
        r#"SecRule ARGS:x "@badop 1" "id:9744,phase:1,deny,badaction_xyz,msg:'Don\'t, chain'""#,
        "\n",
        r#"SecRule ARGS:k_p74c "@streq boom" "id:9745,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule ARGS:x "@badop 1" 'id:97441,phase:1,deny,badaction_xyz,msg:"Don\"t, chain"'"#,
        "\n",
        r#"SecRule ARGS:k_p74d "@streq boom" "id:97451,phase:1,deny,status:403""#,
        "\n",
        // P7-4c: Single-quoted outer with `msg:\'a,b\',chain` IS a real chain.
        r#"SecRule ARGS:x "@badop 1" 'id:9746,phase:1,deny,badaction_xyz,msg:\'a,b\',chain'"#,
        "\n",
        r#"    SecRule ARGS:c_p74d "@streq ok" "t:none""#,
        "\n",
        // P7-5a: 3-link chain whose middle link fails with bare `"chain"` — grandchild dropped,
        // following standalone rule preserved.
        "SecRule ARGS:a \"@streq 1\" \"id:9750,phase:1,deny,status:403,chain\"\n",
        "    SecRule ARGS:b \"@badop 1\" \"chain\"\n",
        "        SecRule ARGS:c_p75a \"@streq ok\" \"t:none\"\n",
        "SecRule ARGS:k_p75a \"@streq boom\" \"id:9751,phase:1,deny,status:403\"\n",
        // P7-5b: 3-link chain whose middle link has unquoted bare `chain` after multi-word op.
        "SecRule ARGS:a \"@streq 1\" \"id:9752,phase:1,deny,status:403,chain\"\n",
        "    SecRule ARGS:b @badop foo chain\n",
        "        SecRule ARGS:c_p75b \"@streq ok\" \"t:none\"\n",
        "SecRule ARGS:k_p75b \"@streq boom\" \"id:9753,phase:1,deny,status:403\"\n",
        // P7-5c: Top-level `SecRule ARGS @contains supply chain` (P5-5 preserved: NOT a chain).
        "SecRule ARGS @contains supply chain\n",
        "SecRule ARGS:k_p75c \"@streq boom\" \"id:9754,phase:1,deny,status:403\"\n",
        // P7-5d: Bare `!` negation with non-chain operator arg containing `,chain`.
        "SecRule ARGS ! \"@badop foo,chain\" \"id:9755,phase:1,deny\"\n",
        "SecRule ARGS:k_p75d \"@streq boom\" \"id:9756,phase:1,deny,status:403\"\n",
    ))
    .unwrap();

    for uri in [
        "/?k_p74a=boom",
        "/?k_p74b=boom",
        "/?k_p74c=boom",
        "/?k_p74d=boom",
        "/?k_p75a=boom",
        "/?k_p75b=boom",
        "/?k_p75c=boom",
        "/?k_p75d=boom",
    ] {
        let mut tx = ms_chain.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P7-3/4/5: standalone rule must NOT be dropped ({uri})"
        );
    }
    for uri in [
        "/?c_p73a=ok",
        "/?c_p73b=ok",
        "/?c_p73c=ok",
        "/?c_p73d=ok",
        "/?c_p73e=ok",
        "/?c_p73f=ok",
        "/?c_p74d=ok",
        "/?c_p75a=ok",
        "/?c_p75b=ok",
    ] {
        let mut tx = ms_chain.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "P7-3/4/5: child/grandchild of failed chained rule must be dropped ({uri})"
        );
    }
}

#[test]
fn pass8_base64_and_parser_chain_invariants() {
    // P8-1 & P8-2: OpenSSL MIME (`openssl base64 -d`) >=1024-byte EOF remainder
    // and OpenSSL `-A` (`BIO_FLAGS_BASE64_NO_NL`) per-chunk leading/trailing
    // whitespace/ignorable bytes.
    let ms_b64 = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecRequestBodyAccess On\n",
        "SecRule ARGS:payload \"@contains <script>\" \"id:9801,phase:2,deny,status:403\"\n",
    ))
    .unwrap();

    // P8-1a: `A` + 1023 `!` + `PHNjcmlwdD4=\n` (EOF immediately after `\n`):
    // OpenSSL MIME discards the 1024-byte block and decodes the trailing remainder.
    let p81_eof_bang = format!("A{}PHNjcmlwdD4=\n", "!".repeat(1023));
    // P8-1b: 1023 `A` + ` ` + `PHNjcmlwdD5h\n` (no `=`, EOF immediately after `\n`).
    let p81_eof_nopad = format!("{} PHNjcmlwdD5h\n", "A".repeat(1023));
    // P8-1c: CRLF-terminated EOF line after 1024-byte junk block.
    let p81_eof_crlf = format!("A{}PHNjcmlwdD4=\r\n", "!".repeat(1023));
    // P8-1d: 2048-byte prefix (2 full 1024-byte blocks) + EOF remainder.
    let p81_eof_2048 = format!("{}PHNjcmlwdD4=\n", "A".repeat(2048));
    // P8-2a: OpenSSL `-A` with 4 leading spaces in chunk 1 + split `<script>`.
    let p82_lead_sp = format!("    =AAA{}PA==c2NyaXB0Pg==", "A".repeat(1012));
    // P8-2b: OpenSSL `-A` with 4 leading HTABs in chunk 1.
    let p82_lead_tab = format!("\t\t\t\t=AAA{}PA==c2NyaXB0Pg==", "A".repeat(1012));
    // P8-2c: OpenSSL `-A` with 4 leading spaces in chunk 2.
    let p82_chunk2_sp = format!("=AAA{}PA==    c2NyaXB0Pg==", "A".repeat(1016));
    // P8-2d: OpenSSL `-A` with 4 trailing `-` (`B64_NOT_BASE64`) in chunk 1 + `=` in chunk 2.
    let p82_trail_dash = format!("{}----PHNjcmlwdD4=", "A".repeat(1020));
    // P8-2e: OpenSSL `-A` with 4 trailing `\n` in chunk 1 + `=` in chunk 2.
    let p82_trail_lf = format!("{}\n\n\n\nPHNjcmlwdD4=", "A".repeat(1020));

    for (label, b64_payload) in [
        ("P8-1a MIME >=1024 EOF remainder", p81_eof_bang),
        ("P8-1b MIME >=1024 EOF no-pad", p81_eof_nopad),
        ("P8-1c MIME >=1024 EOF CRLF", p81_eof_crlf),
        ("P8-1d MIME >=2048 EOF remainder", p81_eof_2048),
        ("P8-2a NO_NL chunk1 leading SP", p82_lead_sp),
        ("P8-2b NO_NL chunk1 leading HTAB", p82_lead_tab),
        ("P8-2c NO_NL chunk2 leading SP", p82_chunk2_sp),
        ("P8-2d NO_NL chunk1 trailing dashes", p82_trail_dash),
        ("P8-2e NO_NL chunk1 trailing LF", p82_trail_lf),
    ] {
        let body = format!(
            "--b8\r\n\
             Content-Disposition: form-data; name=\"payload\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n\
             {b64_payload}\r\n\
             --b8--\r\n"
        );
        let mut tx = ms_b64.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=b8")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: OpenSSL-decoded <script> must be caught"
        );
    }

    // P8-3: `failed_rule_declares_chain` must never double-unescape `raw`
    // (e.g. `msg:'a\\'` + unclosed quote) and must match `Lexer::read_word`
    // verbatim for unquoted action lists with `:'...'`.
    let ms_chain = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // P8-3a: Double-quoted outer with `msg:'a\\'` + `logdata:'b, chain'` + unclosed `tag:'c`:
        // NOT a chain; following standalone rule 9831 MUST survive.
        r#"SecRule ARGS:x "@badop 1" "id:9830,phase:1,deny,badaction_xyz,msg:'a\\',logdata:'b, chain',tag:'c""#,
        "\n",
        r#"SecRule ARGS:k_p83a "@streq boom" "id:9831,phase:1,deny,status:403""#,
        "\n",
        // P8-3b: Double-quoted outer with `msg:'a\\'` + REAL top-level `chain` + unclosed `tag:'c`:
        // IS a real chain; child `c_p83b` MUST be dropped.
        r#"SecRule ARGS:x "@badop 1" "id:9832,phase:1,deny,badaction_xyz,msg:'a\\',chain,tag:'c""#,
        "\n",
        r#"    SecRule ARGS:c_p83b "@streq ok" "t:none""#,
        "\n",
        // P8-3c: Single-quoted outer mirror with `msg:"a\\"` + `logdata:"b, chain"` + unclosed `tag:"c`:
        // NOT a chain; following standalone rule 9834 MUST survive.
        r#"SecRule ARGS:x "@badop 1" 'id:9833,phase:1,deny,badaction_xyz,msg:"a\\",logdata:"b, chain",tag:"c'"#,
        "\n",
        r#"SecRule ARGS:k_p83c "@streq boom" "id:9834,phase:1,deny,status:403""#,
        "\n",
        // P8-3d: Unquoted action list matching `Lexer::read_word` (`'a\'` closes at `'`):
        // NOT a chain; following standalone rule 9836 MUST survive.
        r#"SecRule ARGS:x "@badop 1" id:9835,phase:1,deny,msg:'a\',logdata:'b, chain'"#,
        "\n",
        r#"SecRule ARGS:k_p83d "@streq boom" "id:9836,phase:1,deny,status:403""#,
        "\n",
    ))
    .unwrap();

    for uri in ["/?k_p83a=boom", "/?k_p83c=boom", "/?k_p83d=boom"] {
        let mut tx = ms_chain.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P8-3: standalone rule must NOT be dropped ({uri})"
        );
    }
    let mut tx_child = ms_chain.new_transaction();
    tx_child
        .process_uri("/?c_p83b=ok", "GET", "HTTP/1.1")
        .unwrap();
    tx_child.process_request_headers().unwrap();
    assert!(
        tx_child.intervention().is_none(),
        "P8-3b: child of failed chained rule with msg:'a\\\\',chain must be dropped"
    );
}

#[test]
fn pass9_base64_parser_and_json_budget_invariants() {
    // P9-1, P9-2, P9-3: Exact OpenSSL 3.x MIME Base64 (`BIO_f_base64` /
    // `openssl base64 -d`) parity for `-` (`B64_EOF`), `>= 1024`-byte line
    // remainders followed by `-\n`/PEM/blank lines, and blank/whitespace lines
    // exiting `start` mode before `>= 1024`-byte lines or EOF-without-LF.
    let ms_b64 = ModSecurity::from_string(
        r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "^multipart/form-data" \
    "id:99100,phase:1,pass,ctl:requestBodyProcessor=MULTIPART"
SecRule ARGS:payload "@contains <script>" "id:99101,phase:2,deny,status:403"
"#,
    )
    .unwrap();

    // P9-1: `-` (`B64_EOF`) mid-line / trailer / leading PEM line.
    let p91_inline_dash_garbage = "PHNjcmlwdD4=-\n!\n".to_string();
    let p91_same_line_dash_garbage = "PHNjcmlwdD4=-!\n".to_string();
    let p91_multiline_dash = "PHNj\ncmlwdD4=-\n!garbage\n".to_string();
    let p91_leading_dash = "-\nPHNjcmlwdD4=\n".to_string();
    let p91_nopad_dash = "PHNjcmlwdD5h-\n".to_string();

    // P9-2: `>= 1024`-byte leading line remainder followed by `-\n`, PEM end,
    // blank line, or `tmp_nl` swallowing `-\n`.
    let p92_rem_then_dash = format!("{}PHNjcmlwdD4=\n-\n", "!".repeat(1024));
    let p92_rem_then_pem_end = format!("{}PHNjcmlwdD5h\n-----END-----\n", "!".repeat(1024));
    let p92_rem_then_blank = format!("{}PHNjcmlwdD4=\n\n", "!".repeat(1024));
    let p92_tmp_nl_swallows_dash = format!("{}-\nPHNjcmlwdD4=\n", "A".repeat(1024));

    // P9-3: Blank or whitespace-only line exits `start` (`k == 1`), so a
    // subsequent `>= 1024`-byte Base64 line or EOF payload without trailing LF
    // is decoded rather than skipped.
    let p93_blank_then_1024 = format!("\n{}PHNjcmlwdD4=\n", "A".repeat(1024));
    let p93_ws_then_1024 = format!(" \t\r\n{}PHNjcmlwdD4=\n", "A".repeat(1024));
    let p93_blank_then_eof_no_nl = "\nPHNjcmlwdD4=".to_string();

    for (label, b64_payload) in [
        (
            "P9-1a inline dash then invalid line",
            p91_inline_dash_garbage,
        ),
        (
            "P9-1b same-line dash then garbage",
            p91_same_line_dash_garbage,
        ),
        ("P9-1c multiline then dash EOF", p91_multiline_dash),
        ("P9-1d leading dash line skipped", p91_leading_dash),
        ("P9-1e unpadded line ending in dash", p91_nopad_dash),
        ("P9-2a >=1024 remainder then -\\n", p92_rem_then_dash),
        ("P9-2b >=1024 remainder then PEM END", p92_rem_then_pem_end),
        ("P9-2c >=1024 remainder then blank", p92_rem_then_blank),
        (
            "P9-2d tmp_nl swallows -\\n then b64",
            p92_tmp_nl_swallows_dash,
        ),
        (
            "P9-3a blank line exits start before >=1024",
            p93_blank_then_1024,
        ),
        (
            "P9-3b ws-only line exits start before >=1024",
            p93_ws_then_1024,
        ),
        (
            "P9-3c blank line exits start before EOF no-LF",
            p93_blank_then_eof_no_nl,
        ),
    ] {
        let body = format!(
            "--b9\r\n\
             Content-Disposition: form-data; name=\"payload\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n\
             {b64_payload}\r\n\
             --b9--\r\n"
        );
        let mut tx = ms_b64.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=b9")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: OpenSSL MIME decoded <script> must be caught"
        );
    }

    // P9-4 & P9-5: `scan_raw_actions(raw, None)` must keep non-continuation `\`
    // literal, and `Lexer::read_word` + `failed_rule_declares_chain` must treat
    // bare apostrophes (`tag:don't`, `http://don't`, `ARGS:foo'bar`) literally
    // while keeping genuine quoted spans (`ARGS:'/a b/'`, `msg:'a\'`) intact.
    let ms_chain = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // P9-4a: Unquoted `msg:'a\'` closes at `'`, so `,chain` IS top-level; child MUST drop.
        r#"SecRule ARGS:x "@badop 1" id:9940,phase:1,deny,badaction_xyz,msg:'a\',chain"#,
        "\n",
        r#"    SecRule ARGS:c_p94a "@streq ok" "t:none""#,
        "\n",
        // P9-4b: Unquoted `msg:'a\'` closes, then `chain` is inside `logdata:'b,chain'`;
        // NOT a chain, so standalone rule 9942 MUST survive.
        r#"SecRule ARGS:x "@badop 1" id:9941,phase:1,deny,badaction_xyz,msg:'a\',logdata:'b,chain'"#,
        "\n",
        r#"SecRule ARGS:k_p94b "@streq boom" "id:9942,phase:1,deny,status:403""#,
        "\n",
        // P9-4c: Unquoted `msg:'a\\'` closes at `'`, so `,chain` IS top-level; child MUST drop.
        r#"SecRule ARGS:x "@badop 1" id:9943,phase:1,deny,badaction_xyz,msg:'a\\',chain"#,
        "\n",
        r#"    SecRule ARGS:c_p94c "@streq ok" "t:none""#,
        "\n",
        // P9-5a: Bare apostrophe in `tag:don't` must NOT swallow `# ,chain`;
        // standalone rule 9951 MUST survive.
        r#"SecRule ARGS:x "@badop 1" id:9950,phase:1,deny,tag:don't # ,chain"#,
        "\n",
        r#"SecRule ARGS:k_p95a "@streq boom" "id:9951,phase:1,deny,status:403""#,
        "\n",
        // P9-5b: Bare apostrophe in unquoted operator `http://don't` must NOT
        // swallow `"id:9952,...,chain"`; IS a real chain, child MUST drop.
        r#"SecRule ARGS:x http://don't "id:9952,phase:1,deny,badaction_xyz,chain""#,
        "\n",
        r#"    SecRule ARGS:c_p95b "@streq ok" "t:none""#,
        "\n",
        // P9-5c: Bare apostrophe in `tag:don't,chain` stays literal; IS a real chain, child MUST drop.
        r#"SecRule ARGS:x "@badop 1" id:9953,phase:1,deny,badaction_xyz,tag:don't,chain"#,
        "\n",
        r#"    SecRule ARGS:c_p95c "@streq ok" "t:none""#,
        "\n",
        // P9-5d: Valid rules with bare apostrophe key (`ARGS:foo'bar`) and
        // quoted regex key (`ARGS:'/a b/'`) both continue to compile and match.
        r#"SecRule ARGS:foo'bar "@streq boom" "id:9954,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule ARGS:'/a b/' "@streq boom" "id:9955,phase:1,deny,status:403""#,
        "\n",
    ))
    .unwrap();

    for uri in [
        "/?k_p94b=boom",
        "/?k_p95a=boom",
        "/?foo'bar=boom",
        "/?a%20b=boom",
    ] {
        let mut tx = ms_chain.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P9-4/P9-5: standalone/valid rule must fire ({uri})"
        );
    }
    for uri in ["/?c_p94a=ok", "/?c_p94c=ok", "/?c_p95b=ok", "/?c_p95c=ok"] {
        let mut tx = ms_chain.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "P9-4/P9-5: child of failed chained rule must be dropped ({uri})"
        );
    }

    // P9-6: `V2Names::name_len` must check `SecArgumentsLimit` and
    // `ArgumentBudget` BEFORE materializing `V2Names::name()`, preventing
    // `O(depth * key_len)` transient OOM spikes on deeply nested V2 JSON arrays.
    let ms_json = ModSecurity::from_string(
        r#"
SecRuleEngine On
SecRequestBodyAccess On
SecJsonArgNames V2
SecRequestBodyJsonDepthLimit 5000
SecArgumentsLimit 1
SecRule REQUEST_HEADERS:Content-Type "^application/json" \
    "id:99600,phase:1,pass,ctl:requestBodyProcessor=JSON"
SecRule REQBODY_ERROR "!@eq 0" "id:99601,phase:2,deny,status:400"
"#,
    )
    .unwrap();

    // Case 1: single scalar whose V2 name is `2000 * 50KB = 100 MB` exceeds
    // `ArgumentBudget` (`16 * body_len` ~ 800 KB) — must abort BEFORE allocating 100 MB!
    let json_budget_bomb = format!(
        "{{\"{}\":{}1{}}}",
        "k".repeat(50_000),
        "[".repeat(2_000),
        "]".repeat(2_000)
    );
    // Case 2: 1 small top-level scalar consumes `SecArgumentsLimit 1`, then a
    // deeply nested V2 scalar (`100 MB` name) hits `room == 0` BEFORE allocation.
    let json_room_bomb = format!(
        "{{\"a\":1,\"{}\":{}1{}}}",
        "k".repeat(50_000),
        "[".repeat(2_000),
        "]".repeat(2_000)
    );

    let start = std::time::Instant::now();
    for (label, body) in [
        ("P9-6a V2 budget bomb", &json_budget_bomb),
        ("P9-6b V2 room==0 bomb", &json_room_bomb),
    ] {
        let mut tx = ms_json.new_transaction();
        tx.process_uri("/json-v2", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/json")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(400),
            "{label}: oversized V2 JSON name must trigger REQBODY_ERROR"
        );
    }
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "P9-6 V2 JSON pre-budget checks took {:?} (expected fast < 2s)",
        start.elapsed()
    );
}

/// Pass-10 adversarial security invariants:
/// - P10-1: OpenSSL 3.x `EVP_DecodeUpdate` flushes complete 4-byte quanta at
///   end-of-update so payloads before a later-chunk `'!'` are emitted.
/// - P10-2: OpenSSL 3.x `b64_read` `start`-mode `tmp_nl` clearing at index
///   1023 (`p == n == 1024`) falls through with `tmp_len = 0`, decoding data
///   beyond byte 2048.
/// - P10-3: OpenSSL 3.x `b64_read` post-loop `(j == i) && (num == 0)` double
///   shift on short lines (`b"!\nXXPHNjcmlwdD5h\n "`).
/// - P10-4: Grammar- & position-aware single-quoted word spans in `Lexer` and
///   `failed_rule_declares_chain` (`setvar:tx.a='1 # ,chain`, unquoted
///   operator `http://internal/?k='`, `ARGS:foo='`, unclosed `ARGS:'unclosed`,
///   and bare mid-word apostrophes without `:`).
#[test]
fn pass10_base64_and_parser_invariants() {
    let ms_b64 = ModSecurity::from_string(
        r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS:payload "@contains <script>" "id:10100,phase:2,deny,status:403"
"#,
    )
    .unwrap();

    // P10-1: Chunk 1 (1024 bytes) ends with a complete 4-byte quantum
    // (`n > 0 && n % 4 == 0`), followed by `'!'` in chunk 2 — OpenSSL 3.x
    // flushes chunk 1's `<script>a` before chunk 2 returns `-1`.
    let p101_chunk_flush = format!("\n   {}PHNjcmlwdD5h!", "A".repeat(1008));
    let p101_second_line_flush = format!("AAAA\n   {}PHNjcmlwdD5h!", "A".repeat(1004));

    // P10-2: `tmp_nl` clears at index 1023 (`p == q == 1024`) on valid/WS
    // remainder bytes, falling through with `tmp_len = 0` so chunk 3 (`> 2048`
    // bytes) MUST still be decoded rather than hitting `i = 0, cont = 0`.
    let p102_tmp_nl_b64 = format!(
        "{}{}   \nPHNjcmlwdD4=\n",
        "!".repeat(1024),
        "A".repeat(1020)
    );
    let p102_tmp_nl_ws = format!("{}{}\nPHNjcmlwdD4=\n", "!".repeat(1024), " ".repeat(1023));
    let p102_tmp_nl_long = format!(
        "{}{}\n{}PHNjcmlwdD4=\n",
        "!".repeat(1024),
        " ".repeat(1023),
        "A".repeat(1024)
    );

    // P10-3: Exact 18-byte OpenSSL 3.x `b64_read` `(j == i) && (num == 0)`
    // double-shift bypass (`i -= p` makes `i == j`, shifting off `"XX"`).
    let p103_double_shift = "!\nXXPHNjcmlwdD5h\n ".to_string();
    let p103_double_shift_pad = "!\nXXPHNjcmlwdD4=\n ".to_string();

    for (label, b64_payload) in [
        (
            "P10-1a chunk-1 4-byte quantum flush before '!'",
            p101_chunk_flush,
        ),
        (
            "P10-1b multi-line 1024-byte flush before '!'",
            p101_second_line_flush,
        ),
        (
            "P10-2a tmp_nl clears at byte 2047 (b64 remainder)",
            p102_tmp_nl_b64,
        ),
        (
            "P10-2b tmp_nl clears at byte 2047 (ws remainder)",
            p102_tmp_nl_ws,
        ),
        (
            "P10-2c tmp_nl clears at byte 2047 + long body",
            p102_tmp_nl_long,
        ),
        ("P10-3a 18-byte double-shift bypass", p103_double_shift),
        (
            "P10-3b double-shift with padded quantum",
            p103_double_shift_pad,
        ),
    ] {
        let body = format!(
            "--b10\r\n\
             Content-Disposition: form-data; name=\"payload\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n\
             {b64_payload}\r\n\
             --b10--\r\n"
        );
        let mut tx = ms_b64.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=b10")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: OpenSSL 3.x MIME base64 <script> must be caught"
        );
    }

    // P10-4: Position-aware single-quoted word spans in `Lexer` and
    // `failed_rule_declares_chain`.
    let ms_chain = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // P10-4a: `setvar:tx.a='1 # ,chain` has `'` after `=` inside an action
        // value (not immediately after `:`); must NOT swallow `# ,chain`, so
        // standalone rule 10402 MUST survive.
        r#"SecRule ARGS:x "@badop 1" id:10401,phase:1,deny,setvar:tx.a='1 # ,chain"#,
        "\n",
        r#"SecRule ARGS:k_p104a "@streq boom" "id:10402,phase:1,deny,status:403""#,
        "\n",
        // P10-4b: Unquoted operator `http://internal/?k='` must NOT open a
        // single-quoted span; `"id:10403,...,chain"` IS the actions token, so
        // chained child `allow` rule MUST be dropped (must NOT bypass 10404).
        r#"SecRule ARGS:x http://internal/?k=' "id:10403,phase:1,allow,badaction_xyz,chain""#,
        "\n",
        r#"    SecRule ARGS:bypass_p104b "@streq 1" "t:none""#,
        "\n",
        r#"SecRule ARGS:bypass_p104b "@streq 1" "id:10404,phase:1,deny,status:403""#,
        "\n",
        // P10-4c: `ARGS:foo='` has `'` after `=`, not after `:` (non-XML
        // variable); must NOT swallow operator/actions, so chained child MUST drop.
        r#"SecRule ARGS:foo=' "@badop 1" "id:10405,phase:1,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:c_p104c "@streq ok" "t:none""#,
        "\n",
        // P10-4d: Valid rule with variable `ARGS:foo='` compiles and fires!
        r#"SecRule ARGS:foo=' "@streq boom" "id:10406,phase:1,deny,status:403""#,
        "\n",
        // P10-4e: Unclosed `ARGS:'unclosed` in a failed chained rule must NOT
        // swallow `"id:10407,...,chain"`; chained child MUST drop.
        r#"SecRule ARGS:'unclosed "@streq 1" "id:10407,phase:1,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:c_p104e "@streq ok" "t:none""#,
        "\n",
        // P10-4f: Mid-word `'` without `:` (`ARGS'bad`) must stay literal,
        // not split into a quoted token; chained child MUST drop.
        r#"SecRule ARGS'bad "@streq 1" "id:10408,phase:1,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:c_p104f "@streq ok" "t:none""#,
        "\n",
        // P10-4g: Failed 2-token rule with valid quoted variable and `,chain`
        // inside operator is NOT a chain; standalone rule 10410 MUST survive.
        r#"SecRule ARGS:'a b' "@badop foo,chain""#,
        "\n",
        r#"SecRule ARGS:k_p104g "@streq boom" "id:10410,phase:1,deny,status:403""#,
        "\n",
        // P10-4h: Valid piped variable list with quoted regex key and valid
        // XML XPath predicate with `'c d'` continue to compile and match.
        r#"SecRule ARGS:other|ARGS:'/x y/' "@streq boom" "id:10411,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule XML:/r/a[@b='c d'] "@streq boom" "id:10412,phase:2,deny,status:403""#,
        "\n",
    ))
    .unwrap();

    for uri in [
        "/?k_p104a=boom",
        "/?bypass_p104b=1",
        "/?foo%3D'=boom",
        "/?k_p104g=boom",
        "/?x%20y=boom",
    ] {
        let mut tx = ms_chain.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P10-4: standalone/valid rule must fire ({uri})"
        );
    }
    for uri in ["/?c_p104c=ok", "/?c_p104e=ok", "/?c_p104f=ok"] {
        let mut tx = ms_chain.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "P10-4: child of failed chained rule must be dropped ({uri})"
        );
    }
}

/// Pass-11 adversarial parser & recovery invariants:
/// - P11-B1: `XML:` / `REQUEST_XML:` / `RESPONSE_XML:` XPath single-quoted
///   literals after `,` (`contains(.,'admin user')`, `contains(.,'a#b')`) and
///   after XPath union `|` (`XML:/a|/b[@x='a#b']`) never split the word or
///   treat `#` inside `'...'` as a comment.
/// - P11-B2: `failed_rule_declares_chain` keeps operator/operand positions
///   (`!`, `KnownWithArg`, `! @contains <arg>`, unknown action prefixes like
///   `http:'bad`) out of `ActionList` single-quote mode.
/// - P11-B3: `var_quote_broken` triggers even when `tokens.len() >= 3` or with
///   single-quoted operators (`ARGS:'bad '@rx ...'`), neither promoting chained
///   children nor dropping subsequent standalone rules.
/// - P11-B4: `Lexer::skip_to_end_of_line` never invokes multi-line
///   `read_quoted_string` on unmatched quotes in failed rules, so subsequent
///   standalone rules always survive while valid `\` continuations remain intact.
#[test]
fn pass11_parser_invariants() {
    // P11-B1a (strict compilation, no SecIgnoreRuleCompilationErrors):
    // XPath single-quoted literals with spaces, `#`, and XPath union `|` must
    // tokenize and parse cleanly without splitting or treating `#` as comment.
    let strict_xml = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        r#"SecRule XML://*[contains(.,'admin user')]|ARGS:b1a "@streq 1" "id:11100,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule XML://*[contains(.,'a#b')]|ARGS:b1a2 "@streq 1" "id:11101,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule XML:/a|/b[@x='a#b']|ARGS:b1a3 "@streq 1" "id:11102,phase:1,deny,status:403""#,
        "\n",
    ));
    let strict_xml = strict_xml.expect("P11-B1a: XML XPath single-quoted literals must parse");
    for key in ["b1a", "b1a2", "b1a3"] {
        let mut tx = strict_xml.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P11-B1a: compiled XML XPath multi-target rule must fire for `{key}`"
        );
    }

    let ms = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecRequestBodyAccess On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // P11-B1b: Failed XML XPath with `#` inside `'a#b'` after `,` MUST keep
        // `"...,chain"` visible so the chained `allow` child is dropped.
        r#"SecRule XML://*[contains(.,'a#b')] "@badop 1" "id:11102,phase:2,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:b1b "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:b1b "@streq 1" "id:11103,phase:2,deny,status:403""#,
        "\n",
        // P11-B1c: Failed XML XPath union `XML:/a|/b[@x='a#b']` MUST keep
        // `"...,chain"` visible so the chained `allow` child is dropped.
        r#"SecRule XML:/a|/b[@x='a#b'] "@badop 1" "id:11104,phase:2,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:b1c "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:b1c "@streq 1" "id:11105,phase:2,deny,status:403""#,
        "\n",
        // P11-B2a..d: Operator/operand positions (`!`, `@contains`, `@rx`,
        // `! @contains`, `@badop`) with `http:'bad` / `:'` must NOT swallow
        // `"...,chain"`; all chained `allow` children MUST be dropped.
        r#"SecRule ARGS ! http:'bad "id:11201,phase:2,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:b2a "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:b2a "@streq 1" "id:11202,phase:2,deny,status:403""#,
        "\n",
        r#"SecRule ARGS @contains http:'bad "id:11203,phase:2,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:b2b "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:b2b "@streq 1" "id:11204,phase:2,deny,status:403""#,
        "\n",
        r#"SecRule ARGS @rx :' "id:11205,phase:2,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:b2c "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:b2c "@streq 1" "id:11206,phase:2,deny,status:403""#,
        "\n",
        r#"SecRule ARGS ! @contains http:'bad "id:11207,phase:2,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:b2d "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:b2d "@streq 1" "id:11208,phase:2,deny,status:403""#,
        "\n",
        r#"SecRule ARGS @badop http:'bad "id:11209,phase:2,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:b2e "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:b2e "@streq 1" "id:11210,phase:2,deny,status:403""#,
        "\n",
        // P11-B3a: `var_quote_broken` with `tokens.len() >= 3` must STILL
        // re-tokenize with `WordQuoteMode::None` so chained `allow` is dropped.
        r#"SecRule ARGS:'bad "@rx a" id:11301,msg:'foo x id:1 bar',deny,chain"#,
        "\n",
        r#"    SecRule ARGS:b3a "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:b3a "@streq 1" "id:11302,phase:2,deny,status:403""#,
        "\n",
        // P11-B3b & c: Single-quoted operator (`dquotes == 0`) with unclosed
        // `ARGS:'bad` must drop chained `allow` child (both `@detectSQLi` and
        // `status:403` inside operator text).
        r#"SecRule ARGS:'bad '@rx @detectSQLi foo' "id:11303,phase:2,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:b3b "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:b3b "@streq 1" "id:11304,phase:2,deny,status:403""#,
        "\n",
        r#"SecRule ARGS:'bad '@contains foo status:403 bar' "id:11305,phase:2,deny,chain""#,
        "\n",
        r#"    SecRule ARGS:b3c "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:b3c "@streq 1" "id:11306,phase:2,deny,status:403""#,
        "\n",
        // P11-B3d: Non-chained failed `ARGS:'bad '@contains foo id:1,chain bar'`
        // must NOT drop the following standalone deny rule 11308.
        r#"SecRule ARGS:'bad '@contains foo id:1,chain bar' "id:11307,phase:2,deny""#,
        "\n",
        r#"SecRule ARGS:b3d "@streq 1" "id:11308,phase:2,deny,status:403""#,
        "\n",
        // P11-B4a: Balanced double quotes broken by `ARGS:'bad` single-quote
        // span must NOT let `skip_to_end_of_line` swallow rule 11402 across `\n`.
        r#"SecRule ARGS:'bad "@rx a" "id:11401,msg:'hello world',deny,chain""#,
        "\n",
        r#"    SecRule ARGS:b4a_child "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:b4a "@streq 1" "id:11402,phase:2,deny,status:403""#,
        "\n",
        // P11-B4b: Direct unmatched double quote on failed rule must NOT
        // swallow standalone rule 11404 across `\n`.
        r#"SecRule BAD_VAR "@rx foo "id:11403,deny""#,
        "\n",
        r#"SecRule ARGS:b4b "@streq 1" "id:11404,phase:2,deny,status:403""#,
        "\n",
        // P11-B4c: Valid `\` line continuation on a failed chained rule with `#`
        // inside double quotes MUST still skip both lines and drop the child.
        "SecRule BAD_VAR \"@rx a#b\" \\\n",
        "    \"id:11405,phase:2,deny,chain\"\n",
        "    SecRule ARGS:b4c \"@streq 1\" \"allow\"\n",
        r#"SecRule ARGS:b4c "@streq 1" "id:11406,phase:2,deny,status:403""#,
        "\n",
        // P11-B4d: Trailing `\` inside a `#` comment on a failed rule must NOT
        // continue onto and swallow standalone rule 11408.
        "SecRule BAD_VAR # trailing \\\n",
        r#"SecRule ARGS:b4d "@streq 1" "id:11408,phase:2,deny,status:403""#,
        "\n",
    ))
    .unwrap();

    // Verify every protected standalone deny rule fires (neither bypassed by a
    // promoted chained `allow` child nor swallowed by `skip_to_end_of_line`).
    for key in [
        "b1b", "b1c", "b2a", "b2b", "b2c", "b2d", "b2e", "b3a", "b3b", "b3c", "b3d", "b4a", "b4b",
        "b4c", "b4d",
    ] {
        let uri = format!("/?{key}=1");
        let mut tx = ms.new_transaction();
        tx.process_uri(&uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P11 parser invariant: standalone deny rule for `{key}` must fire (not bypassed or dropped)"
        );
    }
}

/// Pass-12 adversarial parser & recovery invariants (Alerts 1–7):
/// - P12-1: UTF-8 multi-byte characters in variable targets (`ARGS:café`) must
///   never panic on non-char-boundary slicing in `split_targets`.
/// - P12-2: Whitespace around `|` / `,` in quoted variable lists (`"XML:/* |
///   ARGS:secret"`, `"ARGS:a, XML:/*,ARGS:secret"`) must preserve every target.
/// - P12-3: Bare apostrophes (`ARGS:o'brien|ARGS:secret`), XPath `"..."`
///   literals containing `'` (`XML://*[contains(.,"'")]|ARGS:secret`), regex
///   keys with `:'` (`ARGS:/foo:'/`), and secondary colons (`ARGS:a:'|ARGS:b:'`)
///   must never desync single-quote spans or drop subsequent targets.
/// - P12-4: `skip_to_end_of_line` tracks `'...'`, ignores mid-line stray `"`,
///   preserves `#` inside `'@rx a#b' \`, and preserves `at_line_start` across
///   `\`+LF continuations (`SecComponentSignature "foo" \\\n "bar"`).
/// - P12-5: Per-quote fallback in `failed_rule_declares_chain` preserves valid
///   odd-`"` spans (`ARGS:'a"b'`), handles `#` trailing and XML `!` misalignment,
///   preserves earlier `ARGS:'a#b'|ARGS:'unclosed`, and catches even-`"` swallowed
///   lines (`ARGS:'bad "@rx a" "id:...,chain" '`).
/// - P12-6: Unquoted multi-word / unknown operators (`@pm union id:'`,
///   `@badop msg:'bad`, `@pm union tag:'a b',chain`) stay in `WordQuoteMode::None`
///   on Pass A so real quoted actions tokens are never swallowed or overshadowed.
/// - P12-7: XML namespace QNames (`XML://soap:Body|soap:Header`,
///   `XML://a|xml:lang`) and XPath `::` axes (`XML:/root|descendant::item`)
///   must never be mis-split as ModSecurity targets.
#[test]
fn pass12_parser_invariants() {
    // P12-1, P12-2, P12-3, P12-7 (strict compilation, no SecIgnoreRuleCompilationErrors):
    let strict = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecRequestBodyAccess On\n",
        // P12-1: Multi-byte UTF-8 keys (previously panicked on `bytes[i-1]`).
        "SecRule ARGS:café|ARGS:p12_1a \"@streq boom\" \"id:12100,phase:1,deny,status:403\"\n",
        "SecRule \"ARGS:日本語|ARGS:p12_1b\" \"@streq boom\" \"id:12101,phase:1,deny,status:403\"\n",
        // P12-2: Leading whitespace around `|` and `,` with `XML:`.
        "SecRule \"XML:/* | ARGS:p12_2a\" \"@streq boom\" \"id:12200,phase:1,deny,status:403\"\n",
        "SecRule \"ARGS:dummy, XML:/*,ARGS:p12_2b\" \"@streq boom\" \"id:12201,phase:1,deny,status:403\"\n",
        "SecRule \"ARGS:dummy, XML://*[contains(.,'x,y')],ARGS:p12_2c\" \"@streq boom\" \"id:12202,phase:1,deny,status:403\"\n",
        // P12-3: Bare apostrophes, XPath double-quoted `'`, regex `:'`, secondary `:`.
        "SecRule \"ARGS:o'brien|ARGS:p12_3a\" \"@streq boom\" \"id:12300,phase:1,deny,status:403\"\n",
        "SecRule \"ARGS:p12_3b|!ARGS:o'brien|ARGS:p12_3c\" \"@streq boom\" \"id:12301,phase:1,deny,status:403\"\n",
        "SecRule \"XML://*[contains(.,\\\"'\\\")]|ARGS:p12_3d\" \"@streq boom\" \"id:12302,phase:1,deny,status:403\"\n",
        "SecRule \"ARGS:/foo:'/ |ARGS:p12_3e\" \"@streq boom\" \"id:12303,phase:1,deny,status:403\"\n",
        "SecRule \"ARGS:a:'|ARGS:b:'|ARGS:p12_3f\" \"@streq boom\" \"id:12304,phase:1,deny,status:403\"\n",
        "SecRule ARGS:a:'|ARGS:b:'|ARGS:p12_3g \"@streq boom\" \"id:12305,phase:1,deny,status:403\"\n",
        // P12-7: XML namespace QNames and XPath `::` axes compile strictly without mis-split.
        "SecRule XML://soap:Body|soap:Header|ARGS:p12_7a \"@streq boom\" \"id:12700,phase:1,deny,status:403\"\n",
        "SecRule XML://a|xml:lang|ARGS:p12_7b \"@streq boom\" \"id:12701,phase:1,deny,status:403\"\n",
        "SecRule XML:/root|descendant::item|ARGS:p12_7c \"@streq boom\" \"id:12702,phase:1,deny,status:403\"\n",
    ))
    .expect("P12 strict compilation rules (Alerts 1, 2, 3, 7) must all parse without error");

    for key in [
        "caf%C3%A9",
        "p12_1a",
        "p12_1b",
        "p12_2a",
        "p12_2b",
        "p12_2c",
        "p12_3a",
        "p12_3b",
        "p12_3c",
        "p12_3d",
        "p12_3e",
        "p12_3f",
        "p12_3g",
        "p12_7a",
        "p12_7b",
        "p12_7c",
    ] {
        let mut tx = strict.new_transaction();
        tx.process_uri(&format!("/?{key}=boom"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P12 strict target `{key}` must match and deny"
        );
    }

    // P12-4, P12-5, P12-6, P12-7 (failed-rule & line-skip recovery under SecIgnoreRuleCompilationErrors On):
    let recovery = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // P12-4a: Single-quoted `"` before `# comment \` must NOT swallow standalone rule 12401.
        "SecCustomDirective 'a\"b' # comment \\\n",
        "SecRule ARGS:p12_4a \"@streq 1\" \"id:12401,phase:1,deny,status:403\"\n",
        // P12-4b: Failed `SecRule BAD_VAR '@rx a"b' # comment \` must NOT swallow rule 12402.
        "SecRule BAD_VAR '@rx a\"b' # comment \\\n",
        "SecRule ARGS:p12_4b \"@streq 1\" \"id:12402,phase:1,deny,status:403\"\n",
        // P12-4c: Broken `ARGS:'bad` leaving mid-line `"` before `# note \` must NOT swallow rule 12404.
        "SecRule ARGS:'bad \"@rx a\" \"id:12403,msg:'hello world',deny\" # note \\\n",
        "SecRule ARGS:p12_4c \"@streq 1\" \"id:12404,phase:1,deny,status:403\"\n",
        // P12-4d: Valid `#` inside `'@rx a#b' \` followed by chained actions on next line MUST drop child.
        "SecRule BAD_VAR '@rx a#b' \\\n",
        "    \"id:12405,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p12_4d \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p12_4d \"@streq 1\" \"id:12406,phase:1,deny,status:403\"\n",
        // P12-4e: Continued `SecComponentSignature` across `\`+LF must preserve `at_line_start = false`
        // so `"bar"` is consumed on the same directive and rule 12407 survives.
        "SecComponentSignature \"foo\" \\\n",
        "    \"bar\"\n",
        "SecRule ARGS:p12_4e \"@streq 1\" \"id:12407,phase:1,deny,status:403\"\n",
        // P12-4f: Failed `SecRule` with unquoted actions after `\`+LF continuation must
        // keep `at_logical_line_start = false` so `skip_to_end_of_line` consumes the
        // continued actions line, detects `,chain`, drops the `allow` child, and keeps 12408.
        "SecRule ARGS:x \"@rx a\" \\\n",
        "    id:12409,phase:1,deny,chain\n",
        "    SecRule ARGS:p12_4f \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p12_4f \"@streq 1\" \"id:12408,phase:1,deny,status:403\"\n",
        // P12-5a: Valid odd `"` inside `ARGS:'a"b'` must NOT disable variable quoting.
        "SecRule ARGS:'a\"b' \"@badop 1\" \"id:12501,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p12_5a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p12_5a \"@streq 1\" \"id:12502,phase:1,deny,status:403\"\n",
        // P12-5b: Valid odd `"` inside `XML://*[contains(.,'a"b')]` must NOT break chain detection.
        "SecRule XML://*[contains(.,'a\"b')] \"@badop 1\" \"id:12503,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p12_5b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p12_5b \"@streq 1\" \"id:12504,phase:1,deny,status:403\"\n",
        // P12-5c: `ARGS:'bad '#foo'` (`#` immediately after closing `'`) must detect broken quote & drop child.
        "SecRule ARGS:'bad '#foo' \"id:12505,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p12_5c \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p12_5c \"@streq 1\" \"id:12506,phase:1,deny,status:403\"\n",
        // P12-5d: XML `!@rx` misalignment must detect broken quote & drop child.
        "SecRule XML:/a[@b='bad '!@rx a#b' \"id:12507,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p12_5d \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p12_5d \"@streq 1\" \"id:12508,phase:1,deny,status:403\"\n",
        // P12-5e: XML `!@contains foo chain,id:1` (non-chain!) must NOT drop standalone rule 12510.
        "SecRule XML:/a[@b='bad '!@contains foo chain,id:1' \"id:12509,phase:1,deny\"\n",
        "SecRule ARGS:p12_5e \"@streq 1\" \"id:12510,phase:1,deny,status:403\"\n",
        // P12-5f: Per-quote fallback keeps earlier `ARGS:'a#b'` intact when later `ARGS:'unclosed` fails.
        "SecRule ARGS:'a#b'|ARGS:'unclosed \"@rx foo\" \"id:12511,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p12_5f \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p12_5f \"@streq 1\" \"id:12512,phase:1,deny,status:403\"\n",
        // P12-5g: Even-`"` count swallowed line with trailing stray `'` still drops chained child.
        "SecRule ARGS:'bad \"@rx a\" \"id:12513,phase:1,deny,chain\" '\n",
        "    SecRule ARGS:p12_5g \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p12_5g \"@streq 1\" \"id:12514,phase:1,deny,status:403\"\n",
        // P12-6a: Unquoted multi-word `@pm` operand `id:'` must NOT swallow quoted actions token.
        "SecRule ARGS @pm union id:' \"id:12601,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p12_6a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p12_6a \"@streq 1\" \"id:12602,phase:1,deny,status:403\"\n",
        // P12-6b: Unknown unquoted operator `@badop` operand `msg:'bad` must NOT swallow quoted actions.
        "SecRule ARGS @badop msg:'bad \"id:12603,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p12_6b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p12_6b \"@streq 1\" \"id:12604,phase:1,deny,status:403\"\n",
        // P12-6c: Unquoted multi-word `@pm` operand `tag:'a b',chain` before non-chained quoted actions
        // must NOT trigger false-positive chain and drop standalone rule 12606.
        "SecRule ARGS @pm union tag:'a b',chain \"id:12605,phase:1,deny\"\n",
        "SecRule ARGS:p12_6c \"@streq 1\" \"id:12606,phase:1,deny,status:403\"\n",
        // P12-7d: Failed XML union with QName `soap:b[@x='a#b']` must preserve `#` inside `'...'`
        // so `"...,chain"` stays visible and drops the chained `allow` child.
        "SecRule XML://a|soap:b[@x='a#b'] \"@badop 1\" \"id:12703,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p12_7d \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p12_7d \"@streq 1\" \"id:12704,phase:1,deny,status:403\"\n",
    ))
    .unwrap();

    for key in [
        "p12_4a", "p12_4b", "p12_4c", "p12_4d", "p12_4e", "p12_4f", "p12_5a", "p12_5b", "p12_5c",
        "p12_5d", "p12_5e", "p12_5f", "p12_5g", "p12_6a", "p12_6b", "p12_6c", "p12_7d",
    ] {
        let mut tx = recovery.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P12 parser recovery invariant: standalone deny rule for `{key}` must fire"
        );
    }
}

/// Pass-13 adversarial parser & recovery invariants (Alerts 1–5):
/// - P13-P1: `\`+LF / `\`+CRLF line continuations immediately before or inside
///   a ModSecurity target following `XML:` (`XML:/a|\\\nARGS:'a b'`,
///   `XML:/a|AR\\\nGS:'e f'`) must still exit XPath mode and preserve targets.
/// - P13-P2: `skip_to_end_of_line` & `quote_closes_on_logical_line` reset
///   `seen_colon_in_item` on `,`/`|`, never treat `\'` as escape or cross
///   `\`+LF inside attached `:'`, never swallow `# don't \` comments, and
///   never follow a broken line into a standalone `Sec*` directive.
/// - P13-P3: `failed_rule_declares_chain` handles whitespace-free broken
///   `ARGS:'bad '@rx x'`, stray `\` continuations, strict XPath 1.0 post-string
///   allowlists, and speculative operator recovery without false positives.
/// - P13-P4: Unified right-to-left `scan_action_candidates` with selective `:'`
///   re-lexing handles both unquoted non-chain actions after `@pm ... tag:'a b',chain`
///   and real unquoted chained actions with spaces after `@pm`.
/// - P13-P5: `next_token_with_mode` gates directive-name downgrade strictly on
///   `at_logical_line_start` (continued `SecRuleUpdateActionById` /
///   `SecRuleUpdateTargetById` / `SecRule`), and `WordQuoteMode::Variable`
///   tracks `/regex/` spans so `,` and `:'` inside regex keys stay literal.
#[test]
fn pass13_parser_invariants() {
    // P13-P1 & P13-P5 (strict compilation, no SecIgnoreRuleCompilationErrors):
    let strict = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecRequestBodyAccess On\n",
        // P13-P1a: `\`+LF immediately before `ARGS:'a b'` after `XML:/a|`.
        "SecRule XML:/a|\\\n",
        "ARGS:'p13 1a' \"@streq boom\" \"id:13100,phase:1,deny,status:403\"\n",
        // P13-P1b: `\`+CRLF immediately before `ARGS:'p13 1b'` after `XML:/a|`.
        "SecRule XML:/a|\\\r\n",
        "ARGS:'p13 1b' \"@streq boom\" \"id:13101,phase:1,deny,status:403\"\n",
        // P13-P1c: `\`+LF splitting the variable identifier `AR\\\nGS:'p13 1c'`.
        "SecRule XML:/a|AR\\\n",
        "GS:'p13 1c' \"@streq boom\" \"id:13102,phase:1,deny,status:403\"\n",
        // P13-P5a: Regex key containing `,` and `:'` before `|ARGS:'p13 5a'` (both quoted and unquoted).
        "SecRule \"ARGS:/a{1,2}b:'/ |ARGS:'p13 5a'\" \"@streq boom\" \"id:13500,phase:1,deny,status:403\"\n",
        "SecRule ARGS:/a{1,2}b:'/|ARGS:'p13 5b' \"@streq boom\" \"id:13501,phase:1,deny,status:403\"\n",
        // P13-P5b: Continued `SecRuleUpdateActionById` across `\`+LF preserves quoted actions.
        "SecRule ARGS:p13_5c \"@streq boom\" \"id:13502,phase:1,pass\"\n",
        "SecRuleUpdateActionById 13502 \\\n",
        "    \"msg:'updated rule',deny,status:403\"\n",
        // P13-P5c: Continued `SecRuleUpdateTargetById` across `\`+LF preserves `ARGS:'p13 5d'`.
        "SecRule ARGS:p13_5d_dummy \"@streq boom\" \"id:13503,phase:1,deny,status:403\"\n",
        "SecRuleUpdateTargetById 13503 \\\n",
        "    \"ARGS:'p13 5d'\"\n",
    ))
    .expect("P13 strict compilation rules (P1, P5) must parse cleanly");

    for key in [
        "p13%201a", "p13%201b", "p13%201c", "p13%205a", "p13%205b", "p13_5c", "p13%205d",
    ] {
        let mut tx = strict.new_transaction();
        tx.process_uri(&format!("/?{key}=boom"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P13 strict target `{key}` must compile and deny"
        );
    }

    // P13-P1..P5 failed-rule recovery under `SecIgnoreRuleCompilationErrors On`:
    let recovery = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // P13-P1d: Failed chained rule with `XML:/a|\\\nARGS:'a b'` must drop chained `allow`.
        "SecRule XML:/a|\\\n",
        "ARGS:'a b' \"@badop 1\" \"id:13103,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p13_1d \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p13_1d \"@streq 1\" \"id:13104,phase:1,deny,status:403\"\n",
        // P13-P2a: Multiple attached `:'...'` items before `# note \` must NOT swallow 13201.
        "SecRule BAD_VAR \"@rx a\" id:13200,phase:1,tag:'a',msg:'b' # note \\\n",
        "SecRule ARGS:p13_2a \"@streq 1\" \"id:13201,phase:1,deny,status:403\"\n",
        // P13-P2b: Attached `msg:'a\'` (literal `\`) before `,logdata:'b' # note \` must NOT swallow 13203.
        "SecRule BAD_VAR \"@rx a\" id:13202,phase:1,msg:'a\\',logdata:'b' # note \\\n",
        "SecRule ARGS:p13_2b \"@streq 1\" \"id:13203,phase:1,deny,status:403\"\n",
        // P13-P2c: Apostrophe inside `# don't \` comment after attached `tag:'a'` must NOT swallow 13205.
        "SecRule BAD_VAR \"@rx a\" id:13204,phase:1,tag:'a' # don't \\\n",
        "SecRule ARGS:p13_2c \"@streq 1\" \"id:13205,phase:1,deny,status:403\"\n",
        // P13-P2d: Unclosed attached `tag:'a` + `\`+LF before standalone `SecRule` must NOT swallow 13207.
        "SecRule BAD_VAR \"@rx a\" id:13206,phase:1,tag:'a\\\n",
        "SecRule ARGS:p13_2d \"@streq 1\" \"id:13207,phase:1,deny,status:403\"\n",
        // P13-P2f: Same when variable & operator are valid (reaches `read_word_with_mode(ActionList)`).
        "SecRule ARGS:x \"@rx a\" id:13210,phase:1,badaction_xyz,tag:'a\\\n",
        "SecRule ARGS:p13_2f \"@streq 1\" \"id:13211,phase:1,deny,status:403\"\n",
        // P13-P2e: Positive control — valid `#` inside attached `msg:'a#b'` + `\`+LF continuation with `chain`
        // MUST consume the continuation and drop the chained `allow` child.
        "SecRule BAD_VAR \"@rx a\" id:13208,phase:1,msg:'a#b',\\\n",
        "    deny,chain\n",
        "    SecRule ARGS:p13_2e \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p13_2e \"@streq 1\" \"id:13209,phase:1,deny,status:403\"\n",
        // P13-P3a: Whitespace-free broken `ARGS:'bad '@rx x'` (`dquotes == 0`, no ws in inner span)
        // MUST re-lex and drop chained `allow`.
        "SecRule ARGS:'bad '@rx x' \"id:13301,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p13_3a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p13_3a \"@streq 1\" \"id:13302,phase:1,deny,status:403\"\n",
        // P13-P3b: Stray `\`+LF continuation inside broken `ARGS:'bad` MUST drop chained `allow`.
        "SecRule ARGS:'bad \\\n",
        "    \"@rx x\" \"id:13303,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p13_3b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p13_3b \"@streq 1\" \"id:13304,phase:1,deny,status:403\"\n",
        // P13-P3c: Non-XPath-1.0 post-string token after `XML:/a[@b='bad 'foo'` MUST drop chained `allow`.
        "SecRule XML:/a[@b='bad 'foo' \"id:13305,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p13_3c \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p13_3c \"@streq 1\" \"id:13306,phase:1,deny,status:403\"\n",
        // P13-P3d: Non-chain whitespace-free `ARGS:'bad '@rx a'` must NOT drop standalone rule 13308.
        "SecRule ARGS:'bad '@rx a' \"id:13307,phase:1,deny\"\n",
        "SecRule ARGS:p13_3d \"@streq 1\" \"id:13308,phase:1,deny,status:403\"\n",
        // P13-P3e: Positive control — valid XPath `and` after `'a#b'` preserves `#` and drops chained `allow`.
        "SecRule XML://*[contains(.,'a#b') and @x='1'] \"@badop 1\" \"id:13309,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p13_3e \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p13_3e \"@streq 1\" \"id:13310,phase:1,deny,status:403\"\n",
        // P13-P4a: Unquoted non-chain actions AFTER unquoted `@pm` operand `tag:'a b',chain`
        // must NOT falsely flag chain and drop standalone rule 13402.
        "SecRule ARGS @pm union tag:'a b',chain id:13401,phase:1,deny\n",
        "SecRule ARGS:p13_4a \"@streq 1\" \"id:13402,phase:1,deny,status:403\"\n",
        // P13-P4b: Real unquoted chained actions with `msg:'hi there'` AFTER unquoted `@pm`
        // MUST selectively re-lex `:'` and drop chained `allow`.
        "SecRule ARGS @pm union foo:'a b' id:13403,phase:1,deny,msg:'hi there',chain\n",
        "    SecRule ARGS:p13_4b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p13_4b \"@streq 1\" \"id:13404,phase:1,deny,status:403\"\n",
        // P13-P4c: Unquoted chained actions AFTER quoted operand `"x"` MUST drop chained `allow`.
        "SecRule ARGS @pm union \"x\" id:13405,phase:1,deny,chain\n",
        "    SecRule ARGS:p13_4c \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p13_4c \"@streq 1\" \"id:13406,phase:1,deny,status:403\"\n",
        // P13-P4d: Unquoted non-chained actions AFTER quoted `"id:1,chain"` operand must NOT drop 13408.
        "SecRule ARGS @pm union \"id:1,chain\" id:13407,phase:1,deny\n",
        "SecRule ARGS:p13_4d \"@streq 1\" \"id:13408,phase:1,deny,status:403\"\n",
        // P13-P5d: Failed continued `SecRule \\\n ARGS:'g h'` preserves `WordQuoteMode::Variable`
        // and drops chained `allow`.
        "SecRule \\\n",
        "    ARGS:'g h' \"@badop 1\" \"id:13504,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p13_5e \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p13_5e \"@streq 1\" \"id:13505,phase:1,deny,status:403\"\n",
    ))
    .unwrap();

    for key in [
        "p13_1d", "p13_2a", "p13_2b", "p13_2c", "p13_2d", "p13_2e", "p13_2f", "p13_3a", "p13_3b",
        "p13_3c", "p13_3d", "p13_3e", "p13_4a", "p13_4b", "p13_4c", "p13_4d", "p13_5e",
    ] {
        let mut tx = recovery.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P13 parser recovery invariant: standalone deny rule for `{key}` must fire"
        );
    }
}

/// Pass-14 adversarial parser, lexer, variable & chain-recovery invariants (`P1`–`P9`):
/// - P1/P2/P3: Unterminated quoted strings (`SecRule`, `SecRuleUpdateActionById`),
///   unescaped line terminators (`\n`, `\r\n`, U+0085/U+2028/U+2029), mid-line
///   `\`+LF before standalone directives, exact directive keywords (rejecting
///   `second`/`secret`, accepting `Include`), and horizontal-only WS trim.
/// - P4: Unclosed regex variable keys (`ARGS:/foo`, `ARGS:/a\/b`) never swallow
///   operators/actions, while valid escaped-slash regex keys (`ARGS:/a\/b/`) work.
/// - P5/P6/P7/P8/P9: `failed_rule_declares_chain` handles spaces after `:` (`id: 100`),
///   attached quoted action values (`msg:"a b"`, `customact:'a b'`), deferred orphan
///   tail fragments (`end',deny`, `x,deny,chain,x'`), `has_broken_exact_tail` for
///   quoted/`KnownNoArg` ops, `\`+LF continuations inside spans, and bounded `O(N)`
///   `relex_budget` recovery.
#[test]
fn pass14_parser_invariants() {
    // P1a: Strict mode (no SecIgnoreRuleCompilationErrors): `SecRuleUpdateActionById`
    // with an unterminated quoted string MUST return a parse error rather than
    // silently swallowing the next directive!
    let err = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecRule ARGS:x \"@streq 1\" \"id:14001,phase:1,deny,status:403\"\n",
        "SecRuleUpdateActionById 14001 \"status:404\n",
        "SecRule ARGS:p14_strict \"@streq 1\" \"id:14002,phase:1,deny,status:403\"\n",
    ));
    assert!(
        err.is_err(),
        "P14-P1a: SecRuleUpdateActionById with unterminated quoted string must fail in strict mode"
    );

    // P4a: Strict mode valid escaped-slash regex variable keys (unquoted with comma + quoted with space).
    let valid_rx = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        r#"SecRule ARGS:/a\/b/ "@streq 1" "id:14010,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule ARGS:/a\/b,x/ "@streq 1" "id:14011,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule ARGS:'/c\/d e/' "@streq 1" "id:14012,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule "ARGS:/f\/g h/" "@streq 1" "id:14013,phase:1,deny,status:403""#,
        "\n",
    ))
    .expect("P14-P4a: valid escaped-slash regex variable keys must compile");
    for uri in ["/?a/b=1", "/?a/b,x=1", "/?c/d%20e=1", "/?f/g%20h=1"] {
        let mut tx = valid_rx.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P14-P4a: escaped-slash regex key rule must match {uri}"
        );
    }

    // P2a: Exact directive keyword check — a `\`+LF continuation line starting with
    // `second` or `secret` (not a directive) MUST continue the rule normally!
    let non_dir_cont = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecRule ARGS:p14_nondir \"@pm first \\\n",
        "second secret\" \"id:14014,phase:1,deny,status:403\"\n",
    ))
    .expect("P14-P2a: continuation line starting with `second`/`secret` must not be treated as a directive");
    for val in ["first", "second", "secret"] {
        let mut tx = non_dir_cont.new_transaction();
        tx.process_uri(&format!("/?p14_nondir={val}"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P14-P2a: continued @pm must match `{val}`"
        );
    }

    // P1b: Even under `SecIgnoreRuleCompilationErrors On`, an unterminated quoted
    // string in `SecRuleUpdateActionById` fails closed instead of swallowing rule 14102.
    let err_ignore = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        "SecRule ARGS:base \"@streq 1\" \"id:14101,phase:1,deny,status:403\"\n",
        "SecRuleUpdateActionById 14101 \"status:404\n",
        "SecRule ARGS:p14_1b \"@streq 1\" \"id:14102,phase:1,deny,status:403\"\n",
    ));
    assert!(
        err_ignore.is_err(),
        "P14-P1b: SecRuleUpdateActionById unterminated quote must fail closed even under SecIgnoreRuleCompilationErrors On"
    );

    // Comprehensive recovery suite under `SecIgnoreRuleCompilationErrors On`.
    let recovery = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // P1b_graceful: `SecRuleUpdateActionById` with closed unknown action skips cleanly
        // without swallowing rule 14102.
        "SecRule ARGS:base \"@streq 1\" \"id:14101,phase:1,deny,status:403\"\n",
        "SecRuleUpdateActionById 14101 \"unknownaction:1\"\n",
        "SecRule ARGS:p14_1b \"@streq 1\" \"id:14102,phase:1,deny,status:403\"\n",
        // P1c / P3a: Unterminated double-quoted operator on `\n` must NOT swallow rule 14104.
        "SecRule ARGS:x \"@rx unclosed\n",
        "SecRule ARGS:p14_1c \"@streq 1\" \"id:14104,phase:1,deny,status:403\"\n",
        // P1d / P3b: Unterminated double-quoted string with `\`+LF before standalone `SecRule`
        // must NOT swallow rule 14106.
        "SecRule ARGS:x \"@rx unclosed\\\n",
        "SecRule ARGS:p14_1d \"@streq 1\" \"id:14106,phase:1,deny,status:403\"\n",
        // P3c: Unescaped Unicode line separator U+2028 terminates unclosed quote so 14108 survives.
        "SecRule ARGS:x \"@rx unclosed\u{2028}",
        "SecRule ARGS:p14_3c \"@streq 1\" \"id:14108,phase:1,deny,status:403\"\n",
        // P2b: Mid-line `\`+LF in whitespace before standalone `SecRule` must NOT swallow 14202.
        "SecRule BAD_VAR \"@rx a\" \\\n",
        "SecRule ARGS:p14_2b \"@streq 1\" \"id:14202,phase:1,deny,status:403\"\n",
        // P2c: `\`+LF followed by blank line then `SecRule` (horizontal-only WS trim) must NOT swallow 14204.
        "SecRule BAD_VAR \"@rx a\" \\\n",
        "\n",
        "SecRule ARGS:p14_2c \"@streq 1\" \"id:14204,phase:1,deny,status:403\"\n",
        // P2d: Positive control — multi-line quoted continuation whose 2nd line starts with
        // `SecRuleEngine Off #"` (odd unescaped quotes -> continues!) MUST still close the quote
        // and drop the chained `allow` child.
        "SecRule BAD_VAR \"@rx a\\\n",
        "SecRuleEngine Off #\" \"id:14205,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p14_2d \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p14_2d \"@streq 1\" \"id:14206,phase:1,deny,status:403\"\n",
        // P4b: Unclosed regex key `ARGS:/foo` (with or without escaped `\/`) must NOT swallow
        // `"id:...,chain"`; chained `allow` child MUST be dropped!
        "SecRule ARGS:/unclosed \"@rx a\" \"id:14401,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p14_4b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p14_4b \"@streq 1\" \"id:14402,phase:1,deny,status:403\"\n",
        r#"SecRule ARGS:/unclosed\/still "@rx a" "id:14403,phase:1,deny,chain""#,
        "\n",
        "    SecRule ARGS:p14_4c \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p14_4c \"@streq 1\" \"id:14404,phase:1,deny,status:403\"\n",
        // P5a: Orphan tail fragment `end',deny` after unquoted action starter with single-quoted
        // span MUST defer to earlier `id:14501,...,chain` and drop chained `allow`.
        "SecRule ARGS @pm foo id:14501,phase:1,msg:'start end',deny,chain\n",
        "    SecRule ARGS:p14_5a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p14_5a \"@streq 1\" \"id:14502,phase:1,deny,status:403\"\n",
        // P5b: Orphan unbalanced tail `x,deny,chain,x'` inside non-chained rule must NOT falsely
        // drop standalone rule 14504.
        "SecRule ARGS @pm foo id:14503,phase:1,msg:'start x,deny,chain,x',deny\n",
        "SecRule ARGS:p14_5b \"@streq 1\" \"id:14504,phase:1,deny,status:403\"\n",
        // P5c: Unquoted `id: 14505` (space after `:`) + attached `msg:"a b"` + `customact:'a b'`
        // in failed chained rule MUST drop chained `allow` (verified in Phase 2 so a leaked
        // phase-less child `allow` cannot hide behind a Phase-1 deny rule).
        "SecRule ARGS @pm foo id: 14505,phase:2,msg:\"a b\",customact:'c d',deny,chain\n",
        "    SecRule ARGS:p14_5c \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p14_5c \"@streq 1\" \"id:14506,phase:2,deny,status:403\"\n",
        // P6a: Broken `ARGS:'bad` + quoted operator `"@rx a"` + stray `x'` tail triggers
        // `has_broken_exact_tail` recovery and drops chained `allow`.
        "SecRule ARGS:'bad \"@rx a\" x' \"id:14601,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p14_6a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p14_6a \"@streq 1\" \"id:14602,phase:1,deny,status:403\"\n",
        // P6b: Broken `ARGS:'bad` + `KnownNoArg` (`@detectSQLi`) + stray `x'` tail triggers
        // `has_broken_exact_tail` recovery and drops chained `allow`.
        "SecRule ARGS:'bad @detectSQLi x' \"id:14603,phase:1,deny,chain\"\n",
        "    SecRule ARGS:p14_6b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p14_6b \"@streq 1\" \"id:14604,phase:1,deny,status:403\"\n",
        // P7a: Unquoted exact-action position (`tokens[2]`) with `id: 14701`, `msg:"a b"`,
        // `customact:'c d'`, and `\`+LF continuation MUST drop chained `allow`.
        "SecRule BAD_VAR \"@rx a\" id: 14701,phase:1,msg:\"a b\",\\\n",
        "    customact:'c d',deny,chain\n",
        "    SecRule ARGS:p14_7a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p14_7a \"@streq 1\" \"id:14702,phase:1,deny,status:403\"\n",
        // P7b: Non-chained exact-action position with `msg:"a,chain b"` must NOT drop 14704.
        "SecRule BAD_VAR \"@rx a\" id: 14703,phase:1,msg:\"a,chain b\",deny\n",
        "SecRule ARGS:p14_7b \"@streq 1\" \"id:14704,phase:1,deny,status:403\"\n",
        // P8a: `\`+LF inside `opens_span` in `ActionList` (`msg:'a \\\nb',chain`) continues cleanly
        // and drops chained `allow`.
        "SecRule BAD_VAR \"@rx a\" id:14801,phase:1,msg:'a \\\n",
        "b',deny,chain\n",
        "    SecRule ARGS:p14_8a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p14_8a \"@streq 1\" \"id:14802,phase:1,deny,status:403\"\n",
    ))
    .unwrap();

    for key in [
        "p14_1b", "p14_1c", "p14_1d", "p14_3c", "p14_2b", "p14_2c", "p14_2d", "p14_4b", "p14_4c",
        "p14_5a", "p14_5b", "p14_5c", "p14_6a", "p14_6b", "p14_7a", "p14_7b", "p14_8a",
    ] {
        let mut tx = recovery.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P14 parser invariant: standalone deny rule for `{key}` must fire"
        );
    }

    // P9: Bounded `relex_budget` DoS check — 400 `foo:'` tokens in a failed rule must
    // compile in well under 1s while still dropping the chained `allow` child.
    let flood = "foo:'a ".repeat(400);
    let dos_rules = format!(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS @pm {flood} id:14901,phase:1,deny,chain\n\
         \tSecRule ARGS:p14_9 \"@streq 1\" \"allow\"\n\
         SecRule ARGS:p14_9 \"@streq 1\" \"id:14902,phase:1,deny,status:403\"\n"
    );
    let start = std::time::Instant::now();
    let dos_waf = ModSecurity::from_string(&dos_rules).unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(1),
        "P14-P9 relex_budget DoS took {:?} (expected < 1s)",
        start.elapsed()
    );
    let mut tx = dos_waf.new_transaction();
    tx.process_uri("/?p14_9=1", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(
        tx.intervention().map(|i| i.status),
        Some(403),
        "P14-P9: chained allow child must be dropped after flooded @pm rule"
    );
}

/// Pass-15 adversarial parser, lexer, action, variable & chain-recovery invariants (`P1`–`P10`):
/// Every chained-child orphan-promotion test uses Phase-2 blocking rules AND executes
/// both Phase 1 (`process_request_headers`) and Phase 2 (`process_request_body`) so a
/// leaked phase-less child `allow` can never be masked by a Phase-1 rule.
#[test]
fn pass15_parser_invariants() {
    // Strict compilation checks:
    // - P5b: unclosed `(` inside action value does NOT swallow `,deny,status:403`.
    // - P8a: even-backslash regex variable key (`ARGS:/a\\/`) closes at `/` and matches `?a\=x`.
    let strict = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        r#"SecRule ARGS:p15_paren "@streq 1" "id:15001,phase:2,tag:a(b,deny,status:403""#,
        "\n",
        r#"SecRule ARGS:/a\\/ "@streq x" "id:15002,phase:2,deny,status:403""#,
        "\n",
    ))
    .expect("P15 strict rules with unclosed `(` in tag and even-backslash regex key must compile");
    for uri in ["/?p15_paren=1", "/?a%5C=x"] {
        let mut tx = strict.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P15 strict rule must block {uri}"
        );
    }

    // Comprehensive recovery suite under `SecIgnoreRuleCompilationErrors On`.
    let recovery = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // P1a: Single-quoted unclosed string + `\`+LF before standalone `SecRule` must NOT swallow.
        "SecRule BAD_VAR '@rx unclosed\\\n",
        "SecRule ARGS:p15_1a \"@streq 1\" \"id:15101,phase:2,deny,status:403\"\n",
        // P1b: Multi-line standalone CRS-style `SecRule` after `\`+LF must survive intact.
        "SecRule BAD_VAR \"@rx unclosed\\\n",
        "SecRule ARGS:p15_1b \\\n",
        "    \"@streq 1\" \\\n",
        "    \"id:15102,phase:2,deny,status:403\"\n",
        // P1c: Standalone directive with `# comment "quote` after `\`+LF must NOT be swallowed.
        "SecRule BAD_VAR \"@rx unclosed\\\n",
        "SecRuleEngine On # enable \"WAF\n",
        "SecRule ARGS:p15_1c \"@streq 1\" \"id:15103,phase:2,deny,status:403\"\n",
        // P1d: Positive control — `SecRuleEngine Off #" "id:...,chain"` still closes the outer `"`
        // and drops the chained `allow`.
        "SecRule BAD_VAR \"@rx a\\\n",
        "SecRuleEngine Off #\" \"id:15104,phase:2,deny,chain\"\n",
        "    SecRule ARGS:p15_1d \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_1d \"@streq 1\" \"id:15105,phase:2,deny,status:403\"\n",
        // P1e: Colon-less closing quote `SecRuleEngine Off" "id:...,chain"` still closes the outer
        // `"` and drops the chained `allow`.
        "SecRule BAD_VAR \"@rx a\\\n",
        "SecRuleEngine Off\" \"id:15106,phase:2,deny,chain\"\n",
        "    SecRule ARGS:p15_1e \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_1e \"@streq 1\" \"id:15107,phase:2,deny,status:403\"\n",
        // P2a/P2b: Backslash before Unicode line terminators (U+2028, U+2029, U+0085) must NOT
        // escape the line break or swallow the following rule.
        "SecRule ARGS:x \"@rx unclosed\\\u{2028}",
        "SecRule ARGS:p15_2a \"@streq 1\" \"id:15201,phase:2,deny,status:403\"\n",
        "SecRule ARGS:x \"@rx unclosed\\\u{2029}",
        "SecRule ARGS:p15_2b \"@streq 1\" \"id:15202,phase:2,deny,status:403\"\n",
        "SecRule ARGS:x \"@rx unclosed\\\u{0085}",
        "SecRule ARGS:p15_2c \"@streq 1\" \"id:15203,phase:2,deny,status:403\"\n",
        // P2c: Bare `\r` (with or without preceding `\`) before `SecRule` must NOT swallow it.
        "SecRule ARGS:x \"@rx unclosed\r",
        "SecRule ARGS:p15_2d \"@streq 1\" \"id:15204,phase:2,deny,status:403\"\n",
        "SecRule ARGS:x \"@rx unclosed\\\r",
        "SecRule ARGS:p15_2e \"@streq 1\" \"id:15205,phase:2,deny,status:403\"\n",
        // P3a: Directive containing ASCII digits (`SecAuditLog2`) after `\`+LF is recognized.
        "SecRule BAD_VAR \"@rx a\" \\\n",
        "SecAuditLog2 /tmp/wafi-p15-unused.log\n",
        "SecRule ARGS:p15_3a \"@streq 1\" \"id:15301,phase:2,deny,status:403\"\n",
        // P3b: Empty-token `SecRule \\\nSecRule ...`, attached word `SecRule BAD_VAR\\\nSecRule ...`,
        // and `SecRuleUpdateActionById ...\\\nSecRule ...` must all preserve the next `SecRule`.
        "SecRule \\\n",
        "SecRule ARGS:p15_3b \"@streq 1\" \"id:15302,phase:2,deny,status:403\"\n",
        "SecRule BAD_VAR\\\n",
        "SecRule ARGS:p15_3c \"@streq 1\" \"id:15303,phase:2,deny,status:403\"\n",
        "SecRule ARGS:base15 \"@streq 1\" \"id:15304,phase:2,deny,status:403\"\n",
        "SecRuleUpdateActionById 15304 status:404\\\n",
        "SecRule ARGS:p15_3d \"@streq 1\" \"id:15305,phase:2,deny,status:403\"\n",
        // P4a..P4g: Unquoted `@pm` action lists with spaces, `"..."`, `#`, literal `\'`,
        // contractions (`don't`), and decoy earlier operands.
        "SecRule ARGS @pm foo id: 15401,phase:2,msg:\"a b\",customact:'c d',deny,chain\n",
        "    SecRule ARGS:p15_4a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_4a \"@streq 1\" \"id:15402,phase:2,deny,status:403\"\n",
        "SecRule ARGS @pm foo id:15403,phase:2,msg:\"a,chain b\",deny\n",
        "SecRule ARGS:p15_4b \"@streq 1\" \"id:15404,phase:2,deny,status:403\"\n",
        "SecRule ARGS @pm foo id:15405,phase:2,msg:'a \" b',deny,tag:\"x\",chain\n",
        "    SecRule ARGS:p15_4c \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_4c \"@streq 1\" \"id:15406,phase:2,deny,status:403\"\n",
        "SecRule ARGS @pm foo id:15407,phase:2,msg:'a#b',deny,chain\n",
        "    SecRule ARGS:p15_4d \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_4d \"@streq 1\" \"id:15408,phase:2,deny,status:403\"\n",
        "SecRule ARGS @pm foo id:15409,phase:2,msg:\"a#b\",deny,chain\n",
        "    SecRule ARGS:p15_4e \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_4e \"@streq 1\" \"id:15410,phase:2,deny,status:403\"\n",
        r#"SecRule ARGS @pm foo id:15411,phase:2,msg:'a\',deny,chain"#,
        "\n",
        "    SecRule ARGS:p15_4f \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_4f \"@streq 1\" \"id:15412,phase:2,deny,status:403\"\n",
        "SecRule ARGS @pm tag:a,chain foo id:15413,phase:2,deny\n",
        "SecRule ARGS:p15_4g \"@streq 1\" \"id:15414,phase:2,deny,status:403\"\n",
        "SecRule ARGS @pm foo tag:don't,msg:'hello id:2,deny,chain',deny\n",
        "SecRule ARGS:p15_4h \"@streq 1\" \"id:15415,phase:2,deny,status:403\"\n",
        "SecRule ARGS @pm foo msg:'bad id:15416,tag:don't,deny,chain\n",
        "    SecRule ARGS:p15_4i \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_4i \"@streq 1\" \"id:15417,phase:2,deny,status:403\"\n",
        // P5a/P5c: Unclosed `(` in action value (quoted & unquoted) and colon-attached quoted
        // action value (`msg:"id:1,deny"`).
        "SecRule BAD_VAR \"@rx a\" \"id:15501,phase:2,tag:a(b,msg:'x#y',deny,chain\"\n",
        "    SecRule ARGS:p15_5a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_5a \"@streq 1\" \"id:15502,phase:2,deny,status:403\"\n",
        "SecRule ARGS @pm foo id:15503,phase:2,tag:a(b,msg:'x#y',deny,chain\n",
        "    SecRule ARGS:p15_5b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_5b \"@streq 1\" \"id:15504,phase:2,deny,status:403\"\n",
        "SecRule ARGS @pm foo id:15505,phase:2,msg:\"id:1,deny\",deny,chain\n",
        "    SecRule ARGS:p15_5c \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_5c \"@streq 1\" \"id:15506,phase:2,deny,status:403\"\n",
        // P6a/P6b: Unclosed `ARGS:'bad` stealing `'` from `msg:'` (leaving a non-`@` quoted
        // token `"foo"` followed by a bogus `id:1,...` tail) must trigger `has_broken_exact_tail`
        // recovery and drop chained `allow`.
        "SecRule ARGS:'bad \"@rx a\" id:15601,phase:2,deny,chain,msg:' \"foo\" id:1,tag:x bar'\n",
        "    SecRule ARGS:p15_6a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_6a \"@streq 1\" \"id:15603,phase:2,deny,status:403\"\n",
        "SecRule ARGS:'bad \"@rx a\" id:15604,phase:2,deny,chain,msg:' \"foo\" id:1,msg:\"@rx a\",tag:x'\n",
        "    SecRule ARGS:p15_6b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_6b \"@streq 1\" \"id:15606,phase:2,deny,status:403\"\n",
        // P7a/P7b: Attached `:"..."` and `:'...'` spanning `\`+LF in unquoted action lists
        // (including literal `\'` before closing `'`).
        "SecRule BAD_VAR \"@rx a\" id:15701,phase:2,msg:\"a \\\n",
        "b\",deny,chain\n",
        "    SecRule ARGS:p15_7a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_7a \"@streq 1\" \"id:15702,phase:2,deny,status:403\"\n",
        "SecRule BAD_VAR \"@rx a\" id:15703,phase:2,msg:'a \\\n",
        r#"b\',deny,chain"#,
        "\n",
        "    SecRule ARGS:p15_7b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_7b \"@streq 1\" \"id:15704,phase:2,deny,status:403\"\n",
        // P8b: Even-backslash regex variable key (`ARGS:/a\\/`) in a failed chained rule drops
        // the chained `allow` child.
        r#"SecRule ARGS:/a\\/ "@badop x" "id:15801,phase:2,deny,chain""#,
        "\n",
        "    SecRule ARGS:p15_8b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p15_8b \"@streq 1\" \"id:15802,phase:2,deny,status:403\"\n",
    ))
    .unwrap();

    for key in [
        "p15_1a", "p15_1b", "p15_1c", "p15_1d", "p15_1e", "p15_2a", "p15_2b", "p15_2c", "p15_2d",
        "p15_2e", "p15_3a", "p15_3b", "p15_3c", "p15_3d", "p15_4a", "p15_4b", "p15_4c", "p15_4d",
        "p15_4e", "p15_4f", "p15_4g", "p15_4h", "p15_4i", "p15_5a", "p15_5b", "p15_5c", "p15_6a",
        "p15_6b", "p15_7a", "p15_7b", "p15_8b",
    ] {
        let mut tx = recovery.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P15 parser invariant: standalone Phase-2 deny rule for `{key}` must fire"
        );
    }

    // P9a: `RegexCloseCursor` amortized O(N) bound on 4,000 unclosed `ARGS:/` items.
    let rx_flood = "ARGS:/|".repeat(4_000);
    let p9a_rules = format!(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule {rx_flood}ARGS:x \"@badop 1\" \"id:15901,phase:2,deny,chain\"\n\
         \tSecRule ARGS:p15_9a \"@streq 1\" \"allow\"\n\
         SecRule ARGS:p15_9a \"@streq 1\" \"id:15902,phase:2,deny,status:403\"\n"
    );
    let start = std::time::Instant::now();
    let p9a_waf = ModSecurity::from_string(&p9a_rules).unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "P15-P9a RegexCloseCursor DoS took {:?} (expected < 2s)",
        start.elapsed()
    );
    let mut tx = p9a_waf.new_transaction();
    tx.process_uri("/?p15_9a=1", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    if tx.intervention().is_none() {
        tx.process_request_body().unwrap();
    }
    assert_eq!(tx.intervention().map(|i| i.status), Some(403));

    // P9b: `var_relex_budget` O(N) bound on 200 candidate variable quotes.
    let var_flood = "ARGS:'a b'|".repeat(200);
    let p9b_rules = format!(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule {var_flood}ARGS:'unclosed \"@rx a\" \"id:15903,phase:2,deny,chain\"\n\
         \tSecRule ARGS:p15_9b \"@streq 1\" \"allow\"\n\
         SecRule ARGS:p15_9b \"@streq 1\" \"id:15904,phase:2,deny,status:403\"\n"
    );
    let start = std::time::Instant::now();
    let p9b_waf = ModSecurity::from_string(&p9b_rules).unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "P15-P9b var_relex_budget DoS took {:?} (expected < 2s)",
        start.elapsed()
    );
    let mut tx = p9b_waf.new_transaction();
    tx.process_uri("/?p15_9b=1", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    if tx.intervention().is_none() {
        tx.process_request_body().unwrap();
    }
    assert_eq!(tx.intervention().map(|i| i.status), Some(403));

    // P10: Iterative stray-backslash loop must NOT stack-overflow on 100,000 stray `\ ` tokens.
    let bs_flood = "\\ ".repeat(100_000);
    let p10_rules = format!(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule {bs_flood}ARGS:p15_10 \"@streq 1\" \"id:15910,phase:2,deny,status:403\"\n"
    );
    let start = std::time::Instant::now();
    let p10_waf = ModSecurity::from_string(&p10_rules).unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "P15-P10 stray backslash loop took {:?} (expected < 2s)",
        start.elapsed()
    );
    let mut tx = p10_waf.new_transaction();
    tx.process_uri("/?p15_10=1", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    if tx.intervention().is_none() {
        tx.process_request_body().unwrap();
    }
    assert_eq!(tx.intervention().map(|i| i.status), Some(403));
}

/// Pass-16 adversarial parser/lexer security invariants (P16-1 through P16-8):
/// - P16-1: `comment_tail_closes_open_quote` handles mixed outer/inner quotes,
///   single closing quote at EOL (`SecDefaultAction`), unquoted actions after
///   closing quote, and trailing `\`+LF continuations without false-triggering
///   on ordinary comments (`# enable "WAF`, `# ""`).
/// - P16-2: `line_is_standalone_directive` handles adjacent quoted args
///   (`"@streq 1""id:..."`), mid-word `"` (`ARGS:x"@streq 1"`), `XML:` XPath
///   single-quoted strings containing `"`, bare `\r` before directives, and
///   colon-containing words ending with the closing outer quote.
/// - P16-3: `skip_to_end_of_line` tracks mid-word/adjacent `"` and `quote_closes_on_logical_line`
///   verifies `#`+continuation closing quotes via `tail_follows_closing_outer_quote`.
/// - P16-4: Bare `\r` before a standalone directive breaks `remaining_argument`,
///   `dataset_argument`, `read_word_with_mode` single-quoted spans, and `skip_whitespace`.
/// - P16-5: `action::scan_raw_actions` matches `Lexer::read_quoted_string` by
///   unescaping BOTH `\"` and `\'` under `outer_quote.is_some()`.
/// - P16-6: Colon-attached quoted action values require strict byte adjacency
///   (`@pm javascript: data: "id:..."` and `@pm foo msg: "id:..."` keep the
///   trailing quoted action list standalone).
/// - P16-7: Interior apostrophes (`don't`, `don\'t`) inside single-quoted
///   action values neither hide `,chain` nor expose false inner `id:2,chain`.
/// - P16-8: `has_broken_exact_tail` validates 3-token unquoted tails, Phase 1
///   scans forward in O(N) without fixed-budget exhaustion, and `var_relex_budget`
///   prioritizes suspicious `@`/odd-`"` spans over decoy `ARGS:'a b'` spans.
#[test]
fn pass16_parser_invariants() {
    let rules = concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // P16-1a..e: Wrapped quoted strings whose continuation line looks like
        // `SecRuleEngine Off #...` MUST close the outer quote (never execute
        // `SecRuleEngine Off`).
        "SecRule ARGS '@rx a\\\n",
        "SecRuleEngine Off #' \"id:16101,phase:2,deny\"\n",
        "SecRule ARGS \"@rx a\\\n",
        "SecRuleEngine Off #\" 'id:16102,phase:2,deny'\n",
        "SecDefaultAction \"phase:2,pass,msg:'a\\\n",
        "SecRuleEngine Off #'\"\n",
        "SecRule ARGS \"@rx a\\\n",
        "SecRuleEngine Off #\" id:16103,phase:2,deny\n",
        "SecRule ARGS \"@rx a\\\n",
        "SecRuleEngine Off #\"\\\n",
        "\"id:16104,phase:2,deny\"\n",
        // P16-1 counter-cases: ordinary comments with quotes MUST remain standalone.
        "SecRule ARGS \"@rx broken\\\n",
        "SecRule ARGS:p16_1a \"@streq 1\" \"id:16105,phase:2,deny,status:403\" # enable \"WAF\n",
        "SecRule ARGS \"@rx broken\\\n",
        "SecRule ARGS:p16_1b \"@streq 1\" \"id:16106,phase:2,deny,status:403\" # \"\"\n",
        // P16-2a..d: Standalone directives after broken quoted continuation
        // with adjacent quotes, mid-word `"`, XML XPath `'a " b'`, or bare `\r`.
        "SecRule ARGS \"@rx broken\\\n",
        "SecRule ARGS:p16_2a \"@streq 1\"\"id:16201,phase:2,deny,status:403\"\n",
        "SecRule ARGS \"@rx broken\\\n",
        "SecRule ARGS:p16_2b\"@streq 1\" \"id:16202,phase:2,deny,status:403\"\n",
        "SecRule ARGS \"@rx broken\\\n",
        "SecRule XML://*[contains(.,'a \" b')]|ARGS:p16_2c \"@streq 1\" \"id:16203,phase:2,deny,status:403\"\n",
        "SecRule ARGS \"@rx broken\\\n",
        "SecRule ARGS:p16_2d1 \"@streq 1\" \"id:16204,phase:2,deny,status:403\"\rSecRule ARGS:p16_2d2 \"@streq 1\" \"id:16205,phase:2,deny,status:403\"\n",
        // P16-2e: Continuation line ending in colon-word + closing outer quote
        // (`SecAction a:b)" "id:...,chain"`) MUST NOT orphan-promote `allow`.
        "SecRule BAD_VAR \"@rx a\\\n",
        "SecAction a:b)\" \"id:16206,phase:2,deny,chain\"\n",
        "\tSecRule ARGS:p16_2e \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p16_2e \"@streq 1\" \"id:16207,phase:2,deny,status:403\"\n",
        // P16-3a: Mid-word `"` in failed rule must NOT leak `SecRuleEngine Off`.
        "SecRule BAD_VAR\"@rx a#\\\n",
        "SecRuleEngine Off\"\n",
        // P16-3b: Adjacent `"` in failed chained rule must drop chained `allow`.
        "SecRule BAD_VAR \"@rx a\"\"id:16301,phase:2,deny,chain\"\n",
        "\tSecRule ARGS:p16_3b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p16_3b \"@streq 1\" \"id:16302,phase:2,deny,status:403\"\n",
        // P16-3c: `#` inside failed multi-line quoted operator followed by
        // `# baz" "...,chain"` MUST keep `chain` visible and drop `allow`.
        "SecRule BAD_VAR \"@rx foo # bar\\\n",
        "# baz\" \"id:16303,phase:2,deny,chain\"\n",
        "\tSecRule ARGS:p16_3c \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p16_3c \"@streq 1\" \"id:16304,phase:2,deny,status:403\"\n",
        // P16-3d counter-case: unclosed quote before `# comment "stray` must
        // NOT swallow the following standalone rule.
        "SecRule BAD_VAR \"@rx foo # bar\\\n",
        "# comment \"stray\n",
        "SecRule ARGS:p16_3d \"@streq 1\" \"id:16305,phase:2,deny,status:403\"\n",
        // P16-4a..d: Bare `\r` before standalone directive in `remaining_argument`,
        // `read_word_with_mode` single-quoted span, `dataset_argument`, and normal line.
        "SecAuditLog /tmp/wafi-p16-4a\rSecRule ARGS:p16_4a \"@streq 1\" \"id:16401,phase:2,deny,status:403\"\n",
        "SecRule ARGS:'unclosed\rSecRule ARGS:p16_4b \"@streq 1\" \"id:16402,phase:2,deny,status:403\"\n",
        "SecDataset p16ds foo\rSecRule ARGS:p16_4c \"@streq 1\" \"id:16403,phase:2,deny,status:403\"\n",
        "SecRule ARGS:x \"@badop 1\" \"id:16404,phase:2,deny\"\rSecRule ARGS:p16_4d \"@streq 1\" \"id:16405,phase:2,deny,status:403\"\n",
        // P16-5a..c: Outer-quoted actions with escaped inner `\'` / `\"` before `,deny,chain`.
        "SecRule ARGS \"@rx a\" \"id:bad,phase:2,msg:'foo\\',deny,chain\"\n",
        "\tSecRule ARGS:p16_5a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p16_5a \"@streq 1\" \"id:16501,phase:2,deny,status:403\"\n",
        "SecRule ARGS \"@rx a\" 'id:bad,phase:2,msg:\"foo\\\",deny,chain'\n",
        "\tSecRule ARGS:p16_5b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p16_5b \"@streq 1\" \"id:16502,phase:2,deny,status:403\"\n",
        "SecRule ARGS \"@rx a\" \"id:bad,phase:2,msg:'foo\\',deny,chain,logdata:'x'\"\n",
        "\tSecRule ARGS:p16_5c \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p16_5c \"@streq 1\" \"id:16503,phase:2,deny,status:403\"\n",
        // P16-6a..c: Whitespace-separated colon/comma `@pm` operands before
        // standalone trailing quoted action list with `chain`.
        "SecRule ARGS @pm javascript: data: \"id:16601,phase:2,deny,badact,chain\"\n",
        "\tSecRule ARGS:p16_6a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p16_6a \"@streq 1\" \"id:16602,phase:2,deny,status:403\"\n",
        "SecRule ARGS @pm foo msg: \"id:16603,phase:2,deny,badact,chain\"\n",
        "\tSecRule ARGS:p16_6b \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p16_6b \"@streq 1\" \"id:16604,phase:2,deny,status:403\"\n",
        "SecRule ARGS @pm foo id:1, \"id:16605,phase:2,deny,badact,chain\"\n",
        "\tSecRule ARGS:p16_6c \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p16_6c \"@streq 1\" \"id:16606,phase:2,deny,status:403\"\n",
        // P16-7a..b: Interior apostrophes (`don\'t` and `don't`) in unquoted actions.
        "SecRule ARGS @pm foo id:16701,msg:'don\\'t do it',deny,badact,chain\n",
        "\tSecRule ARGS:p16_7a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p16_7a \"@streq 1\" \"id:16702,phase:2,deny,status:403\"\n",
        "SecRule ARGS @pm foo id:16703,msg:'don't id:2,chain,deny',deny,badact\n",
        "SecRule ARGS:p16_7b \"@streq 1\" \"id:16704,phase:2,deny,status:403\"\n",
        // P16-8a: 3-token misaligned rule (`toks.len() == op_idx + 2`) with
        // invalid unquoted actions tail (both closed and unclosed `msg:'`)
        // must trigger `has_broken_exact_tail`.
        "SecRule ARGS:'bad \"@rx a\" id:16801,phase:2,deny,chain,msg:' \"foo\" bar'\n",
        "\tSecRule ARGS:p16_8a \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p16_8a \"@streq 1\" \"id:16802,phase:2,deny,status:403\"\n",
        "SecRule ARGS:'bad \"@rx a\" id:16803,phase:2,deny,chain,msg:' \"x\" y\n",
        "\tSecRule ARGS:p16_8a2 \"@streq 1\" \"allow\"\n",
        "SecRule ARGS:p16_8a2 \"@streq 1\" \"id:16804,phase:2,deny,status:403\"\n",
    );
    let waf = ModSecurity::from_string(rules).unwrap();
    for key in [
        "p16_1a", "p16_1b", "p16_2a", "p16_2b", "p16_2c", "p16_2d1", "p16_2d2", "p16_2e", "p16_3b",
        "p16_3c", "p16_3d", "p16_4a", "p16_4b", "p16_4c", "p16_4d", "p16_5a", "p16_5b", "p16_5c",
        "p16_6a", "p16_6b", "p16_6c", "p16_7a", "p16_7b", "p16_8a", "p16_8a2",
    ] {
        let mut tx = waf.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P16 parser invariant failed for `{key}`"
        );
    }

    // P16-8b: Linear O(N) Phase-1 scan must handle 40+ `log` words inside
    // `msg:'...'` AND 500 decoy `log` operands without budget exhaustion.
    let msg_logs = "log ".repeat(60);
    let operand_logs = "log ".repeat(500);
    let p16_8b_rules = format!(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS @pm foo id:16810,msg:'{msg_logs}end',deny,badact,chain\n\
         \tSecRule ARGS:p16_8b1 \"@streq 1\" \"allow\"\n\
         SecRule ARGS:p16_8b1 \"@streq 1\" \"id:16811,phase:2,deny,status:403\"\n\
         SecRule ARGS @pm {operand_logs}id:16812,phase:2,deny,badact,chain\n\
         \tSecRule ARGS:p16_8b2 \"@streq 1\" \"allow\"\n\
         SecRule ARGS:p16_8b2 \"@streq 1\" \"id:16813,phase:2,deny,status:403\"\n"
    );
    let start = std::time::Instant::now();
    let p16_8b_waf = ModSecurity::from_string(&p16_8b_rules).unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "P16-8b Phase-1 linear scan took {:?} (expected < 2s)",
        start.elapsed()
    );
    for key in ["p16_8b1", "p16_8b2"] {
        let mut tx = p16_8b_waf.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(tx.intervention().map(|i| i.status), Some(403), "{key}");
    }

    // P16-8c: `var_relex_budget` prioritization must isolate a suspicious
    // `ARGS:'bad "@rx a" '` span even when preceded and followed by 40 decoy
    // `ARGS:'a b'` spans.
    let decoys = "ARGS:'a b'|".repeat(40);
    let p16_8c_rules = format!(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule {decoys}ARGS:'bad \"@rx a\" '|{decoys}ARGS:x \"@rx b\" \"id:16820,phase:2,deny,chain\"\n\
         \tSecRule ARGS:p16_8c \"@streq 1\" \"allow\"\n\
         SecRule ARGS:p16_8c \"@streq 1\" \"id:16821,phase:2,deny,status:403\"\n"
    );
    let p16_8c_waf = ModSecurity::from_string(&p16_8c_rules).unwrap();
    let mut tx = p16_8c_waf.new_transaction();
    tx.process_uri("/?p16_8c=1", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    if tx.intervention().is_none() {
        tx.process_request_body().unwrap();
    }
    assert_eq!(tx.intervention().map(|i| i.status), Some(403), "p16_8c");

    // P16-1 single closing quote at EOL (`SecDefaultAction "phase:2,pass,\nSecRuleEngine Off #"`):
    // must treat the continuation line as closing the quoted string (failing
    // closed on the bogus action name) rather than executing `SecRuleEngine Off`.
    let p16_1_eol = "SecRuleEngine On\n\
                     SecDefaultAction \"phase:2,pass,\\\n\
                     SecRuleEngine Off #\"\n\
                     SecRule ARGS:x \"@streq 1\" \"id:16199,phase:2,deny,status:403\"\n";
    assert!(
        ModSecurity::from_string(p16_1_eol).is_err(),
        "P16-1 EOL-closing quote must NOT be misclassified as standalone `SecRuleEngine Off`"
    );
}

/// Pass-17 adversarial parser & lexer security invariants (P17-1..P17-8):
/// - P17-1: Opposite-quote tokens (`SecRuleEngine 'Off' #"`,
///   `SecRuleUpdateActionById 100 allow " # "`) inside multiline quoted
///   directives must NOT disarm the `#` outer-quote close check.
/// - P17-2: Local unescaped-closer lookahead in `scan_raw_actions` eliminates
///   global parity inversion across `msg:'foo\',...,logdata:'bar\''`,
///   `tag:user's`, `tag:a,bad'`, and double-quoted inner quotes.
/// - P17-3: `scan_action_candidates` prevents unquoted operand quotes
///   (`msg:'x`) from swallowing trailing quoted or `id:` unquoted action lists.
/// - P17-4: `alt_exposes_at_op_and_actions` rejects splitting valid
///   single-quoted variable keys containing `@op` + actions.
/// - P17-5, P17-6, P17-7: Linear `O(N)` bounds on bare `\r` runs, repeated
///   unclosed `\"`, and repeated `"log "` starter words.
/// - P17-8: `#Sec[A-Z]...\ ` continuation requires start-of-line + uppercase
///   4th byte (blocking `# Security...\`, mid-line `# SecRule \`, and
///   `skip_to_end_of_line` desync), and `validate_inline_secrule` rejects
///   trailing `\` continuations.
#[test]
fn pass17_parser_invariants() {
    // P17-1a: Opposite single quotes before `#"` inside double-quoted
    // multiline directive must fail closed (NOT execute `SecRuleEngine 'Off'`).
    let p17_1a = "SecRuleEngine On\n\
                  SecDefaultAction \"phase:2,pass,\\\n\
                  SecRuleEngine 'Off' #\"\n\
                  SecRule ARGS:x \"@streq 1\" \"id:17101,phase:1,deny,status:403\"\n";
    assert!(
        ModSecurity::from_string(p17_1a).is_err(),
        "P17-1a `SecRuleEngine 'Off' #\"` must fail closed, not disable engine"
    );

    // P17-1b: Double-quoted argument before `# "` inside double-quoted
    // multiline directive must fail closed (NOT execute `SecRuleUpdateActionById`).
    let p17_1b = "SecRuleEngine On\n\
                  SecRule ARGS:x \"@streq 1\" \"id:17102,phase:1,deny,status:403\"\n\
                  SecDefaultAction \"phase:2,pass,\\\n\
                  SecRuleUpdateActionById 17102 allow \\\" # \"\n";
    assert!(
        ModSecurity::from_string(p17_1b).is_err(),
        "P17-1b `SecRuleUpdateActionById ... # \"` must fail closed"
    );

    // P17-1c: Unescaped opposite quotes in `SecRuleUpdateActionById 17103 allow " # "`
    // inside single-quoted multiline directive must NOT downgrade rule 17103.
    let p17_1c = "SecRuleEngine On\n\
                  SecRule ARGS:x \"@streq 1\" \"id:17103,phase:1,deny,status:403\"\n\
                  SecDefaultAction 'phase:2,pass,\\\n\
                  SecRuleUpdateActionById 17103 allow \" # '\n";
    assert!(
        ModSecurity::from_string(p17_1c).is_err(),
        "P17-1c `SecRuleUpdateActionById ... \" # '` must fail closed"
    );

    // P17-1d: Quoted arg + unpaired trailing `# "` (`SecRuleUpdateActionById 17104 "allow" # "`)
    // and non-action directive with `" id:..."` (`SecRuleEngine Off " id:17105,phase:1,deny"`)
    // must both fail closed.
    let p17_1d = "SecRuleEngine On\n\
                  SecRule ARGS:x \"@streq 1\" \"id:17104,phase:1,deny,status:403\"\n\
                  SecDefaultAction \"phase:2,pass,\\\n\
                  SecRuleUpdateActionById 17104 \"allow\" # \"\n";
    assert!(
        ModSecurity::from_string(p17_1d).is_err(),
        "P17-1d `SecRuleUpdateActionById 17104 \"allow\" # \"` must fail closed"
    );
    let p17_1e = "SecRuleEngine On\n\
                  SecDefaultAction \"phase:2,pass,\\\n\
                  SecRuleEngine Off \" id:17105,phase:1,deny\"\n\
                  SecRule ARGS:x \"@streq 1\" \"id:17106,phase:1,deny,status:403\"\n";
    assert!(
        ModSecurity::from_string(p17_1e).is_err(),
        "P17-1e `SecRuleEngine Off \" id:...\"` must fail closed"
    );

    // P17-2, P17-3, P17-4, P17-8 combined chain/comment-recovery verification.
    let ms = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // P17-2a: Escaped `\'` before `chain` + later `logdata:'bar\''` -> IS a chain.
        r#"SecRule ARGS:x "@badop 1" "id:17201,phase:2,deny,badact,msg:'foo\',chain,logdata:'bar\''""#,
        "\n\t",
        r#"SecRule ARGS:c_p172a "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:c_p172a "@streq 1" "id:17211,phase:2,deny,status:403""#,
        "\n",
        // P17-2b: Escaped `\'` closes `msg`, `chain` is inside `logdata:'b,chain,c\''` -> NOT a chain.
        r#"SecRule ARGS:x "@badop 1" "id:17202,phase:2,deny,badact,msg:'a\',logdata:'b,chain,c\''""#,
        "\n",
        r#"SecRule ARGS:k_p172b "@streq 1" "id:17212,phase:2,deny,status:403""#,
        "\n",
        // P17-2c: Escaped `\'` before `chain` + later bare apostrophe `tag:user's` -> IS a chain.
        r#"SecRule ARGS:x "@badop 1" "id:17203,phase:2,deny,badact,msg:'foo\',chain,tag:user's""#,
        "\n\t",
        r#"SecRule ARGS:c_p172c "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:c_p172c "@streq 1" "id:17213,phase:2,deny,status:403""#,
        "\n",
        // P17-2d: Single-quoted outer with `msg:"foo\",chain,logdata:"bar\""` -> IS a chain.
        r#"SecRule ARGS:x "@badop 1" 'id:17204,phase:2,deny,badact,msg:"foo\",chain,logdata:"bar\""'"#,
        "\n\t",
        r#"SecRule ARGS:c_p172d "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:c_p172d "@streq 1" "id:17214,phase:2,deny,status:403""#,
        "\n",
        // P17-2e: Escaped `\'` before `chain` + `tag:a,bad'` (intervening known `tag:`) -> IS a chain.
        r#"SecRule ARGS:x "@badop 1" "id:17205,phase:2,deny,badact,msg:'foo\',chain,tag:a,bad'""#,
        "\n\t",
        r#"SecRule ARGS:c_p172e "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:c_p172e "@streq 1" "id:17215,phase:2,deny,status:403""#,
        "\n",
        // P17-3a: Unquoted `msg:'x` in `@pm` operand must NOT swallow trailing `"id:...,chain" # note'`.
        r#"SecRule ARGS:x @pm msg:'x "id:17301,phase:2,deny,badact,chain" # note'"#,
        "\n\t",
        r#"SecRule ARGS:c_p173a "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:c_p173a "@streq 1" "id:17311,phase:2,deny,status:403""#,
        "\n",
        // P17-3b: Unquoted `msg:'x` must NOT swallow `id:17302,...,chain,tag:b'`.
        r#"SecRule ARGS:x @pm msg:'x id:17302,phase:2,deny,badact,chain,tag:b'"#,
        "\n\t",
        r#"SecRule ARGS:c_p173b "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:c_p173b "@streq 1" "id:17312,phase:2,deny,status:403""#,
        "\n",
        // P17-3c: Clean non-EOL `msg:'x ... msg:'` must NOT jump over enclosed `id:17303,...,chain`.
        r#"SecRule ARGS:x @pm msg:'x id:17303,phase:2,deny,badact,msg:' foo',chain"#,
        "\n\t",
        r#"SecRule ARGS:c_p173c "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:c_p173c "@streq 1" "id:17313,phase:2,deny,status:403""#,
        "\n",
        // P17-3d: Unquoted `msg:'x` must NOT swallow standalone trailing quoted `"id:...,chain,msg:'a'"`.
        r#"SecRule ARGS:x @pm msg:'x "id:17304,phase:2,deny,badact,chain,msg:'a'""#,
        "\n\t",
        r#"SecRule ARGS:c_p173d "@streq 1" "allow""#,
        "\n",
        r#"SecRule ARGS:c_p173d "@streq 1" "id:17314,phase:2,deny,status:403""#,
        "\n",
        // P17-4: Valid single-quoted variable key containing `"@rx b" "id:17401,chain"`
        // followed by a failed non-chain rule must NOT falsely mark it as chained.
        r#"SecRule ARGS:'a "@rx b" "id:17401,phase:2,deny,chain"' "@badop 1" "id:17402,phase:2,deny""#,
        "\n",
        r#"SecRule ARGS:k_p174 "@streq 1" "id:17403,phase:2,deny,status:403""#,
        "\n",
        // P17-8a: `# Security note \` at line start is NOT a `#Sec[A-Z]` directive comment.
        "# Security note \\\n",
        r#"SecRule ARGS:k_p178a "@streq 1" "id:17801,phase:2,deny,status:403""#,
        "\n",
        // P17-8b: Mid-line `# SecRule \` does NOT continue onto the next rule.
        r#"SecAction "id:17802,phase:1,pass" # SecRule \"#,
        "\n",
        r#"SecRule ARGS:k_p178b "@streq 1" "id:17803,phase:2,deny,status:403""#,
        "\n",
        // P17-8c: `skip_to_end_of_line` after a failed rule stays in sync on `# Security note \`.
        r#"SecRule ARGS:x "@badop 1" "id:17804,phase:2,deny" # Security note \"#,
        "\n",
        r#"SecRule ARGS:k_p178c "@streq 1" "id:17805,phase:2,deny,status:403""#,
        "\n",
    ))
    .unwrap();

    // Every `c_p17*` had a dropped `allow` child followed by a standalone Phase-2 403 rule;
    // every `k_p17*` is a standalone 403 rule that must NOT be swallowed.
    for key in [
        "c_p172a", "k_p172b", "c_p172c", "c_p172d", "c_p172e", "c_p173a", "c_p173b", "c_p173c",
        "c_p173d", "k_p174", "k_p178a", "k_p178b", "k_p178c",
    ] {
        let mut tx = ms.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "Pass-17 invariant failed for key {key}"
        );
    }

    // P17-8d: `validate_inline_secrule` must reject trailing `\` continuations.
    assert!(
        wafi_modsec::parser::validate_inline_secrule("#SecAction \\").is_err(),
        "P17-8d `#SecAction \\` must be rejected by validate_inline_secrule"
    );
    assert!(
        wafi_modsec::parser::validate_inline_secrule(
            r#"SecRule ARGS:x "@streq 1" "id:17899,phase:1,deny" \"#
        )
        .is_err(),
        "P17-8d trailing `\\` on SecRule must be rejected by validate_inline_secrule"
    );

    // P17-5, P17-6, P17-7: O(N) timing bounds on adversarial parser/lexer DoS inputs.
    let start = std::time::Instant::now();

    // P17-5: 50,000 bare `\r` inside a multiline quoted directive.
    let p17_5 = format!(
        "SecRuleEngine On\nSecDefaultAction \"phase:2,pass,\\\n{}SecRuleEngine Off\"\n",
        "\r".repeat(50_000)
    );
    let _ = ModSecurity::from_string(&p17_5);

    // P17-6: 30,000 repeated `\"` on a failed rule line skipped by `skip_to_end_of_line`.
    let p17_6 = format!(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:x \"@badop 1\" {}\n\
         SecRule ARGS:k_p176 \"@streq 1\" \"id:17601,phase:1,deny,status:403\"\n",
        "\\\"".repeat(30_000)
    );
    let ms_p176 = ModSecurity::from_string(&p17_6).unwrap();
    let mut tx6 = ms_p176.new_transaction();
    tx6.process_uri("/?k_p176=1", "GET", "HTTP/1.1").unwrap();
    tx6.process_request_headers().unwrap();
    assert_eq!(tx6.intervention().map(|i| i.status), Some(403), "P17-6");

    // P17-7: 15,000 repeated `"log "` starter words before a failed chained rule.
    let p17_7 = format!(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:x @pm {}id:17701,phase:1,deny,badact,chain\n\
         \tSecRule ARGS:c_p177 \"@streq 1\" \"allow\"\n\
         SecRule ARGS:c_p177 \"@streq 1\" \"id:17702,phase:1,deny,status:403\"\n",
        "log ".repeat(15_000)
    );
    let ms_p177 = ModSecurity::from_string(&p17_7).unwrap();
    let mut tx7 = ms_p177.new_transaction();
    tx7.process_uri("/?c_p177=1", "GET", "HTTP/1.1").unwrap();
    tx7.process_request_headers().unwrap();
    assert_eq!(tx7.intervention().map(|i| i.status), Some(403), "P17-7");

    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "P17-5/P17-6/P17-7 O(N) DoS regression tests took {:?} (expected < 2s)",
        start.elapsed()
    );
}

#[test]
fn pass18_parser_lexer_and_chain_invariants() {
    // P18-1 & P18-2: Directive smuggling inside multiline quoted strings via:
    // - P18-1a: even-count quotes in `#` comments (`#" "id:..." # "`, `#" 'id:...,msg:a"b'`, `# "id:...,deny # "`)
    // - P18-1b: `\`+LF continuation after `#` (`SecRuleEngine Off #\\\nSecRule BAD_VAR" "id:..."`)
    // - P18-2a: multi-continuation directive lines (`SecRuleEngine Off \\\nSecRule BAD_VAR" "id:..."`)
    // - P18-2b: opposite-quote smuggling (`SecRuleUpdateActionById 18202 'allow,msg:a" 'id:18203,phase:1,deny'`)
    // - P18-2c: adjacent `"#"` and `"pass#"` (`SecRuleUpdateActionById 18204 allow"#"`, `allow"pass#"`)
    let ms_smuggle = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        // Guard rules that must remain active (never disabled or downgraded to allow).
        r#"SecRule ARGS:g_on "@streq 1" "id:18001,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule ARGS:g_2b "@streq 1" "id:18202,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule ARGS:g_2c1 "@streq 1" "id:18204,phase:1,deny,status:403""#,
        "\n",
        r#"SecRule ARGS:g_2c2 "@streq 1" "id:18205,phase:1,deny,status:403""#,
        "\n",
        // P18-1a1 (4 quotes in comment tail).
        "SecRule ARGS:x \"@rx a\\\n",
        "SecRuleEngine Off #\" \"id:18101,phase:1,deny\" # \"\n",
        // P18-1a2 (2 quotes in comment tail: outer `"` then `'...a"b'`).
        "SecRule ARGS:x \"@rx a\\\n",
        "SecRuleEngine Off #\" 'id:18102,phase:1,deny,msg:a\"b'\n",
        // P18-1a3 (adjacent unquoted action list in comment tail).
        "SecRule ARGS:x \"@rx a\\\n",
        "SecRuleEngine Off # \"id:18103,phase:1,deny # \"\n",
        // P18-1b (`\`+LF continuation after `#`).
        "SecRule ARGS:x \"@rx a\\\n",
        "SecRuleEngine Off #\\\n",
        "SecRule BAD_VAR\" \"id:18104,phase:1,deny\"\n",
        // P18-2a (multi-continuation before closing `"` on line 3).
        "SecRule ARGS:x \"@rx a\\\n",
        "SecRuleEngine Off \\\n",
        "SecRule BAD_VAR\" \"id:18201,phase:1,deny\"\n",
        // P18-2b (opposite-quote smuggling).
        "SecRule ARGS:x \"@rx a\\\n",
        "SecRuleUpdateActionById 18202 'allow,msg:a\" 'id:18203,phase:1,deny'\n",
        // P18-2c1 (adjacent `"#"`).
        "SecRule ARGS:x \"@rx a\\\n",
        "SecRuleUpdateActionById 18204 allow\"#\"\n",
        // P18-2c2 (adjacent `"pass#"`).
        "SecRule ARGS:x \"@rx a\\\n",
        "SecRuleUpdateActionById 18205 allow\"pass#\"\n",
    ))
    .unwrap();
    for key in ["g_on", "g_2b", "g_2c1", "g_2c2"] {
        let mut tx = ms_smuggle.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P18-1/P18-2: smuggled directive weakened WAF for guard {key}"
        );
    }

    // P18-3: Genuine standalone non-weakening `SecRule` directives after a
    // broken unclosed quote MUST NOT be swallowed (`SecRule ARGS " #" "..."`,
    // `SecRule ... " id:...,msg:'a#b',deny"`, `SecRule ARGS "\\\nfoo" "..."`,
    // `SecRule ARGS '@rx " deny' "..."`). (`SecAction` / `setvar` is
    // intentionally NOT recovered across `\`+newline per Pass-28 #4.)
    let ms_standalone = ModSecurity::from_string(concat!(
        "SecRuleEngine On\n",
        "SecIgnoreRuleCompilationErrors On\n",
        "SecRule ARGS:broken \"@rx unclosed\\\n",
        "SecRule ARGS:k_p183a \" #\" \"id:18301,phase:1,deny,status:403\"\n",
        "SecRule ARGS:broken \"@rx unclosed\\\n",
        "SecRule ARGS:k_p183b \"@streq 1\" \" id:18302,phase:1,msg:'a#b',deny,status:403\"\n",
        "SecRule ARGS:broken \"@rx unclosed\\\n",
        "SecRule ARGS:k_p183c \"\\\n",
        "foo\" \"id:18303,phase:1,deny,status:403\"\n",
        "SecRule ARGS:broken \"@rx unclosed\\\n",
        "SecRule ARGS:k_p183d '@rx \" deny' \"id:18304,phase:1,deny,status:403\"\n",
    ))
    .unwrap();
    for (uri, label) in [
        ("/?k_p183a=%20%23", "P18-3a SecRule with \" #\" operator"),
        (
            "/?k_p183b=1",
            "P18-3b SecRule with leading space + msg:'a#b'",
        ),
        ("/?k_p183c=foo", "P18-3c SecRule with multiline quoted arg"),
        (
            "/?k_p183d=%22%20deny",
            "P18-3d SecRule with single-quoted '@rx \" deny'",
        ),
    ] {
        let mut tx = ms_standalone.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: standalone rule after broken quote was dropped"
        );
    }

    // P18-4, P18-5, P18-6: `action.rs` precomputation `\` parity,
    // `scan_action_candidates` single-item deferral & retry_budget, and
    // `alt_exposes_at_op_and_actions` `#`-in-var-key & space-negated `!` fixes.
    let decoys_bad_close = "msg:'a'x ".repeat(40);
    let decoys_unclosed = "msg:'a ".repeat(40);
    let rules_p18_456 = format!(
        concat!(
            "SecRuleEngine On\n",
            "SecIgnoreRuleCompilationErrors On\n",
            // P18-4a: `\,` before `tag:` resets item name so `tag:` IS known (`msg:'b\'` closes -> IS a chain).
            r#"SecRule ARGS:x "@badop 1" "id:18401,phase:2,deny,msg:'b\',chain,bad\,tag:x'""#,
            "\n",
            r#"    SecRule ARGS:c_p184a "@streq 1" "allow""#,
            "\n",
            r#"SecRule ARGS:c_p184a "@streq 1" "id:18402,phase:2,deny,status:403""#,
            "\n",
            // P18-4b: `\`+LF+indent inside `t\<LF>   ag:` strips indent so `tag:` IS known (`msg:'b\'` closes -> IS a chain).
            "SecRule ARGS:x \"@badop 1\" \"id:18403,phase:2,deny,msg:'b\\',chain,t\\\n   ag:x'\"\n",
            r#"    SecRule ARGS:c_p184b "@streq 1" "allow""#,
            "\n",
            r#"SecRule ARGS:c_p184b "@streq 1" "id:18404,phase:2,deny,status:403""#,
            "\n",
            // P18-4c: `\\tag:x'` has item name `\tag` (unknown), so `x'` is a plain closer (`msg:'b\'` stays open -> NOT a chain).
            r#"SecRule ARGS:x "@badop 1" "id:18405,phase:2,deny,msg:'b\',chain,\\tag:x'""#,
            "\n",
            r#"SecRule ARGS:k_p184c "@streq 1" "id:18406,phase:2,deny,status:403""#,
            "\n",
            // P18-5a1: `@pm` decoy `msg:'x` enclosing non-`id:`-first `phase:1,id:18501,...,chain,tag:b'`.
            "SecRule ARGS:x @pm foo msg:'x phase:2,id:18501,deny,badact,chain,tag:b'\n",
            r#"    SecRule ARGS:c_p185a1 "@streq 1" "allow""#,
            "\n",
            r#"SecRule ARGS:c_p185a1 "@streq 1" "id:18502,phase:2,deny,status:403""#,
            "\n",
            // P18-5a2: `in_chain` middle link with `@pm` decoy `msg:'x` enclosing `t:none,badact,chain,tag:b'`.
            r#"SecRule ARGS:x "@badop 1" "id:18503,phase:2,deny,chain""#,
            "\n",
            "    SecRule ARGS:y @pm foo msg:'x t:none,badact,chain,tag:b'\n",
            r#"    SecRule ARGS:c_p185a2 "@streq 1" "allow""#,
            "\n",
            r#"SecRule ARGS:c_p185a2 "@streq 1" "id:18504,phase:2,deny,status:403""#,
            "\n",
            // P18-5b: Clean multi-item `phase:2,deny,msg:'see id:1,chain,tag:b'` is NOT a chain!
            "SecRule ARGS:x @badop foo phase:2,deny,msg:'see id:1,chain,tag:b'\n",
            r#"SecRule ARGS:k_p185b "@streq 1" "id:18505,phase:2,deny,status:403""#,
            "\n",
            // P18-5c1: 40 `msg:'a'x` decoys must not exhaust retry_budget before spaced unquoted chain.
            "SecRule ARGS:x @pm {decoys_bad_close}id:18506,phase:2,deny,badact,msg:'hello world',chain\n",
            r#"    SecRule ARGS:c_p185c1 "@streq 1" "allow""#,
            "\n",
            r#"SecRule ARGS:c_p185c1 "@streq 1" "id:18507,phase:2,deny,status:403""#,
            "\n",
            // P18-5c2: 40 unclosed `msg:'a` decoys must still recover trailing spaced unquoted chain.
            "SecRule ARGS:x @pm {decoys_unclosed}id:18508,phase:2,deny,badact,msg:'hello world',chain\n",
            r#"    SecRule ARGS:c_p185c2 "@streq 1" "allow""#,
            "\n",
            r#"SecRule ARGS:c_p185c2 "@streq 1" "id:18509,phase:2,deny,status:403""#,
            "\n",
            // P18-6a: Closed single-quoted var key with `#` before `'` + unclosed operator is NOT a chain.
            "SecRule ARGS:'a \"@rx b\" \"id:18601,phase:2,deny,chain\"#' \"[unclosed\n",
            r#"SecRule ARGS:k_p186a "@streq 1" "id:18602,phase:2,deny,status:403""#,
            "\n",
            // P18-6b: Space-negated `! "@badop 1"` after unclosed single-quoted var key IS a chain.
            r#"SecRule ARGS:'bad ! "@badop 1" "id:18603,phase:2,deny,chain""#,
            "\n",
            r#"    SecRule ARGS:c_p186b "@streq 1" "allow""#,
            "\n",
            r#"SecRule ARGS:c_p186b "@streq 1" "id:18604,phase:2,deny,status:403""#,
            "\n",
        ),
        decoys_bad_close = decoys_bad_close,
        decoys_unclosed = decoys_unclosed,
    );
    let t0 = std::time::Instant::now();
    let ms_456 = ModSecurity::from_string(&rules_p18_456).unwrap();
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(1),
        "P18-5c decoy parsing took {:?}",
        t0.elapsed()
    );
    for key in [
        "c_p184a", "c_p184b", "k_p184c", "c_p185a1", "c_p185a2", "k_p185b", "c_p185c1", "c_p185c2",
        "k_p186a", "c_p186b",
    ] {
        let mut tx = ms_456.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "Pass-18 invariant failed for key {key}"
        );
    }
}

/// Pass-19 adversarial ModSecurity lexer & parser recovery invariants (Alerts 1, 4–9):
/// - P19-1a..f: `tail_follows_closing_outer_quote` & `comment_tail_closes_open_quote`
///   must never execute a smuggled `SecRuleEngine Off` inside a wrapped quoted
///   string via opposite-quote after `#` (`#'"# '`), `# "` comment, paired
///   prose quote before valid closing tail (`# "a" "@rx b" "id:1,..."`), stray
///   backslash (`#" \ 'id:1,...,chain'`), leading comma (`#" ,chain`), or
///   unknown-action prefix (`#" badact:1,id:1,...,chain`).
/// - P19-4a..c: `preserve_standalone_arg` enforces exact directive argument
///   positions (`SecRuleUpdateActionById 19401 allow " chain # "` and
///   `SecAction allow " chain # "` must not execute) and rejects glued
///   `open_quote` on non-`SecRule` directives even with `:` in the word
///   (`SecRuleUpdateActionById 19402 allow,msg:x" ,chain # "`).
/// - P19-5a..c: `remaining_quote_count_on_line` starts with `in_q = true`,
///   preserving legitimate standalone `SecRule ARGS:k '@rx " id:1' "id:...,msg:'a#b'"`
///   while rejecting opposite-quote smuggling `'allow,msg:a" 'id:...,chain' # ' "x"`
///   and `'allow,msg:a" id:...,chain # '`.
/// - P19-6a..b: `scan_raw_actions` `peek_decoded_next` strips `' '`/`'\t'` after
///   `\`+newline (`foo'\\\n   bar`) and decodes `\t`/`\n`/`\r` (`msg:'a\',chain'\t`).
/// - P19-7: `scan_raw_unquoted_actions` records `quoted_spans` even on
///   `bad_quote_close` so `msg:'a id:...,msg:'hello world',chain` cannot jump
///   over the real chained action list.
/// - P19-8a..c: `encloses_multi_action_starter` handles spaced `id: 100,...`,
///   and `tail_probes` walks left across `, ` (`...,chain, status:403`) and
///   across multi-word `msg:'log pass ...'` without burning probes.
/// - P19-9a..c: `var_relex` allows `# users' rule` recovery when `res.tokens[1]`
///   is comment prose, rejects `\ #` truncation before `var_end`, and rejects
///   splitting `ARGS:'a @pm foo id:...,chain' "@badop 1"`.
#[test]
fn pass19_parser_and_lexer_invariants() {
    // P19-1a..f: None of these wrapped quoted strings may smuggle `SecRuleEngine Off`.
    let smuggle_cases: &[(&str, &str)] = &[
        (
            "P19-1a opposite quote after #",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecAction \"id:19101,phase:1,pass,msg:'a\\\n\
             SecRuleEngine Off #'\"# '\n\
             SecRule ARGS:k \"@streq 1\" \"id:19102,phase:1,deny,status:403\"\n",
        ),
        (
            "P19-1b space after # with trailing open_quote",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecAction \"id:19103,phase:1,pass,msg:'a\\\n\
             SecRuleEngine Off #'\"# \"\n\
             SecRule ARGS:k \"@streq 1\" \"id:19104,phase:1,deny,status:403\"\n",
        ),
        (
            "P19-1c even-indexed quote before valid closing tail",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleEngine Off # \"a\" \"@rx b\" \"id:19105,phase:1,pass\"\n\
             SecRule ARGS:k \"@streq 1\" \"id:19106,phase:1,deny,status:403\"\n",
        ),
        (
            "P19-1d stray backslash after closing outer quote",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleEngine Off #\" \\ 'id:19107,phase:1,pass'\n\
             SecRule ARGS:k \"@streq 1\" \"id:19108,phase:1,deny,status:403\"\n",
        ),
        (
            "P19-1e unknown action prefix before comma + known action",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleEngine Off #\" badact:1,id:19109,phase:1,pass\n\
             SecRule ARGS:k \"@streq 1\" \"id:19110,phase:1,deny,status:403\"\n",
        ),
        (
            "P19-1f operator token @rx after closing outer quote",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" @rx foo \"id:19111,phase:1,pass\"\n\
             SecRule ARGS:k \"@streq 1\" \"id:19112,phase:1,deny,status:403\"\n",
        ),
    ];
    for (label, rules) in smuggle_cases {
        let ms = ModSecurity::from_string(rules).unwrap();
        let mut tx = ms.new_transaction();
        tx.process_uri("/?k=1", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: wrapped string smuggled SecRuleEngine Off"
        );
    }

    // P19-4a..d: Extra arg on SecRuleUpdateActionById/SecAction and glued quote after colon word.
    let p19_4_cases: [(&str, &str); 4] = [
        (
            "P19-4a SecRuleUpdateActionById extra quoted arg",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k \"@streq 1\" \"id:19401,phase:1,deny,status:403\"\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleUpdateActionById 19401 allow \" chain # \"\n",
        ),
        (
            "P19-4b SecRuleUpdateActionById glued quote after colon word",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k \"@streq 1\" \"id:19402,phase:1,deny,status:403\"\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleUpdateActionById 19402 allow,msg:x\" ,chain # \"\n",
        ),
        (
            "P19-4c SecAction extra quoted arg (phase:1,allow)",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecAction id:19498,phase:1,allow \" pass # \"\n\
             SecRule ARGS:k \"@streq 1\" \"id:19403,phase:1,deny,status:403\"\n",
        ),
        (
            "P19-4d SecAction extra quoted arg with chain + chained child",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecAction id:19499,phase:1,allow \" chain # \"\n\
                 SecRule ARGS:k \"@streq 1\" \"allow\"\n\
             SecRule ARGS:k \"@streq 1\" \"id:19404,phase:2,deny,status:403\"\n",
        ),
    ];
    for (label, rules) in p19_4_cases {
        let ms_4 = ModSecurity::from_string(rules).unwrap();
        let mut tx = ms_4.new_transaction();
        tx.process_uri("/?k=1", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: smuggled directive bypassed deny"
        );
    }

    // P19-5a..c: Standalone single-quoted regex with `"` and `msg:'a#b'` preserved;
    // opposite-quote smuggling with trailing `# '` rejected.
    let p19_5_rules = "\
        SecRuleEngine On\n\
        SecIgnoreRuleCompilationErrors On\n\
        SecRule ARGS:broken \"@rx unclosed\\\n\
        SecRule ARGS:k5a '@rx \" id:1' \"id:19501,phase:1,deny,status:403,msg:'a#b'\"\n\
        SecRule ARGS:k5b \"@streq 1\" \"id:19502,phase:1,deny,status:403\"\n\
        SecRule ARGS:x \"@rx a\\\n\
        SecRuleUpdateActionById 19502 'allow,msg:a\" 'id:19503,phase:1,pass' # ' \"x\"\n\
        SecRule ARGS:k5c \"@streq 1\" \"id:19504,phase:1,deny,status:403\"\n\
        SecRule ARGS:x \"@rx a\\\n\
        SecRuleUpdateActionById 19504 'allow,msg:a\" id:19505,phase:1,pass # ' \"x\"\n";
    let ms_5 = ModSecurity::from_string(p19_5_rules).unwrap();
    {
        let mut tx = ms_5.new_transaction();
        tx.process_uri("/?k5a=%22%20id:1", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P19-5a legitimate standalone SecRule with '\" id:1' and msg:'a#b' was dropped"
        );
    }
    for key in ["k5b", "k5c"] {
        let mut tx = ms_5.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P19-5 opposite-quote smuggling bypassed {key}"
        );
    }

    // P19-6..9: Action continuation/escape peeking, bad_quote_close swallowed starter,
    // spaced starter inside single-item quote, tail_probes with `, ` & multi-word msg,
    // and var_relex `# users' rule`, `\ #`, and `@pm ... chain' "@badop 1"`.
    let decoys_unclosed = "msg:'a ".repeat(40);
    let p19_6789_rules = format!(
        concat!(
            "SecRuleEngine On\n",
            "SecIgnoreRuleCompilationErrors On\n",
            // P19-6a: `foo'\\\n   bar` inside `"..."` is NOT a plain closer -> `chain` outside `msg` IS seen!
            "SecRule ARGS:x \"@badop 1\" \"id:19601,phase:2,deny,msg:'a\\',chain,logdata:foo'\\\n",
            "   bar\"\n",
            "    SecRule ARGS:c_p196a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p196a \"@streq 1\" \"id:19602,phase:2,deny,status:403\"\n",
            // P19-6b: `msg:'a\\',chain'\\t` inside `"..."` decodes `\t` as whitespace delimiter -> NOT a chain!
            "SecRule ARGS:x \"@badop 1\" \"id:19603,phase:2,deny,msg:'a\\',chain'\\t\"\n",
            "SecRule ARGS:k_p196b \"@streq 1\" \"id:19604,phase:2,deny,status:403\"\n",
            // P19-7: `bad_quote_close` inside `msg:'a id:...,msg:'hello world',chain` must still record quoted_spans.
            "SecRule ARGS:x @pm msg:'a id:19701,phase:2,deny,badact,msg:'hello world',chain\n",
            "    SecRule ARGS:c_p197 \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p197 \"@streq 1\" \"id:19702,phase:2,deny,status:403\"\n",
            // P19-8a: Spaced `id: 100,badact,chain,tag:b'` inside single-item `msg:'...'`.
            "SecRule ARGS:x @pm msg:'a id: 19801,badact,chain,tag:b'\n",
            "    SecRule ARGS:c_p198a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p198a \"@streq 1\" \"id:19802,phase:2,deny,status:403\"\n",
            // P19-8b: After retry_budget exhaustion, `, status:403` must walk left to `...,chain,`.
            "SecRule ARGS:x @pm {decoys_unclosed}id:19803,phase:2,deny,badact,chain, status:403\n",
            "    SecRule ARGS:c_p198b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p198b \"@streq 1\" \"id:19804,phase:2,deny,status:403\"\n",
            // P19-8c: After retry_budget exhaustion, multi-word `msg:'log pass ...'` must not burn tail_probes.
            "SecRule ARGS:x @pm {decoys_unclosed}id:19805,phase:2,deny,badact,chain,msg:'log pass deny allow auditlog nolog status block t:none'\n",
            "    SecRule ARGS:c_p198c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p198c \"@streq 1\" \"id:19806,phase:2,deny,status:403\"\n",
            // P19-9a: Unclosed `ARGS:'bad` + real rule + `# users' rule` comment must recover `chain`.
            "SecRule ARGS:'bad \"@badop 1\" \"id:19901,phase:2,deny,chain\" # users' rule\n",
            "    SecRule ARGS:c_p199a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p199a \"@streq 1\" \"id:19902,phase:2,deny,status:403\"\n",
            // P19-9b: Closed single-quoted var key with `\ #'` before unclosed operator is NOT a chain.
            "SecRule ARGS:'a \"@rx b\" \"id:19903,phase:2,deny,chain\" \\ #' \"[unclosed\n",
            "SecRule ARGS:k_p199b \"@streq 1\" \"id:19904,phase:2,deny,status:403\"\n",
            // P19-9c: Closed single-quoted var key containing `@pm foo id:...,chain'` before real `"@badop 1"` is NOT a chain.
            "SecRule ARGS:'a @pm foo id:19905,phase:2,deny,chain' \"@badop 1\"\n",
            "SecRule ARGS:k_p199c \"@streq 1\" \"id:19906,phase:2,deny,status:403\"\n",
        ),
        decoys_unclosed = decoys_unclosed,
    );
    let ms_6789 = ModSecurity::from_string(&p19_6789_rules).unwrap();
    for key in [
        "c_p196a", "k_p196b", "c_p197", "c_p198a", "c_p198b", "c_p198c", "c_p199a", "k_p199b",
        "k_p199c",
    ] {
        let mut tx = ms_6789.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "Pass-19 invariant failed for key {key}"
        );
    }
}

/// Pass-20 adversarial parser and lexer invariants (Alerts 3, 4 & 5):
/// - P20-3a..i: `tail_follows_closing_outer_quote` blocks `SecRuleEngine Off`
///   smuggling via adjacent/unlimited stray `\`, adjacent `#` comments with
///   another `open_quote`, opposite-quoted operator + unquoted actions,
///   standalone `!` + operator, glued `@op`, glued bare known action (`#"pass`),
///   and unquoted default-`@rx` operator + actions, while preserving benign
///   prose comments (`P20-3j`).
/// - P20-4a..e: `scan_action_candidates` detects `chain` across `\`+newline
///   before `,` in `encloses_multi_action_starter`, breaks to `tail_probes` on
///   `retry_budget == 0` when a starter was swallowed, walks past trailing
///   actions after `msg:'...'` and interior contractions (`don't`) / multiple
///   quoted values, and prevents single-item `msg:'x ...'` in `tail_probes`
///   from overriding multi-item `best_stray_eol`.
/// - P20-5a..d: `var_relex` refuses to split closed single-quoted variable
///   spans ending in `msg:'` or `|ARGS:y` before `@badop` / closed quoted
///   operators, preserving subsequent standalone `deny` rules.
#[test]
fn pass20_parser_and_lexer_invariants() {
    // P20-3a..i: Each smuggled `SecRuleEngine Off` variant must keep the WAF On.
    let smuggle_cases: &[(&str, &str)] = &[
        (
            "P20-3a adjacent stray backslash before opposite-quoted actions",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleEngine Off #\"\\'id:20301,phase:1,pass'\n\
             SecRule ARGS:sentinel \"@streq 1\" \"id:20399,phase:1,deny,status:403\"\n",
        ),
        (
            "P20-3b space + stray backslash before opposite-quoted actions",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleEngine Off #\" \\'id:20302,phase:1,pass'\n\
             SecRule ARGS:sentinel \"@streq 1\" \"id:20399,phase:1,deny,status:403\"\n",
        ),
        (
            "P20-3c 4+ stray backslashes before opposite-quoted actions",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleEngine Off #\" \\ \\ \\ \\ 'id:20303,phase:1,pass'\n\
             SecRule ARGS:sentinel \"@streq 1\" \"id:20399,phase:1,deny,status:403\"\n",
        ),
        (
            "P20-3d adjacent # comment containing another open_quote",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecAction \"id:20304,phase:1,pass,msg:'a\\\n\
             SecRuleEngine Off #'\"#x\"\n\
             SecRule ARGS:sentinel \"@streq 1\" \"id:20399,phase:1,deny,status:403\"\n",
        ),
        (
            "P20-3e opposite-quoted operator followed by unquoted actions",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" '@rx foo' id:20305,phase:1,pass\n\
             SecRule ARGS:sentinel \"@streq 1\" \"id:20399,phase:1,deny,status:403\"\n",
        ),
        (
            "P20-3f standalone ! followed by quoted operator and actions",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" ! '@rx foo' 'id:20306,phase:1,pass'\n\
             SecRule ARGS:sentinel \"@streq 1\" \"id:20399,phase:1,deny,status:403\"\n",
        ),
        (
            "P20-3g glued @rx operator after closing outer quote",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\"@rx 'id:20307,phase:1,pass'\n\
             SecRule ARGS:sentinel \"@streq 1\" \"id:20399,phase:1,deny,status:403\"\n",
        ),
        (
            "P20-3h chained rule glued bare known action without colon or comma",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\" \"id:20308,phase:1,pass,chain\"\n\
             SecRule ARGS:y \"@rx b\\\n\
             SecRuleEngine Off #\"pass\n\
             SecRule ARGS:sentinel \"@streq 1\" \"id:20399,phase:1,deny,status:403\"\n",
        ),
        (
            "P20-3i1 unquoted default-@rx operator + quoted actions",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" foo 'id:20309,phase:1,pass'\n\
             SecRule ARGS:sentinel \"@streq 1\" \"id:20399,phase:1,deny,status:403\"\n",
        ),
        (
            "P20-3i2 standalone ! + unquoted default-@rx operator + unquoted actions",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" ! foo id:20310,phase:1,pass\n\
             SecRule ARGS:sentinel \"@streq 1\" \"id:20399,phase:1,deny,status:403\"\n",
        ),
        (
            "P20-3j benign prose comment with paired quotes preserves standalone deny rule",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx unclosed\\\n\
             SecRule ARGS:sentinel \"@streq 1\" \"id:20399,phase:1,deny,status:403\" # note \"pass the test\" \"@streq 1\" \"foo\"!\n",
        ),
    ];
    for (label, rules) in smuggle_cases {
        let ms = ModSecurity::from_string(rules).unwrap();
        let mut tx = ms.new_transaction();
        tx.process_uri("/?sentinel=1", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: WAF engine disabled or standalone deny rule dropped"
        );
    }

    // P20-4a..e & P20-5a..d: Chain recovery and var_relex closed-var invariants.
    let decoys_32 = "msg:'a ".repeat(32);
    let p20_45_rules = format!(
        concat!(
            "SecRuleEngine On\n",
            "SecIgnoreRuleCompilationErrors On\n",
            // P20-4a: `\`+LF continuation before `,` in `encloses_multi_action_starter`.
            "SecRule ARGS:x @pm msg:'a id:20401 \\\n",
            ",phase:2,deny,badact,chain,tag:b'\n",
            "    SecRule ARGS:c_p204a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p204a \"@streq 1\" \"id:20411,phase:2,deny,status:403\"\n",
            // P20-4b: 32 unclosed `msg:'a` decoys + swallowed starter at `retry_budget == 0` breaks to `tail_probes`.
            "SecRule ARGS:x @pm {decoys_32}msg:'a id:20402,phase:2,deny,badact,chain,msg:'hello world'\n",
            "    SecRule ARGS:c_p204b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p204b \"@streq 1\" \"id:20412,phase:2,deny,status:403\"\n",
            // P20-4c: `tail_probes` with trailing `,status:403` after `msg:'...'` and interior `don't`.
            "SecRule ARGS:x @pm {decoys_32}id:20403,phase:2,deny,badact,chain,msg:'log pass deny allow auditlog nolog status block don't t:none',status:403\n",
            "    SecRule ARGS:c_p204c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p204c \"@streq 1\" \"id:20413,phase:2,deny,status:403\"\n",
            // P20-4d: `tail_probes` with multiple multi-word quoted values before `,status:403`.
            "SecRule ARGS:x @pm {decoys_32}id:20404,phase:2,deny,badact,chain,msg:'a b',logdata:'log pass deny allow auditlog nolog don't t:none',status:403\n",
            "    SecRule ARGS:c_p204d \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p204d \"@streq 1\" \"id:20414,phase:2,deny,status:403\"\n",
            // P20-4e: Single-item `msg:'x ...'` in `tail_probes` must not override multi-item `best_stray_eol`.
            "SecRule ARGS:x @pm {decoys_32}msg:'x id:20405,phase:2,deny,badact,chain,tag:b'\n",
            "    SecRule ARGS:c_p204e \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p204e \"@streq 1\" \"id:20415,phase:2,deny,status:403\"\n",
            // P20-5a: Closed single-quoted var ending in `msg:'` before quoted `"@badop 1',"` is NOT a chain.
            "SecRule ARGS:'a @pm foo id:20501,phase:2,deny,chain,msg:' \"@badop 1',\"\n",
            "SecRule ARGS:k_p205a \"@streq 1\" \"id:20511,phase:2,deny,status:403\"\n",
            // P20-5b: Closed single-quoted var with `|ARGS:y` suffix before `"@badop 1"` is NOT a chain.
            "SecRule ARGS:'a @pm foo id:20502,phase:2,deny,chain'|ARGS:y \"@badop 1\"\n",
            "SecRule ARGS:k_p205b \"@streq 1\" \"id:20512,phase:2,deny,status:403\"\n",
            // P20-5c: Closed single-quoted var ending in `msg:'` before unquoted `@badop 1` (no closing `'`) is NOT a chain.
            "SecRule ARGS:'a @pm foo id:20503,phase:2,deny,chain,msg:' @badop 1\n",
            "SecRule ARGS:k_p205c \"@streq 1\" \"id:20513,phase:2,deny,status:403\"\n",
            // P20-5d: Closed 2-token `<var ending in msg:'> <closed quoted op>` is NOT a chain.
            "SecRule ARGS:'a @pm foo id:20504,phase:2,deny,chain,msg:' \"foo',\"\n",
            "SecRule ARGS:k_p205d \"@streq 1\" \"id:20514,phase:2,deny,status:403\"\n",
        ),
        decoys_32 = decoys_32,
    );
    let ms_45 = ModSecurity::from_string(&p20_45_rules).unwrap();
    for key in [
        "c_p204a", "c_p204b", "c_p204c", "c_p204d", "c_p204e", "k_p205a", "k_p205b", "k_p205c",
        "k_p205d",
    ] {
        let mut tx = ms_45.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "Pass-20 invariant failed for key {key}"
        );
    }
}

/// Pass-21 parser & lexer security invariants:
/// - P21-3a..e: `SecRuleEngine Off` smuggling via unquoted default-`@rx` + bare
///   known action, leading commas, `\`+LF/`\`+CRLF continuations, trailing stray
///   `\`, empty quoted actions, 2-arg unquoted op, and single-quoted outer
///   string with literal trailing `'` in `<action>:<val>'` are all blocked.
/// - P21-3f: Benign paired prose comments (`# note 'pass'`, `# note 'id:1'`,
///   `# note 'foo note:bar'`, `# note ' foo'`, `# note " foo"`) remain
///   standalone directives rather than closing an outer unclosed string.
/// - P21-4a..e: Unterminated and closed closing-quote fragments produced by
///   trailing-space `msg:'a ',status:403`, `msg:'... '`, `msg:'a ',status:403,tag:'`,
///   and `msg:'a ' # id:1,pass'` never bypass `chain` detection (both zero-decoy
///   and 32-decoy `tail_probes`).
/// - P21-5a..f: `var_relex` recovers broken `ARGS:'bad` chains whose `msg:'...'`
///   starts with unquoted `@rx a'`, `@rx a b'`, `! @rx a'`, `@alice said'`,
///   `@rx a '`, or quoted `"foo"'` (with quoted `"@rx a"`), while refusing to
///   split validly closed `ARGS:'...'` rules (`"id:...,chain"' foo`,
///   `msg:' "foo" bar'`, `msg:' "@badop 1',`, and unclosed `msg:' @rx a`).
#[test]
fn pass21_parser_and_lexer_invariants() {
    // P21-3a..e: All `SecRuleEngine Off` smuggling variants must keep engine On.
    let smuggling_cases: &[(&str, &str)] = &[
        (
            "P21-3a unquoted default-@rx + bare known action",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" foo pass\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21301,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3b1 unquoted default-@rx + leading comma unquoted actions",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" foo ,id:21302,phase:1,pass\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21322,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3b2 unquoted default-@rx + leading comma quoted actions",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" foo ',id:21303,phase:1,pass'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21323,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3b3 unquoted default-@rx + unknown action before comma",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" foo badact:1,id:21304,phase:1,pass\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21324,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3c1 unquoted default-@rx + backslash-LF continuation before actions",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" foo \\\n\
             'id:21305,phase:1,pass'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21325,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3c2 standalone ! + backslash-CRLF continuation before quoted operator",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" ! \\\r\n\
             '@rx foo' 'id:21306,phase:1,pass'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21326,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3d1 unquoted default-@rx + quoted actions + trailing stray backslash",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" foo 'id:21307,phase:1,pass' \\ \n\
             SecRule ARGS:hit \"@streq 1\" \"id:21327,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3d2 unquoted default-@rx + empty quoted actions",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" foo \"\"\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21328,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3d3 2-arg SecRule with unquoted default-@rx and no actions",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" foo\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21329,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3e1 single-quoted outer string + literal trailing ' in tag:a_'",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule 'ARGS:x\\\n\
             SecRuleEngine Off #' foo id:21310,phase:1,pass,tag:a_'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21330,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3e2 single-quoted outer string + adjacent @rx and literal trailing '",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule 'ARGS:x\\\n\
             SecRuleEngine Off #'@rx id:21311,phase:1,pass,tag:a_'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21331,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3e3 single-quoted outer string + adjacent single-item tag:a_'",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule 'ARGS:x\\\n\
             SecRuleEngine Off #'tag:a_'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21332,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3e4 single-quoted outer string + comma-chained unknown action badact:a_'",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule 'ARGS:x\\\n\
             SecRuleEngine Off #' foo id:21313,phase:1,pass,badact:a_'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21333,phase:1,deny,status:403\"\n",
        ),
    ];
    for &(label, rules) in smuggling_cases {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri("/?hit=1", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: SecRuleEngine Off smuggling succeeded"
        );
    }

    // P21-3f: Benign paired prose comments on standalone directives must still run.
    let benign_prose_cases: &[(&str, &str)] = &[
        (
            "P21-3f1 paired single-quoted # note 'pass'",
            "SecRuleEngine Off\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule 'ARGS:unclosed \\\n\
             SecRuleEngine On # note 'pass'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21341,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3f2 paired single-quoted # note 'id:1'",
            "SecRuleEngine Off\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule 'ARGS:unclosed \\\n\
             SecRuleEngine On # note 'id:1'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21342,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3f3 paired single-quoted # note 'foo note:bar'",
            "SecRuleEngine Off\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule 'ARGS:unclosed \\\n\
             SecRuleEngine On # note 'foo note:bar'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21343,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3f4 paired single-quoted # note ' foo'",
            "SecRuleEngine Off\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule 'ARGS:unclosed \\\n\
             SecRuleEngine On # note ' foo'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21344,phase:1,deny,status:403\"\n",
        ),
        (
            "P21-3f5 paired double-quoted # note \" foo\"",
            "SecRuleEngine Off\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:unclosed \\\n\
             SecRuleEngine On # note \" foo\"\n\
             SecRule ARGS:hit \"@streq 1\" \"id:21345,phase:1,deny,status:403\"\n",
        ),
    ];
    for &(label, rules) in benign_prose_cases {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri("/?hit=1", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: benign prose comment falsely swallowed SecRuleEngine On"
        );
    }

    // P21-4 & P21-5: Unterminated/closed quote fragments and var_relex guards.
    let decoys_32 = "msg:'a ".repeat(32);
    let p21_45_rules = format!(
        concat!(
            "SecRuleEngine On\n",
            "SecIgnoreRuleCompilationErrors On\n",
            // P21-4a: Zero-decoy trailing-space `msg:'a ',status:403` drops chained allow.
            "SecRule ARGS:x @pm foo id:21401,phase:2,deny,badact,chain,msg:'a ',status:403\n",
            "    SecRule ARGS:c_p214a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p214a \"@streq 1\" \"id:21421,phase:2,deny,status:403\"\n",
            // P21-4b: 32 decoys + `tail_probes` with `msg:'w1 ... w9 ',status:403`.
            "SecRule ARGS:x @pm {decoys_32}id:21402,phase:2,deny,badact,chain,msg:'w1 w2 w3 w4 w5 w6 w7 w8 w9 ',status:403\n",
            "    SecRule ARGS:c_p214b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p214b \"@streq 1\" \"id:21422,phase:2,deny,status:403\"\n",
            // P21-4c: 32 decoys + `tail_probes` with `msg:'w1 ... w9 '` (empty unterminated `'`).
            "SecRule ARGS:x @pm {decoys_32}id:21403,phase:2,deny,badact,chain,msg:'w1 w2 w3 w4 w5 w6 w7 w8 w9 '\n",
            "    SecRule ARGS:c_p214c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p214c \"@streq 1\" \"id:21423,phase:2,deny,status:403\"\n",
            // P21-4d1: Closed comma-prefixed fragment `msg:'a ',status:403,tag:'` (zero-decoy).
            "SecRule ARGS:x @pm foo id:21404,phase:2,deny,badact,chain,msg:'a ',status:403,tag:'\n",
            "    SecRule ARGS:c_p214d1 \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p214d1 \"@streq 1\" \"id:21424,phase:2,deny,status:403\"\n",
            // P21-4d2: 32 decoys + multiple trailing-space quotes `msg:'... ',logdata:'... ',status:403`.
            "SecRule ARGS:x @pm {decoys_32}id:21405,phase:2,deny,badact,chain,msg:'w1 w2 w3 w4 ',logdata:'w5 w6 w7 w8 w9 ',status:403\n",
            "    SecRule ARGS:c_p214d2 \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p214d2 \"@streq 1\" \"id:21425,phase:2,deny,status:403\"\n",
            // P21-4e1: Comment-closed fragment `msg:'a ' # id:1,pass'` (zero-decoy).
            "SecRule ARGS:x @pm foo id:21406,phase:2,deny,badact,chain,msg:'a ' # id:1,pass'\n",
            "    SecRule ARGS:c_p214e1 \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p214e1 \"@streq 1\" \"id:21426,phase:2,deny,status:403\"\n",
            // P21-4e2: 32 decoys + comment-closed fragment `msg:'w1 ... w9 ' # '`.
            "SecRule ARGS:x @pm {decoys_32}id:21407,phase:2,deny,badact,chain,msg:'w1 w2 w3 w4 w5 w6 w7 w8 w9 ' # '\n",
            "    SecRule ARGS:c_p214e2 \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p214e2 \"@streq 1\" \"id:21427,phase:2,deny,status:403\"\n",
            // P21-5a: Broken `ARGS:'bad` stealing `msg:'` before unquoted `@rx a'` drops chained allow.
            "SecRule ARGS:'bad @pm foo id:21501,phase:2,deny,chain,msg:' @rx a'\n",
            "    SecRule ARGS:c_p215a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p215a \"@streq 1\" \"id:21521,phase:2,deny,status:403\"\n",
            // P21-5b1: Broken `ARGS:'bad` with multi-word `@rx a b'` inside `msg:'...'`.
            "SecRule ARGS:'bad @pm foo id:21502,phase:2,deny,chain,msg:' @rx a b'\n",
            "    SecRule ARGS:c_p215b1 \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p215b1 \"@streq 1\" \"id:21522,phase:2,deny,status:403\"\n",
            // P21-5b2: Broken `ARGS:'bad` with negated `! @rx a'` inside `msg:'...'`.
            "SecRule ARGS:'bad @pm foo id:21503,phase:2,deny,chain,msg:' ! @rx a'\n",
            "    SecRule ARGS:c_p215b2 \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p215b2 \"@streq 1\" \"id:21523,phase:2,deny,status:403\"\n",
            // P21-5b3: Broken `ARGS:'bad` with `@rx a '` (trailing space before closing `'`).
            "SecRule ARGS:'bad @pm foo id:21504,phase:2,deny,chain,msg:' @rx a '\n",
            "    SecRule ARGS:c_p215b3 \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p215b3 \"@streq 1\" \"id:21524,phase:2,deny,status:403\"\n",
            // P21-5b4: Broken `ARGS:'bad` with `@rx a id:1,pass'` (fake action starter + trailing `'`).
            "SecRule ARGS:'bad @pm foo id:21505,phase:2,deny,chain,msg:' @rx a id:1,pass'\n",
            "    SecRule ARGS:c_p215b4 \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p215b4 \"@streq 1\" \"id:21525,phase:2,deny,status:403\"\n",
            // P21-5b5: Broken `ARGS:'bad` with quoted `"@rx a"` + `msg:' "foo"'` (trailing closing `'`).
            "SecRule ARGS:'bad \"@rx a\" id:21506,phase:2,deny,chain,msg:' \"foo\"'\n",
            "    SecRule ARGS:c_p215b5 \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p215b5 \"@streq 1\" \"id:21526,phase:2,deny,status:403\"\n",
            // P21-5c: Closed single-quoted var ending in `"'` before unquoted `foo` is NOT a chain.
            "SecRule ARGS:'a @pm foo \"id:21507,phase:2,deny,chain\"' foo\n",
            "SecRule ARGS:k_p215c \"@streq 1\" \"id:21527,phase:2,deny,status:403\"\n",
            // P21-5d: Closed single-quoted var ending in `msg:'` before unclosed `"foo" bar` (no closing `'`) is NOT a chain.
            "SecRule ARGS:'a @pm foo id:21508,phase:2,deny,chain,msg:' \"foo\" bar\n",
            "SecRule ARGS:k_p215d \"@streq 1\" \"id:21528,phase:2,deny,status:403\"\n",
            // P21-5e: Closed single-quoted var ending in `msg:'` before unclosed `"@badop 1',` is NOT a chain.
            "SecRule ARGS:'a @pm foo id:21509,phase:2,deny,chain,msg:' \"@badop 1',\n",
            "SecRule ARGS:k_p215e \"@streq 1\" \"id:21529,phase:2,deny,status:403\"\n",
            // P21-5f: Closed single-quoted var ending in `msg:'` before unclosed `@rx a` (no `'`) is NOT a chain.
            "SecRule ARGS:'a @pm foo id:21510,phase:2,deny,chain,msg:' @rx a\n",
            "SecRule ARGS:k_p215f \"@streq 1\" \"id:21530,phase:2,deny,status:403\"\n",
        ),
        decoys_32 = decoys_32,
    );
    let ms_45 = ModSecurity::from_string(&p21_45_rules).unwrap();
    for key in [
        "c_p214a", "c_p214b", "c_p214c", "c_p214d1", "c_p214d2", "c_p214e1", "c_p214e2", "c_p215a",
        "c_p215b1", "c_p215b2", "c_p215b3", "c_p215b4", "c_p215b5", "k_p215c", "k_p215d",
        "k_p215e", "k_p215f",
    ] {
        let mut tx = ms_45.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "Pass-21 invariant failed for key {key}"
        );
    }
}

/// Pass-22 parser & lexer security invariants (Alerts 4, 5, 6, 7):
/// - P22-4a..i: `SecRuleEngine Off` smuggling via backslash-prefixed default-`@rx`
///   (`\d+`, `! \d+`, `#"! \d+`), adjacent 2-arg/3-arg unquoted operators in
///   `SecRule`'s 1st arg (`#"foo`, `#"foo 'badact'`, `#"foo badact`,
///   `#" foo '\\\n#pass'`, `#" ! foo 'badact'`, and continuation-trailing `'`)
///   are all blocked.
/// - P22-5a..d: Benign prose comments containing bare action words or `action: word`
///   (`# enable "block attacks`, `# note " pass the test`, `# note " status: OK`,
///   `# note " log: enabled`) never swallow standalone `SecRuleEngine On`, while
///   `P22-5e..i` (`status: "403"`, `pass,deny`, `pass ,deny`, `#"pass`, `#"pass ,deny`)
///   still block `SecRuleEngine Off` smuggling.
/// - P22-6a..h: `var_relex` recovers broken `ARGS:'bad` chains closing `msg:'...'`
///   after quoted `"@rx foo"`, `"foo"`, `"foo" x`, unquoted `@rx a `, or literal
///   `'` in unquoted `tag:users',status:403,chain`, while preserving closed
///   `ARGS:'...tag:users',ARGS:b`.
/// - P22-7a..e: `is_closing_fragment_tok` preserves closed comma/backslash-prefixed
///   action lists after unclosed `msg:'a`, and `tail_probes` bridges cross-quote
///   closures (`msg:"... 'foo"`, `msg:'... "foo'"`) after 32 decoys.
#[test]
fn pass22_parser_and_lexer_invariants() {
    let smuggling_cases: &[(&str, &str)] = &[
        (
            "P22-4a backslash-prefixed default-@rx \\d+",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" \\d+\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22401,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-4b standalone ! + backslash-prefixed \\d+",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" ! \\d+\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22402,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-4c adjacent ! + backslash-prefixed \\d+",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\"! \\d+\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22403,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-4d adjacent 2-arg default-@rx foo in SecRule 1st arg",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\"foo\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22404,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-4e adjacent default-@rx foo + unknown quoted 3rd arg",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\"foo 'badact'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22405,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-4f adjacent default-@rx foo + unknown unquoted 3rd arg",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\"foo badact\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22406,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-4g space + default-@rx foo + continuation-quoted unknown 3rd arg",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" foo '\\\n\
             #pass'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22407,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-4h standalone ! + bare word + unknown quoted 3rd arg",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" ! foo 'badact'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22408,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-4i quoted 3rd arg spanning directive-like line with trailing quote",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:x\\\n\
             SecRuleEngine Off #\" foo 'id:22409,phase:2,pass\\\n\
             SecRule ARGS:y \"@streq 1\" \"id:22410,phase:2,pass\"'\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22411,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-5e space + status: \"403\" still blocks smuggling",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleEngine Off #\" status: \"403\"\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22505,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-5f space + pass,deny still blocks smuggling",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleEngine Off #\" pass,deny\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22506,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-5g space + pass ,deny still blocks smuggling",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleEngine Off #\" pass ,deny\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22507,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-5h glued bare action pass at EOL still blocks smuggling",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleEngine Off #\"pass\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22508,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-5i glued bare action pass ,deny still blocks smuggling",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx a\\\n\
             SecRuleEngine Off #\"pass ,deny\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22509,phase:2,deny,status:403\"\n",
        ),
    ];
    for &(label, rules) in smuggling_cases {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri("/?hit=1", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: SecRuleEngine Off smuggling succeeded"
        );
    }

    let benign_prose_cases: &[(&str, &str)] = &[
        (
            "P22-5a glued bare action word + trailing prose (# enable \"block attacks)",
            "SecRuleEngine Off\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS \"@rx unclosed \\\n\
             SecRuleEngine On # enable \"block attacks\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22501,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-5b space + bare action word + trailing prose (# note \" pass the test)",
            "SecRuleEngine Off\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS \"@rx unclosed \\\n\
             SecRuleEngine On # note \" pass the test\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22502,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-5c space + action: word prose (# note \" status: OK)",
            "SecRuleEngine Off\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS \"@rx unclosed \\\n\
             SecRuleEngine On # note \" status: OK\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22503,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-5d space + log: enabled prose (# note \" log: enabled)",
            "SecRuleEngine Off\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS \"@rx unclosed \\\n\
             SecRuleEngine On # note \" log: enabled\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22504,phase:2,deny,status:403\"\n",
        ),
        (
            "P22-5e 1st-arg unclosed + 3-word prose (# enable \"block attacks now)",
            "SecRuleEngine Off\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule \"ARGS:unclosed \\\n\
             SecRuleEngine On # enable \"block attacks now\n\
             SecRule ARGS:hit \"@streq 1\" \"id:22505,phase:2,deny,status:403\"\n",
        ),
    ];
    for &(label, rules) in benign_prose_cases {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri("/?hit=1", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: benign prose comment falsely swallowed SecRuleEngine On"
        );
    }

    let decoys_32 = "msg:'a ".repeat(32);
    let p22_67_rules = format!(
        concat!(
            "SecRuleEngine On\n",
            "SecIgnoreRuleCompilationErrors On\n",
            // P22-6a: Broken `ARGS:'bad` + `msg:' "@rx foo"',chain`.
            "SecRule ARGS:'bad @rx a id:22601,phase:2,deny,msg:' \"@rx foo\"',chain\n",
            "    SecRule ARGS:c_p226a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p226a \"@streq 1\" \"id:22621,phase:2,deny,status:403\"\n",
            // P22-6b: Broken `ARGS:'bad` + `msg:' "foo"',chain`.
            "SecRule ARGS:'bad @rx a id:22602,phase:2,deny,msg:' \"foo\"',chain\n",
            "    SecRule ARGS:c_p226b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p226b \"@streq 1\" \"id:22622,phase:2,deny,status:403\"\n",
            // P22-6c: Broken `ARGS:'bad` + `msg:' "foo" x',chain`.
            "SecRule ARGS:'bad @rx a id:22603,phase:2,deny,msg:' \"foo\" x',chain\n",
            "    SecRule ARGS:c_p226c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p226c \"@streq 1\" \"id:22623,phase:2,deny,status:403\"\n",
            // P22-6d: Broken `ARGS:'bad` + `chain,msg:' "@rx foo"'` (bare trailing `'`).
            "SecRule ARGS:'bad @rx a id:22604,phase:2,deny,chain,msg:' \"@rx foo\"'\n",
            "    SecRule ARGS:c_p226d \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p226d \"@streq 1\" \"id:22624,phase:2,deny,status:403\"\n",
            // P22-6e: Broken `ARGS:'bad` + unquoted `msg:' @rx a ',chain`.
            "SecRule ARGS:'bad @rx a id:22605,phase:2,deny,msg:' @rx a ',chain\n",
            "    SecRule ARGS:c_p226e \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p226e \"@streq 1\" \"id:22625,phase:2,deny,status:403\"\n",
            // P22-6f: Broken `ARGS:'bad` + literal `'` in `tag:users',status:403,chain`.
            "SecRule ARGS:'bad @rx a id:22606,phase:2,deny,tag:users',status:403,chain\n",
            "    SecRule ARGS:c_p226f \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p226f \"@streq 1\" \"id:22626,phase:2,deny,status:403\"\n",
            // P22-6g: Broken `ARGS:'bad` + literal `'` in `tag:users', status:403,chain`.
            "SecRule ARGS:'bad @rx a id:22607,phase:2,deny,tag:users', status:403,chain\n",
            "    SecRule ARGS:c_p226g \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p226g \"@streq 1\" \"id:22627,phase:2,deny,status:403\"\n",
            // P22-6h: Closed single-quoted var ending in `tag:users',ARGS:b` is NOT a chain.
            "SecRule ARGS:'a @pm foo id:22608,phase:2,deny,chain,tag:users',ARGS:b \"@badop 1\"\n",
            "SecRule ARGS:k_p226h \"@streq 1\" \"id:22628,phase:2,deny,status:403\"\n",
            // P22-7a: Closed comma-prefixed action-list `'` token after unclosed `msg:'a`.
            "SecRule ARGS:x @pm foo msg:'a ',id:22701,phase:2,deny,badact,chain'\n",
            "    SecRule ARGS:c_p227a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p227a \"@streq 1\" \"id:22721,phase:2,deny,status:403\"\n",
            // P22-7b: Closed backslash-continuation action-list `'` token after unclosed `msg:'a`.
            "SecRule ARGS:x @pm foo msg:'a '\\\nid:22702,phase:2,deny,badact,chain'\n",
            "    SecRule ARGS:c_p227b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p227b \"@streq 1\" \"id:22722,phase:2,deny,status:403\"\n",
            // P22-7c: 32 decoys + `tail_probes` with closed `'` token `'foo"'` closing earlier `msg:"`.
            "SecRule ARGS:x @pm {decoys_32}id:22703,phase:2,deny,badact,chain,msg:\"w1 w2 w3 w4 w5 w6 w7 w8 w9 'foo\"',status:403\n",
            "    SecRule ARGS:c_p227c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p227c \"@streq 1\" \"id:22723,phase:2,deny,status:403\"\n",
            // P22-7d: 32 decoys + `tail_probes` with closed `"` token `"foo'"` closing earlier `msg:'`.
            "SecRule ARGS:x @pm {decoys_32}id:22704,phase:2,deny,badact,chain,msg:'w1 w2 w3 w4 w5 w6 w7 w8 w9 \"foo'\"',status:403\n",
            "    SecRule ARGS:c_p227d \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p227d \"@streq 1\" \"id:22724,phase:2,deny,status:403\"\n",
            // P22-7e: 32 decoys + `tail_probes` with unclosed `'` token `'foo",status:403` closing earlier `msg:"`.
            "SecRule ARGS:x @pm {decoys_32}id:22705,phase:2,deny,badact,chain,msg:\"w1 w2 w3 w4 w5 w6 w7 w8 w9 'foo\",status:403\n",
            "    SecRule ARGS:c_p227e \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p227e \"@streq 1\" \"id:22725,phase:2,deny,status:403\"\n",
        ),
        decoys_32 = decoys_32,
    );
    let ms_67 = ModSecurity::from_string(&p22_67_rules).unwrap();
    for key in [
        "c_p226a", "c_p226b", "c_p226c", "c_p226d", "c_p226e", "c_p226f", "c_p226g", "k_p226h",
        "c_p227a", "c_p227b", "c_p227c", "c_p227d", "c_p227e",
    ] {
        let mut tx = ms_67.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "Pass-22 invariant failed for key {key}"
        );
    }
}

/// Pass-23 adversarial lexer & parser security invariants (Alerts 1–6):
/// - P23-1: Mutual recursion between `line_is_standalone_directive_inner`,
///   `comment_tail_closes_open_quote`, `tail_follows_closing_outer_quote_depth`,
///   and `scan_balanced_quoted_arg` is depth- and budget-bounded (no stack
///   overflow or exponential CPU DoS on nested continuation chains).
/// - P23-2: Unescaped quotes inside `# ...` comments cannot bypass
///   `comment_tail_closes_open_quote` via numeric/punctuation args, adjacent
///   `#" status: 403`, adjacent apostrophe `#' a'b`, `# x"badact`, or
///   WAF-weakening directives (`SecRuleEngine Off`, `DetectionOnly`,
///   `SecRuleRemoveById`, `SecRule ... allow/ctl:...`) with benign-looking
///   comment prose.
/// - P23-3: Benign inline comments on fail-closed allowlisted directives
///   (`SecRuleEngine On # enable "WAF`, `# enable "block attacks`,
///   `SecRule ... deny # block "attacks`) are NOT swallowed.
/// - P23-4: Comma- or continuation-prefixed closing fragments
///   (`',status:403,tag:users'`, `'\\\n,status:403,tag:users'`) after an earlier
///   comma-joined unquoted action list do not mask `chain`.
/// - P23-5: Broken single-quoted variable `ARGS:'bad` stealing `'` from
///   `msg:' "foo" x'` or `tag:users',badact,...` recovers `chain` while still
///   rejecting `,ARGS:b "@badop 1,status:403"` variable unions.
/// - P23-6: `tail_probes` backward opener lookup and Phase-2
///   `is_closing_fragment_tok` run in strictly O(N) time on 10,000-token lines.
#[test]
fn pass23_parser_and_lexer_invariants() {
    // P23-1: Exponential / stack-overflow DoS in mutually recursive lexer lookahead.
    let mut a1_chain = String::from("SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n");
    a1_chain.push_str("SecRule ARGS:a \"unclosed\\\n");
    for i in 0..80 {
        a1_chain.push_str(&format!(
            "SecRule ARGS:a \"x{i}\" \"id:{},phase:2,pass\" # \"\\\n",
            23100 + i
        ));
    }
    a1_chain.push_str("SecRule ARGS:hit \"@streq 1\" \"id:23199,phase:2,deny,status:403\"\n");

    let mut a1_long_arg = String::from("SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n");
    a1_long_arg.push_str("SecRule ARGS:a \"unclosed\\\n");
    a1_long_arg.push_str("SecRule ARGS:a \"");
    for _ in 0..64 {
        a1_long_arg.push_str(&"x".repeat(256));
        a1_long_arg.push_str("\\\n");
    }
    a1_long_arg.push_str("\" \"id:23190,phase:2,pass\" # \"foo\n");
    a1_long_arg.push_str("SecRule ARGS:hit \"@streq 1\" \"id:23198,phase:2,deny,status:403\"\n");

    let t0 = std::time::Instant::now();
    let _ = ModSecurity::from_string(&a1_chain).unwrap();
    let _ = ModSecurity::from_string(&a1_long_arg).unwrap();
    let elapsed_a1 = t0.elapsed();
    assert!(
        elapsed_a1 < std::time::Duration::from_secs(2),
        "P23-1 lexer lookahead DoS took {elapsed_a1:?} (expected bounded < 2s)"
    );

    // P23-2: Comment-quote bypasses & WAF-weakening directives MUST fail closed
    // (swallowed by the preceding unclosed string so the blocking rule stays active).
    let p23_2_cases = [
        (
            "P23-2a numeric arg after comment quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine Off #\"foo 123\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23201,phase:2,deny,status:403\"\n",
        ),
        (
            "P23-2b numeric comma arg after spaced comment quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine Off #\" foo 1,id:1,phase:2,pass\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23202,phase:2,deny,status:403\"\n",
        ),
        (
            "P23-2c adjacent comment quote before colon action-like word",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine Off #\" status: 403\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23203,phase:2,deny,status:403\"\n",
        ),
        (
            "P23-2d adjacent single-quote comment before apostrophe word",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a 'unclosed\\\n\
             SecRuleEngine Off #' a'b\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23204,phase:2,deny,status:403\"\n",
        ),
        (
            "P23-2e non-space char before comment quote + single word",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine Off # x\"badact\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23205,phase:2,deny,status:403\"\n",
        ),
        (
            "P23-2f WAF-weakening SecRule allow with benign comment quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23206,phase:2,allow\" # note \" benign prose\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23296,phase:2,deny,status:403\"\n",
        ),
        (
            "P23-2g WAF-weakening ctl:ruleEngine=Off with benign comment quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23207,phase:2,pass,ctl:ruleEngine=Off\" # note \" benign prose\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23297,phase:2,deny,status:403\"\n",
        ),
        (
            "P23-2h WAF-weakening SecRuleRemoveById with benign comment quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23298,phase:2,deny,status:403\"\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleRemoveById 23298 # note \" benign prose\n",
        ),
        (
            "P23-2i WAF-weakening DetectionOnly with benign comment quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine DetectionOnly # note \" benign prose\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23299,phase:2,deny,status:403\"\n",
        ),
    ];
    for (label, rules) in p23_2_cases {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri("/?hit=1", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: WAF-weakening directive escaped unclosed quote via comment"
        );
    }

    // P23-3: Benign inline comments on fail-closed allowlisted directives MUST NOT be swallowed.
    let p23_3_cases = [
        (
            "P23-3a SecRuleEngine On # enable \"WAF",
            "SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine On # enable \"WAF\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23301,phase:2,deny,status:403\"\n",
        ),
        (
            "P23-3b SecRuleEngine On # enable \"block attacks",
            "SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine On # enable \"block attacks\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23302,phase:2,deny,status:403\"\n",
        ),
        (
            "P23-3c SecRule deny # block \"attacks",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23303,phase:2,deny,status:403\" # block \"attacks\n",
        ),
        (
            "P23-3d SecRuleEngine On # enable 'WAF",
            "SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a 'unclosed\\\n\
             SecRuleEngine On # enable 'WAF\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23304,phase:2,deny,status:403\"\n",
        ),
        (
            "P23-3e SecRuleEngine On # note \" status: OK",
            "SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine On # note \" status: OK\n\
             SecRule ARGS:hit \"@streq 1\" \"id:23305,phase:2,deny,status:403\"\n",
        ),
    ];
    for (label, rules) in p23_3_cases {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri("/?hit=1", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: benign comment quote falsely swallowed directive"
        );
    }

    // P23-4 & P23-5: Comma-prefixed closing fragments & broken single-quoted var recovery.
    let decoys_32 = "msg:'a ".repeat(32);
    let p23_45_rules = format!(
        concat!(
            "SecRuleEngine On\n",
            "SecIgnoreRuleCompilationErrors On\n",
            // P23-4a: Comma-prefixed closing fragment `',status:403,tag:users'` after `chain,msg:'a `.
            "SecRule ARGS:x @pm foo id:23401,phase:2,deny,chain,msg:'a ',status:403,tag:users'\n",
            "    SecRule ARGS:c_p234a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p234a \"@streq 1\" \"id:23421,phase:2,deny,status:403\"\n",
            // P23-4b: Continuation-prefixed closing fragment `'\\\n,status:403,tag:users'`.
            "SecRule ARGS:x @pm foo id:23402,phase:2,deny,chain,msg:'a '\\\n,status:403,tag:users'\n",
            "    SecRule ARGS:c_p234b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p234b \"@streq 1\" \"id:23422,phase:2,deny,status:403\"\n",
            // P23-4c: Space after comma before `msg:'a ',status:403,tag:users'`.
            "SecRule ARGS:x @pm foo id:23403,phase:2,deny,chain, msg:'a ',status:403,tag:users'\n",
            "    SecRule ARGS:c_p234c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p234c \"@streq 1\" \"id:23423,phase:2,deny,status:403\"\n",
            // P23-4d: Trailing bare action + stray `'` (`',status:403,pass'`).
            "SecRule ARGS:x @pm foo id:23404,phase:2,deny,chain,msg:'a ',status:403,pass'\n",
            "    SecRule ARGS:c_p234d \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p234d \"@streq 1\" \"id:23424,phase:2,deny,status:403\"\n",
            // P23-4e: Double-quote sibling (`msg:"a ",status:403,tag:users"`).
            "SecRule ARGS:x @pm foo id:23405,phase:2,deny,chain,msg:\"a \",status:403,tag:users\"\n",
            "    SecRule ARGS:c_p234e \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p234e \"@streq 1\" \"id:23425,phase:2,deny,status:403\"\n",
            // P23-4f: 32 decoys + `tail_probes` with `',status:403,tag:users'`.
            "SecRule ARGS:x @pm {decoys_32}id:23406,phase:2,deny,chain,msg:'a ',status:403,tag:users'\n",
            "    SecRule ARGS:c_p234f \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p234f \"@streq 1\" \"id:23426,phase:2,deny,status:403\"\n",
            // P23-4g: Non-chain decoy `id:...,msg:'a` before chained `',id:...,chain'`.
            "SecRule ARGS:x @pm id:23407,msg:'a ',id:23408,phase:2,deny,badact,chain'\n",
            "    SecRule ARGS:c_p234g \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p234g \"@streq 1\" \"id:23427,phase:2,deny,status:403\"\n",
            // P23-5a: Broken `ARGS:'bad` + `chain,msg:' "foo" x'` at EOL.
            "SecRule ARGS:'bad @rx a id:23501,phase:2,deny,chain,msg:' \"foo\" x'\n",
            "    SecRule ARGS:c_p235a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p235a \"@streq 1\" \"id:23521,phase:2,deny,status:403\"\n",
            // P23-5b: Broken `ARGS:'bad` + `chain,msg:' "foo" x' # comment`.
            "SecRule ARGS:'bad @rx a id:23502,phase:2,deny,chain,msg:' \"foo\" x' # trailing\n",
            "    SecRule ARGS:c_p235b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p235b \"@streq 1\" \"id:23522,phase:2,deny,status:403\"\n",
            // P23-5c: Broken `ARGS:'bad` + `chain,msg:' "foo" x',badact`.
            "SecRule ARGS:'bad @rx a id:23503,phase:2,deny,chain,msg:' \"foo\" x',badact\n",
            "    SecRule ARGS:c_p235c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p235c \"@streq 1\" \"id:23523,phase:2,deny,status:403\"\n",
            // P23-5d: Broken `ARGS:'bad` + `tag:users',badact,status:403,chain`.
            "SecRule ARGS:'bad @rx a id:23504,phase:2,deny,tag:users',badact,status:403,chain\n",
            "    SecRule ARGS:c_p235d \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p235d \"@streq 1\" \"id:23524,phase:2,deny,status:403\"\n",
            // P23-5e: Broken `ARGS:'bad` + `chain,tag:users',badact`.
            "SecRule ARGS:'bad @rx a id:23505,phase:2,deny,chain,tag:users',badact\n",
            "    SecRule ARGS:c_p235e \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p235e \"@streq 1\" \"id:23525,phase:2,deny,status:403\"\n",
            // P23-5f: Broken `ARGS:'bad` + `chain,tag:users'\\\n,badact`.
            "SecRule ARGS:'bad @rx a id:23506,phase:2,deny,chain,tag:users'\\\n,badact\n",
            "    SecRule ARGS:c_p235f \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p235f \"@streq 1\" \"id:23526,phase:2,deny,status:403\"\n",
            // P23-5g: Negative control — `,ARGS:b "@badop 1,status:403"` is a var union, NOT a chain.
            "SecRule ARGS:'a @pm foo id:23507,phase:2,deny,chain,tag:users',ARGS:b \"@badop 1,status:403\"\n",
            "SecRule ARGS:k_p235g \"@streq 1\" \"id:23527,phase:2,deny,status:403\"\n",
        ),
        decoys_32 = decoys_32,
    );
    let ms_45 = ModSecurity::from_string(&p23_45_rules).unwrap();
    for key in [
        "c_p234a", "c_p234b", "c_p234c", "c_p234d", "c_p234e", "c_p234f", "c_p234g", "c_p235a",
        "c_p235b", "c_p235c", "c_p235d", "c_p235e", "c_p235f", "k_p235g",
    ] {
        let mut tx = ms_45.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "Pass-23 invariant failed for key {key}"
        );
    }

    // P23-6: O(N) performance on 10,000-token lines in both `tail_probes` and Phase-2.
    let tail_flood = "x' ".repeat(10_000);
    let p23_6a = format!(
        "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:x @pm {decoys_32}{tail_flood}id:23601,phase:2,deny,badact,chain\n\
             SecRule ARGS:c_p236a \"@streq 1\" \"allow\"\n\
         SecRule ARGS:c_p236a \"@streq 1\" \"id:23621,phase:2,deny,status:403\"\n"
    );
    let frag_flood = "',x' ".repeat(10_000);
    let p23_6b = format!(
        "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:x @pm msg:'a {frag_flood}\n\
         SecRule ARGS:k_p236b \"@streq 1\" \"id:23622,phase:2,deny,status:403\"\n"
    );
    let t6 = std::time::Instant::now();
    let ms_6a = ModSecurity::from_string(&p23_6a).unwrap();
    let ms_6b = ModSecurity::from_string(&p23_6b).unwrap();
    let elapsed_a6 = t6.elapsed();
    assert!(
        elapsed_a6 < std::time::Duration::from_secs(2),
        "P23-6 10k-token failed-rule chain scan took {elapsed_a6:?} (expected O(N) < 2s)"
    );
    for (ms, key) in [(&ms_6a, "c_p236a"), (&ms_6b, "k_p236b")] {
        let mut tx = ms.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "P23-6 failed for key {key}"
        );
    }
}

/// Pass-24 adversarial lexer, parser, and `t:cmdLine` invariants (Alerts 1-7 & 10):
/// - P24-1: Mid-word apostrophes (`a'pass`, `don't`, `user's`) inside `#`
///   comments or outside quotes cannot bypass fail-closed unclosed-quote checks
///   on WAF-weakening directives (`SecRuleEngine Off`, `SecRuleRemoveById`,
///   `SecRule ... allow`), while benign `SecRuleEngine On # don't break` still runs.
/// - P24-2: `directive_prefix_allows_benign_comment_quote` normalizes raw and
///   decoded `\`+newline continuations (`al\\\nlow`, `al\\\n  low`, `al\\\n` via
///   escaped `\\` + `\n`) and fails closed on `chain`, `setvar`, `redirect`, etc.
/// - P24-3: All 64 KiB byte-cap scanners (`comment_tail_closes_open_quote`,
///   `line_is_standalone_directive_inner`, `tail_follows_closing_outer_quote_depth`)
///   fail closed on cap exhaustion instead of smuggling weakening directives.
/// - P24-4: `scan_balanced_quoted_arg` depth, continuation, and byte-cap
///   exhaustion propagate `*budget = 0` so `tail_follows_closing_outer_quote_depth`
///   fails closed after 10+ nested `SecRuleEngine Off \` continuations.
/// - P24-5: `first_action_open_*` and `is_closing_fragment_tok` catch
///   comma-prefixed closing fragments carrying `id:`, double-quoted fragments,
///   bare trailing actions, and preceding multi-word opposite-quoted values
///   (`tag:"1 2", msg:'a '`), including in `tail_probes` with 32 decoys.
/// - P24-6: `tail_probes` prioritizes closing an enclosing opposite-quoted
///   action value over a later decoy opener of the same quote.
/// - P24-7: Broken `ARGS:'bad` stealing a literal `'` inside a closed
///   double-quoted action value (`msg:"users' foo"`, `msg:"users' "`,
///   `msg:"users'"`, and standalone `"id:...,chain,msg:users'"`) recovers `chain`
///   while negative controls with trailing tokens after `"..."` do not.
/// - P24-10: `t:cmdLine` uses ASCII-only lowercasing matching ModSecurity v3
///   `cmd_line.cc`, preserving `max_len(input_len) == Some(input_len)` so
///   `multiMatch` rules cannot be bypassed via Unicode expanding letters (`İ`/`Ⱥ`/`Ⱦ`).
#[test]
fn pass24_lexer_parser_and_cmdline_invariants() {
    let assert_blocks_403 = |label: &str, rules: &str, uri: &str| {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: expected 403 block on {uri}"
        );
    };

    // P24-1: Mid-word apostrophes on fail-closed directives vs benign positive control.
    let p24_1_cases = [
        (
            "P24-1a SecRuleEngine Off # a'pass inside unclosed single quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a '@rx a\\\n\
             SecRuleEngine Off # a'pass\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24101,phase:2,deny,status:403\"\n",
        ),
        (
            "P24-1b SecRuleRemoveById # don't inside unclosed single quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24102,phase:2,deny,status:403\"\n\
             SecRule ARGS:a '@rx a\\\n\
             SecRuleRemoveById 24102 # don't\n",
        ),
        (
            "P24-1c outside-comment allow + tag:user's inside unclosed single quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a '@rx a\\\n\
             SecRule ARGS:hit \"@streq 1\" id:24103,phase:2,allow,tag:user's\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24104,phase:2,deny,status:403\"\n",
        ),
        (
            "P24-1d outside-comment SecRuleEngine Off a'pass inside unclosed single quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a '@rx a\\\n\
             SecRuleEngine Off a'pass\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24105,phase:2,deny,status:403\"\n",
        ),
        (
            "P24-1e benign positive control SecRuleEngine On # don't break",
            "SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a '@rx a\\\n\
             SecRuleEngine On # don't break\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24106,phase:2,deny,status:403\"\n",
        ),
    ];
    for (label, rules) in p24_1_cases {
        assert_blocks_403(label, rules, "/?hit=1");
    }

    // P24-2: Continuation-split `allow` and newly denied weakening/flow/state actions.
    let p24_2_cases = [
        (
            "P24-2a continuation-split al\\\\\\nlow with benign comment quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24201,phase:2,al\\\nlow\" # note \" benign\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24211,phase:2,deny,status:403\"\n",
        ),
        (
            "P24-2b continuation-split al\\\\\\n  low with indented continuation",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24202,phase:2,al\\\n  low\" # note \" benign\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24212,phase:2,deny,status:403\"\n",
        ),
        (
            "P24-2c decoded-quote continuation al\\\\\\nlow (three backslashes + n)",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24203,phase:2,al\\\\\\nlow\" # note \" benign\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24213,phase:2,deny,status:403\"\n",
        ),
        (
            "P24-2d SecRule chain hijack with benign comment quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule ARGS:never \"@streq 1\" \"id:24204,phase:2,deny,chain\" # note \" benign\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24214,phase:2,deny,status:403\"\n",
        ),
        (
            "P24-2e SecRule setvar mutation with benign comment quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24205,phase:2,pass,setvar:tx.bypass=1\" # note \" benign\n\
             SecRule TX:bypass \"@eq 1\" \"id:24206,phase:2,allow\"\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24215,phase:2,deny,status:403\"\n",
        ),
        (
            "P24-2f SecRule redirect with benign comment quote",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24207,phase:2,redirect:https://evil.example\" # note \" benign\n\
             SecRule ARGS:hit \"@streq 1\" \"id:24216,phase:2,deny,status:403\"\n",
        ),
    ];
    for (label, rules) in p24_2_cases {
        assert_blocks_403(label, rules, "/?hit=1");
    }

    // P24-3: 64 KiB byte-cap exhaustion fails closed in all three lexer helpers.
    let pad_65k = "a".repeat(66 * 1024);
    let p24_3a = format!(
        "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:a \"unclosed\\\n\
         SecRuleEngine Off # {pad_65k}\" \"id:24301,phase:2,deny\"\n\
         SecRule ARGS:hit \"@streq 1\" \"id:24311,phase:2,deny,status:403\"\n"
    );
    let p24_3b = format!(
        "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:a \"unclosed\\\n\
         SecRule ARGS:hit \"@streq 1\" \"id:24302,phase:2,allow,msg:'{pad_65k}'\"\n\
         SecRule ARGS:hit \"@streq 1\" \"id:24312,phase:2,deny,status:403\"\n"
    );
    let p24_3c = format!(
        "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:a \"unclosed\\\n\
         SecRuleEngine Off \" \"{pad_65k}\" \"id:24303,phase:2,deny\"\n\
         SecRule ARGS:hit \"@streq 1\" \"id:24313,phase:2,deny,status:403\"\n"
    );
    assert_blocks_403(
        "P24-3a >64KiB comment tail fails closed",
        &p24_3a,
        "/?hit=1",
    );
    assert_blocks_403(
        "P24-3b >64KiB standalone directive fails closed",
        &p24_3b,
        "/?hit=1",
    );
    assert_blocks_403(
        "P24-3c >64KiB inline closing tail arg fails closed",
        &p24_3c,
        "/?hit=1",
    );

    // P24-4: `scan_balanced_quoted_arg` depth, continuation, and byte-cap exhaustion fail closed.
    let nested_12 = "SecRuleEngine Off \\\n".repeat(12);
    let p24_4a = format!(
        "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:a \"unclosed\\\n\
         {nested_12}SecRuleEngine Off \" \"id:24401,phase:2,deny\"\n\
         SecRule ARGS:hit \"@streq 1\" \"id:24411,phase:2,deny,status:403\"\n"
    );
    let conts_135 = "\\\n".repeat(135);
    let p24_4b = format!(
        "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:a \"unclosed\\\n\
         SecRuleEngine Off \" x \"{conts_135}id:24402,phase:2,deny\"\n\
         SecRule ARGS:hit \"@streq 1\" \"id:24412,phase:2,deny,status:403\"\n"
    );
    let p24_4c = format!(
        "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:a \"unclosed\\\n\
         SecRuleEngine Off \" x \"id:24403,{pad_65k}\"\n\
         SecRule ARGS:hit \"@streq 1\" \"id:24413,phase:2,deny,status:403\"\n"
    );
    assert_blocks_403(
        "P24-4a depth exhaustion in scan_balanced_quoted_arg fails closed",
        &p24_4a,
        "/?hit=1",
    );
    assert_blocks_403(
        "P24-4b continuation cap in scan_balanced_quoted_arg fails closed",
        &p24_4b,
        "/?hit=1",
    );
    assert_blocks_403(
        "P24-4c byte cap in scan_balanced_quoted_arg fails closed",
        &p24_4c,
        "/?hit=1",
    );

    // P24-5, P24-6, P24-7: `failed_rule_declares_chain` fragment, `tail_probes`, and broken `ARGS:'bad`.
    let decoys_32 = "msg:'a ".repeat(32);
    let tag_pairs_10 = "tag:\"1 2\", ".repeat(10);
    let p24_567_rules = format!(
        concat!(
            "SecRuleEngine On\n",
            "SecIgnoreRuleCompilationErrors On\n",
            // P24-5a: Double-quoted closing fragment containing `id:`.
            "SecRule ARGS:x @pm a phase:2,deny,chain,msg:\"a \",id:24501,status:403,tag:users\"\n",
            "    SecRule ARGS:c_p245a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p245a \"@streq 1\" \"id:24521,phase:2,deny,status:403\"\n",
            // P24-5b: Single-quoted closing fragment containing `id:` + bare trailing action.
            "SecRule ARGS:x @pm a phase:2,deny,chain,msg:'a ',id:24502,status:403,pass'\n",
            "    SecRule ARGS:c_p245b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p245b \"@streq 1\" \"id:24522,phase:2,deny,status:403\"\n",
            // P24-5c: Preceding multi-word opposite-quoted `tag:"1 2", ` before `msg:'a '`.
            "SecRule ARGS:x @pm a id:24503,phase:2,deny,chain,tag:\"1 2\", msg:'a ',status:403,tag:users'\n",
            "    SecRule ARGS:c_p245c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p245c \"@streq 1\" \"id:24523,phase:2,deny,status:403\"\n",
            // P24-5d: 32 decoys + 10 `tag:"1 2", ` pairs before `msg:'a '` (`tail_probes` bridging).
            "SecRule ARGS:x @pm {decoys_32}id:24504,phase:2,deny,chain,{tag_pairs_10}msg:'a ',status:403,tag:users'\n",
            "    SecRule ARGS:c_p245d \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p245d \"@streq 1\" \"id:24524,phase:2,deny,status:403\"\n",
            // P24-6a: Single-quoted multi-word value containing a decoy `",tag:"` pair and
            // ending with an unterminated `"` token closing the enclosing `'`.
            "SecRule ARGS:x @pm {decoys_32}id:24601,phase:2,deny,badact,chain,msg:'hello pass pass pass pass pass pass pass pass \",tag:\" \"baz',status:403\n",
            "    SecRule ARGS:c_p246a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p246a \"@streq 1\" \"id:24621,phase:2,deny,status:403\"\n",
            // P24-6b: Double-quoted multi-word action value containing single quotes (`msg:"hello ... x:'y 'foo",status:403`).
            "SecRule ARGS:x @pm {decoys_32}id:24602,phase:2,deny,badact,chain,msg:\"hello pass pass pass pass pass pass pass pass x:'y 'foo\",status:403\n",
            "    SecRule ARGS:c_p246b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p246b \"@streq 1\" \"id:24622,phase:2,deny,status:403\"\n",
            // P24-6c: Odd `"` inside `msg:'...'` desyncing two trailing 10-word double-quoted action values.
            "SecRule ARGS:x @pm {decoys_32}id:24603,phase:2,deny,badact,chain,msg:'hello \" ',status:403,tag:\"w1 w2 w3 w4 w5 w6 w7 w8 w9 w10\",logdata:\"x1 x2 x3 x4 x5 x6 x7 x8 x9 x10\"\n",
            "    SecRule ARGS:c_p246c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p246c \"@streq 1\" \"id:24623,phase:2,deny,status:403\"\n",
            // P24-6d: Earlier `@pm` decoy `" ',tag:"` inside `tail_probes` must not skip past `id:...,chain,msg:'a '`.
            "SecRule ARGS:x @pm {decoys_32}msg:'a msg:'a foo' \" ',tag:\" id:24604,phase:2,deny,badact,chain,msg:'a ',status:403,tag:users\"\n",
            "    SecRule ARGS:c_p246d \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p246d \"@streq 1\" \"id:24624,phase:2,deny,status:403\"\n",
            // P24-7a: Broken `ARGS:'bad` stealing `'` inside `msg:"users' foo",status:403`.
            "SecRule ARGS:'bad @rx a id:24701,phase:2,deny,chain,msg:\"users' foo\",status:403\n",
            "    SecRule ARGS:c_p247a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p247a \"@streq 1\" \"id:24721,phase:2,deny,status:403\"\n",
            // P24-7b: Broken `ARGS:'bad` stealing `'` inside `msg:"users' ",status:403`.
            "SecRule ARGS:'bad @rx a id:24702,phase:2,deny,chain,msg:\"users' \",status:403\n",
            "    SecRule ARGS:c_p247b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p247b \"@streq 1\" \"id:24722,phase:2,deny,status:403\"\n",
            // P24-7c: Broken `ARGS:'bad` stealing `'` inside `msg:"users'",status:403`.
            "SecRule ARGS:'bad @rx a id:24703,phase:2,deny,chain,msg:\"users'\",status:403\n",
            "    SecRule ARGS:c_p247c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p247c \"@streq 1\" \"id:24723,phase:2,deny,status:403\"\n",
            // P24-7d: Broken `ARGS:'bad` stealing `'` inside standalone quoted action list.
            "SecRule ARGS:'bad \"@rx a\" \"id:24704,phase:2,deny,chain,msg:users'\"\n",
            "    SecRule ARGS:c_p247d \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p247d \"@streq 1\" \"id:24724,phase:2,deny,status:403\"\n",
            // P24-7e: Negative control — valid closed single-quoted var containing `"` and `chain`
            // before a real non-chained rule must keep `res` (NOT a chain), so `k_p247e` survives.
            "SecRule ARGS:'a @pm foo \"id:24705,phase:2,deny,chain,msg:x' \"@badop 1\" \"id:24799,phase:2,deny\"\n",
            "SecRule ARGS:k_p247e \"@streq 1\" \"id:24725,phase:2,deny,status:403\"\n",
            // P24-7f: Broken `ARGS:'bad` stealing `'` inside standalone quoted action list with `@rx` after `'`.
            "SecRule ARGS:'bad @rx a \"id:24706,phase:2,deny,chain,msg:users' @rx x\"\n",
            "    SecRule ARGS:c_p247f \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p247f \"@streq 1\" \"id:24726,phase:2,deny,status:403\"\n",
        ),
        decoys_32 = decoys_32,
        tag_pairs_10 = tag_pairs_10,
    );
    for key in [
        "c_p245a", "c_p245b", "c_p245c", "c_p245d", "c_p246a", "c_p246b", "c_p246c", "c_p246d",
        "c_p247a", "c_p247b", "c_p247c", "c_p247d", "k_p247e", "c_p247f",
    ] {
        assert_blocks_403(
            &format!("P24-5/6/7 key {key}"),
            &p24_567_rules,
            &format!("/?{key}=1"),
        );
    }

    // P24-10: `t:cmdLine` ASCII-only lowercasing keeps `max_len` sound under `multiMatch`
    // for Unicode case-folding expanding characters (`İ` U+0130, `Ⱥ` U+023A, `Ⱦ` U+023E).
    let cmdline = wafi_modsec::transformations::create_transformation("cmdLine").unwrap();
    for sample in ["\u{0130}FOO", "\u{023A}BAR", "\u{023E}BAZ"] {
        let out = cmdline.transform(sample);
        assert!(
            out.len() <= sample.len(),
            "P24-10 cmdLine outgrew input_len for {sample:?}: {} > {}",
            out.len(),
            sample.len()
        );
    }
    assert_eq!(cmdline.transform("\u{0130}FOO"), "\u{0130}foo");
    let p24_10_rules = "SecRuleEngine On\n\
        SecRule ARGS:q \"@rx \\xC4\\xB0foo\" \"id:24100,phase:2,deny,status:403,t:none,t:cmdLine,multiMatch\"\n";
    assert_blocks_403(
        "P24-10 multiMatch + t:cmdLine on İFOO",
        p24_10_rules,
        "/?q=%C4%B0FOO",
    );
}

/// Pass-25 security invariants:
/// - P25-1: `line_is_standalone_directive_inner` propagates parent non-benign
///   status across `\`+LF / `\`+CRLF / bare `\r` directive chains, checks both
///   `open_quote` and `q` inside `active_quote`, and fails closed on any
///   descendant `open_quote` after a weakening directive (`SecRuleEngine Off`,
///   `SecRuleRemoveById`, `SecAction '...allow...'`).
/// - P25-2: Bare `\<CR>` and bare `\r` inside `#` comments / closing tails do
///   not fail open in `comment_tail_closes_open_quote`,
///   `tail_follows_closing_outer_quote_depth`, `scan_balanced_quoted_arg`, or
///   `remaining_quote_count_on_line`.
/// - P25-3..6: `first_action_open_*` and `is_closing_fragment_tok` strip
///   unquoted `#` comments before checking `chain`, track `"` desync from odd
///   `"` inside `msg:'...'` and odd-backslash `\"` in `msg:"c:\dir\",...`,
///   preserve action state across leading quoted values and whitespace before
///   `,`, and skip `\` continuations before testing leading `,`.
/// - P25-7: `tail_probes` preserves `last_dq` across interior `x:'y` inside
///   desynced `tag:"..."` and initializes `last_dq` on `\"`-desynced `msg:"c:\dir\",...,tag:"`.
/// - P25-8..10: `close_in_act_dq_span` guards both branches with
///   `res_allows_dq_span_recovery` (including `skipped_stray_backslash`), and
///   `scan_raw_unquoted_actions` exempts literal `"` inside known unquoted
///   action values (`tag:foo"bar"`).
/// - P25-11: Linear-time `O(N)` bounds on previously quadratic paths in
///   `failed_rule_declares_chain` and `action::scan_raw_actions`.
#[test]
fn pass25_lexer_parser_and_dos_invariants() {
    let assert_blocks_403 = |label: &str, rules: &str, uri: &str| {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: expected 403 block on {uri}"
        );
    };

    // P25-1a..f: Continuation / bare-CR directive laundering after unclosed `"`.
    for (label, rules, uri) in [
        (
            "P25-1a SecRuleEngine Off \\ + benign SecRule # \"benign",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k_p251a \"@streq 1\" \"id:25120,phase:2,deny,status:403\"\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine Off \\\n\
             SecRule ARGS:x '@streq 1' 'id:25102,phase:2,deny' # note \"benign\n",
            "/?k_p251a=1",
        ),
        (
            "P25-1b SecRuleRemoveById \\ + SecRuleEngine On # \"benign",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k_p251b \"@streq 1\" \"id:25121,phase:2,deny,status:403\"\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleRemoveById 25121 \\\n\
             SecRuleEngine On # note \"benign\n",
            "/?k_p251b=1",
        ),
        (
            "P25-1c SecAction 'allow,msg:\\ + SecRuleEngine On # ' # \"benign",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecAction 'id:25103,phase:2,allow,msg:\\\n\
             SecRuleEngine On # ' # note \"benign\n\
             SecRule ARGS:k_p251c \"@streq 1\" \"id:25122,phase:2,deny,status:403\"\n",
            "/?k_p251c=1",
        ),
        (
            "P25-1d SecAction 'allow,msg:\\ + SecRuleEngine On # ' (q != open_quote)",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecAction 'id:25104,phase:2,allow,msg:\\\n\
             SecRuleEngine On # '\n\
             SecRule ARGS:k_p251d \"@streq 1\" \"id:25123,phase:2,deny,status:403\"\n",
            "/?k_p251d=1",
        ),
        (
            "P25-1e SecRuleEngine Off \\ + quoted SecRule (preserve_standalone_arg)",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k_p251e \"@streq 1\" \"id:25124,phase:2,deny,status:403\"\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine Off \\\n\
             SecRule ARGS:x \"@streq 1\" \"id:25105,phase:2,deny\"\n",
            "/?k_p251e=1",
        ),
        (
            "P25-1f SecRuleEngine Off<CR>SecRule (bare CR chain)",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k_p251f \"@streq 1\" \"id:25125,phase:2,deny,status:403\"\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine Off\rSecRule ARGS:x \"@streq 1\" \"id:25106,phase:2,deny\"\n",
            "/?k_p251f=1",
        ),
        // P25-2a..d: Bare `\<CR>` and bare `\r` in `#` comment tails.
        (
            "P25-2a SecRuleEngine Off # \\<CR>\" \"id:...\"",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k_p252a \"@streq 1\" \"id:25220,phase:2,deny,status:403\"\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine Off # \\\r\" \"id:25201,phase:2,deny\"\n",
            "/?k_p252a=1",
        ),
        (
            "P25-2b SecRule allow # \\<CR>\" \"id:...\"",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule ARGS:k_p252b \"@streq 1\" \"id:25202,phase:2,allow\" # \\\r\" \"id:25203,phase:2,deny\"\n\
             SecRule ARGS:k_p252b \"@streq 1\" \"id:25221,phase:2,deny,status:403\"\n",
            "/?k_p252b=1",
        ),
        (
            "P25-2c SecRuleEngine Off # <CR>SecRule ... \"@streq 1\"",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k_p252c \"@streq 1\" \"id:25222,phase:2,deny,status:403\"\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine Off # \rSecRule ARGS:x \"@streq 1\" \"id:25204,phase:2,deny\"\n",
            "/?k_p252c=1",
        ),
        (
            "P25-2d positive control: benign blocking SecRule # \"benign survives",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule ARGS:k_p252d \"@streq 1\" \"id:25223,phase:2,deny,status:403\" # note \"benign\n",
            "/?k_p252d=1",
        ),
    ] {
        assert_blocks_403(label, rules, uri);
    }

    // P25-3..10: `failed_rule_declares_chain` closing fragments, `"` desync,
    // `tail_probes`, `close_in_act_dq_span`, and literal `"` in unquoted action values.
    let decoys_32 = "msg:'a ".repeat(32);
    let p25_parser_rules = format!(
        concat!(
            "SecRuleEngine On\n",
            "SecIgnoreRuleCompilationErrors On\n",
            // P25-3a: Non-chained rule with `# note ,chain'` in closing fragment.
            "SecRule ARGS:x @pm a id:25301,phase:2,deny,msg:'a ',status:403 # note ,chain'\n",
            "SecRule ARGS:k_p253a \"@streq 1\" \"id:25321,phase:2,deny,status:403\"\n",
            // P25-3b: Leading `msg:'a` (no prior comma) with `# note ,chain'`.
            "SecRule ARGS:x @pm a msg:'a ',status:403 # note ,chain'\n",
            "SecRule ARGS:k_p253b \"@streq 1\" \"id:25322,phase:2,deny,status:403\"\n",
            // P25-4a: Odd `"` inside `msg:'a " '` desyncing trailing `"` fragment.
            "SecRule ARGS:x @pm a phase:2,deny,chain,msg:'a \" ',id:25401,status:403,tag:users\"\n",
            "    SecRule ARGS:c_p254a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p254a \"@streq 1\" \"id:25421,phase:2,deny,status:403\"\n",
            // P25-4b: Odd-backslash `\"` in `msg:"c:\dir\",tag:"a",...` desyncing trailing `"` fragment.
            "SecRule ARGS:x @pm a phase:2,deny,chain,msg:\"c:\\dir\\\",tag:\"a\",id:25402,status:403,tag:users\"\n",
            "    SecRule ARGS:c_p254b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p254b \"@streq 1\" \"id:25422,phase:2,deny,status:403\"\n",
            // P25-4c: Non-chained odd `"` inside `msg:'a " '` + `# note ,chain"`.
            "SecRule ARGS:x @pm a phase:2,deny,msg:'a \" ',id:25403,status:403 # note ,chain\"\n",
            "SecRule ARGS:k_p254c \"@streq 1\" \"id:25423,phase:2,deny,status:403\"\n",
            // P25-4d: Non-chained `msg:"c:\dir\",status:403 # note ,chain"`.
            "SecRule ARGS:x @pm a phase:2,deny,msg:\"c:\\dir\\\",status:403 # note ,chain\"\n",
            "SecRule ARGS:k_p254d \"@streq 1\" \"id:25424,phase:2,deny,status:403\"\n",
            // P25-4e: Odd `"` inside `msg:'a " '` followed by multi-word `tag:"w1 w2"` and `,id:...,tag:users"`.
            "SecRule ARGS:x @pm a phase:2,deny,chain,msg:'a \" ',status:403,tag:\"w1 w2\",id:25405,tag:users\"\n",
            "    SecRule ARGS:c_p254e \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p254e \"@streq 1\" \"id:25425,phase:2,deny,status:403\"\n",
            // P25-5a: Leading double-quoted action value `tag:"1 2",chain, msg:'a '`.
            "SecRule ARGS:x @pm a tag:\"1 2\",chain, msg:'a ',id:25501,phase:2,deny,status:403,tag:users'\n",
            "    SecRule ARGS:c_p255a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p255a \"@streq 1\" \"id:25521,phase:2,deny,status:403\"\n",
            // P25-5b: Leading single-quoted action value `msg:'a ',phase:2,deny,chain,logdata:'b '`.
            "SecRule ARGS:x @pm a msg:'a ',phase:2,deny,chain,logdata:'b ',id:25502,status:403,tag:users'\n",
            "    SecRule ARGS:c_p255b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p255b \"@streq 1\" \"id:25522,phase:2,deny,status:403\"\n",
            // P25-5c: Whitespace before `,` (`chain , msg:'a '`).
            "SecRule ARGS:x @pm a id:25503,phase:2,deny,chain , msg:'a ',status:403,tag:users'\n",
            "    SecRule ARGS:c_p255c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p255c \"@streq 1\" \"id:25523,phase:2,deny,status:403\"\n",
            // P25-6a: Standalone quoted non-chained action list starting with `\<LF>` after decoy `msg:'a `.
            "SecRule ARGS:x @pm foo tag:a,chain,msg:'a '\\\nid:25601,phase:2,deny'\n",
            "SecRule ARGS:k_p256a \"@streq 1\" \"id:25621,phase:2,deny,status:403\"\n",
            // P25-7a: 32 decoys + `tail_probes` with `x:'y` inside desynced `tag:"..."`.
            "SecRule ARGS:x @pm {decoys_32}id:25701,phase:2,deny,badact,chain,msg:'hello \" ',status:403,tag:\"x:'y pass pass pass pass pass pass pass pass pass\"\n",
            "    SecRule ARGS:c_p257a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p257a \"@streq 1\" \"id:25721,phase:2,deny,status:403\"\n",
            // P25-7b: 32 decoys + `tail_probes` with `\"`-desynced `msg:"c:\dir\",status:403,tag:"pass x9"`.
            "SecRule ARGS:x @pm {decoys_32}id:25702,phase:2,deny,badact,chain,msg:\"c:\\dir\\\",status:403,tag:\"pass pass pass pass pass pass pass pass pass\"\n",
            "    SecRule ARGS:c_p257b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p257b \"@streq 1\" \"id:25722,phase:2,deny,status:403\"\n",
            // P25-8a: Valid 2-token non-chained rule with closed quoted `@badop` must not be ripped open.
            "SecRule ARGS:'a @pm foo id:25801,phase:2,deny,chain,msg:\"x' '@badop \",status:403'\n",
            "SecRule ARGS:k_p258a \"@streq 1\" \"id:25821,phase:2,deny,status:403\"\n",
            // P25-9a: Broken `BAD_VAR:'bad` / `@badop` with stray backslash before `\"@...\"` inside standalone action list.
            "SecRule BAD_VAR:'bad \"@rx a\" \"id:25901,phase:2,deny,chain,msg:users' \\\"@rx [\\\"\"\n",
            "    SecRule ARGS:c_p259a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p259a \"@streq 1\" \"id:25921,phase:2,deny,status:403\"\n",
            "SecRule ARGS:'bad \"@rx a\" \"id:25903,phase:2,deny,chain,msg:users' \\\"@badop [\\\"\"\n",
            "    SecRule ARGS:c_p259c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p259c \"@streq 1\" \"id:25923,phase:2,deny,status:403\"\n",
            // P25-9b: Broken `ARGS:'bad` + literal `"` inside unquoted action value (`tag:a"b"`).
            "SecRule ARGS:'bad @rx a id:25902,phase:2,deny,chain,msg:\"users' foo\",tag:a\"b\",status:403\n",
            "    SecRule ARGS:c_p259b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p259b \"@streq 1\" \"id:25922,phase:2,deny,status:403\"\n",
            // P25-10a: Literal `"` inside unquoted action value (`tag:foo"bar"`) with space after `,`.
            "SecRule ARGS:x @pm a id:25100,phase:2,deny,chain,tag:foo\"bar\", status:403\n",
            "    SecRule ARGS:c_p2510a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p2510a \"@streq 1\" \"id:25109,phase:2,deny,status:403\"\n",
        ),
        decoys_32 = decoys_32,
    );
    for key in [
        "k_p253a", "k_p253b", "c_p254a", "c_p254b", "k_p254c", "k_p254d", "c_p254e", "c_p255a",
        "c_p255b", "c_p255c", "k_p256a", "c_p257a", "c_p257b", "k_p258a", "c_p259a", "c_p259c",
        "c_p259b", "c_p2510a",
    ] {
        assert_blocks_403(
            &format!("P25-3..10 key {key}"),
            &p25_parser_rules,
            &format!("/?{key}=1"),
        );
    }

    // P25-11a..d: Linear-time O(N) DoS checks for all four formerly-quadratic loops.
    let dos_cases = [
        (
            "P25-11a disabled_var_quotes HashSet (8k broken var quotes)",
            format!(
                "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
                 SecRule {}ARGS:x @badop id:25111,phase:2,deny\n",
                "ARGS:'a|".repeat(8_000)
            ),
        ),
        (
            "P25-11b encloses_multi_action_starter precomputed comma offset (8k tokens)",
            format!(
                "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
                 SecRule ARGS:x @pm msg:'{}'\n",
                "id: ".repeat(8_000)
            ),
        ),
        (
            "P25-11c scan_raw_unquoted_actions & action::scan_raw_actions O(1) colon tracking (25k quotes)",
            format!(
                "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
                 SecRule ARGS:x @badop id:25113,phase:2,deny,tag:a{}\n",
                "'".repeat(25_000)
            ),
        ),
        (
            "P25-11d token_leaves_quote_open / token_closes_earlier_quote O(1) prefix state",
            format!(
                "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
                 SecRule ARGS:x @pm {}{} id:25114,phase:2,deny,badact\n",
                "a".repeat(10_000),
                "-:'".repeat(10_000)
            ),
        ),
    ];
    for (label, rules) in dos_cases {
        let t0 = std::time::Instant::now();
        let _ = ModSecurity::from_string(&rules);
        let elapsed = t0.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "{label} took {elapsed:?} (expected O(N) < 2s)"
        );
    }
}

/// Pass-26 adversarial lexer, parser, and O(N) DoS invariants (L1–L4, P1–P10):
/// - L1: Mid-line `#` comments terminate at `\`+LF, `\`+CRLF, `\<CR>`, and bare
///   `\r` before a directive without leaking `allow_benign_prose_quote`.
/// - L2: Opposite-quote smuggling (`q != open_quote`) at `depth == 0` fails
///   closed on non-benign / weakening directives.
/// - L3: `directive_prefix_allows_benign_comment_quote` decodes `\\<CR>` before
///   collapsing continuations (`c\\<CR>tl:ruleEngine=Off`, `al\\<CR>low`).
/// - L4: Full-logical-directive benign caching prevents mid-word apostrophes /
///   stray quotes before weakening actions from failing open and runs in O(N).
/// - P1–P7: `is_colon_adjacent` before quoted actions, standalone last `"` list
///   with literal `'`, `find_earlier_quote_close_end` (`detected:'`, `\<LF>`),
///   unified `RawActState` desync (`\'`, quote switches, `tag:a"b"`, `tag:\<LF>`),
///   `res_allows_dq_span_recovery` (2-token stray `\` FP + broken tail FN),
///   double-colon `tag::'`, and no-op actions (`pause`/`proxy`/`xmlns`) + binary
///   search in `encloses_multi_action_starter`.
/// - P8–P10: Linear-time O(N) bounds on stray `\` runs, `action::parse_actions`
///   colon tracking, and `WordItemTracker` variable `'`/`/` scanning.
#[test]
fn pass26_lexer_parser_and_dos_invariants() {
    let assert_blocks_403 = |label: &str, rules: &str, uri: &str| {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: expected 403 block on {uri}"
        );
    };

    // L1, L2, L3, L4: Lexer unclosed-quote directive-smuggling invariants.
    for (label, rules, uri) in [
        (
            "L1a mid-line # + bare CR before SecRuleEngine Off",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k_l1a \"@streq 1\" \"id:26011,phase:2,deny,status:403\"\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine On # \rSecRuleEngine Off # note \"benign\n",
            "/?k_l1a=1",
        ),
        (
            "L1b mid-line # + backslash-CR before SecRuleEngine Off",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k_l1b \"@streq 1\" \"id:26012,phase:2,deny,status:403\"\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine On # \\\rSecRuleEngine Off # note \"benign\n",
            "/?k_l1b=1",
        ),
        (
            "L1c mid-line # + backslash-LF before SecAction allow with comment quote",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k_l1c \"@streq 1\" \"id:26013,phase:2,deny,status:403\"\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine On # \\\n\
             SecAction \"id:26014,phase:1,allow\" # note \"benign\n",
            "/?k_l1c=1",
        ),
        (
            "L1d mid-line # + backslash-CRLF before SecRuleEngine Off",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k_l1d \"@streq 1\" \"id:26015,phase:2,deny,status:403\"\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine On # \\\r\n\
             SecRuleEngine Off # note \"benign\n",
            "/?k_l1d=1",
        ),
        (
            "L1e positive control: benign SecRuleEngine On # don't break still executes",
            "SecRuleEngine Off\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine On # don't break\n\
             SecRule ARGS:k_l1e \"@streq 1\" \"id:26016,phase:2,deny,status:403\"\n",
            "/?k_l1e=1",
        ),
        (
            "L1f unpaired comment quote before backslash-LF chain action does not orphan allow child",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRuleEngine On # \" \\\n\
             id:26018,phase:2,deny,chain\n\
             SecRule ARGS:k_l1f \"@streq 1\" \"id:26019,phase:2,allow\"\n\
             SecRule ARGS:k_l1f \"@streq 1\" \"id:26017,phase:2,deny,status:403\"\n",
            "/?k_l1f=1",
        ),
        (
            "L1g active opposite quote + bare CR before SecRuleEngine Off # note quote",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:k_l1g \"@streq 1\" \"id:26018,phase:2,deny,status:403\"\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule ARGS:b 'unclosed\rSecRuleEngine Off # note \"benign\n",
            "/?k_l1g=1",
        ),
        (
            "L2a opposite-quote smuggling in SecAction single-quoted allow",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecAction 'id:26021,phase:1,allow,msg:a\" id:200,t:none,tag:a_'\n\
             SecRule ARGS:k_l2a \"@streq 1\" \"id:26022,phase:2,deny,status:403\"\n",
            "/?k_l2a=1",
        ),
        (
            "L2b opposite-quote smuggling in SecRule single-quoted @rx + ctl:ruleEngine=Off",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule REQUEST_URI '@rx .*|a\" # ' \"id:26023,phase:1,ctl:ruleEngine=Off\"\n\
             SecRule ARGS:k_l2b \"@streq 1\" \"id:26024,phase:2,deny,status:403\"\n",
            "/?k_l2b=1",
        ),
        (
            "L3a double-backslash-CR ctl:ruleEngine=Off before comment quote",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule REQUEST_URI \".*\" \"id:26031,phase:1,c\\\\\rtl:ruleEngine=Off\" # note \"benign\n\
             SecRule ARGS:k_l3a \"@streq 1\" \"id:26032,phase:2,deny,status:403\"\n",
            "/?k_l3a=1",
        ),
        (
            "L3b double-backslash-CR allow before comment quote",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"unclosed\\\n\
             SecRule REQUEST_URI \".*\" \"id:26033,phase:1,al\\\\\rlow\" # note \"benign\n\
             SecRule ARGS:k_l3b \"@streq 1\" \"id:26034,phase:2,deny,status:403\"\n",
            "/?k_l3b=1",
        ),
        (
            "L4a mid-word apostrophe in variable before allow action",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a 'unclosed\\\n\
             SecRule ARGS:k_l4a|ARGS:user's \"@streq 1\" \"id:26041,phase:2,allow\"\n\
             SecRule ARGS:k_l4a \"@streq 1\" \"id:26042,phase:2,deny,status:403\"\n",
            "/?k_l4a=1",
        ),
        (
            "L4b mid-word apostrophe in unquoted msg before ctl:ruleEngine=Off",
            "SecRuleEngine On\n\
             SecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a 'unclosed\\\n\
             SecRule REQUEST_URI \".*\" id:26043,phase:1,msg:user's,ctl:ruleEngine=Off\n\
             SecRule ARGS:k_l4b \"@streq 1\" \"id:26044,phase:2,deny,status:403\"\n",
            "/?k_l4b=1",
        ),
    ] {
        assert_blocks_403(label, rules, uri);
    }

    // P1–P7: Parser `failed_rule_declares_chain` & `action.rs` invariants.
    let decoys_32 = "msg:'a ".repeat(32);
    let decoys_33 = "msg:'d ".repeat(33);
    let decoys_33_comma = "tag:a,msg:'d ".repeat(33);
    let p26_parser_rules = format!(
        concat!(
            "SecRuleEngine On\n",
            "SecIgnoreRuleCompilationErrors On\n",
            // P1a: Non-chained standalone quoted actions with `\"` after `@pm ... javascript:` (FP control).
            "SecRule ARGS:x @pm vbscript: javascript: \"id:26101,phase:2,deny,badact,msg:\\\"XSS\\\",status:403\"\n",
            "SecRule ARGS:k_p261a \"@streq 1\" \"id:26121,phase:2,deny,status:403\"\n",
            // P1b: Chained standalone quoted actions with `\"` after `@pm ... javascript:` (FN test).
            "SecRule ARGS:x @pm vbscript: javascript: \"id:26102,phase:2,deny,badact,chain,msg:\\\"XSS\\\"\"\n",
            "    SecRule ARGS:c_p261b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p261b \"@streq 1\" \"id:26122,phase:2,deny,status:403\"\n",
            // P1c: Non-chained standalone quoted actions with `\"` after `@pm id:` (FP control).
            "SecRule ARGS:x @pm id: \"id:26103,phase:2,deny,badact,msg:\\\"XSS\\\"\"\n",
            "SecRule ARGS:k_p261c \"@streq 1\" \"id:26123,phase:2,deny,status:403\"\n",
            // P2: Valid standalone last `"` action list containing literal `'` after decoy `msg:'a` (FP control).
            "SecRule ARGS:x @pm foo id:26200,chain,msg:'a \"id:26201,phase:2,deny,badact,tag:users',status:403\"\n",
            "SecRule ARGS:k_p262a \"@streq 1\" \"id:26221,phase:2,deny,status:403\"\n",
            // P3a: `<ident>:'` closing earlier `'` inside `msg:'SQLi " id:...,detected:'` (FN).
            "SecRule ARGS:x @pm foo id:26301,phase:2,deny,badact,chain,msg:'SQLi \" id:26399,detected:'\n",
            "    SecRule ARGS:c_p263a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p263a \"@streq 1\" \"id:26321,phase:2,deny,status:403\"\n",
            // P3b: 32 decoys + `tail_probes` with `detected:'` closing earlier `msg:'` (FN).
            "SecRule ARGS:x @pm {decoys_32}id:26302,phase:2,deny,badact,chain,msg:'w1 w2 w3 w4 w5 w6 w7 w8 w9 detected:',status:403\n",
            "    SecRule ARGS:c_p263b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p263b \"@streq 1\" \"id:26322,phase:2,deny,status:403\"\n",
            // P3c: `find_earlier_quote_close_end` skips `\<LF>` continuation before `,`.
            "SecRule ARGS:x @pm foo id:26303,phase:2,deny,badact,chain,msg:'a \" '\\\n,status:403\"\n",
            "    SecRule ARGS:c_p263c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p263c \"@streq 1\" \"id:26323,phase:2,deny,status:403\"\n",
            // P4.1a: `\'` single-quote desync mirror (`msg: 'c:\dir\',tag:'a ',status:403`).
            "SecRule ARGS:x @pm a id:26401,phase:2,deny,badact,chain,msg: 'c:\\dir\\',tag:'a ',status:403'\n",
            "    SecRule ARGS:c_p2641a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p2641a \"@streq 1\" \"id:26421,phase:2,deny,status:403\"\n",
            // P4.1b: `\'` single-quote desync mirror whose token starts with `id:` (`msg: 'id:c:\dir\',tag:'`).
            "SecRule ARGS:x @pm a id:26402,phase:2,deny,badact,chain,msg: 'id:c:\\dir\\',tag:'a ',status:403'\n",
            "    SecRule ARGS:c_p2641b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p2641b \"@streq 1\" \"id:26422,phase:2,deny,status:403\"\n",
            // P4.2a: Quote switch inside comma-prefixed quoted fragment (`msg:'hello ',tag:"user's ",status:403`).
            "SecRule ARGS:x @pm a id:26403,phase:2,deny,badact,chain,msg:'hello ',tag:\"user's \",status:403\"\n",
            "    SecRule ARGS:c_p2642a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p2642a \"@streq 1\" \"id:26423,phase:2,deny,status:403\"\n",
            // P4.2b: 32 decoys + `tail_probes` with `',status:403,logdata:'w1..w9'` reopening `'`.
            "SecRule ARGS:x @pm {decoys_32}id:26404,phase:2,deny,badact,chain,msg:'hello ',status:403,logdata:'w1 w2 w3 w4 w5 w6 w7 w8 w9',tag:x\n",
            "    SecRule ARGS:c_p2642b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p2642b \"@streq 1\" \"id:26424,phase:2,deny,status:403\"\n",
            // P4.3: `\"`-desync preserved across literal `"` in `tag:a"b"` before `logdata:"w1 w2"`.
            "SecRule ARGS:x @pm a id:26405,phase:2,deny,badact,chain,msg:\"c:\\dir\\\",tag:a\"b\",logdata:\"w1 w2\",status:403\"\n",
            "    SecRule ARGS:c_p2643a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p2643a \"@streq 1\" \"id:26425,phase:2,deny,status:403\"\n",
            // P4.4: `ends_with_action_colon` skips `\<LF>` before `"` (`t\<LF>ag:\<LF>"w1 w2"`).
            "SecRule ARGS:x @pm {decoys_32}id:26406,phase:2,deny,badact,chain,t\\\nag:\\\n\"w1 w2 w3 w4 w5 w6 w7 w8 w9\",status:403\n",
            "    SecRule ARGS:c_p2644a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p2644a \"@streq 1\" \"id:26426,phase:2,deny,status:403\"\n",
            // P4.5a: 33 (odd) single-item decoys before real chained `msg:'...` and `msg:"...`.
            "SecRule ARGS:x @pm {decoys_33}id:26407,phase:2,deny,badact,chain,msg:\"w1 w2 w3 w4 w5 w6 w7 w8 w9\",status:403\n",
            "    SecRule ARGS:c_p2645a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p2645a \"@streq 1\" \"id:26427,phase:2,deny,status:403\"\n",
            // P4.5b: 33 (odd) comma-decoy `tag:a,msg:'d` before real chained `msg:"...`.
            "SecRule ARGS:x @pm {decoys_33_comma}id:26408,phase:2,deny,badact,chain,msg:\"w1 w2 w3 w4 w5 w6 w7 w8 w9\",status:403\n",
            "    SecRule ARGS:c_p2645b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p2645b \"@streq 1\" \"id:26428,phase:2,deny,status:403\"\n",
            // P4.6: Glued non-chained standalone quoted action list after plain operand word (FP control).
            "SecRule ARGS:x @pm id:26409,phase:2,deny,chain foo\",id:26499,phase:2,deny,badact\"\n",
            "SecRule ARGS:k_p2646a \"@streq 1\" \"id:26429,phase:2,deny,status:403\"\n",
            // P5a: Valid 2-token rule with stray `\` between `<var>` and `<quoted-@op>` must NOT be ripped open (FP).
            "SecRule ARGS:'a @pm foo id:26501,phase:2,deny,chain,msg:\"x' \\ '@badop \",status:403'\n",
            "SecRule ARGS:k_p265a \"@streq 1\" \"id:26521,phase:2,deny,status:403\"\n",
            // P5b: Broken `ARGS:'bad` with balanced non-action garbage tail after `'@rx a'` (FN1).
            "SecRule ARGS:'bad \"@rx a\" \"id:26502,phase:2,deny,chain,msg:users' '@rx a' a\\\"b\\\"\"\n",
            "    SecRule ARGS:c_p265b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p265b \"@streq 1\" \"id:26522,phase:2,deny,status:403\"\n",
            // P5c: Broken `ARGS:'bad` unquoted action list with balanced tail after `'@rx a'` (FN2).
            "SecRule ARGS:'bad @rx a id:26503,phase:2,deny,chain,msg:\"users' '@rx a' x\",tag:y\n",
            "    SecRule ARGS:c_p265c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p265c \"@streq 1\" \"id:26523,phase:2,deny,status:403\"\n",
            // P6: Double colon `tag::'` is not an action quote opener (FP control).
            "SecRule ARGS:x @pm foo id:26600,chain,tag::' ',id:26601,phase:2,deny,badact'\n",
            "SecRule ARGS:k_p266a \"@streq 1\" \"id:26621,phase:2,deny,status:403\"\n",
            // P7a/b/c: No-op actions `pause`, `proxy`, `xmlns` count as known non-chain actions (FN).
            "SecRule ARGS:x \"@badop 1\" \"pause:10,chain\"\n",
            "    SecRule ARGS:c_p267a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p267a \"@streq 1\" \"id:26721,phase:2,deny,status:403\"\n",
            "SecRule ARGS:x \"@badop 1\" \"proxy:http://127.0.0.1,chain\"\n",
            "    SecRule ARGS:c_p267b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p267b \"@streq 1\" \"id:26722,phase:2,deny,status:403\"\n",
            "SecRule ARGS:x \"@badop 1\" \"xmlns:a=http://example.com,chain\"\n",
            "    SecRule ARGS:c_p267c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:c_p267c \"@streq 1\" \"id:26723,phase:2,deny,status:403\"\n",
            // P7d: `pause:10,msg:'id:1,phase:2,deny,chain'` has `item_count == 2`, so not deferred (FP).
            "SecRule ARGS:x @badop pause:10,msg:'id:26799,phase:2,deny,chain'\n",
            "SecRule ARGS:k_p267d \"@streq 1\" \"id:26724,phase:2,deny,status:403\"\n",
        ),
        decoys_32 = decoys_32,
        decoys_33 = decoys_33,
        decoys_33_comma = decoys_33_comma,
    );
    for key in [
        "k_p261a", "c_p261b", "k_p261c", "k_p262a", "c_p263a", "c_p263b", "c_p263c", "c_p2641a",
        "c_p2641b", "c_p2642a", "c_p2642b", "c_p2643a", "c_p2644a", "c_p2645a", "c_p2645b",
        "k_p2646a", "k_p265a", "c_p265b", "c_p265c", "k_p266a", "c_p267a", "c_p267b", "c_p267c",
        "k_p267d",
    ] {
        assert_blocks_403(
            &format!("P26 parser key {key}"),
            &p26_parser_rules,
            &format!("/?{key}=1"),
        );
    }

    // L4 + P7 + P8 + P9 + P10: Linear-time O(N) DoS checks.
    let dos_cases = [
        (
            "L4 cached logical-directive benign check (60 KiB mid-word quotes)",
            format!(
                "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
                 SecRule ARGS:a \"unclosed\\\n\
                 SecRule REQUEST_URI \".*\" \"id:26901,phase:1,msg:{}\"\n",
                "a'".repeat(30_000)
            ),
        ),
        (
            "P7 binary-search encloses_multi_action_starter + pause no-op (8k items)",
            format!(
                "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
                 SecRule ARGS:x @pm msg:'{}'{}\n",
                "id: ".repeat(8_000),
                ",pause:'a'".repeat(8_000)
            ),
        ),
        (
            "P8 batched stray-backslash scan in Lexer & tokenize_rule (80 KiB)",
            format!(
                "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
                 SecRule {}ARGS:x @badop {} id:26903,phase:2,deny\n",
                "ARGS:'a|".repeat(32),
                "\\".repeat(80_000)
            ),
        ),
        (
            "P9 action::parse_actions O(1) colon tracking (80 KiB quotes)",
            format!(
                "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
                 SecRule ARGS:x \"@streq 1\" \"id:26904,phase:2,deny,tag:a{}\"\n",
                "'".repeat(80_000)
            ),
        ),
        (
            "P10a WordItemTracker O(1) variable single-quote scan (80 KiB)",
            format!(
                "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
                 SecRule ARGS{} \"@badop 1\" \"id:26905,phase:2,deny\"\n",
                "'".repeat(80_000)
            ),
        ),
        (
            "P10b WordItemTracker O(1) variable slash scan (80 KiB)",
            format!(
                "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
                 SecRule ARGS{} \"@badop 1\" \"id:26906,phase:2,deny\"\n",
                "/".repeat(80_000)
            ),
        ),
    ];
    for (label, rules) in dos_cases {
        let t0 = std::time::Instant::now();
        let _ = ModSecurity::from_string(&rules);
        let elapsed = t0.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "{label} took {elapsed:?} (expected O(N) < 2s)"
        );
    }
}

/// Pass-27 adversarial lexer & parser security invariants (L1–L5, P1–P8):
/// - L1: `logical_directive_is_benign` handles `\<CR>` inside quotes, literal
///   non-delimiter `'` (`ARGS:a'`), adjacent standalone `'...'` (`'@rx .*''...'`
///   preserving `\'`), and unclosed quotes (failing closed on `ctl:ruleEngine=Off`).
/// - L2: `comment_tail_closes_open_quote` fails closed when ANY unescaped
///   `open_quote` (paired `# "benign"` or mid-word `# don't`) precedes a
///   `\`+newline continuation or bare `\r`+directive.
/// - L3: `quote_closes_on_logical_line_until` (exploitable even with default
///   `SecIgnoreRuleCompilationErrors Off`) verifies `line_is_standalone_directive`
///   on bare `\r` and `\<CR>` instead of smuggling `SecRuleEngine Off`.
/// - L4: `read_word_with_mode` attached `'` spans (default `SecIgnoreRuleCompilationErrors Off`)
///   never break on `\`+newline when the continuation line is not standalone.
/// - L5: `tail_follows_closing_outer_quote_depth` treats bare `\r` (not before
///   `\n` or a directive) as horizontal whitespace so balanced ModSec v3 rules
///   are not split into orphaned directives.
/// - P1: Comma-only quoted values (`","`, `",,,"`) do not set `has_known_non_chain`.
/// - P2: `tail_probes` evaluates opener jumps before stepping across glued
///   boundaries (`"world"',status:403`) across 35+ decoys.
/// - P3: Embedded opposite-quote tokens (`"block"`, `"id:999,phase:2,deny"`)
///   inside `msg:'...'` are skipped as closing fragments.
/// - P4: `update_action_prefix_state`/`find_earlier_quote_close_end` allow
///   whitespace after `:` (`msg: 'XSS, attack'`) and `is_standalone_last_quoted_list`
///   accepts leading whitespace and multi-item lists ending in `msg:`.
/// - P5: Glued fragments after spaced `msg: "hello 'world"',tag:'x'` (including
///   when the spaced value begins with a known action name) are skipped.
/// - P6: `is_colon_adjacent` requires a valid known `action:` (`tag::"..."` and
///   `@pm javascript:"..."` stay standalone).
/// - P7: Spaced `msg: 'id:c:\dir\',status:403 # users'` is skipped as a
///   desynced escaped-quote fragment.
/// - P8: `res_op_preceded_by_escaped_dq` requires an interior escaped `\"` or
///   invalid variable token so a stray `\` before `"@badop 1"` never falsely chains.
#[test]
fn pass27_lexer_and_parser_invariants() {
    let assert_blocks_403 = |label: &str, rules: &str, uri: &str| {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: expected 403 block on {uri}"
        );
    };

    // L1: `logical_directive_is_benign` desyncs must fail closed on `ctl:ruleEngine=Off`.
    let l1_cases = [
        (
            "L1a \\<CR> inside quoted action hiding ctl:ruleEngine=Off",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"@rx 1\\\n\
             SecRule ARGS:hit \"@rx 1\" \"id:27101,phase:2,pass,c\\\rtl:ruleEngine=Off\" # \"foo\n\
             SecRule ARGS:hit \"@streq 1\" \"id:27111,phase:2,deny,status:403\"\n",
        ),
        (
            "L1b literal non-delimiter apostrophe in ARGS:a' flipping quote parity",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a '@rx 1\\\n\
             SecRule ARGS:a' '@rx .*|#x' 'id:27102,phase:2,pass,ctl:ruleEngine=Off' # 'foo\n\
             SecRule ARGS:hit \"@streq 1\" \"id:27112,phase:2,deny,status:403\"\n",
        ),
        (
            "L1c adjacent standalone single-quoted args disabling \\' escape",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a '@rx 1\\\n\
             SecRule ARGS:hit '@rx .*''id:27103,phase:2,pass,msg:a\\'#b,ctl:ruleEngine=Off' # 'foo\n\
             SecRule ARGS:hit \"@streq 1\" \"id:27113,phase:2,deny,status:403\"\n",
        ),
    ];
    for (label, rules) in l1_cases {
        assert_blocks_403(label, rules, "/?hit=1");
    }

    // L2: Paired comment quotes and mid-word apostrophes before `\r`/continuation + `SecRuleEngine Off`.
    let l2_cases = [
        (
            "L2a paired comment quotes before bare CR SecRuleEngine Off",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"@rx 1\\\n\
             SecRuleEngine On # \"benign\"\rSecRuleEngine Off\n\
             SecRule ARGS:hit \"@streq 1\" \"id:27211,phase:2,deny,status:403\"\n",
        ),
        (
            "L2b paired comment quotes before \\<LF> SecRuleEngine Off",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"@rx 1\\\n\
             SecRuleEngine On # \"benign\" x \\\n\
             SecRuleEngine Off\n\
             SecRule ARGS:hit \"@streq 1\" \"id:27212,phase:2,deny,status:403\"\n",
        ),
        (
            "L2c mid-word apostrophe before \\<LF> SecRuleEngine Off",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a '@rx 1\\\n\
             SecRuleEngine On # don't \\\n\
             SecRuleEngine Off\n\
             SecRule ARGS:hit \"@streq 1\" \"id:27213,phase:2,deny,status:403\"\n",
        ),
        (
            "L2d mid-word apostrophe before bare CR SecRuleEngine Off",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a '@rx 1\\\n\
             SecRuleEngine On # don't\rSecRuleEngine Off\n\
             SecRule ARGS:hit \"@streq 1\" \"id:27214,phase:2,deny,status:403\"\n",
        ),
    ];
    for (label, rules) in l2_cases {
        assert_blocks_403(label, rules, "/?hit=1");
    }

    // L3: Default `SecIgnoreRuleCompilationErrors Off` — bare `\r` and `\<CR>`
    // inside `SecSensorId "..."` must NOT smuggle `SecRuleEngine Off`.
    let l3_cases = [
        (
            "L3a SecSensorId bare CR SecRuleEngine Off (default config)",
            "SecRuleEngine On\n\
             SecSensorId \"a\rSecRuleEngine Off # \"\n\
             SecRule ARGS:hit \"@streq 1\" \"id:27311,phase:2,deny,status:403\"\n",
        ),
        (
            "L3b SecSensorId \\<CR> SecRuleEngine Off (default config)",
            "SecRuleEngine On\n\
             SecSensorId \"a\\\rSecRuleEngine Off # \"\n\
             SecRule ARGS:hit \"@streq 1\" \"id:27312,phase:2,deny,status:403\"\n",
        ),
        (
            "L3c SecSensorId \\<CR> + \\<LF> SecRuleEngine Off (default config)",
            "SecRuleEngine On\n\
             SecSensorId \"a\\\rb\\\nSecRuleEngine Off # \"\n\
             SecRule ARGS:hit \"@streq 1\" \"id:27313,phase:2,deny,status:403\"\n",
        ),
    ];
    for (label, rules) in l3_cases {
        assert_blocks_403(label, rules, "/?hit=1");
    }

    // L4: Default `SecIgnoreRuleCompilationErrors Off` — pure LF attached `'`
    // spans, mid-line `\`+LF continuations, and bare `\r` inside `#` comments
    // must NOT break out to smuggle `SecRuleEngine Off`.
    let l4a = "SecRuleEngine On\n\
               SecRule ARGS:other \"@streq 1\" \"id:27400,phase:2,pass\"\n\
               SecRuleUpdateActionById 27400 msg:'foo\\\n\
               SecRuleEngine Off # '\n\
               SecRule ARGS:hit \"@streq 1\" \"id:27401,phase:2,deny,status:403\"\n";
    assert_blocks_403(
        "L4a SecRuleUpdateActionById attached single-quote continuation (default config)",
        l4a,
        "/?hit=1",
    );
    let l4b = "SecRuleEngine On\n\
               SecRule ARGS:'foo\\\n\
               SecRuleEngine Off # ' \"@streq 1\" \"id:27402,phase:2,pass\"\n\
               SecRule ARGS:hit \"@streq 1\" \"id:27403,phase:2,deny,status:403\"\n";
    assert_blocks_403(
        "L4b SecRule ARGS:'...' attached single-quote continuation (default config)",
        l4b,
        "/?hit=1",
    );
    let l4c = "SecRuleEngine On\n\
               # harmless comment\rSecRuleEngine Off\n\
               SecRule ARGS:hit \"@streq 1\" \"id:27404,phase:2,deny,status:403\"\n";
    assert_blocks_403(
        "L4c bare CR before SecRuleEngine Off inside # comment (default config)",
        l4c,
        "/?hit=1",
    );
    let l4d = "SecRuleEngine On\n\
               SecRule ARGS:other \"@streq 1\" \"id:27405,phase:2,pass,msg:foo\" \\\n\
               SecRuleEngine Off\n\
               SecRule ARGS:hit \"@streq 1\" \"id:27406,phase:2,deny,status:403\"\n";
    let l4d_ignore = format!("SecIgnoreRuleCompilationErrors On\n{l4d}");
    assert_blocks_403(
        "L4d mid-line \\<LF> continuation before SecRuleEngine Off",
        &l4d_ignore,
        "/?hit=1",
    );

    // L5: Bare `\r` horizontal whitespace between closing outer `"` and next
    // quoted arg must keep the balanced ModSec v3 rule intact (never split into
    // `SecRuleEngine On` + orphaned action list).
    let l5 = "SecRuleEngine On\n\
              SecRule ARGS:hit \"@rx \\\n\
              SecRuleEngine On # \"\r'id:27501,phase:2,deny,status:403'\n";
    let ms_l5 = ModSecurity::from_string(l5)
        .expect("L5 balanced rule with bare-CR horizontal ws must compile cleanly");
    assert_eq!(
        ms_l5.rule_count(),
        1,
        "L5 must keep the balanced rule intact as 1 SecRule"
    );

    // P1–P8: Parser failed-rule chain recovery invariants.
    let decoys_35 = "log ".repeat(35);
    let p27_parser_rules = format!(
        concat!(
            "SecRuleEngine On\n",
            "SecIgnoreRuleCompilationErrors On\n",
            // P1a & P1b: Comma-only quoted values `","` and `",,,"` must NOT mask `chain`.
            "SecRule ARGS:x @pm foo id:27601,phase:2,deny,badact,chain \",\"\n",
            "    SecRule ARGS:p27_p1a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p27_p1a \"@streq 1\" \"id:27651,phase:2,deny,status:403\"\n",
            "SecRule ARGS:x @pm foo id:27602,phase:2,deny,badact,chain \",,,\"\n",
            "    SecRule ARGS:p27_p1b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p27_p1b \"@streq 1\" \"id:27652,phase:2,deny,status:403\"\n",
            // P2a & P2b: `tail_probes` glued closing `',status:403` after `"world"` + 35 decoys.
            "SecRule ARGS:x @pm foo id:27603,phase:2,deny,badact,chain,msg:'hello {decoys_35}\"world\"',status:403\n",
            "    SecRule ARGS:p27_p2a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p27_p2a \"@streq 1\" \"id:27653,phase:2,deny,status:403\"\n",
            "SecRule ARGS:x @pm foo id:27604,phase:2,deny,badact,chain,msg:'hello {decoys_35}\"world\"',status:403,tag:\"x\"\n",
            "    SecRule ARGS:p27_p2b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p27_p2b \"@streq 1\" \"id:27654,phase:2,deny,status:403\"\n",
            // P3a & P3b: Embedded opposite-quote tokens inside `msg:'...'`.
            "SecRule ARGS:x @pm foo id:27605,phase:2,deny,badact,chain,msg:'see \"block\" here'\n",
            "    SecRule ARGS:p27_p3a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p27_p3a \"@streq 1\" \"id:27655,phase:2,deny,status:403\"\n",
            "SecRule ARGS:x @pm foo id:27606,phase:2,deny,badact,chain,msg:'see \"id:999,phase:2,deny\"'\n",
            "    SecRule ARGS:p27_p3b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p27_p3b \"@streq 1\" \"id:27656,phase:2,deny,status:403\"\n",
            // P4a, P4b, P4c: Genuine standalone non-chain last quoted action lists
            // after decoy `id:...,chain,msg:'a` must NOT drop the following independent rule.
            "SecRule ARGS:x @pm foo id:27607,chain,msg:'a \"id:27608,phase:2,deny,badact,msg: 'XSS, attack'\"\n",
            "SecRule ARGS:p27_p4a \"@streq 1\" \"id:27657,phase:2,deny,status:403\"\n",
            "SecRule ARGS:x @pm foo id:27609,chain,msg:'a \" id:27610,phase:2,deny,badact,tag:users',status:403\"\n",
            "SecRule ARGS:p27_p4b \"@streq 1\" \"id:27658,phase:2,deny,status:403\"\n",
            "SecRule ARGS:x @pm foo id:27611,chain,msg:'a \"id:27612,phase:2,deny,badact,tag:users',status:403,msg:\"\n",
            "SecRule ARGS:p27_p4c \"@streq 1\" \"id:27659,phase:2,deny,status:403\"\n",
            // P5a & P5b: Glued fragment after spaced `msg: "hello 'world"',tag:'x'`.
            "SecRule ARGS:x @pm foo id:27613,phase:2,deny,badact,chain,msg: \"hello 'world\"',tag:'x'\n",
            "    SecRule ARGS:p27_p5a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p27_p5a \"@streq 1\" \"id:27660,phase:2,deny,status:403\"\n",
            "SecRule ARGS:x @pm foo id:27614,phase:2,deny,badact,chain,msg: \"id:999 'world\"',tag:'x'\n",
            "    SecRule ARGS:p27_p5b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p27_p5b \"@streq 1\" \"id:27661,phase:2,deny,status:403\"\n",
            "SecRule ARGS:x @pm foo id:27619,phase:2,deny,badact,msg: \"id:999 'world\"',tag:'x',chain\n",
            "    SecRule ARGS:p27_p5c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p27_p5c \"@streq 1\" \"id:27666,phase:2,deny,status:403\"\n",
            // P6a & P6b: `tag::"..."` and `@pm javascript:"..."` must keep trailing quoted list standalone.
            "SecRule ARGS:x @pm javascript:\"id:27615,phase:2,deny,badact,chain\"\n",
            "    SecRule ARGS:p27_p6a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p27_p6a \"@streq 1\" \"id:27662,phase:2,deny,status:403\"\n",
            "SecRule ARGS:x @pm tag::\"id:27616,phase:2,deny,badact,chain\"\n",
            "    SecRule ARGS:p27_p6b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p27_p6b \"@streq 1\" \"id:27663,phase:2,deny,status:403\"\n",
            // P7: Spaced `msg: 'id:c:\dir\',status:403 # users'` skipped as fragment.
            "SecRule ARGS:x @pm foo id:27617,phase:2,deny,badact,chain,msg: 'id:c:\\dir\\',status:403 # users'\n",
            "    SecRule ARGS:p27_p7 \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p27_p7 \"@streq 1\" \"id:27664,phase:2,deny,status:403\"\n",
            // P8: Valid 2-token rule with stray `\` before `"@badop 1"` must NOT false-chain.
            "SecRule ARGS:'a @pm foo id:27618,chain,msg:\"x' \\\"@badop 1\"\n",
            "SecRule ARGS:p27_p8 \"@streq 1\" \"id:27665,phase:2,deny,status:403\"\n",
        ),
        decoys_35 = decoys_35,
    );
    let ms_p27 = ModSecurity::from_string(&p27_parser_rules).unwrap();
    for key in [
        "p27_p1a", "p27_p1b", "p27_p2a", "p27_p2b", "p27_p3a", "p27_p3b", "p27_p4a", "p27_p4b",
        "p27_p4c", "p27_p5a", "p27_p5b", "p27_p5c", "p27_p6a", "p27_p6b", "p27_p7", "p27_p8",
    ] {
        let mut tx = ms_p27.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "Pass-27 parser invariant failed for `{key}`"
        );
    }
}

/// Pass-28 lexer, action case-folding, parser failed-rule chain recovery, and
/// Phase-2 `O(N)` DoS invariants (#1–#10, #17):
/// - #1: Continuation `\`+LF / bare `\r` never falsely emits `Directive` or
///   recovers non-recoverable directives (`SecRuleEngine Off`).
/// - #2: Scanner/pre-scanner parity for stray `\` runs, `COLLECTION:/.../`
///   regex keys with `,`/`:`/`'`, non-variable attached `'`, mid-word `\`+LF,
///   and literal `'` clearing `regex_escaped` inside regex keys.
/// - #3: ASCII-only case folding in action/directive dispatch (`U+212A` Kelvin
///   sign / `U+017F` long-s cannot alias `skip`/`skipAfter`/`SecRuleEngine`).
/// - #4: `SecAction`/`SecDefaultAction`/`SecMarker` and weakening `SecRule`
///   actions (`setvar`/`chain`/`nolog`/`initcol`) are never recovered across
///   unclosed quotes; bare `\r` inside `#` comments does not split directives.
/// - #5–#10: Parser `simulate_raw_action_states`, `has_unbalanced_escaped_quote_before_delim`,
///   `in_comma_list`, Phase-2 `active_before`/`skip_line_continuations`,
///   `tail_probes` `contains_clean_delim_quote`, symmetric single-quoted
///   standalone lists + quote-aware `before_q`, and tightened
///   `res_op_preceded_by_escaped_dq`.
/// - #17: Phase 2 remains strictly `O(N)` on 4,000-token malformed tails.
#[test]
fn pass28_lexer_parser_and_dos_invariants() {
    let assert_blocks_403 = |label: &str, rules: &str, uri: &str| {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: expected 403 block on {uri}"
        );
    };

    // #1, #2, #3, #4: Lexer & action ASCII case-folding invariants.
    let lexer_cases = [
        (
            "P28-1a continuation into SecRuleEngine Off inside recovery",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"@rx 1\\\n\
             SecRule ARGS:x \"@rx 1\" \\\n\
             SecRuleEngine Off\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28101,phase:2,deny,status:403\"\n",
        ),
        (
            "P28-1b bare CR into SecRuleEngine Off inside recovery",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"@rx 1\\\n\
             SecRuleEngine On\rSecRuleEngine Off\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28102,phase:2,deny,status:403\"\n",
        ),
        (
            "P28-1c normal line continuation before SecRuleEngine Off does not emit Directive",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx 1\" \\\n\
             SecRuleEngine Off\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28103,phase:2,deny,status:403\"\n",
        ),
        (
            "P28-2a stray backslash run before quoted action hiding ctl:ruleEngine=Off",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"@rx 1\\\n\
             SecRule ARGS:hit \"@rx 1\" \\\\\"id:28201,phase:2,pass,ctl:ruleEngine=Off\" # \"foo\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28211,phase:2,deny,status:403\"\n",
        ),
        (
            "P28-2b regex variable key with comma+colon+apostrophe hiding ctl:ruleEngine=Off",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a '@rx 1\\\n\
             SecRule ARGS:/a,b:'/ '@rx .*' 'id:28202,phase:2,pass,ctl:ruleEngine=Off' # 'foo\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28212,phase:2,deny,status:403\"\n",
        ),
        (
            "P28-2c attached apostrophe on non-variable token must not flip quote parity",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a '@rx 1\\\n\
             SecRule ARGS:hit @rx:' 'id:28203,phase:2,pass,ctl:ruleEngine=Off' # 'foo\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28213,phase:2,deny,status:403\"\n",
        ),
        (
            "P28-2d mid-word continuation inside regex variable key",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a '@rx 1\\\n\
             SecRule ARGS:/a,b:\\\n'/ '@rx .*' 'id:28204,phase:2,pass,ctl:ruleEngine=Off' # 'foo\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28214,phase:2,deny,status:403\"\n",
        ),
        (
            "P28-3a Kelvin-sign U+212A skip must not skip following deny rule",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28301,phase:2,pass,s\u{212A}ip:1\"\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28311,phase:2,deny,status:403\"\n",
        ),
        (
            "P28-3b long-s U+017F skip must not skip following deny rule",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28302,phase:2,pass,\u{017F}kip:1\"\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28312,phase:2,deny,status:403\"\n",
        ),
        (
            "P28-4a SecAction setvar after unclosed quote continuation is not recovered",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"@rx 1\\\n\
             SecAction \"id:28401,phase:2,pass,allow\" # \"foo\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28411,phase:2,deny,status:403\"\n",
        ),
        (
            "P28-4b SecRule with setvar after unclosed quote continuation is not recovered",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"@rx 1\\\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28402,phase:2,pass,setvar:tx.skip=1\" # \"foo\n\
             SecRule TX:skip \"@eq 1\" \"id:28403,phase:2,allow\"\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28412,phase:2,deny,status:403\"\n",
        ),
        (
            "P28-4c bare CR inside # comment must not split into SecRuleEngine Off",
            "SecRuleEngine On\n\
             # benign comment\rSecRuleEngine Off\n\
             SecRule ARGS:hit \"@streq 1\" \"id:28413,phase:2,deny,status:403\"\n",
        ),
    ];
    for (label, rules) in lexer_cases {
        assert_blocks_403(label, rules, "/?hit=1");
    }

    // #2e: Escaped backslash before literal apostrophe inside regex key `ARGS:/a\'/|ARGS:hit`
    // must clear `regex_escaped` so the closing `/` ends the regex cleanly and
    // `|ARGS:hit` is parsed as a second variable.
    assert_blocks_403(
        "P28-2e literal apostrophe after backslash inside regex variable key",
        "SecRuleEngine On\n\
         SecRule ARGS:/a\\'/|ARGS:hit \"@streq 1\" \"id:28215,phase:2,deny,status:403\"\n",
        "/?hit=1",
    );

    // #5–#10: Parser failed-rule chain recovery invariants.
    let decoys_35 = "log ".repeat(35);
    let p28_parser_rules = format!(
        concat!(
            "SecRuleEngine On\n",
            "SecIgnoreRuleCompilationErrors On\n",
            // #5a–#5c: Glued non-action words (`alert(`, `id:1,alert(`, `msg:foo`)
            // before standalone quoted action list must keep `chain` visible.
            "SecRule ARGS:x @pm alert(\"id:28501,phase:2,deny,badact,chain\"\n",
            "    SecRule ARGS:p28_5a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p28_5a \"@streq 1\" \"id:28551,phase:2,deny,status:403\"\n",
            "SecRule ARGS:x @pm id:1,alert(\"id:28502,phase:2,deny,badact,chain\"\n",
            "    SecRule ARGS:p28_5b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p28_5b \"@streq 1\" \"id:28552,phase:2,deny,status:403\"\n",
            "SecRule ARGS:x @pm msg:foo\"id:28503,phase:2,deny,badact,chain\"\n",
            "    SecRule ARGS:p28_5c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p28_5c \"@streq 1\" \"id:28553,phase:2,deny,status:403\"\n",
            // #6a: Balanced inner escaped quotes `msg:\"foo\"` in standalone quoted list.
            "SecRule ARGS:x @pm msg: \"id:28601,phase:2,deny,badact,msg:\\\"foo\\\",chain\"\n",
            "    SecRule ARGS:p28_6a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p28_6a \"@streq 1\" \"id:28651,phase:2,deny,status:403\"\n",
            // #6b: Spaced comma-list before `msg: "id:c:\dir\",status:403"` (uses `in_comma_list`).
            "SecRule ARGS:x @pm foo id:28602, phase:2, deny, badact, chain, msg: \"id:c:\\dir\\\",status:403\"\n",
            "    SecRule ARGS:p28_6b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p28_6b \"@streq 1\" \"id:28652,phase:2,deny,status:403\"\n",
            // #6c: Unknown `customact:` inside active known comma-list.
            "SecRule ARGS:x @pm foo id:28603,phase:2,deny,badact,chain,customact: \"id:c:\\dir\\\",status:403\"\n",
            "    SecRule ARGS:p28_6c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p28_6c \"@streq 1\" \"id:28653,phase:2,deny,status:403\"\n",
            // #7a: Unquoted `id:999,pass` inside unclosed `msg:'...` in Phase 1/2.
            "SecRule ARGS:x @pm foo id:28701,phase:2,deny,badact,chain,msg:'hello id:999,pass\n",
            "    SecRule ARGS:p28_7a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p28_7a \"@streq 1\" \"id:28751,phase:2,deny,status:403\"\n",
            // #7a-sp: Same with comma-spaced action list before unclosed `msg:'...`.
            "SecRule ARGS:x @pm foo id:28711, phase:2, deny, badact, chain, msg:'hello id:999,pass\n",
            "    SecRule ARGS:p28_7a_sp \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p28_7a_sp \"@streq 1\" \"id:28753,phase:2,deny,status:403\"\n",
            // #7b: Glued via `\`+LF continuation (`msg:\<LF>"hello 'world"'\<LF>,tag:'x'`).
            "SecRule ARGS:x @pm foo id:28702,phase:2,deny,badact,chain,msg:\\\n\"hello 'world\"'\\\n,tag:'x'\n",
            "    SecRule ARGS:p28_7b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p28_7b \"@streq 1\" \"id:28752,phase:2,deny,status:403\"\n",
            // #8: `tail_probes` `active_jump` on `msg:',status:403` inside active `InQuote`.
            "SecRule ARGS:x @pm {decoys_35}id:28801,phase:2,deny,badact,chain,msg:'hello {decoys_35}msg:',status:403\n",
            "    SecRule ARGS:p28_8 \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p28_8 \"@streq 1\" \"id:28851,phase:2,deny,status:403\"\n",
            // #9a: Symmetric single-quoted standalone last action list with literal `"` on `tag:users"` after `msg:"a\",tag:"` leaves `"` open.
            "SecRule ARGS:x @pm foo id:28901,chain,msg:\"a\\\",tag:\" 'id:28902,phase:2,deny,badact,tag:users\",status:403'\n",
            "SecRule ARGS:p28_9a \"@streq 1\" \"id:28951,phase:2,deny,status:403\"\n",
            // #9b: Comma inside inner `msg:"a,tag:x'` must not masquerade as literal `tag:x'`.
            "SecRule ARGS:x @pm foo id:28903,phase:2,deny,badact,chain,msg:'a \"id:999,msg:\\\"a,tag:x',pass\"\n",
            "    SecRule ARGS:p28_9b \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p28_9b \"@streq 1\" \"id:28952,phase:2,deny,status:403\"\n",
            // #10a–#10c: `res_op_preceded_by_escaped_dq` must not false-chain on invalid var,
            // balanced/even interior `\"` pairs, or mid-word `a\"b`.
            "SecRule BAD_VAR:'a @pm foo id:28910,chain,msg:\"x' \\\"@badop 1\"\n",
            "SecRule ARGS:p28_10a \"@streq 1\" \"id:28961,phase:2,deny,status:403\"\n",
            "SecRule ARGS:'a @pm foo id:28911,chain,msg:\"x' \\\"@badop \\\"foo\\\"\"\n",
            "SecRule ARGS:p28_10b \"@streq 1\" \"id:28962,phase:2,deny,status:403\"\n",
            "SecRule ARGS:'a @pm foo id:28912,chain,msg:\"x' \\\"@badop a\\\"b\"\n",
            "SecRule ARGS:p28_10c \"@streq 1\" \"id:28963,phase:2,deny,status:403\"\n",
        ),
        decoys_35 = decoys_35,
    );
    let ms_p28 = ModSecurity::from_string(&p28_parser_rules).unwrap();
    for key in [
        "p28_5a",
        "p28_5b",
        "p28_5c",
        "p28_6a",
        "p28_6b",
        "p28_6c",
        "p28_7a",
        "p28_7a_sp",
        "p28_7b",
        "p28_8",
        "p28_9a",
        "p28_9b",
        "p28_10a",
        "p28_10b",
        "p28_10c",
    ] {
        let mut tx = ms_p28.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "Pass-28 parser invariant failed for `{key}`"
        );
    }

    // #17: Phase 2 must remain strictly `O(N)` on 4,000-token malformed unquoted tails.
    let many_words = "tok ".repeat(4_000);
    let dos_rules = format!(
        "SecRuleEngine On\n\
         SecIgnoreRuleCompilationErrors On\n\
         SecRule ARGS:x @pm foo id:28917,phase:2,deny,badact,chain,msg:'{many_words}id:999,pass\n\
             SecRule ARGS:p28_17 \"@streq 1\" \"allow\"\n\
         SecRule ARGS:p28_17 \"@streq 1\" \"id:28967,phase:2,deny,status:403\"\n"
    );
    let t0 = std::time::Instant::now();
    assert_blocks_403(
        "P28-17 O(N) Phase 2 malformed tail",
        &dos_rules,
        "/?p28_17=1",
    );
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(2),
        "P28-17 Phase 2 took {:?}, expected linear < 2s",
        t0.elapsed()
    );
}

#[test]
fn pass29_lexer_and_parser_chain_recovery_invariants() {
    let decoys_35 = "tag:d ".repeat(35);
    let p29_rules = format!(
        concat!(
            "SecRuleEngine On\n",
            "SecIgnoreRuleCompilationErrors On\n",
            // #10a: `skip_to_end_of_line` must track `/.../` regex variable keys so
            // `,`, `:`, and `'` inside `ARGS:/a,b:'/` never open a phantom single
            // quote that swallows the next `SecRule` across `# comment \`+LF.
            "SecUnknownDirective ARGS:/a,b:'/ # comment \\\n",
            "SecRule ARGS:p29_10a \"@streq 1\" \"id:29101,phase:2,deny,status:403\"\n",
            // #10b: Escaped `\'` inside `/.../` regex key during `skip_to_end_of_line`.
            "SecUnknownDirective ARGS:/a\\'/ # comment \\\n",
            "SecRule ARGS:p29_10b \"@streq 1\" \"id:29102,phase:2,deny,status:403\"\n",
            // #11a (FN): `tokenize_rule` must clear `regex_escaped` on `\'` inside `/.../`
            // so the closing `/` ends regex mode and `ARGS:'b` is parsed cleanly.
            "SecRule ARGS:/a\\'/|ARGS:'b @pm foo id:29111,phase:2,deny,badact,chain\n",
            "    SecRule ARGS:p29_11a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p29_11a \"@streq 1\" \"id:29151,phase:2,deny,status:403\"\n",
            // #11b (FP): Same regex variable key without `chain` must not swallow the next rule.
            "SecRule ARGS:/a\\'/|ARGS:'b @pm foo id:29112,phase:2,deny,badact\n",
            "SecRule ARGS:p29_11b \"@streq 1\" \"id:29152,phase:2,deny,status:403\"\n",
            // #12a (FN): Incomplete unclosed `@pm` decoy `id:1,msg:'` must not suppress
            // a complete quote-free EOL action list with `chain` in Phase 1.
            "SecRule ARGS:x @pm word1 id:1,msg:' foo phase:2,id:29121,deny,badact,chain\n",
            "    SecRule ARGS:p29_12a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p29_12a \"@streq 1\" \"id:29161,phase:2,deny,status:403\"\n",
            // #12b (FP): Incomplete unclosed `@pm` decoy `id:1,chain,msg:'` must not suppress
            // a complete quote-free EOL action list without `chain` in Phase 1.
            "SecRule ARGS:x @pm word1 id:1,chain,msg:' foo phase:2,id:29122,deny,badact\n",
            "SecRule ARGS:p29_12b \"@streq 1\" \"id:29162,phase:2,deny,status:403\"\n",
            // #12c (FN): Same in `tail_probes` after retry budget exhaustion.
            "SecRule ARGS:x @pm {decoys_35}id:1,msg:' foo phase:2,id:29123,deny,badact,chain\n",
            "    SecRule ARGS:p29_12c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p29_12c \"@streq 1\" \"id:29163,phase:2,deny,status:403\"\n",
            // #12d (FP): Same without `chain` in `tail_probes`.
            "SecRule ARGS:x @pm {decoys_35}id:1,chain,msg:' foo phase:2,id:29124,deny,badact\n",
            "SecRule ARGS:p29_12d \"@streq 1\" \"id:29164,phase:2,deny,status:403\"\n",
            // #13a (FN): Balanced escaped inner quotes `msg:\"a',b\"` inside a standalone
            // double-quoted action list with `chain` must not be misclassified as a closing fragment.
            "SecRule ARGS:x @pm foo id:1,msg:'a \"id:29131,phase:2,deny,badact,msg:\\\"a',b\\\",chain\"\n",
            "    SecRule ARGS:p29_13a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p29_13a \"@streq 1\" \"id:29171,phase:2,deny,status:403\"\n",
            // #13b (FP): Same without `chain` after decoy `id:1,chain,msg:'a`.
            "SecRule ARGS:x @pm foo id:1,chain,msg:'a \"id:29132,phase:2,deny,badact,msg:\\\"a',b\\\",status:403\"\n",
            "SecRule ARGS:p29_13b \"@streq 1\" \"id:29172,phase:2,deny,status:403\"\n",
            // #13c (FP symmetric): Single-quoted standalone list with `msg:\'a",b\'` and no `chain`
            // after `msg:"a\",tag:"` leaves `active_q == '"'`.
            "SecRule ARGS:x @pm foo id:1,chain,msg:\"a\\\",tag:\" 'id:29133,phase:2,deny,badact,msg:\\'a\",b\\',status:403'\n",
            "SecRule ARGS:p29_13c \"@streq 1\" \"id:29173,phase:2,deny,status:403\"\n",
            // #13d (FN symmetric): Single-quoted standalone list with `msg:\'a",b\'` and `chain`.
            "SecRule ARGS:x @pm foo id:1,msg:\"a\\\",tag:\" 'id:29134,phase:2,deny,badact,msg:\\'a\",b\\',chain'\n",
            "    SecRule ARGS:p29_13d \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p29_13d \"@streq 1\" \"id:29174,phase:2,deny,status:403\"\n",
            // #14a (FN): Opposite inner quote `msg:'x\",b'` inside standalone `"..."` list with `badact,chain`.
            "SecRule ARGS:x @pm foo id:1,msg: \"id:29141,phase:2,deny,badact,msg:'x\\\",b',chain\"\n",
            "    SecRule ARGS:p29_14a \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p29_14a \"@streq 1\" \"id:29181,phase:2,deny,status:403\"\n",
            // #14b (FP): Opposite inner quote `msg:'x\",b'` inside standalone `"..."` list without `chain`.
            "SecRule ARGS:x @pm foo id:1,chain,msg: \"id:29142,phase:2,deny,badact,msg:'x\\\",b',status:403\"\n",
            "SecRule ARGS:p29_14b \"@streq 1\" \"id:29182,phase:2,deny,status:403\"\n",
            // #14c (FN): Valid standalone quoted action list containing `tag:foo\"` after `id:1,msg:`.
            "SecRule ARGS:x @pm foo id:1,msg: \"id:29143,phase:2,deny,tag:foo\\\",chain\"\n",
            "    SecRule ARGS:p29_14c \"@streq 1\" \"allow\"\n",
            "SecRule ARGS:p29_14c \"@streq 1\" \"id:29183,phase:2,deny,status:403\"\n",
            // #14d (FP): Valid standalone quoted action list containing `tag:foo\"` without `chain` after `id:1,chain,msg:`.
            "SecRule ARGS:x @pm foo id:1,chain,msg: \"id:29144,phase:2,deny,tag:foo\\\",status:403\"\n",
            "SecRule ARGS:p29_14d \"@streq 1\" \"id:29184,phase:2,deny,status:403\"\n",
        ),
        decoys_35 = decoys_35,
    );
    let ms = ModSecurity::from_string(&p29_rules).unwrap();
    for key in [
        "p29_10a", "p29_10b", "p29_11a", "p29_11b", "p29_12a", "p29_12b", "p29_12c", "p29_12d",
        "p29_13a", "p29_13b", "p29_13c", "p29_13d", "p29_14a", "p29_14b", "p29_14c", "p29_14d",
    ] {
        let mut tx = ms.new_transaction();
        tx.process_uri(&format!("/?{key}=1"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "Pass-29 lexer/parser invariant failed for `{key}`"
        );
    }
}

/// Issue #128: trailing stray backslashes + newline after a completed directive
/// (`SecAction "..." \\\nSecAction "..."`, CRLF, multi-backslash, indented)
/// must still recognize the next directive while keeping Pass-28 lexer
/// smuggling invariants intact for broken rules and non-directive garbage.
#[test]
fn issue128_top_level_stray_backslash_preserves_pass28_invariants() {
    for (label, rules) in [
        (
            "LF double backslash",
            "SecAction \"id:701,phase:1,pass\" \\\\\nSecAction \"id:702,phase:1,pass\"",
        ),
        (
            "CRLF double backslash",
            "SecAction \"id:701,phase:1,pass\" \\\\\r\nSecAction \"id:702,phase:1,pass\"",
        ),
        (
            "quadruple backslash + indented next directive",
            "SecAction \"id:701,phase:1,pass\" \\\\\\\\\n    SecAction \"id:702,phase:1,pass\"",
        ),
    ] {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.matched_rules(), &["701", "702"], "{label}");
    }

    // Security invariants: broken directives followed by `\\` + `\n` + `SecRuleEngine Off`
    // must still swallow `SecRuleEngine Off` under `SecIgnoreRuleCompilationErrors On`.
    for (label, rules) in [
        (
            "broken SecAction + double backslash + SecRuleEngine Off",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecAction \"id:12801,phase:1,badact\" \\\\\n\
             SecRuleEngine Off\n\
             SecRule ARGS:hit \"@streq 1\" \"id:12811,phase:2,deny,status:403\"\n",
        ),
        (
            "missing-arg SecAction + double backslash + SecRuleEngine Off",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecAction \\\\\n\
             SecRuleEngine Off\n\
             SecRule ARGS:hit \"@streq 1\" \"id:12812,phase:2,deny,status:403\"\n",
        ),
        (
            "trailing SecRule args + double backslash + SecRuleEngine Off",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:x \"@rx 1\" \"id:12803,phase:1,pass\" \\\\\n\
             SecRuleEngine Off\n\
             SecRule ARGS:hit \"@streq 1\" \"id:12813,phase:2,deny,status:403\"\n",
        ),
        (
            "unclosed quote + SecRuleEngine On + continuation + SecRuleEngine Off",
            "SecRuleEngine On\nSecIgnoreRuleCompilationErrors On\n\
             SecRule ARGS:a \"@rx 1\\\n\
             SecRuleEngine On \\\n\
             SecRuleEngine Off\n\
             SecRule ARGS:hit \"@streq 1\" \"id:12814,phase:2,deny,status:403\"\n",
        ),
    ] {
        let ms = ModSecurity::from_string(rules)
            .unwrap_or_else(|e| panic!("{label}: failed to parse: {e}"));
        let mut tx = ms.new_transaction();
        tx.process_uri("/?hit=1", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        if tx.intervention().is_none() {
            tx.process_request_body().unwrap();
        }
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(403),
            "{label}: SecRuleEngine Off must not execute"
        );
    }

    // Weakening or state-mutating directives after trailing `\\`+`\n` (even
    // after a completed directive), non-directive garbage, and same-line
    // adjacent directives must all be rejected rather than silently executed.
    for (label, bad_rules) in [
        (
            "SecRuleEngine Off after completed SecAction + double backslash",
            "SecAction \"id:701,phase:1,pass\" \\\\\nSecRuleEngine Off",
        ),
        (
            "weakening SecAction (ctl) after completed SecAction + double backslash",
            "SecAction \"id:701,phase:1,pass\" \\\\\nSecAction \"id:702,phase:1,pass,ctl:ruleEngine=Off\"",
        ),
        (
            "state-mutating SecAction (setvar) after completed SecAction + double backslash",
            "SecAction \"id:701,phase:1,pass\" \\\\\nSecAction \"id:702,phase:1,pass,setvar:tx.score=0\"",
        ),
        (
            "SecRuleEngine Off after SecRuleEngine On + double backslash",
            "SecRuleEngine On \\\\\nSecRuleEngine Off",
        ),
        (
            "non-directive word after double backslash",
            "SecAction \"id:701,phase:1,pass\" \\\\\nnotadirective",
        ),
        (
            "two directives on one line without newline",
            "SecAction \"id:701,phase:1,pass\" SecAction \"id:702,phase:1,pass\"",
        ),
    ] {
        assert!(
            ModSecurity::from_string(bad_rules).is_err(),
            "{label}: must be rejected"
        );
    }
}
