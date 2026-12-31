use std::time::Instant;
use wafi_semantic::Tier;
use wafi_semantic::sql::detect;

fn check(cases: &[(&str, &str)], tier: Tier) {
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|&(input, construct)| {
            let found = detect(input.as_bytes());
            let ok = found
                .as_ref()
                .is_some_and(|f| f.tier == tier && f.construct == construct);
            (!ok).then(|| format!("{input:?}: want {tier:?} {construct}, got {found:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn complete_injections_are_high() {
    check(
        &[
            ("1' OR '1'='1' -- ", "sql.tautology"),
            ("' or 1=1#", "sql.tautology"),
            ("' or true--", "sql.tautology"),
            ("1) or 1=1--", "sql.tautology"),
            ("1 OR 1=1", "sql.tautology"),
            ("\" or \"a\"=\"a", "sql.tautology"),
            ("\\' OR 1=1 -- ", "sql.tautology"),
            ("1'/**/oR/**/2>1#", "sql.tautology"),
            ("1'\n||\n2 LIKE 2\t--\t", "sql.tautology"),
            ("-1 UNION SELECT 1,2,3", "sql.union_select"),
            ("' union all select null,null-- ", "sql.union_select"),
            ("1') UNION (SELECT @@version, user())#", "sql.union_select"),
            (
                "1 /*!50000UNION*/ /*!SELECT*/ password FROM users",
                "sql.union_select",
            ),
            ("union select 1,2--", "sql.union_select"),
            ("1.e0union select 1", "sql.union_select"),
            ("1'; DROP TABLE users--", "sql.stacked_statement"),
            ("1; insert into admins values (1)", "sql.stacked_statement"),
            ("x'; update users set admin=1--", "sql.stacked_statement"),
            ("';shutdown--", "sql.stacked_statement"),
            ("1' waitfor delay '0:0:5'--", "sql.stacked_statement"),
            ("' exec xp_cmdshell 'dir'--", "sql.stacked_statement"),
            ("1' AND SLEEP(5)-- ", "sql.dangerous_function"),
            ("1 and benchmark(5000000,md5(1))", "sql.dangerous_function"),
            ("'||pg_sleep(10)--", "sql.dangerous_function"),
            (
                "1' and extractvalue(1,concat(0x7e,version()))#",
                "sql.dangerous_function",
            ),
            ("' into outfile '/var/www/a.php'-- ", "sql.file_write"),
            ("1 procedure analyse(1,1)", "sql.procedure_analyse"),
            ("'+(select password from users limit 1)+'", "sql.subquery"),
            ("admin' AND password LIKE 'a%", "sql.boolean_condition"),
            (
                "1 AND ascii(substring(user(),1,1))>64",
                "sql.boolean_condition",
            ),
            ("1' ORDER BY 3-- ", "sql.order_by"),
        ],
        Tier::High,
    );
}

#[test]
fn dialect_forms_are_read() {
    check(
        &[
            (
                "1' and 1=(case when 1=1 then 1 else 0 end)-- ",
                "sql.tautology",
            ),
            (
                "1' and 1=(select count(*) from rdb$fields)-- ",
                "sql.subquery",
            ),
            (
                "1 and 2853=cast(version()::text as numeric)",
                "sql.boolean_condition",
            ),
            (
                "1' and 8148=like('a',upper(hex(randomblob(9))))-- ",
                "sql.dangerous_function",
            ),
            ("1' in boolean mode) and 9198=9198-- ", "sql.tautology"),
            (
                "1';(select * from (select(sleep(5)))a)-- ",
                "sql.stacked_statement",
            ),
            (
                "1';call regexp_substring(repeat('a',9),null)-- ",
                "sql.stacked_statement",
            ),
            (
                "1';begin dbms_lock.sleep(5); end-- ",
                "sql.stacked_statement",
            ),
            (
                "1,(select 1 from(select count(*),floor(rand(0)*2)x from t group by x)a)",
                "sql.subquery",
            ),
            (
                "1;if(7=7) select 1 else drop function x-- ",
                "sql.stacked_statement",
            ),
            (
                "1 and 1=(select 1 from master..sysdatabases)",
                "sql.tautology",
            ),
        ],
        Tier::High,
    );
    for benign in [
        "thanks; call me tomorrow",
        "Hi; begin with the basics",
        "in case when you need it",
        "1,(see note)",
        "I like (most) of it",
        "std::string value",
        "costs $5 in boolean terms",
        "a(); if (x) return;",
        "path..name",
        "(select one from the list)",
    ] {
        assert_eq!(detect(benign.as_bytes()), None, "{benign:?}");
    }
}

#[test]
fn fragments_are_medium() {
    check(
        &[
            ("admin'--", "sql.comment_truncation"),
            ("admin' #", "sql.comment_truncation"),
            ("1'='1", "sql.tautology"),
            ("1 order by 5", "sql.order_by"),
            ("sleep(5)", "sql.dangerous_function"),
            ("1 and id=2", "sql.boolean_condition"),
            (
                "(select count(*) from generate_series(1,9))",
                "sql.subquery",
            ),
            ("1' union select 1 from dual where (", "sql.union_select"),
        ],
        Tier::Medium,
    );
}

#[test]
fn suffixes_of_a_value_are_medium() {
    let suffixes = [
        (" AND 1=1", "sql.tautology"),
        (" or a=a-- ", "sql.tautology"),
        (" AND SLEEP(5)", "sql.dangerous_function"),
    ];
    check(&suffixes, Tier::Medium);
    for (suffix, _) in suffixes {
        let found = detect(suffix.as_bytes()).unwrap();
        assert_eq!(found.context, "after_value", "{suffix:?}");
    }
}

#[test]
fn ordinary_values_are_not_findings() {
    let benign = [
        "",
        "hello world",
        "O'Reilly and sons",
        "it's 5 o'clock or later",
        "rock 'n' roll",
        "the 90's and 00's",
        "the 5' or 6' model",
        "How do I use UNION SELECT 1,2 in MySQL?",
        "select a plan from the list",
        "Open the file; drop the old one",
        "I can't sleep (much) at night",
        "cats and dogs",
        "black and white = grey",
        "price>10 and stock>0",
        "sort order by date",
        "1 or 2",
        "5 and 6 are numbers",
        "\"exact phrase\" and \"another\"",
        "a=1&b=2",
        "{\"name\":\"x\",\"or\":\"1=1\"}",
        "'#' is the comment marker",
        "Bob's #1 fan",
        "don't -- stop",
        "http://example.com/a?b=1#frag",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)",
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "session=abc123; theme=dark; lang=en-US",
        "2024-01-01 00:00:00",
        "C:\\Users\\me\\file.txt",
        "café déjà vu à côté",
        "中文内容 或者 别的",
    ];
    let flagged: Vec<String> = benign
        .iter()
        .filter_map(|input| {
            detect(input.as_bytes())
                .filter(|f| f.tier >= Tier::Medium)
                .map(|f| format!("{input:?}: {f:?}"))
        })
        .collect();
    assert!(flagged.is_empty(), "{}", flagged.join("\n"));
}

#[test]
fn a_long_valid_expression_is_reported_over_budget() {
    let long = format!("1{}", "+1".repeat(10_000));
    let found = detect(long.as_bytes()).expect("fails closed");
    assert_eq!(found.construct, "sql.over_budget");
    // What was seen before the budget ran out still counts.
    let padded = format!("1' or 1=1{}", " or 1=1".repeat(10_000));
    assert_eq!(detect(padded.as_bytes()).unwrap().tier, Tier::Medium);
}

/// Hostile shapes must cost time linear in their length, on a 2 MiB stack.
#[test]
fn hostile_inputs_grow_linearly_without_recursion() {
    let units = [
        "(",
        "'",
        "\"",
        "`",
        "/*",
        "*/",
        "/*!",
        "#\n",
        "-- \n",
        "\\",
        "1,",
        "a.",
        "' or ",
        "1 union select ",
        ";",
        "[",
        "@",
        "\u{a0}",
    ];
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            for unit in units {
                let time = |n: usize| {
                    let input = unit.repeat(n);
                    let start = Instant::now();
                    for prefix in ["", "1' ", "1 "] {
                        std::hint::black_box(detect(format!("{prefix}{input}").as_bytes()));
                    }
                    start.elapsed().as_secs_f64()
                };
                let small = time(20_000);
                let large = time(160_000);
                assert!(
                    large < small.max(0.002) * 32.0,
                    "{unit:?} is not linear: {small}s then {large}s for 8 times the input"
                );
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn arbitrary_bytes_never_panic() {
    let alphabet = b"a1 '\"`[]()/*!#-;,.=<>|&@$\\\n\xa0\xff\x00exunionselct";
    let mut state = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..50_000 {
        let mut input = Vec::new();
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        for i in 0..state % 40 {
            let pick = state.rotate_left(i as u32 * 7) as usize % alphabet.len();
            input.push(alphabet[pick]);
        }
        if let Some(finding) = detect(&input) {
            assert!(finding.span.start <= finding.span.end && finding.span.end <= input.len());
        }
    }
}

/// A subquery calling a delay (or another dangerous function) glued to the
/// quote that closes the application's string: scanners' time-based probe
/// (`'(select*from(select(sleep(20)))a)'`). A string cannot be followed by
/// `(`, so it never runs as written, but the request is hostile: Medium,
/// wherever the value is (a path segment, a query value, a JSON value).
#[test]
fn delay_subquery_glued_to_a_quote_is_a_medium_probe() {
    let probes = [
        "139.0.4'(select*from(select(sleep(20)))a)'",
        "/app/139.0.4'(select*from(select(sleep(20)))a)'/index",
        "x\"(select*from(select(sleep(20)))a)\"",
        "x' (SELECT * FROM (SELECT(SLEEP(5)))b)'",
        "x'/**/(select*from(select(sleep(5)))a)/**/'",
        "1'((select pg_sleep(10)))'",
        "1'(select benchmark(5000000,md5(1)))'",
        "1'(select 1 from dual where 1=dbms_lock.sleep(5))'",
        "1'(select extractvalue(1,concat(0x7e,version())))'",
    ];
    check(&probes.map(|p| (p, "sql.subquery_probe")), Tier::Medium);
    // With a joining operator it runs, and stays High.
    check(
        &[(
            "139.0.4'+(select*from(select(sleep(20)))a)+'",
            "sql.dangerous_function",
        )],
        Tier::High,
    );

    use wafi_semantic::context::{FieldContext, Surface};
    use wafi_semantic::{Config, Engine, Language};
    let engine = Engine::new(Config::default().with_decode());
    let probe = "139.0.4'(select*from(select(sleep(20)))a)'";
    let json = format!("{{\"version\":\"{probe}\"}}");
    for (surface, value) in [
        (Surface::UriPath, format!("/static/{probe}/app.js")),
        (Surface::QueryValue, probe.to_string()),
        (Surface::JsonField, probe.to_string()),
        (Surface::RawBody, json),
    ] {
        let found = engine.detect_field(&FieldContext::new(surface), value.as_bytes());
        assert!(
            found
                .as_ref()
                .is_some_and(|f| f.language == Language::Sql && f.finding.tier >= Tier::Medium),
            "{surface:?} {value:?}: {found:?}"
        );
    }

    // Look-alikes: prose and code mentioning a delay, a group after a
    // quote without a subquery or a dangerous call, version strings.
    for benign in [
        "the job runs sleep(20) between retries",
        "use time.sleep(20) or 'await asyncio.sleep(20)'",
        "call it as 'retry'(sleep(5)) in the DSL",
        "He said 'wait' (select the second option) and left",
        "it's (select one) of the 'best'",
        "Chrome 139.0.4'(beta)' build",
        "version '1.2.3'(rev 4)",
        "'SELECT name FROM users' (select statement example)",
        "print('done') (select all), then sleep",
    ] {
        let found = detect(benign.as_bytes()).filter(|f| f.tier >= Tier::Medium);
        assert_eq!(found, None, "{benign:?}");
    }
}
