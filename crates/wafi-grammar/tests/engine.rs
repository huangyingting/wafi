//! The engine against small specs: compile-time checks, contexts and escapes,
//! tree queries, budgets, plugins, and linear time.

use wafi_grammar::{LexPlugin, Presence, Scratch, Spec, Tier};

fn judge<'s>(spec: &'s Spec, input: &str) -> Option<(Tier, &'s str, &'s str)> {
    let mut s = Scratch::default();
    let b = input.as_bytes();
    spec.inspect(b, &Presence::of(b), &mut s)
        .best
        .map(|m| (m.tier, m.construct, m.context))
}

const MINI: &str = r#"
language mini
mode code
token ws /[ \t]+/ skip
token name /[a-z]+/
token str /'[^']*'?/
token lp "(" open paren
token rp ")" close paren
token eq "="
token semi ";"
mode sq
token body /[^']+/
token end "'" close q -> code
context bare mode code
context quoted mode sq stack q
rule high mini.call in bare, quoted = name {lp}
rule high mini.tautology in quoted = @ end name:kw str eq str
rule medium mini.group_with_eq in bare = {lp name eq name}
set kw or and
expect high mini.call "f(x)"
expect high mini.tautology "x' or 'a'='a"
expect none "O'Brien"
expect medium mini.group_with_eq "(a = b)"
expect none "(a = b c)"
"#;

#[test]
fn mini_spec_runs_its_corpus() {
    let spec = Spec::compile(MINI).expect("compiles");
    let failures = spec.check_expects();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_confined_value_never_matches_in_its_context() {
    let spec = Spec::compile(MINI).unwrap();
    // `or 'a'='a` without the quote stays inside the string: no escape.
    assert_eq!(judge(&spec, "or 'a"), None);
    // The bare reading of the same bytes sees a call.
    assert_eq!(
        judge(&spec, "f(1)"),
        Some((Tier::High, "mini.call", "bare"))
    );
    // After the escape the quoted context lexes code.
    assert_eq!(
        judge(&spec, "it' or 'x'='x"),
        Some((Tier::High, "mini.tautology", "quoted"))
    );
}

#[test]
fn spans_cover_the_matched_tokens() {
    let spec = Spec::compile(MINI).unwrap();
    let mut s = Scratch::default();
    let input = b"zz; abc(def) ;";
    let m = spec
        .inspect(input, &Presence::of(input), &mut s)
        .best
        .expect("call");
    assert_eq!(&input[m.span.clone()], b"abc(def)");
}

fn compile_err(src: &str) -> String {
    match Spec::compile(src) {
        Ok(_) => panic!("compiled: {src}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn unsafe_or_malformed_specs_do_not_load() {
    let base = "language t\nmode m\ntoken a \"a\"\ncontext c mode m\n";
    // A token that can read to the end of the value without matching makes
    // longest-match lexing quadratic (`/*/*/*...`).
    let e = compile_err(
        "language t\nmode m\ntoken c /\\/\\*.*\\*\\//\ncontext c mode m\nrule high x in c = c",
    );
    assert!(e.contains("without bound"), "{e}");
    // With an unterminated alternative it loads.
    Spec::compile(
        "language t\nmode m\ntoken c /\\/\\*.*(\\*\\/)?/\ncontext c mode m\nrule high x in c = c",
    )
    .expect("terminated comment loads");
    assert!(compile_err("language t\nmode m\ntoken e /a*/\ncontext c mode m").contains("empty"));
    assert!(compile_err(&format!("{base}rule high x in c = b")).contains("unknown token kind"));
    assert!(compile_err(&format!("{base}rule high x in c = a?")).contains("without a token"));
    assert!(compile_err(&format!("{base}rule high x in c = ...")).contains("without a token"));
    assert!(compile_err(&format!("{base}rule high x in nope = a")).contains("unknown context"));
    assert!(
        compile_err(&format!("{base}def d = a <d>\nrule high x in c = <d>")).contains("itself")
    );
    assert!(compile_err(&format!("{base}rule high x in c = {{a}}")).contains("opens no group"));
    assert!(compile_err(&format!("{base}rule high x in c = a:nope")).contains("unknown set"));
    assert!(compile_err("mode m\ntoken a \"a\"\ncontext c mode m").contains("language"));
    assert!(compile_err(&format!("{base}rule high x in c = ((((((((((((((((((((((((((((((((((a))))))))))))))))))))))))))))))))))")).contains("deeply"));
}

#[test]
fn derived_prefilter_needs_the_bytes_of_every_required_token() {
    let spec = Spec::compile(MINI).unwrap();
    assert!(!spec.maybe_matches(&Presence::of(b"plain words only")));
    assert!(spec.maybe_matches(&Presence::of(b"f(")));
}

#[test]
fn budgets_are_reported() {
    let src = "language t\nlimit scan 64\nlimit tokens 8\nlimit depth 2\nmode m\ntoken a \"a\"\n\
               token lp \"(\" open p\ntoken rp \")\" close p\ncontext c mode m\nrule high x in c = a a a";
    let spec = Spec::compile(src).unwrap();
    let mut s = Scratch::default();
    let long = vec![b'a'; 200];
    let out = spec.inspect(&long, &Presence::of(&long), &mut s);
    assert_eq!(
        out.incomplete.map(|i| i.reason),
        Some("scan_bytes_truncated")
    );
    let many = b"(((((aaa";
    let out = spec.inspect(many, &Presence::of(many), &mut s);
    assert_eq!(out.incomplete.map(|i| i.reason), Some("depth_budget"));
    let toks = b"bbbbaaababababababab";
    let out = spec.inspect(toks, &Presence::of(toks), &mut s);
    assert_eq!(out.incomplete.map(|i| i.reason), Some("token_budget"));
}

struct Dollar;

impl LexPlugin for Dollar {
    /// `$tag$ ... $tag$` (PostgreSQL), which no regular token can describe.
    fn scan(&self, input: &[u8], pos: usize, _prev: Option<&[u8]>) -> Option<usize> {
        let rest = &input[pos..];
        if rest.first() != Some(&b'$') {
            return None;
        }
        let close = rest[1..].iter().position(|&b| b == b'$')? + 2;
        let tag = &rest[..close];
        let body = &rest[close..];
        let end = body.windows(tag.len()).position(|w| w == tag)?;
        Some(close + end + tag.len())
    }
}

static DOLLAR: Dollar = Dollar;

#[test]
fn plugin_tokens_are_lexed_by_the_plugin() {
    let src = "language t\nmode m\ntoken dq plugin dollar\ntoken w /[a-z$]+/\ntoken s \";\"\n\
               context c mode m\nrule high x in c = dq s w";
    let spec = Spec::compile_with_plugins(src, &[("dollar", &DOLLAR)]).unwrap();
    assert_eq!(
        judge(&spec, "$a$ ; x $a$;drop").map(|m| m.0),
        Some(Tier::High)
    );
    assert!(
        Spec::compile(src).is_err(),
        "an unregistered plugin is a load error"
    );
}

/// Instructions grow linearly: doubling a pathological input at most about
/// doubles the time (checked on a 2 MiB stack, as tokio's).
#[test]
fn pathological_inputs_scale_linearly() {
    let spec_src = r#"
language t
mode m
token ws /[ ]+/ skip
token c /\/\*.*(\*\/)?/
token w /[a-z]+/
token lp "(" open p
token rp ")" close p
token lb "[" open b
token rb "]" close b
context c mode m
context in mode m stack p b
rule high x in c, in = w {lp w ... {lb ...} } w
rule high y in c, in = @ ... w ... w ... w ... rp rp
"#;
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            let spec = Spec::compile(spec_src).unwrap();
            let mut s = Scratch::default();
            for unit in ["/*", "(", "[(", "a(", "a ", ")", "(]", "a(b[c"] {
                let time = |n: usize, s: &mut Scratch| {
                    let v = unit.repeat(n).into_bytes();
                    let p = Presence::of(&v);
                    let t = std::time::Instant::now();
                    for _ in 0..3 {
                        std::hint::black_box(spec.inspect(&v, &p, s));
                    }
                    t.elapsed().as_secs_f64()
                };
                time(1000, &mut s);
                let a = time(20_000, &mut s);
                let b = time(40_000, &mut s);
                assert!(b < a * 3.5 + 0.01, "{unit:?}: {a:.4}s -> {b:.4}s");
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn where_bytes_is_linear_and_tail_token_budget_and_group_depth_do_not_bypass() {
    // Alert 1: `where bytes` must be O(1) per hit, not O(T * S).
    let wb_src = r#"
language wb
limit scan 65536
limit tokens 16384
mode m
token ws /[ \t]+/ skip
token a "a"
token b "b"
token c "c"
context bare mode m
rule high wb.req in bare where bytes "'" = a ... b
rule high wb.other in bare = c c
"#;
    let wb = Spec::compile(wb_src).unwrap();
    let mut s = Scratch::default();
    let mut payload = Vec::with_capacity(65_540);
    payload.push(b'a');
    payload.extend(std::iter::repeat_n(b'b', 16_000));
    payload.resize(65_536, b' ');
    payload.push(b'\''); // absent from the 64 KiB head window
    let t0 = std::time::Instant::now();
    let out = wb.inspect(&payload, &Presence::of(&payload), &mut s);
    assert!(out.best.is_none());
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(50),
        "where bytes took {:?} (must be O(N))",
        t0.elapsed()
    );

    // Alert 2: suffix window reaches EOF when `limit tokens < limit scan`.
    let tail_src = r#"
language tail
limit scan 256
limit tokens 32
mode m
token star "*"
token bang "!"
context bare mode m
rule high tail.hit in bare = bang bang bang
"#;
    let tail = Spec::compile(tail_src).unwrap();
    for pad in [40usize, 300] {
        let mut buf = vec![b'*'; pad];
        buf.extend_from_slice(b"!!!");
        let res = tail.inspect(&buf, &Presence::of(&buf), &mut s);
        assert_eq!(
            res.best.map(|m| m.tier),
            Some(Tier::High),
            "tail payload with pad={pad} must not be missed under token_budget"
        );
        if let Some(inc) = res.incomplete {
            assert!(
                inc.scanned_bytes <= inc.input_bytes,
                "scanned_bytes {} > input_bytes {}",
                inc.scanned_bytes,
                inc.input_bytes
            );
        }
    }

    // Alert 3: per-group overflow does not corrupt outer group or suppress escape,
    // and deep `(` nesting does not disable plain `{lb}` group matching.
    let grp_src = r#"
language grp
limit depth 2
mode m
token lp "(" open paren
token rp ")" close paren
token lb "[" open bracket
token rb "]" close bracket
token x "x"
context bare mode m
context in_br mode m stack bracket
rule high grp.br_group in bare = x {lb} x
rule high grp.escape in in_br = @ rb x
"#;
    let grp = Spec::compile(grp_src).unwrap();
    let deep_parens = b"((((((x[x]x))))))";
    let res = grp.inspect(deep_parens, &Presence::of(deep_parens), &mut s);
    assert_eq!(res.best.map(|m| m.construct), Some("grp.br_group"));
    let esc_after_overflow = b"((((((]x";
    let res2 = grp.inspect(
        esc_after_overflow,
        &Presence::of(esc_after_overflow),
        &mut s,
    );
    assert_eq!(res2.best.map(|m| m.construct), Some("grp.escape"));
}
