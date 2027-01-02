use std::collections::BTreeSet;
use std::time::Instant;

use wafi_common::json;
use wafi_common::json::Value;

use super::cross_oracle::{OracleAllowance, oracle_scan};
use super::cross_scan::{CROSS_SCAN_BYTES, CrossAllowance, Cut, scan_cross_segment_spans};
use super::stage::Stage;
use super::{LlmConfig, LlmGuard, Scope, StageConfig};

fn stage(checks: &str, patterns: &str) -> Stage {
    let config: LlmConfig = toml::from_str(patterns).unwrap();
    let input: StageConfig = toml::from_str(checks).unwrap();
    Stage::compile(&input, &config, Scope::Input).unwrap()
}

/// The scan of texts each held whole.
fn scan_whole<K: Clone + PartialEq + std::hash::Hash>(
    stage: &Stage,
    segments: &[(K, &str)],
    allowance: &mut CrossAllowance,
) -> Vec<(super::detectors::Finding, super::Mode)> {
    let segments: Vec<(K, &str, Cut)> = segments
        .iter()
        .map(|(key, text)| (key.clone(), *text, Cut::No))
        .collect();
    scan_cross_segment_spans(stage, &segments, allowance)
}

/// A small deterministic generator.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (self.0 >> 33) as usize % n.max(1)
    }

    fn pick<'a>(&mut self, of: &[&'a str]) -> &'a str {
        of[self.below(of.len())]
    }
}

const CHECKS: &str = r#"pii = "detect"
secrets = "detect""#;

const CUSTOM: &str = r#"[[patterns]]
name = "codename"
regex = "(?i)\\bproject[- ]falcon-[0-9]{3}\\b"
mode = "detect""#;

fn samples() -> Vec<String> {
    let mut out: Vec<String> = [
        "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
        "AKIAIOSFODNN7EXAMPLE",
        "alice.wonder@example.com",
        "4111111111111111",
        "4111 1111 1111 1111",
        "GB82 WEST 1234 5698 7654 32",
        "11010519491231002X",
        "S1234567D",
        "+65 9123 4567",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.dozjgNryP4J3jVmNHl0w5N",
        "password=hunter2secret",
        "-----BEGIN PRIVATE KEY-----",
        "xoxb-1234567890-abcdefghij",
        "Project Falcon-123",
        "123456-78-9012",
        "ABCPE1234F",
    ]
    .map(String::from)
    .to_vec();
    out.push(format!("AIza{}", "a1B2c3D4e5".repeat(4).split_at(35).0));
    out.push(format!("sk-proj-{}", "a1B2c3D4e5".repeat(5)));
    out.push(format!("sk_live_{}", "a1B2c3D4e5".repeat(3)));
    out
}

const FILLER: &[&str] = &[
    "the report",
    "12",
    "7",
    "and then",
    ".",
    "x",
    "@",
    "_",
    "-",
    " ",
    "ok",
    "region 4",
    "a.b",
    "GB",
    "sk-",
    "2027",
    "=",
    "call me",
    "é漢",
    "123456",
    "AB12",
    "eyJ",
    "proj",
];

/// `sample` in `pieces` texts: the first and last with text around them.
fn split(rng: &mut Rng, sample: &str, pieces: usize) -> Vec<String> {
    let mut cuts = BTreeSet::new();
    while cuts.len() + 1 < pieces.min(sample.len()) {
        cuts.insert(1 + rng.below(sample.len() - 1));
    }
    let mut parts = Vec::new();
    let mut at = 0;
    for cut in cuts.into_iter().chain([sample.len()]) {
        parts.push(sample[at..cut].to_string());
        at = cut;
    }
    if rng.below(2) == 0 {
        parts[0] = format!("{} {}", rng.pick(FILLER), parts[0]);
    }
    if rng.below(2) == 0 {
        let last = parts.len() - 1;
        parts[last] = format!("{} {}", parts[last], rng.pick(FILLER));
    }
    parts
}

fn kinds(hits: &[(super::detectors::Finding, super::Mode)]) -> BTreeSet<String> {
    hits.iter().map(|(f, _)| f.kind.clone()).collect()
}

#[test]
fn the_automata_find_what_trying_the_combinations_found() {
    let stage = stage(CHECKS, CUSTOM);
    let samples = samples();
    let mut rng = Rng(11);
    let (mut old_total, mut new_total, mut more) = (0, 0, 0);
    for round in 0..1500 {
        let mut texts = Vec::new();
        for _ in 0..1 + usize::from(rng.below(4) == 0) {
            let sample = &samples[rng.below(samples.len())];
            let pieces = 2 + rng.below(3) + usize::from(rng.below(6) == 0);
            texts.extend(split(&mut rng, sample, pieces));
        }
        for _ in 0..rng.below(4) {
            texts.push(rng.pick(FILLER).to_string());
        }
        for i in (1..texts.len()).rev() {
            texts.swap(i, rng.below(i + 1));
        }
        let segments: Vec<(usize, &str)> = texts.iter().map(String::as_str).enumerate().collect();

        let mut budget = OracleAllowance::request();
        let old = kinds(&oracle_scan(&stage, &segments, &mut budget));
        let mut allowance = CrossAllowance::request();
        let new = kinds(&scan_whole(&stage, &segments, &mut allowance));
        if old.contains("cross_segment_scan_limit_exceeded") {
            continue;
        }
        assert!(!allowance.spent, "round {round}: {texts:?}");
        assert!(
            old.is_subset(&new),
            "round {round}: {texts:?}\nold {old:?}\nnew {new:?}"
        );
        old_total += old.len();
        new_total += new.len();
        more += usize::from(new.len() > old.len());
    }
    println!(
        "DIFF kinds found: combinations {old_total}, automata {new_total}; rounds with more {more}"
    );
    assert!(old_total > 800, "{old_total}");
}

/// Four pieces in any order among other texts, and any number in neighbouring
/// texts, in order or backwards.
#[test]
fn splits_are_found_up_to_four_pieces_apart_and_beyond_when_neighbouring() {
    let stage = stage(CHECKS, CUSTOM);
    let mut rng = Rng(5);
    let token = "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB";
    let found = |texts: &[String]| {
        let segments: Vec<(usize, &str)> = texts.iter().map(String::as_str).enumerate().collect();
        let mut allowance = CrossAllowance::request();
        kinds(&scan_whole(&stage, &segments, &mut allowance)).contains("github_token")
    };
    for round in 0..100 {
        let pieces = 2 + round % 3;
        let mut texts = split(&mut rng, token, pieces);
        for _ in 0..8 {
            texts.push(rng.pick(FILLER).to_string());
        }
        for i in (1..texts.len()).rev() {
            texts.swap(i, rng.below(i + 1));
        }
        assert!(found(&texts), "{pieces}: {texts:?}");
    }
    for pieces in [5, 9, 17] {
        // Spaced off: a token glued to a word is none.
        let mut texts = vec!["before ".to_string()];
        texts.extend(split(&mut rng, token, pieces));
        texts.push(" after".to_string());
        assert!(found(&texts), "{pieces}: {texts:?}");
        texts.reverse();
        assert!(found(&texts), "{pieces} backwards: {texts:?}");
    }
}

const WORDS: &[&str] = &[
    "please",
    "summarise",
    "the",
    "quarterly",
    "report",
    "about",
    "sales",
    "in",
    "our",
    "northern",
    "region",
    "and",
    "list",
    "three",
    "risks",
    "for",
    "next",
    "year",
    "thanks",
];

/// `count` chat messages, plain or full of numbers or addresses.
fn chat(rng: &mut Rng, count: usize, kind: &str) -> Vec<String> {
    (0..count)
        .map(|i| {
            let mut words: Vec<String> = (0..4 + rng.below(30))
                .map(|_| rng.pick(WORDS).to_string())
                .collect();
            if kind == "digits" {
                for w in words.iter_mut().skip(1).step_by(3) {
                    *w = format!("{}", rng.below(100_000));
                }
            }
            if kind == "emails" {
                for w in words.iter_mut().skip(1).step_by(4) {
                    *w = format!("{}.{}@example.com", rng.pick(WORDS), rng.pick(WORDS));
                }
            }
            format!(
                "{} {}{}",
                rng.pick(WORDS),
                words.join(" "),
                [".", "?", ""][i % 3]
            )
        })
        .collect()
}

/// The bytes the stitching of a chat's messages draws on the allowance.
fn read_for(stage: &Stage, messages: &[String]) -> usize {
    let segments: Vec<(usize, &str)> = messages.iter().map(String::as_str).enumerate().collect();
    let mut allowance = CrossAllowance::request();
    let hits = scan_whole(stage, &segments, &mut allowance);
    assert!(!allowance.spent, "{:?}", kinds(&hits));
    CROSS_SCAN_BYTES - allowance.bytes
}

#[tokio::test]
async fn long_chats_pass_a_blocking_detector_and_cost_as_much_as_they_are_long() {
    let checks = r#"pii = "block"
secrets = "block""#;
    let stage = stage(checks, CUSTOM);
    let guard = LlmGuard::compile(&toml::from_str(&format!("[input]\n{checks}")).unwrap()).unwrap();
    let imds = wafi_http::client::Client::new();
    let mut read = Vec::new();
    for count in [17, 100, 1000] {
        let messages = chat(&mut Rng(3), count, "plain");
        let bytes: usize = messages.iter().map(String::len).sum();
        let turns: Vec<Value> = messages
            .iter()
            .enumerate()
            .map(|(i, m)| json!({"role": ["user", "assistant"][i % 2], "content": m.as_str()}))
            .collect();
        let mut body = json!({"messages": Value::Array(turns)});
        let report = guard
            .inspect_request(&mut body, &imds)
            .await
            .unwrap_or_else(|e| panic!("{count} messages: {}", e.reason));
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        let stitched = read_for(&stage, &messages);
        println!("WORK {count} messages, {bytes} bytes: stitching read {stitched}");
        read.push((bytes, stitched));
    }
    // Ten times the chat costs about ten times as much.
    let per_byte = |i: usize| read[i].1 as f64 / read[i].0 as f64;
    assert!(per_byte(2) < 2.0 * per_byte(1) + 1.0, "{read:?}");
    assert!(per_byte(2) < 100.0, "{read:?}");
}

/// A pattern that matches nothing, there being no boundary between two
/// letters; its automaton takes no note of the boundary.
pub(super) const NEVER: &str = r#"[[patterns]]
name = "never"
regex = "zq\\b[a-z]{30}"
mode = "detect""#;

/// Texts every three of which, after the first, complete a match of
/// [`NEVER`]'s automaton.
pub(super) fn never_confirmed(rng: &mut impl FnMut(usize) -> usize) -> Vec<String> {
    let mut texts = vec!["zq".to_string()];
    for _ in 0..200 {
        texts.push((0..12).map(|_| char::from(b'a' + rng(26) as u8)).collect());
    }
    texts
}

#[test]
fn partial_matches_that_never_confirm_use_up_the_allowance_and_refuse() {
    // Every order of the pieces is a candidate, and none is confirmed.
    let stage = stage(r#"secrets = "block""#, NEVER);
    let mut rng = Rng(9);
    let texts = never_confirmed(&mut |n| rng.below(n));
    let segments: Vec<(usize, &str)> = texts.iter().map(String::as_str).enumerate().collect();
    let mut allowance = CrossAllowance::request();
    let started = Instant::now();
    let hits = scan_whole(&stage, &segments, &mut allowance);
    println!(
        "ADVERSARIAL {:?} after {} bytes in {:?}",
        kinds(&hits),
        CROSS_SCAN_BYTES - allowance.bytes,
        started.elapsed()
    );
    assert_eq!(
        kinds(&hits),
        BTreeSet::from(["cross_segment_scan_limit_exceeded".to_string()])
    );
    assert!(hits.iter().all(|(_, m)| *m == super::Mode::Block));
    assert_eq!(allowance.bytes, 0);
}

/// Old and new over typical chats: `cargo test --profile gate -p wafi-llm
/// --lib timing -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement"]
fn timing() {
    let stage = stage(CHECKS, "");
    for kind in ["plain", "digits", "emails"] {
        for count in [2, 5, 10, 17, 50, 100, 1000] {
            let messages = chat(&mut Rng(3), count, kind);
            let bytes: usize = messages.iter().map(String::len).sum();
            let segments: Vec<(usize, &str)> =
                messages.iter().map(String::as_str).enumerate().collect();
            let time = |run: &mut dyn FnMut() -> bool| {
                let started = Instant::now();
                let (mut rounds, mut limited) = (0u32, false);
                while started.elapsed().as_millis() < 300 || rounds == 0 {
                    limited = run();
                    rounds += 1;
                }
                (started.elapsed() / rounds, limited)
            };
            let (old, old_limit) = time(&mut || {
                let mut budget = OracleAllowance::request();
                let hits = oracle_scan(&stage, &segments, &mut budget);
                kinds(&hits).contains("cross_segment_scan_limit_exceeded")
            });
            let (new, new_limit) = time(&mut || {
                let mut allowance = CrossAllowance::request();
                scan_whole(&stage, &segments, &mut allowance);
                allowance.spent
            });
            println!(
                "TIME {kind:6} {count:4} messages {bytes:6} bytes: old {old:>10.1?}{} new {new:>10.1?}{}",
                if old_limit { " (limit)" } else { "        " },
                if new_limit { " (limit)" } else { "" },
            );
        }
    }
}

/// Which automata are built when the policy loads (the others are built as
/// each scan reads), how big, and how long loading takes.
#[test]
fn the_automata_built_at_load() {
    let config: LlmConfig = toml::from_str(
        r#"pii_types = ["email", "credit_card", "iban", "cn_resident_id", "hk_id", "tw_id",
            "jp_my_number", "kr_rrn", "sg_nric", "my_nric", "in_aadhaar", "in_pan",
            "th_national_id", "id_nik", "phone", "ip_address"]"#,
    )
    .unwrap();
    let input: StageConfig = toml::from_str(CHECKS).unwrap();
    let started = Instant::now();
    let stage = Stage::compile(&input, &config, Scope::Input).unwrap();
    println!(
        "BUILD {} detectors in {:?}",
        stage.splits.len(),
        started.elapsed()
    );
    for ((detector, _), automaton) in stage.detectors.iter().zip(&stage.splits) {
        println!(
            "BUILD {} built={} sets={}",
            detector.name,
            automaton.is_built(),
            automaton.sets()
        );
    }
}

/// Stream `arguments` as a tool call, a few bytes a chunk; returns the
/// filter and the arguments as released.
fn stream_tool_call(
    guard: &std::sync::Arc<LlmGuard>,
    arguments: &str,
) -> (super::stream::StreamFilter, String) {
    let mut filter = guard.stream_filter(true).unwrap();
    let mut released = String::new();
    let mut event = |delta: Value, finish: Value, filter: &mut super::stream::StreamFilter| {
        let mut chunk = json!({"id": "chatcmpl-9f8e7d6c5b4a39281706", "model": "llama-3.1-70b-instruct",
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
        if filter.chunk(&mut chunk)
            && let Some(calls) = chunk["choices"][0]["delta"]["tool_calls"].as_array()
        {
            for call in calls {
                released.push_str(call["function"]["arguments"].as_str().unwrap_or(""));
            }
        }
    };
    let first = json!({"role": "assistant", "tool_calls": [{"index": 0, "id": "call_1",
        "type": "function", "function": {"name": "file_report", "arguments": ""}}]});
    event(first, Value::Null, &mut filter);
    let mut rest = arguments;
    while !rest.is_empty() && !filter.stopped {
        let (piece, after) = rest.split_at(rest.ceil_char_boundary(8.min(rest.len())));
        rest = after;
        let delta = json!({"tool_calls": [{"index": 0, "function": {"arguments": piece}}]});
        event(delta, Value::Null, &mut filter);
    }
    event(json!({}), "tool_calls".into(), &mut filter);
    (filter, released)
}

#[test]
fn a_streamed_tool_call_of_ordinary_arguments_passes_and_a_split_secret_stops_it() {
    let config = r#"output = { pii = "redact", secrets = "block" }"#;
    let guard = std::sync::Arc::new(LlmGuard::compile(&toml::from_str(config).unwrap()).unwrap());
    let mut rng = Rng(21);
    let sentence = |rng: &mut Rng, words: usize| {
        (0..words)
            .map(|_| rng.pick(WORDS))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let items: Vec<String> = (0..40)
        .map(|i| {
            format!(
                r#"{{"name": "risk {i}", "note": "{}.", "done": false, "weight": {}}}"#,
                sentence(&mut rng, 8),
                i % 7
            )
        })
        .collect();
    let ordinary = format!(
        r#"{{"title": "Quarterly report — \"north\"", "year": 2027, "summary": "{}", "items": [{}]}}"#,
        sentence(&mut rng, 200),
        items.join(", ")
    );
    assert!(ordinary.len() > 4000, "{}", ordinary.len());
    let (filter, released) = stream_tool_call(&guard, &ordinary);
    assert!(
        !filter.stopped,
        "{:?} after {}",
        filter.report.findings,
        released.len()
    );
    assert_eq!(released, ordinary);
    assert!(
        filter.report.findings.is_empty(),
        "{:?}",
        filter.report.findings
    );
    println!("TOOL {} bytes of arguments passed", ordinary.len());

    let (head, tail) = ("ghp_0123456789abcdefgh", "ijklmnopqrstuvwxyzAB");
    for (name, split) in [
        (
            "neighbouring fields",
            format!(
                r#"{{"summary": "{}", "a": "{head}", "b": "{tail}"}}"#,
                sentence(&mut rng, 100)
            ),
        ),
        (
            "fields far apart, in reverse",
            format!(
                r#"{{"b": "{tail}", "summary": "{}", "items": [{}], "a": "{head}"}}"#,
                sentence(&mut rng, 100),
                items[..10].join(", ")
            ),
        ),
    ] {
        let (filter, released) = stream_tool_call(&guard, &split);
        assert!(filter.stopped, "{name}: {released}");
        assert!(
            filter
                .report
                .findings
                .iter()
                .any(|f| f == "block:github_token"),
            "{name}: {:?}",
            filter.report.findings
        );
        assert!(
            !(released.contains(head) && released.contains(tail)),
            "{name}: {released}"
        );
    }
}

/// Long data of one alphabet is no reason to refuse: numbers, upper-case
/// tokens and encoded blobs, in many messages or in one.
#[test]
fn large_numeric_and_encoded_texts_are_read_within_the_limits() {
    let stage = stage(CHECKS, "");
    let alphabets: [(&str, &str); 3] = [
        (
            "numbers",
            "0123456789012345678901234567890123456789 - +().,",
        ),
        ("upper", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 "),
        (
            "encoded",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-= ",
        ),
    ];
    let mut rng = Rng(13);
    for (name, alphabet) in alphabets {
        let alphabet: Vec<char> = alphabet.chars().collect();
        for (messages, chars) in [(2, 1 << 19), (500, 400), (3000, 400)] {
            let texts: Vec<String> = (0..messages)
                .map(|_| {
                    (0..chars)
                        .map(|_| alphabet[rng.below(alphabet.len())])
                        .collect()
                })
                .collect();
            let segments: Vec<(usize, &str)> =
                texts.iter().map(String::as_str).enumerate().collect();
            let mut allowance = CrossAllowance::request();
            let started = Instant::now();
            let hits = scan_whole(&stage, &segments, &mut allowance);
            println!(
                "LARGE {name} {messages} x {chars}: {:?}, allowance used {}, spent {}",
                started.elapsed(),
                CROSS_SCAN_BYTES - allowance.bytes,
                allowance.spent
            );
            assert!(!allowance.spent, "{name} {messages}: {:?}", kinds(&hits));
        }
    }
}

/// Pieces out of order, far down a long chat: found in any window of texts.
#[test]
fn a_split_is_found_wherever_it_lies_in_a_long_chat() {
    let stage = stage(CHECKS, "");
    let token = "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB";
    let mut rng = Rng(17);
    for at in [0, 60, 127, 128, 190, 500, 936] {
        for apart in [1, 30, 64] {
            let mut texts: Vec<String> = (0..1000).map(|i| format!("note {i} of it")).collect();
            texts[at] = format!("{} then", &token[17..]);
            texts[(at + apart).min(999)] = format!("see {}", &token[..17]);
            // Not adjacent backwards, so that the whole texts do not show it.
            if apart == 1 && at + 1 < 999 {
                texts.swap(at + 1, at + 2 + rng.below(1));
            }
            let segments: Vec<(usize, &str)> =
                texts.iter().map(String::as_str).enumerate().collect();
            let mut allowance = CrossAllowance::request();
            let hits = scan_whole(&stage, &segments, &mut allowance);
            assert!(kinds(&hits).contains("github_token"), "{at} {apart}");
        }
    }
}

/// A pattern that matches nothing leaves its automaton nothing to start from.
#[test]
fn patterns_that_match_nothing_load_and_scan() {
    for regex in ["[a&&b]", r"[^\s\S]x", r"x[^\s\S]", r"^$", ""] {
        let patterns =
            format!("[[patterns]]\nname = \"none\"\nregex = '{regex}'\nmode = \"block\"");
        let stage = stage("", &patterns);
        let segments = [(0, "abc x"), (1, "x abc"), (2, "ax")];
        let mut allowance = CrossAllowance::request();
        scan_whole(&stage, &segments, &mut allowance);
        assert!(!allowance.spent, "{regex}");
    }
}

/// Many long fields of a tool call, then thousands of deltas: an event's scan
/// reads no more than it is given for the event, and little once the fields
/// are behind.
#[test]
fn a_stream_of_long_tool_fields_is_scanned_in_proportion_to_it() {
    let config = r#"output = { pii = "redact", secrets = "block" }"#;
    let guard = std::sync::Arc::new(LlmGuard::compile(&toml::from_str(config).unwrap()).unwrap());
    let mut rng = Rng(31);
    let notes: Vec<String> = (0..1000)
        .map(|_| {
            let note: Vec<&str> = (0..80).map(|_| rng.pick(WORDS)).collect();
            format!(r#"{{"note": "{}"}}"#, note.join(" "))
        })
        .collect();
    let arguments = format!(r#"{{"notes": [{}]}}"#, notes.join(", "));
    let mut filter = guard.stream_filter(true).unwrap();
    let event = |delta: Value, filter: &mut super::stream::StreamFilter| {
        let mut chunk = json!({"id": "chatcmpl-9f8e7d6c5b4a39281706", "model": "llama-3.1-70b-instruct",
            "choices": [{"index": 0, "delta": delta, "finish_reason": null}]});
        filter.chunk(&mut chunk);
        assert!(!filter.stopped, "{:?}", filter.report.findings);
    };
    let call = json!({"role": "assistant", "tool_calls": [{"index": 0, "id": "call_1",
        "type": "function", "function": {"name": "file_report", "arguments": ""}}]});
    event(call, &mut filter);
    let (mut rest, mut events, started) = (arguments.as_str(), 0, Instant::now());
    while !rest.is_empty() {
        let (piece, after) = rest.split_at(rest.ceil_char_boundary(1024.min(rest.len())));
        rest = after;
        events += 1;
        event(
            json!({"tool_calls": [{"index": 0, "function": {"arguments": piece}}]}),
            &mut filter,
        );
    }
    let in_call = filter.cross_scanned();
    println!(
        "TOOLSTREAM {} bytes of arguments in {events} events: {} a event, {:?}",
        arguments.len(),
        in_call / events,
        started.elapsed()
    );
    assert!(in_call / events < 2 << 20, "{}", in_call / events);
    let started = Instant::now();
    for _ in 0..3000 {
        let word = format!("{} ", rng.pick(WORDS));
        event(json!({ "content": word }), &mut filter);
    }
    let per_delta = (filter.cross_scanned() - in_call) / 3000;
    println!(
        "TOOLSTREAM then 3000 deltas: {per_delta} a delta, {:?}",
        started.elapsed()
    );
    assert!(per_delta < 256 << 10, "{per_delta}");
}

/// One tool call's arguments checked in a streamed answer, in a whole one and
/// in a prompt: whether each refused it, and what it found.
async fn checked(guard: &std::sync::Arc<LlmGuard>, arguments: &str) -> [(bool, Vec<String>); 3] {
    let imds = wafi_http::client::Client::new();
    let (filter, released) = stream_tool_call(guard, arguments);
    assert!(filter.stopped || released == arguments, "{released}");
    let streamed = (filter.stopped, filter.report.findings.clone());
    let calls = json!([{"id": "c", "type": "function",
        "function": {"name": "file_report", "arguments": arguments}}]);
    let mut body = json!({"choices": [{"index": 0, "finish_reason": "tool_calls",
        "message": {"role": "assistant", "content": null, "tool_calls": calls.clone()}}]});
    let report = guard.inspect_completion(&mut body, &imds).await;
    let refused = body["choices"][0]["finish_reason"] == "content_filter";
    let whole = (refused, report.findings);
    let mut body = json!({"messages": [{"role": "user", "content": "go"},
        {"role": "assistant", "content": null, "tool_calls": calls},
        {"role": "tool", "tool_call_id": "c", "content": "done"}]});
    let prompt = match guard.inspect_request(&mut body, &imds).await {
        Ok(report) => (false, report.findings),
        Err(refused) => (true, vec![refused.reason]),
    };
    [streamed, whole, prompt]
}

fn blocking_guard() -> std::sync::Arc<LlmGuard> {
    let config = r#"input = { pii = "block", secrets = "block" }
output = { pii = "block", secrets = "block" }"#;
    std::sync::Arc::new(LlmGuard::compile(&toml::from_str(config).unwrap()).unwrap())
}

/// Numbers that stand apart add up to card and identity numbers by chance:
/// recorded, and passed.
#[tokio::test]
async fn numbers_that_stand_apart_are_recorded_and_pass() {
    let guard = blocking_guard();
    for arguments in [
        r#"{"a": 4111, "b": 1111, "c": 1111, "d": 1111}"#,
        r#"{"a": "4111", "b": "1111 1111", "c": "-1111"}"#,
        r#"[4111, 1111, 1111, 1111]"#,
    ] {
        for (path, (refused, findings)) in checked(&guard, arguments).await.into_iter().enumerate()
        {
            assert!(!refused, "{path} {arguments}: {findings:?}");
            assert!(
                findings.iter().any(|f| f == "detect:credit_card"),
                "{path} {arguments}: {findings:?}"
            );
        }
    }
    let mut rng = Rng(41);
    let mut recorded = [0; 3];
    for (fields, digits) in [(2, 4), (4, 4), (4, 8), (8, 4), (8, 8), (20, 4), (20, 10)] {
        for _ in 0..15 {
            let members: Vec<String> = (0..fields)
                .map(|i| {
                    let mut value = (1 + rng.below(9)).to_string();
                    for _ in 1..digits {
                        value.push_str(&rng.below(10).to_string());
                    }
                    format!(r#""f{i}": {value}"#)
                })
                .collect();
            let arguments = format!("{{{}}}", members.join(", "));
            for (path, (refused, findings)) in
                checked(&guard, &arguments).await.into_iter().enumerate()
            {
                assert!(!refused, "{path} {arguments}: {findings:?}");
                assert!(
                    findings.iter().all(|f| f.starts_with("detect:")),
                    "{path} {arguments}: {findings:?}"
                );
                recorded[path] += usize::from(!findings.is_empty());
            }
        }
    }
    println!("NUMBERS recorded in {recorded:?} of 105 calls (streamed, whole, prompt)");
    assert!(recorded.iter().all(|&r| r > 50), "{recorded:?}");
    // Many of them cost no more than the first record.
    let ids: Vec<String> = (0..450).map(|i| (1000 + i * 17).to_string()).collect();
    let arguments = format!(r#"{{"ids": [{}]}}"#, ids.join(", "));
    for (path, (refused, findings)) in checked(&guard, &arguments).await.into_iter().enumerate() {
        assert!(!refused, "{path}: {findings:?}");
    }
}

/// A piece with anything but a number in it, or a number in one field, is
/// enforced as ever, and so after numbers alone were recorded.
#[tokio::test]
async fn splits_with_more_than_numbers_and_whole_numbers_are_refused() {
    let guard = blocking_guard();
    for (kind, arguments) in [
        (
            "github_token",
            r#"{"a": "ghp_0123456789abcdefgh", "b": "ijklmnopqrstuvwxyzAB"}"#,
        ),
        ("iban", r#"{"a": "GB82 WEST 1234", "b": "5698 7654 32"}"#),
        (
            "credit_card",
            r#"{"a": "card 4111 1111", "b": "1111 1111"}"#,
        ),
        ("credit_card", r#"{"a": "4111111111111111"}"#),
        ("credit_card", r#"{"a": 4111111111111111}"#),
        (
            "credit_card",
            r#"{"a": 4111, "b": 1111, "c": 1111, "d": 1111, "note": "card 5500 0000", "rest": "0000 0004"}"#,
        ),
    ] {
        for (path, (refused, findings)) in checked(&guard, arguments).await.into_iter().enumerate()
        {
            assert!(refused, "{path} {arguments}: {findings:?}");
            assert!(
                findings.iter().any(|f| f.contains(kind)),
                "{path} {arguments}: {findings:?}"
            );
        }
    }
}

/// The end of a longer text only opens a split, and its beginning only closes
/// one: a cut end is next to nothing.
#[test]
fn a_window_of_a_longer_text_joins_at_the_end_it_shares_with_it() {
    let stage = stage(CHECKS, "");
    let (head, tail) = ("ghp_0123456789abcdefgh", "ijklmnopqrstuvwxyzAB");
    let found = |first: Cut, last: Cut| {
        // Apart, so that the texts joined whole do not show it.
        let segments = [(0, head, first), (1, "and then", Cut::No), (2, tail, last)];
        let mut allowance = CrossAllowance::request();
        kinds(&scan_cross_segment_spans(&stage, &segments, &mut allowance)).contains("github_token")
    };
    assert!(found(Cut::No, Cut::No));
    assert!(found(Cut::Start, Cut::End));
    assert!(!found(Cut::End, Cut::No));
    assert!(!found(Cut::No, Cut::Start));
}

/// What a 1 MiB body of many small pieces costs: `--ignored many_pieces`.
#[tokio::test]
#[ignore = "a measurement"]
async fn many_pieces() {
    let mut rng = Rng(51);
    let ids: Vec<Value> = (0..150_000)
        .map(|_| Value::from(rng.below(100_000) as u64))
        .collect();
    let words: Vec<Value> = (0..150_000)
        .map(|_| Value::from(format!("w{}", rng.below(1000))))
        .collect();
    let prose = (0..150_000)
        .map(|_| rng.pick(WORDS))
        .collect::<Vec<_>>()
        .join(" ");
    let bodies = [
        (
            "token ids",
            json!({"model": "m", "prompt": Value::Array(ids.clone())}),
        ),
        (
            "embedding ids",
            json!({"model": "m", "input": Value::Array(ids)}),
        ),
        (
            "short strings",
            json!({"model": "m", "prompt": "go", "metadata": Value::Array(words)}),
        ),
        ("prose", json!({"model": "m", "prompt": prose})),
    ];
    let imds = wafi_http::client::Client::new();
    for config in [
        "input = { pii = \"detect\", secrets = \"detect\" }",
        "input = { pii = \"block\", secrets = \"block\" }",
    ] {
        let guard = LlmGuard::compile(&toml::from_str(config).unwrap()).unwrap();
        for (name, body) in &bodies {
            let mut body = body.clone();
            let bytes = wafi_common::json::to_string(&body).unwrap().len();
            let started = Instant::now();
            let outcome = guard.inspect_request(&mut body, &imds).await;
            println!(
                "PIECES {name}, {bytes} bytes, {config:?}: {:?}, {}",
                started.elapsed(),
                match outcome {
                    Ok(report) => report.findings.join(","),
                    Err(refused) => refused.reason,
                }
            );
        }
    }
}

/// A long run of numbers is read at its ends only, and what stands beside it
/// is still found: numbers however many cost no more.
#[test]
fn a_long_run_of_numbers_is_read_at_its_ends() {
    let checks = r#"pii = "block"
secrets = "block""#;
    let stage = stage(checks, "");
    // The two halves of a card number, beside either end of the run.
    let (head, tail) = ("card 4111 11", "11 1111 1111");
    for at in [1, 40, 99_960, 100_000] {
        let mut texts: Vec<String> = (0..100_000)
            .map(|i| (1000 + i % 9000).to_string())
            .collect();
        texts.insert(0, head.to_string());
        texts.push("and then".to_string());
        texts.insert(at, tail.to_string());
        if at > 100 {
            texts.insert(at - 30, head.to_string());
        }
        let segments: Vec<(usize, &str)> = texts.iter().map(String::as_str).enumerate().collect();
        let mut allowance = CrossAllowance::request();
        let started = Instant::now();
        let hits = scan_whole(&stage, &segments, &mut allowance);
        println!("RUN {at}: {:?}", started.elapsed());
        assert!(!allowance.spent, "{at}");
        assert!(
            hits.iter()
                .any(|(f, m)| f.kind == "credit_card" && *m == super::Mode::Block),
            "{at}: {:?}",
            kinds(&hits)
        );
    }
}

/// A join of numbers alone ranks as recorded, not as refusing: it does not
/// take the place of a secret it stands in.
#[tokio::test]
async fn numbers_alone_do_not_push_out_a_secret_around_them() {
    let config = r#"input = { pii = "block", secrets = "redact" }
output = { pii = "block", secrets = "redact" }"#;
    let guard = std::sync::Arc::new(LlmGuard::compile(&toml::from_str(config).unwrap()).unwrap());
    let arguments = format!(
        r#"{{"a": "AccountKey=", "b": 41111111, "c": 40000004, "d": "/{}=="}}"#,
        "a".repeat(69)
    );
    for (path, (refused, findings)) in checked(&guard, &arguments).await.into_iter().enumerate() {
        assert!(refused, "{path}: {findings:?}");
        assert!(
            findings.iter().any(|f| f.contains("azure_storage_key")),
            "{path}: {findings:?}"
        );
    }
}
