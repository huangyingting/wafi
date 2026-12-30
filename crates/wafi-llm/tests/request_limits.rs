//! What a caller can send and how much of it: the request validation's
//! bounds at `limit - 1`, `limit` and `limit + 1`, values of the wrong JSON
//! type in every bounded field, and the per-key quotas under concurrent
//! bursts, where a refused request must never use up quota.

use std::sync::{Arc, Barrier};

use wafi_auth::keys::{KeyEntry, new_key};
use wafi_common::json;
use wafi_common::json::Value;
use wafi_llm::config::RequestLimits;
use wafi_llm::limits::{Limiter, Rejection};
use wafi_llm::validate::{Endpoint, validate};

/// Content parts allowed in one message (`MAX_CONTENT_PARTS_PER_MESSAGE`
/// in src/guard/schema.rs).
const MAX_CONTENT_PARTS_PER_MESSAGE: usize = 64;

fn check(endpoint: Endpoint, body: &Value) -> Result<(), String> {
    validate(
        endpoint,
        body.as_object().unwrap(),
        &RequestLimits::default(),
    )
    .map_err(|e| e.0)
}

fn chat(extra: Value) -> Value {
    let mut body = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]});
    for (k, v) in extra.as_object().unwrap() {
        body[k.as_str()] = v.clone();
    }
    body
}

#[test]
fn integer_bounds_hold_at_the_limit() {
    let limits = RequestLimits::default();
    for (field, max, min) in [
        ("max_tokens", limits.max_output_tokens, 1),
        ("max_completion_tokens", limits.max_output_tokens, 1),
        ("n", limits.max_n, 1),
        ("best_of", limits.max_n, 1),
        ("top_logprobs", limits.max_logprobs, 0),
        ("prompt_logprobs", limits.max_logprobs, 0),
    ] {
        assert_eq!(
            check(Endpoint::Chat, &chat(json!({field: max}))),
            Ok(()),
            "{field}={max}"
        );
        assert_eq!(
            check(Endpoint::Chat, &chat(json!({field: max - 1}))),
            Ok(())
        );
        assert_eq!(check(Endpoint::Chat, &chat(json!({field: min}))), Ok(()));
        assert_eq!(check(Endpoint::Chat, &chat(json!({field: null}))), Ok(()));
        for bad in [
            json!(max + 1),
            json!(u64::MAX),
            json!(-1),
            json!(i64::MIN),
            // Integers only: no floats (even whole ones), strings, lists.
            json!(1.0),
            json!(1e3),
            json!(1e300),
            json!("10"),
            json!([10]),
            json!(true),
            json!({"value": 10}),
        ] {
            assert!(
                check(Endpoint::Chat, &chat(json!({field: bad.clone()}))).is_err(),
                "{field}={bad} accepted"
            );
        }
        if min > 0 {
            assert!(check(Endpoint::Chat, &chat(json!({field: min - 1}))).is_err());
        }
    }
    // A number beyond u64 parses as a float and is refused, not wrapped.
    let body: Value = json::from_str(
        r#"{"model":"m","messages":[{"role":"user"}],"max_tokens":18446744073709551616}"#,
    )
    .unwrap();
    assert!(check(Endpoint::Chat, &body).is_err());
}

#[test]
fn number_ranges_are_closed_and_finite() {
    for (field, lo, hi) in [
        ("temperature", 0.0, 2.0),
        ("top_p", 0.0, 1.0),
        ("presence_penalty", -2.0, 2.0),
        ("frequency_penalty", -2.0, 2.0),
    ] {
        for ok in [lo, hi, (lo + hi) / 2.0] {
            assert_eq!(
                check(Endpoint::Chat, &chat(json!({field: ok}))),
                Ok(()),
                "{field}={ok}"
            );
        }
        assert_eq!(
            check(Endpoint::Chat, &chat(json!({field: hi as i64}))),
            Ok(())
        );
        for bad in [
            json!(hi + 1e-9),
            json!(lo - 1e-9),
            json!(1e308),
            json!("1"),
            json!([1]),
        ] {
            assert!(
                check(Endpoint::Chat, &chat(json!({field: bad.clone()}))).is_err(),
                "{field}={bad} accepted"
            );
        }
    }
}

#[test]
fn messages_are_bounded_and_typed() {
    let limits = RequestLimits::default();
    let message = json!({"role": "user", "content": "x"});
    let n = |count: usize| json!({"model": "m", "messages": vec![message.clone(); count]});
    assert_eq!(check(Endpoint::Chat, &n(limits.max_messages)), Ok(()));
    assert!(check(Endpoint::Chat, &n(limits.max_messages + 1)).is_err());
    let part = json!({"type": "text", "text": "x"});
    let parts = |count: usize| json!({"model": "m", "messages": [{"role": "user", "content": vec![part.clone(); count]}]});
    assert_eq!(
        check(Endpoint::Chat, &parts(MAX_CONTENT_PARTS_PER_MESSAGE)),
        Ok(())
    );
    assert!(check(Endpoint::Chat, &parts(MAX_CONTENT_PARTS_PER_MESSAGE + 1)).is_err());
    // Roles are the documented ones, exactly.
    for role in ["system", "developer", "user", "assistant", "tool"] {
        assert_eq!(
            check(
                Endpoint::Chat,
                &json!({"model": "m", "messages": [{"role": role}]})
            ),
            Ok(())
        );
    }
    for role in [
        json!("User"),
        json!("function"),
        json!(" user"),
        json!(""),
        json!(null),
        json!(["user"]),
    ] {
        assert!(
            check(
                Endpoint::Chat,
                &json!({"model": "m", "messages": [{"role": role.clone()}]})
            )
            .is_err(),
            "role {role}"
        );
    }
    for messages in [
        json!({}),
        json!("hi"),
        json!(null),
        json!([[]]),
        json!(["hi"]),
        json!([null]),
    ] {
        assert!(
            check(
                Endpoint::Chat,
                &json!({"model": "m", "messages": messages.clone()})
            )
            .is_err(),
            "messages {messages}"
        );
    }
    for content in [
        json!(1),
        json!(true),
        json!({"text": "x"}),
        json!([null]),
        json!([[part.clone()]]),
    ] {
        assert!(
            check(
                Endpoint::Chat,
                &json!({"model": "m", "messages": [{"role": "user", "content": content.clone()}]})
            )
            .is_err(),
            "content {content}"
        );
    }
}

#[test]
fn model_stream_stop_and_prompt_shapes() {
    let limits = RequestLimits::default();
    let with_model = |m: Value| json!({"model": m, "messages": [{"role": "user"}]});
    assert_eq!(
        check(Endpoint::Chat, &with_model(json!("m".repeat(256)))),
        Ok(())
    );
    for bad in [
        json!("m".repeat(257)),
        json!(""),
        json!(null),
        json!(7),
        json!(["m"]),
    ] {
        assert!(
            check(Endpoint::Chat, &with_model(bad.clone())).is_err(),
            "model {bad}"
        );
    }
    assert!(check(Endpoint::Chat, &json!({"messages": [{"role": "user"}]})).is_err());
    for bad in [json!("true"), json!(1), json!([true])] {
        assert!(check(Endpoint::Chat, &chat(json!({"stream": bad.clone()}))).is_err());
    }
    for bad in [json!("x"), json!([]), json!(true)] {
        assert!(
            check(
                Endpoint::Chat,
                &chat(json!({"stream_options": bad.clone()}))
            )
            .is_err()
        );
    }
    assert_eq!(
        check(Endpoint::Chat, &chat(json!({"stream_options": null}))),
        Ok(())
    );
    let stops = |count: usize| chat(json!({"stop": vec!["s"; count]}));
    assert_eq!(
        check(Endpoint::Chat, &stops(limits.max_stop_sequences)),
        Ok(())
    );
    assert!(check(Endpoint::Chat, &stops(limits.max_stop_sequences + 1)).is_err());
    for bad in [json!([1]), json!([null]), json!(5), json!({"s": 1})] {
        assert!(
            check(Endpoint::Chat, &chat(json!({"stop": bad.clone()}))).is_err(),
            "stop {bad}"
        );
    }
    // Chat log probabilities are a switch; completions' are a bounded count.
    assert!(check(Endpoint::Chat, &chat(json!({"logprobs": 5}))).is_err());
    assert_eq!(
        check(Endpoint::Chat, &chat(json!({"logprobs": true}))),
        Ok(())
    );
    let completion = |extra: Value| {
        let mut b = json!({"model": "m", "prompt": "p"});
        for (k, v) in extra.as_object().unwrap() {
            b[k.as_str()] = v.clone();
        }
        b
    };
    assert_eq!(
        check(
            Endpoint::Completion,
            &completion(json!({"logprobs": limits.max_logprobs}))
        ),
        Ok(())
    );
    assert!(
        check(
            Endpoint::Completion,
            &completion(json!({"logprobs": limits.max_logprobs + 1}))
        )
        .is_err()
    );
    assert!(check(Endpoint::Completion, &completion(json!({"logprobs": true}))).is_err());
    for bad in [
        json!([]),
        json!(["a", 1]),
        json!([[1, 2], [3]]),
        json!([-1]),
        json!([1.5]),
        json!(null),
        json!({"p": 1}),
    ] {
        assert!(
            check(
                Endpoint::Completion,
                &json!({"model": "m", "prompt": bad.clone()})
            )
            .is_err(),
            "prompt {bad}"
        );
    }
    // A chat body on the completions endpoint (no prompt) is refused.
    assert!(
        check(
            Endpoint::Completion,
            &json!({"model": "m", "messages": [{"role": "user"}]})
        )
        .is_err()
    );
}

fn key(rpm: u32, tpm: u64, concurrency: u32) -> KeyEntry {
    new_key("k", rpm, tpm, concurrency, None).0
}

#[test]
fn refused_requests_use_no_quota() {
    // A request refused for concurrency uses no request quota.
    let k = key(2, 1_000_000, 1);
    let limiter = Limiter::new(100);
    let first = limiter.admit(&k).unwrap();
    for _ in 0..10 {
        assert_eq!(limiter.admit(&k).err(), Some(Rejection::KeyConcurrency));
    }
    drop(first);
    assert!(
        limiter.admit(&k).is_ok(),
        "the second request of the minute"
    );

    // Refused as overloaded: the key's concurrency slot is given back.
    let k = key(1000, 1_000_000, 1);
    let limiter = Limiter::new(1);
    let other = key(1000, 1_000_000, 1);
    let held = limiter.admit(&other).unwrap();
    for _ in 0..5 {
        assert_eq!(limiter.admit(&k).err(), Some(Rejection::Overloaded));
    }
    drop(held);
    assert!(limiter.admit(&k).is_ok());

    // Refused for tokens: no request quota used (the tokens come back
    // and the minute's other two requests still go through).
    let k = key(3, 100, 10);
    let limiter = Limiter::new(100);
    let a = limiter.admit_with_estimate(&k, 100).unwrap();
    for _ in 0..10 {
        assert!(matches!(
            limiter.admit_with_estimate(&k, 10),
            Err(Rejection::TokenRate { .. })
        ));
    }
    a.charge_tokens(0);
    drop(a);
    let b = limiter.admit_with_estimate(&k, 10).unwrap();
    let c = limiter.admit_with_estimate(&k, 10).unwrap();
    assert!(matches!(
        limiter.admit_with_estimate(&k, 10),
        Err(Rejection::RequestRate { .. })
    ));
    drop((b, c));
}

#[test]
fn zero_and_extreme_quotas_refuse_without_panicking() {
    let limiter = Limiter::new(10);
    for (rpm, tpm, concurrency) in [(0, 1000, 4), (60, 0, 4), (60, 1000, 0), (0, 0, 0)] {
        let k = key(rpm, tpm, concurrency);
        for estimate in [0, 1, u64::MAX] {
            assert!(
                limiter.admit_with_estimate(&k, estimate).is_err(),
                "{rpm}/{tpm}/{concurrency}"
            );
        }
    }
    let k = key(u32::MAX, u64::MAX, u32::MAX >> 4);
    let a = limiter.admit_with_estimate(&k, u64::MAX).unwrap();
    a.charge_tokens(u64::MAX);
    a.charge_tokens(0);
    drop(a);
    // Retry hints are whole seconds of at least one.
    let k = key(1, 1_000_000, 4);
    let _ = limiter.admit(&k).unwrap();
    match limiter.admit(&k) {
        Err(Rejection::RequestRate { retry_after }) => assert!((1..=60).contains(&retry_after)),
        other => panic!("{:?}", other.err()),
    }
}

#[test]
fn a_burst_from_many_threads_gets_exactly_the_quota() {
    // The key's first requests, all at once: they race to create its quota
    // state (each creating its own once gave each the whole quota).
    let k = Arc::new(key(50, 1_000_000_000, 10_000));
    let limiter = Arc::new(Limiter::new(100_000));
    let threads = 16;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let (k, limiter, barrier) = (k.clone(), limiter.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                let mut admitted = Vec::new();
                for _ in 0..20 {
                    if let Ok(a) = limiter.admit_with_estimate(&k, 1000) {
                        admitted.push(a);
                    }
                }
                admitted
            })
        })
        .collect();
    let admitted: Vec<_> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    // 50 a minute, plus what refills while the threads run (well under one).
    assert!(
        (50..=51).contains(&admitted.len()),
        "{} admitted",
        admitted.len()
    );

    // Tokens: 10 requests of 100 against 500 a minute.
    let k = Arc::new(key(1_000_000, 500, 10_000));
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let (k, limiter, barrier) = (k.clone(), limiter.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                limiter.admit_with_estimate(&k, 100).ok()
            })
        })
        .collect();
    let admitted = handles
        .into_iter()
        .filter_map(|h| h.join().unwrap())
        .count();
    assert!((5..=6).contains(&admitted), "{admitted} admitted");
}

#[test]
fn final_usage_reconciles_the_estimate() {
    let k = key(1000, 1000, 10);
    let limiter = Limiter::new(100);
    // Over-estimated: the difference comes back.
    let a = limiter.admit_with_estimate(&k, 900).unwrap();
    assert!(matches!(
        limiter.admit_with_estimate(&k, 200),
        Err(Rejection::TokenRate { .. })
    ));
    a.charge_tokens(100);
    drop(a);
    assert!(limiter.admit_with_estimate(&k, 800).is_ok());
    // Under-estimated: the rest is charged, into debt.
    let k = key(1000, 1000, 10);
    let a = limiter.admit_with_estimate(&k, 10).unwrap();
    a.charge_tokens(5000);
    drop(a);
    assert!(matches!(
        limiter.admit(&k),
        Err(Rejection::TokenRate { .. })
    ));
}
