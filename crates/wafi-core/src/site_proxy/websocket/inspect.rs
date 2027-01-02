//! Whether a client's WebSocket message is let through: the site's rules and
//! the WAF's.

use std::sync::Arc;

use wafi_http_types::header;

use crate::waf::{Mode, RequestHead};

/// How a site's WebSocket messages are checked.
pub(in crate::site_proxy) struct MessageInspection {
    pub(in crate::site_proxy) rules: crate::security::policy::WebSocketInspection,
    /// The WAF, when messages are to be run through it.
    pub(in crate::site_proxy) waf: Option<Arc<crate::waf::Waf>>,
    pub(in crate::site_proxy) mode: Mode,
}

/// A client message the site's rules refuse: close code and reason, and the
/// WAF's verdict when the WAF refused it. A message of
/// `edge.waf_offload_bytes` or more is judged on the compute pool
/// ([`crate::compute`]), as request bodies are: inline, a long message (its
/// JSON parse and the CRS rules) held up every connection of the core.
/// `Err(Busy)`: the threads' queue was full and the message was not judged.
///
/// The opcode is the client's claim: a binary message that is valid UTF-8 is
/// judged as text, and with `binary = "waf"` any other is too, each invalid
/// sequence read as U+FFFD (every ASCII byte stays as the upstream may read
/// it). With `binary = "limits"` those others are not judged, and in the
/// ones judged each control character (NUL among them) is read as a space:
/// binary protocols carry them as data, and the CRS would refuse them as
/// invalid characters (920270) rather than as attack text, which stays in
/// place.
pub(super) async fn message_violation(
    inspect: &MessageInspection,
    head: &RequestHead<'_>,
    message: &wafi_http::ws::Message,
    offload: &crate::compute::Offload,
) -> Result<Option<(u16, String, Option<crate::waf::Verdict>)>, crate::compute::Busy> {
    use crate::security::policy::BinaryMessages;
    use std::borrow::Cow;
    use wafi_http::ws::Message;
    if matches!(message, Message::Binary(_)) && !inspect.rules.allow_binary {
        return Ok(Some((
            1003,
            "binary messages are not accepted".into(),
            None,
        )));
    }
    let Some(waf) = inspect.waf.as_ref() else {
        return Ok(None);
    };
    let text = match message {
        Message::Text(text) => Cow::Borrowed(text.as_str()),
        Message::Binary(data) => match std::str::from_utf8(data) {
            Ok(text) if inspect.rules.binary == BinaryMessages::Limits => controls_as_spaces(text),
            Ok(text) => Cow::Borrowed(text),
            Err(_) if inspect.rules.binary == BinaryMessages::Limits => return Ok(None),
            Err(_) => String::from_utf8_lossy(data),
        },
        _ => return Ok(None),
    };
    let verdict = if offload.runs_inline(text.len()) {
        message_verdict(waf, head, &text)
    } else {
        let (waf, head, text) = (
            Arc::clone(waf),
            crate::waf::OwnedHead::of(head),
            text.into_owned(),
        );
        offload
            .run(text.len(), move || {
                message_verdict(&waf, &head.head(), &text)
            })
            .await?
    };
    Ok(verdict.map(|verdict| {
        // (No attack rule: an engine refusal, e.g. a body limit.)
        let reason = if verdict.rules.is_empty() {
            format!("WAF refusal (status {})", verdict.status)
        } else {
            format!("WAF rules {}", verdict.rules.join(","))
        };
        (1008, reason, Some(verdict))
    }))
}

/// `text` with each control character but tab, line feed and carriage
/// return (U+0000 to U+001F, U+007F) as a space; borrowed when it has none.
fn controls_as_spaces(text: &str) -> std::borrow::Cow<'_, str> {
    let control = |b: u8| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f;
    if !text.bytes().any(control) {
        return std::borrow::Cow::Borrowed(text);
    }
    // ASCII for ASCII: the text stays UTF-8.
    let spaced: String = text
        .chars()
        .map(|c| {
            if c.is_ascii() && control(c as u8) {
                ' '
            } else {
                c
            }
        })
        .collect();
    std::borrow::Cow::Owned(spaced)
}

/// The WAF's verdict on a text message, judged as a JSON request body to the
/// upgrade URL: a JSON object or array as it is, other text as one JSON
/// string.
fn message_verdict(
    waf: &crate::waf::Waf,
    head: &RequestHead<'_>,
    text: &str,
) -> Option<crate::waf::Verdict> {
    let body = match wafi_common::json::from_str::<wafi_common::json::Value>(text) {
        Ok(wafi_common::json::Value::Object(_) | wafi_common::json::Value::Array(_)) => {
            text.to_string()
        }
        _ => wafi_common::json!({ "message": text }).to_string(),
    };
    let mut headers = head.headers.clone();
    headers.insert(header::CONTENT_LENGTH, body.len().into());
    let head = RequestHead {
        headers: &headers,
        ..*head
    };
    waf.check_message(&head, body.as_bytes(), &[])
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use bytes::Bytes;
    use wafi_http_types::HeaderMap;

    fn message_inspection() -> MessageInspection {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let waf = crate::waf::Waf::load(
            &crate::waf::WafConfig {
                crs: Some(root.join("third_party/coreruleset")),
                semantic: false,
                before_crs: Vec::new(),
                rules: vec![],
            },
            1 << 20,
            "",
        )
        .unwrap();
        MessageInspection {
            rules: crate::security::policy::WebSocketInspection {
                waf: true,
                max_message_bytes: 16 << 20,
                max_messages_per_minute: 0,
                allow_binary: true,
                binary: crate::security::policy::BinaryMessages::Waf,
                compression: true,
            },
            waf: Some(Arc::new(waf)),
            mode: Mode::Block,
        }
    }

    fn message_head(headers: &HeaderMap) -> RequestHead<'_> {
        RequestHead {
            method: "POST",
            uri: "/ws",
            version: "HTTP/1.1",
            headers,
            authority: None,
            peer: "203.0.113.7:0".parse().unwrap(),
            scope: None,
        }
    }

    /// Offload on the compute pool from `below` bytes.
    fn test_offload(below: usize) -> crate::compute::Offload {
        // A pool of its own for every call (two threads, kept for the
        // process): the process's pool is shared by every test running at
        // once, and while other keys hold work there, a job costing more than
        // the key floor (1 MiB; a long message) is throttled
        // (Busy(Throttled)), whatever its key.
        let edge = crate::config::Edge {
            compute_threads: 2,
            ..crate::config::Edge::default()
        };
        let compute: &'static crate::compute::Compute =
            Box::leak(Box::new(crate::compute::Compute::new(&edge)));
        crate::compute::Offload::new(&compute.waf, below, 1)
    }

    fn message_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "ws.example".parse().unwrap());
        h.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        h.insert(header::USER_AGENT, "Mozilla/5.0".parse().unwrap());
        h.insert(header::ACCEPT, "*/*".parse().unwrap());
        h
    }

    /// A long WebSocket message is judged on the WAF's threads, with the
    /// same verdict as inline.
    #[tokio::test(flavor = "current_thread")]
    async fn websocket_messages_judged_on_the_waf_threads_as_inline() {
        use wafi_http::ws::Message;
        let inspect = message_inspection();
        let headers = message_headers();
        let head = message_head(&headers);
        let pad = "p".repeat(32 << 10);
        for text in [
            format!(r#"{{"q":"hello","pad":"{pad}"}}"#),
            format!(r#"{{"q":"1' UNION SELECT password FROM users--","pad":"{pad}"}}"#),
            format!("plain <script>alert(1)</script> {pad}"),
        ] {
            let message = Message::Text(text);
            let inline = message_violation(
                &inspect,
                &head,
                &message,
                &crate::compute::Offload::inline(),
            )
            .await
            .unwrap();
            let offloaded = message_violation(&inspect, &head, &message, &test_offload(1))
                .await
                .unwrap();
            assert_eq!(
                inline
                    .as_ref()
                    .map(|(code, reason, _)| (*code, reason.clone())),
                offloaded
                    .as_ref()
                    .map(|(code, reason, _)| (*code, reason.clone()))
            );
        }
        // The attack is refused either way.
        let attack = Message::Text(format!(
            r#"{{"q":"1' UNION SELECT password FROM users--","pad":"{pad}"}}"#
        ));
        assert!(
            message_violation(&inspect, &head, &attack, &test_offload(1))
                .await
                .unwrap()
                .is_some()
        );
    }

    /// Bytes from xorshift64, as random binary payloads.
    pub(in crate::site_proxy::websocket) fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// `binary = "waf"` (the default) judges every binary message, invalid
    /// UTF-8 read as U+FFFD; `"limits"` judges only the binary messages that
    /// are valid UTF-8, so flipping the opcode does not get text past the
    /// rules. Random bytes that CRS refuses pass under "limits".
    #[tokio::test(flavor = "current_thread")]
    async fn binary_messages_are_judged_as_the_site_chooses() {
        use crate::security::policy::BinaryMessages;
        use wafi_http::ws::Message;
        let headers = message_headers();
        let head = message_head(&headers);
        let binary = |data: &[u8]| Message::Binary(Bytes::copy_from_slice(data));
        let attack = b"plain <script>alert(1)</script>".to_vec();
        let mut hidden = b"\xff\xfe".to_vec();
        hidden.extend_from_slice(&attack);
        // Random bytes: CRS refuses them as SQL injection (942100) and as a
        // NUL byte (920270).
        let random = [random_bytes(22, 64), random_bytes(2, 64)];
        assert!(
            random
                .iter()
                .chain([&hidden])
                .all(|data| std::str::from_utf8(data).is_err())
        );
        for (binary_mode, refused) in [
            (BinaryMessages::Waf, [true, true, true, true, false]),
            (BinaryMessages::Limits, [false, false, true, false, false]),
        ] {
            let mut inspect = message_inspection();
            inspect.rules.binary = binary_mode;
            let messages = [
                binary(&random[0]),
                binary(&random[1]),
                // Text sent as binary.
                binary(&attack),
                // Not UTF-8: judged only under "waf".
                binary(&hidden),
                binary(b"hello"),
            ];
            for (message, refused) in messages.iter().zip(refused) {
                for offload in [crate::compute::Offload::inline(), test_offload(1)] {
                    let verdict = message_violation(&inspect, &head, message, &offload)
                        .await
                        .unwrap();
                    assert_eq!(
                        verdict.is_some(),
                        refused,
                        "{binary_mode:?} {message:?}: {verdict:?}"
                    );
                    if let Some((code, _, waf)) = verdict {
                        assert_eq!(code, 1008);
                        assert!(waf.is_some());
                    }
                }
            }
            // Refusing binary messages still comes first.
            inspect.rules.allow_binary = false;
            let refused = message_violation(
                &inspect,
                &head,
                &binary(b"hello"),
                &crate::compute::Offload::inline(),
            )
            .await
            .unwrap();
            assert_eq!(refused.map(|(code, _, _)| code), Some(1003));
        }
    }

    /// Under `binary = "limits"`, a binary message that is valid UTF-8 is
    /// judged for attack text, not for the control bytes binary protocols
    /// carry: the first 16 bytes of a bitmap (Autobahn case 12.2.1: ASCII
    /// with NULs, refused by 920270 as an invalid character) pass, attack
    /// text with NULs around it is still refused. `"waf"` and text messages
    /// keep the NUL check, as a JSON request body does (920270 on ARGS).
    #[tokio::test(flavor = "current_thread")]
    async fn limits_reads_control_bytes_of_binary_messages_as_spaces() {
        use crate::security::policy::BinaryMessages;
        use wafi_http::ws::Message;
        let headers = message_headers();
        let head = message_head(&headers);
        let binary = |data: &[u8]| Message::Binary(Bytes::copy_from_slice(data));
        let bitmap = b"BM6\x04\x04\0\0\0\0\x006\x04\0\0(\0";
        let attack = b"\0\x01plain <script>alert(1)</script>\0\x7f";
        // A small protobuf (field 1 = 5, field 2 = "testing", field 3 empty):
        // ASCII, so valid UTF-8.
        let protobuf = b"\x08\x05\x12\x07testing\x1a\x00";
        assert!(
            [&bitmap[..], &attack[..], &protobuf[..]]
                .iter()
                .all(|data| std::str::from_utf8(data).is_ok())
        );
        let judge = |binary_mode, message: Message| {
            let mut inspect = message_inspection();
            inspect.rules.binary = binary_mode;
            let head = &head;
            async move {
                message_violation(&inspect, head, &message, &crate::compute::Offload::inline())
                    .await
                    .unwrap()
                    .map(|(_, reason, _)| reason)
            }
        };
        assert_eq!(judge(BinaryMessages::Limits, binary(bitmap)).await, None);
        assert_eq!(judge(BinaryMessages::Limits, binary(protobuf)).await, None);
        let refused = judge(BinaryMessages::Limits, binary(attack)).await;
        assert!(
            refused.as_ref().is_some_and(|r| !r.contains("920270")),
            "{refused:?}"
        );
        let nul = judge(BinaryMessages::Waf, binary(bitmap)).await;
        assert!(
            nul.as_ref().is_some_and(|r| r.contains("920270")),
            "{nul:?}"
        );
        let text = Message::Text(String::from_utf8(bitmap.to_vec()).unwrap());
        let nul = judge(BinaryMessages::Limits, text).await;
        assert!(
            nul.as_ref().is_some_and(|r| r.contains("920270")),
            "{nul:?}"
        );
        assert_eq!(controls_as_spaces("a\tb\nc"), "a\tb\nc");
        assert!(matches!(
            controls_as_spaces("plain é"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(controls_as_spaces("\0é\x1f\x7f\r"), " é  \r");
    }

    /// While a long message is judged, the core goes on serving its other
    /// connections: a task ticking on the same single-threaded runtime keeps
    /// running. Inline, it waited for the whole inspection.
    #[tokio::test(flavor = "current_thread")]
    async fn a_long_websocket_message_does_not_hold_up_the_core() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wafi_http::ws::Message;
        let inspect = message_inspection();
        let headers = message_headers();
        let head = message_head(&headers);
        let words = "alpha order delivery customer note please call before the weekend ";
        let message = Message::Text(format!(r#"{{"q":"{}"}}"#, words.repeat(60_000)));
        let ticks = Arc::new(AtomicUsize::new(0));
        // A tick each time the runtime gets to it, not each millisecond: how
        // long the inspection takes depends on the machine (under 5 ms on a
        // fast one), whether the core is free while it runs does not.
        let ticker = {
            let ticks = Arc::clone(&ticks);
            tokio::spawn(async move {
                loop {
                    tokio::task::yield_now().await;
                    ticks.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        tokio::task::yield_now().await;
        // Inline (0: no offload) the ticker cannot run until it is over.
        let started = std::time::Instant::now();
        let before = ticks.load(Ordering::Relaxed);
        message_violation(
            &inspect,
            &head,
            &message,
            &crate::compute::Offload::inline(),
        )
        .await
        .unwrap();
        let inline_time = started.elapsed();
        let inline_ticks = ticks.load(Ordering::Relaxed) - before;
        assert_eq!(inline_ticks, 0, "inline took {inline_time:?}");
        // On the WAF's threads it runs meanwhile.
        let started = std::time::Instant::now();
        let before = ticks.load(Ordering::Relaxed);
        message_violation(&inspect, &head, &message, &test_offload(16 << 10))
            .await
            .unwrap();
        let elapsed = started.elapsed();
        let during = ticks.load(Ordering::Relaxed) - before;
        ticker.abort();
        assert!(
            during >= 2,
            "the core was held: {during} ticks in {elapsed:?}"
        );
    }
}
