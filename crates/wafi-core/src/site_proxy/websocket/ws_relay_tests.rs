use super::deflate::{Deflate, InflateError, inflate_message};
use super::*;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wafi_http::ws::{Limits, Message, Role, WebSocket};
use wafi_http_types::HeaderMap;

fn inspection(compression: bool) -> MessageInspection {
    MessageInspection {
        rules: crate::security::policy::WebSocketInspection {
            waf: false,
            max_message_bytes: 16 << 20,
            max_messages_per_minute: 0,
            allow_binary: true,
            binary: crate::security::policy::BinaryMessages::Waf,
            compression,
        },
        waf: None,
        mode: Mode::Block,
    }
}

/// A relay over in-memory pipes with small buffers: the client's end,
/// the upstream's end, and the relay's outcome.
fn relay(
    deflate: Option<Deflate>,
) -> (
    tokio::io::DuplexStream,
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<&'static str>,
) {
    // Inspection and inflation inline: these tests are about the relay's
    // bounds and framing. The compute pool is the process's, shared by
    // every test, and refuses a large job while other tests hold it past
    // its bounds (1013), which is right under load but not what these
    // check. Offloading is tested in `tests`
    // (websocket_messages_judged_on_the_waf_threads_as_inline).
    let mut config = crate::config::Config::default();
    config.edge.waf_offload_bytes = 0;
    relay_with(config, inspection(deflate.is_some()), deflate)
}

/// As `relay`, with the gateway's configuration and the inspection as
/// given.
fn relay_with(
    config: crate::config::Config,
    inspect: MessageInspection,
    deflate: Option<Deflate>,
) -> (
    tokio::io::DuplexStream,
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<&'static str>,
) {
    let app = App::new(config, "admin".into()).unwrap();
    let (client_end, relay_client) = tokio::io::duplex(64 * 1024);
    let (relay_upstream, upstream_end) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(async move {
        let ctx = RequestContext::default();
        let uri: wafi_http_types::Uri = "/ws".parse().unwrap();
        // A browser's upgrade: the WAF judges messages with its headers.
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "ws.example".parse().unwrap());
        headers.insert(header::USER_AGENT, "Mozilla/5.0".parse().unwrap());
        headers.insert(header::ACCEPT, "*/*".parse().unwrap());
        relay_messages(
            &app,
            &ctx,
            (&uri, &headers, None),
            inspect,
            deflate,
            relay_client,
            relay_upstream,
        )
        .await
    });
    (client_end, upstream_end, task)
}

/// A masked client frame, with RSV1 when `rsv1`.
fn client_frame(opcode: u8, rsv1: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | if rsv1 { 0x40 } else { 0 } | opcode];
    match payload.len() {
        n @ 0..=125 => out.push(0x80 | n as u8),
        n @ 126..=0xFFFF => {
            out.push(0x80 | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(0x80 | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    let mask = [1u8, 2, 3, 4];
    out.extend_from_slice(&mask);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    out
}

/// permessage-deflate as a client sends it: raw DEFLATE, sync-flushed,
/// without the trailing 00 00 FF FF.
fn deflate_message(z: &mut flate2::Compress, data: &[u8]) -> Vec<u8> {
    let start = z.total_in();
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    loop {
        out.reserve(64 * 1024);
        let done = (z.total_in() - start) as usize;
        z.compress_vec(&data[done..], &mut out, flate2::FlushCompress::Sync)
            .unwrap();
        // Done when all input is in and the flush did not fill the room.
        if (z.total_in() - start) as usize == data.len() && out.len() < out.capacity() {
            break;
        }
    }
    assert!(out.ends_with(&[0, 0, 0xFF, 0xFF]));
    out.truncate(out.len() - 4);
    out
}

/// 4 MiB messages in both directions at once, the upstream writing while
/// the client writes. Relayed one direction at a time, both sides blocked
/// once the buffers were full (issue #129).
#[tokio::test]
async fn large_messages_flow_both_ways_at_once() {
    let (client_end, upstream_end, task) = relay(None);
    let lim = Limits {
        max_message: 16 << 20,
        max_frame: 16 << 20,
    };
    let size = 4 << 20;
    let upstream = tokio::spawn(async move {
        let (mut rx, mut tx) = WebSocket::new(upstream_end, Role::Server, lim).split();
        let send = tokio::spawn(async move {
            tx.send(Message::Binary(Bytes::from(vec![9u8; size])))
                .await
                .unwrap();
            tx
        });
        let got = rx.recv().await.unwrap().unwrap();
        let mut tx = send.await.unwrap();
        tx.send(got).await.unwrap();
        rx.recv().await
    });
    let (mut rx, mut tx) = WebSocket::new(client_end, Role::Client, lim).split();
    let send = tokio::spawn(async move {
        tx.send(Message::Text("x".repeat(size))).await.unwrap();
        tx
    });
    let first = tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("the upstream's message came through")
        .unwrap()
        .unwrap();
    assert!(matches!(first, Message::Binary(ref d) if d.len() == size));
    let echo = tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("the echo came back")
        .unwrap()
        .unwrap();
    assert!(matches!(echo, Message::Text(ref t) if t.len() == size));
    let mut tx = send.await.unwrap();
    tx.close(None).await.unwrap();
    drop(upstream);
    let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
}

/// A client that breaks the protocol gets what the upstream was sending
/// back first, then 1002 (Autobahn's strict behaviour).
#[tokio::test]
async fn a_protocol_error_closes_after_the_echo() {
    let (mut client_end, upstream_end, task) = relay(None);
    tokio::spawn(async move {
        let mut ws = WebSocket::new(upstream_end, Role::Server, Limits::default());
        while let Some(Ok(m)) = ws.recv().await {
            if matches!(m, Message::Close(_)) {
                let _ = ws.close(None).await;
                break;
            }
            // A slow echo: the bad frame is already in.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = ws.send(m).await;
        }
    });
    let mut bytes = client_frame(1, false, b"hello");
    bytes.extend(client_frame(3, false, b"bad opcode"));
    client_end.write_all(&bytes).await.unwrap();
    let mut ws = WebSocket::new(client_end, Role::Client, Limits::default());
    assert_eq!(
        ws.recv().await.unwrap().unwrap(),
        Message::Text("hello".into())
    );
    assert_eq!(
        ws.recv().await.unwrap().unwrap(),
        Message::Close(Some((1002, "protocol error".into())))
    );
    assert_eq!(task.await.unwrap(), "closed:protocol_error");
}

/// permessage-deflate: compressed messages reach the upstream inflated,
/// with the window kept from one message to the next; a bomb past the
/// limit is refused with 1009.
/// Autobahn 12.1.2: a thousand small compressed messages in a row, on
/// one deflate context, each echoed by the upstream, with the gateway's
/// default offload (the inflation of each goes to the compute pool).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_compressed_messages_are_all_echoed() {
    // As the evaluation's wafi-wsi: the WAF (CRS) judges every message.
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
    let mut inspect = inspection(true);
    inspect.rules.waf = true;
    inspect.waf = Some(Arc::new(waf));
    let (client_end, upstream_end, task) = relay_with(
        crate::config::Config::default(),
        inspect,
        Some(Deflate {
            client_no_context_takeover: false,
        }),
    );
    tokio::spawn(async move {
        let (mut rx, mut tx) =
            WebSocket::new(upstream_end, Role::Server, Limits::default()).split();
        while let Some(Ok(m)) = rx.recv().await {
            if tx.send(m).await.is_err() {
                break;
            }
        }
    });
    let count = 1000;
    let mut z = flate2::Compress::new(flate2::Compression::default(), false);
    let mut bytes = Vec::new();
    for i in 0..count {
        // Letters, sent as binary: judged as text under either
        // `binary` (random bytes would be refused under "waf").
        let payload: Vec<u8> = (0..64u32)
            .map(|j| b'a' + ((i * 7 + j * 13) % 26) as u8)
            .collect();
        bytes.extend(client_frame(2, true, &deflate_message(&mut z, &payload)));
    }
    let (mut read, mut write) = tokio::io::split(client_end);
    let writer = tokio::spawn(async move {
        write.write_all(&bytes).await.unwrap();
        write
    });
    // Count the data frames that come back (server frames: unmasked).
    let mut got = 0;
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while got < count {
        let mut chunk = [0u8; 16 * 1024];
        let n = tokio::time::timeout_at(deadline, read.read(&mut chunk))
            .await
            .unwrap_or_else(|_| panic!("only {got} of {count} echoes came back"))
            .unwrap();
        assert!(n > 0, "relay closed after {got} echoes");
        buf.extend_from_slice(&chunk[..n]);
        loop {
            if buf.len() < 2 {
                break;
            }
            let (len, head) = match buf[1] & 0x7f {
                126 if buf.len() >= 4 => (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4),
                127 if buf.len() >= 10 => (
                    u64::from_be_bytes(buf[2..10].try_into().unwrap()) as usize,
                    10,
                ),
                126 | 127 => break,
                n => (n as usize, 2),
            };
            if buf.len() < head + len {
                break;
            }
            let opcode = buf[0] & 0x0f;
            assert_ne!(
                opcode,
                8,
                "closed after {got} echoes: {:?}",
                &buf[head..head + len]
            );
            if buf[0] & 0x80 != 0 && opcode != 9 && opcode != 10 {
                got += 1;
            }
            buf.drain(..head + len);
        }
    }
    drop((read, writer.await.unwrap()));
    let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
}

#[tokio::test]
async fn compressed_messages_are_inflated_and_bounded() {
    let (mut client_end, upstream_end, task) = relay(Some(Deflate {
        client_no_context_takeover: false,
    }));
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut ws = WebSocket::new(upstream_end, Role::Server, Limits::default());
        while let Some(Ok(m)) = ws.recv().await {
            let _ = seen_tx.send(m);
        }
    });
    let mut z = flate2::Compress::new(flate2::Compression::default(), false);
    let one = "the quick brown fox jumps over the lazy dog ".repeat(20);
    let mut bytes = client_frame(1, true, &deflate_message(&mut z, one.as_bytes()));
    // The second leans on the first's window (context takeover).
    bytes.extend(client_frame(
        2,
        true,
        &deflate_message(&mut z, one.as_bytes()),
    ));
    client_end.write_all(&bytes).await.unwrap();
    assert_eq!(seen.recv().await.unwrap(), Message::Text(one.clone()));
    assert_eq!(
        seen.recv().await.unwrap(),
        Message::Binary(Bytes::from(one.clone().into_bytes()))
    );
    // 32 MiB of zeros (some 32 KiB compressed, on the same window):
    // past both the 16 MiB limit and the decompression ratio.
    let bomb_frame = client_frame(2, true, &deflate_message(&mut z, &vec![0u8; 32 << 20]));
    client_end.write_all(&bomb_frame).await.unwrap();
    let mut ws = WebSocket::new(client_end, Role::Client, Limits::default());
    assert_eq!(
        ws.recv().await.unwrap().unwrap(),
        Message::Close(Some((1009, "message too big".into())))
    );
    assert_eq!(task.await.unwrap(), "closed:message_too_big");
}

/// The CRS in block mode, loaded once for these tests.
fn crs() -> Arc<crate::waf::Waf> {
    static CRS: std::sync::OnceLock<Arc<crate::waf::Waf>> = std::sync::OnceLock::new();
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    Arc::clone(CRS.get_or_init(|| {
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
        Arc::new(waf)
    }))
}

/// The CRS judging messages, binary ones as `binary` says.
fn crs_inspection(binary: crate::security::policy::BinaryMessages) -> MessageInspection {
    let mut inspect = inspection(true);
    inspect.rules.waf = true;
    inspect.rules.binary = binary;
    inspect.waf = Some(crs());
    inspect
}

/// One message as two frames, the second a continuation.
fn fragmented(opcode: u8, payload: &[u8], at: usize) -> Vec<u8> {
    let mut out = client_frame(opcode, false, &payload[..at]);
    out[0] &= 0x7f;
    out.extend(client_frame(0, false, &payload[at..]));
    out
}

/// Client frames sent through a relay inspecting as `inspect`, then a
/// close: what the upstream received, and the relay's outcome.
async fn send_through(
    inspect: MessageInspection,
    deflate: Option<Deflate>,
    bytes: &[u8],
) -> (Vec<Message>, &'static str) {
    let mut config = crate::config::Config::default();
    config.edge.waf_offload_bytes = 0;
    let (mut client_end, upstream_end, task) = relay_with(config, inspect, deflate);
    let upstream = tokio::spawn(async move {
        let mut ws = WebSocket::new(upstream_end, Role::Server, Limits::default());
        let mut seen = Vec::new();
        while let Some(Ok(m)) = ws.recv().await {
            if matches!(m, Message::Close(_)) {
                let _ = ws.close(None).await;
                break;
            }
            seen.push(m);
        }
        seen
    });
    // A refused connection may stop reading before the end.
    let _ = client_end.write_all(bytes).await;
    let _ = client_end
        .write_all(&client_frame(8, false, &1000u16.to_be_bytes()))
        .await;
    let outcome = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the relay ended")
        .unwrap();
    (upstream.await.unwrap(), outcome)
}

/// Random bytes that CRS refuses (rule 942100); not UTF-8.
fn random_binary() -> Vec<u8> {
    super::inspect::tests::random_bytes(22, 64)
}

/// `binary = "waf"`, the default: random binary is judged, and CRS
/// refuses it.
#[tokio::test]
async fn binary_messages_are_judged_by_default() {
    use crate::security::policy::{BinaryMessages, WebSocketInspection};
    let defaults: WebSocketInspection = toml::from_str("").unwrap();
    assert_eq!(defaults.binary, BinaryMessages::Waf);
    let random = random_binary();
    let (seen, outcome) = send_through(
        crs_inspection(BinaryMessages::Waf),
        None,
        &client_frame(2, false, &random),
    )
    .await;
    assert_eq!((seen, outcome), (vec![], "closed:policy_violation"));
}

/// Finding E9 (docs/security/findings.md): binary messages skipped the
/// WAF, so attack text sent with the binary opcode reached the upstream.
/// Under the default it is refused, in one frame or fragmented.
#[tokio::test]
async fn attack_text_sent_as_binary_is_refused_by_default() {
    let attack = b"1' UNION SELECT password FROM users--";
    for bytes in [client_frame(2, false, attack), fragmented(2, attack, 12)] {
        // The policy's defaults (`websocket = {}`).
        let mut inspect = crs_inspection(Default::default());
        inspect.rules = toml::from_str("").unwrap();
        let (seen, outcome) = send_through(inspect, None, &bytes).await;
        assert_eq!((seen, outcome), (vec![], "closed:policy_violation"));
    }
}

/// `binary = "limits"`: random binary is not run through the WAF rules,
/// whole, fragmented or compressed; a binary message that is valid UTF-8
/// is judged as text (the type comes from the first frame, the verdict
/// from the whole inflated message); every limit stays.
#[tokio::test]
async fn binary_limits_judge_utf8_and_keep_every_limit() {
    use crate::security::policy::BinaryMessages::Limits;
    let random = random_binary();
    let attack = b"plain <script>alert(1)</script>";
    let binary = |data: &[u8]| Message::Binary(Bytes::copy_from_slice(data));
    let deflate = Some(Deflate {
        client_no_context_takeover: false,
    });

    // Whole, fragmented and harmless UTF-8 binary messages pass.
    let mut bytes = client_frame(2, false, &random);
    bytes.extend(fragmented(2, &random, 20));
    bytes.extend(client_frame(2, false, b"hello"));
    let (seen, outcome) = send_through(crs_inspection(Limits), None, &bytes).await;
    assert_eq!(
        (seen, outcome),
        (
            vec![binary(&random), binary(&random), binary(b"hello")],
            "completed"
        )
    );

    // Text sent as binary is judged, in one frame or across two.
    for bytes in [client_frame(2, false, attack), fragmented(2, attack, 10)] {
        let (seen, outcome) = send_through(crs_inspection(Limits), None, &bytes).await;
        assert_eq!((seen, outcome), (vec![], "closed:policy_violation"));
    }

    // Compressed: random binary passes inflated, compressed text sent as
    // binary is judged.
    let mut z = flate2::Compress::new(flate2::Compression::default(), false);
    let mut bytes = client_frame(2, true, &deflate_message(&mut z, &random));
    bytes.extend(client_frame(2, true, &deflate_message(&mut z, attack)));
    let (seen, outcome) = send_through(crs_inspection(Limits), deflate, &bytes).await;
    assert_eq!(
        (seen, outcome),
        (vec![binary(&random)], "closed:policy_violation")
    );

    // A compressed bomb is refused while inflating.
    let mut z = flate2::Compress::new(flate2::Compression::default(), false);
    let bomb = client_frame(2, true, &deflate_message(&mut z, &vec![0u8; 32 << 20]));
    let (seen, outcome) = send_through(crs_inspection(Limits), deflate, &bomb).await;
    assert_eq!((seen, outcome), (vec![], "closed:message_too_big"));

    // The size limit.
    let mut inspect = crs_inspection(Limits);
    inspect.rules.max_message_bytes = 32;
    let (seen, outcome) = send_through(inspect, None, &client_frame(2, false, &random)).await;
    assert_eq!((seen, outcome), (vec![], "closed:message_too_big"));

    // The rate limit.
    let mut inspect = crs_inspection(Limits);
    inspect.rules.max_messages_per_minute = 2;
    let one = client_frame(2, false, &random);
    let (seen, outcome) = send_through(inspect, None, &one.repeat(3)).await;
    assert_eq!(
        (seen, outcome),
        (
            vec![binary(&random), binary(&random)],
            "closed:message_rate"
        )
    );
}

#[test]
fn deflate_offers_are_negotiated_as_rfc_7692_asks() {
    let answer = |offer: &str| {
        let mut h = HeaderMap::new();
        h.insert(header::SEC_WEBSOCKET_EXTENSIONS, offer.parse().unwrap());
        negotiate_deflate(&h).map(|(v, d)| (v.to_str().unwrap().to_string(), d))
    };
    let plain = Deflate {
        client_no_context_takeover: false,
    };
    assert_eq!(
        answer("permessage-deflate; client_max_window_bits"),
        Some(("permessage-deflate".into(), plain))
    );
    assert_eq!(
        answer("permessage-deflate; server_no_context_takeover; server_max_window_bits=10; client_no_context_takeover"),
        Some((
            "permessage-deflate; server_no_context_takeover; server_max_window_bits=10; client_no_context_takeover".into(),
            Deflate { client_no_context_takeover: true }
        ))
    );
    // Bad offers are passed over for the next one.
    assert_eq!(
        answer(
            "permessage-deflate; server_max_window_bits=7, permessage-deflate; x=1, permessage-deflate"
        ),
        Some(("permessage-deflate".into(), plain))
    );
    assert_eq!(
        answer("permessage-deflate; server_no_context_takeover; server_no_context_takeover"),
        None
    );
    assert_eq!(
        answer("permessage-deflate; client_max_window_bits=16"),
        None
    );
    assert_eq!(answer("x-webkit-deflate-frame"), None);
}

#[test]
fn inflating_is_bounded() {
    let mut c = flate2::Compress::new(flate2::Compression::default(), false);
    let data = deflate_message(&mut c, &vec![b'a'; 100_000]);
    let mut z = flate2::Decompress::new(false);
    assert_eq!(
        inflate_message(&mut z, &data, 100_000, None)
            .ok()
            .unwrap()
            .0
            .len(),
        100_000
    );
    let mut z = flate2::Decompress::new(false);
    assert_eq!(
        inflate_message(&mut z, &data, 99_999, None).err(),
        Some(InflateError::TooLarge)
    );
    let mut z = flate2::Decompress::new(false);
    assert_eq!(
        inflate_message(&mut z, b"\xff\xff\xff", 1000, None).err(),
        Some(InflateError::Corrupt)
    );
    // Enforces the global body memory budget incrementally while inflating.
    let tight = crate::bulkhead::MemoryBudget::new(32 * 1024, None);
    let mut z = flate2::Decompress::new(false);
    assert_eq!(
        inflate_message(&mut z, &data, 100_000, Some(&tight)).err(),
        Some(InflateError::BudgetExceeded)
    );
    // Budget is released cleanly on error so subsequent allocations succeed.
    assert!(tight.try_reserve(32 * 1024).is_some());
}

#[test]
fn decode_offload_cost_scales_by_expanded_bound_and_layers() {
    let single = decode_offload_cost(64, 16 << 20, 64, 1);
    let stacked = decode_offload_cost(64, 16 << 20, 64, 4);
    assert_eq!(single, 64 * 1024);
    assert_eq!(stacked, 4 * 64 * 1024);
    // Uncapped ratio charges the full site body limit.
    assert_eq!(decode_offload_cost(64, 4 << 20, 0, 1), 4 << 20);
}

#[tokio::test]
async fn relay_refusal_does_not_deadlock_on_stalled_client_socket() {
    let app = App::new(crate::config::Config::default(), "admin".into()).unwrap();
    let ctx = RequestContext {
        ip: "198.51.100.9".parse().unwrap(),
        site: Some("default".into()),
        ..Default::default()
    };
    let uri: wafi_http_types::Uri = "/ws".parse().unwrap();
    let headers = HeaderMap::new();
    let inspect = MessageInspection {
        rules: crate::security::policy::WebSocketInspection {
            waf: false,
            max_message_bytes: 256,
            max_messages_per_minute: 100,
            allow_binary: true,
            binary: crate::security::policy::BinaryMessages::Waf,
            compression: false,
        },
        mode: Mode::Block,
        waf: None,
    };
    // Tiny client duplex buffer (128 B): upstream floods a 4 KiB frame so
    // `down` holds `client_tx.lock()` waiting for the non-reading client,
    // while the client triggers `WsError::Capacity` (`refuse!`).
    let (client_end, relay_client) = tokio::io::duplex(128);
    let (relay_upstream, upstream_end) = tokio::io::duplex(64 * 1024);
    let mut client_ws = WebSocket::new(client_end, Role::Client, Limits::default());
    let mut upstream_ws = WebSocket::new(upstream_end, Role::Server, Limits::default());

    let upstream_task = tokio::spawn(async move {
        // Flood client with a message larger than the 128 B client buffer,
        // then expect the relay to close upstream cleanly.
        let _ = upstream_ws.send(Message::Text("x".repeat(4096))).await;
        upstream_ws.recv().await
    });

    let relay = tokio::spawn(async move {
        relay_messages(
            &app,
            &ctx,
            (&uri, &headers, None),
            inspect,
            None,
            relay_client,
            relay_upstream,
        )
        .await
    });

    // Give `down` a moment to lock `client_tx` and stall on the full buffer,
    // then send an oversized message from the client without reading.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = client_ws.send(Message::Text("a".repeat(512))).await;

    let outcome = tokio::time::timeout(Duration::from_secs(2), relay)
        .await
        .expect("relay must not deadlock on a stalled client socket")
        .unwrap();
    assert_eq!(outcome, "closed:message_too_big");
    // Upstream received our close frame promptly.
    let got = tokio::time::timeout(Duration::from_secs(2), upstream_task)
        .await
        .expect("upstream must receive close promptly")
        .unwrap();
    assert!(matches!(got, Some(Ok(Message::Close(_))) | None));
}

/// With ModSecurity's audit log on, a message the rules match writes a
/// record, and no other message does.
#[tokio::test]
async fn only_matched_messages_are_written_to_the_audit_log() {
    let dir = wafi_common::scratch::Scratch::dir("ws-audit");
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("audit.log");
    let rules = dir.join("audit.conf");
    std::fs::write(
        &rules,
        format!(
            "SecAuditEngine On\nSecAuditLogParts ABZ\nSecAuditLog {}\n\
             SecRule ARGS \"@contains marker\" \"id:1000001,phase:2,pass,log,msg:'marker'\"\n",
            log.display()
        ),
    )
    .unwrap();
    let mut inspect = inspection(false);
    inspect.rules.waf = true;
    let config = crate::waf::WafConfig {
        crs: None,
        semantic: true,
        before_crs: Vec::new(),
        rules: vec![rules],
    };
    inspect.waf = Some(Arc::new(
        crate::waf::Waf::load(&config, 1 << 20, "").unwrap(),
    ));
    let messages = ["a", "marker one", "b", "c", "marker two", "d"];
    let bytes: Vec<u8> = messages
        .iter()
        .flat_map(|m| client_frame(1, false, m.as_bytes()))
        .collect();
    let (seen, _) = send_through(inspect, None, &bytes).await;
    assert_eq!(seen.len(), messages.len());
    let written = std::fs::read_to_string(log).unwrap();
    assert_eq!(written.matches("-A--").count(), 2, "{written}");
}
