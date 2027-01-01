//! gRPC request framing as an attacker writes it, through a proxy site with
//! gRPC protection (`[sites.<name>.api.grpc]`): invalid compressed flags,
//! declared lengths beyond the limit or the data, ambiguous
//! `grpc-encoding` headers, attacks inside compressed messages or in a
//! later message of a stream. In block mode each is refused in gRPC's form
//! and the bytes never reach the upstream; in detect mode they pass.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::net::TcpListener;
use wafi_auth::keys::KeyStore;
use wafi_core::config::Config;
use wafi_core::public_router;
use wafi_gateway::{Settings, build};

const SQLI: &[u8] = b"' UNION SELECT password FROM users--";

/// A protobuf message with field 1 (length-delimited) = `text`.
fn message(text: &[u8]) -> Vec<u8> {
    let mut m = vec![(1u8 << 3) | 2, text.len() as u8];
    m.extend_from_slice(text);
    m
}

fn frame(flag: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![flag];
    f.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    f.extend_from_slice(payload);
    f
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// An h2c gRPC upstream that records every request body it gets and
/// answers OK.
async fn upstream(bodies: Arc<Mutex<Vec<Vec<u8>>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let bodies = bodies.clone();
            tokio::spawn(async move {
                let Ok(mut connection) = h2::server::handshake(socket).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let bodies = bodies.clone();
                    tokio::spawn(async move {
                        let mut body = request.into_body();
                        let mut got = Vec::new();
                        while let Some(Ok(data)) = body.data().await {
                            let _ = body.flow_control().release_capacity(data.len());
                            got.extend_from_slice(&data);
                        }
                        bodies.lock().unwrap().push(got);
                        let response = http1::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .header("grpc-status", "0")
                            .body(())
                            .unwrap();
                        let _ = respond.send_response(response, true);
                    });
                }
            });
        }
    });
    addr
}

async fn gateway(mode: &str, up: SocketAddr) -> (SocketAddr, wafi_common::scratch::Scratch) {
    gateway_with(mode, up, "").await
}

/// [`gateway`] with more `[sites.grpc.api.grpc]` settings (`limits`).
async fn gateway_with(
    mode: &str,
    up: SocketAddr,
    limits: &str,
) -> (SocketAddr, wafi_common::scratch::Scratch) {
    wafi_gateway::install();
    let dir = wafi_common::scratch::Scratch::dir("wafi-grpc-framing");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        format!(
            "[sites.grpc.api.grpc]\nmode = \"{mode}\"\n{limits}\n[defaults]\nwaf = {{ mode = \"{mode}\" }}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("rules.conf"),
        "SecRule GRPC_FIELDS \"@contains wafi-test-marker\" \"id:1000001,phase:2,deny,status:403\"\n",
    )
    .unwrap();
    let text = format!(
        r#"
admin_token_file = "/unused"
keys_file = "/unused"
max_body_bytes = 65536

[waf]
semantic = true
rules = ["{dir}/rules.conf"]

[security]
policy_file = "{dir}/policy.toml"
audit_log = "{dir}/audit.jsonl"

[[sites]]
name = "grpc"
hosts = ["grpc.test"]
kind = "proxy"
upstreams = ["http://{up}"]
grpc = true
"#,
        dir = dir.display(),
    );
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    let gw = build(Settings::from_config(config, KeyStore::from_entries(vec![])).unwrap()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(gw);
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    (addr, dir)
}

/// A call with a raw request body sent in `chunks`; the gRPC status the
/// gateway (or upstream) answered.
async fn call(addr: SocketAddr, chunks: &[Vec<u8>], headers: &[(&str, &[u8])]) -> Option<String> {
    call_paced(addr, chunks, headers, Duration::ZERO).await
}

/// [`call`] with a pause after each chunk, so that each is read on its own.
async fn call_paced(
    addr: SocketAddr,
    chunks: &[Vec<u8>],
    headers: &[(&str, &[u8])],
    pause: Duration,
) -> Option<String> {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let mut request = http1::Request::post("http://grpc.test/test.Echo/Unary")
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    for (k, v) in headers {
        request = request.header(*k, http1::HeaderValue::from_bytes(v).unwrap());
    }
    let (response, mut send) = client
        .send_request(request.body(()).unwrap(), false)
        .unwrap();
    for c in chunks {
        let _ = send.send_data(Bytes::copy_from_slice(c), false);
        tokio::time::sleep(pause).await;
    }
    let _ = send.send_data(Bytes::new(), true);
    let response = response.await.ok()?;
    let status = response
        .headers()
        .get("grpc-status")
        .map(|v| v.to_str().unwrap().to_string());
    let mut body = response.into_body();
    while let Some(Ok(data)) = body.data().await {
        let _ = body.flow_control().release_capacity(data.len());
    }
    let trailer = body.trailers().await.ok().flatten().and_then(|t| {
        t.get("grpc-status")
            .map(|v| v.to_str().unwrap().to_string())
    });
    trailer.or(status)
}

/// A hostile call: what it is, its body chunks, extra headers, and the
/// gRPC statuses block mode may answer.
type Case = (
    &'static str,
    Vec<Vec<u8>>,
    Vec<(&'static str, &'static [u8])>,
    &'static [&'static str],
);

/// Hostile bodies and headers, with the gRPC status block mode answers.
fn hostile() -> Vec<Case> {
    let clean = message(b"hello");
    vec![
        ("compressed flag 2", vec![frame(2, &clean)], vec![], &["3"]),
        (
            "compressed flag 255",
            vec![frame(255, &clean)],
            vec![],
            &["3"],
        ),
        (
            "a declared length of 4 GiB",
            vec![{
                let mut f = vec![0u8];
                f.extend_from_slice(&u32::MAX.to_be_bytes());
                f.extend_from_slice(&clean);
                f
            }],
            vec![],
            &["8", "3"],
        ),
        (
            "a frame cut short at the end",
            vec![{
                let mut f = frame(0, &clean);
                f[4] += 20;
                f
            }],
            vec![],
            &["3"],
        ),
        (
            "a lone frame header byte",
            vec![frame(0, &clean), vec![0u8, 0]],
            vec![],
            &["3"],
        ),
        (
            "two grpc-encoding headers",
            vec![frame(0, &clean)],
            vec![("grpc-encoding", b"identity"), ("grpc-encoding", b"gzip")],
            &["3"],
        ),
        (
            "a non-ASCII grpc-encoding",
            vec![frame(0, &clean)],
            vec![("grpc-encoding", b"gz\xffip")],
            &["3"],
        ),
        (
            "an attack in a gzip-compressed message",
            vec![frame(1, &gzip(&message(SQLI)))],
            vec![("grpc-encoding", b"gzip")],
            &["7"],
        ),
        (
            "a compressed message without grpc-encoding",
            vec![frame(1, &gzip(&message(SQLI)))],
            vec![],
            &["3", "7", "12"],
        ),
        (
            "an attack in the second message of a stream",
            vec![frame(0, &clean), frame(0, &message(SQLI))],
            vec![],
            &["7"],
        ),
        (
            "an attack split across body chunks",
            {
                let f = frame(0, &message(SQLI));
                vec![f[..3].to_vec(), f[3..12].to_vec(), f[12..].to_vec()]
            },
            vec![],
            &["7"],
        ),
    ]
}

#[tokio::test]
async fn block_mode_refuses_hostile_framing_before_the_upstream() {
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(bodies.clone()).await;
    let (gw, _dir) = gateway("block", up).await;
    // A clean call goes through.
    assert_eq!(
        call(gw, &[frame(0, &message(b"hello"))], &[])
            .await
            .as_deref(),
        Some("0")
    );
    assert_eq!(bodies.lock().unwrap().len(), 1);
    let mut wrong = Vec::new();
    for (what, chunks, headers, expected) in hostile() {
        let before = bodies.lock().unwrap().len();
        let status = call(gw, &chunks, &headers).await;
        if !status.as_deref().is_some_and(|s| expected.contains(&s)) {
            wrong.push(format!(
                "{what}: grpc-status {status:?}, expected one of {expected:?}"
            ));
        }
        // A stream's whole frames inspected before the bad one may go on
        // (each message is judged as it comes); the bad bytes never do.
        let clean = frame(0, &message(b"hello"));
        for body in &bodies.lock().unwrap()[before..] {
            let rest = body.strip_prefix(&clean[..]).unwrap_or(body);
            if !rest.is_empty() {
                wrong.push(format!("{what}: the upstream got {rest:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn detect_mode_passes_what_block_mode_refuses() {
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(bodies.clone()).await;
    let (gw, _dir) = gateway("detect", up).await;
    for (what, chunks, headers, _) in hostile() {
        if what.contains("4 GiB") {
            // A size limit holds in every mode: RESOURCE_EXHAUSTED.
            assert_eq!(call(gw, &chunks, &headers).await.as_deref(), Some("8"));
            continue;
        }
        let before = bodies.lock().unwrap().len();
        let status = call(gw, &chunks, &headers).await;
        assert_eq!(status.as_deref(), Some("0"), "{what}");
        assert_eq!(
            bodies.lock().unwrap().len(),
            before + 1,
            "{what}: did not reach the upstream"
        );
    }
}

/// A clean message of `n` bytes of text (field 1).
fn filler(n: usize) -> Vec<u8> {
    message(&vec![b'a'; n])
}

/// Streams whose first message is clean (so the call reaches the upstream
/// and the rest is judged as it streams), each with something wrong later.
/// A late case: what it is, its body chunks, the statuses block mode may answer.
type LateCase = (&'static str, Vec<Vec<u8>>, &'static [&'static str]);

fn late_cases() -> Vec<LateCase> {
    let clean = frame(0, &filler(100));
    let lots = |bad: Vec<u8>| {
        let mut chunks = vec![clean.clone(); 3];
        chunks.push(bad);
        chunks.push(clean.clone());
        chunks
    };
    vec![
        (
            "an invalid compressed flag in the fourth message",
            lots(frame(3, &filler(10))),
            &["3"],
        ),
        (
            "a declared length past the limit in the fourth message",
            lots({
                let mut f = vec![0u8];
                f.extend_from_slice(&(1u32 << 30).to_be_bytes());
                f.extend_from_slice(b"xx");
                f
            }),
            &["8"],
        ),
        (
            "an attack in the fourth message",
            lots(frame(0, &message(SQLI))),
            &["7"],
        ),
        (
            "a message cut short at the end",
            {
                let mut chunks = vec![clean.clone(); 3];
                let mut cut = frame(0, &filler(50));
                cut.truncate(20);
                chunks.push(cut);
                chunks
            },
            &["3"],
        ),
    ]
}

#[tokio::test]
async fn streamed_messages_are_judged_as_they_come() {
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(bodies.clone()).await;
    let (gw, _dir) = gateway("block", up).await;
    let clean = frame(0, &filler(100));
    // A clean stream of many messages passes whole.
    let all: Vec<Vec<u8>> = vec![clean.clone(); 6];
    assert_eq!(call(gw, &all, &[]).await.as_deref(), Some("0"));
    assert_eq!(bodies.lock().unwrap().last().unwrap(), &all.concat());
    let mut wrong = Vec::new();
    for (what, chunks, expected) in late_cases() {
        let before = bodies.lock().unwrap().len();
        let status = call(gw, &chunks, &[]).await;
        if !status.as_deref().is_some_and(|s| expected.contains(&s)) {
            wrong.push(format!(
                "{what}: grpc-status {status:?}, expected {expected:?}"
            ));
        }
        // What reached the upstream is whole clean messages only.
        for body in &bodies.lock().unwrap()[before..] {
            let mut rest: &[u8] = body;
            while let Some(r) = rest.strip_prefix(&clean[..]) {
                rest = r;
            }
            if !rest.is_empty() {
                wrong.push(format!("{what}: the upstream got {} bad bytes", rest.len()));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn detect_mode_streams_what_block_mode_refuses() {
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(bodies.clone()).await;
    let (gw, _dir) = gateway("detect", up).await;
    for (what, chunks, _) in late_cases() {
        if what.contains("past the limit") {
            continue; // a size limit holds in every mode
        }
        let before = bodies.lock().unwrap().len();
        assert_eq!(call(gw, &chunks, &[]).await.as_deref(), Some("0"), "{what}");
        let reached = bodies.lock().unwrap()[before..].to_vec();
        assert_eq!(reached, [chunks.concat()], "{what}: not passed on whole");
    }
}

#[tokio::test]
async fn messages_past_the_frame_cap_are_refused() {
    // With max_frames = 2 a third message cannot be inspected: block mode
    // refuses the call (RESOURCE_EXHAUSTED) rather than pass it unread.
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(bodies.clone()).await;
    let (gw, _dir) = gateway_with("block", up, "max_frames = 2").await;
    let clean = frame(0, &filler(100));
    let third = vec![clean.clone(), clean.clone(), frame(0, &message(SQLI))];
    assert_eq!(call(gw, &third, &[]).await.as_deref(), Some("8"));
    // Within the cap an attack is refused as before.
    let early = vec![clean.clone(), frame(0, &message(SQLI))];
    assert_eq!(call(gw, &early, &[]).await.as_deref(), Some("7"));
    for body in bodies.lock().unwrap().iter() {
        assert!(
            !body.windows(SQLI.len()).any(|w| w == SQLI),
            "an attack reached the upstream"
        );
    }
}

#[tokio::test]
async fn an_unreachable_upstream_is_unavailable() {
    let dead = wafi_http::testing::refusing_addr();
    let (gw, _dir) = gateway("block", dead).await;
    let status = call(gw, &[frame(0, &message(b"hello"))], &[]).await;
    assert_eq!(status.as_deref(), Some("14"), "UNAVAILABLE");
}

#[tokio::test]
async fn the_waf_rules_judge_every_message_of_a_stream() {
    const MARKER: &[u8] = b"wafi-test-marker";
    let clean = frame(0, &message(b"hello"));
    let marked = frame(0, &message(MARKER));
    let pause = Duration::from_millis(100);
    for (mode, status, reaches) in [("block", "7", false), ("detect", "0", true)] {
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let up = upstream(bodies.clone()).await;
        let (gw, dir) = gateway_with(mode, up, "max_frames = 200").await;
        let first = call(gw, std::slice::from_ref(&marked), &[]).await;
        assert_eq!(first.as_deref(), Some(status), "{mode}");
        let mut stream = vec![clean.clone(); 4];
        stream.extend([marked.clone(), marked.clone()]);
        let later = call_paced(gw, &stream, &[], pause).await;
        assert_eq!(later.as_deref(), Some(status), "{mode}");
        tokio::time::sleep(pause).await;
        let reached = bodies
            .lock()
            .unwrap()
            .iter()
            .any(|b| b.windows(MARKER.len()).any(|w| w == MARKER));
        assert_eq!(reached, reaches, "{mode}");
        // And one among many messages that arrive together.
        let mut together = clean.repeat(40);
        together.extend_from_slice(&marked);
        together.extend_from_slice(&clean.repeat(40));
        let many = call_paced(gw, &[clean.clone(), together], &[], pause).await;
        assert_eq!(many.as_deref(), Some(status), "{mode}");
        // And one cut across body chunks, each read on its own.
        let pieces = [
            clean.clone(),
            marked[..3].to_vec(),
            marked[3..12].to_vec(),
            marked[12..].to_vec(),
        ];
        let split = call_paced(gw, &pieces, &[], pause).await;
        assert_eq!(split.as_deref(), Some(status), "{mode}");
        // One audit event per call, however many of its messages match.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap_or_default();
        let events = audit
            .lines()
            .filter(|l| l.contains("\"source\":\"waf\""))
            .count();
        assert_eq!(events, 4, "{mode}: {audit}");
    }
}
