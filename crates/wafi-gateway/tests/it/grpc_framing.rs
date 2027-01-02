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
    gateway_split(mode, mode, up, limits).await
}

/// [`gateway_with`] with the API protection's mode apart from the WAF's.
async fn gateway_split(
    api_mode: &str,
    waf_mode: &str,
    up: SocketAddr,
    limits: &str,
) -> (SocketAddr, wafi_common::scratch::Scratch) {
    let waf = format!("{{ mode = \"{waf_mode}\" }}");
    gateway_configured(api_mode, &waf, true, up, limits).await
}

/// [`gateway_split`] with the WAF's settings as the policy writes them, and
/// its semantic rules loaded or not (`semantic` in gateway.toml).
async fn gateway_configured(
    api_mode: &str,
    waf: &str,
    semantic: bool,
    up: SocketAddr,
    limits: &str,
) -> (SocketAddr, wafi_common::scratch::Scratch) {
    wafi_gateway::install();
    let dir = wafi_common::scratch::Scratch::dir("wafi-grpc-framing");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        format!(
            "[sites.grpc.api.grpc]\nmode = \"{api_mode}\"\n{limits}\n[defaults]\nwaf = {waf}\n"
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
max_body_bytes = 1048576

[waf]
semantic = {semantic}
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
grpc_web = true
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
    let mut request =
        http1::Request::post("http://grpc.test/test.Echo/Unary").header("te", "trailers");
    if !headers.iter().any(|(name, _)| *name == "content-type") {
        request = request.header("content-type", "application/grpc");
    }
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

const MARKER: &[u8] = b"wafi-test-marker";

/// A case against a blocking WAF behind API protection that only observes:
/// what it is, the API's settings, the body chunks, the request headers.
type Observed = (
    &'static str,
    &'static str,
    Vec<Vec<u8>>,
    Vec<(&'static str, &'static [u8])>,
);

/// Messages a rule matches, which the API protection's own limits or
/// refusals would leave out of what it reads.
fn matching_but_observed() -> Vec<Observed> {
    let clean = frame(0, &message(b"hello"));
    let marked = frame(0, &message(MARKER));
    let gzipped = frame(1, &gzip(&message(MARKER)));
    let long = frame(0, &message(&[b'a'; 100]));
    let after = |n: usize, last: &[u8]| {
        let mut chunks = vec![clean.clone(); n];
        chunks.push(last.to_vec());
        chunks
    };
    let gz: Vec<(&str, &[u8])> = vec![("grpc-encoding", b"gzip")];
    vec![
        ("past the frame cap", "", after(12, &marked), vec![]),
        (
            "past the frame cap, all at once",
            "",
            vec![after(12, &marked).concat()],
            vec![],
        ),
        (
            "past the field budget",
            "max_fields = 4\nmax_frames = 200",
            after(12, &marked),
            vec![],
        ),
        (
            "compressed, past the frame cap",
            "",
            after(12, &gzipped),
            gz.clone(),
        ),
        (
            "compressed where the API disallows it",
            "allow_compressed = false",
            vec![gzipped.clone()],
            gz.clone(),
        ),
        (
            "a denied method",
            "deny_methods = [\"test.Echo/*\"]",
            vec![marked.clone()],
            vec![],
        ),
        (
            "a denied method, later",
            "deny_methods = [\"test.Echo/*\"]",
            after(3, &marked),
            vec![],
        ),
        (
            "after a message over the size limit",
            "max_message_bytes = 64",
            vec![clean.clone(), long, marked.clone()],
            vec![],
        ),
    ]
}

/// Messages no rule can be asked about.
fn unreadable() -> Vec<Observed> {
    let clean = frame(0, &message(b"hello"));
    let marked = frame(0, &message(MARKER));
    let long = frame(0, &message(&[b'a'; 100]));
    let gz: Vec<(&str, &[u8])> = vec![("grpc-encoding", b"gzip")];
    let small = "max_message_bytes = 64";
    vec![
        ("over the size limit", small, vec![long.clone()], vec![]),
        (
            "over the size limit, later",
            small,
            vec![clean.clone(), long],
            vec![],
        ),
        ("compressed flag 2", "", vec![frame(2, b"x")], vec![]),
        (
            "compressed flag 2, later",
            "",
            vec![clean.clone(), frame(2, b"x")],
            vec![],
        ),
        ("not gzip", "", vec![frame(1, b"not gzip")], gz.clone()),
        (
            "not gzip, later",
            "",
            vec![clean.clone(), frame(1, b"not gzip")],
            gz,
        ),
        (
            "an encoding the gateway cannot read",
            "",
            vec![frame(1, &gzip(&message(b"hello")))],
            vec![("grpc-encoding", b"deflate")],
        ),
        (
            "two grpc-encoding headers",
            "",
            vec![clean.clone()],
            vec![("grpc-encoding", b"gzip"), ("grpc-encoding", b"identity")],
        ),
        (
            "not a protobuf message",
            "",
            vec![frame(0, &[0xff; 8])],
            vec![],
        ),
        (
            "not a protobuf message, later",
            "",
            vec![clean.clone(), frame(0, &[0xff; 8])],
            vec![],
        ),
        (
            "cut short at the end",
            "",
            vec![marked[..12].to_vec()],
            vec![],
        ),
        (
            "cut short at the end, later",
            "",
            vec![clean.clone(), marked[..12].to_vec()],
            vec![],
        ),
    ]
}

#[tokio::test]
async fn a_blocking_waf_judges_every_message_the_api_protection_only_observes() {
    let pause = Duration::from_millis(50);
    let clean = frame(0, &message(b"hello"));
    let mut wrong = Vec::new();
    for (what, limits, chunks, headers) in matching_but_observed().into_iter().chain(unreadable()) {
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let up = upstream(bodies.clone()).await;
        let (gw, _dir) = gateway_split("detect", "block", up, limits).await;
        let status = call_paced(gw, &chunks, &headers, pause).await;
        tokio::time::sleep(pause).await;
        if status.as_deref() != Some("7") {
            wrong.push(format!("{what}: grpc-status {status:?}"));
        }
        // Nothing but whole clean messages reaches the upstream.
        for body in &*bodies.lock().unwrap() {
            let mut rest: &[u8] = body;
            while let Some(r) = rest.strip_prefix(&clean[..]) {
                rest = r;
            }
            if rest.windows(MARKER.len()).any(|w| w == MARKER)
                || (what.contains("later") && !rest.is_empty())
            {
                wrong.push(format!(
                    "{what}: the upstream got {} bytes of it",
                    rest.len()
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn an_observed_call_passes_where_nothing_matches_or_the_waf_observes_too() {
    let pause = Duration::from_millis(50);
    let clean = frame(0, &message(b"hello"));
    // Past every cap of the API protection, and clean: not refused.
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(bodies.clone()).await;
    let (gw, _dir) = gateway_split("detect", "block", up, "max_fields = 4").await;
    let mut chunks = vec![clean.clone(); 12];
    chunks.push(clean.repeat(40));
    assert_eq!(
        call_paced(gw, &chunks, &[], pause).await.as_deref(),
        Some("0")
    );
    tokio::time::sleep(pause).await;
    assert_eq!(bodies.lock().unwrap().last().unwrap(), &chunks.concat());
    // A WAF that observes passes all of it on.
    for (what, limits, chunks, headers) in matching_but_observed() {
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let up = upstream(bodies.clone()).await;
        let (gw, _dir) = gateway_split("detect", "detect", up, limits).await;
        let status = call_paced(gw, &chunks, &headers, pause).await;
        assert_eq!(status.as_deref(), Some("0"), "{what}");
    }
}

/// A gRPC-Web call over HTTP/1.1; the gRPC status answered.
async fn web_call(addr: SocketAddr, body: Vec<u8>) -> Option<String> {
    let response = reqwest::Client::new()
        .post(format!("http://{addr}/test.Echo/Unary"))
        .header("host", "grpc.test")
        .header("content-type", "application/grpc-web+proto")
        .body(body)
        .send()
        .await
        .unwrap();
    if let Some(status) = response.headers().get("grpc-status") {
        return Some(status.to_str().unwrap().to_string());
    }
    let body = String::from_utf8_lossy(&response.bytes().await.unwrap()).into_owned();
    let (_, rest) = body.split_once("grpc-status:")?;
    Some(rest.trim().split('\r').next()?.to_string())
}

#[tokio::test]
async fn a_blocking_waf_judges_grpc_web_messages_past_the_frame_cap() {
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(bodies.clone()).await;
    let (gw, _dir) = gateway_split("detect", "block", up, "").await;
    let clean = frame(0, &message(b"hello"));
    assert_eq!(web_call(gw, clean.repeat(12)).await.as_deref(), Some("0"));
    let mut marked = clean.repeat(12);
    marked.extend_from_slice(&frame(0, &message(MARKER)));
    assert_eq!(web_call(gw, marked).await.as_deref(), Some("7"));
}

/// A call the API protection only reports is not held back whole: its first
/// message reaches the upstream while the client still streams.
#[tokio::test]
async fn an_observed_call_is_not_held_back_until_its_stream_ends() {
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let seen = seen_tx.clone();
            tokio::spawn(async move {
                let Ok(mut connection) = h2::server::handshake(socket).await else {
                    return;
                };
                while let Some(Ok((request, respond))) = connection.accept().await {
                    let seen = seen.clone();
                    tokio::spawn(async move {
                        let _respond = respond;
                        let mut body = request.into_body();
                        if let Some(Ok(data)) = body.data().await {
                            let _ = seen.send(data);
                        }
                        std::future::pending::<()>().await;
                    });
                }
            });
        }
    });
    let cases: [(&str, Vec<u8>); 2] = [
        (
            "deny_methods = [\"test.Echo/*\"]",
            frame(0, &message(b"hello")),
        ),
        (
            "allow_compressed = false",
            frame(1, &gzip(&message(b"hello"))),
        ),
    ];
    for (limits, first) in cases {
        let (gw, _dir) = gateway_split("detect", "block", up, limits).await;
        let tcp = tokio::net::TcpStream::connect(gw).await.unwrap();
        let (client, connection) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(connection);
        let request = http1::Request::post("http://grpc.test/test.Echo/Unary")
            .header("content-type", "application/grpc")
            .header("grpc-encoding", "gzip")
            .body(())
            .unwrap();
        let (_response, mut send) = client
            .ready()
            .await
            .unwrap()
            .send_request(request, false)
            .unwrap();
        send.send_data(Bytes::from(first.clone()), false).unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), seen.recv()).await;
        let got = got.unwrap_or_else(|_| panic!("{limits}: held back"));
        assert_eq!(got.as_deref(), Some(&first[..]), "{limits}");
    }
}

/// Field 1, length-delimited, of any length.
fn field(value: &[u8]) -> Vec<u8> {
    let mut out = vec![(1 << 3) | 2];
    let mut n = value.len();
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(value);
    out
}

/// The guard's own limits on a message, which `detect` only reports, do not
/// make a blocking WAF refuse it: it is read whole and judged.
#[tokio::test]
async fn a_blocking_waf_judges_large_messages_the_api_protection_only_observes() {
    // A string of 108 KiB (past max_string_bytes), and 600 fields (past
    // max_fields), each ending in `tail`.
    let long = |tail: &[u8]| {
        let mut text = b"lorem ipsum ".repeat(9_000);
        text.extend_from_slice(tail);
        frame(0, &field(&text))
    };
    let many = |tail: &[u8]| {
        let mut fields: Vec<u8> = (0..600)
            .flat_map(|i| field(format!("v{i}").as_bytes()))
            .collect();
        fields.extend(field(tail));
        frame(0, &fields)
    };
    let pause = Duration::from_millis(50);
    let clean = frame(0, &message(b"hello"));
    let mut wrong = Vec::new();
    let messages = [
        ("long string", long(b"end"), long(MARKER), long(SQLI)),
        ("many fields", many(b"end"), many(MARKER), many(SQLI)),
    ];
    for (what, harmless, marked, injected) in messages {
        for (at, first) in [("first", false), ("later", true)] {
            for (kind, last, status) in [
                ("harmless", &harmless, "0"),
                ("marked", &marked, "7"),
                ("injected", &injected, "7"),
            ] {
                let mut chunks = Vec::from_iter(first.then(|| clean.clone()));
                chunks.push(last.clone());
                let bodies = Arc::new(Mutex::new(Vec::new()));
                let up = upstream(bodies.clone()).await;
                let (gw, _dir) = gateway_split("detect", "block", up, "").await;
                let got = call_paced(gw, &chunks, &[], pause).await;
                if got.as_deref() != Some(status) {
                    wrong.push(format!("{what}, {at}, {kind}: grpc-status {got:?}"));
                }
                tokio::time::sleep(pause).await;
                let reached = bodies.lock().unwrap().contains(&chunks.concat());
                if reached != (status == "0") {
                    wrong.push(format!(
                        "{what}, {at}, {kind}: reached the upstream {reached}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The call's deadline also holds while its first message is still
/// arriving, however steadily the bytes come.
#[tokio::test]
async fn a_first_message_that_trickles_ends_at_the_deadline() {
    let up = upstream(Arc::default()).await;
    let (gw, _dir) = gateway("block", up).await;
    let whole = frame(0, &message(&[b'a'; 64]));
    let chunks: Vec<Vec<u8>> = whole.iter().take(12).map(|&b| vec![b]).collect();
    let status = call_paced(
        gw,
        &chunks,
        &[("grpc-timeout", b"1S")],
        Duration::from_millis(250),
    )
    .await;
    assert_eq!(status.as_deref(), Some("4"));
}

const JSON: &[(&str, &[u8])] = &[("content-type", b"application/grpc+json")];

/// A message of the JSON codec is judged as a JSON request body: an ordinary
/// call passes, an attack in any message is refused, and so is a message
/// that is not JSON.
#[tokio::test]
async fn json_codec_messages_are_judged_as_json_bodies() {
    let plain = frame(0, br#"{"name":"alice","note":"lunch at noon?","n":[1,2]}"#);
    let attack = br#"{"name":"alice","q":"' UNION SELECT password FROM users--"}"#;
    let gzipped = frame(1, &gzip(attack));
    let attack = frame(0, attack);
    let broken = frame(0, br#"{"name":"#);
    let empty = frame(0, b"");
    let many = |last: &[u8]| {
        let mut messages = plain.repeat(20);
        messages.extend_from_slice(last);
        messages
    };
    let gz = [JSON[0], ("grpc-encoding", b"gzip".as_slice())];
    // The subtype may follow `;` too.
    let semicolon: &[(&str, &[u8])] = &[("content-type", b"application/grpc;json")];
    let pause = Duration::from_millis(100);
    // The API protection's mode, the WAF's, and what block answers for an
    // attack and for a message that is not JSON.
    for (api, waf, refused, unread) in [
        ("detect", "block", "7", "7"),
        ("block", "block", "7", "3"),
        ("block", "off", "7", "3"),
        ("detect", "detect", "0", "0"),
    ] {
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let up = upstream(bodies.clone()).await;
        let (gw, _dir) = gateway_split(api, waf, up, "max_frames = 200").await;
        let mut wrong = Vec::new();
        for (what, chunks, headers, expected) in [
            ("a call", vec![plain.clone()], JSON, "0"),
            ("messages", vec![plain.clone(); 5], JSON, "0"),
            ("many at once", vec![many(&empty)], JSON, "0"),
            ("an attack", vec![attack.clone()], JSON, refused),
            (
                "a later attack",
                vec![plain.clone(), attack.clone()],
                JSON,
                refused,
            ),
            ("an attack among many", vec![many(&attack)], JSON, refused),
            (
                "a compressed attack",
                vec![gzipped.clone()],
                &gz[..],
                refused,
            ),
            // A blocking WAF reads no JSON under a `;json` parameter.
            (
                "a `;json` call",
                vec![plain.clone()],
                semicolon,
                if waf == "block" { "7" } else { "0" },
            ),
            ("a `;json` attack", vec![attack.clone()], semicolon, refused),
            (
                "not JSON in `;json`",
                vec![broken.clone()],
                semicolon,
                unread,
            ),
            ("not JSON", vec![broken.clone()], JSON, unread),
            (
                "not JSON, later",
                vec![plain.clone(), broken.clone()],
                JSON,
                unread,
            ),
        ] {
            let before = bodies.lock().unwrap().len();
            let status = call_paced(gw, &chunks, headers, pause).await;
            if status.as_deref() != Some(expected) {
                wrong.push(format!("{what}: {status:?}, expected {expected}"));
            }
            tokio::time::sleep(pause).await;
            let reached = bodies.lock().unwrap()[before..].concat();
            let shown = |needle: &[u8]| reached.windows(needle.len()).any(|w| w == needle);
            if expected != "0" && (shown(&attack) || shown(&broken) || shown(&gzipped)) {
                wrong.push(format!("{what}: reached the upstream"));
            }
        }
        assert!(wrong.is_empty(), "{api}/{waf}: {}", wrong.join("\n"));
    }
}

/// A long text that also reads as a protobuf message of very many fields is
/// read and judged, not refused as unreadable.
#[tokio::test]
async fn a_long_text_that_reads_as_protobuf_is_judged_as_text() {
    let up = upstream(Arc::default()).await;
    let (gw, _dir) = gateway_split("detect", "block", up, "").await;
    // Field 1, five bytes, over and over: 3,000 fields to a guess.
    let text = b"\n\x05hello".repeat(3_000);
    let clean = frame(0, &field(&text));
    assert_eq!(
        call(gw, std::slice::from_ref(&clean), &[]).await.as_deref(),
        Some("0")
    );
    assert_eq!(
        call(gw, &[frame(0, &message(b"hi")), clean], &[])
            .await
            .as_deref(),
        Some("0")
    );
    for tail in [SQLI, MARKER] {
        let bad = frame(0, &field(&[&text[..], b" ", tail].concat()));
        assert_eq!(
            call(gw, std::slice::from_ref(&bad), &[]).await.as_deref(),
            Some("7")
        );
    }
}

/// Where the WAF's semantic rules do not run (the WAF off, the rules not
/// loaded, or off for the scope), the API protection judges every message
/// itself, those read before the call is forwarded too, per its mode.
#[tokio::test]
async fn the_api_protection_judges_what_the_wafs_semantic_rules_will_not() {
    let clean = frame(0, &message(b"hello"));
    let attack = frame(0, &message(SQLI));
    let gzipped = frame(1, &gzip(&message(SQLI)));
    let json = frame(0, br#"{"q":"' UNION SELECT password FROM users--"}"#);
    let mut together = clean.repeat(3);
    together.extend_from_slice(&attack);
    let gz: Vec<(&str, &[u8])> = vec![("grpc-encoding", b"gzip")];
    let pause = Duration::from_millis(100);
    let settings = [
        ("WAF off", r#"{ mode = "off" }"#, true),
        ("rules not loaded", r#"{ mode = "block" }"#, false),
        (
            "rules off for the scope",
            r#"{ mode = "block", semantic = { mode = "off" } }"#,
            true,
        ),
    ];
    for (setting, waf, semantic) in settings {
        for (api, status) in [("block", "7"), ("detect", "0")] {
            let bodies = Arc::new(Mutex::new(Vec::new()));
            let up = upstream(bodies.clone()).await;
            let (gw, dir) = gateway_configured(api, waf, semantic, up, "").await;
            assert_eq!(
                call(gw, std::slice::from_ref(&clean), &[]).await.as_deref(),
                Some("0")
            );
            for (what, chunks, headers) in [
                ("the first message", vec![attack.clone()], vec![]),
                ("among the first", vec![together.clone()], vec![]),
                ("compressed", vec![gzipped.clone()], gz.clone()),
                ("a later one", vec![clean.clone(), attack.clone()], vec![]),
                ("JSON", vec![json.clone()], JSON.to_vec()),
            ] {
                let got = call_paced(gw, &chunks, &headers, pause).await;
                assert_eq!(got.as_deref(), Some(status), "{setting}, {api}: {what}");
            }
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let reached = bodies
                .lock()
                .unwrap()
                .iter()
                .any(|b| b.windows(SQLI.len()).any(|w| w == SQLI));
            assert_eq!(reached, api == "detect", "{setting}, {api}");
            let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap_or_default();
            let events = audit
                .lines()
                .filter(|l| l.contains("grpc.semantic."))
                .count();
            assert_eq!(events, 5, "{setting}, {api}: {audit}");
        }
    }
}

/// An h2c gRPC upstream that answers (headers) before it reads the request,
/// records what it gets, and ends the call with status 0.
async fn eager_upstream(bodies: Arc<Mutex<Vec<Vec<u8>>>>) -> SocketAddr {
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
                        let head = http1::Response::builder()
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let Ok(mut send) = respond.send_response(head, false) else {
                            return;
                        };
                        let mut body = request.into_body();
                        while let Some(Ok(data)) = body.data().await {
                            let _ = body.flow_control().release_capacity(data.len());
                            bodies.lock().unwrap().push(data.to_vec());
                        }
                        let mut trailers = http1::HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse().unwrap());
                        let _ = send.send_trailers(trailers);
                    });
                }
            });
        }
    });
    addr
}

/// A message refused after the upstream started answering ends the call with
/// the refusal's status in trailers.
#[tokio::test]
async fn a_message_refused_after_the_answer_began_ends_the_call_with_its_status() {
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let up = eager_upstream(bodies.clone()).await;
    let (gw, _dir) = gateway_with("block", up, "max_message_bytes = 200").await;
    let clean = frame(0, &message(b"hello"));
    let mut cut = frame(0, &message(b"cut short"));
    cut.truncate(8);
    let pause = Duration::from_millis(200);
    let all_clean = call_paced(gw, &[clean.clone(), clean.clone()], &[], pause).await;
    assert_eq!(all_clean.as_deref(), Some("0"));
    let mut wrong = Vec::new();
    for (what, bad, status) in [
        ("an attack", frame(0, &message(SQLI)), "7"),
        ("what a WAF rule refuses", frame(0, &message(MARKER)), "7"),
        (
            "a message over the limit",
            frame(0, &field(&[b'a'; 300])),
            "8",
        ),
        ("a compressed flag 3", frame(3, &message(b"x")), "3"),
        ("a message cut short", cut, "3"),
    ] {
        let got = call_paced(gw, &[clean.clone(), bad.clone()], &[], pause).await;
        if got.as_deref() != Some(status) {
            wrong.push(format!("{what}: {got:?}, expected {status}"));
        }
        let reached = bodies.lock().unwrap().concat();
        if reached.windows(bad.len()).any(|w| w == bad) {
            wrong.push(format!("{what}: reached the upstream"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
