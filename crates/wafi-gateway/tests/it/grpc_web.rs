//! gRPC-Web through a proxy site with `grpc_web`: translated to gRPC before
//! the guard, judged exactly as gRPC, forwarded as gRPC and answered in
//! gRPC-Web's form. Malformed requests never reach the upstream, in any mode.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::net::TcpListener;
use wafi_auth::keys::KeyStore;
use wafi_common::base64;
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

/// The frames of a gRPC-Web answer.
fn frames(mut body: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let len = u32::from_be_bytes(body[1..5].try_into().unwrap()) as usize;
        out.push((body[0], body[5..5 + len].to_vec()));
        body = &body[5 + len..];
    }
    out
}

/// The `grpc-status` of an answer's trailer frame.
fn status(body: &[u8]) -> String {
    let frames = frames(body);
    let (flag, block) = frames.last().expect("a trailer frame");
    assert_eq!(*flag, 0x80, "{frames:?}");
    let block = String::from_utf8_lossy(block);
    block
        .split("\r\n")
        .find_map(|line| line.strip_prefix("grpc-status:"))
        .unwrap_or_else(|| panic!("no grpc-status in {block:?}"))
        .to_string()
}

/// A call an upstream got: its content type and body.
type Calls = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// An h2c gRPC upstream that answers each call with a message and a
/// `grpc-status` trailer.
async fn upstream(calls: Calls) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let calls = calls.clone();
            tokio::spawn(async move {
                let Ok(mut connection) = h2::server::handshake(socket).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let calls = calls.clone();
                    tokio::spawn(async move {
                        let content_type = request.headers()["content-type"]
                            .to_str()
                            .unwrap()
                            .to_string();
                        let mut body = request.into_body();
                        let mut got = Vec::new();
                        while let Some(Ok(data)) = body.data().await {
                            let _ = body.flow_control().release_capacity(data.len());
                            got.extend_from_slice(&data);
                        }
                        calls.lock().unwrap().push((content_type, got));
                        let response = http1::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc+proto")
                            .body(())
                            .unwrap();
                        let mut send = respond.send_response(response, false).unwrap();
                        let reply = frame(0, &message(b"hi"));
                        let _ = send.send_data(Bytes::from(reply), false);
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

async fn gateway(
    mode: &str,
    up: SocketAddr,
    site: &str,
) -> (SocketAddr, wafi_common::scratch::Scratch) {
    wafi_gateway::install();
    let dir = wafi_common::scratch::Scratch::dir("wafi-grpc-web");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        format!(
            "[sites.grpc.api.grpc]\nmode = \"{mode}\"\n[defaults]\nwaf = {{ mode = \"{mode}\" }}\n"
        ),
    )
    .unwrap();
    let text = format!(
        r#"
admin_token_file = "/unused"
keys_file = "/unused"
max_body_bytes = 65536

[waf]
semantic = true

[security]
policy_file = "{dir}/policy.toml"

[[sites]]
name = "grpc"
hosts = ["grpc.test"]
kind = "proxy"
upstreams = ["http://{up}"]
{site}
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

const WEB: &str = "grpc = true\ngrpc_web = true";

/// An HTTP/1.1 call as a browser makes it: the status, content type and
/// body of the answer.
async fn call(
    addr: SocketAddr,
    content_type: &str,
    body: Vec<u8>,
    extra: &[(&str, &str)],
) -> (u16, String, Vec<u8>) {
    let mut request = reqwest::Client::new()
        .post(format!("http://{addr}/test.Echo/Unary"))
        .header("host", "grpc.test")
        .header("content-type", content_type)
        .header("x-grpc-web", "1");
    for (name, value) in extra {
        request = request.header(*name, *value);
    }
    let response = request.body(body).send().await.unwrap();
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    (
        status,
        content_type,
        response.bytes().await.unwrap().to_vec(),
    )
}

#[tokio::test]
async fn calls_are_translated_both_ways() {
    let calls: Calls = Default::default();
    let up = upstream(calls.clone()).await;
    let (addr, _dir) = gateway("block", up, WEB).await;
    let sent = frame(0, &message(b"hello"));

    let (http, content_type, body) =
        call(addr, "application/grpc-web+proto", sent.clone(), &[]).await;
    assert_eq!(
        (http, content_type.as_str()),
        (200, "application/grpc-web+proto")
    );
    assert_eq!(frames(&body)[0], (0, message(b"hi")));
    assert_eq!(status(&body), "0");

    // Text: base64 both ways; the answer is base64 in pieces, each padded.
    let text = base64::encode(&sent).into_bytes();
    let (_, content_type, body) = call(addr, "application/grpc-web-text", text, &[]).await;
    assert_eq!(content_type, "application/grpc-web-text+proto");
    let mut decoded = Vec::new();
    let mut rest = &body[..];
    while !rest.is_empty() {
        let end = rest
            .as_chunks::<4>()
            .0
            .iter()
            .position(|q| q[3] == b'=')
            .map_or(rest.len(), |i| (i + 1) * 4);
        decoded.extend(base64::decode(&rest[..end]).unwrap());
        rest = &rest[end..];
    }
    assert_eq!(status(&decoded), "0");
    assert_eq!(frames(&decoded)[0], (0, message(b"hi")));

    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0],
        ("application/grpc+proto".to_string(), sent.clone())
    );
    assert_eq!(calls[1], ("application/grpc".to_string(), sent));
}

#[tokio::test]
async fn messages_are_judged_as_grpc() {
    let calls: Calls = Default::default();
    let up = upstream(calls.clone()).await;
    let (addr, _dir) = gateway("block", up, WEB).await;
    let attack = frame(0, &message(SQLI));
    for (content_type, body) in [
        ("application/grpc-web+proto", attack.clone()),
        (
            "application/grpc-web-text",
            base64::encode(&attack).into_bytes(),
        ),
    ] {
        let (http, answered, body) = call(addr, content_type, body, &[]).await;
        assert_eq!(http, 200);
        assert!(answered.starts_with("application/grpc-web"), "{answered}");
        let body = if answered.contains("-text") {
            base64::decode(&body).unwrap()
        } else {
            body
        };
        assert_eq!(status(&body), "7", "{content_type}");
    }
    assert!(calls.lock().unwrap().is_empty(), "nothing reached upstream");
}

#[tokio::test]
async fn malformed_requests_never_reach_the_upstream_in_any_mode() {
    for mode in ["block", "detect", "off"] {
        let calls: Calls = Default::default();
        let up = upstream(calls.clone()).await;
        let (addr, _dir) = gateway(mode, up, WEB).await;
        let good = frame(0, &message(b"hello"));
        let cut = good[..good.len() - 1].to_vec();
        for (what, content_type, body, extra) in [
            (
                "not base64",
                "application/grpc-web-text",
                b"%%%%".to_vec(),
                vec![],
            ),
            (
                "a trailer frame",
                "application/grpc-web",
                frame(0x80, b"grpc-status:0\r\n"),
                vec![],
            ),
            ("a cut message", "application/grpc-web", cut, vec![]),
            (
                "Content-Encoding",
                "application/grpc-web",
                good.clone(),
                vec![("content-encoding", "gzip")],
            ),
        ] {
            let (http, _, body) = call(addr, content_type, body, &extra).await;
            assert_eq!(http, 200, "{mode}: {what}");
            let body = if content_type.ends_with("-text") {
                base64::decode(&body).unwrap()
            } else {
                body
            };
            assert_ne!(status(&body), "0", "{mode}: {what}");
        }
        // A stream that failed may have begun upstream before it was reset,
        // but no message of it arrived whole.
        let calls = calls.lock().unwrap();
        assert!(
            calls.iter().all(|(_, got)| got.len() < good.len()),
            "{mode}: {calls:?}"
        );
    }
}

#[tokio::test]
async fn a_site_without_grpc_web_does_not_translate() {
    let calls: Calls = Default::default();
    let up = upstream(calls.clone()).await;
    let (addr, _dir) = gateway("block", up, "grpc = true").await;
    let (_, content_type, _) = call(
        addr,
        "application/grpc-web",
        frame(0, &message(b"hello")),
        &[],
    )
    .await;
    assert!(
        !content_type.starts_with("application/grpc-web"),
        "{content_type}"
    );
}
