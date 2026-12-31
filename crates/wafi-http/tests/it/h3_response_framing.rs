//! What the HTTP/3 server sends for responses that do not keep their own
//! rules (as a relayed upstream response may not): 204 and 304 carry no
//! DATA, as HEAD does not; a body that fails mid-response resets the stream
//! (a truncated body must not look complete); connection-specific fields
//! from the handler never reach the wire; trailers arrive without the
//! fields that would change framing, and a trailer section left empty is
//! not sent.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use wafi_http::proto::h3::frame::{self, ty};
use wafi_http::proto::h3::qpack;
use wafi_http::server::h3;
use wafi_http_types::body::Frame;
use wafi_http_types::{HeaderMap, HeaderValue, StatusCode};

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn headers_frame(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut block = Vec::new();
    qpack::encoder::encode(fields.iter().map(|&(n, v)| (n, v)), &mut block);
    let mut out = Vec::new();
    frame::encode_header(ty::HEADERS, block.len() as u64, &mut out);
    out.extend_from_slice(&block);
    out
}

fn get(path: &[u8]) -> Vec<(&'static [u8], Vec<u8>)> {
    vec![
        (b":method", b"GET".to_vec()),
        (b":scheme", b"https".to_vec()),
        (b":authority", b"localhost".to_vec()),
        (b":path", path.to_vec()),
    ]
}

async fn custom_server<F, Fut>(
    limits: h3::Limits,
    handler: F,
) -> (
    SocketAddr,
    rustls::pki_types::CertificateDer<'static>,
    quinn::Endpoint,
    tokio::sync::watch::Sender<bool>,
)
where
    F: Fn(wafi_http_types::Request<wafi_http::Body>) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = wafi_http_types::Response<wafi_http::Body>> + Send + 'static,
{
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = generated.cert.der().clone();
    let key: rustls::pki_types::PrivateKeyDer<'static> =
        rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(quic)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let ep = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let handler = handler.clone();
            let drain = drain_rx.clone();
            let limits = limits.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let lim: h3::LimitsFn = Arc::new(move || limits.clone());
                let _ = h3::serve_connection(conn, lim, drain, handler).await;
            });
        }
    });
    (addr, cert, endpoint, drain_tx)
}

async fn connect_with_transport(
    addr: SocketAddr,
    cert: rustls::pki_types::CertificateDer<'static>,
    transport: quinn::TransportConfig,
) -> (quinn::Endpoint, quinn::Connection) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic));
    cfg.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(cfg);
    let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
    (endpoint, conn)
}

fn request_bytes(fields: &[(&[u8], Vec<u8>)]) -> Vec<u8> {
    let f: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (*n, &v[..])).collect();
    headers_frame(&f)
}

/// What came back on a request stream.
#[derive(Debug)]
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    trailers: Option<Vec<(String, String)>>,
}

fn fields(block: &[u8]) -> Vec<(String, String)> {
    qpack::decoder::decode(&Bytes::copy_from_slice(block), 1 << 20)
        .unwrap()
        .into_iter()
        .map(|f| {
            (
                String::from_utf8_lossy(&f.name).into_owned(),
                String::from_utf8_lossy(&f.value).into_owned(),
            )
        })
        .collect()
}

/// A GET (or `method`) and its answer, or the code the stream was reset
/// with.
async fn call(conn: &quinn::Connection, method: &[u8]) -> Result<Answer, u64> {
    let mut req = get(b"/x");
    req[0].1 = method.to_vec();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let _ = send.write_all(&request_bytes(&req)).await;
    let _ = send.finish();
    let mut buf = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), recv.read_chunk(65536, true)).await {
            Ok(Ok(Some(c))) => buf.extend_from_slice(&c.bytes),
            Ok(Ok(None)) => break,
            Ok(Err(quinn::ReadError::Reset(code))) => return Err(code.into_inner()),
            Ok(Err(e)) => panic!("read: {e}"),
            Err(_) => panic!("no answer"),
        }
    }
    let mut rest = &buf[..];
    let mut answer = Answer {
        status: 0,
        headers: Vec::new(),
        body: Vec::new(),
        trailers: None,
    };
    let mut seen_headers = false;
    while let Some(h) = frame::decode_header(rest) {
        let end = h.header_len + h.len as usize;
        let payload = &rest[h.header_len..end];
        match h.ty {
            ty::HEADERS if !seen_headers => {
                seen_headers = true;
                let f = fields(payload);
                answer.status = f
                    .iter()
                    .find(|(n, _)| n == ":status")
                    .map(|(_, v)| v.parse().unwrap())
                    .unwrap();
                answer.headers = f;
            }
            ty::HEADERS => answer.trailers = Some(fields(payload)),
            ty::DATA => answer.body.extend_from_slice(payload),
            _ => {}
        }
        rest = &rest[end..];
    }
    Ok(answer)
}

enum Step {
    Data(&'static str),
    Trailers(HeaderMap),
    Fail,
}

struct Scripted(VecDeque<Step>);

impl wafi_http_types::body::Body for Scripted {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        Poll::Ready(match self.0.pop_front() {
            None => None,
            Some(Step::Data(d)) => Some(Ok(Frame::data(Bytes::from_static(d.as_bytes())))),
            Some(Step::Trailers(t)) => Some(Ok(Frame::trailers(t))),
            Some(Step::Fail) => Some(Err(std::io::Error::other("upstream broke"))),
        })
    }
}

/// A server whose every response is `make()`; a connection to it.
async fn server_with(
    make: fn() -> wafi_http_types::Response<wafi_http::Body>,
) -> (
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
    tokio::sync::watch::Sender<bool>,
) {
    let (addr, cert, server, drain) =
        custom_server(h3::Limits::default(), move |_req| async move { make() }).await;
    let (client, conn) =
        connect_with_transport(addr, cert, quinn::TransportConfig::default()).await;
    (server, client, conn, drain)
}

fn response(status: u16, steps: Vec<Step>) -> wafi_http_types::Response<wafi_http::Body> {
    let mut r = wafi_http_types::Response::new(wafi_http::Body::new(Scripted(steps.into())));
    *r.status_mut() = StatusCode::from_u16(status).unwrap();
    r
}

#[tokio::test]
async fn bodiless_responses_send_no_data() {
    let (_s, _c, conn, _d) = server_with(|| response(200, vec![Step::Data("body")])).await;
    let head = call(&conn, b"HEAD").await.unwrap();
    assert_eq!((head.status, head.body.len()), (200, 0));
    for make in [
        (|| response(204, vec![Step::Data("body")])) as fn() -> _,
        || response(304, vec![Step::Data("body")]),
    ] {
        let (_s, _c, conn, _d) = server_with(make).await;
        let a = call(&conn, b"GET").await.unwrap();
        assert!(a.body.is_empty(), "{}: DATA sent: {:?}", a.status, a.body);
    }
}

#[tokio::test]
async fn a_failing_body_resets_the_stream() {
    for make in [
        (|| response(200, vec![Step::Fail])) as fn() -> _,
        || response(200, vec![Step::Data("part"), Step::Fail]),
        || response(200, vec![Step::Data("a"), Step::Data("b"), Step::Fail]),
    ] {
        let (_s, _c, conn, _d) = server_with(make).await;
        let a = call(&conn, b"GET").await;
        assert!(a.is_err(), "the truncated body looked complete: {a:?}");
    }
}

#[tokio::test]
async fn connection_specific_fields_never_reach_the_wire() {
    let (_s, _c, conn, _d) = server_with(|| {
        let mut r = response(200, vec![Step::Data("ok")]);
        for (k, v) in [
            ("connection", "keep-alive"),
            ("keep-alive", "timeout=5"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "h2c"),
            ("proxy-connection", "keep-alive"),
            ("x-kept", "1"),
        ] {
            r.headers_mut().insert(k, HeaderValue::from_static(v));
        }
        r
    })
    .await;
    let a = call(&conn, b"GET").await.unwrap();
    let names: Vec<&str> = a.headers.iter().map(|(n, _)| n.as_str()).collect();
    for name in [
        "connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "proxy-connection",
    ] {
        assert!(!names.contains(&name), "{name} sent: {names:?}");
    }
    assert!(names.contains(&"x-kept"));
    assert_eq!(a.body, b"ok");
}

#[tokio::test]
async fn trailers_arrive_without_framing_fields() {
    let (_s, _c, conn, _d) = server_with(|| {
        let mut t = HeaderMap::new();
        t.insert("grpc-status", HeaderValue::from_static("0"));
        for (k, v) in [
            ("content-length", "99"),
            ("transfer-encoding", "chunked"),
            ("connection", "close"),
            ("host", "evil.example"),
            ("set-cookie", "s=stolen"),
        ] {
            t.insert(k, HeaderValue::from_static(v));
        }
        response(200, vec![Step::Data("payload"), Step::Trailers(t)])
    })
    .await;
    let a = call(&conn, b"GET").await.unwrap();
    assert_eq!(a.body, b"payload");
    let trailers = a.trailers.expect("trailers");
    let names: Vec<&str> = trailers.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["grpc-status"], "{trailers:?}");
    // A section whose every field is dropped is not sent at all.
    let (_s, _c, conn, _d) = server_with(|| {
        let mut t = HeaderMap::new();
        t.insert("content-length", HeaderValue::from_static("1"));
        response(200, vec![Step::Data("x"), Step::Trailers(t)])
    })
    .await;
    let a = call(&conn, b"GET").await.unwrap();
    assert!(a.trailers.is_none(), "{:?}", a.trailers);
}
