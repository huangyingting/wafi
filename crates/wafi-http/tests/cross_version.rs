//! One table of requests through the HTTP/1.1, HTTP/2 and HTTP/3 servers
//! (docs/http-architecture.md, "How it is proven", L2): every version must
//! accept or refuse each alike, and hand the handler the same request
//! (method, target, fields, body) when it accepts. The servers run in
//! process with the same `wafi_http::limits::Limits`; the clients write
//! each version's wire format by hand, so nothing is normalised before the
//! server sees it.
//!
//! Version differences the RFCs make are not in the table: an empty `Host`
//! (HTTP/1.1 only), uppercase field names and connection-specific fields
//! (HTTP/1.1 syntax, malformed in HTTP/2 and HTTP/3). `Host` counts as a
//! field in HTTP/1.1 while `:authority` does not in HTTP/2 and HTTP/3, so
//! the field-count rows keep a margin of one.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wafi_http_types::body::util::BodyExt;

use wafi_http::limits::Limits;
use wafi_http::proto::h2::frame::{self, FRAME_HEADER_LEN, Frame, FrameHeader, flags, frame_type};
use wafi_http::proto::h2::hpack;
use wafi_http::proto::h3::frame as h3frame;
use wafi_http::proto::h3::qpack;

/// What a handler was given, version-normalised: `Host` (HTTP/1.1) and
/// `:authority` both become `authority`, `Cookie` values are joined with
/// "; " (as HTTP/2 and HTTP/3 join them), fields are sorted.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    method: String,
    authority: Option<String>,
    target: String,
    fields: Vec<(String, String)>,
    body: Vec<u8>,
}

type Record = Arc<Mutex<Option<Seen>>>;

async fn record<B>(req: wafi_http_types::Request<B>, rec: &Record)
where
    B: wafi_http_types::body::Body<Data = Bytes>,
    B::Error: std::fmt::Debug,
{
    let (parts, body) = req.into_parts();
    let body = body
        .collect()
        .await
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default();
    let host = parts
        .headers
        .get("host")
        .map(|h| h.to_str().unwrap().to_string());
    let authority = parts.uri.authority().map(|a| a.to_string()).or(host);
    let mut cookies = Vec::new();
    let mut fields = Vec::new();
    for (name, value) in &parts.headers {
        let v = String::from_utf8_lossy(value.as_bytes()).into_owned();
        match name.as_str() {
            "host" => {}
            "cookie" => cookies.push(v),
            n => fields.push((n.to_string(), v)),
        }
    }
    if !cookies.is_empty() {
        fields.push(("cookie".into(), cookies.join("; ")));
    }
    fields.sort();
    let target = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.to_string(), |p| p.as_str().to_string());
    *rec.lock().unwrap() = Some(Seen {
        method: parts.method.as_str().to_string(),
        authority,
        target,
        fields,
        body,
    });
}

fn limits() -> Limits {
    Limits {
        max_field_section_size: 4096,
        max_fields: 20,
        header_read_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(5),
        body_read_idle: Duration::from_secs(5),
        body_read_total: Duration::from_secs(5),
        send_timeout: Duration::from_secs(5),
        ..Limits::default()
    }
}

fn ok() -> wafi_http_types::Response<wafi_http::Body> {
    wafi_http_types::Response::builder()
        .status(200)
        .body(wafi_http::Body::from("ok"))
        .unwrap()
}

/// A request in version-neutral terms.
struct Case {
    name: &'static str,
    method: &'static str,
    authority: &'static str,
    /// `None`: CONNECT's authority form.
    path: Option<&'static str>,
    /// HTTP/1.1 sends the target in absolute form (the authority then comes
    /// from the target, `Host` from `fields`).
    absolute: bool,
    /// Regular fields; a `host` here replaces HTTP/1.1's own `Host` and is
    /// sent as a `host` field (beside `:authority`) in HTTP/2 and HTTP/3.
    fields: Vec<(String, Vec<u8>)>,
    body: &'static [u8],
    accept: bool,
}

fn f(n: &str, v: &str) -> (String, Vec<u8>) {
    (n.to_string(), v.as_bytes().to_vec())
}

fn cases() -> Vec<Case> {
    let c = |name, method, path, fields, body, accept| Case {
        name,
        method,
        authority: "a.test",
        path,
        absolute: false,
        fields,
        body,
        accept,
    };
    let many = |n: usize| {
        (0..n)
            .map(|i| f(&format!("x-f{i}"), "v"))
            .collect::<Vec<_>>()
    };
    vec![
        c(
            "get",
            "GET",
            Some("/a?b=1"),
            vec![f("x-one", "1")],
            b"",
            true,
        ),
        c(
            "post with a body",
            "POST",
            Some("/p"),
            vec![f("content-length", "5")],
            b"hello",
            true,
        ),
        c(
            "content-length list of one value",
            "POST",
            Some("/p"),
            vec![f("content-length", "5, 5")],
            b"hello",
            true,
        ),
        c(
            "conflicting content-length",
            "POST",
            Some("/p"),
            vec![f("content-length", "5"), f("content-length", "6")],
            b"hello",
            false,
        ),
        c(
            "content-length not a number",
            "POST",
            Some("/p"),
            vec![f("content-length", "abc")],
            b"",
            false,
        ),
        c(
            "control byte in a value",
            "GET",
            Some("/"),
            vec![("x-a".into(), b"a\x01b".to_vec())],
            b"",
            false,
        ),
        c(
            "space in a field name",
            "GET",
            Some("/"),
            vec![f("bad name", "v")],
            b"",
            false,
        ),
        c(
            "two host fields",
            "GET",
            Some("/"),
            vec![f("host", "a.test"), f("host", "a.test")],
            b"",
            false,
        ),
        Case {
            absolute: true,
            ..c(
                "host differs from the authority",
                "GET",
                Some("/"),
                vec![f("host", "b.test")],
                b"",
                false,
            )
        },
        Case {
            absolute: true,
            ..c(
                "host equals the authority",
                "GET",
                Some("/x"),
                vec![f("host", "a.test")],
                b"",
                true,
            )
        },
        Case {
            authority: "a@b.test",
            ..c(
                "userinfo in the authority",
                "GET",
                Some("/"),
                vec![],
                b"",
                false,
            )
        },
        Case {
            authority: "a.test:99999",
            ..c("port out of range", "GET", Some("/"), vec![], b"", false)
        },
        c(
            "CONNECT with an origin-form target",
            "CONNECT",
            Some("/x"),
            vec![],
            b"",
            false,
        ),
        c("OPTIONS *", "OPTIONS", Some("*"), vec![], b"", true),
        c("GET *", "GET", Some("*"), vec![], b"", false),
        c(
            "TE: trailers",
            "GET",
            Some("/"),
            vec![f("te", "trailers")],
            b"",
            true,
        ),
        c(
            "two cookies",
            "GET",
            Some("/"),
            vec![f("cookie", "a=1"), f("cookie", "b=2")],
            b"",
            true,
        ),
        c(
            "fields up to the limit",
            "GET",
            Some("/"),
            many(19),
            b"",
            true,
        ),
        c("too many fields", "GET", Some("/"), many(21), b"", false),
        c(
            "field section too large",
            "GET",
            Some("/"),
            vec![f("x-big", &"v".repeat(5000))],
            b"",
            false,
        ),
    ]
}

// ---------------------------------------------------------------------------
// HTTP/1.1
// ---------------------------------------------------------------------------

async fn h1_server(rec: Record) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let rec = rec.clone();
            tokio::spawn(async move {
                let (_tx, drain) = tokio::sync::watch::channel(false);
                let cfg = wafi_http::server::h1::ServerConfig::from_limits(&limits());
                let handler =
                    move |req: wafi_http_types::Request<wafi_http::server::h1::ServerBody>| {
                        let rec = rec.clone();
                        async move {
                            record(req, &rec).await;
                            ok()
                        }
                    };
                let _ = wafi_http::server::h1::serve(
                    tcp,
                    wafi_http::buf::ConnBuf::new(),
                    cfg,
                    drain,
                    wafi_http::server::h1::NoopHooks,
                    handler,
                )
                .await;
            });
        }
    });
    addr
}

async fn h1_send(addr: SocketAddr, case: &Case) -> u16 {
    let target = match case.path {
        None => case.authority.to_string(),
        Some(p) if case.absolute => format!("https://{}{p}", case.authority),
        Some(p) => p.to_string(),
    };
    let mut out = format!("{} {target} HTTP/1.1\r\n", case.method).into_bytes();
    if !case.fields.iter().any(|(n, _)| n == "host") {
        out.extend_from_slice(format!("Host: {}\r\n", case.authority).as_bytes());
    }
    for (n, v) in &case.fields {
        out.extend_from_slice(n.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(case.body);
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tcp.write_all(&out).await.unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = match tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut chunk)).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => 0,
            Err(_) => panic!("{}: HTTP/1.1 gave no answer", case.name),
        };
        buf.extend_from_slice(&chunk[..n]);
        if n == 0 || buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let line = String::from_utf8_lossy(&buf);
    line.split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// HTTP/2 (cleartext, prior knowledge, over an in-memory pipe)
// ---------------------------------------------------------------------------

fn raw_frame(ty: u8, fl: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    FrameHeader {
        length: payload.len() as u32,
        frame_type: ty,
        flags: fl,
        stream_id,
    }
    .write(&mut out);
    out.extend_from_slice(payload);
    out
}

fn hpack_literal(out: &mut Vec<u8>, s: &[u8]) {
    let len = s.len();
    if len < 127 {
        out.push(len as u8);
    } else {
        out.push(127);
        let mut rem = len - 127;
        while rem >= 128 {
            out.push((rem as u8 & 0x7f) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(s);
}

/// The fields of a case as HTTP/2 and HTTP/3 send them, pseudo-fields first.
fn h2_fields(case: &Case) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut v = vec![(b":method".to_vec(), case.method.as_bytes().to_vec())];
    if let Some(p) = case.path {
        v.push((b":scheme".to_vec(), b"https".to_vec()));
        v.push((b":path".to_vec(), p.as_bytes().to_vec()));
    }
    v.push((b":authority".to_vec(), case.authority.as_bytes().to_vec()));
    for (n, val) in &case.fields {
        v.push((n.as_bytes().to_vec(), val.clone()));
    }
    v
}

async fn h2_send(rec: Record, case: &Case) -> u16 {
    let (mut client, server_io) = tokio::io::duplex(1 << 20);
    let (_tx, drain) = tokio::sync::watch::channel(false);
    let cfg = wafi_http::server::h2::H2ServerConfig::from_limits(&limits());
    let handler = move |req: wafi_http_types::Request<wafi_http::server::h2::H2RecvBody>| {
        let rec = rec.clone();
        async move {
            record(req, &rec).await;
            ok()
        }
    };
    tokio::spawn(async move {
        let _ = wafi_http::server::h2::serve(
            server_io,
            &[],
            cfg,
            drain,
            wafi_http::server::h2::NoopH2Hooks,
            handler,
        )
        .await;
    });
    let mut out = Vec::new();
    out.extend_from_slice(frame::CONNECTION_PREFACE);
    frame::write_settings(&mut out, &[]);
    let mut block = Vec::new();
    for (n, v) in h2_fields(case) {
        block.push(0x00); // literal without indexing, new name
        hpack_literal(&mut block, &n);
        hpack_literal(&mut block, &v);
    }
    let end_stream = if case.body.is_empty() {
        flags::END_STREAM
    } else {
        0
    };
    out.extend(raw_frame(
        frame_type::HEADERS,
        flags::END_HEADERS | end_stream,
        1,
        &block,
    ));
    if !case.body.is_empty() {
        out.extend(raw_frame(frame_type::DATA, flags::END_STREAM, 1, case.body));
    }
    client.write_all(&out).await.unwrap();
    let mut dec = hpack::Decoder::new();
    loop {
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        match tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut hdr)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return 0,
            Err(_) => panic!("{}: HTTP/2 gave no answer", case.name),
        }
        let h = FrameHeader::parse(&hdr);
        let mut payload = vec![0u8; h.length as usize];
        if client.read_exact(&mut payload).await.is_err() {
            return 0;
        }
        match frame::parse_frame(h, Bytes::from(payload), 1 << 24).unwrap() {
            Frame::Settings { ack: false, .. } => {
                let mut ack = Vec::new();
                frame::write_settings_ack(&mut ack);
                let _ = client.write_all(&ack).await;
            }
            Frame::Headers {
                stream_id: 1,
                header_block,
                ..
            } => {
                let mut fields = Vec::new();
                dec.decode_fields(&header_block, 1 << 20, &mut fields)
                    .unwrap();
                let status = fields.iter().find(|f| &f.name[..] == b":status").unwrap();
                return std::str::from_utf8(&status.value).unwrap().parse().unwrap();
            }
            Frame::RstStream { stream_id: 1, .. } | Frame::GoAway { .. } => return 0,
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP/3
// ---------------------------------------------------------------------------

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

struct H3 {
    addr: SocketAddr,
    cert: rustls::pki_types::CertificateDer<'static>,
    _endpoint: quinn::Endpoint,
}

async fn h3_server(rec: Record) -> H3 {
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
    let ep = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let rec = rec.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let lim: wafi_http::server::h3::LimitsFn = Arc::new(limits);
                let (_tx, drain) = tokio::sync::watch::channel(false);
                let handler = move |req: wafi_http_types::Request<wafi_http::Body>| {
                    let rec = rec.clone();
                    async move {
                        record(req, &rec).await;
                        ok()
                    }
                };
                let _ = wafi_http::server::h3::serve_connection(conn, lim, drain, handler).await;
            });
        }
    });
    H3 {
        addr,
        cert,
        _endpoint: endpoint,
    }
}

async fn h3_send(s: &H3, case: &Case) -> u16 {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(s.cert.clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let conn = endpoint
        .connect(s.addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let mut control = conn.open_uni().await.unwrap();
    let mut c = vec![0x00];
    h3frame::encode_settings(&[], &mut c);
    control.write_all(&c).await.unwrap();
    let fields = h2_fields(case);
    let mut block = Vec::new();
    qpack::encoder::encode(fields.iter().map(|(n, v)| (&n[..], &v[..])), &mut block);
    let mut out = Vec::new();
    h3frame::encode_header(h3frame::ty::HEADERS, block.len() as u64, &mut out);
    out.extend_from_slice(&block);
    if !case.body.is_empty() {
        h3frame::encode_header(h3frame::ty::DATA, case.body.len() as u64, &mut out);
        out.extend_from_slice(case.body);
    }
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let _ = send.write_all(&out).await;
    let _ = send.finish();
    let mut buf = Vec::new();
    let status = loop {
        match tokio::time::timeout(Duration::from_secs(5), recv.read_chunk(65536, true)).await {
            Ok(Ok(Some(chunk))) => buf.extend_from_slice(&chunk.bytes),
            Ok(Ok(None)) => break None,
            Ok(Err(_)) => break Some(0),
            Err(_) => panic!("{}: HTTP/3 gave no answer", case.name),
        }
    };
    let status = status.unwrap_or_else(|| {
        let Some(h) = h3frame::decode_header(&buf) else {
            return 0;
        };
        let block = Bytes::copy_from_slice(&buf[h.header_len..h.header_len + h.len as usize]);
        let fields = qpack::decoder::decode(&block, 1 << 20).unwrap();
        std::str::from_utf8(&fields[0].value)
            .unwrap()
            .parse()
            .unwrap()
    });
    conn.close(0u32.into(), b"");
    endpoint.wait_idle().await;
    status
}

// ---------------------------------------------------------------------------

#[tokio::test]
async fn every_version_accepts_and_refuses_alike() {
    let (r1, r2, r3): (Record, Record, Record) = Default::default();
    let a1 = h1_server(r1.clone()).await;
    let s3 = h3_server(r3.clone()).await;
    let mut failures = Vec::new();
    for case in cases() {
        for r in [&r1, &r2, &r3] {
            *r.lock().unwrap() = None;
        }
        let st = [
            h1_send(a1, &case).await,
            h2_send(r2.clone(), &case).await,
            h3_send(&s3, &case).await,
        ];
        let seen = [
            r1.lock().unwrap().clone(),
            r2.lock().unwrap().clone(),
            r3.lock().unwrap().clone(),
        ];
        let accepted: Vec<bool> = st
            .iter()
            .zip(&seen)
            .map(|(s, r)| *s == 200 && r.is_some())
            .collect();
        if accepted.iter().any(|&a| a != case.accept) {
            failures.push(format!(
                "{}: expected {}, got statuses h1/h2/h3 {st:?}",
                case.name,
                if case.accept { "accept" } else { "refuse" },
            ));
            continue;
        }
        if case.accept && (seen[0] != seen[1] || seen[1] != seen[2]) {
            failures.push(format!(
                "{}: requests differ:\n h1 {:?}\n h2 {:?}\n h3 {:?}",
                case.name, seen[0], seen[1], seen[2]
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases:\n{}",
        failures.len(),
        cases().len(),
        failures.join("\n")
    );
}
