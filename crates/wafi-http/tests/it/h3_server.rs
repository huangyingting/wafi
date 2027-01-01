//! The HTTP/3 server (`wafi_http::server::h3`) against a raw QUIC client
//! that writes frames byte by byte: the protocol errors RFC 9114 and
//! RFC 9204 require (the cases h3spec checks), and a plain request.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use wafi_http::proto::h3::code::*;
use wafi_http::proto::h3::frame::{self, ty};
use wafi_http::proto::h3::qpack;
use wafi_http::server::h3;

struct Server {
    addr: SocketAddr,
    served: Arc<AtomicUsize>,
    cert: rustls::pki_types::CertificateDer<'static>,
    _endpoint: quinn::Endpoint,
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

async fn server() -> Server {
    server_asked(Arc::new(h3::Pressure::default)).await
}

/// [`server`], doing what `pressure` asks.
async fn server_asked(pressure: h3::PressureFn) -> Server {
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
    let served = Arc::new(AtomicUsize::new(0));
    let (ep, count) = (endpoint.clone(), served.clone());
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let (count, pressure) = (count.clone(), pressure.clone());
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let limits: h3::LimitsFn = Arc::new(|| h3::Limits {
                    max_field_section_size: 16 * 1024,
                    header_read_timeout: Duration::from_secs(5),
                    body_read_idle: Duration::from_secs(5),
                    send_timeout: Duration::from_secs(5),
                    idle_timeout: Duration::from_secs(30),
                    ..h3::Limits::default()
                });
                let (_tx, drain) = tokio::sync::watch::channel(false);
                let handler = move |req: wafi_http_types::Request<wafi_http::Body>| {
                    count.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let path = req.uri().path().to_string();
                        wafi_http_types::Response::builder()
                            .status(200)
                            .header("x-path", path)
                            .body(wafi_http::Body::from("hello"))
                            .unwrap()
                    }
                };
                let refused = Arc::new(|_| {});
                let _ = h3::serve_connection_with(conn, limits, drain, handler, refused, pressure)
                    .await;
                drop(_tx);
            });
        }
    });
    Server {
        addr,
        served,
        cert,
        _endpoint: endpoint,
    }
}

async fn connect(s: &Server) -> (quinn::Endpoint, quinn::Connection) {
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
    (endpoint, conn)
}

/// Open the client's control stream with an empty SETTINGS, then `extra`.
async fn control(conn: &quinn::Connection, extra: &[u8]) -> quinn::SendStream {
    let mut send = conn.open_uni().await.unwrap();
    let mut out = vec![0x00];
    frame::encode_settings(&[], &mut out);
    out.extend_from_slice(extra);
    send.write_all(&out).await.unwrap();
    send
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

/// Send `bytes` on a new request stream and read the answer: the status of
/// a response, or the code the stream was reset with.
async fn exchange(conn: &quinn::Connection, bytes: &[u8]) -> Result<(u16, Vec<u8>), u64> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    // The server may stop reading early (431): the write may fail then.
    let _ = send.write_all(bytes).await;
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
    let h = frame::decode_header(&buf).unwrap();
    assert_eq!(h.ty, ty::HEADERS);
    let block = Bytes::copy_from_slice(&buf[h.header_len..h.header_len + h.len as usize]);
    let fields = qpack::decoder::decode(&block, 1 << 20).unwrap();
    let status = std::str::from_utf8(&fields[0].value)
        .unwrap()
        .parse()
        .unwrap();
    let mut body = Vec::new();
    let mut rest = &buf[h.header_len + h.len as usize..];
    while let Some(d) = frame::decode_header(rest) {
        let end = d.header_len + d.len as usize;
        if d.ty == ty::DATA {
            body.extend_from_slice(&rest[d.header_len..end]);
        }
        rest = &rest[end..];
    }
    Ok((status, body))
}

/// The code the server closed the connection with.
async fn closed_with(conn: &quinn::Connection) -> u64 {
    match tokio::time::timeout(Duration::from_secs(5), conn.closed()).await {
        Ok(quinn::ConnectionError::ApplicationClosed(c)) => c.error_code.into_inner(),
        Ok(other) => panic!("closed otherwise: {other}"),
        Err(_) => panic!("connection not closed"),
    }
}

fn request_bytes(fields: &[(&[u8], Vec<u8>)]) -> Vec<u8> {
    let f: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (*n, &v[..])).collect();
    headers_frame(&f)
}

#[tokio::test]
async fn a_request_is_served() {
    let s = server().await;
    let (_ep, conn) = connect(&s).await;
    let _ctrl = control(&conn, &[]).await;
    let (status, body) = exchange(&conn, &request_bytes(&get(b"/hello")))
        .await
        .unwrap();
    assert_eq!((status, &body[..]), (200, &b"hello"[..]));
    // TE: trailers is allowed.
    let mut f = get(b"/te");
    f.push((b"te", b"trailers".to_vec()));
    assert_eq!(exchange(&conn, &request_bytes(&f)).await.unwrap().0, 200);
}

#[tokio::test]
async fn malformed_requests_are_stream_errors_and_not_served() {
    let s = server().await;
    let (_ep, conn) = connect(&s).await;
    let _ctrl = control(&conn, &[]).await;
    for (name, value) in [
        (&b"connection"[..], &b"close"[..]),
        (b"keep-alive", b"1"),
        (b"proxy-connection", b"1"),
        (b"transfer-encoding", b"chunked"),
        (b"upgrade", b"websocket"),
        (b"te", b"gzip"),
    ] {
        let mut f = get(b"/");
        f.push((name, value.to_vec()));
        assert_eq!(
            exchange(&conn, &request_bytes(&f)).await,
            Err(H3_MESSAGE_ERROR),
            "{name:?}"
        );
    }
    // Pseudo-fields: duplicated, missing, after a field.
    let mut dup = get(b"/");
    dup.push((b":path", b"/".to_vec()));
    assert_eq!(
        exchange(&conn, &request_bytes(&dup)).await,
        Err(H3_MESSAGE_ERROR)
    );
    let missing = vec![(&b":method"[..], b"GET".to_vec())];
    assert_eq!(
        exchange(&conn, &request_bytes(&missing)).await,
        Err(H3_MESSAGE_ERROR)
    );
    // :method, :scheme https and :path, but no :authority or Host (h3spec).
    let mut no_authority = get(b"/");
    no_authority.retain(|(n, _)| *n != b":authority");
    assert_eq!(
        exchange(&conn, &request_bytes(&no_authority)).await,
        Err(H3_MESSAGE_ERROR)
    );
    assert_eq!(s.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn data_before_headers_closes_the_connection() {
    let s = server().await;
    let (_ep, conn) = connect(&s).await;
    let _ctrl = control(&conn, &[]).await;
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    let mut out = Vec::new();
    frame::encode_header(ty::DATA, 1, &mut out);
    out.push(b'x');
    send.write_all(&out).await.unwrap();
    assert_eq!(closed_with(&conn).await, H3_FRAME_UNEXPECTED);
}

async fn control_case(extra_after_settings: Option<&[u8]>, raw: Option<&[u8]>) -> u64 {
    let s = server().await;
    let (_ep, conn) = connect(&s).await;
    let mut send = conn.open_uni().await.unwrap();
    match (extra_after_settings, raw) {
        (Some(extra), _) => {
            let mut out = vec![0x00];
            frame::encode_settings(&[], &mut out);
            out.extend_from_slice(extra);
            send.write_all(&out).await.unwrap();
        }
        (None, Some(raw)) => send.write_all(raw).await.unwrap(),
        _ => unreachable!(),
    }
    let code = closed_with(&conn).await;
    drop(send);
    code
}

#[tokio::test]
async fn control_stream_rules() {
    // MAX_PUSH_ID before SETTINGS.
    assert_eq!(
        control_case(None, Some(&[0x00, 0x0d, 0x01, 0x00])).await,
        H3_MISSING_SETTINGS
    );
    // DATA, HEADERS, a second SETTINGS on the control stream.
    assert_eq!(
        control_case(Some(&[0x00, 0x00]), None).await,
        H3_FRAME_UNEXPECTED
    );
    assert_eq!(
        control_case(Some(&[0x01, 0x00]), None).await,
        H3_FRAME_UNEXPECTED
    );
    assert_eq!(
        control_case(Some(&[0x04, 0x00]), None).await,
        H3_FRAME_UNEXPECTED
    );
    // SETTINGS cut inside a pair; HTTP/2 setting; a repeated identifier.
    assert_eq!(
        control_case(None, Some(&[0x00, 0x04, 0x01, 0x01])).await,
        H3_FRAME_ERROR
    );
    assert_eq!(
        control_case(None, Some(&[0x00, 0x04, 0x02, 0x02, 0x00])).await,
        H3_SETTINGS_ERROR
    );
    assert_eq!(
        control_case(
            None,
            Some(&[0x00, 0x04, 0x06, 0x40, 0x40, 0x00, 0x40, 0x40, 0x00])
        )
        .await,
        H3_SETTINGS_ERROR
    );
    // CANCEL_PUSH for a push ID never allowed; MAX_PUSH_ID going down.
    assert_eq!(
        control_case(Some(&[0x03, 0x01, 0x00]), None).await,
        H3_ID_ERROR
    );
    assert_eq!(
        control_case(Some(&[0x0d, 0x01, 0x05, 0x0d, 0x01, 0x03]), None).await,
        H3_ID_ERROR
    );
    // GOAWAY going up; MAX_PUSH_ID with an octet too many.
    assert_eq!(
        control_case(Some(&[0x07, 0x01, 0x00, 0x07, 0x01, 0x04]), None).await,
        H3_ID_ERROR
    );
    assert_eq!(
        control_case(Some(&[0x0d, 0x02, 0x05, 0x00]), None).await,
        H3_FRAME_ERROR
    );
    // A GOAWAY claiming 2^30 octets is refused before any is read.
    assert_eq!(
        control_case(
            Some(&[0x07, 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00]),
            None
        )
        .await,
        H3_EXCESSIVE_LOAD
    );
}

#[tokio::test]
async fn a_long_unknown_frame_on_the_control_stream_is_ignored() {
    let s = server().await;
    let (_ep, conn) = connect(&s).await;
    let mut extra = Vec::new();
    frame::encode_header(0x21, 40_000, &mut extra);
    extra.extend(std::iter::repeat_n(0u8, 40_000));
    let _ctrl = control(&conn, &extra).await;
    let (status, _) = exchange(&conn, &request_bytes(&get(b"/"))).await.unwrap();
    assert_eq!(status, 200);
}

#[tokio::test]
async fn critical_streams_and_qpack_streams() {
    // Closing the control stream.
    {
        let s = server().await;
        let (_ep, conn) = connect(&s).await;
        let mut ctrl = control(&conn, &[]).await;
        ctrl.finish().unwrap();
        assert_eq!(closed_with(&conn).await, H3_CLOSED_CRITICAL_STREAM);
    }
    // A second control stream; a push stream from the client.
    for second in [0x00u8, 0x01] {
        let s = server().await;
        let (_ep, conn) = connect(&s).await;
        let _ctrl = control(&conn, &[]).await;
        let mut other = conn.open_uni().await.unwrap();
        let mut out = vec![second];
        if second == 0x00 {
            frame::encode_settings(&[], &mut out);
        }
        other.write_all(&out).await.unwrap();
        assert_eq!(
            closed_with(&conn).await,
            H3_STREAM_CREATION_ERROR,
            "{second}"
        );
    }
    // Encoder stream: capacity over the limit; closed; cut inside an
    // instruction. Decoder stream: Insert Count Increment 0; closed.
    let cases: [(&[u8], bool, u64); 5] = [
        (
            &[0x02, 0x3f, 0xe1, 0xc7, 0xaf, 0xa0, 0x25],
            false,
            QPACK_ENCODER_STREAM_ERROR,
        ),
        (&[0x02], true, H3_CLOSED_CRITICAL_STREAM),
        (&[0x02, 0x3f], true, H3_CLOSED_CRITICAL_STREAM),
        (&[0x03, 0x00], false, QPACK_DECODER_STREAM_ERROR),
        (&[0x03], true, H3_CLOSED_CRITICAL_STREAM),
    ];
    for (bytes, finish, want) in cases {
        let s = server().await;
        let (_ep, conn) = connect(&s).await;
        let _ctrl = control(&conn, &[]).await;
        let mut st = conn.open_uni().await.unwrap();
        st.write_all(bytes).await.unwrap();
        if finish {
            st.finish().unwrap();
        }
        assert_eq!(closed_with(&conn).await, want, "{bytes:?}");
    }
}

#[tokio::test]
async fn qpack_errors_close_the_connection() {
    for block in [
        &[0x00u8, 0x00, 0xff, 0x24][..],             // static index 99
        &[0x00, 0x00, 0x80],                         // dynamic index 0
        &[0x00, 0x00, 0x5f, 0x1d, 0x05, b'a', b'b'], // cut short
        &[0x00, 0x00, 0x5f, 0x1d, 0x81, 0x00],       // bad Huffman padding
    ] {
        let s = server().await;
        let (_ep, conn) = connect(&s).await;
        let _ctrl = control(&conn, &[]).await;
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        let mut out = Vec::new();
        frame::encode_header(ty::HEADERS, block.len() as u64, &mut out);
        out.extend_from_slice(block);
        send.write_all(&out).await.unwrap();
        let _ = send.finish();
        assert_eq!(
            closed_with(&conn).await,
            QPACK_DECOMPRESSION_FAILED,
            "{block:?}"
        );
    }
}

#[tokio::test]
async fn cancel_push_on_a_request_stream_is_unexpected() {
    let s = server().await;
    let (_ep, conn) = connect(&s).await;
    let _ctrl = control(&conn, &[]).await;
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(&[0x03, 0x01, 0x00]).await.unwrap();
    assert_eq!(closed_with(&conn).await, H3_FRAME_UNEXPECTED);
}

#[tokio::test]
async fn oversized_header_sections_get_431() {
    let s = server().await;
    let (_ep, conn) = connect(&s).await;
    let _ctrl = control(&conn, &[]).await;
    let mut f = get(b"/");
    f.push((b"x-big", vec![b'a'; 20_000]));
    let (status, _) = exchange(&conn, &request_bytes(&f)).await.unwrap();
    assert_eq!(status, 431);
    assert_eq!(s.served.load(Ordering::SeqCst), 0);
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

#[tokio::test]
async fn control_stream_open_timeout_closes_stalled_client() {
    let (addr, cert, _ep, _drain) = custom_server(
        h3::Limits {
            max_field_section_size: 16 * 1024,
            header_read_timeout: Duration::from_millis(150),
            body_read_idle: Duration::from_secs(5),
            send_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(30),
            ..h3::Limits::default()
        },
        |_req| async move { wafi_http_types::Response::new(wafi_http::Body::empty()) },
    )
    .await;

    // Client advertises zero peer unidirectional stream credit so `conn.open_uni()`
    // on the server would block indefinitely without a startup timeout.
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_uni_streams(0u32.into());
    let (_cep, conn) = connect_with_transport(addr, cert, transport).await;

    tokio::time::timeout(Duration::from_secs(2), conn.closed())
        .await
        .expect("server must time out and close stalled open_uni startup");
}

#[tokio::test]
async fn rapid_reset_and_control_flood_close_with_excessive_load() {
    // 1. Rapid-reset / malformed request flood (>100 stream resets).
    {
        let s = server().await;
        let (_ep, conn) = connect(&s).await;
        let _ctrl = control(&conn, &[]).await;
        let bad_fields = vec![(&b":method"[..], b"GET".to_vec())];
        let bad_bytes = request_bytes(&bad_fields);
        for _ in 0..130 {
            let Ok((mut send, _recv)) = conn.open_bi().await else {
                break;
            };
            let _ = send.write_all(&bad_bytes).await;
            let _ = send.finish();
        }
        assert_eq!(closed_with(&conn).await, H3_EXCESSIVE_LOAD);
    }

    // 2. Control-stream unknown-frame flood (>500 frames).
    {
        let s = server().await;
        let (_ep, conn) = connect(&s).await;
        let mut flood = Vec::with_capacity(600 * 2);
        for _ in 0..600 {
            frame::encode_header(0x21, 0, &mut flood);
        }
        let _ctrl = control(&conn, &flood).await;
        assert_eq!(closed_with(&conn).await, H3_EXCESSIVE_LOAD);
    }
}

#[tokio::test]
async fn stop_sending_cancels_inflight_handler() {
    let started = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(tokio::sync::Notify::new());
    let started_h = started.clone();
    let dropped_h = dropped.clone();

    struct DropNotify(Arc<tokio::sync::Notify>);
    impl Drop for DropNotify {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }

    let (addr, cert, _ep, _drain) = custom_server(
        h3::Limits {
            max_field_section_size: 16 * 1024,
            header_read_timeout: Duration::from_secs(5),
            body_read_idle: Duration::from_secs(5),
            send_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(30),
            ..h3::Limits::default()
        },
        move |_req| {
            let started = started_h.clone();
            let dropped = dropped_h.clone();
            async move {
                let _guard = DropNotify(dropped);
                started.notify_one();
                tokio::time::sleep(Duration::from_secs(30)).await;
                wafi_http_types::Response::new(wafi_http::Body::empty())
            }
        },
    )
    .await;

    let (_cep, conn) = connect_with_transport(addr, cert, quinn::TransportConfig::default()).await;
    let _ctrl = control(&conn, &[]).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&request_bytes(&get(b"/slow")))
        .await
        .unwrap();
    send.finish().unwrap();

    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("handler started");
    recv.stop(quinn::VarInt::from_u32(H3_REQUEST_CANCELLED as u32))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), dropped.notified())
        .await
        .expect("STOP_SENDING must cancel in-flight handler promptly");
}

#[tokio::test]
async fn streaming_post_dispatches_without_blocking_on_first_chunk() {
    let (addr, cert, _ep, _drain) = custom_server(
        h3::Limits {
            max_field_section_size: 16 * 1024,
            header_read_timeout: Duration::from_secs(5),
            body_read_idle: Duration::from_secs(5),
            send_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(30),
            ..h3::Limits::default()
        },
        |_req| async move {
            wafi_http_types::Response::builder()
                .status(401)
                .body(wafi_http::Body::from("denied"))
                .unwrap()
        },
    )
    .await;

    let (_cep, conn) = connect_with_transport(addr, cert, quinn::TransportConfig::default()).await;
    let _ctrl = control(&conn, &[]).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let post = vec![
        (&b":method"[..], b"POST".to_vec()),
        (b":scheme", b"https".to_vec()),
        (b":authority", b"localhost".to_vec()),
        (b":path", b"/upload".to_vec()),
    ];
    // Send HEADERS WITHOUT FIN or DATA: server must dispatch immediately
    // rather than blocking for `body_read_idle` (5s).
    let t0 = std::time::Instant::now();
    send.write_all(&request_bytes(&post)).await.unwrap();
    let mut buf = Vec::new();
    while let Some(c) = tokio::time::timeout(Duration::from_secs(2), recv.read_chunk(65536, true))
        .await
        .expect("early handler response must arrive well before body_read_idle")
        .unwrap()
    {
        buf.extend_from_slice(&c.bytes);
    }
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "dispatch stalled waiting for first body chunk: {:?}",
        t0.elapsed()
    );
    let h = frame::decode_header(&buf).unwrap();
    let block = Bytes::copy_from_slice(&buf[h.header_len..h.header_len + h.len as usize]);
    let fields = qpack::decoder::decode(&block, 1 << 20).unwrap();
    assert_eq!(fields[0].value.as_ref(), b"401");
    drop(send);
}

#[tokio::test]
async fn options_asterisk_preserves_authority_in_host() {
    let (addr, cert, _ep, _drain) = custom_server(
        h3::Limits {
            max_field_section_size: 16 * 1024,
            header_read_timeout: Duration::from_secs(5),
            body_read_idle: Duration::from_secs(5),
            send_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(30),
            ..h3::Limits::default()
        },
        |req| async move {
            let host = req
                .headers()
                .get(wafi_http_types::header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            wafi_http_types::Response::builder()
                .status(200)
                .body(wafi_http::Body::from(host))
                .unwrap()
        },
    )
    .await;

    let (_cep, conn) = connect_with_transport(addr, cert, quinn::TransportConfig::default()).await;
    let _ctrl = control(&conn, &[]).await;
    let opt = vec![
        (&b":method"[..], b"OPTIONS".to_vec()),
        (b":scheme", b"https".to_vec()),
        (b":authority", b"tenant.example".to_vec()),
        (b":path", b"*".to_vec()),
    ];
    let (status, body) = exchange(&conn, &request_bytes(&opt)).await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"tenant.example");
}

fn data_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    frame::encode_header(ty::DATA, payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

/// A body that disagrees with `Content-Length`, or malformed trailers, is a
/// stream error H3_MESSAGE_ERROR on both directions (RFC 9114 §4.1.2), as
/// HTTP/2's RST_STREAM PROTOCOL_ERROR is: not a 400, not a handler's
/// answer, and the bytes past `Content-Length` never reach the handler
/// (an HTTP/3 -> HTTP/1.1 proxy would write them after the request).
#[tokio::test]
async fn body_and_content_length_disagreeing_is_a_stream_error() {
    let bodies = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let seen = bodies.clone();
    let (addr, cert, _ep, _drain) = custom_server(
        h3::Limits {
            max_field_section_size: 16 * 1024,
            header_read_timeout: Duration::from_secs(5),
            body_read_idle: Duration::from_secs(5),
            send_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(30),
            ..h3::Limits::default()
        },
        move |req: wafi_http_types::Request<wafi_http::Body>| {
            let seen = seen.clone();
            // A proxy: read the whole body, then answer.
            async move {
                match wafi_http::body::to_bytes(req.into_body(), 1 << 20).await {
                    Ok(b) => {
                        seen.lock().unwrap().push(b.to_vec());
                        wafi_http_types::Response::new(wafi_http::Body::from("ok"))
                    }
                    Err(_) => wafi_http_types::Response::builder()
                        .status(502)
                        .body(wafi_http::Body::empty())
                        .unwrap(),
                }
            }
        },
    )
    .await;
    let (_cep, conn) = connect_with_transport(addr, cert, quinn::TransportConfig::default()).await;
    let _ctrl = control(&conn, &[]).await;
    let post = |cl: &str| {
        let mut f = get(b"/p");
        f[0].1 = b"POST".to_vec();
        f.push((b"content-length", cl.as_bytes().to_vec()));
        request_bytes(&f)
    };
    let hidden = b"GET /s HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let mut trailers = Vec::new();
    {
        let mut block = Vec::new();
        qpack::encoder::encode([(&b"transfer-encoding"[..], &b"chunked"[..])], &mut block);
        frame::encode_header(ty::HEADERS, block.len() as u64, &mut trailers);
        trailers.extend_from_slice(&block);
    }
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("no body, Content-Length 5", post("5")),
        ("body longer, one frame", {
            let mut b = post("5");
            b.extend(data_frame(&[&b"hello"[..], hidden].concat()));
            b
        }),
        ("body longer, two frames", {
            let mut b = post("5");
            b.extend(data_frame(b"hello"));
            b.extend(data_frame(hidden));
            b
        }),
        ("body shorter", {
            let mut b = post("10");
            b.extend(data_frame(b"hello"));
            b
        }),
        ("connection-specific trailer", {
            let mut b = post("5");
            b.extend(data_frame(b"hello"));
            b.extend_from_slice(&trailers);
            b
        }),
    ];
    for (what, bytes) in cases {
        assert_eq!(
            exchange(&conn, &bytes).await,
            Err(H3_MESSAGE_ERROR),
            "{what}"
        );
    }
    // The control: a body of the declared length is served.
    let mut ok = post("5");
    ok.extend(data_frame(b"hello"));
    assert_eq!(exchange(&conn, &ok).await.unwrap(), (200, b"ok".to_vec()));
    let bodies = bodies.lock().unwrap();
    assert!(
        bodies.iter().all(|b| b == b"hello"),
        "a handler read past Content-Length: {bodies:?}"
    );
}

/// Send a POST's headers and `pieces` of its body, `gap` apart, without
/// ending the stream; the status and body of the answer.
async fn unfinished_post(conn: &quinn::Connection, pieces: usize, gap: Duration) -> (u16, String) {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut fields = get(b"/upload");
    fields[0].1 = b"POST".to_vec();
    send.write_all(&request_bytes(&fields)).await.unwrap();
    let writer = tokio::spawn(async move {
        let mut data = Vec::new();
        frame::encode_header(ty::DATA, 1, &mut data);
        data.push(b'x');
        for _ in 0..pieces {
            if send.write_all(&data).await.is_err() {
                return send;
            }
            tokio::time::sleep(gap).await;
        }
        // Held open: the body never ends.
        send
    });
    let mut answer = Vec::new();
    while let Some(chunk) =
        tokio::time::timeout(Duration::from_secs(5), recv.read_chunk(4096, true))
            .await
            .expect("an answer before the body ends")
            .unwrap()
    {
        answer.extend_from_slice(&chunk.bytes);
    }
    writer.abort();
    let head = frame::decode_header(&answer).unwrap();
    let block = &answer[head.header_len..head.header_len + head.len as usize];
    let fields = qpack::decoder::decode(&Bytes::copy_from_slice(block), 1 << 20).unwrap();
    let status = std::str::from_utf8(&fields[0].value)
        .unwrap()
        .parse()
        .unwrap();
    let rest = &answer[head.header_len + head.len as usize..];
    (status, String::from_utf8_lossy(rest).into_owned())
}

#[tokio::test]
async fn a_request_body_that_stalls_is_cut_off() {
    use wafi_http_types::body::util::BodyExt;
    let limits = h3::Limits {
        body_read_idle: Duration::from_millis(300),
        ..h3::Limits::default()
    };
    let (addr, cert, _endpoint, _drain) = custom_server(
        limits,
        |req: wafi_http_types::Request<wafi_http::Body>| async {
            let (status, text) = match req.into_body().collect().await {
                Ok(body) => (200, body.to_bytes().len().to_string()),
                Err(e) => (408, e.to_string()),
            };
            wafi_http_types::Response::builder()
                .status(status)
                .body(wafi_http::Body::from(text))
                .unwrap()
        },
    )
    .await;
    let (_ep, conn) = connect_with_transport(addr, cert, quinn::TransportConfig::default()).await;
    let _ctrl = control(&conn, &[]).await;
    let (status, why) = unfinished_post(&conn, 1, Duration::ZERO).await;
    assert_eq!(status, 408);
    assert!(why.contains("read idle timeout"), "{why}");
}

#[tokio::test]
async fn a_steady_upload_may_take_longer_than_any_one_wait() {
    use wafi_http_types::body::util::BodyExt;
    let limits = h3::Limits {
        body_read_idle: Duration::from_millis(500),
        ..h3::Limits::default()
    };
    let (addr, cert, _endpoint, _drain) = custom_server(
        limits,
        |req: wafi_http_types::Request<wafi_http::Body>| async {
            let (status, text) = match req.into_body().collect().await {
                Ok(body) => (200, body.to_bytes().len().to_string()),
                Err(e) => (408, e.to_string()),
            };
            wafi_http_types::Response::builder()
                .status(status)
                .body(wafi_http::Body::from(text))
                .unwrap()
        },
    )
    .await;
    let (_ep, conn) = connect_with_transport(addr, cert, quinn::TransportConfig::default()).await;
    let _ctrl = control(&conn, &[]).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut fields = get(b"/upload");
    fields[0].1 = b"POST".to_vec();
    send.write_all(&request_bytes(&fields)).await.unwrap();
    for _ in 0..20 {
        send.write_all(&data_frame(b"x")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    send.finish().unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(4096))
        .await
        .unwrap()
        .unwrap();
    assert!(
        answer.ends_with(b"20"),
        "{}",
        String::from_utf8_lossy(&answer)
    );
}

#[tokio::test]
async fn an_idle_connection_is_closed() {
    let limits = h3::Limits {
        idle_timeout: Duration::from_millis(300),
        ..h3::Limits::default()
    };
    let (addr, cert, _endpoint, _drain) = custom_server(limits, |_| async {
        wafi_http_types::Response::new(wafi_http::Body::from("ok"))
    })
    .await;
    let (_ep, conn) = connect_with_transport(addr, cert, quinn::TransportConfig::default()).await;
    let _ctrl = control(&conn, &[]).await;
    assert_eq!(
        exchange(&conn, &request_bytes(&get(b"/"))).await.unwrap().0,
        200
    );
    let started = std::time::Instant::now();
    // H3_NO_ERROR.
    assert_eq!(closed_with(&conn).await, 0x100);
    assert!(started.elapsed() >= Duration::from_millis(200));
}

fn capped(max_requests: u64, max_age: Duration) -> h3::Limits {
    h3::Limits {
        max_requests_per_connection: max_requests,
        max_connection_age: max_age,
        ..h3::Limits::default()
    }
}

#[tokio::test]
async fn request_and_age_caps_send_goaway_and_close() {
    for (limits, requests) in [
        (capped(2, Duration::ZERO), 2),
        (capped(0, Duration::from_millis(300)), 1),
    ] {
        let (addr, cert, _ep, _drain) = custom_server(limits, |_req| async {
            wafi_http_types::Response::new(wafi_http::Body::from("ok"))
        })
        .await;
        let (_cep, conn) =
            connect_with_transport(addr, cert, quinn::TransportConfig::default()).await;
        let _ctrl = control(&conn, &[]).await;
        for _ in 0..requests {
            assert_eq!(
                exchange(&conn, &request_bytes(&get(b"/"))).await,
                Ok((200, b"ok".to_vec()))
            );
        }
        assert_eq!(closed_with(&conn).await, H3_NO_ERROR);
    }
}

#[tokio::test]
async fn early_hints_go_ahead_of_the_response() {
    let limits = h3::Limits {
        early_hints: true,
        ..h3::Limits::default()
    };
    let (addr, cert, _ep, _drain) = custom_server(limits, |req| async move {
        let mut interim = wafi_http_types::HeaderMap::new();
        interim.insert(
            "link",
            wafi_http_types::HeaderValue::from_static("</a.css>; rel=preload"),
        );
        req.extensions()
            .get::<wafi_http::early_hints::EarlyHints>()
            .expect("offered")
            .send(&interim);
        wafi_http_types::Response::new(wafi_http::Body::from("done"))
    })
    .await;
    let (_cep, conn) = connect_with_transport(addr, cert, quinn::TransportConfig::default()).await;
    let _ctrl = control(&conn, &[]).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&request_bytes(&get(b"/"))).await.unwrap();
    send.finish().unwrap();
    let all = recv.read_to_end(4096).await.unwrap();
    let mut rest = &all[..];
    let mut statuses = Vec::new();
    while let Some(d) = frame::decode_header(rest) {
        let end = d.header_len + d.len as usize;
        if d.ty == ty::HEADERS {
            let block = Bytes::copy_from_slice(&rest[d.header_len..end]);
            let fields = qpack::decoder::decode(&block, 4096).unwrap();
            statuses.push(String::from_utf8_lossy(&fields[0].value).into_owned());
        }
        rest = &rest[end..];
    }
    assert_eq!(statuses, ["103", "200"]);
}

#[tokio::test]
async fn an_overloaded_server_refuses_requests_and_closes_connections() {
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let close = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (r, c) = (refuse.clone(), close.clone());
    let s = server_asked(Arc::new(move || h3::Pressure {
        close: c.load(Ordering::SeqCst),
        refuse: r.load(Ordering::SeqCst),
    }))
    .await;
    let (_ep, conn) = connect(&s).await;
    let _ctrl = control(&conn, &[]).await;
    let ask = |path: &'static [u8]| {
        let conn = conn.clone();
        async move { exchange(&conn, &request_bytes(&get(path))).await }
    };
    assert_eq!(ask(b"/").await.unwrap().0, 200);
    refuse.store(true, Ordering::SeqCst);
    assert_eq!(ask(b"/shed").await.unwrap_err(), H3_REQUEST_REJECTED);
    refuse.store(false, Ordering::SeqCst);
    assert_eq!(ask(b"/").await.unwrap().0, 200);
    assert_eq!(s.served.load(Ordering::SeqCst), 2);
    // Asked to close: the request is served, then the connection ends.
    close.store(true, Ordering::SeqCst);
    assert_eq!(ask(b"/last").await.unwrap().0, 200);
    assert_eq!(closed_with(&conn).await, H3_NO_ERROR);
}
