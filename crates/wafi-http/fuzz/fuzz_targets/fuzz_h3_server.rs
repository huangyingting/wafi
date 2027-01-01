//! The HTTP/3 server driver (`server::h3::serve_connection`) over QUIC on
//! the loopback, a client that writes streams byte by byte. Input: flags
//! (bit 0: a control stream with empty SETTINGS first), then streams (a
//! kind, a length in two bytes, the bytes):
//!
//! - 0: a request stream holding the bytes, then finished;
//! - 1: the same, left open;
//! - 2: a unidirectional stream holding the bytes;
//! - 3: a request stream starting with a HEADERS frame of the lines
//!   `name NUL value LF` before the first empty one, then the rest as
//!   frames, finished.
//!
//! No panic (libFuzzer's panic hook aborts on one in any task), and the
//! server's connection task ends once the client closes.
#![no_main]

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use wafi_http::Body;
use wafi_http::proto::h3::frame::{self, ty};
use wafi_http::proto::h3::qpack;
use wafi_http::server::h3;
use wafi_http_types::Response;
use wafi_http_types::body::util::BodyExt;

struct Setup {
    runtime: Runtime,
    client: quinn::Endpoint,
    addr: std::net::SocketAddr,
    done: tokio::sync::Mutex<mpsc::UnboundedReceiver<()>>,
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn setup() -> &'static Setup {
    static SETUP: OnceLock<Setup> = OnceLock::new();
    SETUP.get_or_init(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let (addr, client, done) = runtime.block_on(async {
            let generated =
                rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            let cert = generated.cert.der().clone();
            let key: rustls::pki_types::PrivateKeyDer<'static> =
                rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der())
                    .into();
            let mut tls = rustls::ServerConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.clone()], key)
                .unwrap();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
            let server = quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(Arc::new(quic)),
                "127.0.0.1:0".parse().unwrap(),
            )
            .unwrap();
            let addr = server.local_addr().unwrap();
            let (done_tx, done) = mpsc::unbounded_channel();
            tokio::spawn(accept(server, done_tx));

            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert).unwrap();
            let mut tls = rustls::ClientConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
            let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
            (addr, client, done)
        });
        Setup {
            runtime,
            client,
            addr,
            done: tokio::sync::Mutex::new(done),
        }
    })
}

async fn accept(server: quinn::Endpoint, done: mpsc::UnboundedSender<()>) {
    while let Some(incoming) = server.accept().await {
        let done = done.clone();
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else {
                let _ = done.send(());
                return;
            };
            let limits: h3::LimitsFn = Arc::new(|| h3::Limits {
                max_field_section_size: 4096,
                max_fields: 64,
                max_concurrent_streams: 8,
                header_read_timeout: Duration::from_millis(50),
                body_read_idle: Duration::from_millis(50),
                body_read_total: Duration::from_millis(100),
                send_timeout: Duration::from_millis(100),
                idle_timeout: Duration::from_secs(1),
                ..h3::Limits::default()
            });
            let (drain_tx, drain) = tokio::sync::watch::channel(false);
            let handler = |req: wafi_http_types::Request<Body>| async move {
                // Bounded body and trailers, to reach DATA and trailer paths.
                let mut body = req.into_body();
                let mut total = 0usize;
                while let Some(Ok(frame)) = body.frame().await {
                    total += frame.data_ref().map_or(0, |d| d.len());
                    if total > 8192 {
                        break;
                    }
                }
                Response::new(Body::from("ok"))
            };
            let _ = h3::serve_connection(conn, limits, drain, handler).await;
            drop(drain_tx);
            let _ = done.send(());
        });
    }
}

/// The frames of a kind-3 stream: HEADERS of its lines, then the rest.
fn headers_then(bytes: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    let mut rest = bytes;
    while let Some(end) = rest.iter().position(|&b| b == b'\n') {
        let line = &rest[..end];
        rest = &rest[end + 1..];
        if line.is_empty() || fields.len() >= 80 {
            break;
        }
        let nul = line.iter().position(|&b| b == 0).unwrap_or(line.len());
        fields.push((&line[..nul], line.get(nul + 1..).unwrap_or_default()));
    }
    let mut block = Vec::new();
    qpack::encoder::encode(fields.into_iter(), &mut block);
    let mut out = Vec::new();
    frame::encode_header(ty::HEADERS, block.len() as u64, &mut out);
    out.extend_from_slice(&block);
    out.extend_from_slice(rest);
    out
}

async fn run(setup: &Setup, data: &[u8]) {
    let Some((&flags, mut rest)) = data.split_first() else {
        return;
    };
    let conn = setup
        .client
        .connect(setup.addr, "localhost")
        .expect("connect")
        .await
        .expect("handshake");
    // Streams held open until the connection closes.
    let mut held = Vec::new();
    let mut answers = Vec::new();
    let exchange = async {
        if flags & 1 != 0
            && let Ok(mut control) = conn.open_uni().await
        {
            let mut out = vec![0x00];
            frame::encode_settings(&[], &mut out);
            let _ = control.write_all(&out).await;
            held.push(control);
        }
        let mut streams = 0;
        while let [kind, hi, lo, tail @ ..] = rest {
            let len = usize::from(u16::from_be_bytes([*hi, *lo])).min(tail.len());
            let (bytes, next) = tail.split_at(len);
            rest = next;
            streams += 1;
            if streams > 6 {
                break;
            }
            match kind % 4 {
                2 => {
                    let Ok(mut send) = conn.open_uni().await else {
                        break;
                    };
                    let _ = send.write_all(bytes).await;
                    held.push(send);
                }
                kind => {
                    let Ok((mut send, recv)) = conn.open_bi().await else {
                        break;
                    };
                    if kind == 3 {
                        let _ = send.write_all(&headers_then(bytes)).await;
                    } else {
                        let _ = send.write_all(bytes).await;
                    }
                    if kind == 1 {
                        held.push(send);
                    } else {
                        let _ = send.finish();
                    }
                    answers.push(recv);
                }
            }
        }
        for recv in &mut answers {
            let _ = recv.read_to_end(64 * 1024).await;
        }
    };
    let _ = tokio::time::timeout(Duration::from_millis(100), exchange).await;
    conn.close(quinn::VarInt::from_u32(0x100), b"");
    let mut done = setup.done.lock().await;
    let ended = tokio::time::timeout(Duration::from_secs(5), done.recv()).await;
    assert!(ended.is_ok(), "the HTTP/3 connection task did not end");
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 16 * 1024 {
        return;
    }
    let setup = setup();
    setup.runtime.block_on(run(setup, data));
});
