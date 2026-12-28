//! Instructions per HTTP/2 request through the HTTP/2 server
//! (`server::h2::serve`) in process, for callgrind A/B runs of the request
//! path (HPACK decoding, field rules, the request handed to a handler):
//!
//! ```text
//! cargo build --release -p wafi-http --example h2_requests
//! valgrind --tool=callgrind target/release/examples/h2_requests 2000
//! valgrind --tool=callgrind target/release/examples/h2_requests 4000
//! ```
//!
//! (difference of the totals over the difference in requests). The client
//! sends a browser-like GET (12 fields, literal HPACK) on one connection,
//! one stream at a time, over an in-memory pipe.

use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wafi_http::proto::h2::frame::{self, FRAME_HEADER_LEN, Frame, FrameHeader, flags, frame_type};

fn literal(out: &mut Vec<u8>, s: &[u8]) {
    out.push(s.len() as u8);
    out.extend_from_slice(s);
}

fn main() {
    let n: u32 = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(1000);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let (mut client, server_io) = tokio::io::duplex(1 << 20);
        let (_tx, drain) = tokio::sync::watch::channel(false);
        let cfg = wafi_http::server::h2::H2ServerConfig {
            max_concurrent_streams: 1000,
            ..Default::default()
        };
        tokio::spawn(async move {
            let handler = |_req: wafi_http_types::Request<wafi_http::server::h2::H2RecvBody>| async {
                wafi_http_types::Response::builder()
                    .status(200)
                    .body(wafi_http::Body::from("ok"))
                    .unwrap()
            };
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
        let mut block = Vec::new();
        for (name, value) in [
            (&b":method"[..], &b"GET"[..]),
            (b":scheme", b"https"),
            (b":authority", b"www.example.com"),
            (b":path", b"/static/app.js?v=12345"),
            (
                b"user-agent",
                b"Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0",
            ),
            (b"accept", b"*/*"),
            (b"accept-language", b"en-US,en;q=0.5"),
            (b"accept-encoding", b"gzip, deflate, br"),
            (b"referer", b"https://www.example.com/"),
            (b"cookie", b"session=abc123; theme=dark"),
            (b"sec-fetch-dest", b"script"),
            (b"sec-fetch-mode", b"no-cors"),
            (b"sec-fetch-site", b"same-origin"),
            (b"priority", b"u=2"),
            (b"te", b"trailers"),
            (b"x-request-id", b"0123456789abcdef"),
        ] {
            block.push(0x00);
            literal(&mut block, name);
            literal(&mut block, value);
        }
        let mut out = Vec::new();
        out.extend_from_slice(frame::CONNECTION_PREFACE);
        frame::write_settings(&mut out, &[]);
        client.write_all(&out).await.unwrap();
        for i in 0..n {
            let stream_id = 2 * i + 1;
            let mut f = Vec::new();
            FrameHeader {
                length: block.len() as u32,
                frame_type: frame_type::HEADERS,
                flags: flags::END_HEADERS | flags::END_STREAM,
                stream_id,
            }
            .write(&mut f);
            f.extend_from_slice(&block);
            client.write_all(&f).await.unwrap();
            loop {
                let mut hdr = [0u8; FRAME_HEADER_LEN];
                tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut hdr))
                    .await
                    .expect("server answers")
                    .unwrap();
                let h = FrameHeader::parse(&hdr);
                let mut payload = vec![0u8; h.length as usize];
                client.read_exact(&mut payload).await.unwrap();
                match frame::parse_frame(h, Bytes::from(payload), 1 << 24).unwrap() {
                    Frame::Settings { ack: false, .. } => {
                        let mut ack = Vec::new();
                        frame::write_settings_ack(&mut ack);
                        client.write_all(&ack).await.unwrap();
                    }
                    Frame::Data {
                        end_stream: true, ..
                    } => break,
                    Frame::RstStream { .. } | Frame::GoAway { .. } => panic!("refused"),
                    _ => {}
                }
            }
        }
    });
}
