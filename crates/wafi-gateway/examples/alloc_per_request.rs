//! Allocations (and instructions, under callgrind) per request through the
//! gateway, from the bytes a client sends to the upstream's answer.
//!
//! The gateway runs in process on one current-thread runtime (as each core's
//! runtime in production) with a counting allocator around mimalloc, the
//! gateway binary's allocator, so instructions per request are production's.
//! Built with `RUSTFLAGS='--cfg alloc_system'` it counts around the system
//! allocator instead, for valgrind's DHAT, which sees malloc and not
//! mimalloc's own pages (counts do not depend on the allocator). The
//! client and the upstream are threads speaking raw HTTP/1.1 keep-alive over
//! loopback with fixed buffers: they allocate nothing per request, so what is
//! counted is the gateway's.
//!
//! ```text
//! cargo run --release -p wafi-gateway --example alloc_per_request -- <mode> [requests]
//!   mode: plain | waf-get | waf-json | waf-sites | waf-large (a body inspected off the core)
//!         (WAF: the shipped config + CRS, PL1)
//!       | waf-sites    (waf-get with five sites, four tuned: alloc_sites.toml)
//!       | tls          (plain over TLS 1.3 through the edge listener, as served:
//!                       the counts include the client's rustls)
//! ```
//!
//! Instructions per request, or allocations by call site: run it under
//! `valgrind --tool=callgrind` (or `--tool=dhat`) with two request counts and
//! take the difference over the difference in requests (start-up and rule
//! loading cancel out). `WARMUP` (2,000) sets the requests sent first.

use std::alloc::{GlobalAlloc, Layout};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use wafi_auth::keys::KeyStore;
use wafi_core::config::{Config, Site, SiteKind};
use wafi_core::public_router;
use wafi_core::waf::{WafConfig, WafMode};
use wafi_gateway::{Settings, build};

struct Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
#[cfg(not(alloc_system))]
static INNER: mimalloc::MiMalloc = mimalloc::MiMalloc;
#[cfg(alloc_system)]
static INNER: std::alloc::System = std::alloc::System;

// SAFETY: forwards every call to the system allocator unchanged; only counts.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(layout.size() as u64, Relaxed);
        // SAFETY: the caller upholds alloc's contract.
        unsafe { INNER.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(layout.size() as u64, Relaxed);
        // SAFETY: as alloc.
        unsafe { INNER.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: ptr came from this allocator with this layout.
        unsafe { INNER.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(new_size as u64, Relaxed);
        // SAFETY: as realloc's contract.
        unsafe { INNER.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

const RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n\r\nok";

/// Where the header block ends in `buf[..n]`, and the Content-Length it gave.
fn head_end(buf: &[u8]) -> Option<(usize, usize)> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let mut length = 0;
    for line in buf[..end].split(|&b| b == b'\n') {
        if line.len() > 15 && line[..15].eq_ignore_ascii_case(b"content-length:") {
            for &b in &line[15..] {
                if b.is_ascii_digit() {
                    length = length * 10 + usize::from(b - b'0');
                }
            }
        }
    }
    Some((end, length))
}

/// Read one message (head and Content-Length body) into `buf`; false at EOF.
fn read_message(stream: &mut impl Read, buf: &mut [u8]) -> bool {
    let mut n = 0;
    loop {
        if let Some((end, length)) = head_end(&buf[..n])
            && n >= end + length
        {
            return true;
        }
        match stream.read(&mut buf[n..]) {
            Ok(0) | Err(_) => return false,
            Ok(m) => n += m,
        }
    }
}

fn upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 1 << 20];
                while read_message(&mut stream, &mut buf) {
                    if stream.write_all(RESPONSE).is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| "waf-get".into());
    let requests: u64 = args.next().map_or(10_000, |n| n.parse().unwrap());
    let request: Vec<u8> = match mode.as_str() {
        "plain" | "waf-get" | "waf-sites" | "tls" => b"GET /products?category=books&page=2&sort=price HTTP/1.1\r\n\
            Host: shop.example\r\n\
            User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n\
            Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\
            Accept-Language: en-US,en;q=0.9\r\n\
            Accept-Encoding: gzip, deflate, br\r\n\
            Cookie: session=8f3a2c1d9e7b6a5f; theme=dark\r\n\
            Referer: https://shop.example/\r\n\r\n"
            .to_vec(),
        "waf-json" => {
            let body = br#"{"order":{"id":19,"items":[{"sku":"A-1","qty":2}],"paid":true},"note":"leave at the door"}"#;
            let mut r = format!(
                "POST /api/orders HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\n\
                 Accept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            r.extend_from_slice(body);
            r
        }
        "waf-large" => {
            // A form over edge.waf_offload_bytes (16 KiB): inspected off the
            // connection's core.
            let body: String = (0..1200).map(|i| format!("field{i}=value{i}&")).collect();
            let mut r = format!(
                "POST /api/forms HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\n\
                 Accept: */*\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            r.extend_from_slice(body.as_bytes());
            r
        }
        other => panic!("unknown mode {other}"),
    };
    let up = upstream();
    let tls = mode == "tls";
    let waf = (mode != "plain" && !tls).then(|| WafConfig {
        mode: WafMode::Block,
        rules: vec![
            repo("deploy/gateway/waf/wafi-engine.conf"),
            repo("third_party/coreruleset/crs-setup.conf.example"),
            repo("deploy/gateway/waf/wafi-before-crs.conf"),
            repo("third_party/coreruleset/rules/*.conf"),
        ],
    });
    let site = |host: &str| Site {
        hosts: vec![host.into()],
        kind: SiteKind::proxy(),
        upstreams: vec![format!("http://127.0.0.1:{up}")],
        waf: Some(if mode == "plain" || tls {
            WafMode::Off
        } else {
            WafMode::Block
        }),
        ..Default::default()
    };
    let mut config = Config {
        waf,
        sites: vec![site("shop.example")],
        ..Config::default()
    };
    if mode == "waf-sites" {
        for host in [
            "app.example",
            "api.example",
            "admin.example",
            "static.example",
        ] {
            config.sites.push(site(host));
        }
        config.security.policy_file = Some(repo("crates/wafi-gateway/examples/alloc_sites.toml"));
    }
    config.edge.requests_per_minute_per_ip = u32::MAX;
    config.edge.max_connections_per_ip = 1 << 20;
    let cert = rcgen::generate_simple_self_signed(vec!["shop.example".to_string()]).unwrap();
    if tls {
        let dir = std::env::temp_dir().join(format!("alloc-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cert.pem"), cert.cert.pem()).unwrap();
        std::fs::write(dir.join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
        config.tls = Some(wafi_core::config::Tls::Files {
            cert_file: dir.join("cert.pem"),
            key_file: dir.join("key.pem"),
        });
        // The edge listener on this one runtime.
        config.edge.per_core_runtime = false;
    }

    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let app = build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
            if tls {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                addr_tx.send(listener.local_addr().unwrap()).unwrap();
                let setup = wafi_core::edge::tls_config(&app.app).unwrap();
                let (_stop, stop) = tokio::sync::watch::channel(false);
                wafi_core::edge::serve_public(
                    app.app.clone(),
                    wafi_core::public_service(app),
                    listener,
                    setup,
                    stop,
                )
                .await
                .unwrap();
                return;
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            addr_tx.send(listener.local_addr().unwrap()).unwrap();
            wafi_http::router::serve(listener, public_router(app))
                .await
                .unwrap();
        });
    });
    let addr = addr_rx.recv().unwrap();

    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_nodelay(true).unwrap();
    let mut client: Box<dyn ReadWrite> = if tls {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let conn = rustls::ClientConnection::new(
            std::sync::Arc::new(config),
            "shop.example".try_into().unwrap(),
        )
        .unwrap();
        Box::new(rustls::StreamOwned::new(conn, tcp))
    } else {
        Box::new(tcp)
    };
    let mut buf = vec![0u8; 1 << 20];
    let mut send = |n: u64| {
        for _ in 0..n {
            client.write_all(&request).unwrap();
            assert!(read_message(&mut client, &mut buf), "connection closed");
            assert!(
                buf.starts_with(b"HTTP/1.1 200"),
                "{}",
                String::from_utf8_lossy(&buf[..64])
            );
        }
    };
    // Warm up: pools, caches, the first upstream connection (WARMUP, 2,000).
    send(std::env::var("WARMUP").map_or(2_000, |n| n.parse().unwrap()));
    let (a0, b0) = (ALLOCS.load(Relaxed), BYTES.load(Relaxed));
    let started = std::time::Instant::now();
    send(requests);
    let elapsed = started.elapsed();
    let (allocs, bytes) = (ALLOCS.load(Relaxed) - a0, BYTES.load(Relaxed) - b0);
    println!(
        "{mode}: {requests} requests, {:.1} allocations and {:.0} bytes allocated per request, {:.1} µs per request (one connection, wall)",
        allocs as f64 / requests as f64,
        bytes as f64 / requests as f64,
        elapsed.as_secs_f64() * 1e6 / requests as f64
    );
}
