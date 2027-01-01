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
//!       | tls-new      (tls, a new connection for every request: a full
//!                       handshake, or a resumed one with RESUME=1;
//!                       TICKETS=n sets edge.tls_tickets_per_connection)
//!       | h2           (plain over HTTP/2 on TLS 1.3, one connection, one
//!                       stream at a time)
//! ```
//!
//! `UPSTREAM=nginx` has the upstream answer with nginx's response fields
//! (Server, Date, Last-Modified, ETag, ...) instead of two.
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
use wafi_core::waf::WafConfig;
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

/// What nginx answers for a static file (`UPSTREAM=nginx`).
const NGINX_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\n\
    Date: Tue, 29 Dec 2026 07:00:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\
    Last-Modified: Mon, 28 Dec 2026 10:00:00 GMT\r\nConnection: keep-alive\r\n\
    ETag: \"6770cd20-2\"\r\nAccept-Ranges: bytes\r\n\r\nok";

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
    let response = if std::env::var("UPSTREAM").is_ok_and(|u| u == "nginx") {
        NGINX_RESPONSE
    } else {
        RESPONSE
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            std::thread::Builder::new()
                .name("upstream".into())
                .spawn(move || {
                    let mut buf = vec![0u8; 1 << 20];
                    while read_message(&mut stream, &mut buf) {
                        if stream.write_all(response).is_err() {
                            return;
                        }
                    }
                })
                .unwrap();
        }
    });
    port
}

/// Each thread's name and CPU time (user, system), in clock ticks of
/// `/proc` (USER_HZ: 100 on Linux), for `CPU_STATS=1`.
fn thread_cpu() -> Vec<(String, u64, u64)> {
    let mut threads = Vec::new();
    for task in std::fs::read_dir("/proc/self/task").unwrap() {
        let dir = task.unwrap().path();
        let name = std::fs::read_to_string(dir.join("comm")).unwrap_or_default();
        let Ok(stat) = std::fs::read_to_string(dir.join("stat")) else {
            continue;
        };
        // The fields after the name, which is in parentheses: utime and
        // stime are the 14th and 15th of the line.
        let rest = &stat[stat.rfind(')').unwrap() + 2..];
        let fields: Vec<u64> = rest
            .split(' ')
            .skip(11)
            .take(2)
            .map(|f| f.parse().unwrap())
            .collect();
        threads.push((name.trim().to_string(), fields[0], fields[1]));
    }
    threads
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
        "plain" | "waf-get" | "waf-sites" | "tls" | "tls-new" | "h2" => b"GET /products?category=books&page=2&sort=price HTTP/1.1\r\n\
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
    let tls = matches!(mode.as_str(), "tls" | "tls-new" | "h2");
    let waf = (mode != "plain" && !tls).then(|| WafConfig {
        crs: Some(repo("third_party/coreruleset")),
        semantic: false,
        before_crs: Vec::new(),
        rules: vec![],
    });
    let site = |host: &str| Site {
        name: host.split('.').next().unwrap_or_default().into(),
        hosts: vec![host.into()],
        kind: SiteKind::proxy(),
        upstreams: vec![format!("http://127.0.0.1:{up}")],
        ..Default::default()
    };
    // The WAF blocking: the policy's.
    let policy = wafi_common::scratch::Scratch::dir("alloc-policy");
    std::fs::create_dir_all(&policy).unwrap();
    std::fs::write(
        policy.join("policy.toml"),
        "[defaults]\nwaf = { mode = \"block\" }\n",
    )
    .unwrap();
    let mut config = Config {
        waf,
        sites: vec![site("shop.example")],
        ..Config::default()
    };
    config.security.policy_file = Some(policy.join("policy.toml"));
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
    // Kept until main returns: the gateway reads the files as it starts.
    let tls_dir = tls.then(|| wafi_common::scratch::Scratch::dir("alloc-tls"));
    if let Some(dir) = &tls_dir {
        std::fs::write(dir.join("cert.pem"), cert.cert.pem()).unwrap();
        std::fs::write(dir.join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
        config.tls = Some(wafi_core::config::Tls::Files {
            cert_file: dir.join("cert.pem"),
            key_file: dir.join("key.pem"),
            certificates: Vec::new(),
        });
        // The edge listener on this one runtime.
        config.edge.per_core_runtime = false;
        if let Ok(n) = std::env::var("TICKETS") {
            config.edge.tls_tickets_per_connection = n.parse().unwrap();
        }
    }

    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let gateway = std::thread::Builder::new().name("gateway".into());
    gateway
        .spawn(move || {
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
        })
        .unwrap();
    let addr = addr_rx.recv().unwrap();

    let client_config = tls.then(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![if mode == "h2" {
            b"h2".to_vec()
        } else {
            b"http/1.1".to_vec()
        }];
        if mode == "tls-new" && std::env::var("RESUME").is_ok_and(|r| r == "1") {
            config.resumption = rustls::client::Resumption::in_memory_sessions(64);
        } else {
            config.resumption = rustls::client::Resumption::disabled();
        }
        std::sync::Arc::new(config)
    });
    let connect = || -> Box<dyn ReadWrite> {
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_nodelay(true).unwrap();
        match &client_config {
            Some(config) => {
                let conn = rustls::ClientConnection::new(
                    config.clone(),
                    "shop.example".try_into().unwrap(),
                )
                .unwrap();
                Box::new(rustls::StreamOwned::new(conn, tcp))
            }
            None => Box::new(tcp),
        }
    };
    let mut client = connect();
    let mut buf = vec![0u8; 1 << 20];
    let mut h2 = (mode == "h2").then(|| H2Client::start(&mut client, &request));
    let mut send = |n: u64| {
        for _ in 0..n {
            if let Some(h2) = &mut h2 {
                h2.get(&mut client);
                continue;
            }
            if mode == "tls-new" {
                client = connect();
            }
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
    let cpu0 = thread_cpu();
    let started = std::time::Instant::now();
    send(requests);
    let elapsed = started.elapsed();
    if std::env::var_os("CPU_STATS").is_some() {
        // CPU time per request of each thread (by name) over the timed
        // requests: with instructions per request from callgrind, the
        // instructions per cycle at a known clock.
        let by_name = |threads: Vec<(String, u64, u64)>| {
            let mut sums = std::collections::BTreeMap::<String, (u64, u64)>::new();
            for (name, user, system) in threads {
                let e = sums.entry(name).or_default();
                e.0 += user;
                e.1 += system;
            }
            sums
        };
        let before = by_name(cpu0);
        for (name, (user, system)) in by_name(thread_cpu()) {
            let (u0, s0) = before.get(&name).copied().unwrap_or_default();
            let (user, system) = (user.saturating_sub(u0), system.saturating_sub(s0));
            let per = |ticks: u64| ticks as f64 * 1e4 / requests as f64;
            println!(
                "cpu {name}: user {:.2} µs, system {:.2} µs per request",
                per(user),
                per(system)
            );
        }
    }
    let (allocs, bytes) = (ALLOCS.load(Relaxed) - a0, BYTES.load(Relaxed) - b0);
    println!(
        "{mode}: {requests} requests, {:.1} allocations and {:.0} bytes allocated per request, {:.1} µs per request (one connection, wall)",
        allocs as f64 / requests as f64,
        bytes as f64 / requests as f64,
        elapsed.as_secs_f64() * 1e6 / requests as f64
    );
}

/// A minimal HTTP/2 client: one stream at a time, the request's fields as
/// HPACK literals without indexing (no Huffman), frames read until the
/// stream's END_STREAM. It allocates nothing per request.
struct H2Client {
    block: Vec<u8>,
    stream: u32,
    frame: Vec<u8>,
}

impl H2Client {
    fn start(io: &mut Box<dyn ReadWrite>, request: &[u8]) -> Self {
        let text = std::str::from_utf8(request).unwrap();
        let mut lines = text.split("\r\n");
        let mut start = lines.next().unwrap().split(' ');
        let (method, path) = (start.next().unwrap(), start.next().unwrap());
        let mut block = Vec::new();
        let mut field = |name: &str, value: &str| {
            block.push(0);
            hpack_string(&mut block, name.as_bytes());
            hpack_string(&mut block, value.as_bytes());
        };
        field(":method", method);
        field(":scheme", "https");
        field(":path", path);
        let mut fields = Vec::new();
        for line in lines.take_while(|l| !l.is_empty()) {
            let (name, value) = line.split_once(": ").unwrap();
            if name.eq_ignore_ascii_case("host") {
                field(":authority", value);
            } else {
                fields.push((name.to_ascii_lowercase(), value.to_string()));
            }
        }
        for (name, value) in &fields {
            field(name, value);
        }
        io.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap();
        // SETTINGS (empty), and a connection window large enough for any run.
        io.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
        io.write_all(&[0, 0, 4, 8, 0, 0, 0, 0, 0, 0x7f, 0xff, 0, 0])
            .unwrap();
        H2Client {
            block,
            stream: 1,
            frame: vec![0; 1 << 16],
        }
    }

    fn get(&mut self, io: &mut Box<dyn ReadWrite>) {
        let id = self.stream;
        self.stream += 2;
        let len = self.block.len() as u32;
        // HEADERS, END_STREAM | END_HEADERS.
        let mut head = [0u8; 9];
        head[..3].copy_from_slice(&len.to_be_bytes()[1..]);
        head[3] = 1;
        head[4] = 0x5;
        head[5..].copy_from_slice(&id.to_be_bytes());
        io.write_all(&head).unwrap();
        io.write_all(&self.block).unwrap();
        loop {
            let mut h = [0u8; 9];
            io.read_exact(&mut h).unwrap();
            let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
            let (kind, flags) = (h[3], h[4]);
            let sid = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
            io.read_exact(&mut self.frame[..len]).unwrap();
            match kind {
                // SETTINGS: acknowledge.
                4 if flags & 1 == 0 => io.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).unwrap(),
                // PING: answer.
                6 if flags & 1 == 0 => {
                    io.write_all(&[0, 0, 8, 6, 1, 0, 0, 0, 0]).unwrap();
                    io.write_all(&self.frame[..8]).unwrap();
                }
                // HEADERS of the answer: `:status: 200`, indexed.
                1 if sid == id => assert_eq!(self.frame[0], 0x88, "not 200"),
                7 => panic!("GOAWAY"),
                3 if sid == id => panic!("RST_STREAM"),
                _ => {}
            }
            if (kind == 0 || kind == 1) && sid == id && flags & 1 != 0 {
                return;
            }
        }
    }
}

/// An HPACK string literal, not Huffman-coded.
fn hpack_string(out: &mut Vec<u8>, s: &[u8]) {
    let n = s.len();
    if n < 127 {
        out.push(n as u8);
    } else {
        out.push(127);
        let mut rest = n - 127;
        while rest >= 128 {
            out.push((rest % 128) as u8 | 0x80);
            rest /= 128;
        }
        out.push(rest as u8);
    }
    out.extend_from_slice(s);
}
