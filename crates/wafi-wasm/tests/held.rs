//! Data a plugin holds back (it pauses to collect a body or a message) is
//! kept, not copied again with every chunk that follows.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::path::Path;
use std::sync::{Arc, Once};

use bytes::Bytes;
use wafi_core::App;
use wafi_core::config::{Config, SiteKind};
use wafi_core::ext::{FilterContext, FilterStream, Gateway, Product, StreamContext, StreamSession};

struct CountingAllocator;

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

fn count(bytes: usize) {
    let _ = ALLOCATED.try_with(|total| total.set(total.get() + bytes));
}

// SAFETY: every operation delegates unchanged to the system allocator; the
// thread-local counter neither allocates nor inspects allocated memory.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        count(size);
        // SAFETY: the caller's contract, passed on.
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// A plugin whose three data callbacks run `body`, with `$kind` (the buffer),
/// `$size`, `$end` and the count of earlier calls `$n`.
fn plugin(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let callback = |export: &str, kind: i32| {
        format!(
            r#"(func (export "{export}") (param i32) (param $size i32) (param $end i32) (result i32)
    (call $data (i32.const {kind}) (local.get $size) (local.get $end)))"#
        )
    };
    let wat = format!(
        r#"(module
  (import "env" "proxy_get_buffer_bytes" (func $get (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_set_buffer_bytes" (func $set (param i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 2)
  (data (i32.const 64) "ABCZZyyyygone")
  (global $calls (mut i32) (i32.const 0))
  (func (export "proxy_on_memory_allocate") (param i32) (result i32) (i32.const 1024))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func $data (param $kind i32) (param $size i32) (param $end i32) (result i32)
    (local $n i32)
    (local.set $n (global.get $calls))
    (global.set $calls (i32.add (local.get $n) (i32.const 1)))
    {body})
  {}
  {}
  {}
)"#,
        callback("proxy_on_response_body", 1),
        callback("proxy_on_downstream_data", 2),
        callback("proxy_on_upstream_data", 3),
    );
    let path = dir.join(format!("{name}.wasm"));
    std::fs::write(&path, wat::parse_str(wat).unwrap()).unwrap();
    path
}

/// Reads the first byte of what is held, then pauses until the end.
const COLLECT: &str = r#"
    (drop (call $get (local.get $kind) (i32.const 0) (i32.const 1) (i32.const 16) (i32.const 20)))
    (i32.eqz (local.get $end))"#;

/// Edits what it holds in each call and pauses; the third call edits it in
/// every way and then traps.
const EDIT_THEN_FAIL: &str = r#"
    (if (i32.eq (local.get $n) (i32.const 0)) (then
      (drop (call $set (local.get $kind) (i32.const 0) (i32.const 1) (i32.const 64) (i32.const 1)))))
    (if (i32.eq (local.get $n) (i32.const 1)) (then
      (drop (call $set (local.get $kind) (i32.const 1) (i32.const 1) (i32.const 65) (i32.const 1)))
      (drop (call $set (local.get $kind) (i32.sub (local.get $size) (i32.const 1)) (i32.const 1) (i32.const 66) (i32.const 1)))))
    (if (i32.eq (local.get $n) (i32.const 2)) (then
      (drop (call $set (local.get $kind) (i32.sub (local.get $size) (i32.const 2)) (i32.const 1) (i32.const 67) (i32.const 2)))
      (drop (call $set (local.get $kind) (i32.const 5) (i32.const 3) (i32.const 69) (i32.const 4)))
      (drop (call $set (local.get $kind) (i32.const 0) (i32.const 0) (i32.const 67) (i32.const 2)))
      (drop (call $set (local.get $kind) (i32.const 2) (i32.const 4) (i32.const 0) (i32.const 0)))
      (drop (call $set (local.get $kind) (i32.const 0) (i32.const -1) (i32.const 73) (i32.const 4)))
      (unreachable)))
    (i32.const 1)"#;

async fn gateway(body: &str, fail_open: bool) -> Arc<Gateway> {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        wafi_core::ext::install(Product {
            name: "wasm-held-test",
            about: "",
            modules: vec![&wafi_wasm::MODULE],
            default_kind: SiteKind::PROXY,
            implicit_site: false,
        });
    });
    let dir = wafi_common::scratch::Scratch::dir("wafi-wasm-held");
    std::fs::create_dir_all(&dir).unwrap();
    let file = plugin(&dir, "held", body);
    let text = format!(
        "admin_token_file = \"/unused\"\n[[plugins]]\nname = \"held\"\nfile = \"{}\"\ninstances = 1\ntimeout_ms = 1000\nresponse_body = true\nfail_open = {fail_open}\n\n[[sites]]\nname = \"app\"\nhosts = [\"app.test\"]\nupstreams = [\"http://127.0.0.1:1\"]\nplugins = [\"held\"]\n\n[[tcp]]\nname = \"lines\"\nlisten = \"127.0.0.1:0\"\nupstreams = [\"127.0.0.1:1\"]\nplugins = [\"held\"]\n",
        file.display()
    );
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    Gateway::start(App::new(config, "admin".into()).unwrap()).unwrap()
}

fn response_stream(gw: &Gateway) -> Box<dyn FilterStream> {
    let site = gw.app.sites.all().remove(0);
    let filters = gw
        .extensions
        .iter()
        .find(|e| e.name() == "wasm")
        .unwrap()
        .filters(&site)
        .unwrap();
    filters[0]
        .begin(&FilterContext {
            request_id: "1".into(),
            client: "127.0.0.1:1".parse().unwrap(),
            site: "app".into(),
            principal: None,
            max_body_bytes: 1 << 20,
            scheme: "http",
        })
        .unwrap()
}

fn session(gw: &Gateway) -> Box<dyn StreamSession> {
    gw.stream_filters("lines")[0]
        .begin(&StreamContext {
            listener: "lines".into(),
            client: "127.0.0.1:1".parse().unwrap(),
            local: "127.0.0.1:2".parse().unwrap(),
            server_name: None,
        })
        .unwrap()
}

const CHUNKS: usize = 1024;
const CHUNK: usize = 4096;
/// Far below the ~2 GiB a copy per chunk asks for, above what growing one
/// buffer does.
const LINEAR: usize = 8 * CHUNKS * CHUNK;

#[tokio::test]
async fn collecting_a_response_body_is_linear() {
    for fail_open in [false, true] {
        let gw = gateway(COLLECT, fail_open).await;
        let mut stream = response_stream(&gw);
        let chunk = Bytes::from(vec![b'x'; CHUNK]);
        let before = ALLOCATED.with(Cell::get);
        for _ in 0..CHUNKS {
            let out = stream.response_body(chunk.clone(), false).await.unwrap();
            assert!(out.is_empty());
        }
        let out = stream.response_body(Bytes::new(), true).await.unwrap();
        let allocated = ALLOCATED.with(Cell::get) - before;
        assert_eq!(out.len(), CHUNKS * CHUNK);
        assert!(
            allocated < LINEAR,
            "{allocated} bytes (fail_open {fail_open})"
        );
    }
}

#[tokio::test]
async fn collecting_tcp_data_is_linear_both_ways() {
    for fail_open in [false, true] {
        let gw = gateway(COLLECT, fail_open).await;
        let mut session = session(&gw);
        let chunk = Bytes::from(vec![b'x'; CHUNK]);
        for downstream in [true, false] {
            let before = ALLOCATED.with(Cell::get);
            let mut out = Bytes::new();
            for i in 0..=CHUNKS {
                let (data, end) = if i < CHUNKS {
                    (chunk.clone(), false)
                } else {
                    (Bytes::new(), true)
                };
                out = if downstream {
                    session.downstream(data, end).await.unwrap().data
                } else {
                    session.upstream(data, end).await.unwrap().data
                };
                assert!(end || out.is_empty());
            }
            let allocated = ALLOCATED.with(Cell::get) - before;
            assert_eq!(out.len(), CHUNKS * CHUNK);
            assert!(
                allocated < LINEAR,
                "{allocated} bytes (fail_open {fail_open})"
            );
        }
    }
}

/// What the held data was before the failing call: the first two calls'
/// edits, and the third chunk as it came.
const BEFORE_FAILURE: &[u8] = b"ABaabbbCcccc";

#[tokio::test]
async fn a_failed_fail_open_plugin_gives_back_what_it_held() {
    let gw = gateway(EDIT_THEN_FAIL, true).await;
    let mut stream = response_stream(&gw);
    for chunk in [&b"aaaa"[..], b"bbbb"] {
        let out = stream.response_body(Bytes::from(chunk), false).await;
        assert!(out.unwrap().is_empty());
    }
    let out = stream
        .response_body(Bytes::from_static(b"cccc"), false)
        .await;
    assert_eq!(&out.unwrap()[..], BEFORE_FAILURE);
    let out = stream
        .response_body(Bytes::from_static(b"dddd"), true)
        .await;
    assert_eq!(&out.unwrap()[..], b"dddd");

    for downstream in [true, false] {
        let gw = gateway(EDIT_THEN_FAIL, true).await;
        let mut session = session(&gw);
        let mut out = Vec::new();
        for chunk in [&b"aaaa"[..], b"bbbb", b"cccc", b"dddd"] {
            let data = Bytes::from(chunk);
            let passed = if downstream {
                session.downstream(data, false).await
            } else {
                session.upstream(data, false).await
            };
            out.push(passed.unwrap().data);
        }
        assert!(out[0].is_empty() && out[1].is_empty());
        assert_eq!(&out[2][..], BEFORE_FAILURE);
        assert_eq!(&out[3][..], b"dddd");
    }
}

#[tokio::test]
async fn a_failed_plugin_without_fail_open_passes_nothing() {
    let gw = gateway(EDIT_THEN_FAIL, false).await;
    let mut stream = response_stream(&gw);
    for chunk in [&b"aaaa"[..], b"bbbb"] {
        let out = stream.response_body(Bytes::from(chunk), false).await;
        assert!(out.unwrap().is_empty());
    }
    let out = stream
        .response_body(Bytes::from_static(b"cccc"), false)
        .await;
    assert!(out.is_err());
}
