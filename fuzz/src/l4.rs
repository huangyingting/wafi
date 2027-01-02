//! Driving the layer-4 protocol inspectors: a policy chosen by a byte,
//! the traffic as events from either side, and the check that splitting
//! the reads differently changes nothing that reaches either peer.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use wafi_common::work::{assert_split_confirmed, measure};
use wafi_core::config::{ProtocolPolicy, TcpProtocol};
use wafi_core::l4_protocols::{
    CompiledProtocolPolicy, PreConnectOutcome, ProtocolInspector, ProtocolMetrics, pre_connect,
};
use wafi_core::metrics::Metrics;

use crate::Chunks;

/// The policy a byte asks for: each bit one restriction.
pub fn policy(protocol: TcpProtocol, bits: u8) -> Arc<CompiledProtocolPolicy> {
    let blocked: &[&str] = match protocol {
        TcpProtocol::Redis => &["FLUSHALL", "CONFIG", "KEYS"],
        _ => &["DROP", "TRUNCATE", "COPY"],
    };
    let list = |on: bool, items: &[&str]| {
        if on {
            items.iter().map(|s| s.to_string()).collect()
        } else {
            Vec::new()
        }
    };
    let raw = ProtocolPolicy {
        read_only: bits & 1 != 0,
        blocked_commands: list(bits & 2 != 0, blocked),
        allowed_users: list(bits & 4 != 0, &["app"]),
        allowed_databases: list(bits & 8 != 0, &["shop"]),
        max_auth_failures: if bits & 16 != 0 { 3 } else { 0 },
        allow_scripts: bits & 32 != 0,
        slow_command_ms: if bits & 64 != 0 { 1 } else { 0 },
        postgres_reject_ssl: bits & 128 != 0,
        ..ProtocolPolicy::default()
    };
    CompiledProtocolPolicy::compile("fuzz", protocol, &raw)
}

pub fn metrics() -> ProtocolMetrics {
    static METRICS: OnceLock<ProtocolMetrics> = OnceLock::new();
    METRICS
        .get_or_init(|| ProtocolMetrics::from_metrics(&Metrics::new()))
        .clone()
}

/// A client or upstream read.
#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub upstream: bool,
    pub data: &'a [u8],
}

/// Events from `data`: a side byte, a length (two bytes), the bytes.
pub fn events(mut data: &[u8]) -> Vec<Event<'_>> {
    let mut out = Vec::new();
    while let [side, hi, lo, rest @ ..] = data {
        let len = usize::from(u16::from_be_bytes([*hi, *lo])).min(rest.len());
        let (head, tail) = rest.split_at(len);
        out.push(Event {
            upstream: side & 1 != 0,
            data: head,
        });
        data = tail;
        if out.len() >= 64 {
            break;
        }
    }
    out
}

/// What reached each peer, and whether the inspector closed.
#[derive(Debug, Default, PartialEq)]
pub struct Traffic {
    pub to_upstream: Vec<u8>,
    pub to_client: Vec<u8>,
    pub closed: bool,
    /// Bytes the inspector was given from the client.
    pub from_client: usize,
}

/// `events` through `inspector`, each read split into `chunk` bytes.
pub fn drive(inspector: &mut dyn ProtocolInspector, events: &[Event<'_>], chunk: usize) -> Traffic {
    let mut traffic = Traffic::default();
    for event in events {
        for part in event.data.chunks(chunk.max(1)) {
            let action = if event.upstream {
                inspector.on_upstream(part)
            } else {
                traffic.from_client += part.len();
                inspector.on_client(part)
            };
            if event.upstream {
                traffic.to_client.extend_from_slice(&action.forward);
            } else {
                traffic.to_upstream.extend_from_slice(&action.forward);
            }
            traffic.to_client.extend_from_slice(&action.reply_to_client);
            if action.close {
                traffic.closed = true;
                return traffic;
            }
        }
    }
    traffic
}

/// [`drive`] of `events` through an inspector of `open(usize::MAX)` as they
/// are and through one of `open(chunk)` in reads of `chunk` bytes, which may
/// cost only a bounded multiple of the work. `open` gives a fresh inspector
/// whose handshake was read in reads of that size.
pub fn drive_both(
    open: impl Fn(usize) -> Box<dyn ProtocolInspector>,
    events: &[Event<'_>],
    chunk: usize,
) -> (Traffic, Traffic) {
    let (mut a, mut b) = (Traffic::default(), Traffic::default());
    // Each event may end in a short read of its own.
    let len: usize = events.iter().map(|e| e.data.len() + chunk).sum();
    assert_split_confirmed("split reads", len, chunk, || {
        let (mut whole, mut split) = (open(usize::MAX), open(chunk));
        (
            measure(|| a = drive(&mut *whole, events, usize::MAX)),
            measure(|| b = drive(&mut *split, events, chunk)),
        )
    });
    (a, b)
}

/// Splitting the reads must change nothing: both close or neither, and the
/// bytes that reach each peer are the same. A refusal may drop the frames
/// that shared a read with the refused one, so on a close the whole-read
/// run's upstream bytes are a prefix of the split run's.
pub fn same(whole: &Traffic, split: &Traffic) {
    assert_eq!(whole.closed, split.closed, "closed only one way");
    if whole.closed {
        assert!(
            split.to_upstream.starts_with(&whole.to_upstream),
            "the upstream got other bytes: {:?} / {:?}",
            whole.to_upstream,
            split.to_upstream
        );
    } else {
        assert_eq!(
            whole.to_upstream, split.to_upstream,
            "the upstream got other bytes"
        );
        assert_eq!(
            whole.to_client, split.to_client,
            "the client got other bytes"
        );
    }
}

/// What the pre-connect stage makes of a client's first bytes.
pub struct Opened {
    /// Bytes it read and passes to the upstream as they are.
    pub prefetched: Vec<u8>,
    /// Bytes it did not read: the relay hands them to the inspector.
    pub unread: Vec<u8>,
    pub route_key: Option<String>,
    pub inspector: Box<dyn ProtocolInspector>,
}

/// The pre-connect stage of `policy`'s protocol on `hello`, read in reads
/// of `chunk` bytes. `None`: refused.
pub fn open(policy: Arc<CompiledProtocolPolicy>, hello: &[u8], chunk: usize) -> Option<Opened> {
    thread_local! {
        static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
    }
    let mut stream = Duplex {
        reads: Chunks {
            data: hello,
            chunk: chunk.max(1),
        },
        written: Vec::new(),
    };
    let peer = SocketAddr::from(([192, 0, 2, 1], 40000));
    let outcome = RUNTIME.with(|rt| {
        rt.block_on(pre_connect(
            &mut stream,
            peer,
            policy,
            metrics(),
            Duration::from_secs(30),
        ))
    });
    match outcome {
        Ok(PreConnectOutcome::Continue {
            route_key,
            prefetched,
            inspector,
        }) => Some(Opened {
            prefetched: prefetched.to_vec(),
            unread: stream.reads.data.to_vec(),
            route_key,
            inspector,
        }),
        _ => None,
    }
}

/// A client that sends `reads` and takes whatever is written to it.
struct Duplex<'a> {
    reads: Chunks<'a>,
    written: Vec<u8>,
}

impl tokio::io::AsyncRead for Duplex<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.reads).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Duplex<'_> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        // A refusal is short: a client that is sent megabytes is a bug.
        assert!(self.written.len() + buf.len() <= 1 << 20, "runaway reply");
        self.written.extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}
