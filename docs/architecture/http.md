# HTTP in WaFi: one model, three wire versions

This document explains how WaFi's own HTTP stack is built: how HTTP/1.1,
HTTP/2 and HTTP/3 share one message model and one set of rules, where each
piece lives, and how the stack is tested. It is for anyone changing the
codecs, the connection drivers or the router, or tracing why a request was
accepted or refused.

WaFi's HTTP code replaced `hyper` and `h2` on 2026-12-25, then the `http`,
`http-body`, `http-body-util`, `h3` and `h3-quinn` crates on 2026-12-28
(issues #135 and #136). The design rule: **every version decodes into the same message
model, is judged by the same semantic rules and limits, and is served by the
same router.** What differs between versions is only the wire: framing,
header compression, multiplexing and the transport. Request smuggling and
desynchronisation attacks come from two parsers disagreeing about one
message; with one rule set, the WAF, the router and the upstream all see the
same message whichever version carried it.

Two crates hold the stack:

- `wafi-http-types` holds layer L0 below: the message model and the body
  traits (`body`, `body::util`).
- `wafi-http` holds everything above it and re-exports the model
  (`wafi_http::types`, and the common types at its root), so most crates
  depend on `wafi-http` alone.

Code names these crates by their own names; the names of the replaced
crates (`http`, `http-body`, `http-body-util`) appear only in tests and in
the comparison workspaces that need the originals.

## Layers

```mermaid
flowchart TD
    subgraph transport["transport"]
        tcp["TCP: plain, rustls or kernel TLS; ALPN picks h2 or http/1.1"]
        quic["QUIC: quinn + rustls (crates/wafi-core/src/http3.rs)"]
    end
    subgraph L3["L3 connection drivers: wafi_http::server, wafi_http::client"]
        s1["server h1"]
        s2["server h2"]
        s3["server h3"]
        c12["clients h1, h2 + pool"]
    end
    subgraph L2["L2 shared rules"]
        sem["semantics: RFC 9110 field and message rules"]
        lim["limits: one Limits struct"]
        err["error: one taxonomy"]
    end
    subgraph L1["L1 wire codecs, pure, no I/O"]
        p1["proto::h1: request and status lines, fields, chunked"]
        p2["proto::h2: frames, HPACK"]
        p3["proto::h3: varints, frames, QPACK"]
        huff["proto::huffman, shared by HPACK and QPACK"]
    end
    L0["L0 message model: wafi-http-types"]
    L4["L4 router: wafi_http::router, one Service from Request to Response"]
    tcp --> s1
    tcp --> s2
    quic --> s3
    s1 --> p1
    s2 --> p2
    s3 --> p3
    s1 --> sem
    s2 --> sem
    s3 --> sem
    s1 --> L4
    s2 --> L4
    s3 --> L4
    L4 --> L0
```

The drivers read bytes from the transport, decode them with their
version's codec, check the result against the shared rules and limits, and
hand the router a `Request`; the router's `Response` goes back the same way.

| Layer | Holds | Depends on | Must not |
| --- | --- | --- | --- |
| L0 model | the types every layer speaks: `Request`, `Response`, `Uri`, `HeaderMap`, `HeaderName`, `HeaderValue`, `Method`, `StatusCode`, `Version`, `Extensions`; the body traits `Body`, `Frame`, `SizeHint` and bodies such as `Full`, `Empty`, `Limited` | `bytes` | know about any wire version |
| L1 codecs | bytes to frames or fields and back, for one version | L0 | do I/O, keep connection state beyond a codec's own (the HPACK table) |
| L2 semantics, limits, errors | what a valid message is, how big it may be, what a failure is | L0 | differ between versions except where an RFC says so |
| L3 drivers | connections, streams, flow control, timeouts, backpressure | L0–L2, transport | decide message validity themselves (they call L2) |
| L4 router | dispatch to handlers, extractors, middleware layers | L0, the Service shape | see the wire version except through `Request::version()` |

## The rules that make it coherent

1. **One message model.** h1, h2 and h3 produce `Request<Body>` and
   consume `Response<Body>` (L0). The router, the WAF
   (`crates/wafi-core/src/waf.rs`), the proxy and the plugins never branch
   on the wire version for semantics.
2. **One set of semantic checks (L2).** Field-name and field-value rules,
   pseudo-header rules, connection-specific headers, `TE`, `Content-Length`
   versus framing, `Host` versus `:authority`, request-target forms, and
   which bytes a request target may hold live once, in `semantics`. Each
   driver calls them. Where the RFCs differ between versions, `semantics`
   holds both rules side by side, named by version.
3. **One limits struct.** Field-section size, number of fields, streams per
   connection and timeouts: `limits::Limits`, filled once from the gateway's
   `[edge]` configuration (`edge_limits` in
   `crates/wafi-core/src/edge/limits.rs`) and passed to every driver. A limit
   means the same thing in every version. Body size limits belong to the
   gateway, and frame and window sizes to each driver.
4. **One error taxonomy.** A malformed message, a limit exceeded or a
   timeout is one `error::Kind`. Each driver maps it to its wire: a 4xx and
   close for h1, RST_STREAM or GOAWAY with the RFC 9113 code for h2, the
   RFC 9114/9204 code (H3_MESSAGE_ERROR, QPACK_DECOMPRESSION_FAILED, …) for
   h3. Logs and metrics use the kind, so a refusal counts the same whichever
   version carried it.
5. **Codecs are pure.** L1 takes bytes and returns frames or fields,
   bounded and linear in its input, and has fuzz targets (`fuzz/` and
   `crates/wafi-http/fuzz`). HPACK and QPACK share the Huffman code
   (`proto::huffman`). QPACK advertises no dynamic table (capacity 0), so
   its decoder has no state shared across streams.
6. **Drivers own only the connection.** Accepting, stream multiplexing,
   flow control, keep-alive, GOAWAY, timeouts and backpressure. Each
   server driver hands the router the same shape and takes the same
   response back.
   - **A client that goes away ends its response at once**, in every
     version: the response body is dropped, and with it the upstream a
     proxy relays it from, instead of at the next write, which for
     server-sent events may be a minute away. h2 sees the stream reset or
     the connection end; h3 watches the stream's `STOP_SENDING` and the
     connection while the response is produced; h1 reads the client's
     side while it waits for the next frame of a response body (the end of
     the stream or an error means the client is gone; as nginx reads it,
     a client that shut only its sending side is gone too; bytes of a
     pipelined next request are kept, up to 64 KiB, and served after).
     Tests: `h1_client_gone` (wafi-http) and `client_gone` (wafi-gateway:
     an event stream through the proxy over h1, h2 and h3, whose upstream
     connection closes within a second of its client).
7. **Extensions sit on the model, not on a version.** WebSocket
   (`ws`: RFC 6455 over an HTTP/1.1 Upgrade; extended CONNECT over h2 or h3
   is not offered), server-sent events (`sse`) and the WHATWG URL
   parser (`url`) use L0 types and L2 rules.

## Where things are

All in `crates/wafi-http/src/` unless named otherwise.

| Path | Holds |
| --- | --- |
| `proto/h1.rs` | HTTP/1.1 request and status lines, field block scan, chunked coding, `ParseError` (with its `kind()`) |
| `proto/h2/{frame,hpack}.rs` | HTTP/2 frames, HPACK |
| `proto/h3/{varint,frame}.rs`, `proto/h3/qpack/` | QUIC varints, HTTP/3 frames and stream types, QPACK (dynamic table capacity 0) |
| `proto/huffman.rs` | the RFC 7541 Huffman code HPACK and QPACK share |
| `semantics.rs` | the message rules every version calls: field values, lowercase names (HTTP/2, HTTP/3), `Host`/`:authority` syntax and agreement, `Content-Length` values, target forms per method, pseudo-fields, connection-specific fields, trailers |
| `limits.rs` | `Limits`, the numbers every driver enforces |
| `error.rs` | `Kind`, why a request or connection was refused, with its HTTP/1.1 status, HTTP/2 code and HTTP/3 code |
| `server/{h1,h2,h3}.rs` | the server drivers; `ServerConfig::from_limits` (h1), `H2ServerConfig::from_limits` (h2); HTTP/3 takes `Limits` per request (`LimitsFn`) |
| `client/{h1,h2}.rs`, `client/mod.rs` | the upstream drivers and the reqwest-like client (`wafi_http::client`) |
| `router.rs`, `body.rs`, `buf.rs`, `headers.rs`, `ws.rs`, `sse.rs`, `url.rs` | the router, bodies, connection buffers, zero-copy field slicing, WebSocket, SSE, WHATWG URLs |
| `simd.rs` | byte-scanning kernels (control bytes, field values, HTTP/2 field names, JSON log escapes), with a portable fallback (`WAFI_SIMD=portable`) |
| `verifier.rs` | the platform certificate verifier, built once and shared by every TLS client |
| `crates/wafi-core/src/edge.rs`, `edge/` | accepts TCP connections, terminates TLS (rustls, or kernel TLS after the handshake: `ktls.rs`), picks h1 or h2 by ALPN or the HTTP/2 preface |
| `crates/wafi-core/src/http3.rs` | binds the UDP socket and quinn; serves through `server::h3` |

## What stays version-specific, on purpose

- **Field names:** HTTP/1.1 tokens of any case, checked in `proto/h1`'s
  scan; HTTP/2 and HTTP/3 lowercase (`semantics::is_valid_lowercase_name`).
- **Empty `Host`:** allowed in HTTP/1.x only (`semantics::is_valid_host`).
- **Connection-specific fields and `TE` other than `trailers`:** HTTP/1.1
  syntax, malformed in HTTP/2 and HTTP/3.
- **A field section over its limit:** HTTP/1.1 and HTTP/3 answer 431.
  HTTP/2 ends the connection (ENHANCE_YOUR_CALM), because HPACK decoding
  stopped mid-block and its dynamic table is out of step (RFC 9113 §4.3).
- **Too many fields:** HTTP/1.1 and HTTP/3 answer 431, HTTP/2 resets the
  stream. `Host` counts as a field in HTTP/1.1; `:authority` does not count
  in HTTP/2 or HTTP/3.
- **A body that disagrees with `Content-Length`, or malformed trailers:**
  in HTTP/1.1 `Content-Length` frames the body, so there is nothing to
  disagree with. HTTP/2 resets the stream (PROTOCOL_ERROR), HTTP/3 resets
  both directions with H3_MESSAGE_ERROR (RFC 9114 §4.1.2), whatever the
  handler is doing: the body reader signals the request task
  (`StreamAbort` in `server/h3.rs`), and the bytes past `Content-Length`
  never reach the handler.

## How HTTP/2 runs a connection's streams

Each HTTP/2 stream's handler and response body are a future that the
connection's task polls itself (`DriverSlot` in `server/h2/conn.rs`), not a
separately spawned task with a response channel:

- Each driver slot has its own waker: a wake queues the slot and wakes the
  connection, which polls only the queued slots (no scan of every stream).
- Drivers put their events (head, data, trailers, end) in a queue the
  connection reads right after polling them; nothing is woken for it.
- Slots are reused, the future set in place in its box, and given back
  with the rest of the stream state once the connection is idle.
- A client reset drops the stream's driver at once, cancelling the handler.
  A panicking handler resets its own stream with INTERNAL_ERROR.
- The chunk semaphore of a streamed response, and the queued-chunk counter
  of a streamed request body, are made only for those; a response's first
  chunk waits in the stream state itself, not in a queue it allocates.

Header blocks are decoded without a copy per string
(`hpack::Decoder::decode_fields_shared`): a plain literal is a slice of the
frame's payload, Huffman-coded ones share one buffer per block, and only
what enters the dynamic table is copied (so that no table entry keeps a
block alive). The fields are dropped as soon as the request head is built.

A handler that never completes holds its stream: it counts against
`max_concurrent_streams` until the client resets the stream or the
connection ends (keep-alive timeout, drain deadline, GOAWAY), which drops
it. The server sets no per-stream handler timeout; the gateway's own
timeouts (upstream first byte, total) run inside the handler. Control
frames (PING, SETTINGS, WINDOW_UPDATE) are answered while handlers are
pending, and a pending or slow stream holds up no other
(`stream_drivers_interleave_contain_panics_and_cancel_on_reset`).

The streams of one connection share its thread. The gateway runs one
single-threaded runtime per core (`edge.per_core_runtime`, on by default),
where a spawned stream task ran on the connection's thread anyway.

## Connections: stalls, caps and early hints

- **A client holding a response back** (`server/h2/stall.rs`): while a
  stream's window, the connection's window or the socket keeps response
  bytes from going out, a clock runs, and each `send_timeout` the client
  must have taken `min_send_rate` bytes a second. Only the client's part is
  timed, so event streams need no exemption. HTTP/1.1 (the edge's
  connection sweep; `server/stall.rs` on the router and redirect listeners)
  and HTTP/3 bound each write instead: their flow control gives the server
  no finer grain that a trickling client could exploit.
- **Caps per connection** (`limits.max_requests_per_connection`,
  `max_connection_age`): a graceful close in each version's own form, with
  no deadline on the requests in flight (a process drain still has one).
- **103 Early Hints** (`early_hints.rs`): the HTTP/1.1 client hands an
  upstream's 103 to the sink the HTTP/2 or HTTP/3 server put in the request;
  only `Link` fields pass, at most 4 responses of 8 KiB. HTTP/1.1 clients get
  none, as many mishandle interim responses (nginx advises the same). gRPC
  upstreams (HTTP/2) send none.
- **Priorities** (RFC 9218, `priority.rs`): the `priority` request header,
  the origin's `priority` response header over it, and HTTP/2's
  PRIORITY_UPDATE (kept for streams not yet open, at most
  `max_concurrent_streams`, each metered as a control frame). HTTP/2 writes
  response heads as they come and data most urgent first, the
  non-incremental stream of the lowest ID alone and incremental ones in
  turn; with no signal on a connection it takes turns as before. HTTP/3
  maps urgency to QUIC send priority from the headers (PRIORITY_UPDATE on
  the control stream is ignored). RFC 7540's priority tree is ignored.
- **Not done: a QPACK dynamic table.** HTTP/2 has HPACK's table; over
  HTTP/3 the static table and Huffman coding already cover the common
  fields, and a table would let one stream's header block wait on another's
  encoder instructions (blocked streams) and add per-connection memory an
  attacker fills. It saves bytes only on repeated long values (cookies,
  user agents) of requests on one connection; revisit if HTTP/3 header bytes
  show in measurements.
- **Not done: HTTP/3 to upstreams.** Upstreams are a network hop away, where
  QUIC's advantages over HTTP/2 are small.

## How it is proven

- L0: differential tests against the replaced `http`, `http-body` and
  `http-body-util` crates (`crates/wafi-http-types/tests`).
- L1: fuzz targets per codec; HPACK and QPACK against their RFC examples.
- L2: `crates/wafi-http/tests/it/cross_version.rs`. One table of requests goes
  through the h1, h2 and h3 servers, each written by hand in that
  version's wire format: valid requests, malformed fields and targets,
  `Host`/authority cases, `Content-Length`, CONNECT and OPTIONS forms,
  cookies, `TE`, and field count and section size at and over the limits.
  Every version must give the same accept or refuse and, when it accepts,
  the same `Request`.
- L3: h2spec, h3spec, Autobahn (WebSocket), smuggle.py (HTTP/1.1, and the
  same downgrade probes over HTTP/2 and HTTP/3), smuggler, HTTP Garden
  ([evaluation.md](../benchmarks/evaluation.md)), the security suites in
  `crates/wafi-http/tests` (`h1_security.rs`, `h2_server_security.rs`,
  `router_security.rs`) and the gateway's integration tests.
- Performance: instructions per request on the build VM and the rig
  scenarios ([benchmarks/proxy-results.md](../benchmarks/proxy-results.md))
  before and after a change.

## History

Measurements and behaviour changes, kept with their dates; the sections
above describe the code as it is.

**Behaviour that changed when h1 and h2 moved onto the shared rules
(2026-12-28):**
- HTTP/2 and HTTP/3 accept a `Content-Length` list of one value (`5, 5`),
  as HTTP/1.1 did.
- HTTP/1.1 refuses:
  - a CONNECT whose target is not authority-form;
  - a CONNECT whose `Host` differs from its target;
  - a `Host` that is not a valid URI authority (such as one containing
    `{`).
- HTTP/2 refuses an http(s) request with neither `:authority` nor `Host`,
  HTTP/3's rule from h3spec.
- HTTP/2 and HTTP/3 enforce the field-count limit HTTP/1.1 had.
- HTTP/3's field-section limit gets the 8 KiB floor of the other two.
- HTTP/2 and HTTP/3 keep `:authority` as `Host` on `OPTIONS *`, whose
  target carries no authority.

**HTTP/3 and a body shorter than `Content-Length` (2026-12-29).** Before,
HTTP/3 answered a missing body 400 and left the rest to the handler, which
a proxy answered 502; nothing reached the backend either way. Now the
stream is reset as described above.

**HTTP/2 streams moved into the connection's task (2026-12-29).** Before,
each stream was a `tokio::spawn`ed task; a panicking handler's task died
and the stream was never answered. Flow control, the write queue's
fairness, every limit and the flood defences stayed unchanged. Per request
(`alloc_per_request h2`, one stream at a time, callgrind on the build VM,
three runs each):

| | allocations | instructions |
| --- | ---: | ---: |
| before (`b6a9f3c`) | 57.0 | 81,654–82,088 |
| streams in the connection's task | 53.0 | 75,786–76,517 |
| and header strings sliced, not copied | 33.0 | 73,775–74,975 |
| and a response's first chunk held inline | 32.0 | 74,472–74,624 |

(The benchmark's client sends its 11 fields as literals never indexed; a
browser indexes most of them, so it saves fewer copies there.)

Latency was checked on one connection asking for 4 × 1 MiB and 20 × 1 KiB
at once (a benchmark rig, nghttp, 600 small streams a round, 2026-12-29):
the small streams' p99 was 11.4–16.3 ms before and after the change over
26 alternating rounds each. About one round in ten, on either binary, had
one small stream at 208–211 ms (the old binary in 2 of 26 rounds, the new
one in 3 of 26), near TCP's 200 ms floor (minimum retransmission timeout,
longest delayed ACK). Of the four such rounds `nstat` recorded, three had a
client retransmission or tail-loss probe and one only more delayed ACKs;
none had a retransmission timeout. This is taken as TCP behaviour, not a
server stall, since the old binary shows it too.
