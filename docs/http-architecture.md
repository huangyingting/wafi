# HTTP in WaFi: one model, three wire versions

How HTTP/1.1, HTTP/2 and HTTP/3 fit together in WaFi's own stack (the
`http`, `http-body`, `http-body-util`, `h3` and `h3-quinn` crates replaced,
2026-12-28; issues #135, #136). The rule: **every version decodes into the
same message model, is judged by the same semantic rules and limits, and is
served by the same router**. What differs between versions is only the
wire: framing, header compression, multiplexing and the transport.

Two crates: `wafi-http-types` holds layer L0 (the message model and the
body traits, `body` and `body::util`), and `wafi-http` everything above it,
re-exporting the model (`wafi_http::types`, and the common types at its
root). Code names them by their own names; the replaced crates' names
(`http`, `http-body`, `http-body-util`) are used only by tests and the
comparison workspaces that need the originals (`http1`, `http-orig`).

## Layers

```
        ┌──────────────────────────────────────────────────────────────┐
  L4    │ router (Router, handlers, extractors, layers)                │  wafi-http::router
        │   one Service: Request<Body> -> Response<Body>              │
        ├──────────────────────────────────────────────────────────────┤
  L3    │ server drivers          │ client drivers + pool              │  wafi-http::server::{h1,h2,h3}
        │ h1   h2   h3            │ h1   h2                            │  wafi-http::client::{h1,h2}
        │ (connection loop, streams, flow control, timeouts)           │
        ├──────────────────────────────────────────────────────────────┤
  L2    │ semantics: RFC 9110 field and message rules, shared         │  wafi-http::semantics
        │ limits: one struct for every version                         │  wafi-http::limits
        │ errors: one taxonomy, mapped to 4xx / RST_STREAM / H3 codes  │  wafi-http::error
        ├──────────────────────────────────────────────────────────────┤
  L1    │ wire codecs, pure (no I/O), fuzzed                           │  wafi-http::proto
        │ h1: request/status line, fields, chunked                     │    ::h1
        │ h2: frames, HPACK          h3: varint, frames, QPACK         │    ::h2  ::h3
        │ huffman (HPACK and QPACK share the code)                     │    ::huffman
        ├──────────────────────────────────────────────────────────────┤
  L0    │ message model: Request, Response, Uri, HeaderMap, HeaderName,│  wafi-http-types
        │ HeaderValue, Method, StatusCode, Version, Extensions         │  (re-exported by wafi-http)
        │ body traits: Body, Frame, SizeHint; Full, Empty, Limited ... │  wafi-http-types::body
        └──────────────────────────────────────────────────────────────┘
  transport: TCP (+ rustls, ALPN h2 / http/1.1) for h1 and h2; QUIC (quinn + rustls) for h3
```

| Layer | Holds | Depends on | Must not |
| --- | --- | --- | --- |
| L0 model | the types every layer speaks | `bytes` | know about any wire version |
| L1 codecs | bytes ⇄ frames/fields for one version | L0 | do I/O, keep connection state beyond a codec's own (HPACK/QPACK tables) |
| L2 semantics, limits, errors | what a valid message is, how big it may be, what a failure is | L0 | differ between versions except where an RFC says so |
| L3 drivers | connections, streams, flow control, timeouts, backpressure | L0–L2, transport | decide message validity themselves (they call L2) |
| L4 router | dispatch to handlers | L0, the Service shape | see the wire version except through `Request::version()` |

## The rules that make it coherent

1. **One message model.** h1, h2 and h3 produce `Request<Body>` and
   consume `Response<Body>` (L0). The router, the WAF
   (`wafi-core/src/waf.rs`), the proxy and the plugins never branch on the
   wire version for semantics.
2. **One set of semantic checks (L2).** Field-name and field-value rules,
   pseudo-header rules, connection-specific headers, `TE`, `Content-Length`
   versus framing, `Host` versus `:authority`, request-target forms, and the
   request-target encoding of #135 live once in `semantics`. Each driver
   calls them. Where RFCs differ between versions, `semantics` holds both
   rules side by side, named by version. Smuggling and desync come from
   two parsers disagreeing; one rule set means the WAF, the router and the
   upstream see one message.
3. **One limits struct.** Header bytes, field-section size, number of
   fields, body size, streams per connection, frame sizes, timeouts:
   `limits::Limits`, filled once from the gateway config (`edge.*`) and
   passed to every driver. A limit means the same thing in every version.
4. **One error taxonomy.** A malformed message, a limit exceeded or a
   timeout is one `error::Error` kind. Each driver maps it to its wire:
   a 4xx and close for h1, RST_STREAM or GOAWAY with the RFC 9113 code for
   h2, the RFC 9114/9204 code (H3_MESSAGE_ERROR, QPACK_DECOMPRESSION_FAILED, …)
   for h3. Logs and metrics use the kind, so a refusal counts the same
   whichever version carried it.
5. **Codecs are pure.** L1 takes bytes and returns frames or fields,
   bounded and linear in its input, and has a fuzz target each (`fuzz/`).
   HPACK and QPACK share the Huffman code (`proto::huffman`). QPACK
   advertises no dynamic table (capacity 0), so its decoder has no shared
   state across streams.
6. **Drivers own only the connection.** Accepting, stream multiplexing,
   flow control, keep-alive, GOAWAY, timeouts and backpressure. Each
   server driver hands the router the same shape and takes the same
   response back.
7. **Extensions sit on the model, not on a version.** WebSocket
   (`ws`: RFC 6455 over h1 Upgrade, RFC 8441 extended CONNECT over h2,
   RFC 9220 over h3), server-sent events (`sse`), the WHATWG URL parser
   (`url`) use L0 types and L2 rules.

## Where things are

All in `crates/wafi-http/src/` unless named otherwise (moved 2026-12-28).

| Path | Holds |
| --- | --- |
| `proto/h1.rs` | HTTP/1.1 request and status lines, field block scan, chunked coding, `ParseError` (with its `kind()`) |
| `proto/h2/{frame,hpack}.rs` | HTTP/2 frames, HPACK |
| `proto/h3/{varint,frame,qpack/}` | QUIC varints, HTTP/3 frames and stream types, QPACK (dynamic table capacity 0) |
| `proto/huffman.rs` | the RFC 7541 Huffman code HPACK and QPACK share |
| `semantics.rs` | the message rules every version calls: field values, lowercase names (HTTP/2, HTTP/3), `Host`/`:authority` syntax and agreement, `Content-Length` values, target forms per method, pseudo-fields, connection-specific fields, trailers |
| `limits.rs` | `Limits`, the numbers every driver enforces; wafi-core fills it once (`edge::edge_limits`) |
| `error.rs` | `Kind`, why a request or connection was refused, with its HTTP/1.1 status, HTTP/2 code and HTTP/3 code |
| `server/{h1,h2,h3}.rs` | the server drivers; `ServerConfig::from_limits`, `H2ServerConfig::from_limits`, HTTP/3 takes `Limits` per request (`LimitsFn`) |
| `client/{h1,h2}.rs`, `client/mod.rs` | the upstream drivers and the reqwest-like client (`wafi_http::client`) |
| `router.rs`, `body.rs`, `buf.rs`, `headers.rs`, `ws.rs`, `sse.rs`, `url.rs` | the router, bodies, connection buffers, zero-copy field slicing, WebSocket, SSE, WHATWG URLs |
| `crates/wafi-core/src/http3.rs` | binds the UDP socket and quinn; serves through `server::h3` |

What stays version-specific, on purpose:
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
  (`StreamAbort`), and the bytes past `Content-Length` never reach the
  handler. (Before 2026-12-29 HTTP/3 answered a missing body 400 and left
  the rest to the handler, which a proxy answered 502; nothing reached
  the backend either way.)

HTTP/2 streams run in the connection's task (2026-12-29). Each stream's
handler and response body are a driver future that the connection polls
itself (`server/h2.rs`, `DriverSlot`), instead of a `tokio::spawn`ed task
with a response channel:
- Each driver slot has its own waker: a wake queues the slot and wakes the
  connection, which polls only the queued slots (no scan of every stream).
- Drivers put their events (head, data, trailers, end) in a queue the
  connection reads right after polling them; nothing is woken for it.
- Slots are reused, the future set in place in its box, and given back
  with the rest of the stream state once the connection is idle.
- A client reset drops the stream's driver at once (the handler is
  cancelled, as `abort` did). A panicking handler resets its own stream
  with INTERNAL_ERROR; before, its task died and the stream was never
  answered.
- The chunk semaphore of a streamed response, and the queued-chunk counter
  of a streamed request body, are made only for those; a response's first
  chunk waits in the stream state itself, not in a queue it allocates.

Header blocks are decoded without a copy per string
(`hpack::Decoder::decode_fields_shared`): a plain literal is a slice of the
frame's payload, Huffman-coded ones share one buffer per block, and only
what enters the dynamic table is copied (so that no table entry keeps a
block alive). The fields are dropped as soon as the request head is built.

Flow control, the write queue's fairness, every limit and the flood
defences are unchanged. Per request (`alloc_per_request h2`, one stream at
a time, callgrind on the build VM, three runs each):

| | allocations | instructions |
| --- | ---: | ---: |
| before (b6a9f3c) | 57.0 | 81,654–82,088 |
| streams in the connection's task | 53.0 | 75,786–76,517 |
| and header strings sliced, not copied | 33.0 | 73,775–74,975 |
| and a response's first chunk held inline | 32.0 | 74,472–74,624 |

(The benchmark's client sends its 11 fields as literals never indexed; a
browser indexes most of them, so it saves fewer copies there.)

A handler that never completes holds its stream as a spawned task did:
it counts against `max_concurrent_streams` until the client resets the
stream or the connection ends (keepalive timeout, drain deadline, GOAWAY),
which drops it; the server sets no per-stream handler timeout, before or
after, and the gateway's own timeouts (upstream first byte, total) run
inside the handler as before. Control frames (PING, SETTINGS, WINDOW_UPDATE)
are answered while handlers are pending, and a pending or slow stream
holds up no other (`stream_drivers_interleave_contain_panics_and_cancel_on_reset`).
On one connection asking for 4 × 1 MiB and 20 × 1 KiB at once (rig 2,
nghttp, 600 small streams a round, 2026-12-29), the small streams' p99
was 11.4–16.3 ms before and after the change over 26 alternating rounds
each. About one round in ten, on either binary, had one small stream at
208–211 ms (base in 2 of 26 rounds, the driver build in 3 of 26), near
TCP's 200 ms floor (minimum retransmission timeout, longest delayed
ACK). Of the four such rounds `nstat` recorded, three had a client
retransmission or tail-loss probe and one only more delayed ACKs; none
had a retransmission timeout. Taken as TCP, not a server stall, since
the old binary shows it too.

On a multi-threaded runtime the
streams of one connection now share its thread; the gateway runs one
current-thread runtime a core (`edge.per_core_runtime`), where a spawned
stream task ran on the connection's thread anyway.

Behaviour that changed when h1 and h2 moved onto the shared rules
(2026-12-28):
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

## How it is proven

- L0: differential tests against the replaced `http`, `http-body` and
  `http-body-util` crates (`crates/wafi-http-types/tests`).
- L1: fuzz targets per codec; HPACK/QPACK against their RFC examples.
- L2: `crates/wafi-http/tests/cross_version.rs`. One table of 20
  requests goes through the h1, h2 and h3 servers, each written in that
  version's wire format: valid requests, malformed fields and targets,
  `Host`/authority cases, `Content-Length`, CONNECT and OPTIONS forms,
  cookies, `TE`, and field count and section size at and over the limits.
  Every version must give the same accept or refuse and, when it accepts,
  the same `Request`.
- L3: h2spec, h3spec, Autobahn (WebSocket), smuggle.py (HTTP/1.1, and
  the same 19 downgrade probes over HTTP/2 and HTTP/3), smuggler, HTTP
  Garden (docs/evaluation.md C1–C8), and the gateway tests.
- Performance: instructions per request on the build VM and the rig
  scenarios (docs/proxy-benchmark-results.md) before and after.
