# HTTP in WaFi: one model, three wire versions

How HTTP/1.1, HTTP/2 and HTTP/3 fit together in WaFi's own stack (the
`http`, `http-body`, `http-body-util`, `h3` and `h3-quinn` crates replaced,
2026-12-28; issues #135, #136). The rule: **every version decodes into the
same message model, is judged by the same semantic rules and limits, and is
served by the same router**. What differs between versions is only the
wire: framing, header compression, multiplexing and the transport.

## Layers

```
        ┌──────────────────────────────────────────────────────────────┐
  L4    │ router (Router, handlers, extractors, layers)                │  wafi-http::router
        │   one Service: http::Request<Body> -> http::Response<Body>   │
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
        │ HeaderValue, Method, StatusCode, Version, Extensions         │  (used as `http`)
        │ body traits: Body, Frame, SizeHint; Full, Empty, Limited ... │  wafi-http-body(-util)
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

1. **One message model.** h1, h2 and h3 produce `http::Request<Body>` and
   consume `http::Response<Body>` (L0). The router, the WAF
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

## Module map

| Today (before the move) | Becomes |
| --- | --- |
| `h1/parse.rs` | `proto/h1.rs` (request/status line, field block, chunked) |
| `h1/server.rs`, `h1/client.rs` | `server/h1.rs`, `client/h1.rs` |
| `h2/frame.rs`, `h2/hpack.rs` | `proto/h2/{frame,hpack}.rs`; Huffman to `proto/huffman.rs` |
| `h2/server.rs`, `h2/client.rs` | `server/h2.rs`, `client/h2.rs` |
| `wafi-core/src/http3.rs` + `h3`/`h3-quinn` | `proto/h3/{varint,frame,qpack}`, `server/h3.rs`; wafi-core only binds the UDP socket |
| checks spread over h1/server, h2/mod (`is_valid_header_value`, `is_valid_authority`), http3.rs (`validate_h3_request_headers`) | `semantics.rs` |
| limits spread over drivers and `wafi-core/src/config.rs` | `limits.rs` (config maps into it) |
| `client.rs` (the reqwest-like client), `router.rs`, `body.rs`, `buf.rs`, `headers.rs`, `ws.rs`, `sse.rs`, `url.rs` | unchanged places; `headers.rs` keeps the zero-copy field slicing used by `proto` |

Public paths kept for callers (`wafi_http::h1::...`, `wafi_http::h2::...`)
are re-exported from the new places during the move, then the callers
(wafi-core `edge.rs`, `upstream_pool.rs`, `grpc.rs`, wafi-wasm `grpc.rs`,
tests) are switched and the re-exports removed.

## How it is proven

- L0: differential tests against the replaced `http`/`http-body` crates
  (`crates/wafi-http-types/tests`, `crates/wafi-http-body*/tests`).
- L1: fuzz targets per codec; HPACK/QPACK against their RFC examples.
- L2: one table-driven test feeding the same messages through h1, h2 and
  h3 and asserting the same accept/reject and the same `Request`.
- L3: h2spec, h3spec, Autobahn (WebSocket), smuggle.py, smuggler, HTTP
  Garden (docs/evaluation.md C1–C8), and the gateway tests.
- Performance: instructions per request on the build VM and the rig
  scenarios (docs/proxy-comparison.md) before and after.
