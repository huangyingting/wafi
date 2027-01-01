# The HTTP stack and the gateway's listeners

## 1. What it does

WaFi speaks HTTP with its own code: servers for HTTP/1.1, HTTP/2 and HTTP/3,
upstream clients for HTTP/1.1 and HTTP/2, a router, WebSocket and
server-sent events. The only outside pieces on this path are the async
runtime (tokio), TLS (rustls) and the QUIC transport (quinn).

It is for two readers: the rest of the gateway, which gets one request type
whatever protocol the client used, and anyone changing the wire code or
asking why a request was refused.

Words used below:

- **Framing**: how a receiver knows where a message ends. **Request
  smuggling** is an attack in which two servers disagree about it.
- **Stream**: one request and response inside an HTTP/2 or HTTP/3 connection.
- **Flow control**: the receiver grants the sender a "window" of bytes it may
  send; it grants more as it consumes them.
- **HPACK / QPACK**: header compression of HTTP/2 / HTTP/3.

Out of scope here: TLS and certificates ([tls.md](tls.md)), what the gateway
does with a request (WAF, routing to sites, caching, body limits), and the
layer-4 TCP and UDP proxies. The design rules behind the layering are in
[architecture/http.md](../architecture/http.md).

## 2. Where the code is

| Path | Holds |
| --- | --- |
| `crates/wafi-http-types/src/` | `Request`, `Response`, `Uri`, `HeaderMap`, body traits |
| `crates/wafi-http/src/proto/h1.rs` | HTTP/1.1 head parser, framing rules, chunked decoder |
| `crates/wafi-http/src/proto/h2/` | HTTP/2 frames and HPACK |
| `crates/wafi-http/src/proto/h3/` | QUIC integers, HTTP/3 frames, QPACK |
| `crates/wafi-http/src/semantics.rs` | message rules shared by every version |
| `crates/wafi-http/src/limits.rs`, `error.rs` | shared limits and refusal kinds |
| `crates/wafi-http/src/server/` | `h1.rs`, `h2.rs` and `h2/`, `h3.rs`, `stall.rs` |
| `crates/wafi-http/src/client/` | upstream drivers (`h1.rs`, `h2/`) and a small general client (`mod.rs`) |
| `crates/wafi-http/src/router.rs`, `ws.rs`, `sse.rs`, `url.rs` | router, WebSocket, server-sent events, URL parsing |
| `crates/wafi-http/src/priority.rs`, `early_hints.rs`, `buf.rs`, `simd.rs` | priorities, 103 responses, connection buffers, byte scanning |
| `crates/wafi-core/src/edge.rs`, `edge/` | public TCP listener: admission, protocol selection, idle sweep, drain, port 80 redirect |
| `crates/wafi-core/src/http3.rs` | HTTP/3 listener on UDP |
| `crates/wafi-core/src/handoff.rs` | passing listening sockets to a successor process |
| `crates/wafi-core/src/site_proxy/websocket.rs` | WebSocket proxying and message inspection |

## 3. Architecture

```mermaid
flowchart TD
    client(["Clients"])
    subgraph listeners["Gateway listeners (wafi-core)"]
        adm["Admission: ban, overload, descriptor budget, connection caps"]
        tls["TLS, chooses h2 or http/1.1 by ALPN"]
        h3l["UDP listener and QUIC (quinn)"]
        sweep["Sweep every second: idle, stalled, silent WebSocket"]
    end
    subgraph drivers["Server drivers (wafi-http)"]
        s1["server h1"]
        s2["server h2"]
        s3["server h3"]
    end
    subgraph shared["Shared rules"]
        codec["Wire codecs, no I/O"]
        sem["semantics, limits, error kinds"]
    end
    gw["Gateway handler: one Request, one Response"]
    up["Upstream clients: h1 pool, h2 pool"]
    origin(["Upstream servers"])

    client -->|TCP| adm --> tls
    client -->|UDP| h3l
    tls --> s1 & s2
    h3l --> s3
    sweep -.->|closes| tls
    s1 & s2 & s3 --> codec
    s1 & s2 & s3 --> sem
    s1 & s2 & s3 --> gw
    gw --> up --> origin
```

With `edge.per_core_runtime` (the default) each CPU core runs its own
single-threaded runtime and accept loop, on its own `SO_REUSEPORT` socket, so
a connection stays on one core (`edge.rs` `accept_loops`).

## 4. Key flows

### A connection from accept to the first request

```mermaid
sequenceDiagram
    participant C as Client
    participant A as Accept loop
    participant G as EdgeAcceptor
    participant D as Server driver
    participant H as Gateway handler
    C->>A: TCP connect
    A->>G: accept
    G->>G: banned or overloaded? descriptors and connection caps
    G->>C: read the ClientHello, TLS handshake, with a deadline
    alt ALPN is h2 or http/1.1
        G->>D: start that driver
    else no ALPN, or plain TCP
        D->>C: read first bytes
        D->>D: HTTP/2 preface means h2, anything else h1
    end
    C->>D: request
    D->>D: parse, check shared rules and limits
    D->>H: Request
    H-->>D: Response
    D-->>C: response
```

A banned source is dropped before the handshake, so it costs no signature.

### HTTP/1.1 request body

A body of up to 64 KiB that arrived with the head is handed over directly.
A larger or chunked one is pumped by the same task that runs the handler,
through a channel four chunks deep, so a slow handler slows the socket
reads (`server/h1.rs` `drive_streaming_handler`).

```mermaid
sequenceDiagram
    participant C as Client
    participant D as h1 driver
    participant H as Handler
    C->>D: head with Expect 100-continue
    D->>H: Request with a streaming body
    alt handler refuses without reading the body
        H-->>D: response
        D-->>C: response, then close after a bounded linger
    else handler starts reading
        H->>D: first read
        D-->>C: 100 Continue
        loop until the framing says the body ended
            C->>D: body bytes
            D->>H: chunk
        end
        H-->>D: response
        D-->>C: response, connection may be reused
    end
```

A connection is reused only if the request body was read completely and
correctly. While a response is produced, the driver also watches the read
side: if the client goes away, the response and the upstream behind it are
dropped at once. Up to 64 KiB of a pipelined next request is kept.

A response sent before the body was read (a refused upload) closes the
connection. Closing with unread bytes would reset it and the client could lose
the response, so the driver first shuts its sending side and reads and discards
what still arrives, until the client closes or pauses for 2 s, for at most
`lingering_close_ms` and 16 MiB (`server/h1.rs` `linger`).

### HTTP/2 graceful drain

On shutdown, reload, or a per-connection cap:

```mermaid
sequenceDiagram
    participant C as Client
    participant S as h2 connection
    S->>C: GOAWAY with the highest possible stream ID
    S->>C: PING
    C-->>S: PING ack (or up to 1 s passes)
    S->>C: GOAWAY with the last stream ID really accepted
    Note over S,C: streams in flight finish, newer ones get REFUSED_STREAM
    S->>C: close when no stream is left, or at the drain deadline
```

The two steps avoid refusing requests the client had already sent.

### An upstream request

```mermaid
sequenceDiagram
    participant H as Handler
    participant P as h1 pool (per thread)
    participant U as Upstream
    H->>P: send
    alt an idle connection exists
        P->>U: request
        U--xP: closed while idle
        P->>U: redial once (idempotent method, replayable body)
    else none
        P->>U: dial, retrying transient connect failures within connect_patience
        P->>U: request
    end
    alt upstream answers early and stops reading
        U-->>P: 413 or similar, then close
        P-->>H: that answer, connection not reused
    else
        U-->>P: response
        P-->>H: response, connection returned when the body is read
    end
```

## 5. Algorithms and data structures

### One set of rules for every version

Each driver decodes its wire format and then calls the same functions in
`semantics.rs`, so a WAF, a router and an upstream never see different
messages because of the protocol. For HTTP/2 and HTTP/3,
`request_from_fields` does this:

```mermaid
flowchart TD
    f["Decoded field lines"] --> p{"Pseudo-fields: known, once, before other fields?"}
    p -->|no| bad["Malformed"]
    p -->|yes| n{"Names lowercase tokens, values without controls or edge spaces?"}
    n -->|no| bad
    n --> c{"Connection-specific field, or TE other than trailers?"}
    c -->|yes| bad
    c -->|no| h{"One valid Host, equal to authority?"}
    h -->|no| bad
    h -->|yes| l{"Content-Length values digits and all equal?"}
    l -->|no| bad
    l -->|yes| t{"Target form allowed for the method?"}
    t -->|no| bad
    t -->|yes| ok["Request, with Cookie fields joined"]
```

HTTP/1.1 applies the same Host, authority, target-form and `Content-Length`
rules to its own parse. A malformed message never reaches the handler.

### HTTP/1.1 framing (anti-smuggling)

The parser is strict and has no recovery: it refuses bare line feeds, folded
header lines, space before a colon, and control bytes. Framing is then
decided as follows (`proto/h1.rs` `resolve_request_framing`):

```mermaid
flowchart TD
    a{"Transfer-Encoding and Content-Length both present?"} -->|yes| r["400, close"]
    a -->|no| b{"Transfer-Encoding present?"}
    b -->|yes| c{"HTTP/1.1, and chunked exactly once as the final coding?"}
    c -->|no| r2["400 or 501, close"]
    c -->|yes| ch["Chunked body"]
    b -->|no| d{"Content-Length?"}
    d -->|"digits, all copies equal"| fx["Fixed-length body"]
    d -->|invalid| r
    d -->|absent| e["No body"]
```

The chunked decoder bounds a size line (4 KiB) and trailers (16 KiB, 64
fields), and refuses trailer fields that would change framing or routing.
A protocol upgrade is honoured only with `Connection: upgrade` and no body.

### Header compression bounds

- **HPACK** counts the decoded size (name, value and 32 bytes per field)
  while decoding and stops at the limit, so a small "compression bomb" cannot
  expand in memory. Because the shared table is then out of step, the whole
  connection is closed. The encoder table it keeps for a peer is at most
  64 KiB. `Authorization`, `Cookie`, `Proxy-Authorization` and `Set-Cookie`
  are never added to a compression table.
- **QPACK** runs with a dynamic table of size 0: only the static table and
  Huffman coding. No stream depends on another, and no memory is shared.

### Flood defences

Each connection has two token buckets: one for stream resets, one for
"free" frames. An empty bucket closes the connection.

| Attack | Defence | Where |
| --- | --- | --- |
| Rapid reset, or provoking the server to reset | reset bucket: 100, refilled 50 per second | `server/h2/limits.rs`, `server/h3.rs` |
| PING, SETTINGS, PRIORITY, unknown frames, tiny WINDOW_UPDATE | control bucket: 500, refilled 50 per second | `server/h2/frames.rs`, `server/h3.rs` |
| Endless CONTINUATION | at most 8 frames, size capped, no interleaving, must finish within the header timeout | `frames.rs`, `conn.rs` |
| Tiny DATA frames piling up | DATA under 64 bytes (128 on HTTP/3) is metered; on HTTP/2 at most 2048 unread chunks a stream and 8192 a connection | `frames.rs` |
| Client that stops reading | reads stop at 256 KiB of unsent output | `conn.rs` |
| Reopening streams while the server is overloaded | streams refused; after twice the stream limit the connection is drained | `frames.rs` `refuse_for_overload` |

HTTP/2 also records a client fingerprint (its first SETTINGS and connection
WINDOW_UPDATE) that security rules can use.

### HTTP/2: streams without tasks

A connection is one task. Each stream's handler is a future the connection
polls itself, in a reusable slot with its own waker, so a wake-up polls only
that stream (`server/h2/conn.rs` `DriverSlot`). A client reset drops the
future, which cancels the upstream request; a panicking handler resets only
its own stream. A streamed response may have four chunks queued before its
body is no longer polled. One poll of a connection runs at most 32 loop
turns, then yields.

Output is taken from streams in turn. If any priority was signalled
(RFC 9218 `priority` header or PRIORITY_UPDATE), response heads go first,
then data by urgency; within one urgency a non-incremental response is sent
alone and incremental ones alternate. HTTP/3 maps urgency to the QUIC
stream priority.

### Clients that hold a response back

HTTP/2 flow control lets a client keep a response open while taking almost
nothing. A clock runs only while the client is the cause
(`server/h2/stall.rs`):

```mermaid
stateDiagram-v2
    [*] --> Free
    Free --> Held: window is zero or socket is full
    Held --> Held: period over, enough bytes taken
    Held --> Free: period over, nothing held any more
    Held --> Closed: period over, less than min_send_rate times period
    Closed --> [*]
```

A stalled stream window resets that stream; a stalled connection window or
socket closes the connection. A response waiting on its upstream (an event
stream, LLM tokens) is never judged. HTTP/1.1 and HTTP/3 instead bound each
write with `send_timeout`.

### The connection sweep

Arming a timer for every keep-alive read is costly, so the listener checks
all connections once a second (`edge/activity.rs` `sweep`):

```mermaid
flowchart TD
    c["Each open connection"] --> u{"Upgraded to WebSocket?"}
    u -->|yes| w{"No bytes either way for websocket_idle_timeout?"}
    w -->|yes| x["Close: websocket_idle"]
    u -->|no| a{"Any request in flight?"}
    a -->|no| i{"Idle longer than idle_timeout (5 s when 80 percent full)?"}
    i -->|yes| y["Close: idle"]
    a -->|yes| s{"HTTP/1.1 write pending longer than send_timeout?"}
    s -->|yes| z["Close: send_stall"]
```

### Buffers

Connection buffers come from a per-thread pool, are never zeroed before a
read, and are given back while a connection is idle.

### Router

`router.rs` matches method and path patterns (literal segments, parameters,
a final catch-all) with the most specific pattern first, and offers typed
extractors and middleware. It serves the admin API, the health listener and
the parts of the public path that need it.

### WebSocket

Proxying needs an HTTP/1.1 Upgrade. The gateway accepts only a single
`websocket` upgrade token with a valid key, sends the upstream a rebuilt set
of upgrade headers, and checks the upstream's `Sec-WebSocket-Accept` before
switching. Without message inspection, bytes are copied both ways. With it,
`ws.rs` reassembles messages (size-bounded, text checked as UTF-8, masking
direction enforced) and the WAF judges client messages.

### Server-sent events and URLs

`sse.rs` strips line breaks from event names and ids, so a value cannot
inject another event. `url.rs` parses URLs as browsers do (for example
`http://2130706433/` is 127.0.0.1), for checks against internal addresses.

### Failure behaviour

Everything here fails closed. A protocol error ends the request or the
connection; there is no salvage of malformed input. One taxonomy
(`error.rs`) maps each refusal to HTTP/1.1 statuses, HTTP/2 codes and HTTP/3
codes.

## 6. Configuration

Settings are in `[edge]` of `gateway.toml` (defaults from
`config/edge.rs`); `edge_limits` turns them into the drivers' limits.

| Setting | Default | Meaning |
| --- | ---: | --- |
| `max_connections` / `max_connections_per_ip` | 20000 / 256 | connection caps (IPv6 counted per /64; trusted proxies exempt from the per-IP cap) |
| `max_header_bytes` | 32 KiB | request head size (at least 8 KiB applies); at most 100 fields |
| `http2_max_concurrent_streams` | 128 | HTTP/2 and HTTP/3 |
| `header_read_timeout_ms` | 10000 | whole head |
| `body_read_timeout_ms` | 30000 | total for a body the gateway buffers; longest pause for a body streamed upstream; on HTTP/3 also the total for any body |
| `idle_timeout_ms` | 60000 | between requests; also the HTTP/1.1 and HTTP/3 pause inside a body |
| `send_timeout_ms` / `min_send_rate` | 60000 / 240 | slow readers |
| `lingering_close_ms` | 5000 (at most 30000, 0 off) | HTTP/1.1: reading on after a refused upload |
| `max_requests_per_connection`, `max_connection_age_ms` | 0 (off) | graceful close |
| `websocket_idle_timeout_ms` | 600000 | silent WebSocket |
| `per_core_runtime` | true | one runtime per core |

Also: `http3` (top level, off), `http_redirect_listen`, per-site
`early_hints` (off), `[timeouts] shutdown_drain_ms` (30000), and
`[upstream_pool] connect_patience_ms` (5000). The upstream HTTP/1.1 pool
keeps connections 90 s idle and 300 s in all by default.

Fixed in code: HTTP/2 windows (1 MiB a stream, 4 MiB a connection), flood
budgets, HTTP/2 keep-alive PING (30 s, 20 s to answer), and a 2 s grace in
which an idle connection may still send one request while draining.

HTTP/3 listener specifics (`http3.rs`): no 0-RTT, no datagrams, the same
windows as HTTP/2, and at half of `max_connections` new clients must first
prove their address (QUIC Retry).

## 7. Observability

- `wafi_gateway_connections_rejected_total`: refused by connection caps.
- `wafi_gateway_connections_closed_total{reason}`: `idle`, `send_stall`,
  `stream_stall`, `websocket_idle`, `banned`, `h2_flood`.
- `wafi_gateway_rejected_total{reason="http_<kind>"}`: requests the servers
  refused, with the same kinds for every version (`malformed`,
  `limit_field_section`, `timeout`, `flood`, `unsupported`, ...).
- `wafi_gateway_fd_rejected_total`: refused for lack of file descriptors.
- Connection errors are logged at debug level. There are no per-protocol
  connection or stream gauges.

## 8. Testing

- `crates/wafi-http/tests/it/`: `cross_version.rs` sends one table of
  requests through all three servers and requires the same verdict;
  `h1_security.rs`, `h2_server_security.rs`, `h2_data_queues.rs`,
  `server_timers.rs`, response framing, client and router suites.
- Fuzz targets: `crates/wafi-http/fuzz` (HTTP/1.1 head, chunked and
  responses, h1/h2/h3 servers, h2 client and frames, HPACK, router and SSE);
  `fuzz/` (HTTP/3 frames, QPACK, URI, date, WebSocket, PROXY protocol).
- Differential tests and benchmarks against replaced crates in
  `crates/wafi-http-types/tests` and `tools/compare`.
- Conformance and attack suites, run on a benchmark rig rather than in CI:
  `scripts/eval/conformance/` (h2spec, h3spec, Autobahn, smuggling probes,
  HTTP Garden) and `scripts/eval/resilience/` (slow HTTP, exhaustion).
- Gateway integration tests: `crates/wafi-gateway/tests/it/`.

## 9. Industry comparison

| Capability | Industry | WaFi |
| --- | --- | --- |
| HTTP/1.1, 2, 3 to clients | nginx, Envoy, HAProxy, Caddy all do | all three, own code; `quinn` for QUIC |
| Lenient parsing | nginx and HAProxy have options to accept some malformed input | none |
| HTTP/2 flood limits | mainstream servers added caps after the 2023 and 2024 disclosures | token buckets and caps above |
| WebSocket over HTTP/2 (RFC 8441) | Envoy and HAProxy support it | HTTP/1.1 only; browsers fall back to it |
| Priorities (RFC 9218) | support varies; h2o is the reference | HTTP/2 full, HTTP/3 from headers only |
| 103 Early Hints | nginx, h2o and others can forward it | forwarded on HTTP/2 and 3, per site |
| QPACK dynamic table | nginx, Envoy and h2o offer one | none, by decision |
| HTTP/3 to upstreams | Envoy supports it | none, by decision |
| Lingering close after an early refusal | nginx `lingering_close` | HTTP/1.1, bounded in time and bytes |
| PROXY protocol on the HTTP listener | nginx, HAProxy, Envoy accept it | TCP proxy listeners only |
| Reload without dropping connections | nginx, HAProxy, Envoy hot restart | successor process takes the sockets; HTTP/3 connections are closed and reconnect |

## 10. Not done yet and known limitations

- **No WebSocket over HTTP/2 or HTTP/3.** Extended CONNECT is not advertised.
- **No PROXY protocol on the HTTP listeners.** Behind a load balancer that
  does not preserve source addresses, only a client-address header from a
  `trusted_proxies` entry works, which needs an HTTP-aware balancer.
- **No QPACK dynamic table and no HTTP/3 upstreams**, deliberately (see
  [architecture/http.md](../architecture/http.md)).
- **PRIORITY_UPDATE on HTTP/3 is ignored**, as is the old HTTP/2 priority
  tree.
- **HTTP/1.1 clients get no Early Hints**, as many mishandle them.
- **Upload time limits differ by version.** The HTTP/3 server applies
  `body_read_timeout_ms` to the whole body, so a long upload over HTTP/3 is
  cut off after 30 s by default, unlike over HTTP/1.1 and HTTP/2.
- **HTTP/3 does not ask for client certificates**; such sites are not
  advertised over HTTP/3.
