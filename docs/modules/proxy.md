# Reverse proxy

## 1. What it does and for whom

The reverse proxy is the part of the gateway that forwards HTTP requests to
your own servers and returns their answers. It is for operators who would
otherwise run nginx, Caddy, HAProxy or Envoy in front of web applications
and APIs, and who want the same process to inspect the traffic.

It covers:

- choosing the site and route of a request;
- rewrites, redirects, header rules and CORS;
- choosing an upstream (load balancing), noticing failing upstreams (health
  checks and circuit breakers), retrying, and limiting concurrency;
- finding upstreams in DNS;
- copying requests to a shadow upstream (mirroring);
- asking an external service to authorise requests (forward auth);
- presenting credentials and client certificates to upstreams;
- forwarding WebSocket connections.

Terms used here:

| Term | Meaning |
| --- | --- |
| Site | A `[[sites]]` entry of `gateway.toml`: host names and what serves them. |
| Route | A path prefix of a site with its own upstreams and settings. |
| Upstream | One backend server, given as an `http://` or `https://` URL. |
| Circuit | The state of an upstream after failures: closed (in use), open (avoided), half-open (one trial request). |

Out of scope for this page: TLS termination and certificates, the HTTP
protocol implementations, the WAF and API protection, authentication of
clients with API keys or tokens, TCP and UDP proxies, LLM model routing,
and response caching, compression, static files, gRPC and error pages (see
[content.md](content.md)). The operator's manual is
[gateway.md](../gateway.md).

## 2. Where the code is

| File (under `crates/`) | Contents |
| --- | --- |
| `wafi-core/src/sites.rs` | sites, routes, the upstream object with its circuit breaker, dispatch |
| `wafi-core/src/site_proxy.rs` | the request path: body handling, the retry loop, the fast path |
| `wafi-core/src/site_proxy/headers.rs` | what a request to an upstream carries |
| `wafi-core/src/site_proxy/mirror.rs` | request mirroring |
| `wafi-core/src/site_proxy/websocket.rs` (and `websocket/`) | WebSocket upgrades and relaying |
| `wafi-core/src/site_proxy/shed.rs` | refusal under memory or overload pressure |
| `wafi-core/src/balance.rs` | load balancing policies, retry budget |
| `wafi-core/src/probes.rs` | active health checks |
| `wafi-core/src/health.rs` | the gateway's own `/health` endpoint |
| `wafi-core/src/discovery.rs` | upstreams from DNS |
| `wafi-core/src/dns.rs` | the gateway's DNS resolver and cache |
| `wafi-core/src/bulkhead.rs` | concurrency limits, body memory budget |
| `wafi-core/src/upload.rs` | streamed request bodies and who is to blame for a delay |
| `wafi-core/src/upstream_pool.rs`, `wafi-http/src/client/h1.rs` | pooled HTTP/1.1 connections to upstreams |
| `wafi-core/src/upstream_tls.rs` | private CAs and client certificates towards upstreams |
| `wafi-core/src/upstream_auth.rs` | API keys, OAuth tokens and managed identity for upstreams |
| `wafi-core/src/origin.rs` | proof that a request came through the gateway |
| `wafi-core/src/forward_auth.rs` | external authorisation |
| `wafi-core/src/identity_headers.rs` | identity headers removed from client requests |
| `wafi-core/src/site_rules.rs` | rewrites, redirects, header rules, CORS |
| `wafi-core/src/config/{site,route,upstream}.rs` | the settings |

## 3. Architecture

```mermaid
flowchart TD
    C([Client]) --> RW["Rewrites (site_rules)"]
    RW --> EG["Edge guard: site by host, route by path, security checks"]
    EG --> DP["dispatch: forward_auth, redirects, filters"]
    DP -->|"site has a cache"| CA["Response cache"]
    DP -->|"no cache"| PX["site_proxy"]
    CA -->|miss| PX
    PX --> BD["Request body: buffer and inspect, or stream"]
    BD --> HD["Prepare upstream headers"]
    HD --> MR["Mirror copy (optional)"]
    HD --> LB["Balancer picks an upstream"]
    LB --> CB["Circuit breaker and bulkhead"]
    CB --> CR["Credentials and origin proof"]
    CR --> POOL["Connection pool (HTTP/1.1, per worker thread)"]
    POOL --> U([Upstream])
    U --> RI["Response inspection (optional)"]
    RI --> OUT["Response rules, CORS, compression"]
    OUT --> C
    HC["Health check task"] -.->|"mark down or up"| CB
    DNS["Discovery task"] -.->|"replace the upstream list"| LB
```

The route is resolved once, by the edge guard, and carried with the request
(`RouteMatch`, `ScopeKey` in `sites.rs`). The security policy, the proxy
and the handler therefore agree on which route a request belongs to.

A shortcut exists for the common simple case (`handle_fast` in
`site_proxy.rs`): a request without a body, on a route with no retries to
make, no inspection, no cache, credentials, mirroring, special TLS or
header rules, is sent with almost no intermediate state. It behaves the same
as the general path for circuit breaking and timeouts.

## 4. Key flows

### A proxied request with a retry

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant A as Upstream A
    participant B as Upstream B
    C->>G: POST /api/items (body)
    G->>G: resolve route, run security checks
    G->>G: read and inspect the body (buffered)
    G->>G: prepare headers, pick A first
    G->>A: connect
    A--xG: connection refused
    G->>G: record failure, open A's circuit
    G->>G: ask the retry budget for a retry
    G->>B: send the same request
    B-->>G: 201 Created
    G->>G: record success, inspect response if enabled
    G-->>C: 201 Created
```

### Forward auth, then upstream credentials

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant S as Auth service
    participant I as Token issuer
    participant U as Upstream
    C->>G: GET /app (cookie)
    G->>G: remove client copies of the identity headers
    G->>S: GET with request headers and X-Forwarded-Method, X-Forwarded-Uri
    alt 2xx answer
        S-->>G: 200 with Remote-User
        G->>G: copy the listed headers onto the request
        opt no valid access token cached
            G->>I: client credentials request
            I-->>G: access token
        end
        G->>U: GET /app with Remote-User and Authorization
        U-->>G: 200
        G-->>C: 200
    else any other answer
        S-->>G: 302 to the login page
        G-->>C: 302 to the login page
    else service unreachable
        G-->>C: 503 (the site stays closed)
    end
```

### WebSocket upgrade

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant U as Upstream
    C->>G: GET /ws with Upgrade websocket (HTTP/1.1)
    G->>G: strict check of the upgrade headers, refuse a body
    G->>U: GET /ws with Upgrade websocket
    alt upstream agrees
        U-->>G: 101 with Sec-WebSocket-Accept
        G->>G: verify the accept value
        G-->>C: 101 Switching Protocols
        C->>U: messages relayed (inspected when configured)
        U->>C: messages relayed
    else upstream refuses
        U-->>G: 4xx or 5xx
        G-->>C: same status, inspected like any response
    end
```

## 5. Important algorithms and data structures

### 5.1 Site and route selection

The site is found by an exact match of the lower-case host name without its
port; a site without `hosts` catches the rest, and an unknown host gets
421. Routes are stored longest prefix first, so the first match wins.

```mermaid
flowchart TD
    A["Request path"] --> B{"Contains percent, backslash, semicolon, double slash or a dot segment?"}
    B -->|yes| N["Normalise: decode once, resolve dot segments, drop parameters"]
    B -->|no| M
    N --> M["First route whose prefix the path is, or is below"]
    M -->|found| R["Route and its scope"]
    M -->|none| S["Site scope, answered 404 by the proxy"]
```

The upstream receives a path that agrees with that decision
(`ProxyRoute::upstream_target`): when the raw path is ambiguous, or the
prefix to strip only matches after normalisation, the normalised form is
re-encoded and forwarded instead of the raw one. With `strip_prefix` the
removed prefix is sent in `X-Forwarded-Prefix`. `path_case = "insensitive"`
makes all prefix comparisons ignore ASCII case.

### 5.2 Rewrites, redirects, header rules and CORS

- Rewrites run first, on the normalised path; the first that matches
  replaces the path, and everything later sees only the result.
- Redirects run after the security checks and forward auth, so a redirect
  rule cannot be used to get around a ban, rate limit or authentication.
- A path built from request data is never allowed to start with `//` or
  `/\`, which browsers read as another host (`safe_path`).
- Header rules (`set`, `add`, `default`, `remove`) take placeholders for
  request details. They cannot change framing headers,
  hop-by-hop headers or the gateway's identity headers. Response rules are
  applied to every response served, cached ones included.
- CORS preflights are answered by the gateway; other responses get the
  `Access-Control-*` headers for allowed origins.

### 5.3 What the upstream receives

| Header class | Treatment |
| --- | --- |
| Hop-by-hop, and headers named in `Connection` | removed (a client cannot use `Connection` to strip `Host`, `Content-Type` or similar) |
| `X-Forwarded-*`, `X-Real-IP`, `Forwarded`, URL-override headers | the gateway sets its own values and drops the client's headers of these names |
| Client certificate headers | `Client-Cert` set only by the gateway, with `forward_client_cert` (RFC 9440) |
| Identity headers (`Remote-User`, `X-Forwarded-User`, ...) | removed unless listed in `trusted_identity_headers` |
| `Host` | the request's host name without a port |
| `X-Forwarded-For`, `X-Real-IP` | the one client address the gateway resolved, not a chain |

The same filtering applies to HTTP/2 and HTTP/3 request trailers. A name the
gateway sets or removes is also removed in its `_` spellings
(`X_Forwarded_For`), which CGI-style applications read as the same variable.

### 5.4 Request bodies: buffered or streamed

A body is read into memory only when something must look at it: the WAF,
antivirus, an API contract or GraphQL check, or a login endpoint. Otherwise
it streams straight to the upstream, cut off at the route's (else the
site's) `max_body_bytes`. Either way a body over it gets 413 and a
`body_limit` security event.

| | Buffered | Streamed |
| --- | --- | --- |
| Memory | reserved from a process-wide budget (`edge.max_buffered_body_bytes`), 503 when spent | a few buffers |
| Compressed bodies | decoded for inspection, at most 4 layers and 64 times the size sent (above 1 MiB) | passed as sent |
| Retry and mirroring | possible | not possible |
| Slow client | 408 when the whole body takes longer than `edge.body_read_timeout_ms` | 408 when the next piece takes longer than that; not counted against the upstream |

The upstream always gets the bytes as the client sent them, not the decoded
copy.

### 5.5 Load balancing

The balancer first narrows the list of candidates, then applies the policy.

```mermaid
flowchart TD
    A["All upstreams of the route"] --> B{"Any healthy with free capacity?"}
    B -->|yes| C["Candidates: those"]
    B -->|no| D{"Any healthy?"}
    D -->|yes| E["Candidates: healthy ones"]
    D -->|no| F["Candidates: all (never refuse just because all look bad)"]
    C --> P["Apply the policy"]
    E --> P
    F --> P
```

For retries, the order is the chosen one, then the other candidates in turn,
then busy ones, then unhealthy ones.

| Policy | Algorithm | Cost per request |
| --- | --- | --- |
| `round_robin` | an atomic counter when weights are equal; otherwise nginx's smooth weighted round robin (each turn every candidate gains its weight, the largest wins and loses the total) | O(1) or O(n) |
| `least_conn` | smallest requests in flight divided by weight, ties in rotation | O(n) |
| `random` | weighted random draw | O(n) |
| `first` | first healthy in the configured order | O(n) |
| `ip_hash`, `header` | weighted rendezvous hashing: each upstream scores `-weight / ln(u)` where `u` is a hash of key and upstream; the highest wins. IPv6 clients are keyed by /64. The hash is unseeded, so all gateway instances agree and only the clients of a removed upstream move | O(n) |
| `cookie` | the upstream named by the cookie (an opaque ID), else round robin and a new `HttpOnly; SameSite=Lax` cookie | O(n) |
| `least_latency` | power of two choices: of two random candidates, the lower `latency x (in flight + 1) / weight` | O(1) after the O(n) health scan |

Lists of up to 64 upstreams are handled with bit masks on the stack, without
allocation. Latency for `least_latency` is a moving average (three parts
old, one part new) of the time to response headers; a 5xx counts as at least
one second, and the value halves for every 10 seconds without a new sample,
so a slow server is tried again.

With `circuit.slow_start_ms`, an upstream coming back from an open circuit
gets from 10% to 100% of its weight, rising linearly over that time.

### 5.6 Health checks and circuit breaking

There are two independent signals.

- **Active checks** (`probes.rs`, per route): every `interval_secs` a GET of
  `path` goes to each upstream (2xx or 3xx passes, or an `expected_status`),
  or, for gRPC sites whose check names no `path`,
  `grpc.health.v1.Health/Check` over HTTP/2 (`SERVING` passes; without `type
  = "grpc"`, so does a server with no health service; `type = "http"` keeps
  the GET). `fails` failures in a row mark it down, `passes` successes bring
  it back. Probes carry no credentials.
- **Passive circuit breaker** (per upstream, from real requests).

```mermaid
stateDiagram-v2
    [*] --> Closed
    Closed --> Open: consecutive failures reach the threshold
    Open --> HalfOpen: open_ms has passed
    Open --> Closed: a request still sent succeeds
    HalfOpen --> Closed: the single trial succeeds
    HalfOpen --> Open: the trial fails
```

Details that matter:

- Connection errors, resets and first-byte timeouts are failures. By default
  (`consecutive_failures = 1`) one is enough.
- 502, 503 and 504 answers count separately: they open the circuit after
  `consecutive_5xx` in a row, or, when that is 0, only when the request is
  actually retried.
- An open upstream is avoided, but if nothing better exists it is still
  tried: the breaker never turns a site off by itself.
- Half-open allows one request at a time. Others skip that upstream, or get
  503 "upstream circuit recovering" when it was the only choice. A failed
  trial request opens the circuit again at once, whatever the threshold.
- Each opening increments a generation number. A slow request started before
  the opening cannot close the circuit when it finally succeeds.
- `max_ejection_percent` caps how many upstreams of a route may be out at
  once; that check takes one global lock and only runs when the cap is
  below 100.
- Client faults (a body that fails, is too large or stops coming) are not
  held against the upstream on the HTTP path.

The gateway's own `/health` endpoint (`health_listen`) answers 503 while it
is stopping, or when some proxy site has upstreams and none is usable, so a
DNS traffic manager can take this instance out.

### 5.7 Retries

```mermaid
flowchart TD
    A["Attempt failed"] --> B{"Body buffered and attempts left?"}
    B -->|no| Z["Answer the client"]
    B -->|yes| C{"Failure listed in retries.on?"}
    C -->|no| Z
    C -->|yes| D{"Was anything sent?"}
    D -->|"no (connect failed)"| E
    D -->|yes| F{"Idempotent method, or non_idempotent set?"}
    F -->|no| Z
    F -->|yes| E{"Retry budget has room?"}
    E -->|no| Z
    E -->|yes| G["Send to the next upstream"]
```

- Idempotent methods are GET, HEAD, OPTIONS, PUT, DELETE and TRACE.
- `tries` defaults to the number of upstreams, so a route with one upstream
  does not retry unless `tries` is set.
- **Retry budget** (`RetryBudget`): the retries in flight on a route are at
  most `budget_percent` (20) of the requests in flight that could be
  retried, and at least `budget_min` (10) are always allowed. This stops a
  failing pool from receiving its load several times over.
- `total_ms` bounds the whole exchange including queueing and all attempts.
- gRPC calls are bounded the same way (`grpc/bounds.rs`): `first_byte_ms`
  runs only while it is the upstream's turn, `idle_ms` counts silence in
  both directions, and `grpc-timeout` shortens `total_ms`. A call that runs
  out ends with `DEADLINE_EXCEEDED` and resets the upstream's stream.

### 5.8 Connections to upstreams

Connections are HTTP/1.1, kept alive in a pool per worker thread and driven
directly on the request's task, so no lock or channel is shared between
threads.

- A pooled connection that the upstream closed just as it was reused is
  replaced once, for idempotent requests with a replayable body.
- An answer the upstream sends before reading the whole body (a 413, say) is
  returned to the client.
- `1xx` answers are skipped (at most 32); `103 Early Hints` can be passed to
  HTTP/2 and HTTP/3 clients.
- Upstream redirects are returned to the client, never followed.
- **Connect patience:** when a dial is refused, reset or times out and no
  other upstream will be tried next, it is repeated with backoff (25 ms
  doubling to 1 s, jittered) for up to `connect_patience_ms`. Nothing was
  sent, so this is safe for any method and hides a quick restart.

A host name is resolved by the operating system for each new connection and
its addresses are tried one after another within `connect_ms`.

### 5.9 Concurrency limits

`bulkhead` caps requests in flight per route and per upstream. A permit is
held until the response body has ended; a gRPC call or a WebSocket, which is
not retried (`site_proxy/claim.rs`), holds its permits until the stream or
connection ends. Past the cap a request waits up to
`queue_timeout_ms`, then gets 503 with `Retry-After`. The route permit is
taken before the body is read, so a flood against a slow site cannot fill
memory.

With `adaptive = true` the route limit follows latency (a gradient
algorithm): `gradient = 1.2 x minimum RTT / recent RTT`, clamped to 0.5 to
1. While it is at least 0.9 and the limit is at least half used, the limit
grows by its square root; otherwise it shrinks by the gradient. The minimum
RTT drifts up by 2% every 10 seconds so that it can follow a real change.
Adaptive refusals do not queue.

### 5.10 Discovery

With `discovery`, each address of an upstream's name is an upstream of its
own, with its own health, circuit and limits. TLS and `Host` still use the
name. gRPC calls and health checks dial the address too
(`H2Client::request_at`), with an HTTP/2 connection pool per address; a dial
drops the pooled connections of addresses that are gone.

```mermaid
flowchart TD
    A["Wait until the shortest TTL expires (within min and max)"] --> B["Look up A and AAAA"]
    B --> C{"Usable addresses?"}
    C -->|yes| D["Drop link-local and metadata addresses, sort, keep at most max_addresses"]
    D --> E["Reuse state for addresses already known, swap in the new list"]
    C -->|no| F{"Older than max_stale_secs?"}
    F -->|no| G["Keep the last addresses, retry after min_refresh_secs"]
    F -->|yes| H["Fall back to resolving the name per connection"]
    E --> A
    G --> A
    H --> A
```

The resolver (`dns.rs`) is the gateway's own: queries over UDP with a random
ID and source port, TCP when truncated, bounds-checked parsing. Its cache
serves stale answers during a DNS outage for a limited time, and drops an
entry at once on an authoritative "no such name". It also serves TCP proxy
upstreams.

### 5.11 Mirroring

After all checks have passed, a copy of the request (chosen by `percent`) is
sent to the mirror on a separate task and the answer is discarded. The
client's request never waits. A copy is skipped when `max_in_flight` copies
are already running, or when the body is larger than `max_body_bytes` or was
streamed. Unless `forward_credentials` is set, `Authorization`, `Cookie`,
API key and access token headers and forward-auth headers are removed.
Secrets in the URL or body are copied as they are. The gateway's own
upstream credentials and client certificates are never used.

### 5.12 Forward auth

Runs before the body is read, so unauthenticated clients cost no inspection.
The service gets a GET with the normalised path in `X-Forwarded-Uri`, so it
judges the same path the upstream receives. Client copies of the headers in
`copy_headers` are removed, in requests and trailers. A refusal body is
passed through up to 64 KiB. Errors and timeouts give 503 (fail closed).
`exclude_paths` need no authentication.

### 5.13 Credentials and origin proof towards upstreams

- `upstream_auth` replaces whatever the client sent in the same header. Key
  files are re-read when they change. OAuth tokens are cached and renewed in
  the background while still valid, by one request at a time; after a failed
  renewal the issuer is left alone for 5 seconds; an upstream 401 drops the
  token at most every 10 seconds. DPoP and `private_key_jwt` are supported,
  as are Azure managed identity tokens. If no credential can be had the
  client gets 503.
- `upstream_tls` adds a client certificate or a private CA; the files are
  watched and new connections use new certificates.
- `origin_auth` adds `X-WaFi-Origin`, an HMAC-SHA-256 over time, method,
  host and path (or a static secret), so the origin can refuse requests that
  went around the gateway.

### 5.14 Failure behaviour

| Failure | Behaviour |
| --- | --- |
| Forward auth or upstream credentials unavailable | closed, 503 |
| All upstreams down or circuits open | open: they are still tried |
| Request body cannot be decoded for inspection | closed: 400, 413 or 415 |
| Memory budget, bulkhead or decode queue full | closed, 503 with `Retry-After` |
| DNS lookup fails under discovery | last addresses kept |
| Upstream certificate files unreadable at reload | previous ones kept |

## 6. Configuration

Site or route settings in `gateway.toml` (a route's value replaces the
site's):

| Setting | Default |
| --- | --- |
| `upstreams`, `routes[].path`, `strip_prefix` | none, none, `false` |
| `lb = { policy, weights, header, cookie, cookie_max_age_secs }` | `round_robin`; cookie name `wafi_upstream` |
| `retries = { tries, on, non_idempotent, budget_percent, budget_min }` | one try per upstream; `connect_failure`, `timeout`, `502`, `503`, `504`; `false`; 20; 10 |
| `timeouts = { connect_ms, first_byte_ms, idle_ms, total_ms, write_ms }` | the global values |
| `health_check = { type, path, service, expected_status, interval_secs, timeout_ms, fails, passes }` | off; `grpc` for gRPC sites without `path`, else `http`; `/`, `""`, any 2xx/3xx, 10, 2000, 2, 2 |
| `circuit = { open_ms, consecutive_failures, consecutive_5xx, max_ejection_percent, slow_start_ms }` | `[circuit]` |
| `bulkhead = { max_in_flight, max_upstream_in_flight, queue_timeout_ms, retry_after_secs, adaptive, adaptive_min_limit }` | unlimited; 0, 0, 0, 1, `false`, 4 |
| `discovery = { min_refresh_secs, max_refresh_secs, max_addresses, max_stale_secs }` | off; 5, 300, 32, 3600 |
| `mirror = { upstream, percent, max_in_flight, max_body_bytes, forward_credentials }` | off; 100, 64, 64 KiB, `false` |
| `forward_auth = { url, copy_headers, exclude_paths, timeout_ms }` (site only) | off; timeout 5000 |
| `upstream_auth`, `upstream_tls`, `origin_auth` (site only) | off |
| `headers`, `cors`, `redirects`, `rewrites`, `path_case`, `max_body_bytes` (a route may set its own) | none; `sensitive`; the global limit |

Global settings:

| Setting | Default |
| --- | --- |
| `[timeouts] connect_ms, first_byte_ms, idle_ms, total_ms, write_ms` | 3 s, 60 s, 60 s, 30 min, off |
| `[circuit] open_ms, consecutive_failures, consecutive_5xx, max_ejection_percent, slow_start_ms` | 10 s, 1, 0, 100, 0 |
| `[upstream_pool] idle_timeout_ms, max_idle_per_origin, max_lifetime_ms` | 90 s, 1024, 5 min |
| `[upstream_pool] tcp_keepalive_ms, tcp_user_timeout_ms, connect_patience_ms` | 60 s, 30 s, 5 s |
| `max_body_bytes` | 1 MiB |
| `[edge] max_buffered_body_bytes, body_read_timeout_ms` | 256 MiB, 30 s |
| `[edge] websocket_idle_timeout_ms` | 10 min |

## 7. Observability

Metrics (prefix `wafi_gateway_`):

| Metric | Labels |
| --- | --- |
| `site_requests_total` | site, status |
| `upstream_healthy` | site, upstream |
| `upstream_circuit_trips_total` | site, upstream, reason |
| `upstream_retries_total` | site, reason |
| `upstream_retries_refused_total` | site |
| `mirrored_requests_total` | site, result |
| `bulkhead_rejected_total` | site, scope (`route`, `adaptive`, `upstream`, `memory`, `decode_pool`, `rss_hard`, `overload`) |
| `body_budget_bytes` | |
| `connections_closed_total` | reason (includes `websocket_idle`) |
| `dns_lookups_total` | outcome |

The request log (`request_log`) records for each request the upstream
(`node`), `attempts`, `status`, `outcome` and duration. Tracing adds a
client span per upstream attempt.

Admin API: `GET /admin/v1/debug/upstreams` shows for every route each
upstream's health, circuit state, requests in flight, latency, failure
counts, slow-start factor and limits. `GET /admin/v1/debug/runtime` shows
the body memory budget and the DNS cache.

## 8. Testing

- Unit tests beside the code: balancing and the retry budget
  (`balance.rs`), discovery against a test DNS server (`discovery.rs`),
  circuit generation and half-open, routing and path normalisation
  (`sites.rs`), header handling (`site_proxy/headers.rs`), the connection
  pool (`upstream_pool.rs`, `wafi-http/src/client/h1.rs`).
- Integration tests: `wafi-gateway/tests/it/` (`proxy.rs`, `proxying.rs`,
  `routing.rs`, `failover.rs`, `upstream_auth.rs`, `identity_headers.rs`,
  `client_gone.rs`, `websocket_hostile.rs`) and `wafi-core/tests/it/`
  (`proxy_features.rs`, `slow_upstream_resilience.rs`, `health.rs`).
- Fuzz targets: `wafi-http/fuzz` (`fuzz_h1_response` for upstream answers),
  `fuzz/fuzz_targets/dns.rs` and `websocket.rs`.
- Performance: the proxy comparison against nginx
  ([proxy-results.md](../benchmarks/proxy-results.md)).

## 9. Industry comparison

Compared with nginx (open source), Envoy, HAProxy and Caddy. "Yes" means the
product does it in its standard distribution, as far as we know.

| Capability | Industry | WaFi |
| --- | --- | --- |
| Weighted round robin, least connections, hashing, sticky | all four (support for cookie stickiness varies) | yes |
| Power of two choices by latency | Envoy (by request count), HAProxy (`random(2)`), Caddy | `least_latency` |
| Ring or Maglev hashing | Envoy, HAProxy (consistent), nginx (`hash ... consistent`) | rendezvous hashing |
| Active health checks | Envoy, HAProxy, Caddy; nginx Plus | yes, HTTP GET or gRPC health, per route |
| TCP health check type | Envoy, HAProxy | not for HTTP sites |
| Outlier detection | Envoy (consecutive errors, success rate), HAProxy `observe` | consecutive errors, ejection cap |
| Circuit limits | Envoy per cluster, HAProxy per server | bulkheads per route and upstream; breaker settings per route |
| Adaptive concurrency | Envoy filter | yes, per route |
| Retry budget | Envoy | yes |
| Hedged requests | Envoy | no |
| Request mirroring | nginx, Envoy, HAProxy (via an agent) | yes |
| Upstreams from DNS | A and AAAA in HAProxy, Envoy and Caddy; SRV records in HAProxy and Caddy | A and AAAA only |
| Service registry and runtime API | Envoy xDS, HAProxy runtime API, nginx Plus | no (configuration and reload) |
| HTTP/2 to upstreams | Envoy, HAProxy, Caddy | gRPC only |
| Unix socket upstreams, FastCGI | nginx, Caddy and HAProxy (both), Envoy (sockets) | Unix sockets; no FastCGI |
| WebSocket over HTTP/2 | Envoy, HAProxy | HTTP/1.1 only |
| Forward auth | nginx `auth_request`, Caddy, Traefik, Envoy `ext_authz` | yes |
| Upstream OAuth client credentials, DPoP | Envoy credential injector (client credentials) | yes, both |

## 10. Not done yet and known limitations

Decided against, for now:

- **Hedged requests:** they add load just when upstreams are slow; to be
  reconsidered with measured tail latency.
- **Weighted splits between upstream groups:** upstream weights cover canary
  releases.
- **DNS SRV discovery** and **changing sites or upstreams at run time:** a
  reload hands over without dropping traffic, and DNS discovery covers
  changing addresses.

Limitations:

- Upstreams are reached over HTTP/1.1 (gRPC over HTTP/2), on TCP or, for
  HTTP/1.1, a `unix:/path` socket; no HTTP/3, no FastCGI, no PROXY protocol
  towards HTTP upstreams.
- `X-Forwarded-For` carries only the resolved client address, no
  `Forwarded` or `Via` header is added, and `Host` is sent without its port.
- WebSockets are HTTP/1.1 only and are not retried or mirrored.
- Streamed request bodies are sent once.
- Circuit and health state, balancer counters and limits are per gateway
  process and start fresh after a reload.
- Addresses of a plain host name are resolved by the operating system, so a
  DNS change takes effect only as pooled connections expire
  (`max_lifetime_ms`).
