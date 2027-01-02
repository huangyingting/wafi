# Content handling: cache, compression, static files, gRPC and error pages

## 1. What it does and for whom

This module covers what the gateway does with the content of web traffic
beyond forwarding it:

- a shared HTTP **response cache** for proxy sites, so repeated requests do
  not reach the application (in place of nginx `proxy_cache` or Varnish);
- **compression** of responses;
- serving **static files** from a directory;
- forwarding **gRPC**, and **gRPC-Web** for browsers;
- a site's own **error page** for requests the gateway refuses.

It is for operators of web applications and APIs. Out of scope: how requests
reach upstreams (see [proxy.md](proxy.md)), the WAF and API rules that judge
content, and LLM responses (which have their own cache). The operator's
manual is [gateway.md](../gateway.md).

Terms: a response is **fresh** while it may be reused without asking the
upstream, **stale** afterwards; **revalidation** asks the upstream "has it
changed?" with a validator (`ETag` or `Last-Modified`), and a `304` answer
means it has not.

## 2. Where the code is

| File (under `crates/`) | Contents |
| --- | --- |
| `wafi-core/src/cache.rs` | the response cache (RFC 9111) |
| `wafi-core/src/cache/invalidation.rs` | invalidation by unsafe requests |
| `wafi-common/src/cache.rs` | the weight-bounded S3-FIFO map it is stored in |
| `wafi-core/src/compress.rs` | response compression |
| `wafi-core/src/coding.rs` | decoding compressed bodies for inspection |
| `wafi-core/src/static_files.rs` | static files |
| `wafi-core/src/grpc.rs` | gRPC detection, status mapping, HTTP/2 forwarding, message limit |
| `wafi-core/src/grpc/web.rs` | gRPC-Web translation |
| `wafi-core/src/site_proxy/grpc.rs` | the gRPC request path and message inspection |
| `wafi-core/src/refusal.rs` | custom refusal pages |
| `wafi-core/src/admin.rs` (`purge_cache`) | cache purging |

## 3. Architecture

```mermaid
flowchart TD
    C([Client]) --> T{"gRPC-Web on a grpc_web site?"}
    T -->|yes| TR["Translate to gRPC"]
    T -->|no| EG
    TR --> EG["Edge guard: security checks, route"]
    EG --> K{"Route kind"}
    K -->|static| SF["Static files"]
    K -->|"proxy, cache set"| CA["Response cache"]
    K -->|"proxy, gRPC request"| GR["gRPC path over HTTP/2"]
    K -->|"proxy, otherwise"| PX["Reverse proxy"]
    CA -->|miss| PX
    PX --> U([Upstream])
    GR --> U
    SF --> R
    CA --> R
    PX --> R
    GR --> R
    R["Refusal page (refusals only), back to gRPC-Web"] --> Z["Compression (compress sites)"]
    Z --> C
```

## 4. Key flows

### Cache miss with concurrent requests, then a hit

```mermaid
sequenceDiagram
    participant A as Client A
    participant B as Client B
    participant K as Cache
    participant U as Upstream
    A->>K: GET /page
    K->>K: no entry, take the lock for this key
    K->>U: GET /page
    B->>K: GET /page
    K->>K: wait for the lock
    U-->>K: 200 max-age=60
    K-->>A: 200, Cache-Status fwd=miss stored (body copied as it streams)
    K->>K: body complete, store, release the lock
    K-->>B: 200, Cache-Status hit collapsed
```

### Stale entry

```mermaid
sequenceDiagram
    participant C as Client
    participant K as Cache
    participant U as Upstream
    C->>K: GET /page (entry is stale)
    alt within stale-while-revalidate
        K-->>C: stale copy at once
        K->>U: conditional GET in the background
        U-->>K: 304 or a new response
    else revalidate first
        K->>U: GET with If-None-Match
        alt not modified
            U-->>K: 304
            K-->>C: stored body, renewed
        else upstream fails within stale-if-error
            U-->>K: 5xx
            K-->>C: stale copy
        else new content
            U-->>K: 200
            K-->>C: new response, stored if allowed
        end
    end
```

### A gRPC call with message inspection

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant U as Upstream
    C->>G: POST /pkg.Service/Method (HTTP/2, application/grpc)
    G->>G: method allow list and headers
    G->>G: read until one whole message, decode and check it
    G->>G: WAF body phase on the extracted text fields
    G->>U: open the call over HTTP/2
    loop remaining messages
        C->>G: message
        G->>G: check the frame, WAF body phase on its text fields
        G->>U: message
    end
    U-->>G: response messages and trailers (grpc-status)
    G-->>C: the same, streamed
```

For gRPC-Web the same flow runs, with the request decoded before the
security checks and the trailers turned into the final body frame on the way
back.

## 5. Important algorithms and data structures

### 5.1 The response cache

**Which requests use it.** Only GET and HEAD. Other methods and protocol
upgrades pass straight through; an unsafe one (POST, PUT, DELETE, ...) also
invalidates (below).

```mermaid
flowchart TD
    A["GET or HEAD"] --> B["Drop ignored query parameters, build the key"]
    B --> C{"Fresh entry matching Vary?"}
    C -->|yes| H["Answer from the cache (304 or 206 when asked)"]
    C -->|no| D{"Range header?"}
    D -->|yes| P["Pass to the upstream, store nothing"]
    D -->|no| E{"Stale within stale-while-revalidate?"}
    E -->|yes| S["Answer stale, refresh behind"]
    E -->|no| F["One fetch per key, others wait"]
    F --> G["Fetch, revalidate if possible"]
    G --> I{"Storable?"}
    I -->|yes| J["Copy the body while sending it, store when complete"]
    I -->|no| N["Send it, keep nothing"]
```

**The key** is host, normalised path and query, plus any headers and cookies
named in `key`. The path is normalised as the router does it, and folded for
`path_case = "insensitive"` sites, so one page has one entry however it is
spelled. Parameters in `ignore_query` are also removed from the request sent
upstream, so the application cannot answer differently for them. A key header
or cookie value over 1024 bytes bypasses the cache.

**What is stored** (`storable`):

- status 200, 203, 204, 300, 301, 302, 307, 308, 404, 405, 410, 414 or 501
  with explicit freshness (`s-maxage`, else `max-age`, else `Expires`), or a
  200 for `default_ttl_secs`;
- never with `no-store`, `private`, `no-cache`, `Set-Cookie` or `Vary: *`,
  over `max_entry_bytes`, or with more than 64 purge tags;
- for an authenticated request (an `Authorization` header, a caller the
  gateway authenticated, a client certificate, a `forward_auth` site) only
  when the response says `public`, `s-maxage` or `must-revalidate`.

A body is stored only after it has gone through complete; an error or an
oversize body stores nothing.

**Variants.** `Vary` keeps up to 8 responses per key. Values are compared
against the headers the upstream actually receives, not the raw client
headers. An encoded body always varies on `Accept-Encoding`. Before the
cache, a GET's or HEAD's `Accept-Encoding` is rewritten to which of zstd, br
and gzip it accepts, in one order, else `identity`
(`compress::normalize_accept_encoding`), so one URL has at most a variant
for each set, not one for each spelling. Compression for the client still
goes by what it sent.

**Staleness.** `stale-while-revalidate` and `stale-if-error` take the longer
of the response's value and the site's setting; `must-revalidate` and
`proxy-revalidate` disable both, and `s-maxage` disables the former. At most
64 background refreshes run per site, one per key. Entries with validators
are kept 10 minutes past freshness for revalidation. A 200, 404 or 410 that
may not be stored removes the old copy.

**Client requests.** `If-None-Match` and `If-Modified-Since` get 304 from
the cache; one `Range` on a fresh entry gets 206 or 416; clients'
`Cache-Control` is ignored unless `honor_client_no_cache`. A GET or HEAD
with a body passes through, neither answered from the cache nor stored.

**The WAF judges a request once.** One with a body is judged by the proxy it
passes to. One without a body whose body phase is still pending (an HTTP/2 or
HTTP/3 stream not ended with its headers) is judged before the lookup, so a
hit, a miss and a refresh behind a stale answer owe it nothing more. The WAF
reads the request's headers as the client sent them, not as the cache
rewrites `Accept-Encoding`.

**Response header rules and CORS.** Entries keep the upstream's own headers;
the rules are applied to every response served, with that request's values.

**Storage.** The map (`wafi_common::cache`) is bounded by total bytes and
uses S3-FIFO eviction in shards. Lookups take only a read lock.

```mermaid
flowchart LR
    N["New entry"] --> S["Small queue (about one tenth of the weight)"]
    G["Recently evicted hashes (ghosts)"] -->|"seen again"| M
    N -->|"hash is a ghost"| M["Main queue"]
    S -->|"used since it arrived"| M
    S -->|"never used"| X["Evicted, hash kept as ghost"]
    X --> G
    M -->|"used: go round again"| M
    M -->|"not used"| Y["Evicted"]
```

An entry seen once leaves quickly, so a scan does not push out popular
entries. The key hash is randomly seeded, so clients cannot choose colliding
keys. When the process passes `edge.rss_soft_limit_bytes`, every cache is
emptied.

**Invalidation** (RFC 9111 §4.4). After a 2xx or 3xx answer to an unsafe
method, the URI and what the response's `Location` and `Content-Location`
name on the same host are not served from the cache again, in any variant,
nor is a response that was being fetched meanwhile stored. Nothing is
searched for, since clients send as many such requests as they like: each
URI hashes to one of 65536 slots holding the number of its last
invalidation, and an entry fetched before that is ignored. URIs that share a
slot cost each other a miss.

**Purging.** By path prefix, by tag (`Cache-Tag` or `Surrogate-Key`), both,
or everything. Purging walks all entries (linear in their number).

### 5.2 Compression

Off by default, because compressed sizes can leak secrets that are mixed
with attacker-controlled text on a page (the BREACH attack).

```mermaid
flowchart TD
    A["Response of a compress site"] --> B{"Client accepts zstd, br or gzip?"}
    B -->|no| N["Send as it is"]
    B -->|yes| C{"Already encoded, partial, no-transform, 101, 204 or 304?"}
    C -->|yes| N
    C -->|no| D{"Event stream, gRPC, a compressed format, or known to be under min_bytes?"}
    D -->|yes| N
    D -->|no| E["Pick the highest q value, ties go zstd, br, gzip"]
    E --> F["Set Content-Encoding and Vary, drop Content-Length and Accept-Ranges, weaken ETag"]
    F --> G{"Body complete in memory?"}
    G -->|yes| H["Compress at once"]
    G -->|no| I["Compress as it arrives, flush when the upstream pauses"]
```

Flushing when the source has nothing more keeps streams from being delayed
by the compressor. Response trailers of compressed bodies are dropped.

The compressed body is another representation (RFC 9110 §8.8.3.3), so a
strong `ETag` becomes weak, and so does the tag of a `304` whose request
holds the weak one: the client can revalidate, but `If-Range` never matches,
so a download is not resumed with identity bytes. Compressed formats are a
fixed list in `compress.rs` (`compressed_format`).

**Decoding for inspection** (`coding.rs`) is the opposite direction: a body
sent with `Content-Encoding` is decoded so that the security checks see what
the application will see, at most 4 codings deep, limited by the body limit
and a compression ratio of 64 above 1 MiB. Unknown codings get 415, corrupt
data 400, oversize 413.

When response inspection is on, the gateway asks the upstream for an
uncompressed answer (`Accept-Encoding: identity`).

### 5.3 Static files

```mermaid
flowchart TD
    A["GET or HEAD (else 405)"] --> B["Percent-decode, refuse NUL, dot-dot and absolute parts"]
    B --> C["Resolve symbolic links"]
    C --> D{"Still inside root?"}
    D -->|no| N["404"]
    D -->|yes| E{"Directory?"}
    E -->|"without trailing slash"| R["Redirect to add the slash"]
    E -->|"with slash"| I["index.html"]
    E -->|no| F["Prefer a .br, .zst or .gz sibling the client accepts"]
    I --> F
    F --> G{"Regular file inside root?"}
    G -->|no| H{"spa set?"}
    H -->|yes| J["root index.html"]
    H -->|no| N
    G -->|yes| K["Conditions and range, then send"]
    J --> K
```

Conditions follow the order of RFC 9110: `If-Match` or
`If-Unmodified-Since` (412), then `If-None-Match` or `If-Modified-Since`
(304), then a single `Range` guarded by `If-Range` (206 or 416; several
ranges get the whole file). The `ETag` is built from modification time,
size and coding. Files up to 64 KiB are read at once, larger ones streamed
in pieces of that size. There is no directory listing.

### 5.4 gRPC

**Detection.** Exactly one `Content-Type` starting `application/grpc`. A site
without `grpc = true` answers `UNIMPLEMENTED`; the request must be an HTTP/2
POST.

**Forwarding.** HTTP/2 to the upstream (h2c with prior knowledge for
`http://`, ALPN `h2` for `https://`), one shared multiplexed connection pool
for each upstream name and port, with keep-alive pings. Request and response
bodies stream both ways; trailers carry `grpc-status`. Each call picks one
upstream by the route's `lb` policy and is **never retried**, because its
messages may already be on their way.

**Message limit.** Every gRPC message is prefixed by a flag byte and a
4-byte length. The gateway follows these prefixes in the request stream and
ends the call with `RESOURCE_EXHAUSTED` when a length exceeds the site's
`max_body_bytes`, without buffering the message.

**Inspection.** With the security policy's `api.grpc`, the gateway reads
whole messages before forwarding them. It first buffers until one complete
message (or the end), so that a malicious single-message call never reaches
the upstream, and then checks each further message as it streams. It does
not wait for the whole request, which would deadlock two-way streams.
Extracted text fields are given to the WAF.

**Refusals** are "trailers only" answers (HTTP 200 with `grpc-status`), so
gRPC clients report them properly:

| HTTP meaning | gRPC status |
| --- | --- |
| 400, 411, 431 | `INVALID_ARGUMENT` (3) |
| 401 | `UNAUTHENTICATED` (16) |
| 403, 421 | `PERMISSION_DENIED` (7) |
| 404 | `UNIMPLEMENTED` (12) |
| 408, 504 | `DEADLINE_EXCEEDED` (4) |
| 413, 429 | `RESOURCE_EXHAUSTED` (8) |
| 502, 503 | `UNAVAILABLE` (14) |
| other | `INTERNAL` (13) |

**Time limits.** The upstream must send response headers within
`first_byte_ms`; for gRPC this is measured from the start of the call.

### 5.5 gRPC-Web

Browsers cannot use gRPC directly because they cannot read HTTP trailers.
With `grpc_web = true` the gateway translates at its front door, before the
security checks, so all protections judge a gRPC-Web call exactly as a gRPC
one.

```mermaid
stateDiagram-v2
    [*] --> Reading
    Reading --> Reading: decode base64 groups, follow message frames
    Reading --> Failed: invalid base64
    Reading --> Failed: a frame that is not a message
    Reading --> Failed: ends inside a message
    Reading --> Done: ends cleanly
    Failed --> [*]
    Done --> [*]
```

Malformed input fails the call in every protection mode, and
`Content-Encoding` is refused because the frames under it could not be read.
On the way back the status from the trailers (or headers) becomes a last
body frame marked as trailers, base64-encoded for the text variant. Only
unary and server-streaming calls exist in gRPC-Web.

### 5.6 Refusal and error pages

`refusal_page` is an HTML file (at most 64 KiB, loaded at start) with
`{{request_id}}` and `{{status}}` placeholders; values are HTML-escaped. It
replaces the body of a response only when the gateway itself marked it as a
security refusal (policy, WAF, response blocking, malware) and the client
accepts `text/html`. The status and headers such as `Retry-After` stay, and
`Cache-Control: no-store` is added.

`error_page` (same format) does the same for a 502, 503 or 504 the gateway
made because it could not answer, which the code marks where it makes it
(`refusal::mark_failure`); a refusal with such a status gets it only without
a `refusal_page`. An upstream's own response is never replaced, and the
gateway's other errors (404, 413, ...) stay plain.

## 6. Configuration

| Setting (`gateway.toml`, per site) | Default |
| --- | --- |
| `cache.max_bytes` | 256 MiB |
| `cache.max_entry_bytes` | 8 MiB |
| `cache.default_ttl_secs` | 0 (only what the upstream allows) |
| `cache.stale_if_error_secs`, `cache.stale_while_revalidate_secs` | 0 |
| `cache.lock_timeout_ms` | 5000 |
| `cache.honor_client_no_cache` | `false` |
| `cache.key.ignore_query`, `headers`, `cookies` | none |
| `compress` | `false` |
| `compression.min_bytes`, `gzip_level`, `brotli_level`, `zstd_level` | 32, 6, 4, 3 |
| `root`, `spa` | none, `false` |
| `grpc`, `grpc_web` | `false` |
| `refusal_page`, `error_page` | none |

Related: `edge.max_decompression_ratio` (64) and `edge.rss_soft_limit_bytes`
(off). The cache is per site, not per route. Discovery cannot be used on
gRPC sites.

## 7. Observability

- `wafi_gateway_cache_lookups_total{site,result}` with results `hit`,
  `miss`, `stale`, `revalidated`, `expired`, `bypass`;
  `wafi_gateway_cache_bytes{site}`.
- Every cached answer carries `Cache-Status` (RFC 9211), for example
  `wafi-gateway; hit; ttl=42`, and `Age`.
- `DELETE /admin/v1/cache?site=&prefix=&tag=` purges (all parameters
  optional; the operator role is enough).
- gRPC calls appear in the request log with their HTTP status and an outcome
  (`completed`, `rejected:api_grpc`, `upstream_error`, ...).

## 8. Testing

- Unit tests in `cache.rs` (directives, keys, purge, revalidation, ranges),
  `cache/invalidation.rs`, `compress.rs`,
  `wafi-common/src/cache.rs` (the map), `coding.rs` (bombs and limits),
  `grpc.rs`, `grpc/web.rs`, `refusal.rs`.
- Integration tests in `wafi-gateway/tests/it/`: `proxying.rs` (caching),
  `grpc.rs`, `grpc_framing.rs`, `grpc_web.rs`, `refusal_page.rs` (both
  pages).
- Differential tests and benchmarks in `tools/compare` (the cache map
  against the `moka` crate, zstd against libzstd).
- Fuzz targets: `zstd`, `codecs` (base64, used by gRPC-Web),
  `diff_httpdate`, `protobuf_inspect`, and `fuzz_h2_client` in
  `wafi-http/fuzz` for upstream HTTP/2.

## 9. Industry comparison

| Capability | Industry | WaFi |
| --- | --- | --- |
| Shared cache with `Vary`, revalidation, stale serving | nginx `proxy_cache`, Varnish, CDNs | yes |
| Request collapsing | nginx `proxy_cache_lock`, Varnish | yes |
| `Cache-Status` | RFC 9211; varying support | yes |
| Disk or shared cache storage | nginx, Varnish, Apache Traffic Server | memory only |
| Purge by tag | Fastly, Cloudflare, Varnish xkey | yes, and by prefix |
| Range requests for large objects | nginx `slice`, CDNs | only from a complete fresh entry |
| Invalidation after unsafe methods | required by RFC 9111, often left to configuration | no |
| `Accept-Encoding` normalisation before varying | Varnish, CDNs | no |
| Edge Side Includes | Varnish, some CDNs | no |
| Compression zstd, br, gzip | Caddy (zstd and gzip built in), nginx (br and zstd as third-party modules), Envoy filters | yes |
| Static files: ranges, ETag, precompressed | nginx, Caddy | yes |
| Static files: hide rules, listing, cache headers | nginx `location`, Caddy `file_server` | no hide list or listing; headers through header rules |
| gRPC proxy, gRPC-Web | Envoy, nginx `grpc_pass`; gRPC-Web in Envoy and Caddy plugins | both built in |
| gRPC health checks, deadlines, retries | Envoy | none of these |
| gRPC-JSON transcoding | Envoy | no |
| Custom error pages | nginx `error_page`, Caddy `handle_errors`, CDNs | security refusals only |

## 10. Not done yet and known limitations

Decided against, for now:

- **Disk or shared cache storage**, until someone has objects that do not fit
  in memory. The cache is lost on restart and not shared between instances.
- **gRPC-JSON transcoding**, until someone needs it; it would be a second
  translator for untrusted input.

Limitations:

- The cache does not invalidate entries after POST, PUT or DELETE; use short
  lifetimes or the purge API.
- `Accept-Encoding` is not normalised, so different browsers fill separate
  variants (at most 8 per key).
- Sharing is decided by response directives, not cookies: mark per-user
  pages `private`.
- The cache does not know which request headers an application reads. A
  response that depends on a header must name it in `Vary`.
- A site with cookie stickiness does not store the responses that set the
  cookie.
- Compression does not look at `Cache-Control: no-transform`, and keeps the
  upstream's `ETag` on the compressed form.
- Static files include hidden files under `root`; point `root` at a
  directory that holds only what may be published.
- gRPC: no retries, no health checks in the gRPC protocol, no discovery, and
  `idle_ms`, `total_ms`, `connect_ms` and the client's `grpc-timeout` are not
  enforced by the gateway (the connect timeout is 5 seconds).
- Custom pages cover security refusals only.
