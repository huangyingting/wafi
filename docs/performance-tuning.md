# Performance tuning wafi-gateway: a field course

What we learned taking the gateway from 35,000 to 78,000 proxied requests a
second, and new TLS connections from 1,482 to 8,500 a second, on the same
4-vCPU Azure VM (static release, median of three rounds;
`bench-results/README.md`). It is written as a course: each lesson is a symptom, how it
was found, the cause, the fix and what it bought, then the habit to keep.
The wrong turns are included, because they cost as much time as the fixes
and teach as much.

Results and raw data: `bench-results/`. Scripts: `scripts/bench/`.

Written 2026-12-24, when the gateway still used hyper, h2, reqwest and the
`http` crate; the lessons name the code as it was then. The HTTP stack has
since been replaced by WaFi's own (docs/http-architecture.md), and the
current measurements are in docs/proxy-benchmark-results.md.

## 0. The bench

| Machine | Role | Size |
| --- | --- | --- |
| bench-gw | the proxy under test (wafi-gateway, nginx 1.24, Caddy 2.11) | D4s_v5, 4 vCPU |
| bench-client | load: wrk (HTTP/1.1), h2load (HTTP/2), trafgen (packets) | D8s_v5, 8 vCPU |
| bench-backend | upstream: nginx serving fixed 1 KB / 16 KB bodies | D4s_v5 |

* **The machines.** All are Spot VMs with Accelerated Networking (the NIC's
  Mellanox VF), in one subnet, running Ubuntu 24.04 with kernel 7.0.
* **Fairness.**
  * TLS 1.3 with the same P-256 certificate.
  * The same upstream.
  * One proxy on :443 at a time (`bench-proxy <name>`).
  * Each run has a 5 s warm-up, then 30 s measured.
  * The gateway's CPU is logged every second and matched to each run's
    time window.
* **No SSH.** Everything runs through `az vm run-command`
  (`scripts/bench/run.py`). Binaries travel through a storage account with
  Entra-only access and short user-delegation SAS URLs.

**Habit: measure against a reference on the same machine.** A number alone
("35k req/s") says nothing. Next to nginx (102k) and Caddy (23k) on the same
VM, it says exactly how much is left on the table.

## 1. Read CPU before reading anything else

The first run gave 35k req/s for keep-alive traffic at 99% CPU, and **1,482
new TLS connections/s at 31% CPU**. Caddy did 6,323 at 98%.

* **High CPU, low throughput:** the code does too much per request, so
  profile it.
* **Low CPU, low throughput:** something waits (a sleep, a lock, a round
  trip, a queue), so look for the wait, not the hot loop.

Per-thread CPU (`top -H`) showed all four runtime threads at 30%: not one
thread holding everything up. Something made every handshake wait.

## 2. Lesson: the HelloRetryRequest trap (1,482 → 7,675 TLS connections/s)

**Finding it.**

1. **Time the phases.** `curl -w '%{time_connect} %{time_appconnect}'`
   under load showed the TCP connect fast (1 ms) and the TLS handshake slow
   (19 ms).
2. **Remove a layer.** The same gateway without TLS did 9,500 new
   connections/s. So the TLS path was guilty, not accepting connections.
3. **Look at the wire.** `tcpdump` showed five client segments per
   connection, two of them ClientHello-sized (407 and 478 bytes): the
   client was sending its hello twice.
4. **Ask the protocol.** `openssl s_client -trace` showed the client
   offering an X25519 key share, and the server answering with a
   HelloRetryRequest that demands P-384.

**Cause.** rustls 0.23 ranks key-exchange groups: post-quantum hybrids
first, then "non-weakened" curves (P-384, P-521, X448), then X25519 and
P-256. It picks by rank among the groups the client *lists*, not those it
sent a share for. Most clients (OpenSSL, curl, Python, many SDKs) send an
X25519 share and list P-384 too. Every handshake therefore cost an extra
round trip, a second hello, and P-384 arithmetic on both ends.

**Fix.** The server offers only X25519MLKEM768, X25519 and P-256
(`edge::server_provider`). P-256 is mandatory for TLS 1.3 clients
(RFC 8446 §9.1), so nobody is locked out. Post-quantum clients still get the
hybrid. A unit test pins the behaviour: an OpenSSL-like client gets X25519
with `HandshakeKind::Full`.

**Result.** 7,675 new connections/s, 5.2× more. With the later work: 9,297,
about 60% more than nginx's 5,835 on the same VM.

**Habits.**

* Defaults of security libraries change between versions. Check what was
  actually negotiated (`openssl s_client`), not what you assume.
* Isolate by removing one layer at a time (TLS off, upstream direct).
* When a number is low and the CPU is idle, count round trips.

## 3. Lesson: never sleep while waiting for bytes

The JA4 fingerprint peeks at the ClientHello before rustls reads it. When
the hello was incomplete, the code slept 5 ms and peeked again. Browsers'
post-quantum hellos (about 1.8 KB) span two TCP segments, so every browser
handshake paid 5 ms or more.

Why not simply wait for readiness again? tokio's readiness is edge
triggered, and it is cleared only when an operation returns `WouldBlock`. A
peek that returns data leaves it set, so `readable().await` would return at
once and spin.

**Fix.** A non-blocking `recv(MSG_PEEK)` inside `stream.try_io(...)`, which
returns `WouldBlock` while the record is incomplete. `try_io` then clears
exactly the readiness it observed. A segment arriving during the peek is
not lost, because it raises a new readiness event. A test sends a hello in
two parts 30 ms apart and expects it whole, promptly, still unconsumed.

**Habit:** a fixed `sleep` in an I/O path is almost always latency waiting
to be found under load.

## 4. Lesson: small kernel defaults

`ss -ltn` showed the listener's backlog at 128, the Rust standard library's
default; nginx asks for 511, and Go servers for `somaxconn`. Bursts of new
connections beyond the queue are dropped and retried a second later. The
listener now asks for 4096 (`handoff::deepen_backlog`; calling `listen()`
again on a listening socket only changes the backlog).

**Habit:** read what the process actually got (`ss -ltn`, `ulimit -n`,
`sysctl`), not what you think you configured.

## 5. Lesson: profiling Rust in production

The release binary is stripped, so perf shows addresses only. Two builds
made profiling possible:

```bash
# symbols, same optimisation
CARGO_PROFILE_RELEASE_STRIP=false CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
  cargo build --release -p wafi-gateway --target-dir target/prof
# call graphs: frame pointers (DWARF unwinding failed in user space)
RUSTFLAGS="-C force-frame-pointers=yes" CARGO_PROFILE_RELEASE_STRIP=false \
  CARGO_PROFILE_RELEASE_DEBUG=line-tables-only cargo build --release -p wafi-gateway --target-dir target/prof-fp
```

```bash
perf record -F 999 -g -p "$(pgrep -f 'wafi-gateway-prof serve')" -- sleep 8
perf report --no-children --sort dso        # kernel vs user split
perf report --no-children --sort symbol     # where the CPU is spent itself
perf report --children --sort symbol        # inclusive: what a function causes
```

**Pitfall: inclusive time in async code.** A middleware's inclusive
percentage does not include work done after its future returns. The
response body is polled later, from hyper's dispatcher. Subtracting nested
middleware percentages to get "the cost of each layer" gave wrong answers
in one round. Cross-check any conclusion with a measurement.

## 6. Lesson: the per-request tax (35,396 → 46,283 req/s)

The flat profile had no hot spot: the allocator (mimalloc) took about 10%,
and the rest was spread over dozens of functions. That shape means many
small costs per request. Fixes:

* **The upstream client.** Proxied requests went through reqwest, which
  parses a URL (`url::Parser`) and adds layers for every request. Now they
  go through a pooled hyper client with a pre-parsed `http::Uri`, and the
  bodies pass through as they are, with no stream adapters.
* **Work for disabled features.** The request-log record (several strings)
  was built even with no log configured. Now it is built only when a log is
  kept.
* **Copies.** Request headers were cloned for every attempt, even when no
  retry was possible, and response headers were rebuilt into a new map. Now
  the last attempt takes the headers, and hop-by-hop headers are removed in
  place.
* **Strings for nothing.** Status labels were formatted with `to_string()`
  for each request (now `StatusCode::as_str()`). The path was normalized
  for policy rules that did not exist.

**Habit:** in a proxy every allocation is paid per request. Ask of each
one: is it needed, is it needed now, can it be borrowed?

## 7. Lesson: pay only for what you use (46,283 → 56,698 req/s)

Each axum `from_fn` middleware boxes a future and clones the inner service,
for every request. The public router stacked six of them unconditionally:

* tracing, without a tracer;
* compression, for sites that never compress;
* Alt-Svc, without HTTP/3;
* site rules, without rules;
* security headers;
* connection tracking.

Now a layer is installed only when the configuration uses it, and the
security headers are set in the tracking layer, which every response
passes anyway. +22%.

**Pitfall: check what is running.** The first measurement of this round
showed no gain at all. The profile still listed the removed layers, so the
binary was stale. Downloading over a running executable had failed
(`ETXTBSY`), the `&&` chain stopped, and the next line started the old
binary. Download to a temporary file and `mv` it into place.

**Habit:** after every deploy, confirm the binary is the new one (a hash,
`--version`, or a symbol you just added) before believing a number, whether
it is a gain or a loss.

## 8. Lesson: count syscalls before blaming the kernel

The kernel took about 40% of CPU, so the obvious suspect was syscalls:

```bash
perf stat -e raw_syscalls:sys_enter -p <pids> -- sleep 8
```

wafi-gateway made 4.3 syscalls per request, nginx 6.3. So the gap was not
the number of syscalls but user-space CPU per request: about 95 µs against
nginx's 43 µs.

**Habit:** turn a hunch into a per-request number before acting on it.

## 9. Lesson: thread per core (57,998 → 68,422 req/s)

Two entries stood out in the profile: hyper's client channel (`Rx<Envelope>`)
and tokio's waker machinery.

* **Where the cost came from.** Each proxied request crosses from the
  connection's task to the upstream connection's task, and back. On tokio's
  work-stealing runtime those tasks often run on different cores. That
  means two cross-core wakeups per request (futexes, inter-processor
  interrupts) and caches that are always cold.
* **The nginx model.** nginx never does this: each worker is
  single-threaded and owns its connections.
* **Fix: `edge.per_core_runtime`, on by default.**
  * One single-threaded tokio runtime per core.
  * Each accepts from the same listening socket.
  * The upstream client is thread-local, so the upstream connections a
    request uses live on its core too.
  * Background tasks (health checks, exporters, HTTP/3, TCP proxies) stay
    on the main runtime.
* **Result.** Measured on the same binary both ways: HTTP/1.1 +18%,
  HTTP/2 +21%.

**Habit:** a runtime's scheduling model is a performance decision. Work
stealing balances uneven work; a proxy's requests are uniform and benefit
more from locality.

## 10. Lesson: XDP on Azure with Accelerated Networking

* **Prove the path.** Under Accelerated Networking, packets arrive through
  the Mellanox VF, not netvsc. netvsc passes the XDP program to the VF
  driver, and the VF does not list it in `ip link`. The proof is the VF's
  own counters: `ethtool -S eth0 | grep rx_xdp_drop` (2,165,612/s) matched
  the guard's `denied` counter (2,165,578/s).
* **Drop in the driver.** A 2.2 Mpps UDP flood from a banned source was
  dropped in the driver. Legitimate p99 stayed at 2.9 ms with no errors.
  Without the guard only 28% of the flood reached the stack, and the
  receive path dropped packets indiscriminately: p99 807 ms, 40 errors.
* **Know the platform.** Azure shapes SYN floods before they reach a VM,
  to about 10,000–18,000 new flows/s. Driver-level SYN cookies matter most
  where the network does not do this.
* **SYN cookies in the driver need a peer that accepts XDP_TX.** On a veth
  peer in tests, that means an XDP program on the peer. The first test
  failed because of this, not because of the cookies.

## 11. Lesson: a future is memory (+3–5%)

An `async fn`'s future holds the state of everything it awaits, so a
function that *can* call a large future carries its size in every
request, even when that branch never runs. Moving such a future (into a
box, a task, a slot of hyper's dispatcher) is a `memmove` of all of it;
`memmove` was the largest single user-space entry in the profile.

* **Measure sizes**: `RUSTFLAGS=-Zprint-type-sizes cargo +nightly build`
  lists every future's size and its largest variants.
* **Box the rare branches**: static files, gRPC, WebSockets, the WAF body
  phase, challenges, forward auth, the cache, upstream credentials. A rare
  branch then pays one allocation; the common path stops paying for its
  size.
* **Skip work the configuration rules out**: a site with no policy rules
  checks bans only, without the policy evaluation future.

Measured on one machine with pinned cores (`scripts/bench/local.sh`):
HTTP/1.1 +3.6%, HTTP/2 +4.8%.

**Habit:** in async Rust, size is a cost. Keep the hot path's futures
small and box what is rare.

## 12. Lesson: one pipeline, not a stack of layers (+11%)

After lesson 7, two `from_fn` layers were left on every request (the edge
guard and connection tracking), inside axum's router.

* **The guard calls the dispatcher directly.** It is generic over what
  runs next, so the router's handler is one function: guard, then
  dispatch.
* **Track the connection where it is known.** Tracking looked each
  request's connection up in a concurrent map by peer address, then
  wrapped the response body in a second box. The connection's own service
  holds its `Activity`, and the response body *is* the tracking body. An
  HTTP/1 response notes a stalled client on its connection (one response
  at a time), so it needs no per-response `Arc` or lock.
* **No router when nothing needs one.** Without rules, compression,
  HTTP/3 or tracing, the listener calls the pipeline directly
  (`PublicService::Direct`): one box per request instead of axum's route,
  service and handler futures.

Local bench: HTTP/1.1 +7.6% for the merge, +3% more without the router.

## 13. Lesson: own the upstream connections (+8–9%)

A general HTTP client pool, per request:

1. takes a lock to check a connection out;
2. races the checkout against a new connect;
3. sends the request through a channel to the connection's task;
4. spawns a task that waits for the connection to be idle again, to
   return it.

nginx keeps a plain list of idle upstream connections per worker.
`upstream_pool.rs` does the same, using hyper only for HTTP:

* Connections are hyper's low-level client connections
  (`hyper::client::conn::http1`), each driven by a task on the same core
  as the requests that use it (lesson 9).
* Idle connections wait in a per-thread list (most recently used first,
  expired after 90 s), with no lock.
* A connection goes back to the list when its response body is dropped
  after its end; a body dropped early closes it.
* An idle connection the upstream closed is replaced, and a request it
  could not take (nothing written) is sent on a new one.
* Origins are parsed once per upstream; the client's own request target is
  reused when it passes through whole.

Local bench: HTTP/1.1 +8%, HTTP/2 +9%.

**Habit:** a general-purpose component pays for cases you do not have.
Where it sits on every request, own the part that matters and keep the
library for the hard part (here, HTTP parsing).

## 14. Lesson: count allocations, not allocator time (47 → 30)

The allocator's share of a profile says little about which allocations
to remove. Counting them does: a uprobe on the allocator during a fixed
run, divided by the requests served.

```bash
sudo bpftrace -e 'uprobe:BIN:mi_malloc_aligned,uprobe:BIN:mi_zalloc_aligned,
  uprobe:BIN:mi_realloc_aligned /pid == PID/ { @[ustack(perf, 14)] = count(); }'
```

The stacks, resolved with `addr2line -i` against the frame-pointer build,
gave 47 allocations per proxied request, about 25 of them ours:

* The request's host was computed twice, three allocations each time
  (copy, strip the port, lowercase): now once, and once only.
* The proxy cloned the request context (three strings) where it could
  take it.
* Request ids, paths and the log's site name were copied where they could
  be formatted once or borrowed.
* `X-Forwarded-For` went through a `String`; empty bodies were boxed;
  ordering a single upstream built two vectors; every request carried the
  TLS details only client-certificate sites read.

**Habit:** make the number per request, then go after it line by line.
Async code makes line attribution coarse (an allocation shows on the
`await` that polls it), so read the code the stack points to.

## 15. What is left

The release stands at 83% of nginx on keep-alive HTTP/1.1, level with it
on 16 KB bodies, and 62% on HTTP/2. It is 49% ahead of nginx on new TLS
connections and 3–5× ahead of Caddy.

* **HTTP/2.** hyper's server runs each stream as a task and shares the
  connection through locks; nginx handles streams within one worker.
* **Allocation.** 30 allocations per request, most in hyper, http's header
  types and rustls. nginx allocates per request from a pool and frees it
  in one go.
* **Metrics.** Per-site counters are looked up by label for each request
  and incremented on a counter shared by all cores.
* **What nginx does not do.** The gateway checks bans, policy and rate
  limits, tracks every connection against slow-client attacks, counts
  metrics, and can run a WAF on every request. Some of that cost is the
  product.

## 16. Checklist

1. Same machine, same certificate, same upstream; a reference proxy beside
   yours.
2. Read CPU first: busy means profile, idle means find the wait.
3. Time the phases (connect, handshake, first byte) and remove layers one
   at a time.
4. Check what the protocol actually negotiated.
5. Profile with symbols and frame pointers; distrust inclusive percentages
   in async code.
6. Count per request: syscalls, allocations, wakeups.
7. Install only what the configuration uses.
8. Prefer locality (a runtime per core, connections per core) for
   uniform request work.
9. Keep hot futures small; box rare branches.
10. Count allocations per request, then remove them one by one.
11. After each deploy, prove the binary is the new one.
12. Change one thing, measure it on the same binary both ways, keep the
    number. On shared (Spot) machines, repeat in alternating order and
    report the median and range.
13. Algorithm and data layout first, CPU instructions second. Every SIMD
    path keeps a portable path that is fast on its own, and is compared
    portable against portable and best against best. When a reference
    beats yours without special instructions, find out why before
    changing anything.
14. Disassemble the hot async state machine (`objdump` / `perf annotate`)
    to check stack-frame size, stack probes, and code size. Async Rust
    unions every unboxed cold `.await` (TLS connect, streaming body,
    retries, WAF, auth) into every hot keep-alive request's future and
    stack frame.

---

## 17. Second round: replacing `hyper` with `wafi-http` and overtaking nginx

After Lesson 15, the remaining structural ceiling was `hyper` + `axum`:
separate per-stream Tokio tasks on HTTP/2, channel/lock handoffs between
connection and handler, and opaque header/body types that left ~59
allocations per proxied request on a pinned loopback benchmark.

We replaced `hyper` (HTTP/1.1 client/server, HTTP/2 server/client, router,
body) with our own `wafi-http` crate: inline same-task request handling,
per-thread upstream keep-alive pools, unzeroed pooled read/write buffers,
SIMD-accelerated (with portable fallback) framing/token scanning, and a
single-task multiplexed HTTP/2 engine.

That immediately put WaFi ahead of nginx 1.24 on HTTP/2 and new TLS
handshakes, yet on **plain HTTP/1.1 `/1k`** (`wrk -t4 -c128`, 2 pinned proxy
cores, 2 backend cores, 4 load cores), baseline `wafi-http` (`f347b7d`)
still sat at **39.6k req/s vs nginx's 52.0k req/s** (76% of nginx) —
despite nginx using zero special SIMD instructions. Following Rule 13, we
profiled until we knew every microsecond of that gap.

### Measurement discipline (pinned 3-way local rig)

All numbers below were measured on the same Linux x86_64 host with strict
CPU pinning (`taskset`):

* **Cores 6–7:** `bench_backend` (fixed 1 KB / 16 KB HTTP/1.1 origin)
* **Cores 2–3:** proxy under test (pinned with `taskset` to two cores, so `per_core_runtime = true` starts two runtimes
  vs `nginx 1.24.0` with `worker_processes 2; worker_cpu_affinity 00000100 00001000; reuseport`)
* **Cores 0, 1, 4, 5:** load generator (`wrk` / `h2load`)
* **Symbols without bias:** `Cargo.toml` sets `strip = true` in release;
  profiling builds used `CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=true`
  in a separate target directory so the measured release binary stayed identical.

## 18. Lesson: eliminate per-request work before touching SIMD (39.6k → 43.3k, 59.4 → 14.6 allocs/req)

**Finding it.** `perf` + `bpftrace` on `f347b7d` at 39.6k req/s showed
**37.8% user-space CPU (`18.1 µs/req`)**, **59.4 mimalloc allocations per
request**, and heavy time in vDSO `clock_gettime`, `http::Extensions`
hashing, `HeaderMap` rebuilding, `DashMap` emptiness probes, and `String`
clones for `host`, `peer_ip`, `request_id`, and `PoolKey`.

**Fixes (Batch 1 & Batch 2):**

1. **Short-slice inline path before SIMD (`wafi-http/src/simd.rs`).**
   HTTP header names are typically 4–16 bytes (`Host`, `Date`, `Connection`).
   Dispatching through an indirect function pointer + AVX2 lane setup cost
   more than scanning `< 16` bytes directly inline. Keeping the short-slice
   portable fast path inline and reserving SIMD for `>= 16` bytes improved
   both portable and AVX2 paths.
2. **Known-header O(1) lookup and single-pass hop-by-hop stripping
   (`wafi-http/src/headers.rs`, `client/h1.rs`).**
   `KnownHeader::to_header_name()` maps common headers straight to static
   `HeaderName` constants without hashing or byte validation;
   `to_header_map_stripped()` omits RFC 9110 §7.6.1 hop-by-hop headers and
   `Connection`-nominated headers during construction instead of inserting
   and removing them afterward (`send_proxied`).
3. **Reusable per-connection header scratch & `Copy` `PoolKey`
   (`wafi-http/src/client/h1.rs`, `server/h1.rs`).**
   Each pooled `UpstreamConn` keeps its own `ParsedHeaders` Vec across
   requests; `PoolKey` uses `Copy` IDs instead of cloning `(String, u16)` on
   every checkout; Slowloris `header_deadline` is armed lazily only when a
   read returns `Incomplete` (not on complete keep-alive requests).
4. **Coarse monotonic clock (`CLOCK_MONOTONIC_COARSE`) & atomic fast paths
   (`wafi-core/src/security/state.rs`, `security/mod.rs`, `balance.rs`).**
   Coarse epoch reads cut vDSO `clock_gettime` below 0.5%; atomic counters
   short-circuit empty bans, throttles, under-attack flags, and ASN flags
   without touching `DashMap` shards; `InFlight::maybe` skips atomic
   inc/dec when the balancer does not track concurrency.
5. **Zero-`Extensions` direct pipeline & in-place upstream header prep
   (`wafi-core/src/edge.rs`, `lib.rs`, `edge_guard.rs`, `sites.rs`, `site_proxy.rs`).**
   `peer_ip` (`HeaderValue`) is formatted once per connection; `Site`,
   `Policy`, and `RequestContext` pass directly by argument instead of
   allocating an `http::Extensions` map on every request; `request_id` is
   generated lazily only when logging/auditing/header-rules need it;
   `Logged` boxes its disabled-by-default `RequestRecord`; and
   `prepare_upstream_headers_in_place` mutates the request's `HeaderMap` in
   place instead of allocating a second `HeaderMap` (verified by an
   equivalence unit test against the builder).

**Result.** Plain H1 `/1k` rose **39.6k → 43.3k req/s (+9.4%)**, `/16k`
rose **33.5k → 36.2k req/s (+8.0%, within 3% of nginx)**, user-space CPU
dropped **18.1 → 14.5 µs/req**, and heap allocations fell **75%
(`59.4 → 14.6` allocs/req)**.

## 19. Lesson: the `HeaderMap` resize cascade (14.6 → 5.78 allocs/req, 0 reallocs)

**Finding it.** We printed a size histogram of every `mi_malloc_aligned`
and `mi_realloc_aligned` call over 2 seconds (`N = 30,750` requests):

```text
malloc[4]:   2*N   malloc[8]:   2*N   malloc[16]:  2*N   malloc[32]:  2*N   (HeaderMap indices!)
malloc[104]: 1*N   malloc[208]: 1*N   realloc[208]: 1*N  realloc[312]: 2*N  realloc[624]: 2*N  (entries!)
```

**Cause.** **11 of the remaining 14.6 allocations per request** were two
`HeaderMap` resize cascades: `to_header_map` and `to_header_map_stripped`
called `HeaderMap::with_capacity(self.headers.len())` (often 1–2 headers).
When `prepare_upstream_headers_in_place` added 4 `X-Forwarded-*` headers
and `security_headers` added response headers, `http::HeaderMap` grew its
index table (`4 → 8 → 16 → 32`) and reallocated + rehashed its entry array
(`104 → 208 → 312 → 624`) **twice per request**.

Meanwhile, `perf` showed another `0.62%` CPU inside `parse_hdr` +
`StandardHeader::from_bytes` + `hash_elem_using::<HdrName>` caused by
`req.headers_mut().remove(PRINCIPAL_HEADER)` passing `&str` instead of a
`const HeaderName::from_static(...)`.

**Fix.**

* Pre-size request `HeaderMap` to `len + 6` (min 12) and response
  `HeaderMap` to `len + 4` (min 12) in `wafi-http/src/headers.rs`.
* Replace `&str` removals with `const HeaderName::from_static(...)` in
  `wafi-core/src/edge_guard.rs`.

**Result.** **`mi_realloc` dropped to literally zero calls**, total heap
allocations fell to **5.78 allocs/req (-90.3% from `f347b7d`)**, and
`try_grow` / `parse_hdr` vanished from the profile.

## 20. Lesson: disassemble the async future — 49 KB stack frames and global `watch` lock (43.3k → 49.2k `/1k`, 40.5k `/16k`)

**Finding it.** Even after cutting allocations 75%, `perf report` on Batch
1+2 still showed `__memmove_avx_unaligned_erms` at `3.16%` and the top five
async closure symbols at `6.43%` (~10% of total CPU combined!). Running
`perf annotate` and `objdump -d` on the hot closures exposed a classic
Rust `async fn` trap:

| Function (`poll` state machine) | Stack frame (Batch 1+2) | Stack probes (`0x1000`) | Code size | Why |
|---|---:|---:|---:|---|
| `server::h1::serve` | **19,704 B** | **5** | ~32 KB | Embedded `Fut` twice across `match stream_pump` arms |
| `sites::dispatch_direct` | **9,464 B** | **2** | ~18 KB | Embedded both `site_proxy` and unboxed cold cache/filter/handler closure |
| `site_proxy::handle_inner` | **9,240 B** | **2** | **62 KB** | Unboxed files, gRPC, WebSocket, retries, body buffering, WAF, tracing |
| `edge_guard::guarded_inner` | **8,264 B** | **2** | **44 KB** | Unboxed rules, auth, API spec, challenge, WAF — despite **never yielding** on the hot path |
| `client::h1::send_inner` | (inlined) | — | — | Unboxed `UpstreamConn::connect` (DNS + TCP + rustls handshake) + 2× `send_on_conn` + streaming write |

Every keep-alive request pushed **~49 KB of stack frames** (larger than the
32 KB L1 data cache!) with **11 stack-probe loops**, copying multi-KB
future enums via `__memmove_avx_unaligned_erms` on every poll.

In addition, `server::h1::read_request_head` created and dropped a fresh
`drain.changed()` future inside `tokio::select!` on every keep-alive
request — registering and unlinking a waiter on Tokio's global `watch`
`Notify` mutex **43,000 times per second** across cores.

**Fixes (Batch 3 & Batch 3b):**

1. **Pin `drain_watch.wait_for(|&d| d)` once per connection** outside the
   keep-alive loop in `wafi-http/src/server/h1.rs` (zero per-request mutex
   or waker churn; instant graceful drain preserved).
2. **Synchronous `try_guard_fast` in `wafi-core/src/edge_guard.rs`.**
   Runs every applicable read-only security check synchronously (zero async
   state machine, zero `ctx.host` / `ctx.site` / `request_id` `String`
   allocations), falling back with zero side effects to
   `#[cold] #[inline(never)] Box::pin(guarded_direct_slow(...))` whenever
   any rule, ban, throttle, auth, CORS preflight, API spec, or WAF path
   applies.
3. **Lean `site_proxy::handle_fast` + `sites::dispatch_fast`.**
   Copies the request host into a 256-byte stack buffer (dropped before the
   sole `.await`), mutates headers in place, and forwards directly with
   only `(app, site, upstream, in_flight, first_byte, request)` crossing
   `.await`. Cold features (`forward_auth`, custom `SiteHandler`, cache,
   WASM filters, retries, bodies, files, gRPC, WebSockets, origin auth,
   upstream TLS/auth, tracing, cookie LB) box to `#[cold] #[inline(never)]`
   helpers.
4. **Box cold transport paths in `wafi-http`.**
   `drive_streaming_handler` (`server/h1.rs`), `dial_and_send` and
   `write_streaming_body` (`client/h1.rs`) are `#[cold] #[inline(never)]`
   and invoked via `Box::pin(...)`, keeping DNS/TCP/rustls connect and
   streaming-body loops off the keep-alive hot path.

### Final 3-way benchmark scoreboard (pinned 2 proxy cores, 4 load cores, 2 backend cores)

| Workload | WaFi `f347b7d` (Before) | **WaFi Optimized (Batch 1–3b)** | Gain vs `f347b7d` | Nginx 1.24.0 | **WaFi vs Nginx** |
|---|---:|---:|---:|---:|---:|
| **Plain H1 `/1k`** (`wrk -t4 -c128`) | 39,602 req/s | **49,237 req/s** (peak 49,686) | **+24.3%** | 51,952 req/s | **94.8%** |
| **Plain H1 `/16k`** (`wrk -t4 -c128`) | 33,426 req/s | **40,547 req/s** (peak 41,127) | **+21.3%** | 37,609 req/s | **1.08× (+7.8%)** |
| **HTTPS H1 `/1k`** (TLS 1.3, `wrk -t4 -c64`) | 32,851 req/s | **41,153 req/s** (p99 3.78 ms) | **+25.3%** | 36,381 req/s | **1.13× (+13.1%)** |
| **HTTPS H1 `/16k`** (TLS 1.3, `wrk -t4 -c64`) | 25,929 req/s | **30,339 req/s** (p99 4.77 ms) | **+17.0%** | 20,022 req/s | **1.52× (+51.5%)** |
| **HTTPS H2 `/1k` m10** (`h2load -c32 -m10`) | 49,653 req/s | **63,089 req/s** (peak 64,032) | **+27.1%** | 42,123 req/s | **1.50× (+49.8%)** |
| **HTTPS H2 `/1k` m50** (`h2load -c32 -m50`) | 47,265 req/s | **61,586 req/s** (peak 62,205) | **+30.3%** | 27,889 req/s | **2.21× (+120.8%)** |
| **HTTPS H2 `/16k` m50** (`h2load -c32 -m50`) | 25,366 req/s | **29,157 req/s** (steady) | **+14.9%** | 14,692 req/s | **1.98× (+98.5%)** |
| **New TLS 1.3/s** (P-256, `Conn: close`) | 4,702 req/s | **4,941 req/s** (peak 4,984) | **+5.1%** | 3,008 req/s | **1.64× (+64.3%)** |
| **WAF CRS Block** (SQLi 403, `wrk -c64`) | 8,224 req/s | **8,508 req/s** | **+3.5%** | — | — |
| **WAF CRS Clean Pass** (`/1k` 200, `wrk -c64`) | 10,798 req/s | **11,266 req/s** | **+4.3%** | — | — |
| **User-space CPU** (Plain H1 `/1k`, `perf`) | 18.1 µs/req | **11.0 µs/req** (**72.6% kernel**) | **-39.3%** | — | — |
| **Heap allocations** (Plain H1 `/1k`, `bpftrace`) | 59.4 allocs/req | **5.78 allocs/req** (**0 reallocs**) | **-90.3%** | — | — |

WaFi now **beats nginx 1.24.0 on 7 of 8 proxying workloads** (+8% on Plain
H1 `/16k`, +13% to +52% on HTTPS H1, +50% to +121% on HTTPS HTTP/2, +64%
on new TLS 1.3 handshakes/sec) and sits at **94.8% of nginx on Plain H1
`/1k`** while keeping every security gate, zero `unsafe` in `wafi-core`,
and a portable SIMD fallback.

## 21. What is left now (and when to stop)

At 49.2k req/s on loopback, **72.6% of CPU is the Linux kernel** (TCP
stack + `nftables` conntrack), leaving only **11.0 µs/req in user space**
and **5.78 heap allocations/req** (1 KB response body `Bytes`, `Date`
header, `Host` header, `Uri`, and two `HeaderMap` backing tables). Closing
the last ~5% on Plain H1 `/1k` against nginx's C arena pool would require
bypassing the `http::HeaderMap` / `http::Uri` crate types entirely with a
custom raw-slice wire proxy. That is a steep complexity trade-off for a 5%
loopback delta when real HTTPS and HTTP/2 workloads are already **1.13× to
2.21× faster than nginx**. Stop polishing the HTTP/1.1 micro-hot-path here
and invest the next round in architectural resilience (slow-upstream
isolation, L4 TCP/DB/SSH proxying, and production operational hardening).

## 22. Measured, not adopted: kernel TLS and io_uring (2026-12-27)

Both were measured on an Azure D4s_v5 (Ice Lake, kernel 7.0) against a
D16s_v5 client, the rig of `scripts/bench/proxies`.

**Kernel TLS** (`edge.ktls`, `crates/wafi-core/src/ktls.rs`) works, but is
off by default. It is the same binary either way. CPU time per request:

| workload | rustls (aws-lc) | kernel TLS |
| --- | ---: | ---: |
| HTTP/1.1 1 KiB | 39 µs | 46 µs |
| HTTP/1.1 16 KiB | 65 µs | 79 µs |
| 1 MiB download | 2,289 µs | 2,422 µs |
| 16 MiB download | 24,275 µs | 29,655 µs |
| 1 MiB upload | 1,878 µs | 2,217 µs |
| new connection a request | 404 µs | 447 µs |

User-space CPU fell (14.8% → 5.5% for 1 MiB downloads), but the kernel's
share rose by more (30.8% → 45.9%).
- The kernel encrypts with its VAES-AVX2 AES-GCM; Linux keeps its AVX-512
  versions off Ice Lake. aws-lc in user space is cheaper.
- kTLS adds per-record work in the kernel's TLS layer.
- The NIC does no TLS offload on Azure (`ethtool -k`: `tls-hw-tx-offload:
  off [fixed]`).

`splice`/`sendfile` would save only the remaining user-space copy, about 5%
of the CPU, so it was not built. kTLS pays where the NIC encrypts (bare-metal
ConnectX-6 Dx and later) or for static files sent with `sendfile`.

**io_uring**, measured outside the gateway. `tools/uring-bench` is the same
minimal HTTP/1.1 server (keep-alive GETs, 1 KiB answers, one `SO_REUSEPORT`
listener and one thread per core) on tokio's epoll, or on io_uring
(multishot accept; recv and send batched into one `io_uring_enter` a round).
Plain HTTP, so TLS does not hide the I/O model:

| | epoll (tokio) | io_uring |
| --- | ---: | ---: |
| saturated, requests/s | 468k, 461k (two rounds) | 514k |
| CPU a request, saturated | 8.5–8.7 µs | 7.8 µs |
| busy CPU at a fixed 150k/s (usr+sys+softirq) | 36.6% | 38.8% |

`mpstat` counts io_uring's waits as iowait, not idle: read busy CPU as
user + system + softirq. The second round stopped when the Spot VMs were
evicted.

io_uring gains about 9% at saturation, in a server whose own code is about
10% of its CPU; at a fixed load it gains nothing. The gateway spends far
more in user space (TLS, HTTP, proxying), so its share would be smaller
still. Its I/O is built on tokio's readiness model: the HTTP/1.1 and HTTP/2
servers, tokio-rustls and the upstream pool. Moving to completion-based
I/O, with owned buffers, means rewriting all of them. Not worth it now;
revisit if softirq and syscalls, not user space, become what limits the
gateway.

## 23. Start-up, reloads and idle connections (issue #120, 2026-12-28)

Measured on rig 4 of `scripts/bench/proxies` (D4s_v5 proxy) with
`scripts/bench/eval/{ops,conns,backend}.sh`, before (`5047ae5`) and after:

| | before | after | nginx, same rig |
| --- | ---: | ---: | ---: |
| O3 start-up to the first answer | 60–63 ms | 19–25 ms | 169 ms (one run; 37 ms in the clean run) |
| O1 reload command (over ssh) | 1.01–1.02 s | 0.80–0.84 s | 0.83 s |
| O1 requests failed across reloads | 0 | 0 | 334 (one run) |
| P5 memory an idle TLS connection, 10k / 50k | 17.2 / 16.9 KiB | 16.8 / 16.3 KiB | 16 / 15 KiB |
| R5 flapping upstream, failed during the trouble | 100% | 2.6% | (99% in the clean run) |
| R5 blackholed upstream, failed during the trouble | 3.4% | 0.0% | (0.0%) |

**Start-up was aws-lc's entropy, not ours.** A profile of the start-up
(`perf record` from `exec` to the first answer) showed the main thread
busy for 11 ms of 46, and a second thread hashing for 41 ms: aws-lc seeds
its random generator from CPU jitter entropy, and the TLS set-up (the
session ticket keys) waited for it. Seeding it early on its own thread had
not helped, because start-up itself needs random bytes. aws-lc can seed
from the kernel instead (`getrandom`, with RDRAND/RNDR mixed in: what
BoringSSL and OpenSSL do, and what aws-lc itself does in VMs that support
it); `.cargo/config.toml` sets `AWS_LC_SYS_NO_JITTER_ENTROPY=1` for every
build of the workspace. Locally, start-up fell from 52–57 ms to 17–21 ms.

**The reload command** checked the configuration before signalling the
gateway (a second load, the WAF rules included, in series with the new
process's own) and polled the outcome every 200 ms. The new process loads
and checks the configuration itself, and a failure leaves the old one
serving, so the command now signals first and runs the check only to
explain a failure; it polls every 10 ms. Locally a reload takes 16–26 ms
instead of 209. On the rig most of the 0.8 s is ssh and sudo, for nginx as
well.

**An upstream that restarts** (connection refused, reset or timed out:
nothing was sent) is now waited for, with backoff, up to
`upstream_pool.connect_patience_ms` (5 s by default; docs/gateway.md),
unless the request can fail over to another upstream, which it does at
once. The requests sent while the upstream was down waited instead of
failing: R5's flap case went from 100% failed to 2.6% (HAProxy, which
queues and retries, 1.9%), with the waits HAProxy shows too (10.6 s for
the longest, the requests queued behind the 64 probe connections).
Instructions per request (`alloc_per_request`, callgrind): plain 48,762 →
48,768, waf-get 537,120 → 539,307 (+0.4%).

**Idle connections.** Each connection's task kept room for the
ALPN-less sniffing path (the stream and its buffer) whatever the protocol;
that path is boxed now, which saved about 1.4 KB a connection. What is left
is mostly rustls: `ServerConnection` is 1,168 bytes, and its receive buffer
(`DeframerVecBuffer`, 4 KiB once a record has arrived) is never released,
even when the connection is idle and the buffer empty. nginx frees
OpenSSL's buffers on idle connections (`SSL_MODE_RELEASE_BUFFERS`). Closing
the gap needs rustls to release an empty buffer (an upstream change), its
unbuffered API (`UnbufferedServerConnection`, our own buffers, released
when idle), or our own record layer after the handshake, as the kTLS
hand-over does with the extracted secrets.

### Idle connections, second round (2026-12-29)

A heap profile of 1,000 idle HTTP/1.1 TLS connections (DHAT, the system
allocator) put each at about 14.5 KB: the boxed HTTP/1.1 future 4,912 B,
rustls's receive buffer 4,096 B, the connection's tokio task 2,176 B,
rustls's handshake joiner 640 B, two aws-lc AEAD contexts of 592 B, the
parsed-header scratch 512 B and some smaller pieces. `-Zprint-type-sizes`
showed where the futures' bytes went: twice the stream (1,392 B, rustls's
connection inside), for no reason but layout.

| | before | after | nginx, same rig |
| --- | ---: | ---: | ---: |
| P5 memory an idle TLS connection, HTTP/1.1, 10k / 50k | 16.8 / 16.3 KiB | 8.6 / 8.1 KiB | 16.1 / 15.0 KiB |
| P5 the same over HTTP/2, 10k / 50k | 21.6 / 19.4 KiB | 10.9 / 9.4 KiB | – |

(Rig 3, D4s_v5 proxy, `conns.sh`; handshake p99 and first-response p99
unchanged or lower, nothing failed.)

1. **An `async fn` keeps two copies of what it is given.** Its arguments
   are captured by the future and then moved into locals of its own, and
   both stay for the future's life (rust-lang/rust#62958).
   `wafi_http::server::h1::serve` and `h2::serve` took the stream by value:
   1,392 B twice, more with the handler and configuration, and HTTP/2's
   moved the stream a third time into its connection state.
   Both are plain functions returning an `async move` block now, which uses
   its captures in place; `h2::serve` builds the connection state first
   (taking its 32 KiB write buffer only with the server's preface, so a
   client that sends no preface holds none) and copies `prefix`, so its
   future borrows nothing.
2. **A binding lives as long as its scope, moved or not.** The accept
   loop's per-connection task bound the accepted stream and then awaited
   the protocol's (boxed) future that the stream had moved into: the
   task kept room for the stream all the same, besides about 600 B of
   configuration it cloned for every connection. The task now only holds
   boxed futures across its awaits, and one shared `Arc` for the
   listener's configuration: 2,176 → 256 B.
3. **rustls's receive buffer.** `tls_stream.rs` serves TLS through
   rustls's unbuffered API (`UnbufferedServerConnection`) with our own
   buffers: received bytes go into a buffer from the thread's pool that
   goes back as soon as every record in it is processed and the socket
   has nothing more, the records to send into one that goes back once
   sent. rustls still does all of the protocol and the cryptography, and
   its limits hold (64 KiB for a handshake message, one record
   otherwise). The ClientHello is read first by rustls's `Acceptor` to
   pick the configuration (client certificates, ACME on demand, the
   suite order), as `LazyConfigAcceptor` did; the connection then
   processes the same bytes from the start, so the two read one
   ClientHello the same way. The kTLS path keeps the buffered stream (its
   connections end up in the kernel). The TCP proxy's TLS termination
   (`tcp.rs`) uses the same stream.

What it costs: a second parse of the ClientHello per handshake (rustls's
`Acceptor` and the connection), and one more copy of each record sent
(rustls 0.23's unbuffered `encrypt` builds the record in a vector of its
own and copies it into ours). Small slices of a vectored write (a
response's head and a small body) are gathered into one record, as
rustls's own vectored write does; large ones are encrypted where they are,
and every record of a write leaves in one send. Instructions per request
(`alloc_per_request`, callgrind, median of three): plain 48,825 → 48,722,
`tls` (new: plain over TLS 1.3 through the edge listener, the client's
rustls included) 58,429 → 58,434; allocations per request unchanged (18
and 16). Throughput (`proxies/run.sh plain`, rig 3, two alternating
pairs, mean): HTTP/1.1 1 KiB 104.5k → 105.4k/s, 16 KiB 64.1k → 64.4k/s,
new TLS connections 11,576 → 11,683/s, HTTP/2 118.3k → 121.3k/s, the CPU a
request the same or lower. (A first pair on a freshly started rig read
up to 15% lower for whichever binary ran first: alternate, and repeat.)

What is left: an idle HTTP/1.1 connection is now about 3.3 KB of futures
(the HTTP/1.1 server's largest state is writing a response; the idle one is
smaller), rustls's connection state (`UnbufferedServerConnection`, 1,088 B
inside the stream, its handshake joiner 640 B, the two AEAD contexts
1,184 B, the traffic state 224 B) and the parsed-header scratch. rustls's
own allocations need rustls changes.

## 24. Measured, not adopted: conntrack NOTRACK and steering connections by CPU (2026-12-29)

Plain proxying is 55–64% kernel time on the D4s_v5 rig (flame graphs of
`be04323`, docs/flamegraphs). Two leads from those profiles were measured
on rig 3 (`scripts/bench/proxies/run.sh plain wafi`, SECS=20), one binary,
variants alternated, four rounds each (pin alone: two). Req/s, median of
the rounds (range), and CPU a request, mean:

| variant | HTTP/1.1 1 KiB | HTTP/1.1 16 KiB | new TLS conn. | HTTP/2 1 KiB |
| --- | --- | --- | --- | --- |
| base | 100.0k (92.1–101.3k), 40.7 µs | 60.8k (56.0–62.7k), 66.6 µs | 10,796 (10,256–10,831), 333 µs | 111.8k (96.8–116.9k), 36.7 µs |
| NOTRACK listener (443) | 101.0k (100.1–101.1k), 39.6 µs | 61.8k (58.9–64.0k), 64.9 µs | 11,100 (10,328–11,305), 323 µs | 108.7k (103.0–116.0k), 36.7 µs |
| NOTRACK listener + upstream | 102.1k (99.7–103.7k), 39.2 µs | 60.4k (58.7–63.8k), 65.8 µs | 10,809 (10,756–10,987), 329 µs | 112.9k (110.8–116.7k), 35.2 µs |
| edge threads pinned | 98.3k, 40.6 µs | 57.7k, 69.4 µs | 10,586, 340 µs | 109.8k, 36.4 µs |
| pinned + steered by CPU | 102.0k (94.5–103.7k), 39.8 µs | 59.9k (54.3–63.2k), 67.6 µs | 10,814 (10,461–11,175), 335 µs | 110.7k (105.7–113.7k), 36.3 µs |

Every difference is inside the spread of the base runs (±4%, up to 15% on
one HTTP/2 round), and the kernel share of the busy CPU stayed where it
was (64%, 69%, 43%, 55%) in every variant.

**conntrack.** On every Azure Ubuntu VM `nf_conntrack` is loaded and
tracks every flow even without a firewall of ours: the Azure agent's
`table ip security` OUTPUT rule (`ct state invalid,new drop` for
168.63.129.16) uses it. The gateway VM's own nftables (infra/gateway)
also admit replies by `ct state established`. `__nf_conntrack_find_get`
and its kin are about 4% of the gateway's samples; all netfilter symbols
about 6% (`profile.sh`, HTTP/1.1 1 KiB). A raw-table `notrack` for the
listener's port cuts the conntrack symbols to 2.9% (the lookup itself
halves: the upstream leg is still tracked), but the chain that says so
costs as much: `nft_do_chain` rises from 0.6% to 1.7–1.8% (plus
`nft_do_chain_inet` or `_ipv4` and `nft_meta_get_eval`), and the
netfilter total went 5.98% → 6.48% (`inet` table) and 6.51% (`ip` table).
nftables runs its rules as an interpreter of indirect calls, which the
Ice Lake mitigations (`its_return_thunk`) make dear; the defrag hook
(`ipv4_conntrack_defrag`, 0.45%) stays as long as conntrack is loaded.

What NOTRACK would change for security, had it paid: the input chain
admits 443/tcp and 51820/udp by port alone, so their admission would not
change; it would drop the `ct state invalid` check for them (the TCP
stack checks sequence numbers itself, RFC 5961), turn ICMP errors about
them from `related` into plain ICMP (the 10/s limit), and keep a SYN flood
from filling the conntrack table (though `early_drop` already evicts
unassured entries). The upstream side cannot be untracked without
admitting its replies by a stateless rule, which would let any packet
with the upstream's source port reach local ports: not acceptable. XDP
(`crates/wafi-core/src/xdp.rs`) runs before netfilter and is unaffected
either way. Not shipped: no measurable gain. Removing conntrack would
need it gone entirely (a stateless host firewall and the agent's rule
off), which is a security trade, not a tuning.

**Core affinity.** The D4s_v5's NIC (the mlx5 VF of accelerated
networking; `hv_netvsc` `eth0` mirrors it) has 4 RX queues, the RSS
indirection table spreads over all four, and completion IRQ *n* is on
CPU *n*. The experiment pinned edge thread *i* to CPU *i* and attached a
two-instruction classic BPF program to the `SO_REUSEPORT` group
(`SO_ATTACH_REUSEPORT_CBPF`: `ld #cpu; ret a`, members in bind order), so
that a connection is accepted by the thread of the CPU whose queue took
its SYN; a unit test over loopback confirmed the steering. It did not
pay, because the premise was wrong:
- The edge threads barely move or sleep under load (15 CPU migrations in 8 s
  and ~3,000 context switches a second at 100k req/s), and the machine took
  about 170 function-call IPIs and 1.4 rescheduling IPIs a second
  (`/proc/interrupts`, system-wide). `__wake_up_sync_key` under
  `sock_def_readable` is epoll's wakeup on data arrival
  (`ep_poll_callback`), paid on whatever CPU; its time shows under
  `_raw_spin_unlock_irqrestore` because interrupts are re-enabled there.
- Steering fixes only the client side. The upstream connection's packets
  land on the RSS queue of its own 4-tuple, a random CPU, so half of a
  proxied request's packets are still processed away from the thread.
  Choosing the upstream source port so that the Toeplitz hash lands on
  the thread's queue would close that half; it needs the NIC's RSS key
  and table and is untested.
- With steering, NET_RX softirq runs rose about 20% (smaller NAPI
  batches), offsetting any locality gain.

## 25. Proxied header maps from parsed fields (2026-12-29)

Every proxied request turned its parsed header block into a `HeaderMap`
twice: the request's (`ParsedHeaders::to_header_map`, 3,777 instructions
for 5 fields) and the upstream response's (`to_header_map_stripped`,
4,038 for nginx's 8 fields, 7 kept): about 7.8k of 56.7k instructions
for a plain proxied request (`alloc_per_request`, `UPSTREAM=nginx`). Per
response field the cost was an `append` (~152: a scan of the names so far
and a push out of line), `HeaderName::from_bytes` for the names
`KnownHeader` does not tag (~120: `server`, `last-modified`, `etag`,
`accept-ranges`), and a value check per field although the parser had
checked every byte already.

What changed (`wafi-http-types` `header/`, `wafi-http` `headers.rs`):
- **`HeaderMapBuilder`:** builds a map field by field as `append` does,
  but whether a standard name is present is a bit of a `u128`, a custom
  name is looked up only once one is present, and below the size that
  keeps an index a new name is pushed in place. 106 instructions an
  append at first (the push out of line was 60 of them), then less.
- **`HeaderValueBlock`:** the kept values are packed into one buffer,
  checked in one pass, and cut into values with no check of their own.
  Safe by construction: only a block whose every byte passed can be cut.
- **Standard names in any case without a folded copy:** see
  component-results.md (`HeaderName::from_bytes` 14 names: 3,012 →
  2,489; never-repeated custom names 5,194 → 4,962; `http` 3,019 and
  5,265). Lookups by text use it too (8 lookups 1,263 → 1,032).

Instructions per request (callgrind, build VM, median of three, against
`4bac125`; allocations unchanged: 17 plain, 15 tls, 56 h2):

| Mode | Before | After | Change |
| --- | ---: | ---: | ---: |
| plain | 56,705 | 54,446 | −2,259 (−4.0%) |
| tls | 63,878 | 63,513 | noisy (±1k between runs) |
| h2 | 90,872 | 88,530 | noisy (±1k between runs) |

tls and h2 runs vary by about 1k between identical binaries, so their
deterministic part is read per function: `to_header_map_stripped` 4,038 →
2,816 instructions a call in every mode, `to_header_map` 3,777 → 2,751
(plain) and 3,729 → 2,566 (tls). The `tools/compare` case "a response's
7 parsed fields into a map" takes 2,315 instructions against `http`'s
4,558 (append + `from_maybe_shared` per value).

What is left in the 2.8k of a response map: the three passes over the
kept fields (count, pack, build: ~150), `Bytes` (the promotion that
allocates the shared header on the first slice, and a reference count
per value: ~300), three allocations (the packed values, that shared
header, the entries), and `KnownHeader::to_header_name` (~23 a field,
out of line).

Measured, not adopted: short values in place (2026-12-29). A
`HeaderValue` of up to 37 bytes held in the value itself (still 40
bytes: an enum of in place or `Bytes`), checked a word at a time as it is
copied, so a response's short values need no packed block, no shared
header, no reference count and no `Bytes` drop. Per call
`to_header_map_stripped` went 2,816 → 2,580 instructions; allocations
per request 17 → 13 (plain), 15 → 13 (tls), 31 → 23 (h2); a plain
request 54,385 → 54,227 instructions; `Request`/`Response::builder` 10
headers 738 → 719 and 620 → 519 ns. But two `http_header` cases then
lost to `http` on time on the quiet machine: clone 515 against 445 ns
(400 before) and iterate 28.7 against 23.1 ns (19.3 before): reading a
value became a test of the variant, and a value built field by field (a
tag byte, a flag byte, then the bytes) and then moved as a whole is
loaded in wide words over narrower stores, which stalls (store
forwarding). The same stall hit the first word check, which read back
words from the copy it had just stored byte by byte (Response::builder
475 → 547 ns until the words were read from the source). Not adopted
while it loses those two cases; what would be needed is a layout whose
read is not a branch on the variant (for example a length kept at one
offset for both forms) and a clone that copies the 40 bytes as one.

Not done: keeping the upstream block and applying the gateway's edits
(HSTS, nosniff, site header rules, compression) as an overlay,
materialising a map only when something reads it. Every response is
edited (security headers are inserted on every one) and read by the WAF's
response phases where enabled, and the response type's `headers` is a
`HeaderMap` through `wafi-core` and the three server writers, so the
overlay would be a second header representation behind the whole
`HeaderMap` API (or a lazy mode inside it, materialising on every
method) plus raw-block writers in `server/h1.rs`, `h2.rs` and `h3.rs`.
The ceiling is the 2.8k left above, about 5% of a plain request.

## 26. Where the cycles go: cache, branch and atomic costs per request (2026-12-29)

Azure VMs expose no hardware performance counters (no `cpu` PMU under
`/sys/bus/event_source/devices`), so `perf stat` cannot give instructions
per cycle, cache misses or branch misses on the rigs or the build VM. What
was measured instead, on `security/review` at `f5aa57a`, gateway thread only
(`alloc_per_request`, `UPSTREAM=nginx`, one keep-alive connection):
- **Instructions and simulated misses:** callgrind with cache and branch
  simulation (`scripts/profile/cg-sim.sh`, `cg_costs.py`): Ice Lake's L1I
  32K, L1D 48K and L2 1.25M as the last level, 300 and 900 requests, the
  difference per request. The branch simulator is a simple one (2-bit
  counters, a small target buffer): its misprediction rates are far above
  a real Ice Lake's and are read only as a ranking of functions.
- **Cycles:** the same binary natively on rig 2's proxy (D4s_v5), the
  gateway thread alone on a physical core (`scripts/profile/native-cpu.sh`),
  its user CPU time per request (`CPU_STATS=1`, three rounds of 40,000),
  at the core's clock under load, 3.47 GHz (`scripts/profile/freq.c`).
- **Atomic instructions:** callgrind's count of every executed instruction
  with a `lock` prefix (or `xchg` with memory), from `objdump`, less the two
  the example's counting allocator adds per allocation.

| Mode | Instructions | User cycles | IPC | L1I misses /1k | L1D misses /1k | L2 data misses | Atomics |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| plain | 42,148 | 41.1k | 1.03 | 46.5 | 9.4 | 0 | 136 |
| tls | 44,372 | 45.4k | 0.98 | 48.8 | 12.1 | 0 | 113 |
| h2 | 63,820 | 58.4k | 1.09 | 46.5 | 13.1 | 0 | 242 |
| WAF GET | 399,001 | 277k | 1.44 | 17.9 | 18.2 | 2 | 155 |
| WAF JSON | 405,092 | 330k | 1.23 | 20.9 | 21.1 | 72 | 184 |

The kernel's share comes on top: 22–30 µs of system time per request in
every mode (loopback here), against 12–17 µs of user time without the WAF.

What it says:
- **The front end is the first limit.** 46–49 instruction-cache misses
  per 1,000 instructions on the HTTP paths (about 2,000 a request: some
  125 KB of code touched per request, against a 32 KB cache), 18–21 on the
  WAF paths (7,000–8,400 a request). At an L2 hit of about 10 cycles that
  is roughly half of a plain request's cycles and a quarter of a WAF
  request's, and on hardware the kernel's work between requests evicts the
  code again. Typical server code that is not front-end bound runs under
  10. Remedies are code layout, not instructions: PGO and BOLT (hot paths
  together, cold code out of line), fewer copies of the same generic code
  on one path (`serve::<TcpStream, …>` and `serve::<GuardedStream<TlsConn>,
  …>`), less inlining of cold paths into hot functions. PGO is done since
  and is the release default (§27: 8–27% less CPU a request on Intel, AMD
  and Arm; 17–22% fewer instruction-cache misses).
- **The WAF is next bound by its data walk, not by memory.** L1D misses
  are 7,200–8,600 a request, a third of them in `run_rules_from` and
  `evaluate_rule` (the rules' plans and gates, read once per rule per
  transaction), at an L2 hit each: about a third of a WAF request's cycles.
  With Ice Lake's 1.25 MB L2 almost nothing misses L2: the CRS's plans fit
  in it, and so do the parts of the 14 MB literal DFAs these values touch
  (`mark` has 0.5–3 L2 misses a request). Not so on smaller L2s (the same
  runs with other families' caches; code misses are x86's, so read Arm's
  as approximate):

  | Simulated caches | WAF GET L2 misses | WAF JSON L2 misses | plain L1I misses /1k |
  | --- | ---: | ---: | ---: |
  | Ice Lake (L2 1.25 MB) | 2 | 72 | 46.5 |
  | AMD Zen 3 (L1D 32K, L2 512K) | 4,144 | 5,626 | 46.5 |
  | AMD Zen 4 (L1D 32K, L2 1M) | 490 | 1,163 | 46.5 |
  | Arm Neoverse N2 (L1 64K, L2 1M) | 627 | 1,155 | 35.0 |

  On Zen 3 the WAF waits on L3 for 4–5.6k loads a request (the rule loop
  1.6–2.4k of them, `mark` 180–320, `memcpy`): there the layout matters
  most. A denser layout of what the rule loop reads (hot
  fields of each rule together, in rule order) is the data-layout step;
  a SIMD literal prefilter (Teddy) would save instructions in `mark`
  (8–15k a request, 2–4%), not cache misses. The layout step is done
  since (`PhaseHeads`: docs/component-results.md, the WAF engine's
  seventh round).
- **Atomics are 110–240 a request**, about 20 cycles each uncontended:
  5–8% of a plain or HTTP/2 request's cycles, 1% of a WAF request's. The
  largest groups: `bytes::Bytes` reference counts (`shared_drop`,
  `shared_clone`, `promotable_even_clone`, `shallow_clone_vec`: 50–80 a
  request), tokio's wakers and timers, the HTTP/2 driver's registration,
  and tokio's child-process reaping (`GlobalOrphanQueue::reap_orphans`,
  8–12 a request, on every park of every runtime because `wafi-core`
  enabled tokio's `process` feature for one rarely used ACME DNS hook;
  gone since `e4a4e25`: the hook runs `std::process` on a blocking thread).
- **Branches:** `run_rules_from` has the most mispredictions by far (about
  1,000 a request in the simulator), then `evaluate_rule`, `summary` and
  `memcpy`. On real hardware the rates are lower; the ranking is what to
  use.
- **Copies:** `memcpy` is 3.2k instructions a plain request and 13.5k a
  WAF JSON one, with the second-most L1D and L2 misses on the JSON path.

## 27. Code layout from profiles: PGO, then BOLT (2026-12-29)

§26 found the gateway front-end bound: 46–49 instruction-cache misses per
1,000 instructions on the HTTP paths, 18–21 with the WAF. Profile-guided
optimisation (PGO) lets the compiler inline, lay out blocks and split hot
from cold code by measured counts; BOLT then rearranges the linked binary's
functions and blocks by a profile of its own. Both change only layout and
optimisation decisions, never the instruction set: no `target-cpu`, no
target features, the binary runs on every CPU the plain build runs on.
Measured on `security/review` at `5062285`.

**The build** (`scripts/build/pgo.sh <out> [work dir]`, docs/build-and-rigs.md):
an instrumented build (`-Cprofile-generate`), the training run
(`scripts/build/pgo-train.sh`), `llvm-profdata merge` (rustup's
`llvm-tools`, rustc's own LLVM), the build with `-Cprofile-use`; with
`BOLT=1` BOLT on top. Builds pass `--target`, so build scripts and proc
macros are not instrumented (they would write profiles during the build).

**The training** is the real binary, not a benchmark: the shipped WAF
configuration (CRS PL1, blocking) and `scripts/profile/security.toml`,
proxying to a local upstream, once over plain HTTP and once with TLS: every
request of the CRS regression corpus (5,484, a connection each, twice),
4,000 keep-alive GETs over HTTP/1.1 and, with TLS, HTTP/2, 400 JSON, form
and multipart bodies and large answers, then a clean shutdown. 2.5 minutes.

- **Examples cannot train the binary.** `alloc_per_request` was the
  obvious trainer, but an example builds with the dev-dependencies, whose
  features change the build of crates the binary shares (base64
  `simd-unsafe`, memchr `std`, getrandom `std`, smallvec, rcgen `ring`; syn
  `fold`/`visit` for the proc macros), and with them the `-C metadata` hash
  of tokio, wafi-core and everything above. Function names differ, so its
  counts would not apply. Building the shipped binary together with the
  example would ship dev features. So the training is the binary itself,
  and the native measurements below use it too.
- **Checks:** no profile-mismatch warnings in the `-Cprofile-use` build; the
  binary shrinks (x86-64 37.8 → 33.3 MB, aarch64 30.2 → 27.6 MB: cold code
  is optimised for size); and every corpus request gets the same status
  line from the plain, PGO and PGO+BOLT builds, on x86-64 and aarch64, over
  plain and TLS (`PGO_STATUS_DIR`, 0 of 2 × 5,484 differ).
- **A harness lesson:** an upstream that wrote the head and body of an
  answer in two `send`s without `TCP_NODELAY` made every keep-alive request
  wait 40 ms (Nagle against delayed ACKs), through the gateway or not; one
  write per answer fixed it.

**Native CPU per request** (`scripts/profile/gw-cpu.sh`): the real binary
pinned to one CPU (one per-core runtime: `available_parallelism` follows
the affinity mask), wrk or h2load and an nginx upstream on two other CPUs;
the gateway's user CPU time per request (`/proc/<pid>/stat`), median of
three alternating rounds of 10 s, µs (range). System time (loopback, 10–60
µs) barely moves and is left out.

| Mode | Intel 8370C base → PGO | AMD EPYC 9V74 (Zen 4) | Cobalt 100 (Neoverse N2) |
| --- | --- | --- | --- |
| plain | 5.62 → 5.12 (−9%) | 6.01 → 5.53 (−8%) | 11.42 → 8.74 (−23%) |
| tls (keep-alive) | 7.39 → 6.25 (−15%) | 7.83 → 6.68 (−15%) | 13.54 → 10.62 (−22%) |
| tls-new (handshake each) | 132.5 → 121.0 (−9%) | 138.1 → 120.7 (−13%) | 148.4 → 132.2 (−11%) |
| h2 | 8.42 → 7.50 (−11%) | 8.90 → 7.67 (−14%) | 14.08 → 10.36 (−26%) |
| WAF GET | 65.2 → 54.7 (−16%) | 71.0 → 59.2 (−17%) | 121.0 → 98.6 (−19%) |
| WAF form | 72.6 → 55.5 (−24%) | 75.3 → 56.0 (−26%) | 122.7 → 99.7 (−19%) |
| WAF JSON | 132.9 → 105.6 (−21%) | 141.1 → 109.6 (−22%) | 184.7 → 147.0 (−20%) |

The ranges do not overlap in any mode on Intel and AMD; on Cobalt they do
not either, though one round of its first run shared the machine with a
build (a second run, below, agrees). AMD ran the x86-64 binaries built and
trained on the Intel build VM (one x86-64 release); Cobalt its own
aarch64 build, trained there.

**Under load on the rig** (rig 3, 8370C, 4 vCPUs, `scripts/bench/proxies/run.sh`
plain and waf, 15 s, two alternating rounds, median requests a second):

| Workload | base | PGO | PGO/base | PGO+BOLT | BOLT/PGO |
| --- | ---: | ---: | ---: | ---: | ---: |
| h1 /1k | 100,906 | 108,608 | 1.08 | 105,282 | 0.97 |
| h1 /16k | 58,794 | 63,066 | 1.07 | 59,380 | 0.94 |
| tls /1k (new connections) | 11,728 | 12,531 | 1.07 | 12,602 | 1.01 |
| h2 /1k | 119,444 | 133,276 | 1.12 | 137,912 | 1.03 |
| WAF get | 85,541 | 97,376 | 1.14 | 99,192 | 1.02 |
| WAF form | 64,846 | 78,296 | 1.21 | 85,750 | 1.10 |
| WAF json | 61,469 | 75,850 | 1.23 | 84,232 | 1.11 |
| WAF json_2k | 44,510 | 56,328 | 1.27 | 59,730 | 1.06 |
| WAF multipart | 56,213 | 70,861 | 1.26 | 71,296 | 1.01 |
| WAF sqli | 90,402 | 108,120 | 1.20 | 112,406 | 1.04 |
| WAF xss | 67,204 | 78,913 | 1.17 | 87,509 | 1.11 |

The proxy's CPU is saturated in every case, so throughput is CPU per
request. The two rounds of the plain HTTP/1.1 workloads spread by ±4–10%:
PGO's gain there is about the spread, BOLT's loss is within it.

**The mechanism** (`scripts/profile/gw-cg.sh`: callgrind with §26's Ice
Lake cache model, the real binary on one CPU, a warm-up, then 3,000 plain
or 1,000 WAF GET keep-alive requests, every thread):

| | Instructions | L1I misses | per 1k instr. | L1D misses |
| --- | ---: | ---: | ---: | ---: |
| plain, base | 39,095 | 1,914 | 48.9 | 297 |
| plain, PGO | 34,997 | 1,586 | 45.3 | 438 |
| plain, PGO+BOLT | 34,798 | 1,459 | 41.9 | 451 |
| WAF GET, base | 405,991 | 7,783 | 19.2 | 7,336 |
| WAF GET, PGO | 354,568 | 6,066 | 17.1 | 7,288 |
| WAF GET, PGO+BOLT | 354,426 | 5,274 | 14.9 | 7,279 |

PGO executes 10–13% fewer instructions and misses the instruction cache
17–22% less; BOLT keeps
the instructions and removes another 8–13% of the misses (hot blocks
packed together, cold blocks out of line). The plain path stays front-end
bound (42 misses per 1,000): its code still spans far more than 32 KB.

**BOLT on top of PGO** (`BOLT=1`: `llvm-bolt` 20 in instrumentation mode,
because Azure VMs expose no LBR or hardware counters to sample; the PGO
build linked with `--emit-relocs` and symbols, same `.text`; the same
training; ext-TSP block order, `cdsort` function order, hot/cold
splitting, identical-code folding). Native user CPU per request, PGO →
PGO+BOLT, median of three alternating rounds:

| Mode | Intel 8370C | AMD EPYC 9V74 | Cobalt 100 |
| --- | --- | --- | --- |
| plain | 5.45 → 5.32 (−2%, ranges overlap) | 5.75 → 5.66 (−2%, overlap) | 8.83 → 8.24 (−7%) |
| tls | 6.42 → 6.44 (0%) | 6.90 → 6.64 (−4%, overlap) | 10.66 → 9.77 (−8%) |
| tls-new | not measured | 122.4 → 118.3 (−3%, overlap) | 132.1 → 123.4 (−7%, overlap) |
| h2 | 7.62 → 7.57 (−1%, overlap) | 7.99 → 7.77 (−3%) | 10.66 → 9.65 (−10%, overlap) |
| WAF GET | 54.7 → 48.4 (−11%) | 59.6 → 55.5 (−7%) | 93.0 → 91.1 (−2%, overlap) |
| WAF form | 54.5 → 47.1 (−14%) | 57.1 → 50.9 (−11%) | 96.8 → 84.2 (−13%, overlap) |
| WAF JSON | 105.7 → 98.4 (−7%) | 110.5 → 104.0 (−6%) | 136.9 → 129.7 (−5%, overlap) |

BOLT never measured slower outside the noise. It is a confirmed gain on
the WAF paths on x86-64 (−6 to −14%, and +2 to +11% WAF throughput on
the rig), and on the HTTP paths on Cobalt. On x86-64 HTTP paths it gains
nothing measurable. The binary grows (x86-64 33.3 → 42.5 MB stripped):
BOLT keeps the original text beside the rewritten one. It stays opt-in
(`BOLT=1`): Alpine, where the static release is built, has no `llvm-bolt`
package.

**The static (musl) release** (`scripts/package-gateway.sh`, PGO by default since 2026-12-29;
`PGO_TARGET=x86_64-unknown-linux-musl` on the build VM), Intel, user µs per
request, base → PGO: plain 7.31 → 6.38 (−13%), tls 9.04 → 7.42 (−18%), h2
9.39 → 8.63 (−8%), WAF GET 70.9 → 58.4 (−18%), form 76.0 → 56.4 (−26%), JSON
168.5 → 123.8 (−27%). The musl binaries spend 13–27% more user CPU than the
glibc ones at every point (plain build: plain 7.31 against 5.62, WAF JSON
168.5 against 132.9), most on the copy-heavy WAF JSON path. The cause was
musl's `memcpy`, `memset`, `memcmp` and `bcmp`; the release now links
wafi-mem's instead (§28).

**Cost:** on the build VM the instrumented build took 3–7 minutes (by
load), the training 1.5–2.5 minutes, the optimised build 3 minutes; BOLT
adds a release build with relocations (3 minutes) and a second training
run; 11 minutes in all for musl PGO, against one release build.

**Not done:** `wafi-edge` (another binary with other features: it needs its
own training, which `pgo-train.sh` can do once it takes the binary's
configuration); BOLT for the release (an `llvm-bolt` outside the Alpine
container); an aarch64 release package (train on an Arm machine).

**Adopted** (2026-12-29): release packages are built with PGO by default
(`PGO=0` skips it: a quick build, not a release). The gain is measured on
every family and mode above, verdicts are identical, and PGO changes no
instruction set: the binary runs on every CPU the plain one did. BOLT stays
opt-in until the release build has an `llvm-bolt`.

## 28. String functions for the static release: wafi-mem (2026-12-29, #168)

The static (musl) release spent 9–43% more user CPU a request than the
glibc build of the same commit on Intel (§27). Callgrind per function
(#168) put all of it in five functions: `memcpy` (332 calls a WAF GET,
11.8k instructions against glibc's 8.4k), `memcmp`/`bcmp` (109 calls,
9.3k against 1.9k) and `memset` (108 calls, 3.4k against 1.8k). musl's
x86-64 `memcpy` and `memset` are `rep movsq`/`rep stosq` with byte
`movsb`/`stosb` heads and tails, tens of cycles to start for copies that
are mostly tens to hundreds of bytes, and its `memcmp` is a byte loop in C
(Rust's slice `==` calls `bcmp`). The CPU gap is larger than the
instruction gap because callgrind counts each microcoded `rep` as one.

**The crate** (`crates/wafi-mem`, `#![no_std]`, `#![no_builtins]` so LLVM
cannot turn its loops back into calls to itself): SSE2 only, the x86-64
baseline, so no CPU check:
- up to 128 bytes, the first and last 8/16/32/64 bytes by overlapping
  loads and stores, every load before any store: one path for any overlap;
- above, 64-byte blocks, with the block an overlapping move would clobber
  loaded first (forward or backward by `dst - src`);
- from 2 KiB, `rep movsb`/`rep stosb` when the regions are disjoint;
- `memcmp` 16 bytes a step (`pcmpeqb`/`pmovmskb`, the first difference
  from the mask), below 16 big-endian 8- and 4-byte words; `bcmp` the same
  without locating the difference.

`memcpy` is `memmove` (as glibc's x86-64 one is), so a caller passing
overlapping regions gets a move, not corruption. The C symbols are defined
only for `target_env = "musl"` on x86-64; glibc builds keep glibc's.
`wafi-gateway` and `wafi-edge` link it. With the crate's object in the
static link, a second definition from `libc.a` would fail the link, and
the binaries check it themselves: `wafi-gateway mem-check` (not listed)
compares the addresses `memcpy`, `memmove`, `memset`, `memcmp` and `bcmp`
resolve to, declared in the binary's own code
(`wafi_mem::c_symbols_are_ours!`), with the crate's functions, and prints
`mem: wafi-mem` (or `mem: libc`, exit 1). `scripts/package-gateway.sh` runs
it on the stripped release binaries, gateway and edge, after the PGO
build. An unstripped build shows `T memcpy`, `memmove`, `memset`,
`memcmp`, `bcmp` from the crate, with no call and no `rep movsq`/`stosq`
inside them. The PGO build (`scripts/build/pgo.sh`) builds the same binary and so uses them
too.

**Correctness** (every copy in the process goes through these):
- `tests/reference.rs`, against byte loops: every size 0–1,024 and
  sampled sizes to 64 KiB around each power of two and the `rep`
  threshold, every source and destination alignment mod 64, moves
  overlapping both ways at every distance to 128 and sampled beyond (with
  fresh bytes per case: repeated moves within one region made it
  repetitive, and a mutation that dropped a store went unseen until then),
  the first difference of a comparison at every position with either sign
  and a later difference of the other sign, every fill byte value, no
  access outside the regions (guard pages on both sides), and on musl that
  the C symbols are these functions. Mutations of the code (a dropped
  store, a wrong overlap test, a short loop bound, a reversed sign) each
  fail it. Host and `x86_64-unknown-linux-musl`; Miri (sizes to 140: no
  undefined behaviour).
- `fuzz/fuzz_targets/diff_mem.rs`, differential against byte loops on
  exactly sized heap buffers under AddressSanitizer: 600 s, 47M runs,
  clean.
- The tests of wafi-common, wafi-http-types, wafi-http, wafi-inspect,
  wafi-modsec, wafi-core and wafi-runtime built for musl with these
  functions linked first (a linker wrapper puts the crate's object ahead of
  `libc.a`; all 161 test binaries carry the crate's code): 2,144 passed,
  0 failed; the CRS corpus on the same build 5463/5463.

**Native CPU** (`scripts/profile/gw-cpu.sh`, the real binary pinned to one
CPU, user µs per request, median of three alternating rounds of 10 s;
plain release builds of one commit, no PGO):

| Mode | Intel 8370C glibc / musl / musl + wafi-mem | AMD EPYC 9V74 (Zen 4) glibc / musl / musl + wafi-mem |
| --- | --- | --- |
| plain | 5.87 / 7.22 / 5.83 (−19% vs musl) | 6.25 / 6.56 / 6.35 (−3%) |
| tls | 7.42 / 8.75 / 7.22 (−17%) | 7.58 / 7.67 / 7.37 (−4%) |
| tls-new | 134 / 147 / 135 (−8%) | 137 / 146 / 140 (−4%) |
| h2 | 8.76 / 9.49 / 8.62 (−9%) | 8.89 / 9.61 / 9.14 (−5%) |
| WAF GET | 61.1 / 69.1 / 60.3 (−13%) | 69.2 / 68.6 / 66.3 (−3%) |
| WAF form | 67.7 / 74.4 / 66.9 (−10%) | 74.8 / 75.3 / 73.0 (−3%) |
| WAF JSON | 104 / 149 / 102 (−31%) | 110 / 120 / 109 (−9%) |

On Intel the static binary is now at glibc's level or below it in every
mode (−2.7% to +0.5%); musl's ranges do not overlap ours in any mode. On
Zen 4, whose fast-string microcode starts `rep movsq` quickly, musl's gap
was smaller (0–10%) and ours is 3–9% below musl in every mode, −4% to
+3% against glibc.

**The release build** (PGO, `scripts/build/pgo.sh` with
`PGO_TARGET=x86_64-unknown-linux-musl`, each side trained on itself), Intel
8370C, the same method, base → with wafi-mem: plain 6.56 → 5.26 (−20%), tls
7.97 → 6.39 (−20%), tls-new 134 → 132 (−2%, ranges overlap), h2 8.47 →
7.84 (−7%), WAF GET 57.4 → 49.7 (−13%), form 57.2 → 49.8 (−13%), JSON 109 →
82.4 (−24%). Every CRS corpus request (2 × 5,484, plain and TLS) gets the
same status line from both PGO binaries (`PGO_STATUS_DIR`).

**Arm, measured and not adopted.** On aarch64 musl's `memcpy` and
`memset` are optimised assembly already; only `memcmp` is the byte loop.
A `memcmp`/`bcmp` in 8-byte big-endian words (no NEON needed) was built
natively on Cobalt 100 (Neoverse N2, D4ps_v6) and measured the same way:
glibc / musl / musl + words, plain 11.3 / 9.61 / 9.89, tls 13.9 / 12.0 /
12.3, tls-new 146 / 140 / 141, h2 14.0 / 12.0 / 12.1, WAF GET 115 / 112 /
111, form 116 / 116 / 114, JSON 149 / 149 / 147. Within the ranges in every
mode (+3% to −2%), so not a confirmed gain, and not kept; on Arm the musl
binary is already 0–15% below the glibc one.

**Not done:** AVX2 variants (SSE2 already reaches glibc's AVX2 functions
here; a measurement would have to show they pay); `memchr`/`strlen` (each
within ±1% of glibc's count per request).
