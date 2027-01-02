# Performance tuning wafi-gateway: what was measured and what was decided

This document records every tuning step of the gateway's serving path:
the question that started it, how it was measured, the result (with the
build and date it was measured on) and what was decided. It is for a
developer who wants to know why the code is the way it is before changing
it, or who is about to tune something similar and wants the method and
the pitfalls.

How it fits with the other performance documents:
- [performance/architecture.md](architecture.md): how the
  gateway is built for speed today (threads, the request path, the WAF,
  caches, SIMD selection, the release build). Start there.
- [performance/practices.md](practices.md): the rules the
  project optimises by, distilled from the sections below and from
  replacing third-party crates.
- [benchmarks/proxy-results.md](../benchmarks/proxy-results.md): the current
  results against nginx, HAProxy, Envoy and Caddy.
- [gateway.md, Overload protection](../gateway.md#overload-protection): what
  the gateway does when it runs short of CPU, memory or descriptors.

**How to read it.** Each section opens with a summary: the question, the
method, the result and the decision. The details follow. Sections 0–21
are history: they were measured on 2026-12-24 and 2026-12-25, when the
gateway still used hyper, axum and the `http` crate, and then on the first
version of WaFi's own HTTP stack. Their code names refer to code that has
since been replaced and their numbers are **superseded**; the lessons and
the habits still hold. Sections 22–28 (2026-12-27 to 2026-12-29) describe
the current code.

## Contents

| § | Question | Decision | Measured |
| --- | --- | --- | --- |
| **Part 1** | **The first round, on hyper (history)** | | |
| [0](#0-the-bench) | How to measure a proxy fairly? | always beside nginx and Caddy on the same VMs | 2026-12-24 |
| [1](#1-read-cpu-before-reading-anything-else) | Where to look first? | high CPU: profile; low CPU: find the wait | 2026-12-24 |
| [2](#2-the-helloretryrequest-trap-1482--7675-tls-connectionss) | Why were TLS handshakes slow at low CPU? | offer only X25519MLKEM768, X25519, P-256 (adopted) | 2026-12-24 |
| [3](#3-never-sleep-while-waiting-for-bytes) | Why did browser handshakes pay 5 ms more? | peek without sleeping (adopted) | 2026-12-24 |
| [4](#4-small-kernel-defaults) | Was the listen backlog too small? | backlog 4096 (adopted) | 2026-12-24 |
| [5](#5-profiling-rust-in-production) | How to profile the stripped release binary? | profiling builds in a separate target directory | 2026-12-24 |
| [6](#6-the-per-request-tax-35396--46283-reqs) | What did a flat profile mean? | remove small per-request costs (adopted) | 2026-12-24 |
| [7](#7-pay-only-for-what-you-use-46283--56698-reqs) | What did unused middleware cost? | install layers only when configured (adopted) | 2026-12-24 |
| [8](#8-count-syscalls-before-blaming-the-kernel) | Were syscalls the gap to nginx? | no: user-space CPU per request was | 2026-12-24 |
| [9](#9-thread-per-core-57998--68422-reqs) | Did work stealing cost locality? | one runtime per core, on by default (adopted) | 2026-12-24 |
| [10](#10-xdp-on-azure-with-accelerated-networking) | Does XDP work under Azure's accelerated networking? | yes; driver-level drops kept | 2026-12-24 |
| [11](#11-a-future-is-memory-35) | What did large futures cost? | box rare branches (adopted) | 2026-12-24 |
| [12](#12-one-pipeline-not-a-stack-of-layers-11) | What did the remaining layers cost? | one direct pipeline (adopted) | 2026-12-24 |
| [13](#13-own-the-upstream-connections-89) | What did a general client pool cost? | per-thread upstream lists (adopted) | 2026-12-24 |
| [14](#14-count-allocations-not-allocator-time-47--30) | Which allocations to remove? | count them per request, remove one by one | 2026-12-24 |
| [15](#15-what-was-left-on-2026-12-24) | What was left? | replace hyper (§17) | 2026-12-24 |
| [16](#16-checklist) | – | the checklist (still current) | – |
| **Part 2** | **Replacing hyper with wafi-http (history)** | | |
| [17](#17-replacing-hyper-with-wafi-http) | What stood between WaFi and nginx on HTTP/1.1? | profile the gap to the microsecond | 2026-12-25 |
| [18](#18-eliminate-per-request-work-before-touching-simd-396k--433k-594--146-allocations-a-request) | Where did 18 µs of user CPU a request go? | remove per-request work first (adopted) | 2026-12-25 |
| [19](#19-the-headermap-resize-cascade-146--578-allocations-a-request-0-reallocations) | Why 14.6 allocations a request? | pre-size header maps (adopted, since replaced) | 2026-12-25 |
| [20](#20-disassemble-the-async-future-49-kb-stack-frames-and-a-global-lock-433k--492k) | Why was `memmove` hot? | small hot futures, cold paths boxed (adopted) | 2026-12-25 |
| [21](#21-what-was-left-on-2026-12-25-and-when-to-stop) | Is the last 5% on HTTP/1.1 worth it? | stop tuning HTTP/1.1 there | 2026-12-25 |
| **Part 3** | **Current measurements** | | |
| [22](#22-measured-not-adopted-kernel-tls-and-io_uring-2026-12-27) | Do kernel TLS or io_uring pay? | neither on Azure (not adopted) | 2026-12-27 |
| [23](#23-start-up-reloads-and-idle-connections-2026-12-28) | Why slow start-up, reloads and large idle connections? | kernel entropy, signal first, own TLS buffers (adopted) | 2026-12-28/29 |
| [24](#24-measured-not-adopted-conntrack-notrack-and-steering-connections-by-cpu-2026-12-29) | Do untracked connections or CPU steering pay? | no measurable gain (not adopted) | 2026-12-29 |
| [25](#25-proxied-header-maps-from-parsed-fields-2026-12-29) | What did building header maps cost? | build maps from parsed fields (adopted) | 2026-12-29 |
| [26](#26-where-the-cycles-go-cache-branch-and-atomic-costs-per-request-2026-12-29) | Without hardware counters, where do the cycles go? | front-end bound: work on code layout | 2026-12-29 |
| [27](#27-code-layout-from-profiles-pgo-then-bolt-2026-12-29) | Do PGO and BOLT pay? | PGO for every release; BOLT opt-in | 2026-12-29 |
| [28](#28-string-functions-for-the-static-release-wafi-mem-2026-12-29) | Why was the static (musl) build slower? | own `memcpy` and kin for musl x86-64 (adopted) | 2026-12-29 |
| [29](#29-memory-across-rule-reloads-2027-01-02) | Why does memory grow with rule reloads? | drop a dead rule set's per-thread caches (adopted); huge pages left on | 2027-01-02 |

## Terms and machines

| Term | Meaning |
| --- | --- |
| req/s | proxied requests per second, the load generator's count |
| CPU µs a request | the proxy's busy CPU time divided by the requests it served; "user" counts only user-space time |
| the first bench | three Azure VMs created by `rig.sh` and driven by `run.py` (§0; both since replaced by rig jobs); used for §0–§16 |
| the local pinned rig | one Linux host, with the backend, the proxy and the load generator pinned to separate cores (§17); used for §17–§21 |
| a rig | three Azure Spot VMs (proxy D4s_v5 with 4 vCPUs, client D16s_v5, backend D8s_v5; now the machine scheduler's `rig` class, created for a job: [machines.md](../development/machines.md), [scripts/perf/proxies/README.md](../../scripts/perf/proxies/README.md)); used from §22 on. A/B comparisons run both sides on one rig |
| the build VM | the 48-core Azure Spot VM where the project is built, tested and run under callgrind ([build-and-rigs.md](../development/build-and-rigs.md)) |
| callgrind | valgrind's tool that counts executed instructions exactly, unaffected by machine load |
| `alloc_per_request` | an example program (`crates/wafi-gateway/examples/alloc_per_request.rs`) that runs the gateway in process on one current-thread runtime and counts instructions (under callgrind) and allocations per request. Modes: `plain`, `tls`, `tls-new`, `h2`, `waf-get`, `waf-json`, `waf-sites`, `waf-large`; `UPSTREAM=nginx` makes its upstream answer with nginx's response fields |
| PMU | a CPU's hardware performance-monitoring unit (cycles, cache and branch misses); Azure VMs expose none, see §26 |

---

## Part 1: the first round, on hyper (2026-12-24, history)

*This part took the gateway from 35,000 to 78,000 proxied requests a
second, and new TLS connections from 1,482 to 8,500 a second, on the same
4-vCPU Azure VM (static release, median of three rounds;
[docs/benchmarks/results/README.md](../benchmarks/results/README.md), raw data in
`docs/benchmarks/results/`). It is written as a course: each lesson is a symptom,
how it was found, the cause, the fix and what it bought, then the habit to
keep. The wrong turns are included, because they cost as much time as the
fixes and teach as much. The gateway then used hyper, h2, reqwest, axum
and the `http` crate; the lessons name the code as it was.*

### 0. The bench

> **Question.** How to measure a proxy so that its number means
> something?
>
> **Method.** Three Azure VMs; nginx and Caddy measured on the same
> machines with the same certificate and upstream.
>
> **Decision.** Every result is reported beside a reference proxy on the
> same machines.

| Machine | Role | Size |
| --- | --- | --- |
| bench-gw | the proxy under test (wafi-gateway, nginx 1.24, Caddy 2.11) | D4s_v5, 4 vCPU |
| bench-client | load: wrk (HTTP/1.1), h2load (HTTP/2), trafgen (packets) | D8s_v5, 8 vCPU |
| bench-backend | upstream: nginx serving fixed 1 KB / 16 KB bodies | D4s_v5 |

* **The machines.** All are Spot VMs with Accelerated Networking (the NIC's
  Mellanox virtual function), in one subnet, running Ubuntu 24.04 with
  kernel 7.0.
* **Fairness.**
  * TLS 1.3 with the same P-256 certificate.
  * The same upstream.
  * One proxy on :443 at a time (`bench-proxy <name>`).
  * Each run has a 5 s warm-up, then 30 s measured.
  * The gateway's CPU is logged every second and matched to each run's
    time window.
* **No SSH.** Everything ran through `az vm run-command`
  (`run.py`, since removed). Binaries travel through a storage account with
  Entra-only access and short user-delegation SAS URLs. (The later rigs,
  §22 on, are reached by SSH on private addresses.)

**Habit: measure against a reference on the same machine.** A number alone
("35k req/s") says nothing. Next to nginx (102k) and Caddy (23k) on the same
VM, it says exactly how much is left on the table.

### 1. Read CPU before reading anything else

> **Question.** The first run gave 35k req/s for keep-alive traffic at 99%
> CPU, and 1,482 new TLS connections/s at only 31% CPU (Caddy: 6,323 at
> 98%). Where to look first?
>
> **Decision.** Read the CPU first: busy means profile, idle means find
> the wait.

* **High CPU, low throughput:** the code does too much per request, so
  profile it.
* **Low CPU, low throughput:** something waits (a sleep, a lock, a round
  trip, a queue), so look for the wait, not the hot loop.

Per-thread CPU (`top -H`) showed all four runtime threads at 30%: not one
thread holding everything up. Something made every handshake wait (§2).

### 2. The HelloRetryRequest trap (1,482 → 7,675 TLS connections/s)

> **Question.** Why did new TLS connections wait, at low CPU?
>
> **Method.** Time the phases, remove layers, read the wire (`tcpdump`)
> and the protocol (`openssl s_client -trace`).
>
> **Result** (2026-12-24, the first bench). rustls asked most clients to
> repeat their hello with another key-exchange group. Offering only the
> groups clients send shares for: 1,482 → 7,675 new connections/s.
>
> **Decision.** Adopted: the server offers X25519MLKEM768, X25519 and
> P-256 (`edge::server_provider` in `crates/wafi-core/src/edge/tls.rs`),
> pinned by a unit test.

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

### 3. Never sleep while waiting for bytes

> **Question.** Why did every browser handshake take 5 ms or more longer?
>
> **Result** (2026-12-24). The JA4 fingerprinting code slept 5 ms when a
> ClientHello had not fully arrived.
>
> **Decision.** Adopted: a non-blocking peek that waits on readiness
> (`crates/wafi-core/src/security/ja4.rs`).

The JA4 fingerprint (a hash of the ClientHello's fields that identifies
the client software) peeks at the ClientHello before rustls reads it. When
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

### 4. Small kernel defaults

> **Question.** Were bursts of new connections dropped by the listener?
>
> **Result** (2026-12-24). The listen backlog was 128, the Rust standard
> library's default.
>
> **Decision.** Adopted: the listener asks for 4096
> (`handoff::deepen_backlog` in `crates/wafi-core/src/handoff.rs`).

`ss -ltn` showed the listener's backlog at 128; nginx asks for 511, and Go
servers for `somaxconn`. Bursts of new connections beyond the queue are
dropped and retried a second later. Calling `listen()` again on a
listening socket only changes the backlog, so the gateway does that.

**Habit:** read what the process actually got (`ss -ltn`, `ulimit -n`,
`sysctl`), not what you think you configured.

### 5. Profiling Rust in production

> **Question.** How to profile the release binary, which is stripped?
>
> **Method.** Two extra builds of the same optimisation: one with symbols,
> one with frame pointers for call graphs.
>
> **Decision.** Profiling builds go to a separate target directory, so the
> measured release binary stays the same. Inclusive percentages in async
> code are cross-checked with a measurement.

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

(The current scripts do this for you: `scripts/perf/profile/profile.sh` locally
and `scripts/perf/proxies/profile.sh` on a rig, which records DWARF call
graphs (`--call-graph dwarf`) of a build with line tables; see
[flamegraphs/README.md](flamegraphs/README.md).)

**Pitfall: inclusive time in async code.** A middleware's inclusive
percentage does not include work done after its future returns. The
response body is polled later, from the HTTP server's dispatcher.
Subtracting nested middleware percentages to get "the cost of each layer"
gave wrong answers in one round. Cross-check any conclusion with a
measurement.

### 6. The per-request tax (35,396 → 46,283 req/s)

> **Question.** The profile was flat: the allocator (mimalloc) about 10%,
> the rest spread over dozens of functions. What does that shape mean?
>
> **Result** (2026-12-24). Many small costs per request. Removing them:
> 35,396 → 46,283 req/s.
>
> **Decision.** Adopted; every allocation on the request path is
> questioned.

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

### 7. Pay only for what you use (46,283 → 56,698 req/s)

> **Question.** What did middleware that the configuration did not use
> cost?
>
> **Result** (2026-12-24). Six layers on every request, each boxing a
> future and cloning a service. Installing them only when used: +22%.
>
> **Decision.** Adopted. Today the router's optional stages are chosen in
> `public_service` and `stages` (`crates/wafi-core/src/lib.rs`).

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

### 8. Count syscalls before blaming the kernel

> **Question.** The kernel took about 40% of the CPU. Were syscalls the
> gap to nginx?
>
> **Method.** Count syscalls per request with `perf stat`.
>
> **Result** (2026-12-24). 4.3 syscalls a request against nginx's 6.3. The
> gap was user-space CPU: about 95 µs a request against nginx's 43 µs.
>
> **Decision.** Work on user-space CPU (§9 on).

```bash
perf stat -e raw_syscalls:sys_enter -p <pids> -- sleep 8
```

**Habit:** turn a hunch into a per-request number before acting on it.

### 9. Thread per core (57,998 → 68,422 req/s)

> **Question.** The profile showed hyper's client channel and tokio's
> waker machinery. Did the work-stealing runtime cost locality?
>
> **Method.** The same binary with both runtime models.
>
> **Result** (2026-12-24). One single-threaded runtime per core: HTTP/1.1
> +18%, HTTP/2 +21%.
>
> **Decision.** Adopted: `edge.per_core_runtime`, on by default
> (`edge::accept_loops`; [performance/architecture.md](architecture.md) §1.1).

* **Where the cost came from.** Each proxied request crossed from the
  connection's task to the upstream connection's task, and back. On tokio's
  work-stealing runtime those tasks often ran on different cores. That
  meant two cross-core wake-ups per request (futexes, inter-processor
  interrupts) and caches that were always cold.
* **The nginx model.** nginx never does this: each worker is
  single-threaded and owns its connections.
* **Fix: `edge.per_core_runtime`, on by default.**
  * One single-threaded tokio runtime per core.
  * Each accepts from the same listening socket (today each has its own
    socket of one `SO_REUSEPORT` group).
  * The upstream client is thread-local, so the upstream connections a
    request uses live on its core too.
  * Background tasks (health checks, exporters, HTTP/3, TCP proxies) stay
    on the main runtime.

**Habit:** a runtime's scheduling model is a performance decision. Work
stealing balances uneven work; a proxy's requests are uniform and benefit
more from locality.

### 10. XDP on Azure with Accelerated Networking

> **Question.** Does the gateway's XDP guard (an eBPF program that drops
> banned sources' packets in the network driver,
> `crates/wafi-core/src/xdp.rs`) work on Azure VMs with Accelerated
> Networking?
>
> **Method.** A 2.2 Mpps UDP flood from a banned source, with and without
> the guard; the drop counted by the NIC's own counters.
>
> **Result** (2026-12-24). Dropped in the driver; legitimate p99 2.9 ms
> with the guard, 807 ms without.
>
> **Decision.** Kept.

* **Prove the path.** Under Accelerated Networking, packets arrive through
  the Mellanox virtual function (VF), not the synthetic netvsc device.
  netvsc passes the XDP program to the VF driver, and the VF does not list
  it in `ip link`. The proof is the VF's own counters:
  `ethtool -S eth0 | grep rx_xdp_drop` (2,165,612/s) matched the guard's
  `denied` counter (2,165,578/s).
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

### 11. A future is memory (+3–5%)

> **Question.** `memmove` was the largest single user-space entry in the
> profile. Why?
>
> **Method.** Future sizes from `-Zprint-type-sizes`; before/after on one
> machine with pinned cores (`scripts/perf/local.sh`).
>
> **Result** (2026-12-24). Boxing rare branches: HTTP/1.1 +3.6%, HTTP/2
> +4.8%.
>
> **Decision.** Adopted; hot futures are kept small (see also §20).

An `async fn`'s future holds the state of everything it awaits, so a
function that *can* call a large future carries its size in every
request, even when that branch never runs. Moving such a future (into a
box, a task, a slot of the server's dispatcher) is a `memmove` of all of
it.

* **Measure sizes**: `RUSTFLAGS=-Zprint-type-sizes cargo +nightly build`
  lists every future's size and its largest variants.
* **Box the rare branches**: static files, gRPC, WebSockets, the WAF body
  phase, challenges, forward auth, the cache, upstream credentials. A rare
  branch then pays one allocation; the common path stops paying for its
  size.
* **Skip work the configuration rules out**: a site with no policy rules
  checks bans only, without the policy evaluation future.

**Habit:** in async Rust, size is a cost. Keep the hot path's futures
small and box what is rare.

### 12. One pipeline, not a stack of layers (+11%)

> **Question.** After §7, two middleware layers were left on every
> request (the edge guard and connection tracking). What did they cost?
>
> **Result** (2026-12-24, local bench). Merging them: HTTP/1.1 +7.6%;
> bypassing the router when nothing needs it: +3% more.
>
> **Decision.** Adopted: the edge guard calls the dispatcher directly,
> and `PublicService::Direct` skips the router
> ([performance/architecture.md](architecture.md) §1.2).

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

### 13. Own the upstream connections (+8–9%)

> **Question.** What did a general-purpose HTTP client pool cost per
> request?
>
> **Result** (2026-12-24, local bench). A per-thread list of idle
> upstream connections, as nginx keeps: HTTP/1.1 +8%, HTTP/2 +9%.
>
> **Decision.** Adopted. Today `wafi_http::client::h1` keeps the idle
> list per thread and drives each connection inline on the request's
> task, with no task per connection
> (`crates/wafi-core/src/upstream_pool.rs`).

A general HTTP client pool, per request:

1. takes a lock to check a connection out;
2. races the checkout against a new connect;
3. sends the request through a channel to the connection's task;
4. spawns a task that waits for the connection to be idle again, to
   return it.

nginx keeps a plain list of idle upstream connections per worker.
`upstream_pool.rs` then did the same, using hyper only for HTTP:

* Connections were hyper's low-level client connections
  (`hyper::client::conn::http1`), each driven by a task on the same core
  as the requests that use it (§9).
* Idle connections wait in a per-thread list (most recently used first,
  expired after 90 s), with no lock.
* A connection goes back to the list when its response body is dropped
  after its end; a body dropped early closes it.
* An idle connection the upstream closed is replaced, and a request it
  could not take (nothing written) is sent on a new one.
* Origins are parsed once per upstream; the client's own request target is
  reused when it passes through whole.

**Habit:** a general-purpose component pays for cases you do not have.
Where it sits on every request, own the part that matters and keep the
library for the hard part (then, HTTP parsing).

### 14. Count allocations, not allocator time (47 → 30)

> **Question.** Which allocations to remove?
>
> **Method.** A uprobe on the allocator during a fixed run, divided by
> the requests served, with the stacks resolved.
>
> **Result** (2026-12-24). 47 allocations per proxied request, about 25 of
> them the gateway's own; 30 after the fixes.
>
> **Decision.** Count per request, then remove line by line (the method
> used again in §18–§19).

The allocator's share of a profile says little about which allocations
to remove. Counting them does:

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

### 15. What was left on 2026-12-24

> **Result** (2026-12-24, superseded). The release stood at 83% of nginx
> on keep-alive HTTP/1.1, level with it on 16 KB bodies, and 62% on
> HTTP/2; 49% ahead of nginx on new TLS connections and 3–5× ahead of
> Caddy.
>
> **Decision.** Replace hyper (Part 2).

* **HTTP/2.** hyper's server ran each stream as a task and shared the
  connection through locks; nginx handles streams within one worker.
* **Allocation.** 30 allocations per request, most in hyper, the `http`
  crate's header types and rustls. nginx allocates per request from a pool
  and frees it in one go.
* **Metrics.** Per-site counters were looked up by label for each request
  and incremented on a counter shared by all cores.
* **What nginx does not do.** The gateway checks bans, policy and rate
  limits, tracks every connection against slow-client attacks, counts
  metrics, and can run a WAF on every request. Some of that cost is the
  product.

### 16. Checklist

Still current; [performance/practices.md](practices.md) is its
companion for components.

1. Same machine, same certificate, same upstream; a reference proxy beside
   yours.
2. Read CPU first: busy means profile, idle means find the wait.
3. Time the phases (connect, handshake, first byte) and remove layers one
   at a time.
4. Check what the protocol actually negotiated.
5. Profile with symbols and frame pointers; distrust inclusive percentages
   in async code.
6. Count per request: syscalls, allocations, wake-ups.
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

## Part 2: replacing hyper with wafi-http (2026-12-25, history)

*This part's numbers come from a local loopback rig and are superseded by
[benchmarks/proxy-results.md](../benchmarks/proxy-results.md). The header map
types it names (`http::HeaderMap`, `http::Extensions`) were replaced
afterwards by WaFi's own `wafi-http-types`.*

### 17. Replacing hyper with wafi-http

> **Question.** After §15, what stood between WaFi and nginx on plain
> HTTP/1.1?
>
> **Method.** Replace hyper and axum with WaFi's own HTTP crate, then
> profile the remaining gap on a pinned local rig.
>
> **Result** (2026-12-25, commit `f347b7d`). Ahead of nginx 1.24 on
> HTTP/2 and new TLS handshakes at once, but 39.6k req/s against nginx's
> 52.0k (76%) on plain HTTP/1.1 with 1 KiB responses.
>
> **Decision.** Account for every microsecond of the HTTP/1.1 gap (§18–§20).

After §15, the remaining structural limit was hyper and axum: a separate
Tokio task per HTTP/2 stream, channel and lock hand-offs between the
connection and the handler, and header and body types that left about 59
allocations per proxied request on a pinned loopback benchmark.

hyper (the HTTP/1.1 and HTTP/2 servers and clients), axum's router and the
body types were replaced by WaFi's own `wafi-http` crate
([architecture/http.md](../architecture/http.md)): requests handled inline
on the connection's task, per-thread upstream keep-alive pools, pooled
read and write buffers that are not zeroed, framing and token scanning
with run-time-selected SIMD (with a portable fallback), and an HTTP/2
engine that multiplexes all of a connection's streams in one task.

That put WaFi ahead of nginx 1.24 on HTTP/2 and new TLS handshakes at
once. Yet on plain HTTP/1.1 with 1 KiB responses (`wrk -t4 -c128`, 2
pinned proxy cores, 2 backend cores, 4 load cores) the first `wafi-http`
build (`f347b7d`) made 39.6k req/s against nginx's 52.0k (76% of nginx),
though nginx uses no special SIMD instructions. Following checklist item
13 (§16), the gap was profiled until every microsecond of it was
accounted for.

#### The pinned three-way local rig

All numbers of §17–§21 were measured on one Linux x86-64 host with strict
CPU pinning (`taskset`):

* **Cores 6–7:** `bench_backend` (a fixed 1 KB / 16 KB HTTP/1.1 origin).
* **Cores 2–3:** the proxy under test. The gateway pinned to two cores
  starts two runtimes (`per_core_runtime = true`), against nginx 1.24.0
  with `worker_processes 2; worker_cpu_affinity 00000100 00001000;
  reuseport`.
* **Cores 0, 1, 4, 5:** the load generator (`wrk` / `h2load`).
* **Symbols without bias:** `Cargo.toml` sets `strip = true` in release;
  profiling builds used `CARGO_PROFILE_RELEASE_STRIP=none
  CARGO_PROFILE_RELEASE_DEBUG=true` in a separate target directory, so the
  measured release binary stayed identical.

### 18. Eliminate per-request work before touching SIMD (39.6k → 43.3k, 59.4 → 14.6 allocations a request)

> **Question.** Where did 18.1 µs of user-space CPU a request go?
>
> **Method.** `perf` and `bpftrace` (allocations per request) on
> `f347b7d` at 39.6k req/s.
>
> **Result** (2026-12-25, local pinned rig). HTTP/1.1 1 KiB 39.6k → 43.3k
> req/s (+9.4%), 16 KiB 33.5k → 36.2k (+8.0%, within 3% of nginx); user
> CPU 18.1 → 14.5 µs a request; allocations 59.4 → 14.6 a request (−75%).
>
> **Decision.** Adopted.

**Finding it.** The profile showed 37.8% user-space CPU (18.1 µs a
request), 59.4 mimalloc allocations per request, and much time in the
vDSO's `clock_gettime`, hashing in `http::Extensions` (a type-keyed map
attached to every request), rebuilding `HeaderMap`s, emptiness probes of
`DashMap`s (sharded concurrent maps), and `String` clones of the host,
peer IP, request id and upstream pool key.

**Fixes:**

1. **A short-slice path before SIMD (`wafi-http/src/simd.rs`).** HTTP
   header names are typically 4–16 bytes (`Host`, `Date`, `Connection`).
   Dispatching through an indirect function pointer and setting up AVX2
   lanes cost more than scanning fewer than 16 bytes directly. Keeping the
   short-slice portable path inline and reserving SIMD for 16 bytes and
   more improved both the portable and the AVX2 paths.
2. **Known headers without hashing, and hop-by-hop headers stripped in one
   pass (`wafi-http/src/headers.rs`, `client/h1.rs`).**
   `KnownHeader::to_header_name()` maps common headers straight to static
   header names, with no hashing or byte validation;
   `to_header_map_stripped()` leaves out the hop-by-hop headers of RFC 9110
   §7.6.1 and those `Connection` names while building the map, instead of
   inserting and then removing them (`send_proxied`).
3. **Per-connection header scratch, and a `Copy` pool key
   (`wafi-http/src/client/h1/conn.rs`, `server/h1.rs`).** Each pooled upstream
   connection keeps its parsed-header vector across requests; the pool key
   is a pair of numeric ids instead of a cloned `(String, u16)` on every
   checkout; the slow-client header deadline is armed only when a read
   returns an incomplete head, not on every complete keep-alive request.
4. **A coarse monotonic clock and atomic fast paths
   (`wafi-core/src/security/state.rs`, `security/mod.rs`, `balance.rs`).**
   Reading `CLOCK_MONOTONIC_COARSE` cut the vDSO's `clock_gettime` below
   0.5%; atomic counters answer "no bans, throttles, under-attack flags or
   ASN flags" without touching the maps' shards; `InFlight::maybe` skips
   the in-flight count when the balancer does not use it.
5. **No `Extensions` map on the direct pipeline, and upstream headers
   prepared in place (`wafi-core/src/edge.rs`, `lib.rs`, `edge_guard.rs`,
   `sites.rs`, `site_proxy.rs`).** The peer IP header value is formatted
   once per connection; the site, policy and request context are passed as
   arguments instead of through a per-request `Extensions` map; the request
   id is generated only when logging, auditing or header rules need it;
   the disabled-by-default request-log record is boxed; and
   `prepare_upstream_headers_in_place` edits the request's header map
   instead of allocating a second one (checked by an equivalence test
   against the builder).

### 19. The HeaderMap resize cascade (14.6 → 5.78 allocations a request, 0 reallocations)

> **Question.** Which of the remaining 14.6 allocations a request could
> go?
>
> **Method.** A histogram of the sizes of every allocation and
> reallocation over 2 s (30,750 requests).
>
> **Result** (2026-12-25, local pinned rig). 11 of them were two header
> maps growing step by step. Pre-sizing them: 5.78 allocations a request,
> no reallocation at all.
>
> **Decision.** Adopted then; the header maps have since been rebuilt on
> WaFi's own types (§25).

```text
malloc[4]:   2*N   malloc[8]:   2*N   malloc[16]:  2*N   malloc[32]:  2*N   (HeaderMap indices)
malloc[104]: 1*N   malloc[208]: 1*N   realloc[208]: 1*N  realloc[312]: 2*N  realloc[624]: 2*N  (entries)
```

**Cause.** `to_header_map` and `to_header_map_stripped` called
`HeaderMap::with_capacity(self.headers.len())`, often for 1–2 headers.
When `prepare_upstream_headers_in_place` added four `X-Forwarded-*`
headers and `security_headers` added response headers, `http::HeaderMap`
grew its index table (4 → 8 → 16 → 32) and reallocated and rehashed its
entry array (104 → 208 → 312 → 624 bytes) twice per request.

Meanwhile `perf` showed another 0.62% of the CPU in `parse_hdr`,
`StandardHeader::from_bytes` and `hash_elem_using::<HdrName>`, caused by
`req.headers_mut().remove(PRINCIPAL_HEADER)` passing a `&str` instead of a
constant `HeaderName`.

**Fix.**

* Request header maps pre-sized to `len + 6` (at least 12) and response
  header maps to `len + 4` (at least 12) in `wafi-http/src/headers.rs`.
* `&str` removals replaced by constant `HeaderName`s in
  `wafi-core/src/edge_guard.rs`.

**Result.** No `mi_realloc` call at all; 5.78 allocations a request
(−90.3% from `f347b7d`); `try_grow` and `parse_hdr` gone from the profile.

### 20. Disassemble the async future: 49 KB stack frames and a global lock (43.3k → 49.2k)

> **Question.** Why were `memmove` and the async closures about 10% of
> the CPU after §18–§19?
>
> **Method.** `perf annotate` and `objdump -d` on the hot `poll`
> functions: stack-frame sizes, stack probes, code size.
>
> **Result** (2026-12-25, local pinned rig). About 49 KB of stack frames
> per keep-alive request and a global lock taken twice a request. After
> the fixes: HTTP/1.1 1 KiB 43.3k → 49.2k req/s, 16 KiB 40.5k req/s.
>
> **Decision.** Adopted: a synchronous fast path for the edge guard and
> the proxy, cold paths boxed (they are the `try_guard_fast` and
> `handle_fast` of [performance/architecture.md](architecture.md) §1.2).

**Finding it.** Even after cutting allocations by 75%, `perf report`
showed `__memmove_avx_unaligned_erms` at 3.16% and the top five async
closure symbols at 6.43%. Disassembling the hot closures exposed a classic
trap of Rust's `async fn`:

| Function (its `poll` state machine) | Stack frame | Stack probes (4 KiB pages) | Code size | Why |
|---|---:|---:|---:|---|
| `server::h1::serve` | 19,704 B | 5 | ~32 KB | the handler's future embedded twice across the arms of one `match` |
| `sites::dispatch_direct` | 9,464 B | 2 | ~18 KB | embedded `site_proxy` and the unboxed cold cache, filter and handler paths |
| `site_proxy::handle_inner` | 9,240 B | 2 | 62 KB | unboxed static files, gRPC, WebSocket, retries, body buffering, WAF, tracing |
| `edge_guard::guarded_inner` | 8,264 B | 2 | 44 KB | unboxed rules, authentication, API description, challenge, WAF, though it never yields on the hot path |
| `client::h1::send_inner` | (inlined) | – | – | unboxed `UpstreamConn::connect` (DNS, TCP and the rustls handshake), two `send_on_conn` and a streaming write |

Every keep-alive request pushed about 49 KB of stack frames (more than
the 32 KB L1 data cache) with 11 stack-probe loops, copying futures of
several KB with `memmove` on every poll.

Besides, `server::h1::read_request_head` created and dropped a new
`drain.changed()` future inside `tokio::select!` on every keep-alive
request: registering and unlinking a waiter on the mutex of a `watch`
channel shared by every connection, 43,000 times a second across cores.

**Fixes:**

1. **Wait for the drain signal once per connection**
   (`drain_watch.wait_for(...)`, pinned outside the keep-alive loop in
   `wafi-http/src/server/h1.rs`): no per-request mutex or waker churn, and
   a graceful drain still reaches the connection at once.
2. **A synchronous `try_guard_fast` in `wafi-core/src/edge_guard.rs`.**
   It runs every read-only security check that applies synchronously (no
   async state machine, no host, site or request-id strings) and falls back,
   with no side effects, to a `#[cold] #[inline(never)]`, boxed
   `guarded_direct_slow` whenever any rule, ban, throttle, authentication,
   CORS preflight, API description or WAF path applies.
3. **Lean `site_proxy::handle_fast` and `sites::dispatch_fast`.** They
   copy the request host into a 256-byte stack buffer (dropped before the
   one `.await`), edit headers in place, and forward with only the app,
   site, upstream, in-flight guard, first-byte timeout and request held
   across the `.await`. Cold features (forward authentication, custom site
   handlers, the cache, WASM filters, retries, bodies, static files, gRPC,
   WebSockets, origin authentication, upstream TLS and credentials,
   tracing, cookie-based balancing) go to `#[cold] #[inline(never)]`
   helpers, boxed.
4. **Cold transport paths boxed in `wafi-http`.**
   `drive_streaming_handler` (`server/h1.rs`), `dial_and_send` and
   `write_streaming_body` (`client/h1.rs`) are `#[cold] #[inline(never)]`
   and called through `Box::pin(...)`, which keeps DNS, TCP and TLS connect
   and the streaming-body loops off the keep-alive hot path.

#### Scoreboard of 2026-12-25 (superseded)

Pinned local rig: 2 proxy cores, 4 load cores, 2 backend cores. "Before"
is the first `wafi-http` build (`f347b7d`); "after" includes §18–§20.

| Workload | WaFi before | WaFi after | Gain | nginx 1.24.0 | WaFi / nginx |
|---|---:|---:|---:|---:|---:|
| plain HTTP/1.1 `/1k` (`wrk -t4 -c128`) | 39,602 req/s | 49,237 req/s (peak 49,686) | +24.3% | 51,952 req/s | 0.95 |
| plain HTTP/1.1 `/16k` (`wrk -t4 -c128`) | 33,426 req/s | 40,547 req/s (peak 41,127) | +21.3% | 37,609 req/s | 1.08 |
| HTTPS HTTP/1.1 `/1k` (TLS 1.3, `wrk -t4 -c64`) | 32,851 req/s | 41,153 req/s (p99 3.78 ms) | +25.3% | 36,381 req/s | 1.13 |
| HTTPS HTTP/1.1 `/16k` (TLS 1.3, `wrk -t4 -c64`) | 25,929 req/s | 30,339 req/s (p99 4.77 ms) | +17.0% | 20,022 req/s | 1.52 |
| HTTPS HTTP/2 `/1k`, 10 streams (`h2load -c32 -m10`) | 49,653 req/s | 63,089 req/s (peak 64,032) | +27.1% | 42,123 req/s | 1.50 |
| HTTPS HTTP/2 `/1k`, 50 streams (`h2load -c32 -m50`) | 47,265 req/s | 61,586 req/s (peak 62,205) | +30.3% | 27,889 req/s | 2.21 |
| HTTPS HTTP/2 `/16k`, 50 streams (`h2load -c32 -m50`) | 25,366 req/s | 29,157 req/s | +14.9% | 14,692 req/s | 1.98 |
| new TLS 1.3 connections/s (P-256, `Connection: close`) | 4,702 | 4,941 (peak 4,984) | +5.1% | 3,008 | 1.64 |
| WAF (CRS), blocked SQL injection (403, `wrk -c64`) | 8,224 req/s | 8,508 req/s | +3.5% | – | – |
| WAF (CRS), clean request (`/1k` 200, `wrk -c64`) | 10,798 req/s | 11,266 req/s | +4.3% | – | – |
| user-space CPU, plain HTTP/1.1 `/1k` (`perf`) | 18.1 µs/req | 11.0 µs/req (72.6% of CPU in the kernel) | −39.3% | – | – |
| heap allocations, plain HTTP/1.1 `/1k` (`bpftrace`) | 59.4 a request | 5.78 a request (0 reallocations) | −90.3% | – | – |

WaFi then beat nginx 1.24.0 on 7 of 8 proxying workloads (+8% on plain
HTTP/1.1 `/16k`, +13% to +52% on HTTPS HTTP/1.1, +50% to +121% on HTTPS
HTTP/2, +64% on new TLS 1.3 handshakes a second) and stood at 95% of nginx
on plain HTTP/1.1 `/1k`, with every security check in place and a portable
fallback for every SIMD path.

### 21. What was left on 2026-12-25, and when to stop

> **Question.** Is the last 5% against nginx on plain HTTP/1.1 worth
> chasing?
>
> **Result** (2026-12-25, local pinned rig). At 49.2k req/s, 72.6% of
> the CPU was the Linux kernel (the TCP stack and nftables' connection
> tracking), leaving 11.0 µs a request in user space and 5.78 heap
> allocations a request.
>
> **Decision.** Stop tuning the HTTP/1.1 hot path there and invest in
> resilience (slow-upstream isolation, L4 TCP, database and SSH proxying,
> operational hardening). Later events: the `http` crate's types were
> replaced by `wafi-http-types` anyway, and the header maps rebuilt on
> them (§25); WaFi now leads nginx on HTTP/1.1 1 KiB on one core
> ([benchmarks/proxy-results.md](../benchmarks/proxy-results.md)).

The 5.78 allocations were the 1 KB response body's `Bytes`, the `Date`
header, the `Host` header, the `Uri`, and two `HeaderMap` backing tables.
Closing the last ~5% against nginx's per-request memory pool would have
meant bypassing the `http::HeaderMap` and `http::Uri` types with a custom
raw-slice proxy path: a steep complexity cost for a 5% loopback
difference, when real HTTPS and HTTP/2 workloads were already 1.13× to
2.21× faster than nginx.

---

## Part 3: current measurements (2026-12-27 to 2026-12-29)

*These sections were measured on the rigs of `scripts/perf/proxies`
(D4s_v5 proxy, Xeon Platinum 8370C, Ice Lake), on the build VM under
callgrind, and natively on quiet VMs of other CPU families.*

### 22. Measured, not adopted: kernel TLS and io_uring (2026-12-27)

> **Question.** Would kernel TLS (kTLS, the kernel encrypting TLS
> records after the handshake) or io_uring (completion-based I/O) lower
> the CPU a request?
>
> **Method.** kTLS: the same binary with `edge.ktls` on and off, CPU time
> per request on a rig (D4s_v5 proxy against a D16s_v5 client). io_uring:
> a minimal HTTP/1.1 server on epoll and on io_uring (`tools/uring-bench`,
> removed after the measurement; it is in commit `1b26186`).
>
> **Result** (2026-12-27). kTLS costs 6–22% more CPU a request on Azure;
> io_uring gains about 9% at saturation in a server whose own code is 10%
> of its CPU, and nothing at a fixed load.
>
> **Decision.** Neither adopted. kTLS stays available, off by default;
> io_uring is to be revisited if softirq and syscalls, not user space,
> become what limits the gateway.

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

**io_uring**, measured outside the gateway. `tools/uring-bench` (removed
once measured; `git show 1b26186:tools/uring-bench/src/main.rs`) is the same minimal HTTP/1.1 server (keep-alive GETs, 1 KiB answers, one
`SO_REUSEPORT` listener and one thread per core) on tokio's epoll, or on
io_uring (multishot accept; recv and send batched into one
`io_uring_enter` a round). Plain HTTP, so TLS does not hide the I/O model:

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
servers, the TLS stream and the upstream pool. Moving to completion-based
I/O, with owned buffers, means rewriting all of them. Not worth it now;
revisit if softirq and syscalls, not user space, become what limits the
gateway.

### 23. Start-up, reloads and idle connections (2026-12-28)

> **Question.** Why did start-up take 60 ms, a reload command 1 s, and an
> idle TLS connection more memory than nginx's?
>
> **Method.** The evaluation's operations scenarios on a rig
> (`scripts/eval/ops/ops.sh`, `conns.sh`, `backend.sh`), before (commit
> `5047ae5`) and after; a profile of start-up; a heap profile (DHAT) of
> 1,000 idle connections.
>
> **Result** (2026-12-28 and 2026-12-29). Start-up 60–63 → 19–25 ms;
> reload command 1.01 → 0.80–0.84 s; failures while an upstream restarts
> 100% → 2.6%; an idle TLS connection 16.8 → 8.6 KiB (HTTP/1.1), against
> nginx's 16.1 KiB.
>
> **Decision.** All adopted: aws-lc seeded from the kernel, the reload
> command signals first, restarting upstreams waited for, and TLS served
> through rustls's unbuffered API with buffers released when idle
> (issue #120).

Measured on one rig (`scripts/perf/proxies`, D4s_v5 proxy), before
(`5047ae5`) and after. The scenario ids are those of
[evaluation.md](../benchmarks/evaluation.md): O3 start-up, O1 reload under load, P5 many
connections, R5 backend trouble.

| | before | after | nginx, same rig |
| --- | ---: | ---: | ---: |
| start-up to the first answer (O3) | 60–63 ms | 19–25 ms | 169 ms (one run; 37 ms in the clean run) |
| reload command, over ssh (O1) | 1.01–1.02 s | 0.80–0.84 s | 0.83 s |
| requests failed across reloads (O1) | 0 | 0 | 334 (one run) |
| memory of an idle TLS connection, 10k / 50k connections (P5) | 17.2 / 16.9 KiB | 16.8 / 16.3 KiB | 16 / 15 KiB |
| flapping upstream: requests failed during the trouble (R5) | 100% | 2.6% | (99% in the clean run) |
| black-holed upstream: requests failed during the trouble (R5) | 3.4% | 0.0% | (0.0%) |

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
`upstream_pool.connect_patience_ms` (5 s by default; [gateway.md](../gateway.md)),
unless the request can fail over to another upstream, which it does at
once. The requests sent while the upstream was down waited instead of
failing: the flapping case went from 100% failed to 2.6% (HAProxy, which
queues and retries, 1.9%), with the waits HAProxy shows too (10.6 s for
the longest, the requests queued behind the 64 probe connections).
Instructions per request (`alloc_per_request`, callgrind): plain 48,762 →
48,768, waf-get 537,120 → 539,307 (+0.4%).

**Idle connections, first round.** Each connection's task kept room for
the sniffing path of connections without ALPN (the stream and its buffer)
whatever the protocol; that path is boxed now, which saved about 1.4 KB a
connection. What was left was mostly rustls: `ServerConnection` is 1,168
bytes, and its receive buffer (`DeframerVecBuffer`, 4 KiB once a record
has arrived) is never released, even when the connection is idle and the
buffer empty. nginx frees OpenSSL's buffers on idle connections
(`SSL_MODE_RELEASE_BUFFERS`). Closing the gap needed rustls to release an
empty buffer (an upstream change), its unbuffered API
(`UnbufferedServerConnection`, our own buffers, released when idle), or
our own record layer after the handshake, as the kTLS hand-over does with
the extracted secrets. The second round took the unbuffered API.

#### Idle connections, second round (2026-12-29)

A heap profile of 1,000 idle HTTP/1.1 TLS connections (DHAT, the system
allocator) put each at about 14.5 KB: the boxed HTTP/1.1 future 4,912 B,
rustls's receive buffer 4,096 B, the connection's tokio task 2,176 B,
rustls's handshake joiner 640 B, two aws-lc AEAD contexts of 592 B, the
parsed-header scratch 512 B and some smaller pieces. `-Zprint-type-sizes`
showed where the futures' bytes went: twice the stream (1,392 B, rustls's
connection inside), for no reason but layout.

| | before | after | nginx, same rig |
| --- | ---: | ---: | ---: |
| memory of an idle TLS connection, HTTP/1.1, 10k / 50k connections | 16.8 / 16.3 KiB | 8.6 / 8.1 KiB | 16.1 / 15.0 KiB |
| the same over HTTP/2, 10k / 50k | 21.6 / 19.4 KiB | 10.9 / 9.4 KiB | – |

(One rig, D4s_v5 proxy, `scripts/eval/perf/conns.sh`; handshake p99 and
first-response p99 unchanged or lower, nothing failed.)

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
3. **rustls's receive buffer.** `crates/wafi-core/src/tls_stream.rs`
   serves TLS through rustls's unbuffered API
   (`UnbufferedServerConnection`) with the gateway's own buffers: received
   bytes go into a buffer from the thread's pool that goes back as soon as
   every record in it is processed and the socket has nothing more, the
   records to send into one that goes back once sent. rustls still does
   all of the protocol and the cryptography, and its limits hold (64 KiB
   for a handshake message, one record otherwise). The ClientHello is read
   first by rustls's `Acceptor` to pick the configuration (client
   certificates, ACME on demand, the suite order), as `LazyConfigAcceptor`
   did; the connection then processes the same bytes from the start, so
   the two read one ClientHello the same way. The kTLS path keeps the
   buffered stream (its connections end up in the kernel). The TCP proxy's
   TLS termination (`tcp.rs`) uses the same stream.

What it costs: a second parse of the ClientHello per handshake (rustls's
`Acceptor` and the connection), and one more copy of each record sent
(rustls 0.23's unbuffered `encrypt` builds the record in a vector of its
own and copies it into ours). Small slices of a vectored write (a
response's head and a small body) are gathered into one record, as
rustls's own vectored write does; large ones are encrypted where they are,
and every record of a write leaves in one send. Instructions per request
(`alloc_per_request`, callgrind, median of three): plain 48,825 → 48,722,
`tls` (plain over TLS 1.3 through the edge listener, the client's rustls
included) 58,429 → 58,434; allocations per request unchanged (18 and 16).
Throughput (`scripts/perf/proxies/run.sh <out> plain` on one rig, two
alternating pairs, mean): HTTP/1.1 1 KiB 104.5k → 105.4k/s, 16 KiB 64.1k →
64.4k/s, new TLS connections 11,576 → 11,683/s, HTTP/2 118.3k → 121.3k/s,
the CPU a request the same or lower. (A first pair on a freshly started
rig read up to 15% lower for whichever binary ran first: alternate, and
repeat.)

What is left: an idle HTTP/1.1 connection is now about 3.3 KB of futures
(the HTTP/1.1 server's largest state is writing a response; the idle one is
smaller), rustls's connection state (`UnbufferedServerConnection`, 1,088 B
inside the stream, its handshake joiner 640 B, the two AEAD contexts
1,184 B, the traffic state 224 B) and the parsed-header scratch. rustls's
own allocations need rustls changes.

### 24. Measured, not adopted: conntrack NOTRACK and steering connections by CPU (2026-12-29)

> **Question.** Plain proxying is 55–64% kernel time on a rig. Would
> untracked connections (no netfilter connection tracking) or steering
> each connection to the CPU whose network queue received it lower it?
>
> **Method.** One binary, variants alternated on one rig
> (`scripts/perf/proxies/run.sh <out> plain wafi`, `SECS=20`), four
> rounds each (pinning alone: two); kernel profiles of each.
>
> **Result** (2026-12-29). Every difference inside the spread of the base
> runs; the kernel's share unchanged.
>
> **Decision.** Neither adopted. Removing connection tracking would need
> a stateless host firewall: a security trade, not tuning.

The leads came from the flame graphs of 2026-12-29
([flamegraphs/README.md](flamegraphs/README.md)). Requests a second,
median of the rounds (range), and CPU a request, mean:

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
168.63.129.16) uses it. The gateway VM's own nftables (from the gateway VM template, now spotkeeper's `infra/gateway`)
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
  `sock_def_readable` is epoll's wake-up on data arrival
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

### 25. Proxied header maps from parsed fields (2026-12-29)

> **Question.** Turning a parsed header block into a header map, twice a
> proxied request, took about 7.8k of a plain request's 56.7k
> instructions. Where did they go?
>
> **Method.** Callgrind per function (`alloc_per_request`,
> `UPSTREAM=nginx`), and `tools/compare` cases against the `http` crate.
>
> **Result** (2026-12-29, build VM, against commit `4bac125`). A plain
> proxied request 56,705 → 54,446 instructions (−4.0%); a response's map
> 4,038 → 2,816 instructions.
>
> **Decision.** Adopted (`HeaderMapBuilder`, `HeaderValueBlock`).
> Holding short values in place was measured and not adopted; an overlay
> instead of a map was not built.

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
  [component-results.md](component-results.md) (`HeaderName::from_bytes`
  14 names: 3,012 → 2,489; never-repeated custom names 5,194 → 4,962;
  `http` 3,019 and 5,265). Lookups by text use it too (8 lookups 1,263 →
  1,032).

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

**Measured, not adopted: short values in place** (2026-12-29). A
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

**Not done: an overlay instead of a map.** The idea: keep the upstream's
header block and apply the gateway's edits (HSTS, nosniff, site header
rules, compression) as an overlay, materialising a map only when
something reads it. Every response is edited (security headers are
inserted on every one) and read by the WAF's response phases where
enabled, and the response type's `headers` is a `HeaderMap` through
`wafi-core` and the three server writers, so the overlay would be a second
header representation behind the whole `HeaderMap` API (or a lazy mode
inside it, materialising on every method) plus raw-block writers in
`server/h1.rs`, `h2.rs` and `h3.rs`. The ceiling is the 2.8k left above,
about 5% of a plain request.

### 26. Where the cycles go: cache, branch and atomic costs per request (2026-12-29)

> **Question.** Where do a request's cycles go: instruction count,
> instruction-cache misses, data-cache misses, mispredicted branches or
> atomic instructions?
>
> **Method.** Azure VMs have no PMU, so: callgrind with cache and branch
> simulation (instructions and simulated misses), native user CPU time
> per request on a quiet rig at a measured clock (cycles), and callgrind's
> count of `lock`-prefixed instructions (atomics).
>
> **Result** (2026-12-29, branch `dev` at `f5aa57a`). The
> HTTP paths are front-end bound: 46–49 instruction-cache misses per 1,000
> instructions, about half of a plain request's cycles. The WAF is bound
> next by its walk over the rules' data. Atomics are 5–8% of a plain
> request's cycles.
>
> **Decision.** Work on code layout (PGO and BOLT: §27) and on the rule
> loop's data layout (done: dense per-phase rule heads). Removing tokio's
> process driver removed 8–12 atomics a request.

Azure VMs expose no hardware performance counters (no `cpu` PMU under
`/sys/bus/event_source/devices`), so `perf stat` cannot give instructions
per cycle, cache misses or branch misses on the rigs or the build VM. What
was measured instead, gateway thread only (`alloc_per_request`,
`UPSTREAM=nginx`, one keep-alive connection):
- **Instructions and simulated misses:** callgrind with cache and branch
  simulation (`scripts/perf/profile/cg-sim.sh`, `cg_costs.py`): Ice Lake's L1I
  32K, L1D 48K and L2 1.25M as the last level, 300 and 900 requests, the
  difference per request. The branch simulator is a simple one (2-bit
  counters, a small target buffer): its misprediction rates are far above
  a real Ice Lake's and are read only as a ranking of functions.
- **Cycles:** the same binary natively on a rig's proxy VM (D4s_v5), the
  gateway thread alone on a physical core (`scripts/perf/profile/native-cpu.sh`),
  its user CPU time per request (`CPU_STATS=1`, three rounds of 40,000),
  at the core's clock under load, 3.47 GHz (`scripts/perf/profile/freq.c`).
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
  …>`), less inlining of cold paths into hot functions. PGO has since
  been done and is the release default (§27: 8–27% less CPU a request on
  Intel, AMD and Arm; 17–22% fewer instruction-cache misses).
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
  most. A denser layout of what the rule loop reads (hot fields of each
  rule together, in rule order) is the data-layout step; a SIMD literal
  prefilter (Teddy) would save instructions in `mark` (8–15k a request,
  2–4%), not cache misses. The layout step has since been done
  (`PhaseHeads`: [component-results.md](component-results.md), the WAF
  engine's seventh round).
- **Atomics are 110–240 a request**, about 20 cycles each uncontended:
  5–8% of a plain or HTTP/2 request's cycles, 1% of a WAF request's. The
  largest groups: `bytes::Bytes` reference counts (`shared_drop`,
  `shared_clone`, `promotable_even_clone`, `shallow_clone_vec`: 50–80 a
  request), tokio's wakers and timers, the HTTP/2 driver's registration,
  and tokio's child-process reaping (`GlobalOrphanQueue::reap_orphans`,
  8–12 a request, on every park of every runtime, because `wafi-core`
  enabled tokio's `process` feature for one rarely used ACME DNS hook).
  The last is gone (commit `e4a4e25`): the hook runs `std::process` on a
  blocking thread (`acme.rs`).
- **Branches:** `run_rules_from` has the most mispredictions by far (about
  1,000 a request in the simulator), then `evaluate_rule`, `summary` and
  `memcpy`. On real hardware the rates are lower; the ranking is what to
  use.
- **Copies:** `memcpy` is 3.2k instructions a plain request and 13.5k a
  WAF JSON one, with the second-most L1D and L2 misses on the JSON path
  (see §28 for the static build's `memcpy`).

### 27. Code layout from profiles: PGO, then BOLT (2026-12-29)

> **Question.** §26 found the gateway front-end bound. Do profile-guided
> optimisation (PGO) and BOLT pay, on every CPU family?
>
> **Method.** PGO and PGO+BOLT builds trained on the real binary; native
> user CPU per request on Intel, AMD and Arm (`scripts/perf/profile/gw-cpu.sh`);
> throughput on a rig; callgrind's simulated caches for the mechanism;
> every CRS corpus request's status compared between builds.
>
> **Result** (2026-12-29, `dev` at `5062285`). PGO: 8–27% less
> user CPU a request on Intel, AMD and Arm, 7–27% more throughput,
> identical verdicts. BOLT on top: another 6–14% on the WAF paths on
> x86-64, nothing measurable on x86-64 HTTP paths.
>
> **Decision.** Adopted 2026-12-29: release packages are built with PGO
> by default ([decisions.md](../development/decisions.md)). BOLT stays opt-in (`BOLT=1`)
> until the release build has an `llvm-bolt`.

Profile-guided optimisation (PGO) lets the compiler inline, lay out blocks
and split hot from cold code by measured counts; BOLT then rearranges the
linked binary's functions and blocks by a profile of its own. Both change
only layout and optimisation decisions, never the instruction set: no
`target-cpu`, no target features, the binary runs on every CPU the plain
build runs on.

**The build** (`scripts/release/pgo.sh <out> [work dir]`,
[build-and-rigs.md](../development/build-and-rigs.md)): an instrumented build
(`-Cprofile-generate`), the training run (`scripts/release/pgo-train.sh`),
`llvm-profdata merge` (rustup's `llvm-tools`, rustc's own LLVM), the build
with `-Cprofile-use`; with `BOLT=1` BOLT on top. Builds pass `--target`, so
build scripts and proc macros are not instrumented (they would write
profiles during the build).

```mermaid
flowchart LR
    A["instrumented build<br/>-Cprofile-generate"] --> B["training run<br/>pgo-train.sh"]
    B --> C["llvm-profdata merge"]
    C --> D["optimised build<br/>-Cprofile-use"]
    D -- "BOLT=1" --> E["relink with --emit-relocs,<br/>instrument with llvm-bolt"]
    E --> F["same training run"]
    F --> G["merge-fdata, llvm-bolt:<br/>reorder blocks and functions, strip"]
    D -- "default" --> R["release binary"]
    G --> R
```

**The training** is the real binary, not a benchmark: the shipped WAF
configuration (CRS PL1, blocking) and `scripts/perf/profile/security.toml`,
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

**Native CPU per request** (`scripts/perf/profile/gw-cpu.sh`): the real binary
pinned to one CPU (one per-core runtime: `available_parallelism` follows
the affinity mask), wrk or h2load and an nginx upstream on two other CPUs;
the gateway's user CPU time per request (`/proc/<pid>/stat`), median of
three alternating rounds of 10 s, µs (range). System time (loopback, 10–60
µs) barely moves and is left out. glibc builds:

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

**Under load on a rig** (8370C, 4 vCPUs, `scripts/perf/proxies/run.sh`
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

**The mechanism** (`scripts/perf/profile/gw-cg.sh`: callgrind with §26's Ice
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
17–22% less; BOLT keeps the instructions and removes another 8–13% of the
misses (hot blocks packed together, cold blocks out of line). The plain
path stays front-end bound (42 misses per 1,000): its code still spans far
more than 32 KB.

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

**The static (musl) release** (`scripts/release/package-gateway.sh`, PGO by
default since 2026-12-29; `PGO_TARGET=x86_64-unknown-linux-musl` on the
build VM), Intel, user µs per request, base → PGO, *before wafi-mem
(§28), superseded*: plain 7.31 → 6.38 (−13%), tls 9.04 → 7.42 (−18%), h2
9.39 → 8.63 (−8%), WAF GET 70.9 → 58.4 (−18%), form 76.0 → 56.4 (−26%),
JSON 168.5 → 123.8 (−27%). The musl binaries then spent 13–27% more user
CPU than the glibc ones at every point (plain build: plain 7.31 against
5.62, WAF JSON 168.5 against 132.9), most on the copy-heavy WAF JSON path.
The cause was musl's `memcpy`, `memset`, `memcmp` and `bcmp`; the release
now links wafi-mem's instead, which closes the gap (§28).

**Cost:** on the build VM the instrumented build took 3–7 minutes (by
load), the training 1.5–2.5 minutes, the optimised build 3 minutes; BOLT
adds a release build with relocations (3 minutes) and a second training
run; 11 minutes in all for musl PGO, against one release build.

**Not done:** PGO for `wafi-edge` (the gateway without the LLM API, a
binary with other features: it needs its own training, which
`pgo-train.sh` can do once it takes the binary's configuration; the
release builds it without PGO); BOLT for the release (an `llvm-bolt`
outside the Alpine container).

### 28. String functions for the static release: wafi-mem (2026-12-29)

> **Question.** Why did the static (musl) release spend 9–43% more user
> CPU a request than the glibc build of the same commit on Intel?
>
> **Method.** Callgrind per function, musl against glibc; then native CPU
> per request (`scripts/perf/profile/gw-cpu.sh`) of glibc, musl, and musl with
> WaFi's own string functions, on Intel, AMD and Arm.
>
> **Result** (2026-12-29). All of the gap was in musl's `memcpy`,
> `memset`, `memcmp` and `bcmp`. With `wafi-mem`'s, the static binary is
> at glibc's level on Intel: 8–31% less user CPU a request than with
> musl's (2–24% in the PGO release build); 3–9% less on AMD Zen 4; no
> confirmed gain on Arm.
>
> **Decision.** Adopted for musl x86-64 (issue #168): `crates/wafi-mem`,
> linked by `wafi-gateway` and `wafi-edge`, checked in every release by
> `mem-check`. Not adopted on Arm.

The static (musl) release spent 9–43% more user CPU a request than the
glibc build of the same commit on Intel (§27). Callgrind per function
put all of it in five functions: `memcpy` (332 calls a WAF GET, 11.8k
instructions against glibc's 8.4k), `memcmp`/`bcmp` (109 calls, 9.3k
against 1.9k) and `memset` (108 calls, 3.4k against 1.8k). musl's x86-64
`memcpy` and `memset` are `rep movsq`/`rep stosq` with byte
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
the binaries check it themselves: `wafi-gateway mem-check` (not listed in
the help) compares the addresses `memcpy`, `memmove`, `memset`, `memcmp`
and `bcmp` resolve to, declared in the binary's own code
(`wafi_mem::c_symbols_are_ours!`), with the crate's functions, and prints
`mem: wafi-mem` (or `mem: libc`, exit 1). `scripts/release/package-gateway.sh`
runs it on the stripped release binaries, gateway and edge, after the PGO
build. An unstripped build shows `T memcpy`, `memmove`, `memset`,
`memcmp`, `bcmp` from the crate, with no call and no `rep movsq`/`stosq`
inside them. The PGO build (`scripts/release/pgo.sh`) builds the same binary
and so uses them too.

**Correctness** (every copy in the process goes through these):
- `crates/wafi-mem/tests/reference.rs`, against byte loops: every size
  0–1,024 and sampled sizes to 64 KiB around each power of two and the
  `rep` threshold, every source and destination alignment mod 64, moves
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

**Native CPU** (`scripts/perf/profile/gw-cpu.sh`, the real binary pinned to one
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

**The release build** (PGO, `scripts/release/pgo.sh` with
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

### 29. Memory across rule reloads (2027-01-02)

> **Question.** With the CRS reloaded again and again the gateway's resident
> memory climbed from about 300 MiB to 550-600 MiB and levelled off. Is it a
> leak, and what holds it?
>
> **Method.** 120 rule reloads (`SIGHUP`), 3 s apart, with the release
> soak's configuration and traffic (TLS, CRS and semantic rules blocking,
> 2,000 requests/s), gateway on 8 CPUs of a D48ds_v5. Sampled after each
> reload: resident memory (`/proc/<pid>/smaps_rollup`), bytes allocated and
> not freed (a counting allocator in an experiment build) and rule sets
> alive. Then one thing changed at a time.
>
> **Result.** Not a leak; three things, each levelling off:
>
> 1. Each thread kept the dropped rule set's lazy-DFA search caches and
>    cross-request verdicts: allocated bytes 80 → 160 MiB, where traffic
>    alone reaches 105.
> 2. mimalloc asks for transparent huge pages, and the kernel keeps making
>    its partly freed regions huge again: about 130 MiB at start, 160 at the
>    plateau.
> 3. Threads keep free memory of their own: what one frees, another does not
>    reuse. This is the allocator's design (glibc with one arena per thread
>    held as much; with a single arena, 180 MiB less).
>
> **Decision.** (1) fixed: dropping a rule set makes every thread drop those
> caches. (2) left as it is: turning huge pages off costs CPU on WAF
> requests; `MIMALLOC_ALLOW_THP=0` in the service's environment does it for
> a deployment that prefers the memory. (3) left as it is.

Mean over the last 20 of 120 reloads, MiB (the first run began at 295
resident and 80 allocated):

| run | resident | allocated |
| --- | ---: | ---: |
| reloads with traffic | 578 | 159 |
| the same, with the fix | 500 | 110 |
| traffic, no reloads | 364 | 105 |
| reloads, no traffic | 251 | 63 |
| reloads 15 s apart (60 of them) | 544 | 153 |
| 1 CPU / 20 CPUs | 285 / 901 | 76 / 301 |
| huge pages off | 419 | 163 |
| huge pages off, with the fix | 331 | 110 |
| huge pages off, traffic, no reloads | 193 | 104 |
| `MIMALLOC_PURGE_DELAY=0` | 547 | 159 |
| no release after a rule set is dropped (§23's `mi_collect`) | 578 | 161 |
| glibc's allocator and `malloc_trim` | 414 | 160 |
| glibc, `MALLOC_ARENA_MAX=1` | 238 | 163 |
| rules built on one thread, with the fix, huge pages off | 314 | 111 |

Huge pages and CPU (`wrk`, 64 connections, medians of five alternating
runs, gateway on 4 CPUs): with them off a request cost 2.6% more CPU for a
WAF GET, 3.4% more for a WAF form POST, and 1% less for a static file with
the WAF off.
