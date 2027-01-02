# Performance architecture: how the gateway is built for speed

This document explains how WaFi's gateway is built to be fast, and why. It
is for a developer who is new to the project and wants to change code on
the request path, or add a module that spends CPU per request. It covers:

- the threads a gateway process runs and where each kind of work goes
  (§1.1);
- the path a request takes through the code, and which parts of it are
  kept lean (§1.2);
- the WAF's pipeline and its presets (§1.3), the caches and arenas (§1.4),
  run-time selection of CPU instructions (§1.5) and the release build
  (§1.6);
- how performance is measured on cloud VMs that have no hardware counters
  (§1.7);
- the two framework crates every CPU-heavy module builds on,
  `wafi-runtime` (a compute scheduler) and `wafi-inspect` (parse once,
  inspect in stages): why they exist (§2), their design (§3–§4), what was
  built and measured (§8–§10), and what is planned (§5–§7).

Related documents: [performance/practices.md](practices.md)
(the rules this project optimises by), [performance/tuning.md](tuning.md)
(each optimisation measured, and the history of the gateway's speed),
[architecture/http.md](../architecture/http.md) (the HTTP stack),
[benchmarks/proxy-results.md](../benchmarks/proxy-results.md) (current results
against nginx, HAProxy, Envoy and Caddy) and
[flamegraphs/README.md](flamegraphs/README.md) (where the CPU goes).

## Contents

- [Terms](#terms)
- [1. How the gateway is built for speed](#1-how-the-gateway-is-built-for-speed)
  - [1.1 Threads: a runtime per core and a shared compute pool](#11-threads-a-runtime-per-core-and-a-shared-compute-pool)
  - [1.2 The request hot path](#12-the-request-hot-path)
  - [1.3 The WAF pipeline and presets](#13-the-waf-pipeline-and-presets)
  - [1.4 Caches and arenas](#14-caches-and-arenas)
  - [1.5 CPU instructions: chosen at run time, with a portable fallback](#15-cpu-instructions-chosen-at-run-time-with-a-portable-fallback)
  - [1.6 The release build: PGO, mimalloc and wafi-mem](#16-the-release-build-pgo-mimalloc-and-wafi-mem)
  - [1.7 Measuring without hardware counters](#17-measuring-without-hardware-counters)
  - [1.8 Where this leaves the gateway](#18-where-this-leaves-the-gateway)
- [2. Why a shared framework: the problem CPU-heavy modules posed](#2-why-a-shared-framework-the-problem-cpu-heavy-modules-posed)
- [3. Layer one: `wafi-runtime`, one compute scheduler (design)](#3-layer-one-wafi-runtime-one-compute-scheduler-design)
- [4. Layer two: `wafi-inspect`, parse once, inspect in stages (design)](#4-layer-two-wafi-inspect-parse-once-inspect-in-stages-design)
- [5. How the planned modules sit on it](#5-how-the-planned-modules-sit-on-it)
- [6. The network side (the kernel's share)](#6-the-network-side-the-kernels-share)
- [7. Order of work and status](#7-order-of-work-and-status)
- [8. `wafi-runtime` as built (2026-12-28)](#8-wafi-runtime-as-built-2026-12-28)
- [9. `wafi-inspect` as built (2026-12-28)](#9-wafi-inspect-as-built-2026-12-28)
- [10. The framework in the gateway (2026-12-28)](#10-the-framework-in-the-gateway-2026-12-28)

## Terms

| Term | Meaning |
| --- | --- |
| WAF | web application firewall: rules that inspect each request (and optionally each response) for attacks. WaFi's engine is `wafi-modsec`, compatible with ModSecurity v3 |
| CRS | the OWASP Core Rule Set, the rule set the WAF runs (version 4.32 here) |
| phase | a ModSecurity rule's point in the request: 1 request line and headers, 2 request body, 3 response headers, 4 response body, 5 logging |
| paranoia level (PL) | CRS's strictness setting, 1 (default, fewest false positives) to 4 |
| anomaly score | CRS adds points for each rule that matches; the request is blocked when the sum reaches a threshold |
| scope | the site and route the gateway's router resolved for a request (`ScopeKey` in `crates/wafi-core/src/scope.rs`); WAF settings are chosen per scope |
| preset | one distinct WAF configuration (profile) compiled into the engine; every scope with the same effective profile shares one (§1.3) |
| per-core runtime | a single-threaded async runtime (tokio) that owns the connections of one CPU (§1.1) |
| compute pool | the shared threads that run CPU work too long for a connection's core (§1.1, §8) |
| offload | sending a piece of work (a large body's inspection, a decompression) to the compute pool instead of running it inline |
| portable path | code that uses only the architecture's baseline instructions (SSE2 on x86-64, NEON on aarch64), forced with `WAFI_SIMD=portable` (§1.5) |
| callgrind | valgrind's tool that counts executed instructions exactly; the project's main measure on shared or cloud machines (§1.7) |
| build VM | the 48-core Azure Spot VM where the project is built, tested and measured under callgrind ([build-and-rigs.md](../development/build-and-rigs.md)) |
| rig | three Azure Spot VMs (proxy D4ds_v5, client, backend) for end-to-end load tests, created for a job by the machine scheduler (`scripts/dev/machine run --class rig`, [machines.md](../development/machines.md)) |

## 1. How the gateway is built for speed

### 1.1 Threads: a runtime per core and a shared compute pool

A gateway process runs three groups of threads. The design follows
nginx's: a connection never leaves the core that accepted it, so a request
causes no cross-core wake-ups and its data stays in that core's caches.
Work that is too long to run there goes to a separate pool, so that it does
not hold up the other connections of the core.

```mermaid
flowchart TB
    kernel["Kernel: one SO_REUSEPORT listening socket per core<br/>spreads new connections over the cores"]
    subgraph edge["Edge threads wafi-edge-0 .. wafi-edge-N-1 (one per CPU)"]
        e0["current-thread tokio runtime<br/>accept, TLS, HTTP/1.1 and HTTP/2,<br/>edge guard, WAF on headers and small bodies,<br/>upstream connections (per-thread pool)"]
    end
    subgraph pool["Compute pool (wafi-runtime)"]
        shared["shared threads wafi-compute-i<br/>(edge.compute_threads, default half the cores)<br/>modules: waf, decode, check"]
        lane["reserved lane wafi-lane-guard-i<br/>prompt-injection classifier batches"]
    end
    subgraph main["Main runtime (tokio multi-thread)"]
        bg["admin API, HTTP-to-HTTPS redirect,<br/>HTTP/3, TCP and UDP proxies,<br/>health checks, policy reloads, signals"]
    end
    kernel --> e0
    e0 -- "body of edge.waf_offload_bytes or more,<br/>compressed bodies, large schema checks" --> shared
    shared -- "verdict (the connection's task awaited it<br/>without blocking its core)" --> e0
    e0 -- "LLM prompts to classify" --> lane
```

- **Edge threads** (`edge::accept_loops` in
  [crates/wafi-core/src/edge.rs](../../crates/wafi-core/src/edge.rs)). With
  `edge.per_core_runtime = true`, the default, the gateway starts one OS
  thread per CPU it may run on (`available_parallelism`, which follows the
  process's CPU affinity mask). Each runs a single-threaded tokio runtime
  and accepts from a listening socket of its own; the sockets form one
  `SO_REUSEPORT` group, so the kernel spreads new connections over them
  (`handoff::listener_group`). Everything a connection does runs on that
  thread: the TLS handshake and records, HTTP parsing, the edge guard and
  the WAF on the request head, and the upstream connection, which comes
  from a per-thread idle list (`wafi_http::client::h1`, used through
  [crates/wafi-core/src/upstream_pool.rs](../../crates/wafi-core/src/upstream_pool.rs))
  and is driven inline on the request's task. With `per_core_runtime =
  false` one work-stealing runtime serves every connection instead.
  Measured gain of the per-core design: performance/tuning.md §9.
- **Compute pool** ([crates/wafi-core/src/compute.rs](../../crates/wafi-core/src/compute.rs),
  built on [crates/wafi-runtime](../../crates/wafi-runtime)). One per process.
  A single-threaded runtime cannot run a 30 ms inspection (a 64 KiB form
  under the full CRS) inline without stalling every other connection of
  its core, so such work is offloaded: the connection's task awaits the
  result and the core goes on serving. Which work goes there is decided
  per call site by its size (`compute::Offload`): WAF inspections of
  request and response bodies and WebSocket messages of
  `edge.waf_offload_bytes` (default 16 KiB) or more, the LLM guard's checks
  of a prompt or non-streamed answer of that size, every
  Content-Encoding decompression (its decoded size is unknown until
  decoded), and large API-description (JSON Schema) checks. Admission is
  bounded (`edge.compute_max_jobs`, default 64 jobs a thread) and fair per
  client address (`edge.compute_key_floor_bytes`, default 1 MiB a client
  before fair sharing applies); a refused job sheds the request (503 in
  block mode). Settings: [gateway.md](../gateway.md).
- **Reserved lanes.** The prompt-injection classifier of the LLM API
  (`wafi-llm`, only in the `wafi-gateway` binary) batches prompts across
  requests on threads of the pool reserved for it, so that a flood of WAF
  work cannot delay its batches (§8.2).
- **Main runtime** (`cli::main` in [crates/wafi-core/src/cli.rs](../../crates/wafi-core/src/cli.rs)):
  a multi-threaded tokio runtime for everything that is not the public
  HTTPS listener: the admin API, the HTTP-to-HTTPS redirect listener,
  HTTP/3, the TCP and UDP proxies, health checks, periodic maintenance and
  signal handling (reload, hand-over to a successor process).

### 1.2 The request hot path

The common request, a keep-alive request without a body to a proxied site
with no rule, ban or WAF match, takes a path built to allocate little and
never to box a future. Everything rarer branches off into boxed,
`#[cold]` functions, so its state does not enlarge the common path's
futures and stack frames (performance/tuning.md §11, §20).

```mermaid
flowchart TD
    A["Edge thread: accept, TLS (rustls, tls_stream.rs)"] --> B["wafi-http server: HTTP/1.1 or HTTP/2 parse"]
    B --> C{"PublicService"}
    C -- "Direct: no site rules, compression,<br/>HTTP/3 or tracing configured" --> D["serve_request_direct (lib.rs)"]
    C -- "Router: those stages as layers" --> D
    D --> E["edge_guard::try_guard_fast<br/>synchronous, no allocation of the request context"]
    E -- "every check passes" --> F["sites::dispatch_fast"]
    F --> G["site_proxy::handle_fast"]
    G --> H["upstream connection of this thread"]
    E -- "anything else: a ban, a policy rule, authentication,<br/>a WAF match, a body under the WAF, ..." --> S["guarded_direct_slow (boxed, cold)"]
    S --> S1["full edge guard: host, client checks, bans and rules,<br/>rate limits, client certificates, CORS, gRPC,<br/>authentication, API contract, WAF phase 1"]
    S1 --> S2["sites::dispatch_direct: forward auth,<br/>custom handlers (LLM API, ...), cache, filters"]
    S2 --> S3["site_proxy: read the body, run the body checks<br/>(WAF phase 2, antivirus, API description)"]
    S3 -- "body of edge.waf_offload_bytes or more" --> P["compute pool"]
    S3 --> H
    H --> R["response: security headers;<br/>WAF phases 3 and 4 where response inspection is on"]
```

- **`PublicService::Direct`** ([crates/wafi-core/src/lib.rs](../../crates/wafi-core/src/lib.rs)).
  When the configuration uses none of the router's optional stages (site
  rewrites, redirects, CORS or response-header rules, compression, HTTP/3's
  `Alt-Svc`, tracing), the listener calls the request pipeline directly,
  without the router's boxed service and handler futures.
- **`try_guard_fast`** ([crates/wafi-core/src/edge_guard.rs](../../crates/wafi-core/src/edge_guard.rs))
  runs every check that applies to the request synchronously: no async
  state machine, no strings for host, site or request id. It returns the
  request untouched (`FastGuard::Slow`) as soon as anything needs the full
  guard: request logging, an under-attack mode, gRPC, policy rules, client
  checks, threat intelligence, API protection, authentication, a custom
  handler, a ban or throttle, or a WAF match. On a site with the WAF on, a
  request without a body is judged completely here (phases 1 and 2), and a
  match is handed to the full guard with its verdict so the full guard
  does not evaluate it again.
- **`site_proxy::handle_fast`** ([crates/wafi-core/src/site_proxy.rs](../../crates/wafi-core/src/site_proxy.rs))
  forwards a bodyless, single-attempt request with only a few values held
  across its one `.await`. Bodies, retries, static files, gRPC,
  WebSockets, origin authentication, upstream TLS, request-header rules and
  tracing go to `handle_inner`, boxed.
- **The body checks** run as one `wafi_inspect::Pipeline` in a fixed order
  of precedence: the WAF's body phase, then the antivirus scan, then the
  API description's JSON Schemas (§10). Each places its work inline or on
  the compute pool by size.

### 1.3 The WAF pipeline and presets

The WAF runs at two points of the request path: the request head
(phase 1) in the edge guard, before the body is read, so a refusal costs
no body read; and the body (phase 2) in the site's body checks. The
transaction that ran phase 1 is kept with the request (`waf::PendingHead`
in [crates/wafi-core/src/waf.rs](../../crates/wafi-core/src/waf.rs)) and goes
on to phase 2 and, where response inspection is on, to phases 3 and 4,
so no phase is evaluated twice and the request body is parsed once. Only
if a later step changed the request head (its fingerprint differs) is
phase 1 evaluated again.

**Presets.** A policy can give sites and routes different WAF settings
(paranoia level, disabled rules, exclusions). Instead of one engine per
setting, the gateway compiles every distinct effective profile into one
rule set as a *preset*: its tuning rules are tagged `wafi-preset/<n>`, and
a transaction started with a preset runs that preset's rules and the
untagged ones, in rule order. The scope the router resolved picks the
preset (never the Host header or path again). The rules that only
initialise variables (CRS's set-up among them) run once per preset when
the rules load, not on every request: each transaction starts from that
prepared state. `[limits] waf_presets` (default 64) caps the number of
presets; `wafi-gateway check` lists them. Details: [gateway.md](../gateway.md),
"Presets".

**Inside the engine** (`crates/wafi-modsec/src/engine`), a phase does as
little repeated work as it can. CRS applies the same transformation chains
to the same values in hundreds of rules, and most rules cannot match most
values:

| Mechanism | What it saves | Where |
| --- | --- | --- |
| prepared initial state per preset | the set-up rules on every request | `ruleset.rs`, `transaction/initial.rs` |
| dense per-phase rule heads | the rule loop reads the fields it tests from one array in rule order, not from each rule | `plan.rs` (`PhaseHeads`) |
| value cache | each value's transformed text and byte profile are computed once per chain per phase, not once per rule | `values.rs` (`ValueCache`) |
| literal prefilter | one multi-string automaton pass over a value marks the rules whose required strings occur; a rule without its mark is skipped without running its regex | `literals.rs`, `wafi_common::multi_literal` |
| byte profiles and regex requirements | each value's length and the byte values it holds are worked out once; a regex whose every match needs something the value lacks (a `<`, a quote, a minimum length) is not run | `operators/requirements.rs`, `wafi_inspect::bytes::Profile` |
| cross-request verdict cache | per thread, the rules known *not* to match a value (a User-Agent, a cookie name) are skipped when the same bytes come again; matches are always evaluated afresh | `cross.rs` |
| linear-time regexes | the `regex` crate's automata never backtrack, so no input makes a rule's match time explode | `operators` |

Measured: 8–19× less CPU a request than libmodsecurity 3.0.19 on the WAF
fixtures, with the cross-request cache emptied before each request (AMD
Zen 4 and Arm, 2026-12-28, [benchmarks/waf-engine.md](../benchmarks/waf-engine.md)),
and 5–15× the throughput of nginx with ModSecurity behind the same rules
end to end ([benchmarks/proxy-results.md](../benchmarks/proxy-results.md)).
Each step of the engine's tuning, with instruction counts:
[component-results.md](component-results.md).

### 1.4 Caches and arenas

- **Per-request arenas** (`wafi_common::arena`, re-exported by
  `wafi-runtime`): a request's analysis data goes into one growing buffer
  addressed by offsets (`Span`) and is dropped at once at the end, instead
  of one allocator call per value and one per free. A `Budget` bounds the
  bytes a request may use; going over it is an answer (`OverBudget`), not
  an allocation failure. Arenas are reused through a per-thread
  `ArenaPool`, and one that grew past `ArenaPool::KEEP_BYTES` is dropped
  rather than kept. The WAF engine keeps its matched texts in one
  (`TextArena`, `crates/wafi-modsec/src/engine/text.rs`). On the 2026-12-29
  flame graphs allocation was still 6–12% of a WAF request.
- **The WAF's caches**: the per-phase value cache and the per-thread
  cross-request verdict cache (§1.3).
- **A result cache for stages** (`wafi_runtime::ResultCache`): bounded
  (S3-FIFO, from `wafi_common::cache`), keyed by the stage, its version,
  the configuration snapshot and the value's whole bytes, so a hit can
  never come from another configuration or another value. It is built and
  tested (§8, §10) but no gateway check uses it yet.

### 1.5 CPU instructions: chosen at run time, with a portable fallback

The release binary is built for the architecture's baseline (no
`target-cpu`), so it runs on every x86-64 or aarch64 CPU. Kernels that
benefit from newer instructions choose them at run time:

- [crates/wafi-common/src/simd.rs](../../crates/wafi-common/src/simd.rs)
  detects the standard instruction-set levels once (`OnceLock`):
  `x86-64-v2`, `-v3` (AVX2), `-v4` (AVX-512), `neon`, and `portable`.
  Vendors and CPU models are never looked up. A kernel asks `level()` or
  `allows(level)` once and keeps its choice; extensions beyond a level
  (VBMI, SHA, ...) are checked with the standard detection macros.
- `WAFI_SIMD=<level>` forces a lower level (`WAFI_SIMD=portable` the plain
  code). The tests run every path against the portable one.
- SSE2 and NEON are the baseline, so code using only them needs no
  dispatch (`wafi-mem`, the SHA-1 message schedule).
- The prompt-injection classifier has its own per-CPU kernel selection
  and calibration ([crates/wafi-classifier/src/cpu.rs](../../crates/wafi-classifier/src/cpu.rs)).

The rule (AGENTS.md, "Optimisation policy"): the portable path must beat
the crate it replaced on its own; instructions come after the algorithm
and the data layout ([performance/practices.md](practices.md) §5).

### 1.6 The release build: PGO, mimalloc and wafi-mem

The release (`scripts/release/package-gateway.sh`) is a static musl binary,
built with these choices:

| Choice | Why | Measured |
| --- | --- | --- |
| `lto = "thin"`, `codegen-units = 1`, `strip = true` (root `Cargo.toml`) | inlining across crates | – |
| profile-guided optimisation (PGO) by default (`scripts/release/pgo.sh`; `PGO=0` skips it) | the gateway is front-end bound: its hot code is larger than the instruction cache; PGO lays hot code together and moves cold code out | 8–27% less CPU a request on Intel, AMD and Arm, identical verdicts (performance/tuning.md §27) |
| mimalloc as the global allocator (`crates/wafi-gateway/src/main.rs`) | musl's allocator is slow under concurrency | – |
| `wafi-mem`'s `memcpy`, `memmove`, `memset`, `memcmp`, `bcmp` (`crates/wafi-mem`, musl x86-64 only) | musl's are slow on the small sizes the gateway copies and compares | 8–31% less CPU a request on Intel than musl's own (performance/tuning.md §28) |
| `AWS_LC_SYS_NO_JITTER_ENTROPY=1` (`.cargo/config.toml`) | aws-lc seeds from the kernel instead of 40 ms of CPU jitter at start-up | start-up 60 ms to 19–25 ms (performance/tuning.md §23) |

BOLT (a post-link layout optimiser) gains a further 6–14% on the WAF paths
on x86-64 but is opt-in (`BOLT=1`), because the Alpine image that builds
the release has no `llvm-bolt` (performance/tuning.md §27).

### 1.7 Measuring without hardware counters

Azure VMs expose no hardware performance counters, so `perf stat` gives no
cycles, cache misses or branch misses on the build VM or the rigs, and
timings on the shared development machine are noisy. The project measures
instead with:

| Measure | Tool | Use it for |
| --- | --- | --- |
| instructions per operation, exact | callgrind; `scripts/perf/micro/callgrind-check.sh` (component benchmarks against a stored baseline), the `alloc_per_request` example (`crates/wafi-gateway/examples/alloc_per_request.rs`: instructions and allocations per request through the whole gateway) | every change on the request path; the CI gate |
| simulated cache and branch misses per request | `scripts/perf/profile/cg-sim.sh`, `cg_costs.py`, `gw-cg.sh` (callgrind with a CPU family's cache sizes) | layout work, comparing CPU families |
| native CPU time per request | `scripts/perf/profile/gw-cpu.sh` (the release binary pinned to one CPU, user CPU time from `/proc`), `native-cpu.sh`, and `freq.c` for the core's clock under load | the claim that a change is faster in time, on a quiet rig |
| throughput and latency end to end | `scripts/perf/proxies/run.sh` on a rig | comparisons with other proxies |
| where the time goes | `perf record` on a rig (`scripts/perf/proxies/profile.sh`) or locally (`scripts/perf/profile/profile.sh`) | finding what to work on ([flamegraphs/README.md](flamegraphs/README.md)) |

How to make such numbers mean something (null A/Bs, three runs per side,
alternating builds, allocator noise): [performance/practices.md](practices.md) §2.
What the simulated counters showed: performance/tuning.md §26.

### 1.8 Where this leaves the gateway

| Area | How | Measured |
| --- | --- | --- |
| execution | one single-threaded runtime per core, `SO_REUSEPORT` sockets, a connection never leaves its core | plain proxying is 53–66% kernel time; WaFi's HTTP and core crates 12–16% ([flamegraphs](flamegraphs/README.md), 2026-12-29) |
| protocols | own HTTP/1.1, HTTP/2 and HTTP/3 drivers ([architecture/http.md](../architecture/http.md)): zero-copy fields, pooled buffers, one rule set | at or ahead of nginx on the headline proxying scenarios (SLO capacity, HTTP/1.1 on one core, HTTP/2, handshakes); h2spec 0 failures ([benchmarks/proxy-results.md](../benchmarks/proxy-results.md)) |
| WAF | presets, prepared rule states, literal prefilter, byte profiles, a cross-request verdict cache, linear-time automata, large bodies on the compute pool | 5–15× the throughput of nginx with ModSecurity |
| TLS | rustls with aws-lc, session resumption, rustls's unbuffered API with buffers released when idle | about half of nginx's CPU a full handshake (343 against 663 µs) |
| configuration | compiled into immutable snapshots, swapped atomically | 0 failed requests across reloads |

Plain proxying is bounded by the kernel, and the request path is WaFi's
own code. The rest of this document is about the CPU-heavy modules.

## 2. Why a shared framework: the problem CPU-heavy modules posed

*The situation on 2026-12-27, before §8–§10 were built. It explains the
design of §3 and §4.*

The modules then coming (a semantic analysis of every value, an ML score,
schema validation of large bodies, token accounting and classification of
LLM traffic) spend CPU per request, not I/O. Each module had brought its
own machinery for that:
- the WAF: its own thread pool (`waf_pool`) and offload threshold
  (`edge.waf_offload_bytes`), now replaced by the compute pool (§8);
- the prompt-injection classifier: its own queue with per-key fairness;
- body decompression: a borrowed slot on the WAF's pool.

Three problems followed:
1. **Several pools and queues.** Each estimated its own costs, had its own
   fairness and its own answer to overload. The CPU had no single
   scheduler, and one module's flood could starve another without anybody
   deciding it.
2. **The same bytes parsed again and again.** The WAF parses a body into
   arguments, decodes them, profiles their bytes and caches verdicts, all
   inside `wafi-modsec` (`ValueCache`). Schema validation, the semantic
   engine, an ML scorer and the LLM guard would each have parsed the same
   JSON once more.
3. **Buffered, not streamed.** Bodies were inspected once complete. That
   bounds memory with limits, but LLM responses (server-sent events) and
   large uploads need inspection as the bytes arrive.

## 3. Layer one: `wafi-runtime`, one compute scheduler (design)

A crate every module uses for CPU work, between the per-core I/O runtimes
and the modules. What was built is in §8.

- **One compute pool** (threads sized from the cores and configurable)
  replaces the WAF pool, the classifier's queue and the decompression slot.
  - **Priority classes:** interactive requests, then bulk work, then
    background work.
  - **Fair share per tenant or key** (the classifier's rule generalised).
    Within a class, no key holds more than its share while others wait.
  - **Deadlines:** work whose request has given up or timed out is
    dropped before it runs.
  - **Admission control:** a full pool answers with one overload outcome
    (503 with `Retry-After`, a metric labelled by module). Nothing queues
    without bound.
- **Cost-based placement.** A module states the cost of a unit of work
  (bytes, values, tokens). Small work runs inline on the connection's
  core, and large work goes to the pool. The threshold is measured per
  module, not guessed (`edge.waf_offload_bytes` today, shared by the WAF,
  decoding and the schema checks).
- **A per-request arena.** A request's analysis data is allocated in one
  region and freed at once at the end (allocation was 6–10% of a WAF
  request on the 2026-12-28 flame graphs). Bounded by a per-request memory
  budget; over budget is an outcome, not an allocation failure.
- **A result cache shared by stages.** The WAF's cross-request verdict
  cache generalised: keyed by a keyed hash of the normalised value and the
  stage's version, bounded (S3-FIFO from wafi-common), never trusting a
  hit from another configuration snapshot.
- **Measurement built in.** Queue time, run time and cost per module and
  class, as metrics. The callgrind gates and rig scenarios cover the
  scheduler like any other code.

## 4. Layer two: `wafi-inspect`, parse once, inspect in stages (design)

What was built is in §9 and §10.

- **A request analysis model (the inspection IR).** IR means intermediate
  representation: one parse of the request into an argument tree (query,
  form, JSON, XML and multipart fields, headers, cookies). Each value
  carries:
  - its byte profile and prefilter marks;
  - its source position.

  The IR is built lazily, as stages ask, and shared by all of them. It
  lifts what `wafi-modsec`'s `ValueCache` does into a layer of its own,
  as `wafi-http-types` did for HTTP messages.
- **A stage interface.** Every inspector is a stage: CRS rules, semantic
  analysers, an ML scorer, schema validation, the LLM guard, response
  checks. A stage declares:
  - its cost model;
  - which IR parts it reads;
  - whether it can stream.

  It returns findings: a kind, a risk tier, evidence, and a confidence.
- **Cascades with early exit.** Cheap stages run first. A stage runs only
  if the earlier verdicts leave the request undecided at its tier, so the
  expensive analysers see few requests. A stage nobody configured costs
  nothing ([performance/practices.md](practices.md) §4 item 8).
- **Streaming.** Stages that can work incrementally get the body in chunks
  with bounded state: SSE events of an LLM response, multipart parts,
  NDJSON lines. Stages that cannot are given a buffered body within the
  limits, as before.
- **Precedence, and checks that decide.** Stages carry a precedence;
  cost orders stages only within one, so which stage's decision wins never
  depends on costs. Besides scoring stages there are deciding checks that
  may await and answer with the caller's own response (§10).
- **One verdict.** Findings from every stage combine into one decision
  (a score and risk tiers), one audit record and one metric family.

## 5. How the planned modules sit on it

| Module | Uses | Adds |
| --- | --- | --- |
| API gateway | routing, auth and rate limits (exist); schema validation as a stage | response caching and request/response transforms as stages; cluster-wide limits through WaFi's own Redis client |
| LLM gateway | streaming stages, per-key fairness, deadlines | token accounting and quotas; a semantic cache (reuse answers to equivalent prompts, bounded and per tenant); routing by model, cost and load |
| semantic engine | the shared IR (no second decoding), the result cache, cascades | per-language analysers ([waf/semantic-engine.md](../waf/semantic-engine.md)) as stages with per-value budgets |
| AI WAF (a learned classifier of requests) | cascades (the model sees only undecided requests), the compute pool, deadlines | **dynamic micro-batching** across requests within a latency budget; per-CPU kernels (AVX-512, AMX: those of `wafi-classifier`); small or distilled models aiming at under 1 ms per decision; frozen weights, no online learning |

## 6. The network side (the kernel's share)

Plain proxying spends most of its CPU in the kernel (§1.8). Leads, none
started unless stated:

- **HTTP/3:** confirm UDP GSO/GRO and batched receive (`recvmmsg`) are on
  in quinn's socket path; UDP costs the kernel more than TCP.
- **Large bodies:** forward without user-space copies (`splice`) when no
  stage needs the bytes.
- **kTLS (kernel TLS):** only where the NIC offloads TLS; measured as a
  loss on Azure (performance/tuning.md §22).
- **Memory per idle TLS connection:** done. 17 KiB, against nginx's 15 KiB,
  became 8.1–8.6 KiB: TLS on rustls's unbuffered API, buffers given back
  when idle (performance/tuning.md §23; issue #120, 2026-12-29).
- Measured and not adopted: conntrack `NOTRACK` and steering connections
  by CPU (performance/tuning.md §24), io_uring (§22).

## 7. Order of work and status

1. `wafi-runtime`: the compute pool, placement and admission; move the WAF
   pool, the classifier's queue and decompression onto it with no
   regression (instructions per request, the rig's WAF and LLM
   scenarios). **Done** (§8).
2. `wafi-runtime`: the per-request arena and the shared result cache.
   The arena is `wafi_common::arena` (re-exported by `wafi-runtime`),
   so the WAF engine uses it without the pool: a transaction keeps its
   matches' texts in a `TextArena` ([component-results.md](component-results.md),
   the WAF engine's eighth round). **Done** (§8).
3. `wafi-inspect`: the IR and the stage interface. The WAF engine
   (`wafi-modsec`) reads its values through the IR's parsers, behind its
   existing API. The rules' verdicts must stay identical: CRS corpus,
   ModSecurity suites and the differential tests. **Done** (§9).
4. Cascades and streaming stages; the request-body checks as a pipeline.
   **Done** (§10). The LLM response guard was not moved onto the streaming
   stages, for the reasons in §10, "Streaming".
5. The semantic engine as stages on the framework. **Changed:** the
   semantic engine (`wafi-semantic`) was built as WAF operators
   (`@detectSQLi2` ... `@detectSemantic`) that CRS-style rules call, not
   as IR stages ([waf/semantic-engine.md](../waf/semantic-engine.md)).
6. The AI WAF scorer with micro-batching. LLM gateway additions: token
   quotas, semantic cache, routing. API gateway stages: response cache,
   transforms. **Deferred** (issue #140).
7. The network items of §6. **Not started**, except idle TLS memory.

Every step lands with its tests, its fuzz targets where it parses input,
and before/after numbers on the build VM and a rig.

## 8. `wafi-runtime` as built (2026-12-28)

`crates/wafi-runtime`, steps 1–2 of §7. The WAF, the classifier's queue,
decompression and the body checks run on it (§8.1, §8.2).

```rust
let pool = ComputePool::new(PoolConfig::default());        // half the cores
let waf = pool.module(ModuleConfig { name: "waf", inline_below: 16 * 1024 });
let verdict = waf
    .run_placed(Job::new(move || inspect(body))            // inline below 16 KiB
        .class(Class::Interactive)
        .key(pool.key_of(api_key.as_bytes()))              // fair share per key
        .timeout(Duration::from_secs(5))                   // not run after
        .cost(body.len() as u64))
    .await;                                                // Err(Rejected::…)
// Rejected: Overloaded / Throttled (→ 503 + Retry-After), Expired, Panicked, Shutdown

let mut arena = ArenaPool::take(1 << 20);                  // 1 MiB budget a request
let span = arena.push(decoded)?;                           // Err(OverBudget)
let cache: ResultCache<Verdict> = ResultCache::new(64 << 20);
cache.get_or_insert_with(StageKey { stage: 1, version: 3 }, snapshot, value, compute);
```

**Pool** (`crates/wafi-runtime/src/pool.rs`; how each point is done is in
the module's documentation).
- **Priorities:** interactive, then bulk (one bulk job after every
  `bulk_every` interactive jobs, default 8, while bulk waits), then
  background.
- **Fair share per key** within a class: keys are served in turn, and a
  key's share is measured in cost, not jobs.
- **Bounded admission,** with room past the bounds, up to twice them, for
  keys still within their share.
- **Deadlines; abandoned jobs** (whose caller dropped the future) are not
  run.
- **Metrics per module and class** (`compute_jobs_total`,
  `compute_queue_seconds`, `compute_run_seconds`, `compute_rejected_total`,
  `compute_running`, `compute_waiting`).
- **Off the submitter's path:**
  - admission does not wait for the workers' lock (a lock-free inbox when
    it is busy);
  - counters are each written by one side, on a cache line of their own;
  - workers are woken only while more jobs wait than workers look for
    work, and are parked and unparked with no lock held.

**Measured** (`tools/compare/benches/runtime.rs`, on the 48-core build VM;
the pools have 24 threads each). `waf_pool` is the WAF's former pool,
`spawn_blocking` tokio's blocking-thread pool:

| Case | wafi-runtime | waf_pool | spawn_blocking |
| --- | ---: | ---: | ---: |
| round trip of one job, wall time | **18.4 µs** | 20.8 µs | 16.4 µs |
| round trip, instructions (callgrind, all threads) | 4,775 | 3,683 | 1,698 |
| 240 jobs of 20 µs in flight (the size offloading is for) | **343 µs** | 374 µs | – |
| 1,000 empty jobs in flight | 1.16 ms | **0.79 ms** | 5.04 ms |
| arena: 100 values of 32 B, instructions | **4,123** | – | 45,449 (a `Vec` each) |
| result cache hit, 64 B value | 333 instructions, 63 ns | – | – |

The empty-job burst is 0.4 µs a job slower than `waf_pool`: the price of
the global order (priorities and fair shares) over a channel with neither.
Placement keeps work that small inline. On jobs of a real offload's size
the pool is faster, as it is in wall time on a single round trip.

What did not work, measured on the way:
- **One mutex shared by submitters and workers:** 3.8 ms for the burst,
  because the submitting core waited for the workers' lock.
- **Waking a worker on every submission:** 3.9 ms.
- **Waking one more worker only when one takes a job:** the 20 µs burst took
  455 µs, ramping up one wake-up at a time.
- **A condition variable for sleeping:** 551 µs, with wake-ups serialised on
  its mutex.

### 8.1 Callers moved onto the pool (2026-12-28)

[crates/wafi-core/src/compute.rs](../../crates/wafi-core/src/compute.rs)
holds one `ComputePool` per process, configured by `[edge]
compute_threads`, `compute_max_jobs` and `compute_key_floor_bytes`
([gateway.md](../gateway.md)). It replaced `waf_pool`.

- **Modules** (labels for metrics; each call site decides placement):
  - `waf`: request and response bodies, WebSocket messages, and the LLM
    proxy's prompts;
  - `decode`: Content-Encoding;
  - `check`: the API-description checks (their JSON Schemas).
- **Placement is unchanged:** `edge.waf_offload_bytes`, and decoding always
  runs off the core.
- **Fairness:** jobs are interactive and keyed by the client address (IPv6
  masked to /64). A client over its share while others wait is refused
  like a full pool: 503 in block mode, passed uninspected in detect mode.
- **Refusal counts:** the edge counts the requests its HTTP servers refuse,
  by kind, in `rejected_total{reason="http_<kind>"}`, with one label set
  for HTTP/1.1, /2 and /3.

Measured before (commit `189c2db`) and after.

Instructions per request (callgrind, `alloc_per_request`, build VM):

| Mode | Before | After | Change |
| --- | ---: | ---: | ---: |
| plain | 48,862 | 48,831 | −0.06% |
| waf-get | 537,547 | 537,971 | +0.08% |
| waf-sites | 571,027 | 575,962 | +0.86% |
| waf-large (a 19 KB form, inspected off the core) | 18,038,675 | 18,008,998 | −0.16% |

On one rig (D4s_v5 proxy), the same build with only the migration
differing:

| Scenario | Before | After |
| --- | ---: | ---: |
| SLO capacity with the WAF, p99 ≤ 50 ms | 6,163/s | 7,703/s |
| small requests' p99 alone, beside large bodies (head-of-line blocking) | 2.66, 2.81 ms | 2.57, 2.84 ms |
| exhaustion attacks: legitimate requests served (all 7 attacks) | 100/s, 0 failed | 100/s, 0 failed |
| exhaustion attacks: legitimate p99, deep JSON, many cookies | 9.6, 15.8 ms | 11.2, 17.3 ms |
| LLM streams: time to first token, p99, at 100 and 1,000 streams | 56.7, 91.8 ms | 59.3, 86.5 ms |

- The SLO step up is one step of the rate grid. A single run on one rig
  does not establish an improvement; it does rule out a regression.
- The deep-JSON and many-cookies p99 move inside their run-to-run spread.
  The 2026-12-28 scorecard had 9.1 and 12.3 ms.
- The 4,000-stream LLM row fails on both, because the rig saturates
  (issue #121).

**The prompt-injection classifier: on a reserved lane (§8.2).** It
could not move as plain pool jobs: it batches across requests, decides
admission from its own workers, and needs capacity no other module can
take (with `fail_open = true`, a WAF flood delaying its batches past
`timeout_ms` would let prompts through unchecked). Its threads are now a
lane of the pool, reserved for it.

### 8.2 Reserved lanes and batch gathering (2026-12-28)

`wafi_runtime::lane` (`crates/wafi-runtime/src/lane.rs`): threads of the
pool reserved for one module, each looping "gather a batch, run it,
answer each item".

```rust
let lane = pool.lane(LaneConfig { name: "guard", threads: 2 }, work); // work: impl LaneWork
lane.notify();                       // after queueing: wake a sleeping lane thread
// LaneWork: take() -> Option<Batch> (the module's queue and rules),
//           run(batch), batch_len(&batch)
let picked = round_robin_gather(&items, &mut ring, key, cost, max_items, max_cost);
let mut q = GatherQueue::new(GatherLimits { max_items: 1024, key_floor: 32 });
q.push(item)?;                       // Refusal::Throttled (past the key's share) / Full
let (id, batch) = q.gather(16, 2048); q.finish(id);
```

- **Reserved:** a lane's threads run only its module's batches. The
  pool's shared threads never run them and they never run shared jobs, so
  no other module's flood can take the module's capacity. Dropping the
  lane lets its threads finish what is queued, then stop.
- **Gathering:** `round_robin_gather` is the classifier's rule, made
  generic. Keys are served in turn through a ring that persists across
  batches. Served keys move to the back, and a key skipped only because
  its next item did not fit the remaining cost keeps its place. A batch
  holds at most `max_items` items and `max_cost` cost, always at least one
  item.
- **`GatherQueue`:** for modules without admission rules of their own. It
  has priority classes, the pool's fair share per key (over queued and
  in-flight cost), a bound with room for keys within their share,
  deadlines, cancelled items pruned before gathering, and in-flight
  accounting per batch.
- **Metrics:** `compute_lane_batches_total`, `compute_lane_items_total`,
  `compute_lane_run_seconds`, `compute_lane_threads`,
  `compute_lane_panicked_total`, each labelled by module. A panicking
  batch does not cost the module a thread.

**The classifier on it.** `crates/wafi-llm/src/guard/injection_model.rs`
keeps its queue, its admission (per-key share with `client_floor_windows`,
`Throttled` never let through by `fail_open`, the drain-time prediction
from its per-window average, deduplication, and per-request accounting)
and its batch policy (`pick_round_robin`, which calls
`round_robin_gather`). Its scoring threads are a lane of `max_concurrency`
threads (the setting is unchanged). All its tests passed unchanged. A
test, `a_waf_flood_on_the_shared_pool_does_not_time_prompts_out`, fills
every shared thread of the pool with 1.5 s WAF jobs; six prompts are all
scored within 1 s.

Scheduling before (dedicated threads, commits `aa1bcf4`/`af100e9`) and
after (lane), with a fake scorer of fixed cost (1 ms a batch plus 0.25 ms a
text): 32 clients send 40 prompts each, `max_concurrency` 2, `max_batch`
16, on the 48-core build VM. Three runs of three rounds each; there is no
model on the build VM, so this compares scheduling, not inference.

| | texts/s | p50 | p99 |
| --- | ---: | ---: | ---: |
| before | 5,002–5,254 | 6.14–6.17 ms | 7.2–10.7 ms |
| after | 4,889–5,264 | 6.07–6.18 ms | 6.9–15.6 ms |

The two are equal within the runs' spread. Each side's highest p99 is a
first round, where the threads are cold.

## 9. `wafi-inspect` as built (2026-12-28)

`crates/wafi-inspect`: the IR, the stages, and the request model's
parsers, which the WAF engine (wafi-modsec) has read through since
2026-12-28.

**The IR** (`ir`): `Ir::new(config, &request)` borrows the request and
parses nothing until asked.
- `values()` lists every value: `ARGS` in the WAF's order (query, then
  body), cookies, headers. Each value is a borrowed view (name, text,
  source, index) over the parsed model; it copies nothing.
- Per value and on first use: `profile()` (byte classes) and 128
  prefilter mark bits any stage can set and read. These caches are
  allocated for all values only when a stage first uses one.
- The IR decodes nothing: the semantic engine decodes values itself
  ([waf/semantic-engine.md](../waf/semantic-engine.md), step 1). `decode`
  holds only bounded gzip and ZIP extraction for uploaded archives, which
  no live path calls yet.
- The body processor is chosen and the body routed exactly as
  wafi-modsec's transaction does: every `Content-Type` header split on
  unquoted commas, multipart anywhere first, then XML, JSON, urlencoded,
  NDJSON (an extra the WAF has none of). Ambiguous or malformed headers
  are a body error (`content_type_ambiguous()`).
- **One copy of the parsers** (`src/model`, `src/bytes.rs`, `src/xml.rs`):
  wafi-modsec's request model (`variables/request.rs`, `json.rs`,
  `multipart.rs`, `budget.rs`, `uploads.rs`, `HashMapCollection`, `xml.rs`,
  `bytes.rs`, and the transaction's Content-Type helpers) moved here with
  `git mv` on 2026-12-28. The WAF engine re-exports them at their old
  paths and reads its arguments through them; wafi-modsec depends on this
  crate. Their Apache-2.0 origin (zentinel-modsec) is in the crate's
  NOTICE.

**What a content classifier reads** (`fields`): `classifier_fields(&ir)`
selects the values a model judges: the path, arguments, cookies, content
headers, names that hold an operator (`json.user.$ne`, but not `$ref` or
`ctl00$txtName`, which ordinary APIs use), and the whole body
where its values do not tell all (XML, uploads, an unknown type, a body
error). It is the only definition: wafi-datasets builds its training and
evaluation values with it (`examples/classifier_fields.rs`), so a model is
never trained on a form of a value that the gateway does not send. A change
here needs a new dataset and a new model. No model is wired into the gateway
yet.

**Stages** (`stage`): `trait Stage` with `id`, `version`, `reads` (which IR
parts), `cost(ir)`, `max_tier`, `streaming`, `inspect(ir, ctx) -> Findings`,
and optional per-value and per-chunk methods. A `Finding` has a kind, a tier
(High, Medium, Low), evidence (source, span, decoding path) and a
confidence.

**Cascade** (`cascade`): runs stages cheapest first by their declared cost
on this request. A stage runs only while it can still change the outcome:
not once the verdict is Block, and not once a finding at or above its
`max_tier` exists. A disabled stage costs nothing. Findings combine into one
`Verdict` under a `VerdictPolicy` (points per tier, a block score, and
"block at this tier or above").

**Streaming** (`stream`): a `Splitter` cuts a body into chunks (SSE events,
NDJSON lines, multipart parts, raw), each passed to the streaming stages
with bounded state. Non-streaming stages get the buffered body at the end,
within the body limit (`Session`).

**Integration points** (`sched`): `Placer` (inline or pool by cost) and
`ResultCache` traits, with inline and simple defaults. `wafi-runtime`
(§8) implements them through `Module::place` and its `ResultCache`, keyed
by `StageKey`; `wafi-core` provides the adapters (§10).

**Proof that the IR sees what the WAF sees.** Before the parsers moved,
a differential test compared wafi-inspect's copy with wafi-modsec's own
parsers (3,000 generated bodies and 28,200 mutated edge cases under five
configurations, the CRS corpus and the ModSecurity suite; all identical).
With one copy, [crates/wafi-modsec/tests/it/inspect_wiring.rs](../../crates/wafi-modsec/tests/it/inspect_wiring.rs)
checks that both read paths stay wired to it: on the 3,000 generated
bodies under the five configurations, the IR's argument list equals the
transaction's `ARGS` (names, values, order: `Transaction::arguments`) with
the same body error, and both choose the same body processor for 160
Content-Type shapes.

**Cost** (`tools/compare/benches/inspect.rs`, callgrind on the build VM,
portable path, instructions per request on the WAF fixtures):
- **IR:** building the IR and listing its values.
- **Transaction:** a rule-less wafi-modsec transaction through the body
  phase: the extraction as the WAF runs it.
- **Bare model:** wafi-modsec's request model with no Content-Type routing.

| Fixture | IR | Transaction | Bare model |
| --- | ---: | ---: | ---: |
| get | 17,417 | 32,431 | 18,103 |
| form | 19,199 | 36,964 | 18,546 |
| json | 20,982 | 38,677 | 19,693 |
| json_2k | 86,740 | 150,093 | 89,941 |
| multipart | 45,433 | 56,010 | 43,293 |
| sqli | 11,363 | 18,690 | 11,149 |
| xss | 13,329 | 29,540 | 11,756 |

The IR costs 19–55% less than the transaction's extraction on every
fixture. Against the bare model it costs up to 13% more on five fixtures
and less on two. The difference is the Content-Type routing (splitting and
checking every header's media type and parameters), which the transaction
does as well.

## 10. The framework in the gateway (2026-12-28)

### Scheduler adapters

[crates/wafi-core/src/inspect_runtime.rs](../../crates/wafi-core/src/inspect_runtime.rs)
implements wafi-inspect's integration traits on wafi-runtime. wafi-core is
the one crate that depends on both, so wafi-inspect stays free of the
gateway:

- **`RuntimePlacer`** (`sched::Placer`): work of `edge.waf_offload_bytes` or
  more goes to the compute pool, smaller work runs inline, and 0 keeps
  everything inline. This is the rule `compute::Offload` applies to the
  WAF, decoding and the body checks. A module may have its own threshold.
- **`RuntimeCache`** (`sched::ResultCache`): wafi-runtime's bounded,
  snapshot-scoped result cache. Stage ids map to numbers in order of first
  use, so two stages never share entries. The trait's `get`/`put` receive
  the value bytes, because the runtime cache keys by the whole value: a
  hash collision can never answer for another value.

Both are tested in that file; no gateway check uses them yet.

### The request-body checks as a pipeline

The proxy's request-body checks (`site_proxy/body_checks.rs`) run as a
[`wafi_inspect::Pipeline`](../../crates/wafi-inspect/src/pipeline.rs): each is
a `Check` (`BodyCheck`) that says whether it is configured for the request,
its precedence, and decides with a typed answer.

| Precedence | Check | Configured when | Decides |
| --- | --- | --- | --- |
| 0 | WAF body phase | the site's WAF is on (with no body read: only if the edge guard left the body phase pending) | `Refuse`: the WAF's denial, logged as `rejected:waf` |
| 1 | antivirus (`scan_uploads`) | a body was read and is scannable | `Refuse`: 403 `rejected:malware`, 403 `rejected:unscannable` when the scanner does not pass the body, or 503 when it is unreachable and not failing open |
| 2 | API description (`[sites.<name>.api]`, its JSON Schemas) | the operation has a body description | `Note`: acted on after the rest (refused in block mode, recorded in detect mode) |

(A fourth check, the policy's per-route `schemas` at precedence 1, was
removed on 2026-12-30: the API description covers it.)

**What wafi-inspect gained for it** (the design of §4, refined):
- **Precedence classes.** `Stage::precedence()` and `Check::precedence()`.
  Both the scoring `Cascade` and the deciding `Pipeline` order by
  precedence, then cost, then declaration order. So cost never changes
  which stage's decision wins: when two checks would refuse, the
  higher-precedence one's response, audit event and log outcome answer.
  The gateway's precedence is the order it had always used (decided
  2026-12-28).
- **Checks that decide and may await.** `Check<C>` returns a
  `Decision`: `Allow`, `Refuse(R)` (the caller's answer; the rest do not
  run), `Note(R)` (acted on after the rest), or `Findings` (scored by the
  `VerdictPolicy`; a blocking score ends the run). `check` is async (`impl
  Future + Send`): the antivirus awaits its scanner (clamd), the others
  await their compute-pool placement.
- **Nothing boxed or allocated per run.** The pipeline is generic over the
  check type, so the gateway's checks are one enum dispatched statically.
  The run order is sorted on the stack, and the checks that ran are a
  bitmask.

**Parse once.**
- The IR can adopt the WAF's parse: `wafi_modsec::Transaction::
  into_request_model()` hands over the request model the transaction
  built, and `wafi_inspect::Ir::with_model(config, request, model)` serves
  it to every later stage. It covers arguments, cookies, body arguments,
  errors, multipart flags, and the processor a `ctl:requestBodyProcessor`
  forced.
- This direction (the transaction parses; the IR adopts) rather than the
  IR parsing and feeding the transaction keeps every ModSecurity decision
  where it is made: `ctl:requestBodyProcessor`, `ctl:requestBodyAccess`,
  the limits and their actions, body errors, `MULTIPART_*` flags,
  `SecUpload*` file writes, XML documents for `XML:` targets. So the WAF's
  verdicts cannot drift, and parser fixes in wafi-modsec keep one call
  path.
- [crates/wafi-modsec/tests/it/inspect_wiring.rs](../../crates/wafi-modsec/tests/it/inspect_wiring.rs)
  checks, for 3,000 generated bodies under 5 configurations, that an IR
  adopting the transaction's model lists the same values (source, name,
  text) and body error as the IR's own parse.
- **No gateway check reads the IR yet**, so the gateway does not build one
  (and pays nothing for it). The semantic engine, the expected first user,
  runs inside the WAF as operators instead ([waf/semantic-engine.md](../waf/semantic-engine.md)).
- The API-description checks (their JSON Schemas) stay on their own readers.
  The IR holds ModSecurity's flattened arguments, not a JSON document;
  the schema validator reads numbers exactly from the document itself.
  Feeding them from the IR would change results.
- **Not moved: the WAF's request-header phase.** It runs in the edge guard
  before the body is read, so it can refuse without reading one. It is a
  separate point in the request, not a stage of the body pipeline.
- **A second parse, since removed.** When this was built, the response
  phases (`Waf::check_response`) replayed phases 1 and 2, parsing the
  request body again, whenever response inspection was on. The gateway
  now keeps the request's transaction (`waf::PendingHead`) from phase 1
  through the body phase to the response phases; the replay remains only
  as the fallback for a request whose head changed in between (§1.3).

**Proof of identity**: an old (commit `5047ae5`) and a new gateway side by
side, same configuration (CRS 4.32 with the body checks; a JSON-Schema
site).

| Compared | What | Result |
| --- | --- | --- |
| responses | status line and body hash of 33,900 requests: BlazeHTTP's 33,877 samples, the WAF fixtures, and schema, empty, no-body, large and offloaded bodies | identical (28,244 × 200, 5,429 × 403, 227 × 400) |
| request log | 39,326 lines (the requests above, then the CRS regression corpus through go-ftw), ids and timings removed | identical, including the outcome and the WAF's matched rule |
| CRS corpus | go-ftw's per-stage results (5,521 stages) | identical |
| gateway log | 8,744 lines, timestamps, ids and ports removed | identical |

Gates: workspace tests, the ModSecurity suites (no new failures), CRS
5463/5463, clippy and fmt.

Instructions per request (callgrind on the build VM, `alloc_per_request`),
before (`5047ae5`) and after, both built with symbols kept (`strip=false`,
line tables) so the two builds are of one kind:

| Mode | Before | After | Change |
| --- | ---: | ---: | ---: |
| plain | 48,639 | 48,664 | +0.05% |
| waf-get | 538,495 | 542,789 | +0.80% |
| waf-json | 612,015 | 614,708 | +0.44% |
| waf-sites | 568,176 | 568,130 | −0.01% |
| waf-large (19 KB form, offloaded) | 18,073,896 | 18,047,679 | −0.15% |

Builds of one source differ by up to ±2.5% per mode between kinds
(stripped against symbols kept: waf-get +1.5% stripped, −0.07% with
symbols, for an earlier state of this change). Code placement after LTO
moves costs inside wafi-modsec, so a before/after must compare builds of
one kind. The body-check path's own cost did not move:
`serve_request_direct`'s self cost is 1,130,017 instructions in both.

### Streaming

- **No streaming check was moved onto `Splitter`/`Session`.** The existing
  ones are already framed differently:
  - WebSocket inspection works per message; the WebSocket layer frames
    the messages.
  - wafi-llm's `SseProcessor` forwards whole events zero-copy, strips the
    BOM, filters or redacts output, and counts tokens. Putting the
    `Splitter` underneath it would add copies and change nothing it
    checks.
- **A `Splitter` bug found and fixed in the comparison.** The `Splitter`'s
  SSE framing knew only `\r\n\r\n`, `\n\n` and `\r\r` as the end of an
  event, so mixed terminators (`\r\n\n`, `\n\r\n`), which WHATWG and
  `SseProcessor` accept, merged events. It also rescanned its pending
  bytes on every push.
  - It now follows WHATWG (CRLF, LF or CR), and its search resumes where
    it stopped.
  - Tests: every pair of terminators, cut at every byte, gives the same
    events; a 10,000-line event is scanned once.
