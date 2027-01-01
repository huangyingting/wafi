# Runtime building blocks

Three crates sit under the gateway's features: `wafi-runtime` schedules
CPU-heavy work, `wafi-common` holds the shared primitives (cache, maps,
arenas, codecs, searching, parsers) and `wafi-mem` replaces a few C library
memory functions in static builds.

## 1. What it does and for whom

It is for WaFi's own developers, and for operators who want to understand the
`compute_*` metrics and the `edge.compute_*` settings.

- Keep slow work away from the threads that serve connections.
- Bound that work and share it fairly between clients.
- Provide small, bounded, tested building blocks instead of third-party
  crates on hot paths and untrusted input.

Out of scope: overload protection and connection limits (edge), the HTTP
protocol code, and the WAF engine itself, which only uses these blocks.

## 2. Where the code is

| Path | What is there |
| --- | --- |
| `crates/wafi-runtime/src/pool.rs` | the compute pool: classes, fairness, admission, wake-ups |
| `crates/wafi-runtime/src/lane.rs` | reserved threads that batch work; `GatherQueue` |
| `crates/wafi-runtime/src/cache.rs` | result cache keyed by stage, version, snapshot and value |
| `crates/wafi-core/src/compute.rs` | the gateway's pool, its modules and `Offload` |
| `crates/wafi-core/src/inspect_runtime.rs` | adapters for the inspection crate (not used by any request path yet) |
| `crates/wafi-common/src/cache.rs`, `sharded.rs`, `current.rs`, `arena.rs`, `ordered.rs` | data structures |
| `crates/wafi-common/src/simd.rs`, `codec.rs`, `codec/`, `find.rs`, `multi_literal.rs`, `sha256.rs` | CPU kernels |
| `crates/wafi-common/src/json/`, `yaml.rs`, `json_schema/`, `unicode.rs`, `idna.rs`, `ecma_regex.rs`, `form.rs`, `cidr.rs`, `mmdb.rs`, `tar.rs`, `zstd/` | parsers and formats |
| `crates/wafi-common/src/metrics.rs`, `logging.rs`, `cli.rs`, `tools.rs`, `util.rs` | process plumbing |
| `crates/wafi-mem/src/` | `memcpy`, `memmove`, `memset`, `memcmp`, `bcmp` |

## 3. Architecture

Each CPU has one thread running a single-threaded async runtime. A
connection stays on its thread, so there are no cross-core wake-ups, but any
long computation there stalls every other connection of that thread. Long
work therefore goes to one shared pool.

```mermaid
flowchart LR
    subgraph edge["Connection threads, one per CPU"]
        c["accept, TLS, HTTP, guard, small inspections"]
    end
    subgraph pool["Compute pool, one per process"]
        q["queues: priority class, then client"]
        w["worker threads (half the CPUs)"]
        lane["reserved lane: prompt-injection classifier"]
    end
    main["main multi-thread runtime: admin, TCP, UDP, HTTP/3, background tasks"]
    c -->|"large body, decompression, schema check"| q
    q --> w
    w -->|result| c
    c -->|"prompts"| lane
```

## 4. Key flows

### Inspecting a large request body

```mermaid
sequenceDiagram
    participant C as Connection task
    participant P as Compute pool
    participant W as Worker thread
    C->>C: body below waf_offload_bytes? inspect here
    C->>P: job with client key, cost = bytes
    alt refused (pool full or client over its share)
        P-->>C: busy
        C->>C: block mode answers 503, detect mode passes it uninspected
    else accepted
        P->>W: next job by class and client turn
        W-->>C: verdict, the thread kept serving others meanwhile
    end
```

Content-Encoding decompression always goes to the pool, because the decoded
size is unknown until it is decoded. A refused decompression answers 503
with `Retry-After: 1`. If the connection task is dropped while its job
waits, the job is discarded without running.

### Classifier lane

A neural classifier is much cheaper per text when it scores several at once,
and must not be delayed by a flood of WAF work.

```mermaid
sequenceDiagram
    participant R as Request tasks
    participant Q as Guard queue
    participant L as Lane thread
    R->>Q: prompt with deadline and caller key
    Q->>L: notify
    L->>Q: take a batch (callers in turn, up to a size)
    L->>L: one forward pass
    L-->>R: each answer
```

## 5. Important algorithms and data structures

### The compute pool

Work carries a **class** (interactive, bulk, background), a **fairness key**,
a **cost** and optionally a **deadline**.

```mermaid
stateDiagram-v2
    [*] --> Submitted
    Submitted --> Refused : pool full or key over its share
    Submitted --> Queued
    Queued --> Discarded : caller stopped waiting
    Queued --> Expired : deadline passed
    Queued --> Running
    Running --> Done
    Running --> Panicked
```

**Order.** Interactive before bulk before background, except that after
`bulk_every` (8) interactive jobs taken while bulk work waits, one bulk job
goes next. Within a class, keys take turns, one job each.

**Admission.** At most `max_jobs` jobs (64 per thread by default) wait or
run, optionally also a maximum total cost.

```mermaid
flowchart TD
    s["new job of key K"] --> a{"K at its own job limit?"}
    a -- yes --> o["refuse: overloaded"]
    a -- no --> b{"others hold work and K is past the floor and an equal share?"}
    b -- yes --> t["refuse: throttled"]
    b -- no --> c{"global bound reached?"}
    c -- no --> ok["queue it"]
    c -- yes --> d{"K within its small slice of the overflow?"}
    d -- yes --> ok
    d -- no --> o
```

"Past an equal share" means `mine_after * active_keys > total + cost`. The
comparison is exact integer arithmetic, so two keys cannot take turns
ratcheting past each other. A key alone is never over its share. The
overflow above the global bounds, up to twice them, exists so that one
client that filled the queue cannot lock out a newcomer.

**Keys** are keyed hashes of names or addresses (`ComputePool::key_of`), so a
client cannot choose a key that collides with another. The gateway uses the
client address, with IPv6 reduced to its /64.

**Cheap submission.** The submitter is a connection thread and must not wait.
Global bounds are checked on atomic counters, each written by one side and on
its own cache line. Per-key rules are checked under the scheduler lock only
if it is free; otherwise the job goes into a bounded lock-free inbox that the
next worker admits. Workers sleep by parking and are woken only while more
jobs wait than workers are already looking for work.

**Failure.** A panicking job is caught and reported as refused; the worker
survives. At shutdown queued jobs are answered `shutdown`.

**What the gateway uses today** (`compute::Offload`): class interactive, cost
in bytes, client key, no deadline, inline below `edge.waf_offload_bytes`.
Three modules label the work: `waf`, `decode`, `check`. The bulk and
background classes and per-module placement thresholds are available but
unused.

### Lanes and gathering

A lane is a set of threads reserved for one module, looping "take a batch,
run it" (`lane.rs`). `round_robin_gather` picks at most N items and at most a
total cost, keys in turn across batches, always at least one item.
`GatherQueue` adds classes, fair shares, deadlines and cancellation for
modules without their own rules; the classifier has its own queue and shares
the gathering function.

### The bounded cache (S3-FIFO)

`wafi_common::cache::Cache` is bounded by total weight (for example bytes)
with a lifetime per entry. S3-FIFO is a simple eviction policy that keeps
entries used more than once over entries used once.

```mermaid
flowchart LR
    new["new entry"] --> g{"evicted lately? (ghost)"}
    g -- no --> s["small queue (about a tenth)"]
    g -- yes --> m["main queue"]
    s -->|"oldest, used since joining"| m
    s -->|"oldest, unused"| x["evicted, hash kept as ghost"]
    m -->|"oldest, used: one use less"| m
    m -->|"oldest, unused"| x2["evicted"]
```

Lookups take only a shard's read lock and count uses with one atomic byte.
There are eight shards per CPU. Lifetimes are checked against a coarse clock
updated every 2 ms, so an entry may live up to one tick too long, never too
short. Hashing is keyed and random per map. Users include the response cache,
rate-limit tables, WAF collections and the LLM answer cache.

### Other structures

- **`ShardedMap`**: a hash map split into locked shards for per-client
  state (bans, limits, reputation, connection tracking). Holding a reference
  into a shard while writing to the same shard deadlocks.
- **`Current<T>`**: a value replaced as a whole, such as the policy. Each
  thread keeps its own handle and checks one generation number, so reading
  does not write to a shared cache line.
- **Arenas** (`arena.rs`): a request's texts go into one growing buffer
  addressed by offsets and are freed together. A budget bounds them; going
  over is an ordinary result. Arenas are reused per thread and dropped if
  they grew past 1 MiB. The WAF engine uses them.
- **`OrderedMap`**: insertion-ordered map used for WAF collections.

### CPU kernels

`simd.rs` detects instruction-set levels once (`x86-64-v2`, `v3`, `v4`,
`neon`, `portable`) without looking at CPU vendor or model. `WAFI_SIMD` can
lower the level, and tests compare every level with the portable output.

- Hex, Base64 and percent-decoding use AVX2, AVX-512 VBMI or NEON for whole
  blocks and plain code for the rest.
- `find` searches a byte or string a vector at a time. A substring search
  keys on the two rarest bytes and falls back to Knuth-Morris-Pratt when
  checks exceed a budget, so hostile input stays linear.
- `multi_literal` is an Aho-Corasick automaton turned into a DFA, which lets
  the WAF skip rules whose required strings are absent. Large sets that would
  exceed the DFA budget keep deeper states as a slower, smaller NFA.
- SHA-256 uses the CPU's SHA instructions where present.

Apart from these kernels the crates use little `unsafe`: `wafi-runtime`
forbids it, and `wafi-common` denies it except in named modules.

### Parsers of untrusted input

All are bounded and refuse rather than guess. Examples: YAML refuses
multiple documents and unusual tags, caps nesting at 128, nodes at one
million and alias expansion at 64 MiB; the MaxMind reader checks every
offset; the tar reader refuses sparse entries; the JSON Schema compiler
follows drafts 4 to 2020-12.

The crate also contains a safe zstd decoder that the gateway does not use:
libzstd is faster. It is kept, with its tests, until it wins.

### `wafi-mem` and the allocator

Static builds link musl, whose `memcpy`, `memset` and `memcmp` are slow for
the sizes a proxy handles. `wafi-mem` defines them for x86-64 musl builds
only: overlapping vector loads and stores up to 128 bytes (every load before
any store, so overlap is safe), 64-byte blocks above, and `rep movsb` or
`rep stosb` from 2 KiB for disjoint regions. Tests place regions against
guard pages. `wafi-gateway mem-check` reports whether a binary uses them. The
gateway binaries also use the mimalloc allocator and return freed memory to
the system after start-up.

## 6. Configuration

`[edge]` in gateway.toml:

| Setting | Default | Meaning |
| --- | --- | --- |
| `per_core_runtime` | true | one runtime per CPU |
| `waf_offload_bytes` | 16 KiB | bodies at least this large go to the pool (0 keeps them inline) |
| `compute_threads` | half the CPUs | pool threads |
| `compute_max_jobs` | 64 per thread | jobs waiting or running before refusal |
| `compute_key_floor_bytes` | 1 MiB | what one client may always hold |

The pool is sized when the process starts. The classifier lane has
`max_concurrency` threads (LLM guard settings). `WAFI_SIMD` selects the
kernel level.

## 7. Observability

Metrics (prefix `wafi_gateway_`):

| Metric | Labels |
| --- | --- |
| `compute_jobs_total`, `compute_queue_seconds`, `compute_run_seconds` | module, class |
| `compute_rejected_total` | module, class, reason (overloaded, throttled, expired, panicked, shutdown) |
| `compute_waiting`, `compute_running` | class |
| `compute_lane_batches_total`, `compute_lane_items_total`, `compute_lane_run_seconds`, `compute_lane_threads`, `compute_lane_panicked_total` | module |
| `bulkhead_rejected_total` | includes requests refused because the pool was busy |

The waiting and running gauges are computed when scraped.

## 8. Testing

- `crates/wafi-runtime/tests/stress.rs`: many submitters, one flooding key,
  bounds under load, many keys.
- `crates/wafi-common/tests/it/`: security invariants (adversarial archive,
  Unicode, cache and codec cases), limits, SIMD levels against portable,
  YAML conformance, constant-time comparison timing.
- `crates/wafi-common/tests/ext_*.rs`: official suites (test262 regular
  expressions, web platform codecs and IDNA, YAML test suite).
- `tools/compare/`: differential tests against the replaced crates and
  benchmarks (`benches/runtime.rs`, `cache.rs`, `codec.rs`, `find.rs`).
- `fuzz/fuzz_targets/`: `yaml`, `json`, `codecs`, `mmdb`, `tar`, `zstd` and
  differential targets including `diff_mem`, `diff_codecs`, `diff_find`.
- `crates/wafi-mem/tests/reference.rs`: every size and alignment against byte
  loops, with guard pages.

Measured numbers are in
[component-results.md](../performance/component-results.md).

## 9. Industry comparison

| Capability | Industry | WaFi |
| --- | --- | --- |
| Where CPU-heavy work runs | nginx offloads blocking file reads to thread pools and runs WAF modules inside workers; Envoy runs filters on its worker threads | large inspections move to a bounded pool |
| Fairness between callers | Kubernetes API Priority and Fairness uses priority levels and shuffle-sharded queues | priority classes and one queue per client, cost-based shares |
| Dropping stale work | gRPC propagates deadlines; some server queues shed by queueing delay (CoDel); Envoy's adaptive concurrency filter limits by measured latency | deadlines and cancellation supported; the gateway sets no deadline, and refusal is by job count and share, not delay |
| Batching inference | vLLM and other model servers batch continuously | a fixed batch per forward pass on reserved threads |
| Cache eviction | Caffeine (W-TinyLFU), quick_cache (CLOCK-Pro), S3-FIFO | S3-FIFO |
| SIMD dispatch | simdutf and Hyperscan select kernels at run time | same approach, by instruction-set level |
| Allocation per request | nginx and Envoy use per-request pools or arenas | arenas for inspection text; general allocation elsewhere is mimalloc |

## 10. Not done yet and known limitations

- The shared result cache and cost-based placement adapters for the
  inspection framework are built and tested but no request path uses them.
- Gateway jobs carry no deadline, so a queued inspection runs even if it has
  waited a long time, unless the client has gone.
- Admission does not look at queueing delay, only job counts and shares.
- A job that has started cannot be cancelled.
- The pool is not resized while running; no NUMA or CPU pinning.
- `wafi-mem` covers x86-64 only; aarch64 static builds keep musl's functions
  (a replacement measured no gain).
- `json_schema` patterns still use the `regex` crate, which is kept.
