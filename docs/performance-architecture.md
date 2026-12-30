# Performance architecture: from a WAF proxy to a platform

Where WaFi's performance comes from today, what breaks when CPU-heavy
modules arrive (API gateway, LLM gateway, the semantic engine, an AI WAF),
and the two framework layers that make every module fast in the same way.
Measured basis: docs/proxy-benchmark-results.md (2026-12-28) and
docs/flamegraphs/README.md. Tracking: #138 (steps 1–4 of §7, done and closed 2026-12-28) and #140
(the platform follow-ups).

## 1. What is already right

| Area | How | Measured |
| --- | --- | --- |
| execution | one single-threaded runtime per core, SO_REUSEPORT sockets, a connection never leaves its core | plain proxying is 53–67% kernel; WaFi's own code 6–12% |
| protocols | own HTTP/1.1, /2, /3 (docs/http-architecture.md): zero-copy fields, pooled buffers, one rule set | ahead of nginx; h2spec 0 failures |
| WAF | prepared rule states, literal prefilter, byte profiles, a cross-request verdict cache, linear-time automata, large bodies on the compute pool (§8) | 5–15× libmodsecurity's throughput |
| TLS | rustls + aws-lc, session resumption | half of nginx's CPU a handshake |
| configuration | compiled into immutable snapshots, swapped atomically | 0 failed requests across reloads |

This stays. Plain proxying is bounded by the kernel, and the request path
is already ours.

## 2. What breaks with CPU-heavy modules

The coming modules spend CPU per request, not I/O: a semantic analysis of
every value, an ML score, schema validation of large bodies, token
accounting and guard classification of LLM traffic. Today each module
brings its own machinery for that:
- the WAF: `waf_pool` and `edge.waf_offload_bytes` (now the compute pool, see §8);
- the prompt-injection classifier: its own queue with per-key fairness;
- body decompression: a borrowed slot on the WAF pool.

Three problems follow:
1. **Several pools and queues.** Each estimates its own costs, has its own
   fairness and its own overload answer. The CPU has no single scheduler,
   and one module's flood starves another without anybody deciding it.
2. **The same bytes are parsed again and again.** The WAF parses a body
   into arguments, decodes them, profiles their bytes and caches verdicts.
   All of that lives inside `wafi-modsec` (`ValueCache`). Schema validation,
   the semantic engine, an ML scorer and the LLM guard would each parse
   the same JSON once more.
3. **Buffered, not streamed.** Bodies are inspected once complete. That
   bounds memory with limits, but LLM responses (SSE) and large uploads
   need inspection as the bytes arrive.

## 3. Layer one: `wafi-runtime`, one compute scheduler

A crate every module uses for CPU work, between the per-core I/O runtimes
and the modules.

- **One compute pool** (work-stealing threads, sized from the cores and
  configurable) replaces the WAF pool, the classifier's queue and the
  decompression slot.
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
  module, not guessed (`edge.waf_offload_bytes` today, for the WAF only).
- **A per-request arena.** A request's analysis data is allocated in one
  region, freed at once at the end (allocation is 6–10% of a WAF request
  on the flame graphs). Bounded by a per-request memory budget; over
  budget is an outcome, not an allocation failure.
- **A result cache shared by stages.** The WAF's cross-request verdict
  cache generalised: keyed by a keyed hash of the normalised value and the
  stage's version, bounded (S3-FIFO from wafi-common), never trusting a
  hit from another configuration snapshot.
- **Measurement built in.** Queue time, run time and cost per module and
  class, as metrics. The callgrind gates and rig scenarios cover the
  scheduler like any other code.

## 4. Layer two: `wafi-inspect`, parse once, inspect in stages

- **A request analysis model (the inspection IR).** One parse of the
  request into an argument tree: query, form, JSON, XML and multipart
  fields, headers, cookies. Each value carries:
  - its decoded variants, with the decoding path that produced each
    (docs/waf-semantic-engine.md step 1);
  - its byte profile and prefilter marks;
  - its source position.
  The IR is built lazily, as stages ask, and shared by all of them. It
  lifts what `wafi-modsec`'s `ValueCache` does today into a layer of its
  own, as `wafi-http-types` did for HTTP messages.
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
  nothing (performance-practices.md §4 item 8).
- **Streaming.** Stages that can work incrementally get the body in chunks
  with bounded state: SSE events of an LLM response, multipart parts,
  NDJSON lines. Stages that cannot are given a buffered body within the
  limits, as now.
- **Precedence, and checks that decide.** Stages carry a precedence;
  cost orders stages only within one, so which stage's decision wins never
  depends on costs. Besides scoring stages there are deciding checks that
  may await and answer with the caller's own response (§10).
- **One verdict.** Findings from every stage combine into one decision
  (score and tiers, as #114), one audit record and one metric family.

## 5. How the planned modules sit on it

| Module | Uses | Adds |
| --- | --- | --- |
| API gateway | routing, auth and rate limits (exist); schema validation as a stage | response caching and request/response transforms as stages; cluster-wide limits through the own Redis client |
| LLM gateway | streaming stages, per-key fairness, deadlines | token accounting and quotas; a semantic cache (reuse answers to equivalent prompts, bounded and per tenant); routing by model, cost and load |
| semantic engine | the shared IR (no second decoding), the result cache, cascades | per-language analysers (docs/waf-semantic-engine.md) as stages with per-value budgets |
| AI WAF | cascades (the model sees only undecided requests), the compute pool, deadlines | **dynamic micro-batching** across requests within a latency budget; per-CPU kernels (AVX-512, AMX: wafi-classifier's); small or distilled models aiming at under 1 ms per decision; frozen weights, no online learning |

## 6. The network side (the kernel's share)

- **HTTP/3:** confirm UDP GSO/GRO and batched receive (`recvmmsg`) are on in
  quinn's socket path; UDP costs the kernel more than TCP.
- **Large bodies:** forward without user-space copies (splice) when no
  stage needs the bytes.
- **kTLS:** only where the NIC offloads TLS (measured as a loss on Azure,
  performance-tuning.md §22).
- **Memory per idle TLS connection:** 17 KiB against nginx's 15 KiB, now
  8.1–8.6 KiB: TLS on rustls's unbuffered API, buffers given back when idle
  (#120, 2026-12-29).

## 7. Order of work

1. `wafi-runtime`: the compute pool, placement and admission; move the WAF
   pool, the classifier's queue and decompression onto it with no
   regression (instructions per request, the rig's WAF and LLM scenarios).
2. `wafi-runtime`: the per-request arena and the shared result cache.
   The arena is `wafi_common::arena` (re-exported by `wafi-runtime`),
   so the WAF engine uses it without the pool: a transaction keeps its
   matches' texts in a `TextArena` (docs/component-results.md, the WAF
   engine's eighth round).
3. `wafi-inspect`: the IR and the stage interface. The WAF engine
   (`wafi-modsec`) reads its values through the IR, behind its existing
   API, then its `ValueCache` folds into the IR. The rules' verdicts must
   stay identical: CRS corpus, ModSecurity suites and the differential
   tests.
4. Cascades and streaming stages; the LLM response guard as the first
   streaming stage.
5. The semantic engine, phase 1 (SQL, lookups, paths), as the first stage
   built on the framework, then phases 2 and 3.
6. The AI WAF scorer with micro-batching. LLM gateway additions: token
   quotas, semantic cache, routing. API gateway stages: response cache,
   transforms.
7. The network items of section 6.

**Status (2026-12-28):** steps 1–4 are done (§8–§10). Steps 5–7 have
not started; the owner deferred the AI WAF and the LLM gateway additions
(#140).

Every step lands with its tests, its fuzz targets where it parses input,
and before/after numbers on the build VM and the rig.

## 8. `wafi-runtime` (built, 2026-12-28)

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

**Pool.**
- **Priorities:** interactive, then bulk (one bulk job after every
  `bulk_every` interactive jobs while bulk waits), then background.
- **Fair share per key** within a class: keys in turn, and the
  classifier's rule generalised to cost.
- **Bounded admission,** with room past the bounds for keys within their
  share, up to twice the bounds.
- **Deadlines; abandoned jobs** (whose caller dropped the future) are not
  run.
- **Metrics per module and class.**
- **Off the submitter's path** (how, in the `pool` module's documentation):
  - admission without waiting for the workers' lock (a lock-free inbox when
    it is busy);
  - counts each written by one side on its own cache line;
  - workers woken only while more jobs wait than workers look for work,
    parked and unparked with no lock held.

**Measured** (tools/compare `benches/runtime.rs`, 48-core build VM; the
pools have 24 threads each):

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

`wafi-core/src/compute.rs` holds one `ComputePool` per process, configured
by `[edge] compute_threads`, `compute_max_jobs` and
`compute_key_floor_bytes` (docs/gateway.md). It replaces `waf_pool`.

- **Modules:**
  - `waf`: request and response bodies, WebSocket messages, and the LLM
    proxy's prompts;
  - `decode`: Content-Encoding;
  - `check`: the API-description checks (their JSON Schemas).
- **Placement is unchanged:** `edge.waf_offload_bytes`, and decoding always
  runs off the core.
- **Fairness:** jobs are interactive and keyed by the client address. A
  client over its share while others wait is refused like a full pool:
  503 in block mode, passed in detect mode.
- **Refusal counts:** the edge counts the requests its HTTP servers refuse,
  by kind, in `rejected_total{reason="http_<kind>"}`, with one label set
  for HTTP/1.1, /2 and /3.

Measured before (189c2db) and after.

Instructions per request (callgrind, build VM):

| Mode | Before | After | Change |
| --- | ---: | ---: | ---: |
| plain | 48,862 | 48,831 | −0.06% |
| waf-get | 537,547 | 537,971 | +0.08% |
| waf-sites | 571,027 | 575,962 | +0.86% |
| waf-large (a 19 KB form, inspected off the core) | 18,038,675 | 18,008,998 | −0.16% |

Rig 4 (D4s_v5), the same binary build with only the migration differing:

| Scenario | Before | After |
| --- | ---: | ---: |
| SLO capacity with the WAF, p99 ≤ 50 ms | 6,163/s | 7,703/s |
| small requests' p99 alone, beside large bodies (HOL) | 2.66, 2.81 ms | 2.57, 2.84 ms |
| exhaust: legitimate requests served (all 7 attacks) | 100/s, 0 failed | 100/s, 0 failed |
| exhaust: legitimate p99, deep-json, many-cookies | 9.6, 15.8 ms | 11.2, 17.3 ms |
| LLM streams: TTFT p99 at 100 and 1,000 streams | 56.7, 91.8 ms | 59.3, 86.5 ms |

- The SLO step up is one step of the rate grid. A single run on one rig
  does not establish an improvement; it does rule out a regression.
- The deep-json and many-cookies p99 move inside their run-to-run spread.
  The 2026-12-28 scorecard had 9.1 and 12.3 ms.
- The 4,000-stream LLM row fails on both, because the rig saturates (#121).

**The prompt-injection classifier: on a reserved lane (§8.2).** It
could not move as plain pool jobs: it batches across requests, decides
admission from its own workers, and needs capacity no other module can
take (with `fail_open = true`, a WAF flood delaying its batches past
`timeout_ms` would let prompts through unchecked). Its threads are now a
lane of the pool, reserved for it.

### 8.2 Reserved lanes and batch gathering (2026-12-28)

`wafi_runtime::lane`: threads of the pool reserved for one module, each
looping "gather a batch, run it, answer each item".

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
  batch no longer costs the module a thread.

**The classifier on it.** `injection_model.rs` keeps its queue, its
admission (per-key share with `client_floor_windows`, `Throttled` never let
through by `fail_open`, the drain-time prediction from its per-window
average, deduplication, and per-request accounting) and its batch policy
(`pick_round_robin`, which now calls `round_robin_gather`). Its scoring
threads are a lane of `max_concurrency` threads (the setting is
unchanged). All its tests pass unchanged. A new test,
`a_waf_flood_on_the_shared_pool_does_not_time_prompts_out`, fills every
shared thread of the pool with 1.5 s WAF jobs; six prompts are all scored
within 1 s.

Scheduling before (a1bcf4/af100e9, dedicated threads) and after (lane),
with a fake scorer of fixed cost (1 ms a batch plus 0.25 ms a text):
32 clients send 40 prompts each, `max_concurrency` 2, `max_batch` 16, on
the 48-core build VM. Three runs of three rounds each; there is no model
on the build VM, so this compares scheduling, not inference.

| | texts/s | p50 | p99 |
| --- | ---: | ---: | ---: |
| before | 5,002–5,254 | 6.14–6.17 ms | 7.2–10.7 ms |
| after | 4,889–5,264 | 6.07–6.18 ms | 6.9–15.6 ms |

The two are equal within the runs' spread. Each side's highest p99 is a
first round, where the threads are cold.

## 9. `wafi-inspect` (built, 2026-12-28)

`crates/wafi-inspect`: the IR, the stages, and the request model's parsers,
which the WAF engine (wafi-modsec) reads through since 2026-12-28.

**The IR** (`ir`): `Ir::new(config, &request)` borrows the request and
parses nothing until asked.
- `values()` lists every value: `ARGS` in the WAF's order (query, then
  body), cookies, headers. Each value is a borrowed view (name, text,
  source, index) over the parsed model; it copies nothing.
- Per value and on first use: `decoded(budget)`, the decoded variants
  (URL, double URL, HTML entities, `\u`/`\x` escapes, base64 and hex runs,
  JSON or XML inside a value, gzip and zip), each with its decoding path,
  within depth, size and time budgets. Also `profile()` (byte classes) and
  128 prefilter mark bits any stage can set and read. These caches are
  allocated for all values only when a stage first uses one.
- The body processor is chosen and the body routed exactly as
  wafi-modsec's transaction does: every `Content-Type` header split on
  unquoted commas, multipart anywhere first, then XML, JSON, urlencoded,
  NDJSON (an extra the WAF has none of). Ambiguous or malformed headers
  are a body error (`content_type_ambiguous()`).
- **One copy of the parsers** (`src/model`, `src/bytes.rs`, `src/xml.rs`):
  wafi-modsec's request model (`variables/request.rs`, `json.rs`,
  `multipart.rs`, `budget.rs`, `uploads.rs`, `HashMapCollection`, `xml.rs`,
  `bytes.rs`, and the transaction's Content-Type helpers) moved here with
  `git mv` on 2026-12-28 (until then `src/v3` held a temporary copy). The WAF
  engine re-exports them at their old paths and reads its arguments through
  them; wafi-modsec depends on this crate. Their Apache-2.0 origin
  (zentinel-modsec) is in the crate's NOTICE.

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
by `StageKey`; the gateway wires them (§10).

**Proof that the IR sees what the WAF sees.** Until the move,
`tests/differential.rs` compared the copy with wafi-modsec's own parsers
(3,000 generated bodies and 28,200 mutated edge cases under five
configurations, the CRS corpus and the ModSecurity suite; all identical).
With one copy, `crates/wafi-modsec/tests/inspect_wiring.rs` checks that both
read paths stay wired to it: on the 3,000 generated bodies under the five
configurations, the IR's argument list equals the transaction's `ARGS`
(names, values, order: `Transaction::arguments`) with the same body error,
and both choose the same body processor for 160 Content-Type shapes.

**Cost** (`tools/compare/benches/inspect.rs`, callgrind on the build VM,
portable path, instructions per request on the WAF fixtures):
- **IR:** building the IR and listing its values.
- **Transaction:** a rule-less wafi-modsec transaction through the body
  phase, which is today's extraction as the WAF runs it.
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

`crates/wafi-core/src/inspect_runtime.rs` implements wafi-inspect's integration
traits on wafi-runtime. wafi-core is the one crate that depends on both, so
wafi-inspect stays free of the gateway:

- **`RuntimePlacer`** (`sched::Placer`): work of `edge.waf_offload_bytes` or
  more goes to the compute pool, smaller work runs inline, and 0 keeps
  everything inline. This is the rule `compute::Offload` applies to the
  WAF, decoding and the body checks. A module may have its own threshold.
- **`RuntimeCache`** (`sched::ResultCache`): wafi-runtime's bounded,
  snapshot-scoped result cache. Stage ids map to numbers in order of first
  use, so two stages never share entries. The trait's `get`/`put` now
  receive the value bytes, because the runtime cache keys by the whole
  value: a hash collision can never answer for another value.

### The request-body checks as a pipeline (final state)

`site_proxy.rs`'s three request-body checks run as a
[`wafi_inspect::Pipeline`](../crates/wafi-inspect/src/pipeline.rs): each is
a `Check` (`BodyCheck`) that says whether it is configured for the request,
its precedence, and decides with a typed answer.

| Precedence | Check | Configured when | Decides |
| --- | --- | --- | --- |
| 0 | WAF body phase | the site's WAF is on (with no body read: only if the edge guard left the body phase pending) | `Refuse`: the WAF's denial, `rejected:waf` |
| 1 | antivirus (`scan_uploads`) | a body was read and is scannable | `Refuse`: 403 `rejected:malware`, or 503 when unavailable and not failing open |
| 2 | API description (`[sites."<host>".api]`, its JSON Schemas) | the operation has a body description | `Note`: acted on after the rest (refused in block mode, recorded in detect mode) |

(A fourth, the policy's per-route `schemas`, at precedence 1, was removed
2026-12-30: the API description covers it.)

**What wafi-inspect gained for it** (§4 refined):
- **Precedence classes.** `Stage::precedence()` and `Check::precedence()`.
  Both the scoring `Cascade` and the deciding `Pipeline` order by
  precedence, then cost, then declaration order. So cost never changes
  which stage's decision wins: when two checks would refuse, the
  higher-precedence one's response, audit event and log outcome answer.
  The gateway's precedence is the order it has always used (the owner's
  decision, 2026-12-28).
- **Checks that decide and may await.** `Check<C>` returns a
  `Decision`: `Allow`, `Refuse(R)` (the caller's answer; the rest do not
  run), `Note(R)` (acted on after the rest), or `Findings` (scored by the
  `VerdictPolicy`; a blocking score ends the run). `check` is async (`impl
  Future + Send`): the antivirus awaits clamd, the others await their
  compute-pool placement.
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
  where it was made: `ctl:requestBodyProcessor`, `ctl:requestBodyAccess`,
  the limits and their actions, body errors, `MULTIPART_*` flags,
  `SecUpload*` file writes, XML documents for `XML:` targets. So the WAF's
  verdicts cannot drift, and the security machine's parser fixes keep one
  call path.
- `crates/wafi-modsec/tests/inspect_wiring.rs` checks, for 3,000 generated
  bodies under 5 configurations, that an IR adopting the transaction's
  model lists the same values (source, name, text) and body error as the
  IR's own parse.
- **No gateway check reads the IR yet**, so the gateway does not build one
  (and pays nothing). The first check that does (the semantic engine,
  docs/waf-semantic-engine.md) takes the WAF transaction's model at the WAF
  check.
- The API-description checks (their JSON Schemas) stay on their own readers.
  The IR holds ModSecurity's flattened arguments, not a JSON document;
  the schema validator reads numbers exactly from the document itself.
  Feeding them from the IR would change results.
- **Not moved: the WAF's request-header phase.** It runs in the edge guard
  before the body is read, so it can refuse without reading one. It is a
  separate point in the request, not a stage of the body pipeline.
- **Found while doing this: a second parse that remains.** The response
  phases (`Waf::check_response`) replay phases 1 and 2, re-parsing the
  request body, when response inspection is on. Keeping the body-phase
  transaction (or its model) for the response would remove it; recorded on
  #138.

**Proof of identity**: an old (`5047ae5`) and a new gateway side by side,
same configuration (CRS 4.32 with the body checks; a JSON-Schema site).

| Compared | What | Result |
| --- | --- | --- |
| responses | status line and body hash of 33,900 requests: BlazeHTTP's 33,877 samples, the WAF fixtures, and schema, empty, no-body, large and offloaded bodies | identical (28,244 × 200, 5,429 × 403, 227 × 400) |
| request log | 39,326 lines (the requests above, then the CRS regression corpus through go-ftw), ids and timings removed | identical, incl. outcome and the WAF's matched rule |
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
- **Splitter bug found and fixed in the comparison.** The `Splitter`'s SSE
  framing knew only `\r\n\r\n`, `\n\n` and `\r\r` as the end of an event,
  so mixed terminators (`\r\n\n`, `\n\r\n`), which WHATWG and
  `SseProcessor` accept, merged events. It also rescanned its pending
  bytes on every push.
  - It now follows WHATWG (CRLF, LF or CR), and its search resumes where
    it stopped.
  - Tests: every pair of terminators, cut at every byte, gives the same
    events; a 10,000-line event is scanned once.
