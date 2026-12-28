# Performance architecture: from a WAF proxy to a platform

Where WaFi's performance comes from today, what breaks when CPU-heavy
modules arrive (API gateway, LLM gateway, the semantic engine, an AI WAF),
and the two framework layers that make every module fast in the same way.
Measured basis: docs/proxy-comparison.md (2026-12-28) and
docs/flamegraphs/README.md. Tracking: the issue "Performance framework:
wafi-runtime and wafi-inspect".

## 1. What is already right

| Area | How | Measured |
| --- | --- | --- |
| execution | one single-threaded runtime per core, SO_REUSEPORT sockets, a connection never leaves its core | plain proxying is 53–67% kernel; WaFi's own code 6–12% |
| protocols | own HTTP/1.1, /2, /3 (docs/http-architecture.md): zero-copy fields, pooled buffers, one rule set | ahead of nginx; h2spec 0 failures |
| WAF | prepared rule states, literal prefilter, byte profiles, a cross-request verdict cache, linear-time automata, large bodies on a WAF pool | 5–15× libmodsecurity's throughput |
| TLS | rustls + aws-lc, session resumption | half of nginx's CPU a handshake |
| configuration | compiled into immutable snapshots, swapped atomically | 0 failed requests across reloads |

This stays. Plain proxying is bounded by the kernel, and the request path
is already ours.

## 2. What breaks with CPU-heavy modules

The coming modules spend CPU per request, not I/O: a semantic analysis of
every value, an ML score, schema validation of large bodies, token
accounting and guard classification of LLM traffic. Today each module
brings its own machinery for that:
- the WAF: `waf_pool` and `edge.waf_offload_bytes`;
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
- **One verdict.** Findings from every stage combine into one decision
  (score and tiers, as #114), one audit record and one metric family.

## 5. How the planned modules sit on it

| Module | Uses | Adds |
| --- | --- | --- |
| API gateway | routing, auth and rate limits (exist); schema validation as a stage | response caching and request/response transforms as stages; cluster-wide limits through the own Redis client |
| LLM gateway | streaming stages, per-key fairness, deadlines | token accounting and quotas; a semantic cache (reuse answers to equivalent prompts, bounded and per tenant); routing by model, cost and load |
| semantic engine | the shared IR (no second decoding), the result cache, cascades | per-language analysers (docs/waf-semantic-engine.md) as stages with per-value budgets |
| AI WAF | cascades (the model sees only undecided requests), the compute pool, deadlines | **dynamic micro-batching** across requests within a latency budget; per-CPU kernels (AVX-512, AMX: wafi-guard's); small or distilled models aiming at under 1 ms per decision; frozen weights, no online learning |

## 6. The network side (the kernel's share)

- **HTTP/3:** confirm UDP GSO/GRO and batched receive (`recvmmsg`) are on in
  quinn's socket path; UDP costs the kernel more than TCP.
- **Large bodies:** forward without user-space copies (splice) when no
  stage needs the bytes.
- **kTLS:** only where the NIC offloads TLS (measured as a loss on Azure,
  performance-tuning.md §22).
- **Memory per idle TLS connection:** 17 KiB against nginx's 15 KiB (#120).

## 7. Order of work

1. `wafi-runtime`: the compute pool, placement and admission; move the WAF
   pool, the classifier's queue and decompression onto it with no
   regression (instructions per request, the rig's WAF and LLM scenarios).
2. `wafi-runtime`: the per-request arena and the shared result cache.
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

Every step lands with its tests, its fuzz targets where it parses input,
and before/after numbers on the build VM and the rig.
