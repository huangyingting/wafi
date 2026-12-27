# Gateway + WAF evaluation: design

What a gateway with a WAF must get right at the same time, and how to show
it. Benchmarks usually measure one thing on one easy request: the most
requests per second on a fixed GET, or a WAF's detection rate on a payload
list. Real deployments fail where the axes meet:
- the WAF that blocks everything also blocks customers;
- the proxy that is fast on 1 KiB stalls behind one large upload;
- a rate that looks fine at the median is useless at p99;
- a parser that disagrees with the backend lets attacks through without
  looking at them.

This suite measures every engine (WaFi, nginx, HAProxy, Envoy, Caddy; with
their WAFs: ModSecurity v3, Coraza native and in WASM) on the same rigs. A
scorecard compares them on each axis and never folds them into one number.

The existing kit (docs/proxy-benchmark.md, scripts/bench/proxies) provides
the rigs, the per-engine configurations, saturation throughput, CRS corpus
accuracy and the attack runs. This suite adds the scenarios below in
`scripts/bench/eval/`.

## Principles

1. **SLO capacity, not saturation.** The headline throughput is the highest
   rate an engine sustains with p99 under a target (for instance 10 ms
   plain, 50 ms with the WAF), found by a rate sweep with wrk2, which
   corrects coordinated omission. The full latency-against-load curve is
   kept.
2. **Realistic traffic.** Requests come from a model of production:
   - browser page loads, API calls, form posts and uploads;
   - Pareto-distributed body sizes;
   - real header sets with cookies;
   - multilingual text;
   - a few percent attacks;
   - HTTP/1.1 and HTTP/2, keep-alive and new connections.
   Every engine receives the same seeded sequence.
3. **Security and speed measured together.** Every throughput figure for a
   WAF comes with its detection and false-positive figures at the same
   configuration.
4. **Hostile conditions are first-class.** Each attack is measured by what it
   does to legitimate users' SLO, and by its amplification: the defender's
   CPU seconds per attacker request or byte.
5. **Repeatable and honest.**
   - Pinned tool versions.
   - Calibrated rigs, and one rig for close results.
   - Distribution builds stated (OpenSSL versions and so on).
   - Every number traceable to raw output.
   - The scorecard also lists where WaFi does not lead.

## Axes and scenarios

### 1. Performance under realistic load

| ID | Scenario | Metric |
| --- | --- | --- |
| P1 | SLO capacity, plain proxy: production mix (1), rate sweep | max requests/s at p99 ≤ 10 ms; latency curve |
| P2 | SLO capacity, WAF at PL1 and PL2, same mix | max requests/s at p99 ≤ 50 ms; CPU µs per request |
| P3 | Head-of-line isolation: small requests at a fixed rate while 5% of the traffic is 64 KiB to 1 MiB bodies | p99 of the small requests, against P2 with no large bodies |
| P4 | Connection churn: new TLS connections a second, and session resumption | handshakes/s, resumption share |
| P5 | Many connections: 10k, 50k, 100k idle and active | memory per connection, accept latency |
| P6 | Scale-up: 1, 2, 4, 8, 16 cores (taskset, or VM sizes) | throughput per core, scaling efficiency |
| P7 | Efficiency and cost | requests per CPU-second, per GiB, US$ per billion requests at Azure Spot and list prices |
| P8 | Large objects: 1 MiB to 1 GiB, both directions, through the WAF too | CPU per GB, time to first byte, memory |

(1) The production mix: 60% browser GET with query and cookies, 20% JSON API
(about 0.5–8 KiB), 8% form POST, 5% multipart upload (Pareto, 64 KiB to
8 MiB), 5% static assets, 2% attacks from the attack corpus. Written once
as a seeded request file. Replayed with wrk2 for HTTP/1.1 and h2load for
HTTP/2, so engines see identical sequences.

### 2. WAF efficacy

| ID | Scenario | Metric |
| --- | --- | --- |
| E1 | CRS regression corpus, strict (PL4, threshold 1) and default (PL1, threshold 5) | attacks reaching the backend; benign blocked |
| E2 | GoTestWAF (Wallarm): its attack sets with encodings and placements, its true-negative set, and API styles (REST, GraphQL, gRPC, SOAP, XML-RPC) | GoTestWAF score; true-positive and true-negative rates per class |
| E3 | Real benign traffic: the production mix's legitimate requests plus a multilingual and technical corpus (code snippets, SQL in prose, Markdown, JSON with HTML, CJK and emoji) | false-positive rate per million requests |
| E4 | Detection against false-positive curve: PL1 to PL4, thresholds 5 to 20 | ROC-style points: where each engine can be tuned |
| E5 | Evasion and parser discrepancy (the WAFFLED class): the same payloads through multipart variants (boundaries, charsets, duplicate fields, quoted-printable), JSON variants (unicode escapes, duplicate keys, deep nesting, numbers as strings), encodings (double URL, overlong UTF-8, mixed case), parameter pollution, gzip request bodies, chunked bodies | detection rate per technique |
| E6 | Body-size coverage: attacks placed at 1 KiB, 64 KiB, 1 MiB and 8 MiB into a body | detected or not; what each engine's limits do (inspect, skip, reject) |

### 3. Protocol correctness and smuggling

| ID | Scenario | Metric |
| --- | --- | --- |
| C1 | h2spec (HTTP/2, RFC 9113 and HPACK) | conformance cases passed |
| C2 | Request smuggling: CL.TE, TE.CL, TE.TE with obfuscated Transfer-Encoding, H2.CL and H2.TE downgrades, CRLF injection (smuggler and custom probes against an echo backend that records raw requests) | probes the proxy forwards ambiguously (should be 0) |
| C3 | HTTP/1.1 edge cases: obs-fold, NUL and bare CR in headers, oversized header lines and counts, duplicate Host and Content-Length, absolute-form targets | rejected, normalised, or passed; differences from RFC 9112 |
| C4 | TLS (testssl.sh) | protocol and cipher grade, known vulnerabilities |

### 4. Resilience (attack.sh, extended)

The probe is legitimate traffic at a fixed rate, judged against the SLO.

| ID | Attack | Metric |
| --- | --- | --- |
| R1 | HTTP flood and TLS handshake flood (existing) | legitimate SLO kept; amplification |
| R2 | Slowloris, slow POST, **slow read** (a client that reads responses one byte at a time) | connections held; memory; legitimate SLO |
| R3 | HTTP/2: Rapid Reset, MadeYouReset, CONTINUATION, HPACK, PING and SETTINGS floods, **zero-window** stalls | same |
| R4 | WAF CPU exhaustion: many-argument bodies, deep JSON, 10,000-part multipart, gzip bombs in request bodies, ReDoS candidates | CPU per attacker request; legitimate SLO |
| R5 | Backend trouble: slow, flapping, 5xx-ing and black-holing upstreams | error rate and latency seen by clients; recovery time |

### 5. Operations

| ID | Scenario | Metric |
| --- | --- | --- |
| O1 | Configuration reload under load | dropped or failed requests; latency spike |
| O2 | Rule update under load (a new CRS release) | the same, and time to take effect |
| O3 | Start-up: time to serve, and memory, with and without full CRS | seconds, MiB; rule compile time |
| O4 | Soak: 1 hour at 70% of SLO capacity | drift in p99, memory, open files |

### 6. LLM gateway (WaFi only; others have no counterpart)

| ID | Scenario | Metric |
| --- | --- | --- |
| L1 | Streaming completions through the gateway (mock upstream) | added time to first token, inter-token jitter, streams per core |
| L2 | Prompt-injection classifier | p50 and p99 latency per prompt length, prompts/s per core, verdict agreement |

## Scorecard

`eval/report.py` writes one page:
- each axis's table, with the winner of each row marked;
- a per-axis summary: wins, ties within the rig spread, losses;
- the raw-output path for every number.

Nothing is averaged across axes: a WAF that is fast because it inspects less
shows up in section 2 beside its speed.

## Order of implementation

1. P1, P2, P3 (the production mix and SLO capacity), E2 (GoTestWAF), C1
   (h2spec): the largest gaps in what is measured today.
2. E5 and E6 (evasion and body coverage), C2 and C3 (smuggling), R2 slow
   read and R4 (WAF exhaustion).
3. P4 to P8, E3 and E4, O1 to O4, R5, L1 and L2.

Each scenario is a script with a fixed seed and pinned tools. `eval/all.sh`
runs every scenario on the rigs scripts/bench/proxies creates.

## Running it

The scripts are in `scripts/bench/eval/`. They use the rigs of
`scripts/bench/proxies` (`RIG=n`, default 7; created with `up.sh` and
installed with `setup.sh`) and start a deallocated rig themselves. Results
go to `$OUT` (default `~/wafi-work/reports/eval/<date>`), one JSON-lines
file per scenario.

```bash
scripts/bench/eval/all.sh                         # everything, then $OUT/scorecard.md (about 2.5 hours)
scripts/bench/eval/all.sh gotestwaf evasion       # some scenarios
PLAIN="wafi nginx" WAF="wafi-waf nginx-waf" scripts/bench/eval/all.sh slo
python3 scripts/bench/eval/report.py "$OUT"       # the scorecard again
```

| Scenario | Script | Status |
| --- | --- | --- |
| production mix | `mix.py` (seeded; wrk2 script, h2load URI list, labelled request list), `mixcheck.py` | done |
| P1/P2 SLO capacity | `slo.sh` | done (HTTP/1.1; the HTTP/2 mix replay is the next step) |
| P3 head-of-line isolation | `hol.sh` | done |
| P4, P5, P8 handshakes, many connections, large objects | `scripts/bench/proxies/run.sh` (plain, extreme) | covered by the proxy kit |
| P6 scale-up | `scale.sh` | done: one vCPU, one vCPU on each physical core, then every vCPU, from the proxy's topology. Efficiency is over physical cores; hyperthreading is reported as its own gain. On a D4s_v5 (2 cores, 2 threads each) WaFi and nginx scale 0.95–0.98 over cores and gain 1.31× from hyperthreading. A first version counted vCPUs 0-1, one shared core, as "2 cores", and read hyperthreading's yield as poor scaling. |
| P7 cost | `report.py` | done: the scorecard prices SLO capacity at the run's Azure Spot and list prices |
| E1 CRS corpus | `scripts/bench/proxies/accuracy.sh` | covered by the proxy kit |
| E2 GoTestWAF | `gotestwaf.sh` | done |
| E3 real benign traffic | `verdicts.sh` (the mix) | done; a larger technical/multilingual corpus is to do |
| E4 paranoia-level curves | `paranoia.sh` | done |
| E5/E6 evasion and body coverage | `evasion.py`, `evasion.sh` | done |
| C1 h2spec | `h2spec.sh` | done |
| C2/C3 smuggling and edge cases | `recorder.py`, `smuggle.py`, `smuggle.sh` | done |
| C4 TLS | — | to do (testssl.sh) |
| R1/R3 floods, HTTP/2 abuse | `scripts/bench/proxies/attack.sh` | covered by the proxy kit |
| R2 slow read, R4 WAF exhaustion | `exhaust.py`, `exhaust.sh` | done |
| R5 backend trouble | — | to do |
| O1 reload under load, O3 start-up | `ops.sh` | done (Envoy and Caddy: no reload path in the bench setup) |
| O2 rule update, O4 soak | — | to do |
| L1 LLM streaming | `llm.sh`, `llm.py` (`UNIQUE=1`: a different prompt each time) | done |
| L2 prompt classifier | `classifier.sh` (wafi-guard's `latency` example, then `llm.sh` with the classifier on) | done |

### LLM gateway results (2026-12-27, rig 5: Xeon 8370C, 4 vCPU)

L1, streamed completions (mock backend: 50 ms to the first token, then 200
tokens a second, 64 tokens; each completion on a new TLS connection), with
the stream read in the client's connection (`994dfa3`):

| Streams | CPU | Tokens/s | First token p50 / p99 (direct: 52 / 53–70 ms) | Gap p99 |
| ---: | ---: | ---: | ---: | ---: |
| 500 | 2.14 cores (29 µs a token) | 72k | 52 / 61 ms | 8.5 ms |
| 1,000 | 3.83 | 137k | 58 / 80 ms | 13.2 ms |
| 2,000 | 3.97 (saturated) | 225k | 126 / 208 ms | 71 ms |

Before that change: 33 µs a token at 500 streams, and 182k tokens/s with
246 / 367 ms to the first token at 2,000. What a token still costs is mostly
the kernel: one read from the backend and one TLS write to the client (system
calls are 42% of the CPU).

L2, the prompt-injection classifier (protectai/deberta-v3-base-prompt-injection-v2,
wafi-guard, 4 threads, nothing else running):

| Prompt tokens | f16 p50 / p99 | int8 p50 / p99 |
| ---: | ---: | ---: |
| 32 | 30 / 72 ms | 21 / 44 ms |
| 128 | 106 / 109 ms | 72 / 75 ms |
| 512 | 540 / 724 ms | 422 / 431 ms |
| 1,024 | 1.09 / 1.10 s | 0.82 / 0.84 s |
| 2,048 | 2.43 / 2.87 s | 1.71 / 2.05 s |
| 64-token prompts a second, one core | 10.2 | 14.9 |

bf16 is f16 on this CPU, which has no bf16 instructions. In the gateway (the
defaults: 2 threads, 2 batches of up to 8, 3 s timeout, fail open; every
prompt different, so the cache never answers), streams with the classifier
on:

| Streams | Off: completions/s, first token p50 | On (f16) | On (int8) |
| ---: | ---: | ---: | ---: |
| 10 | 23/s, 52 ms | 20/s, 98 ms (p99 363) | 21/s, 80 ms (p99 178) |
| 50 | 115/s, 52 ms | 39/s, 913 ms | 56/s, 511 ms |
| 200 | 450/s, 52 ms | 65/s, 3.05 s (verdicts time out and pass) | |

Scoring runs on its own threads and is awaited: the token gaps of streams
already running stay as without it (p99 about 8 ms). Its capacity, about 40
short prompts a second with the defaults, bounds the rate of new completions.
Raising the classifier's thread pool to use all four cores (90% CPU instead of
55%) gave 41 instead of 39 a second: a short prompt costs about 25 ms of a
core, and more threads on one small batch do not shorten it. int8 is the
lever, where its verdict changes are acceptable (docs/gateway.md).

Since then (same rig, both builds measured in one session, block mode, every
prompt different), completions a second and first token p50 / p99:

| Streams | f16 before | f16 after | int8 before | int8 after |
| ---: | ---: | ---: | ---: | ---: |
| 10 | 19/s, 103 / 1,204 ms | 20/s, 94 / 310 ms | 21/s, 79 / 218 ms | 21/s, 76 / 182 ms |
| 50 | 41/s, 805 / 1,316 ms | 41/s, 808 / 1,305 ms | 55/s, 513 / 968 ms | 67/s, 343 / 702 ms |
| 200 | 65/s, 3,053 / 3,058 ms | 177/s, 52.5 / 3,055 ms | 67/s, 3,049 / 3,056 ms | 76/s, 2,575 / 3,053 ms |

- int8 activations are now quantized in vector registers (about 10% faster
  int8 scoring).
- A text that could not be scored within the timeout gets no verdict at
  once, instead of after 3 s, so at 200 f16 streams the requests the model
  cannot reach pass straight away (fail open, as before) rather than each
  waiting out the timeout. The model still scores about 40 prompts a second.
- Batching across requests is compute-bound on this CPU (1.1–1.2×), and
  stronger on AMX (1.3–1.45×): docs/gateway.md, "Capacity".

Notes:
- **Engine switching.** `bench-proxy` stops every engine and waits for :443
  to be free before starting the next; a leftover engine sharing the port
  (reuseport) would otherwise take part of the next one's traffic.
- **Tool fixes.** go-ftw's cloud mode (proxy kit, `go-ftw-cloud.patch`);
  GoTestWAF panics on a random delay of 0 (1 ms is used); h2spec's release
  binary offers only TLS 1.2 (it is rebuilt with a current Go).
- **Security findings.** A scenario that finds a weakness in WaFi records it
  outside the repository until the fix is pushed (the public-repo rule,
  AGENTS.md §5).
