# Proxy benchmark results: WaFi against nginx, HAProxy, Envoy and Caddy

The headline results of the full evaluation runs, and why WaFi's numbers
come out as they do. It is for readers who want the current standing of
WaFi against the mainstream reverse proxies and WAFs without reading every
scenario.

- The latest proxy comparison is **v0.2.0, 2027-01-01**: [the current
  results](#current-v020-the-proxy-comparison-of-2027-01-01).
- The latest full evaluation (28 scenarios) is **2026-12-29** (build
  `53cf06c`). It and earlier runs are kept under [History](#history); their
  builds predate changes described below.

Related documents: what each scenario measures, how to run it and every
scenario's detailed results: [evaluation.md](evaluation.md). How to repeat
the first proxy kit's test cases:
[benchmarks/proxy-cases.md](proxy-cases.md). The WAF engine on its
own, against libmodsecurity and Coraza:
[benchmarks/waf-engine.md](waf-engine.md).

**How to read the numbers.** Each run measures every engine of a scenario
on one *rig* (three Azure Spot VMs: a client, the proxy under test on a
D4s_v5 or D4ds_v5 with 4 vCPU Xeon Platinum 8370C, and a backend; evaluation.md,
"Where measurements run"). Rigs of the same size differ by up to about 20%,
so compare engines within a scenario, and compare runs through the
calibration rows or `report.py --compare` (evaluation.md, "Comparing two
runs"). The engines: nginx 1.24 and HAProxy 2.8 (Ubuntu 24.04's packages,
OpenSSL 3.0.13), Envoy 1.40 (release binary), Caddy 2.11 (built with
coraza-caddy); with a WAF, every engine runs OWASP CRS 4.32 at paranoia
level 1 (Envoy's Coraza WebAssembly filter carries its own CRS 4.14).

## Current: v0.2.0, the proxy comparison of 2027-01-01

The released `wafi-gateway` 0.2.0 (the x86-64 package: static musl, built
with profile-guided optimisation; checksum and attestation verified) against
nginx 1.24, HAProxy 2.8, Envoy 1.40 and Caddy 2.11, every engine on one rig
(D4ds_v5 proxy, Xeon Platinum 8370C; nginx calibration 91,356 requests/s),
30 s a measurement after 5 s of warm-up. It is the proxy comparison's
workloads, not the 28-scenario evaluation (the latest of those is
[2026-12-29](#the-evaluation-of-2026-12-29-53cf06c), under History).
Repeat it with `scripts/perf/proxies/release.sh proxies v0.2.0`. Results:
`~/wafi-work/machines/20270101-125527-5d21/`.

**Plain proxying**, requests/s (CPU µs a request):

| workload | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1, 1 KiB, 256 connections | **109,127** (37) | 81,394 (49) | 94,252 (42) | 33,149 (121) | 20,880 (189) |
| HTTP/1.1, 16 KiB | **65,583** (61) | 45,461 (88) | 45,850 (87) | 24,688 (162) | 16,126 (246) |
| new TLS connection a request, 1 KiB | **11,427** (320) | 5,656 (679) | 5,580 (715) | 7,406 (512) | 5,910 (668) |
| HTTP/2, 1 KiB, 64 connections | **126,879** (32) | 108,407 (37) | 123,926 (32) | 35,074 (114) | 13,908 (285) |

**Large and slow:** downloads of 1 and 16 MiB are limited by the network for
every engine (about 1,411 and 88 requests/s; WaFi spends the least CPU a
request). 1 MiB uploads: WaFi 1,413/s, Envoy 1,407, HAProxy 1,412, Caddy
1,409, nginx 1,246. With 10,000 connections on a 1 s upstream every engine
keeps up (8,400–8,800/s); peak memory: HAProxy 299 MiB, WaFi 370, nginx
399, Envoy 564, Caddy 1,458.

**Latency at a fixed rate** (wrk2, p99 ms):

| requests/s | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: |
| 5,000 | 2.62 | 3.05 | 2.69 | 3.06 | 3.04 |
| 20,000 | 2.78 | 2.71 | 2.77 | 6.35 | 26.5 |
| 50,000 | 3.16 | 3.29 | 3.33 | saturated at 31k | saturated at 22k |
| 80,000 | **4.44** | 958 | 11.99 | saturated | saturated |

**With the WAF** (CRS 4.32 at paranoia level 1, blocking; WaFi's semantic
rules off), requests/s (CPU µs a request):

| request | WaFi | nginx + ModSecurity | Envoy + Coraza | Caddy + Coraza |
| --- | ---: | ---: | ---: | ---: |
| GET | **32,084** (125) | 909 (4,400) | 1,038 (3,850) | 995 (4,016) |
| form | **25,496** (157) | 917 (4,362) | 1,023 (3,910) | 890 (4,485) |
| JSON | **29,257** (137) | 945 (4,233) | 975 (4,098) | 902 (4,430) |
| JSON 2 KB | **19,047** (210) | 185 (21,622) | 258 (15,504) | 123 (31,935) |
| multipart | **21,414** (187) | 1,274 (3,140) | 991 (4,036) | 1,034 (3,861) |
| SQL injection, refused | **21,658** (182) | 1,369 (2,922) | 1,466 (2,660) | 1,331 (2,999) |
| XSS, refused | **20,684** (191) | 1,161 (3,445) | 1,043 (3,758) | 1,175 (3,397) |

p99 at 256 connections: WaFi 10–16 ms, the others 0.2–2 s. Idle memory with
the CRS loaded: Caddy 94 MiB, WaFi 95, nginx 329, Envoy 384.

**1 MiB bodies through the WAF:**

- A multipart file, inspected and forwarded: WaFi 1,217/s, Caddy 182,
  nginx 73. Envoy refused every one (1,126/s), so its number is not
  comparable.
- A raw body over the WAF's limit, refused: WaFi 4,170/s, Envoy 1,601,
  nginx 77 (it reads the body first), Caddy completed none. On about a
  third of WaFi's requests the load tool saw a connection error instead of
  the refusal: WaFi answers and closes while the client is still sending
  (nginx waits: lingering close). Earlier builds did the same.

**Detection** (the CRS 4.32 regression corpus, paranoia level 4 with the
corpus's settings, anomaly threshold 1; Envoy carries CRS 4.14):

| engine | attack tests blocked | benign tests passed |
| --- | ---: | ---: |
| WaFi | **4,203 / 4,225 (99.48%)** | 404 / 1,118 (36.14%) |
| Caddy + Coraza | 4,200 / 4,225 (99.41%) | 402 / 1,118 (35.96%) |
| nginx + ModSecurity | 4,199 / 4,225 (99.38%) | 342 / 1,118 (30.59%) |
| Envoy + Coraza | 3,193 / 3,233 (98.76%) | 183 / 643 (28.46%) |

At this setting any matching rule blocks, so most benign tests are refused by
every engine; the benign column compares engines, not a deployment's false
positives. (WaFi's first replay was lost to a fault in the test tool, fixed
since: go-ftw treated a connection the server had closed after refusing a
large upload as a failure of every later request.)

**Under attack**: 1,000 legitimate requests/s, each on a new connection;
requests served per second and their p99:

| attack | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | --- | --- | --- | --- | --- |
| HTTP/1.1 flood | 999, 5 ms | 999, 8 ms | 999, 7 ms | 999, 15 ms | 995, 643 ms |
| new-TLS flood | **766**, 9.5 s | 333, 20 s | 310, 21 s | 424, 17 s | 284, 22 s |
| slowloris / slow POST | 999, 3 ms | 999, 3 ms | 999, 3–56 ms | 999, 3–8 ms | 999, 5–431 ms |
| HTTP/2 rapid reset | **999, 3 ms** | 305, 22 s | 999, 10 ms | 391, 18 s | 175, 25 s |
| HPACK bomb | **999, 17 ms** | 908, 3.7 s | 999, 29 ms | 115, 26 s | 991, 4 ms |
| CONTINUATION / PING / SETTINGS | 999, 3 ms | 993–998, 0.2–0.7 s | 991–999, 3–22 ms | 999, 3 ms | 240–999, up to 23 s |

**Against v0.1.0** (the same kit on another rig on 2026-12-31, nginx
calibration 93,695): WaFi's plain CPU a request is level on HTTP/1.1 (37.0 →
36.6 µs at 1 KiB, 61.6 → 61.0 at 16 KiB) and 5–6% higher on new TLS
connections and HTTP/2 (305 → 320, 29.8 → 31.5; one run each). With the WAF
it is 2–13% higher (GET 122 → 125, form 146 → 157, JSON 127 → 137, SQL
injection 162 → 183 µs): the features measured before the release
([dev against v0.1.0](#dev-against-v010-2027-01-01)), whose fixes landed
after it.

### `dev` after v0.2.0

`dev` at `4753955` (with those fixes) against the v0.2.0 tag, both built
from source with profile-guided optimisation, taking turns on one rig
(`scripts/perf/proxies/ab.sh ab v0.2.0`; medians of four 20 s runs each):

| workload | v0.2.0 req/s | dev req/s | v0.2.0 CPU µs | dev CPU µs |
| --- | ---: | ---: | ---: | ---: |
| HTTP/1.1, 1 KiB | 107,576 | 102,512 | 37.2 | 39.0 |
| HTTP/1.1, 16 KiB | 62,584 | 60,106 | 63.9 | 66.0 |
| new TLS connection a request | 10,857 | 10,774 | 308.0 | 312.1 |
| HTTP/2, 1 KiB | 131,810 | 129,178 | 30.1 | 30.7 |
| WAF: GET | 29,708 | 31,270 | 134.6 | 127.9 |
| WAF: form | 24,177 | 25,314 | 165.4 | 158.0 |
| WAF: JSON | 26,998 | 28,220 | 148.2 | 141.8 |
| WAF: JSON 2 KB | 18,251 | 19,198 | 219.2 | 208.4 |
| WAF: multipart | 20,928 | 22,052 | 191.1 | 181.4 |
| WAF: SQLi, refused | 21,795 | 24,646 | 181.5 | 161.0 |
| WAF: XSS, refused | 20,062 | 22,134 | 196.9 | 178.9 |

The fixes are confirmed: requests through the WAF cost 4 to 5% less CPU, and
refused attacks 9 to 11% less. Plain HTTP/1.1 at 1 KiB came out about 5%
worse on `dev` in this run, against instruction counts that say the opposite
(without profile-guided optimisation, `dev` runs 1.8% fewer for a plain
request). Measured again, the difference was noise of that run: `dev`
(`d3a5147`) and v0.2.0, both with profile-guided optimisation, seven rounds
of 12 s taking turns in random order on another rig (Xeon Platinum 8370C,
nginx calibration 103,815 requests/s), the proxy at 100% CPU in every run:

| HTTP/1.1, 1 KiB | req/s | CPU µs | user | system | softirq | CPU µs, range |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| v0.2.0 | 119,662 | 33.43 | 11.46 | 11.15 | 10.80 | 33.31 to 33.50 |
| `dev` | 119,303 | 33.49 | 11.59 | 11.05 | 10.85 | 33.37 to 33.65 |
| `dev`, built again | 120,438 | 33.18 | 11.36 | 11.19 | 10.56 | 33.03 to 33.25 |

`dev` differs from v0.2.0 by 0.3%, and two builds of the same `dev` code,
each with its own training run, differ from each other by 0.9%: about 1%
between builds is what profile-guided optimisation alone produces. A plain
request takes the same system calls in both (two receives, two sends), and
in the optimised builds about the same instructions (v0.2.0 42,313, `dev`
42,086). Training also with the WAF off, which is how the rig's plain
configuration runs and no training pass did, changed nothing beyond the
noise (0.3% less than v0.2.0) and was not kept.

## Why WaFi comes out ahead

The analysis below was made on the 2026-12-27 comparison (its numbers are
under [History](#the-comparison-of-2026-12-27)); the later runs did not
change its conclusions.

### The WAF: 10–20×, by doing less work

The engine runs the same rules with the same verdicts (CRS regression
corpus 5,463/5,463, the ModSecurity v3 suites). It avoids most of the work
the others repeat for every request
([benchmarks/waf-engine.md](waf-engine.md#where-the-difference-comes-from)):

- **A literal prefilter.** The strings each rule's regex needs are found
  for all rules in one pass over a value. A rule whose strings are absent
  never runs its regex, which settles most CRS rules.
- **A byte profile per value** (length, which bytes occur), worked out
  once, rules values out for a regex in constant time.
- **Transformation chains computed once per value** and shared by every
  rule with that chain. libmodsecurity v3 re-transforms for every rule; it
  does not implement SecCacheTransformations.
- **Linear-time automata** instead of PCRE backtracking or Go's `regexp`.
- **Setup rules evaluated at load**, rules skipped when the request lacks
  their targets, and few allocations: Rust reads values in place, where
  libmodsecurity copies into `std::string`s and Coraza pays for Go's
  garbage collector. Envoy's filter adds the cost of running Coraza as
  WebAssembly.

### TLS: about 1.8× nginx and HAProxy

WaFi terminates TLS with rustls on **aws-lc**, whose P-256 and X25519 code
is hand-optimised assembly. nginx and HAProxy use Ubuntu's OpenSSL 3.0,
whose provider architecture is widely reported to have made handshakes
slower than OpenSSL 1.1.1; Envoy uses BoringSSL and sits between them.

The cheaper handshake is also why WaFi stayed at 62% CPU through the
handshake flood while the others reached 100%. nginx or HAProxy built
against BoringSSL, aws-lc or a newer OpenSSL would narrow this gap; the WAF
gap would not move.

### Plain proxying: at nginx's level, because the kernel dominates

Flame graphs of every workload: [flamegraphs/](../performance/flamegraphs/README.md).

A WaFi profile of HTTP/1.1 at 97k requests/s (2026-12-27) put 63% of the
CPU in the kernel (TCP, network softirq) and about 25% in WaFi's own code
(HTTP 8%, proxy 6%, tokio 4%, TLS 4%). Neither nginx nor WaFi can go much
below the kernel's share, which is why they finish within 10%.

The wider gap at 16 KiB (69k against 53k) likely comes from writing
responses in fewer system calls: WaFi coalesced up to 32 KiB of a
response, while nginx's default proxy buffers are 4–8 KiB. This has not
been checked with strace.

Envoy (a long filter chain and per-request objects) and Caddy (Go's
`net/http`, goroutines, garbage collection) spend 3–5× more CPU per
request.

### Attacks: limits that act early

The HTTP/2 server (`crates/wafi-http/src/server/h2.rs`; the token buckets are in `server/h2/limits.rs`) meters abuse per
connection and ends an abusive one with GOAWAY:
- **Rapid Reset and MadeYouReset:** a token bucket over the resets the
  client sends and the ones it provokes. In the test, an attack connection
  lasted about 1.5 ms (some 600 streams). nginx, Envoy and Caddy kept
  serving the reset streams until their CPU was full.
- **CONTINUATION:** caps on frame count, encoded bytes and time.
- **HPACK:** a bounded decoder.
- **Control frames** (PING, SETTINGS, PRIORITY, tiny DATA frames): a
  metered bucket. Flood connections lasted about 1 ms.

Header and body read deadlines cover slowloris and slow POST. The rig
raised every engine's per-IP connection limits out of the way, so these
runs test the deadlines alone.

## History

These runs predate the current results. Quote them
only with their date and build.

### `dev` against v0.1.0 (2027-01-01)

Before the second release, `dev` (`47643386`) was measured against the
v0.1.0 tag on one rig (D4ds_v5 proxy, Xeon Platinum 8370C; nginx
calibration 85,600 requests/s), both built with profile-guided optimisation
from their own training run, taking turns (`scripts/perf/proxies/ab.sh ab
v0.1.0`). Medians of four runs of 20 s each. The runs of one build spread by
3 to 19%, so a change of a few percent in one row is noise.

| workload | v0.1.0 req/s | dev req/s | v0.1.0 CPU µs | dev CPU µs |
| --- | ---: | ---: | ---: | ---: |
| HTTP/1.1, 1 KiB | 94,244 | 97,746 | 42.4 | 40.9 |
| HTTP/1.1, 16 KiB | 54,958 | 56,450 | 72.8 | 70.9 |
| new TLS connection a request | 11,887 | 11,808 | 323.8 | 324.9 |
| HTTP/2, 1 KiB | 118,698 | 117,927 | 33.4 | 33.9 |
| WAF: GET | 28,170 | 28,275 | 142.1 | 141.5 |
| WAF: form | 23,674 | 22,526 | 169.0 | 177.6 |
| WAF: JSON | 26,663 | 24,849 | 150.0 | 161.0 |
| WAF: JSON 2 KB | 18,424 | 17,078 | 217.1 | 234.2 |
| WAF: multipart | 20,518 | 19,878 | 195.0 | 201.2 |
| WAF: SQLi, refused | 23,348 | 20,664 | 169.4 | 191.7 |
| WAF: XSS, refused | 21,438 | 18,652 | 184.4 | 212.2 |

Plain proxying is unchanged. With the WAF, request bodies cost 3 to 8% more
CPU and refused attacks 13 to 15% more. Instruction counts without
profile-guided optimisation (`scripts/perf/micro/request-callgrind.py`)
agree: 3 to 6% more for allowed requests (421,594 to 435,931 for a GET) and
16 to 17% more for refused ones (439,767 to 510,357 for the SQL injection).
The causes are features added since v0.1.0:

- every request evaluates three more rules (four with a body): the ones that
  keep Content Security Policy reports from being refused as attacks;
- a refused request now redacts secret headers in its audit record, counts
  itself into the console's analytics and records more about the refusal.

### The evaluation of 2026-12-29 (`53cf06c`)

wafi-gateway built from `dev` at `53cf06c`. That is the
2026-12-28 build plus:
- WaFi's own HTTP message types and HTTP/3 implementation in place of the
  third-party crates;
- the compute pool (`wafi-runtime`) and the request analysis crate
  (`wafi-inspect`);
- the WAF's per-value result cache and fewer allocations per request;
- TLS on rustls's unbuffered API (issue #120);
- the security fixes recorded up to then (docs/security/findings.md).

The run: 28 scenarios on 4 leased rigs (nginx calibration 83,148–95,286
req/s), 02:59–05:14 UTC, each scenario running every engine on one rig.
At 04:51 one rig still had five scenarios queued, which were spread by
hand over the rigs that had finished (the reason `parallel.sh` now keeps
one queue; evaluation.md, "Lessons from earlier runs"). All 28 scenarios
are ok. Results: `~/wafi-work/reports/eval/sr-53cf06c/`, with
`compare-clean.md` holding every WaFi row against 2026-12-28's. Charts:
[charts/eval-20261229/](charts/eval-20261229/).

Scorecard tally (WaFi within 5% of the best counts as a tie), 2026-12-28 →
2026-12-29:

| axis | WaFi leads | ties | trails |
| --- | ---: | ---: | ---: |
| performance | 19 → **21** | 8 → 10 | 5 → **1** |
| WAF efficacy (same CRS everywhere) | 2 → 2 | 50 → 76 | 5 → 6 |
| protocol correctness | 4 → 4 | 9 → 9 | 0 → 0 |
| operations | 4 → **6** | 2 → 2 | 4 → **2** |
| resilience | 8 → **13** | 12 → 14 | 11 → **4** |

The WAF rows grew in number (more datasets were scored) and detection is
unchanged: BlazeHTTP 78.27% of attacks blocked at PL1, 1,506 false
positives per 10,000 benign requests.

**What changed, confirmed end to end:**

| Scenario | 2026-12-28 | 2026-12-29 | nginx (2026-12-29) |
| --- | ---: | ---: | ---: |
| P5 KiB per idle TLS connection, 10k / 50k / 100k | 17.2 / 16.8 / 16.7 | **8.6 / 8.2 / 8.2** | 16.1 / 15.0 / 14.9 |
| O3 start-up, plain (s) | 0.048 | **0.026** | 0.034 |
| O1 reload command, plain / with the WAF (s) | 0.888 / 0.898 | 0.743 / **0.692** | **0.691** / 0.817 |
| C6 h3spec cases failed | 18 | **1** | – (HAProxy 26) |
| R5 upstream black-holed: requests failed | 3.5% | **0%** | 1.3% |
| R5 upstream flapping: requests failed | 100% | **2.6%** (they wait for it, p99 10.9 s, as HAProxy) | 100% |
| WAF CPU per request, HTTP/2 mix at 17.7k–27.7k req/s (µs) | 160–174 | **160–168** (−4 to −7%, on the slowest rig) | – |
| C5 WebSocket, every message inflated and judged (detect mode) | 216 cases skipped (no compression) | **472 of 475 pass** | 472 |

**What looks worse in the tables but is not:**
- **SLO capacity, plain proxy: 58,196 → 46,557 req/s.** The SLO ladder
  steps by 25%, and this rig ran slower: HAProxy fell by the same step,
  and nginx was on it already. At 46,557 req/s WaFi's CPU per request is
  6% below nginx's (64.2 against 68.2 µs), the same margin as on
  2026-12-28 (59.7 against 62.8). The HTTP/2 capacity (72,745 → 58,196)
  is the same story on the slowest rig: HAProxy failed that step too, and
  WaFi's CPU per request is unchanged (42.3 against 42.1 µs).
- **P4 CPU per full TLS handshake at 64 clients: 406 → 595 µs.** Not
  reproducible. An A/B on one rig alternated the build before the TLS
  change (`829ce97`) and `53cf06c`, two rounds each
  (`~/wafi-work/reports/eval/ab-tls/`):
  - 64 clients: before 404 and 412 µs, after 400 and 406 µs;
  - 512 clients: before 352 and 350 µs, after 346 and 347 µs;
  - resumed handshakes: within the same ±3%.
- **L1 LLM streams:** the run's 100-stream TTFT p99 (+1.5 ms) and
  1,000-stream token-gap p99 (+3.8 ms) are within run-to-run spread. In
  the A/B the 1,000-stream added gap was 3.1–3.7 ms before and 1.3–5.2 ms
  after. At 1,000 streams the 4-vCPU proxy is saturated (3.7–4.0 cores
  busy), so tails move with any noise. Added TTFT p99 at 1,000 streams was
  76–77 ms before and 83–87 ms after: a weak signal, left to watch.
  Failures at 4,000 streams fell from 37,688 to 7,409.
- **C5 WebSocket with the WAF blocking (`wafi-wsi`, `wafi-wsil`): 155–160
  cases failed.** permessage-deflate is now agreed, so Autobahn's
  compression cases (12.\*, 13.\*) run. Their payloads are text: a JSON
  file (12.1, 13.\*) and an HTML file (12.4). The CRS refuses them (932370
  and XSS rules; close code 1008): false positives of the rules, and what
  block mode does with a refusal. The same cases pass in detect mode
  (`wafi-wsid`: 472), reproduced locally with the evaluated binary. The
  protocol number is `wafi-wsid`'s.

**Where WaFi does not lead in this run:**
- P6 hyperthreading gain (1.36 against nginx's 1.49): WaFi's single core
  already does more (35,464 against 30,941 req/s), so the ratio is lower.
- WAF false positives where its rules differ from the other engines':
  - E11, the CRS tuned for APIs: 1,115 against nginx's 829 per 10,000.
    With libmodsecurity v3's body handling (`SecRequestBodyUnknownArgs
    Off`) it is 836: WaFi parses bodies of unknown types as forms on
    purpose (since then, one JSON document is read as JSON: evaluation.md,
    "Follow-up (JSON sniffing)").
  - BlazeHTTP at PL4 (50.88% of benign passed against 50.69%).
  - CSIC and nemesida's false-positive set: the same as nginx (47.4%),
    behind Envoy's older CRS (26.3%).
- O3 idle memory with the full CRS: 103 MB against Caddy's 98 MB (nginx
  335).
- R5 p99 while an upstream is in trouble: WaFi waits out a black-hole
  (10,998 ms against Envoy's 10,001 ms). For the errors case: 5.8 ms
  against nginx's 4 ms.
- R2 slow read: legitimate p99 3.1 ms against nginx's 2.4 ms.

### The evaluation of 2026-12-28 (`b432894`)

wafi-gateway built from `b432894` (per-site presets, DNS, digests, TLS
session resumption); 25 scenarios on 4 leased rigs, 06:01–07:25 UTC, each
scenario running every engine on one rig; calibration spread 85–101k
req/s. Two scenarios were re-run on a fifth rig (07:28–08:10): the HTTP/2
mix because a misdirected profiling load hit its rig, and WAFFLED because
of a runner bug. The rules of every CRS engine include ModSecurity's
recommended request-body checks 200002–200004 (an earlier run lacked them
for WaFi, nginx and Caddy while Envoy had them; a run before that was
spoilt by orphaned scenario scripts, see engineering-lessons.md §3 item
17). Results: `~/wafi-work/reports/eval/clean-20261228/`.

Scorecard tally (WaFi within 5% of the best counts as a tie):

| axis | WaFi leads | ties | trails |
| --- | ---: | ---: | ---: |
| performance | 19 | 8 | 5 |
| WAF efficacy (same CRS everywhere) | 2 | 50 | 5 |
| protocol correctness | 4 | 9 | 0 |
| operations | 4 | 2 | 4 |
| resilience | 8 | 12 | 11 |

Headline rows:

| | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: |
| SLO capacity, production mix, p99 ≤ 10 ms (req/s) | **58,196** | 46,557 | **58,196** | 19,071 | 12,206 |
| same with the WAF, CRS PL1, p99 ≤ 50 ms | **6,163** | 0 | – | 0 | 0 |
| HTTP/2 mix, p99 ≤ 10 ms | **72,745** | 46,557 | **72,745** | 19,071 | 6,250 |
| HTTP/2 mix with the WAF, p99 ≤ 50 ms | **17,737** | 500 | – | 0 | 781 |
| HTTP/1.1 1 KiB on one core (req/s) | **42,395** | 38,458 | 38,289 | 13,145 | 5,932 |
| small requests' p99 beside large bodies, WAF (ms) | **3.2** | 10,281 | – | 1,827 | 52 |
| full TLS handshakes/s, 512 clients | **11,060** | 5,746 | 4,818 | 7,737 | 4,058 |
| sessions resumed | **99.7%** | 99.6% | 99.5% | 99.6% | 99.4% |
| proxy CPU a full handshake (µs) | **343** | 663 | 798 | 495 | 974 |
| h2spec strict, cases failed (of 147) | **0** | 26 | **0** | 12 | 4 |
| smuggling probes refused (of 44); desyncs | **42**; 0 | 36; 0 | 31; 0 | 40; 0 | 30; 0 |
| smuggler (exhaustive): mutations forwarded; desyncs | **2**; 0 | 587; 0 | 11; 0 | 3; 0 | 276; 0 |
| h3spec, cases failed (of 86) | **18** | no HTTP/3 | 26 | 27 | 25 |
| WebSocket (Autobahn, 475 cases), failed | **0** | **0** | **0** | **0** | **0** |
| failed requests across two reloads under load | **0** | 316 | 276 | n/a | n/a |
| failed requests across a rule update | **0** | 62 | – | – | – |
| idle memory with the full CRS (MiB) | 103 | 335 | – | 386 | **98** |
| legitimate requests served during body attacks (of 100/s; worst of 6) | **100** | 0 | – | 0 | 33 |
| cost per billion requests at SLO, Spot (US$) | **0.21** | 0.27 | **0.21** | 0.65 | 1.01 |

WAF efficacy, the same CRS 4.32 at PL1 with the body checks (Envoy's
Coraza filter: CRS 4.14):

| | WaFi | nginx + ModSecurity | Envoy + Coraza | Caddy + Coraza |
| --- | ---: | ---: | ---: | ---: |
| BlazeHTTP attacks blocked | 78.12% | 78.12% | 77.51% | **80.55%** |
| BlazeHTTP benign blocked | 15.05% | **14.98%** | 16.58% | 15.11% |
| BlazeHTTP average ms a request | **10.1** | 57.2 | 75.9 | 164 |
| evasions reaching the backend (of 165) | **5** | 6 | 11 | **5** |
| WAFFLED parsing-discrepancy requests parsed with the payload (of 32) | **0** | 4 | **0** | **0** |
| PayloadsAllTheThings/SecLists payloads stopped | **59.8%** | 58.9% | 53.4% | **59.8%** |
| XML payloads stopped | **89.2%** | 63.7% | 61.8% | **89.2%** |
| CVE PoCs stopped (of 35) | **32** | **32** | 28 | **32** |
| CSIC 2010 anomalous stopped / normal blocked | **35.5%** / 4.8% | **35.5%** / 4.8% | 28.8% / **0%** | **35.5%** / 4.8% |
| nemesida waf-bypass tests let through (of 6,810) | **1,762** | 1,772 | 2,726 | 1,766 |
| HttpParamsDataset attacks stopped / normal blocked | **98.5%** / 0 | **98.5%** / 0 | 98.4% / 2 | **98.5%** / 0 |

With the same rules, detection is the rule set's: the engines tie within a
point or two. WaFi's lead is everything around the rules: the same
verdicts at 5–15× the throughput, no head-of-line blocking, and body
formats and encodings parsed where the others leave them uninspected.

The CRS tuned for APIs (E11): WaFi blocks 74.16% of attacks against
nginx's 74.01%; benign blocked 11.14% with WaFi's default (bodies of no
processor's type parsed into ARGS, fail-closed), **8.36% with
`SecRequestBodyUnknownArgs Off`**, nginx 8.29% (sample by sample in
[evaluation.md](evaluation.md), E11).

**Beyond the CRS** (2026-12-28; WaFi and nginx at CRS PL1 as above):

| | WaFi | open-appsec 1.1.38 | SafeLine CE 9.4.7 |
| --- | ---: | ---: | ---: |
| GoTestWAF score | 63.96 | **87.71** | 58.28 |
| BlazeHTTP attacks blocked | 78.4% | **91.5%** | 70.7% |
| BlazeHTTP benign blocked | 15.1% | 20.8% | **0.05%** |
| evasions reaching the backend (of 165) | **5** | 6 | 63 |
| payloads stopped (E9) | 58.3% | **84.7%** | 32.7% |
| CSIC 2010 anomalous stopped | **35.5%** | 21.0% | 11.4% |
| CVE PoCs stopped (of 35) | **32** | 28 | 10 |

No engine wins everywhere. open-appsec (machine-learning scoring) detects
the most and blocks the most legitimate traffic; it also learns from what
it sees, so its verdicts move with traffic (two fresh deployments differ on
1.6% of verdicts). SafeLine (semantic analysis) almost never blocks
legitimate traffic and misses much, including every Log4Shell variant. How
each works and what WaFi takes from them: [waf/beyond-crs.md](../waf/beyond-crs.md).

**Azure Application Gateway WAF_v2** (DRS 2.1, one paid test; details in
[evaluation.md](evaluation.md), "Azure Application Gateway WAF"):

| | WaFi CRS 4.32 | WaFi CRS 3.3.2 | App Gateway DRS 2.1 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: |
| BlazeHTTP attacks blocked (403) | 78.1% | 73.9% | **79.0%** | 71.1% |
| BlazeHTTP benign blocked | 15.1% | 12.7% | 26.4% | **6.0%** |
| GoTestWAF score | **64.0** | 50.6 | 54.1 | 50.6 |
| evasions reaching the backend (of 165) | **5** | 10 | 24 | 21 |
| CVE PoCs stopped (of 35) | **32** | 23 | 29 | 21 |
| attack after 136 KB of a JSON or form body | refused (400) | refused (400) | **passed (200)** | refused (400) |
| BlazeHTTP average ms a request | **10.4** | 11.1 | 126 | 46.5 |
| h2spec failures (of 147) | **0** | – | 26 | – |

**Where WaFi did not lead in that run** (and what happened since):
- Memory per idle TLS connection: 16.7–17.2 KiB against nginx's 14.9–16.1
  and HAProxy's 15.4–15.9 (Envoy 21, Caddy 44–48). Since closed: 8.1–8.6
  KiB after TLS moved to rustls's unbuffered API (2026-12-29;
  docs/performance/tuning.md §23).
- Hyperthreading gain and 2-core scaling: WaFi's single core already does
  more (42,395 against 38,458 req/s), so the ratios are lower.
- Start-up (48 ms against nginx's 37 ms) and reload command time (0.89 s
  against 0.70 s), though no request fails across WaFi's reloads. Both
  improved on 2026-12-29 (table above).
- An upstream that stops answering (black-hole): 3.5% of requests failed
  against nginx's 0%; when it flaps, every engine but HAProxy (which
  retries on another connection) failed the requests sent to it; errors
  p99 5.9 ms against 1.8–2.9. Both changed on 2026-12-29 (table above).
- During slowhttptest attacks legitimate p99 was 2.4–3.1 ms against the
  best 2.2–2.4 (all engines kept 99–100% of the traffic).
- BlazeHTTP at PL4: Caddy + Coraza blocked fewer benign requests (45.6%
  against WaFi's 49.1%), detecting 94.2% against 94.4%.
- LLM streams: 1,000 concurrent streams added 24 ms to TTFT p99 at 3.6
  cores; at 4,000 the mock upstream and clients failed even without the
  gateway, so that row measured the rig (the harness was fixed since:
  evaluation.md, L1).

### The comparison of 2026-12-27

**Setup.** Each engine ran on its own rig (proxy D4s_v5, client D16s_v5,
backend D8s_v5), all rigs at the same time, with the first proxy kit
(`scripts/perf/proxies/all.sh`; [benchmarks/proxy-cases.md](proxy-cases.md)).
wafi-gateway was built from `db582c3`, or from `5d0ad4d` where noted.
nginx 1.24 and HAProxy 2.8 are Ubuntu 24.04's packages (OpenSSL 3.0.13),
Envoy 1.40.2 the release binary, Caddy 2.11.9 built with coraza-caddy
2.7.1. Every proxy used TLS 1.3 with ECDSA P-256, upstream keep-alive, and
limits raised alike.

The same nginx run on every rig (calibration) ranged from 92k to 103k
requests/s, so differences under about 5% between engines are within the
rigs' spread. The headline comparisons were also run with all engines on
one rig, and agree.

#### Reverse proxy (CPU saturated)

| Workload | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1, 1 KiB (requests/s) | **108,076** | 98,250 | 91,369 | 31,405 | 19,995 |
| HTTP/1.1, 16 KiB | **69,037** | 53,186 | 42,792 | 22,705 | 15,244 |
| new TCP+TLS connection a request | **10,486** | 5,891 | 5,469 | 7,095 | 5,567 |
| HTTP/2, 64 × 10 streams | **126,316** | 106,152 | 119,108 | 33,433 | 13,833 |
| CPU a request, HTTP/1.1 1 KiB (µs) | **37** | 41 | 44 | 127 | 197 |
| CPU a TLS handshake + request (µs) | **372** | 659 | 731 | 511 | 665 |
| memory idle → under load (MiB) | **45 → 75** | 144 → 165 | 60 → 71 | 66 → 81 | 55 → 109 |

Latency at a fixed rate (wrk2, 128 connections; p99 ms):

| rate | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: |
| 20,000/s | 3.1 | **2.6** | 2.9 | 5.9 | 16.4 |
| 50,000/s | **2.3** | 3.4 | 3.1 | (32k max) | (23k max) |
| 80,000/s | **4.2** | 6.2 | 8.8 | (32k max) | (24k max) |

Large transfers are bound by the network (12.5 Gbit/s), so the engines tie
on requests/s. What differs is the CPU per request: for a 1 MiB download it
is 1,548 µs for WaFi, 1,962 µs for nginx, about 2,400 µs for HAProxy and
Caddy, and 2,683 µs for Envoy.

With a slow upstream (1 s, 10,000 connections), all engines reach about
9,000 requests/s. Memory at that point: HAProxy 323 MiB; nginx 395 MiB;
Envoy 520 MiB; **WaFi 816 MiB** (about 76 KiB per connection); Caddy 1,374
MiB.

#### WAF throughput (OWASP CRS 4.32, paranoia level 1, the same rules everywhere)

Requests/s through each proxy:

| Request | WaFi | nginx + ModSecurity 3.0.12 | Envoy + Coraza (WASM) | Caddy + Coraza |
| --- | ---: | ---: | ---: | ---: |
| browser GET | **14,113** | 989 | 1,050 | 1,060 |
| form POST | **11,581** | 963 | 1,058 | 928 |
| JSON POST | **14,279** | 922 | 1,008 | 941 |
| JSON 2 KB | **3,515** | 180 | 266 | 126 |
| multipart | **11,244** | 1,257 | 1,058 | 1,057 |
| SQL injection (blocked) | **12,533** | 1,338 | 1,658 | 1,378 |
| XSS (blocked) | **11,167** | 1,156 | 1,145 | 1,188 |
| form, 1 KiB of fields | **4,194** | 203 | 295 | 69 |
| form, 8 KiB | **690** | 24 | 31 | timeouts |
| JSON, 8 KiB | **717** | 28 | 42 | timeouts |
| 1 MiB multipart upload | **399** | 72 | refused | 186 |

At 256 connections, p99 latency through the WAF for the fixture requests
is 28–48 ms for WaFi against 220–620 ms for the others (2 KB JSON: 113 ms
against 1.2–2.0 s).

#### WAF detection (the CRS regression corpus, `accuracy.sh`)

**Strictest setting** (paranoia level 4, any matching rule blocks): attack
tests that reached the backend, out of 4,225:

| | WaFi | nginx + ModSecurity | Caddy + Coraza | Envoy + Coraza |
| --- | ---: | ---: | ---: | ---: |
| reached the backend | **4** | 18 | 20 | 22 (of 3,233, its CRS 4.14) |

The 4 WaFi lets through are also missed by nginx: three initialization
tests and 920100-16. ModSecurity and Coraza both miss the PHP upload-name
tests (933110) and two Java tests (944140), which WaFi blocks.

**Default setting** (paranoia level 1, anomaly threshold 5): the three
engines agree closely.

| | WaFi | nginx + ModSecurity | Caddy + Coraza |
| --- | ---: | ---: | ---: |
| attack tests blocked | 69.1% | 69.4% | 69.5% |
| benign tests blocked (false positives), of 1,118 | 142 | 143 | 123 |

Paranoia level 1 leaves out the PL2–4 rules many corpus tests are for, so
about 69% is what every engine catches there.

**CRS 3.3.2** (the base of Azure Application Gateway's DRS 2.1), strictest
setting, 2,139 attack tests:
- WaFi and nginx + ModSecurity each let through the same 2.
- WaFi's HTTP parser refuses 10 malformed requests with 400 before the
  rules run, where ModSecurity blocks them with 403.
- Coraza cannot load CRS 3.3.2: it has no `IP` collection.

#### Under attack (`attack.sh`)

Legitimate traffic was 1,000 requests/s, each on a new TCP+TLS connection,
measured during each attack. Requests/s served and p99:

| Attack | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | --- | --- | --- | --- | --- |
| none | 999, 1.9 ms | 991, 3.4 ms | 999, 2.9 ms | 999, 2.6 ms | 999, 3.3 ms |
| HTTP flood | **999, 5.5 ms** | 999, 7.2 ms | 990, 7.9 ms | 999, 16.9 ms | 934, 2.8 s |
| TLS handshake flood | **999, 8.5 ms** | 342, 20 s | 310, 21 s | 429, 17 s | 331, 21 s |
| slowloris (20,000 connections) | **999, 2.2 ms** | 999, 4.4 ms | 999, 2.9 ms | 999, 6.0 ms | 999, 2.8 ms |
| slow POST (20,000 connections) | 999, 9.0 ms | 999, 546 ms | 991, 110 ms | 999, 7.7 ms | **999, 4.7 ms** |
| HTTP/2 Rapid Reset | **999, 4.2 ms** | 348, 23 s | 999, 10.3 ms | 511, 15 s | 191, 24 s |
| HTTP/2 CONTINUATION flood | **999, 2.3 ms** | 999, 5.8 ms | 999, 3.8 ms | 1,000, 2.7 ms | 999, 2.8 ms |
| HPACK amplification | **999, 9.7 ms** | 991, 17.7 ms | 999, 18.0 ms | 118, 26 s | 999, 197 ms |
| PING flood | **991, 3.1 ms** | 999, 24 ms | 999, 2.9 ms | 991, 291 ms | 365, 19 s |
| SETTINGS flood | **999, 2.6 ms** | 999, 38 ms | 991, 3.4 ms | 999, 3.0 ms | 226, 23 s |

#### Where WaFi did not lead on 2026-12-27

- **Memory per connection** under thousands of slow requests: 816 MiB
  against nginx's 395 MiB and HAProxy's 323 MiB.
- **One raw 1 MiB body through the WAF**: about 65 ms of WAF work, against
  about 32 ms for nginx + ModSecurity. An `application/octet-stream` body
  with no body processor is scanned whole by the CRS rules that read
  `REQUEST_BODY`.
- **Slow POST p99**: Caddy (4.7 ms) and Envoy (7.7 ms) were lower than
  WaFi (9.0 ms).
- **False positives at paranoia level 1**: Caddy + Coraza blocked fewer
  benign corpus tests (123 against 142 for WaFi and 143 for nginx).
