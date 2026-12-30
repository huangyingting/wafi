# Proxy and WAF benchmark: test cases

WaFi against nginx, HAProxy, Envoy and Caddy, with and without a WAF, on
Azure Spot VMs. The scripts are in `scripts/bench/proxies/`; its README
describes the rig. This page lists every test case so a run can be repeated
and compared with an earlier one.

This is the first kit (one rig per engine, `all.sh`). The wider evaluation
built on it (more scenarios, every engine on every rig, leased rigs from the
pool) is run with `scripts/bench/eval/parallel.sh` (docs/evaluation.md,
docs/build-and-rigs.md); the latest results are in docs/proxy-benchmark-results.md.

## Running it

```bash
scripts/package-gateway.sh                    # PGO release; or: cargo build --release -p wafi-gateway (no PGO: compare like with like)
scripts/bench/proxies/all.sh target/release/wafi-gateway ~/wafi-work/reports/proxies/<run>
# (one step only, the rigs kept: KEEP=1 all.sh <bin> <out> campaign report)
```

`all.sh` runs every step: it creates one rig per engine, installs it, runs
every category on all rigs at once, then the accuracy and attack tests, and
writes `report.md`. It deletes the rigs at the end unless `KEEP=1`. A full run
takes about an hour.

To run one category on one rig:

```bash
RIG=2 scripts/bench/proxies/run.sh out.jsonl waf wafi-waf nginx-waf
```

**Fairness.** Every engine runs on its own rig, and every rig first runs the
same calibration (`calib`). Rigs on the same CPU model have differed by
about ±5%. Compare throughput normalised to each rig's calibration, and
repeat any close result with both engines on one rig.

## Environment

| | |
| --- | --- |
| proxy | Standard_D4s_v5 (4 vCPU, Xeon 8370C Ice Lake), Ubuntu 24.04 |
| client | Standard_D16s_v5: wrk, wrk2, h2load, slowhttptest, h2attack, go-ftw |
| backend | Standard_D8s_v5: nginx serving fixed bodies; `slow.go` for `/slow`, `/upload`, `/flaky?pct=` (503 for that share of requests) and `/count` (requests `/flaky` saw since the last call) |
| TLS | TLS 1.3 only, ECDSA P-256, the same certificate for every proxy |
| engines | wafi-gateway (this repo); nginx 1.24 and HAProxy 2.8 (Ubuntu); Envoy 1.40 (release); Caddy 2.11 (xcaddy) |
| WAFs | wafi-modsec; nginx + libmodsecurity 3.0.12 (Ubuntu); Caddy + coraza-caddy 2.7 (Coraza 3.8); Envoy + coraza-proxy-wasm (Coraza 3.3, its own CRS 4.14) |
| rules | `waf-compare/waf.conf.in`: ModSecurity's recommended request settings, then OWASP CRS 4.32 at paranoia level 1 |
| limits | raised to the same level everywhere: connections, upstream keep-alive, 16 MiB bodies, Envoy's circuit breakers |

## Measurements

Each measurement is 5 s of warm-up followed by 30 s measured. For every
measurement the run records:
- requests/s and errors;
- latency p50, p90, p99 and p99.9;
- the proxy machine's CPU, split into user, system and softirq, averaged
  over the steady seconds;
- CPU time per request (busy CPU × cores ÷ requests/s);
- the proxy's resident memory, idle and peak.

## Test cases

### calib: calibrating the rigs

| ID | Workload | Purpose |
| --- | --- | --- |
| calib-h1 | nginx, HTTP/1.1 keep-alive, GET /1k, 256 connections | the same run on every rig, to compare the rigs |

### plain: reverse proxy, no WAF

| ID | Workload | Purpose |
| --- | --- | --- |
| plain-h1-1k | HTTP/1.1 keep-alive over TLS, GET /1k, 256 connections | request-rate ceiling |
| plain-h1-16k | the same, GET /16k | body copying |
| plain-tls | a new TCP and TLS connection for every request, 128 connections | handshake cost |
| plain-h2 | HTTP/2, 64 connections × 10 streams, GET /1k | multiplexing |

### latency: tail latency at a fixed rate

| ID | Workload | Purpose |
| --- | --- | --- |
| rate-5k … rate-80k | wrk2 at 5,000, 20,000, 50,000 and 80,000 requests/s, 128 connections | p50, p99 and p99.9 at a given load, and the highest rate an engine sustains |

### extreme: large transfers and a slow upstream

| ID | Workload | Purpose |
| --- | --- | --- |
| big-1m | GET /1m, 64 connections | 1 MiB downloads; limited by the network, so the CPU per request is the result |
| big-16m | GET /16m, 16 connections | 16 MiB downloads |
| upload-1m | POST of 1 MiB to /upload, 64 connections; the upstream answers only after reading the whole body | uploads |
| slow-10k | /slow?ms=1000 with 10,000 connections | a slow upstream: throughput (10,000/s at best), memory per in-flight request |

### waf: WAF throughput (CRS 4.32, PL1)

| ID | Workload | Purpose |
| --- | --- | --- |
| waf-get | a browser GET with cookies and query arguments | the common case |
| waf-form | form POST | |
| waf-json, waf-json_2k | small and 2 KB JSON POST | |
| waf-multipart | small multipart upload | |
| waf-sqli, waf-xss | attacks, blocked with 403 | cost of a blocked request |

The requests come from `waf-compare/fixtures.json`; 256 connections each.

### wafbig, wafsize: WAF cost against body size

| ID | Workload | Purpose |
| --- | --- | --- |
| wafbig-multipart | 1 MiB file as multipart/form-data, 32 connections | an inspected upload |
| wafbig-raw | 1 MiB application/octet-stream, 32 connections | over the 128 KiB limit for bodies without files: how quickly it is refused |
| wafsize-form-{1k,8k,64k} | url-encoded forms of ordinary words (about 45, 360 and 2,900 fields) | cost per field |
| wafsize-json-{1k,8k,64k} | JSON documents of the same words | the JSON body processor |

### accuracy: WAF detection (accuracy.sh)

The OWASP CRS regression corpus's request tests: about 5,400, of which 4,225
are attacks at CRS 4.32. They are replayed over HTTPS with go-ftw in cloud
mode, using `go-ftw-cloud.patch`, which fixes go-ftw 2.7.0's cloud-mode check
and prints each response status.

Each WAF runs its `-acc` variant:
- blocking mode at paranoia level 4;
- the corpus's own settings (its rule 900005);
- an inbound anomaly threshold of 1, so any matching rule blocks.

Each WAF is tested against the corpus of the CRS version it loads.

Besides `-waf` (paranoia level 1) and `-acc`, every WAF has a `-pl4`
variant: the benchmark's rules at paranoia level 4 with CRS's default
anomaly threshold (5), as a deployment would run them at that level (used
by the evaluation suite's BlazeHTTP scenario, docs/evaluation.md E7).

| Result | Meaning |
| --- | --- |
| attack tests: 403 | detected |
| attack tests: 400 or 505 | the request was refused before the WAF; the attack was still stopped |
| attack tests: 200 | the attack reached the backend |
| benign tests | a threshold of 1 blocks most of them, for every engine, so false positives need a separate run at the default threshold |
| `disagreements.txt` | the tests on which engines disagree |

### attack: resilience (attack.sh)

Each attack runs for 40 s. From second 5 to second 35, legitimate traffic
(1,000 requests/s, each on a new TCP and TLS connection, GET /1k) measures
whether real users are still served and how fast. The attacker's own view and
the proxy machine's CPU and memory are recorded too.

| ID | Attack | Tool |
| --- | --- | --- |
| none | none (baseline) | |
| flood | HTTP/1.1 keep-alive at full speed, 256 connections | wrk |
| tls-flood | a new TLS handshake for every request at full speed, 512 connections | wrk |
| slowloris | 20,000 connections sending headers slowly | slowhttptest -H |
| slow-post | 20,000 connections sending a body slowly | slowhttptest -B |
| rapid-reset | HEADERS followed at once by RST_STREAM, repeated (CVE-2023-44487) | h2attack |
| continuation | an endless run of CONTINUATION frames (CVE-2024-27316) | h2attack |
| hpack | a 4 KiB dynamic-table entry referenced 16,000 times per header block | h2attack |
| ping | PING flood, acknowledgements never read (CVE-2019-9512) | h2attack |
| settings | SETTINGS flood, acknowledgements never read (CVE-2019-9515) | h2attack |

### profile: where WaFi's time goes (profile.sh)

Profiles of `waf get`, `waf json`, `h1 /1k` and `h2 /1k` under saturation:
- perf with DWARF call stacks, summed by crate (`by_crate.py`) and by
  function;
- a flame graph;
- `perf stat` software counters. Azure VMs expose no hardware counters; use
  callgrind locally for instruction counts.

## Reading the results and comparing runs

`report.py <out dir>` writes one table per category: a row per workload and a
column per engine. Keep each run's directory under `~/wafi-work/reports/proxies/`.

Things that make two runs incomparable:
- a different wafi-gateway build: check `wafi-gateway version` in `setup-rig2.log`;
- different rigs: compare the calibration rows;
- different engine releases: the setup logs print each version.
