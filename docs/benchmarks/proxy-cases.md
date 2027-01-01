# Proxy and WAF benchmark: test cases

This page lists every test case of the proxy benchmark kit
(`scripts/perf/proxies/`) so a run can be repeated and compared with an
earlier one. The kit measures WaFi against nginx, HAProxy, Envoy and Caddy,
with and without a WAF, on Azure Spot VMs.

The kit came first: it gives each engine a rig of its own and runs fixed
workloads (`all.sh`). The wider evaluation built on it (more scenarios,
every engine of a scenario on one rig, rigs leased from a shared pool) is
run with `scripts/eval/parallel.sh` ([evaluation.md](evaluation.md),
[build-and-rigs.md](../development/build-and-rigs.md)) and reuses this kit's rigs, engine
configurations, accuracy and attack scripts. The latest results are in
[benchmarks/proxy-results.md](proxy-results.md); the kit's own last
full run is the comparison of 2026-12-27 there. How to create and use a
rig: [scripts/perf/proxies/README.md](../../scripts/perf/proxies/README.md).

## Running it

```bash
scripts/release/package-gateway.sh                    # a PGO release build; or cargo build --release -p wafi-gateway (no PGO: compare like with like)
scripts/perf/proxies/all.sh target/release/wafi-gateway ~/wafi-work/reports/proxies/<run>
KEEP=1 scripts/perf/proxies/all.sh <bin> <out> campaign report   # some steps only, the rigs kept
```

`all.sh <binary> <out dir> [step...]` runs these steps (the default: all):

| Step | What it does |
| --- | --- |
| `up` | creates one rig per engine (`up.sh`): rig 2 WaFi, 3 nginx, 4 HAProxy, 5 Envoy, 6 Caddy |
| `setup` | installs each rig (`setup.sh`); logs in `<out>/setup-rig<n>.log` |
| `campaign` | every category below on all rigs at once (`campaign.sh`), each rig starting with the calibration |
| `accuracy` | each WAF against the CRS regression corpus of the CRS version it loads (`accuracy.sh`) |
| `attack` | the resilience tests (`attack.sh`), all rigs at once |
| `report` | the tables (`report.py`: `<out>/report.md`) |
| `down` | deletes the rigs, unless `KEEP=1` |

A full run takes about an hour and needs 140 Spot vCPUs (five rigs of 4 +
16 + 8).

To run one category on one rig, every engine in turn (a rig job:
`setup.sh` first installs the engines, [machines.md](../development/machines.md)):

```bash
scripts/dev/machine run --class rig --results out -- bash -c \
  'cargo build --release -p wafi-gateway && scripts/perf/proxies/setup.sh "$CARGO_TARGET_DIR/release/wafi-gateway" \
   && scripts/perf/proxies/run.sh out/out.jsonl waf wafi-waf nginx-waf'
```

**Fairness.** Every engine runs on its own rig, and every rig first runs
the same calibration (`calib`). Rigs on the same CPU model have differed by
about ±5% in this kit's runs (up to about 20% across days in later ones).
Compare throughput normalised to each rig's calibration, and repeat any
close result with both engines on one rig.

## Environment

| | |
| --- | --- |
| proxy | Standard_D4s_v5 (4 vCPU, Xeon Platinum 8370C, Ice Lake), Ubuntu 24.04 |
| client | Standard_D16s_v5: wrk, wrk2, h2load, slowhttptest, h2attack (`h2attack/`), go-ftw |
| backend | Standard_D8s_v5: nginx serving fixed bodies; `slow.go` for `/slow`, `/upload`, `/flaky?pct=` (503 for that share of requests) and `/count` (requests `/flaky` saw since the last call) |
| TLS | TLS 1.3 only, ECDSA P-256, the same certificate for every proxy |
| engines | wafi-gateway (this repository); nginx 1.24 and HAProxy 2.8 (Ubuntu); Envoy 1.40 (release); Caddy 2.11 (xcaddy) |
| WAFs | wafi-modsec (in wafi-gateway); nginx + libmodsecurity 3.0.12 (Ubuntu); Caddy + coraza-caddy 2.7 (Coraza 3.8); Envoy + coraza-proxy-wasm (Coraza 3.3, with its own CRS 4.14) |
| rules | `scripts/perf/waf-engine/waf.conf.in`: ModSecurity's recommended request settings and request-body checks, then OWASP CRS 4.32 at paranoia level 1 |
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

The category names are `run.sh`'s.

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
| rate-5k … rate-80k | wrk2 at 5,000, 20,000, 50,000 and 80,000 requests/s (`campaign.sh`'s rates; `run.sh` alone uses 10,000, 30,000 and 60,000 unless `RATES` is set), 128 connections | p50, p99 and p99.9 at a given load, and the highest rate an engine sustains |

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

The requests come from `scripts/perf/waf-engine/fixtures.json`; 256
connections each.

### wafbig, wafsize: WAF cost against body size

| ID | Workload | Purpose |
| --- | --- | --- |
| wafbig-multipart | 1 MiB file as multipart/form-data, 32 connections | an inspected upload |
| wafbig-raw | 1 MiB application/octet-stream, 32 connections | over the 128 KiB limit for bodies without files: how quickly it is refused |
| wafsize-form-{1k,8k,64k} | url-encoded forms of ordinary words (about 45, 360 and 2,900 fields) | cost per field |
| wafsize-json-{1k,8k,64k} | JSON documents of the same words | the JSON body processor |

### accuracy: WAF detection (accuracy.sh)

The OWASP CRS regression corpus's request tests: about 5,400, of which
4,225 are attacks at CRS 4.32. They are replayed over HTTPS with go-ftw in
cloud mode, using `go-ftw-cloud.patch`, which fixes go-ftw 2.7.0's
cloud-mode check (it passed every test that names no status and stopped at
a refused connection) and prints each response status. The response tests
need response inspection, off everywhere here, and are left out.

Each WAF runs its `-acc` variant:
- blocking mode at paranoia level 4;
- the corpus's own settings (its rule 900005);
- an inbound anomaly threshold of 1, so any matching rule blocks.

Each WAF is tested against the corpus of the CRS version it loads (Envoy's
coraza-proxy-wasm carries its own). `accuracy.py` tabulates the results by
rule file and by what the wrong tests got.

Besides `-waf` (paranoia level 1) and `-acc`, every WAF has a `-pl4`
variant: the benchmark's rules at paranoia level 4 with the CRS's default
anomaly threshold (5), as a deployment would run them at that level (used
by the evaluation's BlazeHTTP scenario, E7 in evaluation.md).

| Result | Meaning |
| --- | --- |
| attack tests: 403 | detected |
| attack tests: 400 or 505 | the request was refused before the WAF; the attack was still stopped |
| attack tests: 200 | the attack reached the backend |
| benign tests | a threshold of 1 blocks most of them, for every engine, so false positives need a separate run at the default threshold (`VARIANT=waf accuracy.sh`, paranoia level 1, threshold 5); a benign test is right when answered 200, 404 or 405 |
| `disagreements.txt` | the tests on which engines disagree |

### attack: resilience (attack.sh)

Each attack runs for 40 s. From second 5 to second 35, legitimate traffic
(1,000 requests/s, each on a new TCP and TLS connection, GET /1k) measures
whether real users are still served and how fast. The attacker's own view
and the proxy machine's CPU and memory are recorded too. The rig raises
every engine's per-IP connection limits out of the way, so the slow
attacks test the engines' deadlines alone.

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

`profile.sh <out dir> <wafi-gateway binary with symbols> [workload...]`
profiles `waf get`, `waf json`, `h1 /1k` and `h2 /1k` under saturation:
- perf with DWARF call stacks, summed by crate (`by_crate.py`) and by
  function;
- a flame graph (the latest set: [flamegraphs/](../performance/flamegraphs/README.md));
- `perf stat` software counters. Azure VMs expose no hardware counters;
  use callgrind locally for instruction counts.

## Reading the results and comparing runs

`report.py <out dir>` writes one table per category: a row per workload
and a column per engine. Keep each run's directory under
`~/wafi-work/reports/proxies/`.

Things that make two runs incomparable:
- a different wafi-gateway build: check `wafi-gateway version` in
  `<out>/setup-rig2.log` (rig 2 is WaFi's);
- different rigs: compare the calibration rows;
- different engine releases: the setup logs print each version.
