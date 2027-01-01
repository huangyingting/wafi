# Flame graphs of wafi-gateway (2026-12-29)

Flame graphs of the gateway saturated by each benchmark workload, with a
table of where its CPU time goes. Use them to see which crate or function
a workload spends its time in before choosing what to optimise
([performance/practices.md](../practices.md) §1). Open an SVG
in a browser: it zooms on a click and searches with Ctrl-F. A frame's width
is its share of the samples, including what it calls.

## How they were made

- **Where:** a benchmark rig's proxy VM (Standard_D4s_v5, 4 vCPU, Xeon
  Platinum 8370C, Ice Lake), with the rig's client VM keeping the gateway
  saturated and its backend VM as the upstream (a rig is three Azure VMs,
  [build-and-rigs.md](../../development/build-and-rigs.md)).
- **Command:** `RIG=4 scripts/perf/proxies/profile.sh <out dir> <binary
  with symbols>` ([scripts/perf/proxies/profile.sh](../../../scripts/perf/proxies/profile.sh)):
  per workload, `perf record -F 1999 -g --call-graph dwarf` over 8 s of
  the gateway process, folded and drawn with FlameGraph's scripts.
- **Build:** branch `dev` at commit `be04323` (2026-12-29), a
  glibc release build with symbols kept (`--config
  profile.release.strip=false --config
  'profile.release.debug="line-tables-only"'`), **without PGO** and before
  the WAF engine's changes of later that day (commits `f7aaa03` to
  `bfc77c1`: cross-request misses combined once a phase, decoders writing
  into the value cache's buffers), which cut another 7–32% of the engine's
  instructions. Release builds have since been built with profile-guided
  optimisation, which changes the shares (performance/tuning.md §27).
- **Workloads:** those of `scripts/perf/proxies/run.sh`
  ([README](../../../scripts/perf/proxies/README.md)): HTTP/1.1 keep-alive
  over TLS, new TLS connections, HTTP/2, and the WAF fixtures (OWASP CRS
  4.32 at paranoia level 1, blocking).

The previous set (2026-12-28, commit `b432894`) is in the git history of
this directory.

## Read the shares, not the rates

Rates are taken under the profiler, and rigs differ by up to 20% from one
day to the next. The profiled CPU per request of this set is 12–44% above
the 2026-12-28 set's on most rows, yet an A/B on one rig showed the same
throughput before and after the changes in between
([charts/eval-20261229/09-plain-ab.png](../../benchmarks/charts/eval-20261229/09-plain-ab.png)).
To compare builds, run an A/B on one rig, or count instructions
([performance/practices.md](../practices.md) §2).

| Workload | Graph | req/s (profiled) | CPU µs/req (profiled) | Where the time goes |
| --- | --- | ---: | ---: | --- |
| HTTP/1.1, 1 KiB | [h1-1k.svg](h1-1k.svg) | 77,727 | 51 | kernel 62%, wafi_http 10%, wafi_core 6%, tokio 4% |
| HTTP/1.1, 16 KiB | [h1-16k.svg](h1-16k.svg) | 40,932 | 97 | kernel 66%, wafi_http 7%, wafi_core 5%, aws-lc 4% (AES-GCM) |
| new TLS 1.3 connection a request | [tls-1k.svg](tls-1k.svg) | 8,843 | 404 | kernel 43%, aws-lc 13%, X25519 11%, mimalloc 5% |
| HTTP/2, 1 KiB | [h2-1k.svg](h2-1k.svg) | 77,817 | 51 | kernel 53%, wafi_http 12%, tokio 7%, wafi_core 4% |
| WAF (CRS 4.32 PL1): browser GET | [waf-get.svg](waf-get.svg) | 17,993 | 220 | wafi_modsec 44%, kernel 20%, mimalloc 6%, wafi_http 4% |
| WAF: form POST | [waf-form.svg](waf-form.svg) | 12,796 | 309 | wafi_modsec 41%, kernel 18%, mimalloc 9%, wafi_core 5% |
| WAF: JSON POST | [waf-json.svg](waf-json.svg) | 15,095 | 262 | wafi_modsec 36%, kernel 20%, mimalloc 9%, wafi_core 6% |
| WAF: JSON 2 KB | [waf-json_2k.svg](waf-json_2k.svg) | 7,226 | 549 | wafi_modsec 54%, kernel 11%, mimalloc 8%, wafi_common 4% |
| WAF: multipart | [waf-multipart.svg](waf-multipart.svg) | 11,508 | 334 | wafi_modsec 38%, kernel 16%, mimalloc 9%, wafi_core 5% |
| WAF: SQL injection (blocked) | [waf-sqli.svg](waf-sqli.svg) | 11,691 | 278 | wafi_modsec 40%, kernel 15%, mimalloc 12%, wafi_core 5% |

## What changed since 2026-12-28

In shares ([charts/eval-20261229/08-cpu-by-crate.png](../../benchmarks/charts/eval-20261229/08-cpu-by-crate.png)):

- **The WAF engine's share fell on every WAF row:**

  | Row | 2026-12-28 | 2026-12-29 |
  | --- | ---: | ---: |
  | GET | 51% | 44% |
  | JSON | 45% | 36% |
  | JSON 2 KB | 65% | 54% |
  | form | 51% | 41% |

  This is the WAF engine's value-cache and rule-pipeline work of those
  two days ([component-results.md](../component-results.md); issue #134).
- **Allocation is the next block** on the WAF rows: mimalloc is 6–12%,
  its share up as the engine's fell, alongside wafi_core's per-request
  work. The allocations to remove were then the WAF's match records, its
  `TX` variable keys and the JSON reader's (issue #134).
- **A new TLS connection lost SHA-512** (aws-lc 27% → 13%): the gateway
  now prefers AES-128-GCM, whose TLS 1.3 suite uses SHA-256 for its key
  schedule, over AES-256-GCM with SHA-384 (`edge::server_provider` in
  `crates/wafi-core/src/edge/tls.rs`). The handshake is now mostly the kernel
  (43%) and X25519 (11%).
- **Plain proxying is still the kernel's** (53–66%). `http`, the crate
  WaFi's own HTTP types replaced, is gone from the profile.

## Making your own

- On a rig, in a rig job (`scripts/dev/machine run --class rig`, after
  `setup.sh`): `scripts/perf/proxies/profile.sh <out dir> <binary>`, as above; build the binary with the two `--config` flags above so perf
  can name functions.
- Locally, without a rig: `scripts/perf/profile/profile.sh [scenario]`
  ([scripts/perf/profile/profile.sh](../../../scripts/perf/profile/profile.sh)) loads a
  local gateway with wrk and h2load and prints the CPU per crate
  (`by_crate.py`).
- Reading profiles of async Rust: performance/tuning.md §5 (symbols,
  frame pointers, why inclusive percentages mislead in async code).
