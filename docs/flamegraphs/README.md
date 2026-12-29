# Flame graphs of wafi-gateway (2026-12-29)

`perf record -F 1999 -g --call-graph dwarf` over 8 s of each workload,
saturating WaFi on a rig proxy (Standard_D4s_v5, 4 vCPU, Xeon 8370C) with
`RIG=4 scripts/bench/proxies/profile.sh <out> <binary with symbols>`. Build:
`security/review` at `be04323`, which has:
- the HTTP stack;
- TLS on rustls's unbuffered API;
- the WAF's first value-cache round.

It does not yet have the second WAF round (`f7aaa03`–`bfc77c1`). Built with
`--config profile.release.strip=false --config
'profile.release.debug="line-tables-only"'`. Open the SVGs in a browser
(they zoom and search). The 2026-12-28 set (`b432894`) is in the git
history of this directory.

**Read the shares, not the rates.** Rates are under the profiler, and rigs
differ by up to 20% from one day to the next. The profiled CPU per request
of this set is 12–44% above the 12-28 set's on most rows. But an A/B on one
rig showed the same throughput before and after the changes in between
(docs/charts/eval-20261229/09-plain-ab.png). Compare builds with an A/B on
one rig, or with instruction counts (docs/performance-practices.md).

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

What changed since 12-28, in shares (docs/charts/eval-20261229/08-cpu-by-crate.png):
- **The WAF engine's share fell on every WAF row:**

  | Row | 12-28 | 12-29 |
  | --- | ---: | ---: |
  | GET | 51% | 44% |
  | JSON | 45% | 36% |
  | JSON 2 KB | 65% | 54% |
  | form | 51% | 41% |

  This is #134's value-cache and pipeline work. The second WAF round cuts
  another 7–32% of the engine's instructions.
- **Allocation is now the next block** on the WAF rows: mimalloc is 6–12%,
  its share up as the engine's fell, alongside wafi_core's per-request
  work. These are the allocation follow-ups of #134: match records, TX keys
  and the JSON reader.
- **A new TLS connection lost SHA-512** (aws-lc 27% → 13%): since #134's TLS
  step, AES-128-GCM with the SHA-256 key schedule is preferred. The
  handshake is now mostly the kernel (43%) and X25519 (11%).
- **Plain proxying is still the kernel's** (53–66%). `http`, the crate
  WaFi's own types replaced, is gone from the profile.

How these are made and read: docs/performance-practices.md §3,
scripts/profile/profile.sh (the local variant).
