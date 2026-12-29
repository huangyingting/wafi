# Flame graphs of wafi-gateway (2026-12-28)

`perf record -F 1999 -g --call-graph dwarf` over 8 s of each workload,
saturating WaFi on a rig proxy (Standard_D4s_v5, 4 vCPU, Xeon 8370C) with
`RIG=4 scripts/bench/proxies/profile.sh <out> <binary with symbols>`. Build:
`b432894` with `--config profile.release.strip=false --config
'profile.release.debug="line-tables-only"'`. Rates are under the profiler
(DWARF unwinding costs some throughput); CPU per request is the process's
task-clock over the requests served. Open the SVGs in a browser (they zoom
and search).

| Workload | Graph | req/s (profiled) | CPU µs/req | Where the time goes |
| --- | --- | ---: | ---: | --- |
| HTTP/1.1, 1 KiB | [h1-1k.svg](h1-1k.svg) | 91,487 | 43 | kernel 63% (TCP, softirq), wafi_http 9%, wafi_core 5%, http 4%, tokio 4% |
| HTTP/1.1, 16 KiB | [h1-16k.svg](h1-16k.svg) | 59,030 | 67 | kernel 67%, wafi_http 6%, aws-lc 5% (AES-GCM), wafi_core 4% |
| new TLS 1.3 connection a request | [tls-1k.svg](tls-1k.svg) | 8,937 | 416 | aws-lc 28%: SHA-512 block function 18% (the SHA-384 key schedule and tickets), X25519 14%; kernel 35%; rustls 5% |
| HTTP/2, 1 KiB | [h2-1k.svg](h2-1k.svg) | 96,123 | 41 | kernel 53%, wafi_http 12%, tokio 6%, wafi_core 4%, http 4% |
| WAF (CRS 4.32 PL1): browser GET | [waf-get.svg](waf-get.svg) | 20,143 | 197 | wafi_modsec 51% (`evaluate_rule` 14%, `run_rules_from` 7%, `ValueCache::marks_at` 5%, `insert` 3%), kernel 18%, mimalloc 6% |
| WAF: form POST | [waf-form.svg](waf-form.svg) | 15,878 | 250 | wafi_modsec 51%, kernel 16%, mimalloc 6% |
| WAF: JSON POST | [waf-json.svg](waf-json.svg) | 18,423 | 216 | wafi_modsec 45%, kernel 18%, mimalloc 7% |
| WAF: JSON 2 KB | [waf-json_2k.svg](waf-json_2k.svg) | 7,172 | 553 | wafi_modsec 65% (`marks_at` 14%, `insert` 6%, `evaluate_rule` 6%, `summary` 5%, transformations 4%, PHP-name collection visits 4%), hashbrown 3% |
| WAF: multipart | [waf-multipart.svg](waf-multipart.svg) | 13,614 | 292 | wafi_modsec 46%, kernel 15%, mimalloc 7%, regex_automata 5% |
| WAF: SQL injection (blocked) | [waf-sqli.svg](waf-sqli.svg) | 12,631 | 255 | wafi_modsec 45%, kernel 14%, mimalloc 10%, regex_automata 3% |

What they show:
- **Plain proxying is the kernel's**: 53–67% of the CPU is TCP and network
  softirq; WaFi's own HTTP code is 6–12% (docs/proxy-comparison.md, "Plain
  proxying").
- **A WAF request is the engine's**: 45–65% in `wafi_modsec`. The per-value
  cache (`ValueCache::marks_at`, `insert`, `summary`, `cross_entry`) is the
  largest single block on bodies with many values (JSON 2 KB: about 30%),
  ahead of rule evaluation; allocation (mimalloc) is 6–10%.
- **A new TLS connection is the key schedule and the key exchange**: the
  SHA-512 block function (SHA-384 for `TLS_AES_256_GCM_SHA384`, which the
  client picked, and the session tickets issued since resumption is on)
  takes 18%, X25519 14%.

Follow-ups: issue #134 (WAF value-cache and allocation hot spots, TLS
key-schedule cost). The value cache and the allocations were reworked
since these graphs (docs/component-results.md, "The WAF engine": one
literal search per text, entries shared by chains, prepared rules'
records shared). How these are made and read: docs/performance-practices.md
§3, scripts/profile/profile.sh (the local variant).
