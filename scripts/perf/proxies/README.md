# Proxy comparison rig

Scripts that create Azure Spot VMs and measure wafi-gateway against other
reverse proxies (nginx, HAProxy, Envoy, Caddy) and their WAFs, end to end.
This kit's test cases and how to repeat them are listed in
[docs/benchmarks/proxy-cases.md](../../../docs/benchmarks/proxy-cases.md);
the wider evaluation that runs on the same rigs (`scripts/eval/`) is in
[docs/benchmarks/evaluation.md](../../../docs/benchmarks/evaluation.md); results are in
[docs/benchmarks/proxy-results.md](../../../docs/benchmarks/proxy-results.md).

## The rig

A rig is three Spot VMs in the VNet of the machine that runs the scripts,
reached by SSH on their private addresses. Each VM has a public IP for
outbound access only; its network security group admits nothing from the
internet. Rig *n* (`RIG=n`) lives in its own resource group and uses the
addresses 10.0.0.*n*0, *n*1 and *n*2:

| machine | address (rig 2) | size | role |
| --- | --- | --- | --- |
| proxy | 10.0.0.20 | D4s_v5 (4 vCPU, Xeon 8370C, Ice Lake) | the proxy under test |
| client | 10.0.0.21 | D16s_v5 | wrk, wrk2, h2load, slowhttptest, h2attack, go-ftw |
| backend | 10.0.0.22 | D8s_v5 | nginx upstream (fixed bodies, 200 for anything else) and `slow.go` |

Rigs are separate hosts, so their speed differs. `campaign.sh` runs one
engine per rig (2 WaFi, 3 nginx, 4 HAProxy, 5 Envoy, 6 Caddy), each
starting with the same calibration run (nginx, HTTP/1.1, 1 KiB) so the
rigs themselves can be compared, and checks their CPU model; comparisons
that matter are repeated on a single rig. Rigs are also shared by the
evaluation through a lease (`scripts/dev/rig-lease.sh`;
[docs/development/build-and-rigs.md](../../../docs/development/build-and-rigs.md)).

## Commands

```bash
scripts/perf/proxies/all.sh target/release/wafi-gateway out/   # everything below, from nothing to out/report.md
RIG=2 scripts/perf/proxies/up.sh           # create rig 2's three VMs (10.0.0.20-22)
RIG=2 scripts/perf/proxies/up.sh stop      # deallocate them (disks and setup kept); start: start again
RIG=2 scripts/perf/proxies/setup.sh target/release/wafi-gateway   # install the engines and tools
RIG=2 scripts/perf/proxies/run.sh out.jsonl plain   # one category, every proxy, one rig
scripts/perf/proxies/campaign.sh out/      # every engine on a rig of its own, at once
RIG=2 scripts/perf/proxies/accuracy.sh out/acc <corpus dir> wafi   # VARIANT=waf: at PL1, threshold 5
RIG=2 scripts/perf/proxies/attack.sh out/attack.jsonl wafi
python3 scripts/perf/proxies/report.py out/ # markdown tables
scripts/perf/proxies/profile.sh out/ wafi-gateway-with-symbols
RIG=2 scripts/perf/proxies/comparators.sh install   # open-appsec and SafeLine in Docker on the proxy
RIG=2 scripts/perf/proxies/up.sh down      # delete the rig
SMOKE=1 RIG=2 scripts/perf/proxies/all.sh target/release/wafi-gateway out/   # the smoke mode on one leased rig (below)
```

`all.sh` puts each engine on a rig of its own (rig 2 WaFi, 3 nginx, 4
HAProxy, 5 Envoy, 6 Caddy); `RIG_ENGINES` changes that, e.g.
`RIG_ENGINES="4:wafi,nginx"` runs both engines on rig 4, one after the
other. `campaign.sh` takes the same variable.

### Smoke mode

The kit takes hours and runs only in campaigns, so `SMOKE=1` checks that
its scripts still work, in about 10 minutes, on one rig that already
exists — lease it first (`scripts/dev/rig-lease.sh acquire <owner>`) and
release it after. Its numbers are not measurements; the report says so at
its top.

| Script | In the smoke mode |
| --- | --- |
| `all.sh` | needs `RIG`; `ENGINES` (`wafi nginx`) all on that rig; steps `setup campaign accuracy attack report` (no `up` or `down`: the rig belongs to the pool) |
| `run.sh` | every workload of the category for 3 s after a 1 s warm-up (`SECS`, `WARMUP`); `latency` at 1,000 and 2,000 requests/s (`RATES`) |
| `accuracy.sh` | 6 test files of the CRS corpus, spread over its rules (`CORPUS_FILES`) |
| `attack.sh` | `none flood slowloris rapid-reset` (one attack of each tool, `ATTACKS`), 12 s each (`ATTACK_SECS`) |

Any of these variables set on the command line wins over its smoke value.
The evaluation's scripts have the same mode
([evaluation.md](../../../docs/benchmarks/evaluation.md), "Smoke mode").

`<corpus dir>` is the CRS regression corpus of the CRS version the engine
loads (`<dir>/tests/regression/tests`).

## What runs on the proxy machine

Every proxy listens on :443 with the same certificate (ECDSA P-256, TLS
1.3 only), proxies to the same upstream with keep-alive, and uses every
CPU. One runs at a time: `bench-proxy <name>` stops every engine, waits
for :443 to be free and starts the one named.

- **Plain:** wafi-gateway, nginx 1.24, HAProxy 2.8, Envoy 1.40, Caddy 2.11.
- **With a WAF**, the same rules for all (`../waf-engine/waf.conf.in`:
  ModSecurity's recommended engine settings and request-body checks, then
  OWASP CRS 4.32 at paranoia level 1):
  - wafi-gateway (wafi-modsec);
  - nginx + ModSecurity v3 (Ubuntu's libmodsecurity3 and connector);
  - Caddy + Coraza (coraza-caddy);
  - Envoy + coraza-proxy-wasm, whose rules come inside the WASM module
    (its own CRS 4.14 copy; same paranoia level).
- **Variants** for particular tests (`-acc`, `-pl4`, `-tuned`, `-ws`,
  `-h3`, ...): listed in docs/benchmarks/evaluation.md, "Engine variants".

The workloads (`run.sh` categories), the accuracy run (`accuracy.sh`,
judged with a patched go-ftw in cloud mode) and the attacks (`attack.sh`)
are described case by case in
[docs/benchmarks/proxy-cases.md](../../../docs/benchmarks/proxy-cases.md).
