# Proxy comparison rig

Scripts that measure wafi-gateway against other reverse proxies (nginx,
HAProxy, Envoy, Caddy) and their WAFs, end to end, on a benchmark rig.
This kit's test cases and how to repeat them are listed in
[docs/benchmarks/proxy-cases.md](../../../docs/benchmarks/proxy-cases.md);
the wider evaluation that runs on the same rigs (`scripts/eval/`) is in
[docs/benchmarks/evaluation.md](../../../docs/benchmarks/evaluation.md); results are in
[docs/benchmarks/proxy-results.md](../../../docs/benchmarks/proxy-results.md).

## The rig

A rig is three Spot VMs of the machine scheduler's `rig` class
([machines.md](../../../docs/development/machines.md)), created when a rig
job needs one and deleted when it ends:

| machine | size | role |
| --- | --- | --- |
| proxy | D4ds_v5 (4 vCPU) | the proxy under test |
| client | D16ds_v5 | wrk, wrk2, h2load, slowhttptest, h2attack, go-ftw; the job itself runs here |
| backend | D8ds_v5 | nginx upstream (fixed bodies, 200 for anything else) and `slow.go` |

The scripts run in the job, on the client, and drive the three hosts over
SSH (`hosts.sh`: the job's `WAFI_RIG_PROXY`, `WAFI_RIG_CLIENT`,
`WAFI_RIG_BACKEND` and `WAFI_RIG_USER`). The hosts are stock Ubuntu:
`setup.sh` installs each one's software (`proxy.sh`, `client.sh`,
`backend.sh`) at the start of a job. Every engine runs on the job's one
rig, one after another, after the same calibration run (nginx, HTTP/1.1,
1 KiB), which also lets rigs of different runs be compared.

## Commands

```bash
# Everything, from nothing to proxies/report.md, as one rig job (this tree's build):
scripts/dev/machine run --class rig --priority measure --results proxies \
  -- scripts/perf/proxies/all.sh proxies
scripts/dev/machine fetch <job id>            # the report and results, in ~/wafi-work/machines/<job id>/
# Inside a rig job, step by step:
scripts/perf/proxies/setup.sh <wafi-gateway binary>   # install the engines and tools
scripts/perf/proxies/run.sh out.jsonl plain           # one category, every proxy
ENGINES="wafi nginx" scripts/perf/proxies/campaign.sh out/   # every category, engine after engine
scripts/perf/proxies/accuracy.sh out/acc <corpus dir> wafi   # VARIANT=waf: at PL1, threshold 5
scripts/perf/proxies/attack.sh out/attack.jsonl wafi
python3 scripts/perf/proxies/report.py out/           # markdown tables
scripts/perf/proxies/profile.sh out/ wafi-gateway-with-symbols
scripts/perf/proxies/comparators.sh install           # open-appsec and SafeLine in Docker on the proxy
```

A published release is measured the same way by `release.sh` (it downloads
the tag's package, checks it against its `SHA256SUMS` and runs `all.sh`
with its binary):
`scripts/dev/machine run --class rig --priority measure --results proxies --
scripts/perf/proxies/release.sh proxies v0.2.0`.

`all.sh` runs `ENGINES` (`wafi nginx haproxy envoy caddy`) on the job's
rig, one after another; `WAFI_BIN` names another wafi-gateway binary in
the tree than its release build.

### Smoke mode

The kit takes hours and runs only in campaigns, so `SMOKE=1` checks that
its scripts still work, in about 10 minutes plus the build, on one rig:
`scripts/dev/machine run --class rig --results proxies --env SMOKE=1 --
scripts/perf/proxies/all.sh proxies`. Its numbers are not measurements;
the report says so at its top.

| Script | In the smoke mode |
| --- | --- |
| `all.sh` | `ENGINES` `wafi nginx`; steps `setup campaign accuracy attack report` |
| `run.sh` | every workload of the category for 3 s after a 1 s warm-up (`SECS`, `WARMUP`); `latency` at 1,000 and 2,000 requests/s (`RATES`) |
| `accuracy.sh` | 6 test files of the CRS corpus, spread over its rules (`CORPUS_FILES`) |
| `attack.sh` | `none flood slowloris rapid-reset` (one attack of each tool, `ATTACKS`), 12 s each (`ATTACK_SECS`) |

Any of these variables set on the command line (`--env`) wins over its
smoke value. The evaluation's scripts have the same mode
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
