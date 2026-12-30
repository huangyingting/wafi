# Proxy comparison rig

Scripts that create Azure Spot VMs and measure wafi-gateway against other
reverse proxies (nginx, HAProxy, Envoy, Caddy) and their WAFs, end to end.
This kit's test cases and how to repeat them are listed in
[docs/proxy-benchmark-cases.md](../../../docs/proxy-benchmark-cases.md);
the wider evaluation that runs on the same rigs (`scripts/eval/`) is in
[docs/evaluation.md](../../../docs/evaluation.md); results are in
[docs/proxy-benchmark-results.md](../../../docs/proxy-benchmark-results.md).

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
evaluation through a lease (`scripts/ci/rig-lease.sh`;
[docs/build-and-rigs.md](../../../docs/build-and-rigs.md)).

## Commands

```bash
scripts/bench/proxies/all.sh target/release/wafi-gateway out/   # everything below, from nothing to out/report.md
RIG=2 scripts/bench/proxies/up.sh           # create rig 2's three VMs (10.0.0.20-22)
RIG=2 scripts/bench/proxies/up.sh stop      # deallocate them (disks and setup kept); start: start again
RIG=2 scripts/bench/proxies/setup.sh target/release/wafi-gateway   # install the engines and tools
RIG=2 scripts/bench/proxies/run.sh out.jsonl plain   # one category, every proxy, one rig
scripts/bench/proxies/campaign.sh out/      # every engine on a rig of its own, at once
RIG=2 scripts/bench/proxies/accuracy.sh out/acc <corpus dir> wafi   # VARIANT=waf: at PL1, threshold 5
RIG=2 scripts/bench/proxies/attack.sh out/attack.jsonl wafi
python3 scripts/bench/proxies/report.py out/ # markdown tables
scripts/bench/proxies/profile.sh out/ wafi-gateway-with-symbols
RIG=7 scripts/bench/proxies/comparators.sh install   # open-appsec and SafeLine in Docker on the proxy
RIG=2 scripts/bench/proxies/up.sh down      # delete the rig
```

`<corpus dir>` is the CRS regression corpus of the CRS version the engine
loads (`<dir>/tests/regression/tests`).

## What runs on the proxy machine

Every proxy listens on :443 with the same certificate (ECDSA P-256, TLS
1.3 only), proxies to the same upstream with keep-alive, and uses every
CPU. One runs at a time: `bench-proxy <name>` stops every engine, waits
for :443 to be free and starts the one named.

- **Plain:** wafi-gateway, nginx 1.24, HAProxy 2.8, Envoy 1.40, Caddy 2.11.
- **With a WAF**, the same rules for all (`../waf-compare/waf.conf.in`:
  ModSecurity's recommended engine settings and request-body checks, then
  OWASP CRS 4.32 at paranoia level 1):
  - wafi-gateway (wafi-modsec);
  - nginx + ModSecurity v3 (Ubuntu's libmodsecurity3 and connector);
  - Caddy + Coraza (coraza-caddy);
  - Envoy + coraza-proxy-wasm, whose rules come inside the WASM module
    (its own CRS 4.14 copy; same paranoia level).
- **Variants** for particular tests (`-acc`, `-pl4`, `-tuned`, `-ws`,
  `-h3`, ...): listed in docs/evaluation.md, "Engine variants".

The workloads (`run.sh` categories), the accuracy run (`accuracy.sh`,
judged with a patched go-ftw in cloud mode) and the attacks (`attack.sh`)
are described case by case in
[docs/proxy-benchmark-cases.md](../../../docs/proxy-benchmark-cases.md).
