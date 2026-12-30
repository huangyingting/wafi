# Proxy comparison rig

The test cases, and how to repeat them: docs/proxy-benchmark-cases.md. Everything
in one go: `all.sh <wafi-gateway binary> <out dir>`.

wafi-gateway against other reverse proxies, end to end, on Azure Spot VMs
in the development machine's VNet (reached by SSH on their private
addresses; each has a public IP for outbound access only, its NIC's
security group admitting nothing from the internet).

| machine | address | size | role |
| --- | --- | --- | --- |
| proxy | 10.0.0.20 | D4s_v5 (4 vCPU, Ice Lake) | the proxy under test |
| client | 10.0.0.21 | D16s_v5 | wrk, wrk2, h2load |
| backend | 10.0.0.22 | D8s_v5 | nginx upstream (fixed bodies, 200 for anything else) |

```bash
scripts/bench/proxies/all.sh target/release/wafi-gateway out/   # all of what follows
RIG=2 scripts/bench/proxies/up.sh           # create rig 2's three VMs (10.0.0.20-22)
RIG=2 scripts/bench/proxies/setup.sh target/release/wafi-gateway
RIG=2 scripts/bench/proxies/run.sh out.jsonl plain   # one category, every proxy, one rig
scripts/bench/proxies/campaign.sh out/      # every engine on a rig of its own, at once
RIG=2 scripts/bench/proxies/accuracy.sh out/acc <corpus dir> wafi
RIG=2 scripts/bench/proxies/attack.sh out/attack.jsonl wafi
python3 scripts/bench/proxies/report.py out/ # markdown tables
scripts/bench/proxies/profile.sh out/ wafi-gateway-with-symbols
RIG=2 scripts/bench/proxies/up.sh down      # delete the rig
```

Rigs (`RIG=n`: proxy, client and backend at 10.0.0.n0, n1, n2) are
separate hosts: `campaign.sh` runs one engine a rig (2 wafi, 3 nginx, 4
HAProxy, 5 Envoy, 6 Caddy), each starting with the same calibration run
(nginx, HTTP/1.1, 1 KiB) so the rigs themselves can be compared, and checks
their CPU model; comparisons that matter are repeated on a single rig.

## What runs

Every proxy listens on :443 with the same certificate (ECDSA P-256, TLS
1.3 only), proxies to the same upstream with keep-alive, and uses every
CPU. One at a time (`bench-proxy <name>` on the proxy machine).

- **Plain:** wafi-gateway, nginx 1.24, HAProxy 2.8, Envoy 1.40, Caddy 2.11.
- **With a WAF**, the same rules for all (`waf.conf.in`: ModSecurity's
  recommended engine settings that matter for a request, then OWASP CRS
  4.32 at paranoia level 1):
  - wafi-gateway (wafi-modsec);
  - nginx + ModSecurity v3 (Ubuntu's libmodsecurity3 and connector);
  - Caddy + Coraza (coraza-caddy);
  - Envoy + coraza-proxy-wasm, whose rules come inside the WASM module (its
    own CRS copy; same paranoia level).

## Workloads (run.sh)

5 s of warm-up, then 30 s measured; the proxy machine's CPU use over the
steady seconds of the same run.

- plain: HTTP/1.1 keep-alive over TLS (`/1k`, `/16k`, 256 connections), a
  new TCP+TLS connection per request (128), HTTP/2 (64 connections x 10
  streams);
- WAF: the requests of `../waf-compare/fixtures.json` (a browser GET with
  cookies and query arguments, a form POST, a small and a 2 KB JSON POST, a
  multipart upload, an SQL injection and an XSS attempt, the last two
  blocked), each over HTTP/1.1 keep-alive with 256 connections.

- extreme: 1 MiB and 16 MiB downloads, 1 MiB uploads (the upstream answers
  once it has read the whole body), a slow upstream (1 s) under 10,000
  connections;
- latency: wrk2 at fixed rates, for the latency at a given load;
- WAF body sizes: urlencoded forms and JSON documents of 1, 8 and 64 KiB of
  ordinary words, and 1 MiB uploads.

Each result line has the requests per second, latency percentiles (wrk),
the proxy machine's busy CPU % and CPU time per request (busy x CPUs /
rps), and the proxies' resident memory.

## WAF accuracy (accuracy.sh)

The OWASP CRS regression corpus's request tests (about 5,400; the response
tests need response inspection, off everywhere here) replayed through each
WAF's accuracy variant (`*-acc`: blocking at paranoia level 4 with the
corpus's own settings, its rule 900005, and an inbound anomaly threshold of 1,
so any rule that matches blocks), judged by status with go-ftw's cloud mode:
an attack test is right when blocked (403), a benign one when answered with
200, 404 or 405. go-ftw 2.7.0's cloud mode passes every test that names no
status and stops at a refused connection; `go-ftw-cloud.patch` fixes both and
prints each stage's status. `accuracy.py` tabulates the results, by rule file
and by what the wrong tests got, and lists where engines disagree. Each WAF is
run against the corpus of the CRS version it loads (Envoy's coraza-proxy-wasm
carries its own).

## Attacks (attack.sh)

Each proxy under one attack at a time while legitimate traffic (1,000
requests/s, a new TCP+TLS connection each) asks for `/1k`: whether those are
still served, and how fast, with the attacker's view and the proxy
machine's CPU and memory. Floods (keep-alive and TLS handshakes), slowloris
and slow POST (slowhttptest, 20,000 connections), and HTTP/2 abuse
(`h2attack/`: Rapid Reset, CONTINUATION flood, HPACK amplification, PING and
SETTINGS floods).
