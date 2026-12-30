# Gateway + WAF evaluation: design

What a gateway with a WAF must get right at the same time, and how to show
it. Benchmarks usually measure one thing on one easy request: the most
requests per second on a fixed GET, or a WAF's detection rate on a payload
list. Real deployments fail where the axes meet:
- the WAF that blocks everything also blocks customers;
- the proxy that is fast on 1 KiB stalls behind one large upload;
- a rate that looks fine at the median is useless at p99;
- a parser that disagrees with the backend lets attacks through without
  looking at them.

This suite measures every engine (WaFi, nginx, HAProxy, Envoy, Caddy; with
their WAFs: ModSecurity v3, Coraza native and in WASM) on the same rigs. A
scorecard compares them on each axis and never folds them into one number.

The existing kit (docs/proxy-benchmark.md, scripts/bench/proxies) provides
the rigs, the per-engine configurations, saturation throughput, CRS corpus
accuracy and the attack runs. This suite adds the scenarios below in
`scripts/eval/`.

The results sections are dated and name their rig. The sections below
were measured on builds before WaFi's own HTTP types and HTTP/3 replaced
the crates (2026-12-28). The full run of 2026-12-29 on `53cf06c` is
summarised in proxy-comparison.md, with what changed and why.

Lessons from the 2026-12-29 run:
- **A single run's outlier is not a regression.** Two rows that looked
  like regressions did not reproduce in an A/B on one rig: P4 CPU per
  handshake at 64 clients (595 µs; 400–412 µs before and after), and L1
  stream tails. The A/B alternated the binaries, two rounds each. Confirm
  a surprise this way before acting on it. `report.py --compare` marks
  such rows (below).
- **WebSocket with the WAF blocking.** Once permessage-deflate is agreed,
  Autobahn's compression cases (12.*, 13.*) carry a JSON and an HTML file
  as text messages, which CRS refuses (1008): false positives. Each such case then waits out Autobahn's
  timeout: the scenario took about 2 hours instead of 75 minutes. Those
  cases now run only in wafi-wsid (detect mode); websocket.sh excludes
  them for wafi-wsi and wafi-wsil.
- **parallel.sh did not rebalance.** It dealt the scenarios out once, as
  fixed groups: rigs that finished early stood idle while one rig still had
  five scenarios queued behind the 2-hour WebSocket run. The run was taken
  over by hand (stop parallel.sh, hold the rigs, clear the unfinished
  scenarios' partial output, run the rest spread over the rigs, merge and
  score). parallel.sh now keeps one queue that every rig takes from
  (below); `DRY=1` replays this run's minutes on four rigs: 143 minutes
  with the fixed groups, 112 with the queue, the WebSocket run's own length.

## Principles

1. **SLO capacity, not saturation.** The headline throughput is the highest
   rate an engine sustains with p99 under a target (for instance 10 ms
   plain, 50 ms with the WAF), found by a rate sweep with wrk2, which
   corrects coordinated omission. The full latency-against-load curve is
   kept.
2. **Realistic traffic.** Requests come from a model of production:
   - browser page loads, API calls, form posts and uploads;
   - Pareto-distributed body sizes;
   - real header sets with cookies;
   - multilingual text;
   - a few percent attacks;
   - HTTP/1.1 and HTTP/2, keep-alive and new connections.
   Every engine receives the same seeded sequence.
3. **Security and speed measured together.** Every throughput figure for a
   WAF comes with its detection and false-positive figures at the same
   configuration.
4. **Hostile conditions are first-class.** Each attack is measured by what it
   does to legitimate users' SLO, and by its amplification: the defender's
   CPU seconds per attacker request or byte.
5. **Repeatable and honest.**
   - Pinned tool versions.
   - Calibrated rigs, and one rig for close results.
   - Distribution builds stated (OpenSSL versions and so on).
   - Every number traceable to raw output.
   - The scorecard also lists where WaFi does not lead.

## Axes and scenarios

### 1. Performance under realistic load

| ID | Scenario | Metric |
| --- | --- | --- |
| P1 | SLO capacity, plain proxy: production mix (1), rate sweep | max requests/s at p99 ≤ 10 ms; latency curve |
| P2 | SLO capacity, WAF at PL1 and PL2, same mix | max requests/s at p99 ≤ 50 ms; CPU µs per request |
| P3 | Head-of-line isolation: small requests at a fixed rate while 5% of the traffic is 64 KiB to 1 MiB bodies | p99 of the small requests, against P2 with no large bodies |
| P4 | Connection churn: new TLS connections a second, and session resumption | handshakes/s, resumption share |
| P5 | Many connections: 10k, 50k, 100k idle and active | memory per connection, accept latency |
| P6 | Scale-up: 1, 2, 4, 8, 16 cores (taskset, or VM sizes) | throughput per core, scaling efficiency |
| P7 | Efficiency and cost | requests per CPU-second, per GiB, US$ per billion requests at Azure Spot and list prices |
| P8 | Large objects: 1 MiB to 1 GiB, both directions, through the WAF too | CPU per GB, time to first byte, memory |

(1) The production mix: 60% browser GET with query and cookies, 20% JSON API
(about 0.5–8 KiB), 8% form POST, 5% multipart upload (Pareto, 64 KiB to
8 MiB), 5% static assets, 2% attacks from the attack corpus. Written once
as a seeded request file. Replayed with wrk2 for HTTP/1.1 and h2load for
HTTP/2, so engines see identical sequences.

### 2. WAF efficacy

| ID | Scenario | Metric |
| --- | --- | --- |
| E1 | CRS regression corpus, strict (PL4, threshold 1) and default (PL1, threshold 5) | attacks reaching the backend; benign blocked |
| E2 | GoTestWAF (Wallarm): its attack sets with encodings and placements, its true-negative set, and API styles (REST, GraphQL, gRPC, SOAP, XML-RPC) | GoTestWAF score; true-positive and true-negative rates per class |
| E3 | Real benign traffic: the production mix's legitimate requests plus a multilingual and technical corpus (code snippets, SQL in prose, Markdown, JSON with HTML, CJK and emoji) | false-positive rate per million requests |
| E4 | Detection against false-positive curve: PL1 to PL4, thresholds 5 to 20 | ROC-style points: where each engine can be tuned |
| E5 | Evasion and parser discrepancy (the WAFFLED class): the same payloads through multipart variants (boundaries, charsets, duplicate fields, quoted-printable), JSON variants (unicode escapes, duplicate keys, deep nesting, numbers as strings), encodings (double URL, overlong UTF-8, mixed case), parameter pollution, gzip request bodies, chunked bodies | detection rate per technique |
| E6 | Body-size coverage: attacks placed at 1 KiB, 64 KiB, 1 MiB and 8 MiB into a body | detected or not; what each engine's limits do (inspect, skip, reject) |
| E7 | BlazeHTTP (Chaitin): 658 recorded attacks and 33,219 recorded benign requests from real traffic, replayed raw; also the large benign corpus for E3 | detection %, false positives (a 10,000 benign requests), accuracy, and the rules behind false positives |
| E9 | Third-party attack data: PayloadsAllTheThings and SecLists payloads (SQL, XSS, path traversal, command, template, XXE, NoSQL and LDAP injection) in a query argument, a form field, a JSON member and a header; the CSIC 2010 HTTP dataset's normal and anomalous requests | attacks stopped per class and position; normal requests blocked |
| E10 | Request-level proof-of-concept requests of public, high-impact web CVEs (Log4Shell and its obfuscations, Spring4Shell, Spring Cloud Function and Gateway, Text4Shell, Confluence OGNL, Struts, ...) and benign look-alikes, each mapped to the Azure WAF DRS rule that covers it | PoCs stopped; look-alikes blocked |
| E11 | CRS as shipped against CRS as a typical API deployment tunes it (REST methods and API content types allowed), on E2 and E7 | detection and false positives, default against tuned |
| E12 | open-appsec's WAF Comparison Project (github.com/openappsec/waf-comparison-project, Apache-2.0): 1,040,242 legitimate requests from 185 sites and 73,924 malicious payloads (MGM collection) | TPR, TNR, balanced accuracy as the project defines them. **Deferred** (2026-12-28: the owner's decision; data pinned, no script yet) |
| E13 | nemesida-waf/waf-bypass (MIT): its payload sets by category (SQLi, XSS, RCE, LFI, SSTI, NoSQL, LDAP, SSRF, API, GraphQL, ...) in each zone (URL, args, body, cookie, User-Agent, Referer, header), with their own false-positive set | false negatives and false positives per category and zone |
| E14 | WAFFLED (github.com/sa-akhavani/waffled, MIT; arXiv 2503.10846): parsing-discrepancy requests (malformed or unusual JSON, multipart and XML) through each WAF to WAFFLED's echo servers, real frameworks (Laravel, Spring Boot, Flask, FastAPI, Express, Gin, Node http/busboy) | requests a framework parsed with the attack payload in a field, through each WAF (a bypass), against no WAF |
| E15 | Adversarial mutation of SQL injection: AutoSpear (MIT, semantic-tree mutation with Monte-Carlo search) and WAF-A-MoLE (MIT, guided mutation) against each engine's block/pass verdict, fixed query budget and seed | share of payloads with a bypass found; queries needed |
| E16 | Further public HTTP attack datasets beyond CSIC 2010, where their licence allows | attacks stopped, benign blocked |

### Semantic engine evaluation (wafi-semantic)

The semantic engine (docs/waf-semantic-engine.md) and the API security
engine are measured on wafi-datasets (github.com/huangyingting/wafi-datasets,
the only data for evaluation and testing; never in this repo). Its
`wafi-ds` pipeline fetches the sources, normalises them to Canonical HTTP v3
and cuts leakage-free splits by group (site, day, CVE, payload skeleton,
endpoint), so no group is in two splits. Set `WAFI_DATASETS_DIR` to its
artifacts directory (`wafi-ds pull-hf --what splits`, docs/WAFI_INTEGRATION.md
there); the evaluation reads `$WAFI_DATASETS_DIR/02_splits/<split>/<slice>.jsonl.zst`:

| Split | Use |
| --- | --- |
| `train` | model training (wafi-guard); diagnosing misses (`--splits train`); never a baseline |
| `val` | the baseline and threshold calibration: the numbers we quote |
| `locked_holdout` | a release's final numbers only, at the release gate (the rule below) |
| `eval_temporal` | CVEs newer than everything else (zero-shot) |
| `api_security` | API security CVEs (`api_cve_eval`) |

Slices: `attacks_in_scope` (the 13 languages), `attacks_out_of_scope`,
`benign_hard` (benign requests with attack-like syntax), `benign_full`.

One command checks the slices against `02_splits/manifest.json`, runs
`semantic_eval` and the shipped rule file on them, and prints the report:

```bash
export WAFI_DATASETS_DIR=<wafi-datasets artifacts>
scripts/eval/semantic-eval.sh --slices attacks_in_scope,benign_hard,benign_full   # val: the baseline
scripts/eval/semantic-eval.sh --splits train        # diagnosing misses on train (not a baseline)
scripts/eval/semantic-eval.sh --holdout "v2.6 release numbers"   # adds locked_holdout; see the rule below
```

`semantic_eval` measures the engine on the evaluator's own field
extraction (`wafi-inspect`'s parser; path, query, body arguments, cookies,
User-Agent, Referer and custom `X-*` headers, the raw body; a JSON body
sent as `text/plain` or without a Content-Type is parsed as JSON). Those
are not the shipped rule file's (`semantic.conf`) values: it
inspects every header, and a body as wafi-modsec's body processors parse
it. So the script also runs the rule file through `wafi-modsec`
(`semantic_ab.py`, sets `ds-<split>-<slice>`) on the same slices, and
the report puts the two side by side; quote the rule file's row for what
a deployment sees. On the retired Dev slices (2026-12-29) they agreed on
attacks but not on benign traffic: the rule file refused two to three
times as many requests: telemetry beacons sent as `text/plain` or without
a Content-Type, which wafi-modsec parsed as forms; since it reads one JSON
document as JSON there (2026-12-30), the gap is about half that
(docs/waf-semantic-engine.md, "Reproducing the numbers").
The raw-body check of a parsed body runs exactly rule 210003's languages
(read from the rule file). The rule file is also measured on BlazeHTTP,
E9 and E10 (`LOCAL=1 semantic-ab.sh`).

**The report every release gives** (`semantic_report.py`, from the JSON
reports):
1. the run: date, commit, machine, decode, the raw-body languages, the
   splits' manifest (build date, split salt, checksum);
2. headline: recall on the attack slice, FPR on each benign slice, at
   Medium+ and High, for the engine, and the rule file's refusals on the
   same slices;
3. per language, on strict single-language `strong_construct` attacks: `n`,
   recall with a 95% Clopper-Pearson interval, and both averages: micro
   (pooled, dominated by SQL and path) and macro (the unweighted mean over
   languages). Quote the macro average and the intervals of the small
   classes next to the micro one;
4. FPR per benign source with the kind of traffic it is (web browsing,
   application traffic, production log): a rate on browsing traffic says
   little about developer content, query-DSL APIs or CMS editors;
5. `detect_request` against the per-field verdict, per tier and step
   (field context, HPP assembly, cross-field promotion), with the time of
   each path (#165);
6. mutation retention.

**Mutation retention** (#160) is a per-release metric: of the attack
requests detected before a transform, the share still detected after it.
The mutation set is derived from the attack slice by the transforms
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
complements E15, which searches for bypasses of SQL injection adaptively.

**Holdout rule.**
1. `train` is for model training, and for diagnosing misses: look at
   any record there. `val` gives the baseline and calibrates thresholds
   (owner, 2026-12-30). Neither is a release's final number.
2. `locked_holdout` gives a release's final numbers, once, after tuning has
   stopped: `semantic-eval.sh --holdout "<release and why>"`, from a clean,
   committed tree. The scripts append each use (date, commit, user, reason)
   to `docs/locked-holdout-uses.log`, in the repo rather than beside the
   data (a pulled copy or a cache, one per machine): commit the lines with
   the numbers they produced. They keep no sample records, only counts.
3. Nobody looks at `locked_holdout` records, misses or false positives,
   and no change is made because of a `locked_holdout` result. If one is (a
   regression seen there and fixed), that holdout is spent.
4. A holdout serves one release report. After that, and once it is spent,
   its numbers are labelled "seen holdout", and wafi-datasets cuts a new
   one (a new split salt in its `manifests/holdout_guard.json`, or data the
   engine has not been tuned on).

wafi-datasets keeps the salt of the retired Dev/Holdout split
(`wafi-semantic-eval-v1`) on purpose: its `holdout_guard.json` names
`openappsec_legit`, `wamm`, `modsec30d` and `waftester` as keeping that
Holdout ("legacy holdout parity") and forbids changing the salt. That
Holdout was reported for every version from v1 to v2.5, so `locked_holdout`
numbers on those four sources are "seen holdout". `nuclei_cves` is split
anew (by CVE and year), and `openappsec_malicious`, `crs_regression`,
`hf_aiwaf` and `payloads_curated` are new. Report the two groups apart
until a new holdout is cut.

### Baseline on wafi-datasets (2026-12-30)

The first numbers on wafi-datasets, on `val` (the baseline split),
replacing the retired Dev/Holdout figures as the reference (those stay in
docs/waf-semantic-engine.md and docs/semantic-declarative-engine.md,
labelled). Engine and rule file at `b5a67f1` (the rule file then at
`scripts/bench/eval/semantic-rules.conf`, now
`crates/wafi-core/waf/semantic.conf`), tooling `2c23d55`, release build,
decode on, 8 threads on a Xeon Platinum 8370C (8 vCPU); snapshot
`20261230_v1.0` (splits built 2026-12-30T02:17Z, salt
`wafi-semantic-eval-v1`). Run: `scripts/eval/semantic-eval.sh --slices
attacks_in_scope,benign_hard,benign_full`. `locked_holdout` and
`eval_temporal` were not run.

| Slice | `n` | engine M+ / H | rule file refused (M+) |
| --- | ---: | ---: | ---: |
| `attacks_in_scope` (recall) | 28,727 | 86.459% / 78.790% | 88.102% (25,309) |
| `benign_hard` (FPR) | 31,166 | 0.244% / 0.087% | 0.234% (73) |
| `benign_full` (FPR) | 104,468 | 0.236% / 0.040% | 0.255% (266) |

Attack recall counts every in-scope request, `minimal_probe` ones too
(1,932 requests, 19.1% M+); `strong_construct` alone is 91.32% / 83.24%
M+ / H. Per language, strict single-language `strong_construct` attacks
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

Benign FPR (engine, M+) by source on `benign_full`: `openappsec_legit`
(web browsing, 89,459) 0.120%; `wamm` (application traffic, 14,041)
0.969%, eight times browsing's; `hf_aiwaf` (synthetic hard benign, 872)
0.115%; `crs_regression` (CRS's own false-positive cases, 96) 3.13%.
Mutation retention on the attacks is 99.26–100% per transform
(`sql_inline_comment` the lowest; 99.964% over all); `detect_request`
adds +1 / +7 attacks (M+ / H) over the per-field verdict and no benign
request.

**API security** (`api_cve_eval`, docs/WAFI_INTEGRATION.md's commands,
`--benign 02_splits/val/benign_full.jsonl.zst`, no limit):

| Set | requests | refused by the baseline contract | KEV | IDOR/BOLA traversal caught |
| --- | ---: | ---: | ---: | ---: |
| `cves_api_security` | 1,430 | 1,429 (99.93%) | 169/169 | 10/10 (0/10 single-ID false positives) |
| `cves_api_security_temporal` | 681 | 680 (99.85%) | 75/75 | 6/6 (0/6) |

The contract is a generic one with no CVE pattern, so a CVE request is
refused because its endpoint is undocumented (`unknown_endpoint`, every
refusal); the one passed is `GET /health`, which the contract documents
as public. By category (all): `auth_bypass_bac` 1,018/1,019,
`shadow_exposure` 317/317, `graphql` 60/60, `idor_bola` 34/34. With
`--benign`, a contract learned per site (Host) from every other request
of `val/benign_full` refuses 35.05% of the rest (18,033 / 51,449; 2,320
hosts, about 45 requests each): 13,190 undocumented endpoints, 3,187
schema drift, 1,284 parameter-location conflicts, 372 parameter values.
Browsing traffic over a few dozen requests a host is the worst case for
a learned contract (every new asset path is an unknown endpoint); it is a
baseline for the learning, not a deployment FPR.

### Combining the CRS and the semantic rules (2026-12-30)

The CRS and the semantic rules together detect the most, but refused
benign requests are the CRS's. Until this study they combined as an OR: a
CRS anomaly score of 5 (PL1: one critical rule) blocked, a semantic
Medium+ finding blocked (210004/210005), an incomplete semantic inspection
added 3 to the CRS's score (210006). The question was a policy with the
OR's detection and the semantic rules' false positives, in configuration
only.

**Method.** `combo_dump` (crates/wafi-modsec/examples) runs each request
of a slice through the gateway's rule set for a proxy site (engine.conf,
crs-setup, crs-llm.conf, the proxy defaults the tuning restores, CRS
4.32.0 with semantic.conf before REQUEST-949) with `SecRuleEngine
DetectionOnly`, so every rule runs, and writes what each rule added to
`TX:inbound_anomaly_score_pl1` (from `setvar_effects`: a rule scores once
for each value it matches), the semantic findings with their languages and
tiers, the incomplete inspection and the body errors. Every policy below
is computed from those lines (`scripts/eval/combo.py table`), with the
CRS's own method and content-type lists. The default implemented was then
run through the real rule set (below); every request it refused carries a
semantic finding, a body error or a rule that blocks alone, as designed. Engine at `739779c`,
wafi-datasets `20261230_v1.0`, val only. All policies include the
body-error rules (200002–200016), which refuse whatever the policy.

| Policy | TPR | `strong_construct` | `minimal_probe` | FPR `benign_hard` | FPR `benign_full` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Semantic only (M+) | 88.19% | 93.08% | 20.29% | 0.38% | 0.38% |
| CRS only (PL1, T=5) | 63.47% | 62.78% | 72.93% | 45.18% | 22.96% |
| **OR (before)**: CRS T=5, semantic M+ blocks, incomplete +3 | **96.85%** | **98.09%** | 79.66% | 45.18% | 22.99% |
| C1 CRS T=7, semantic M+ blocks | 93.92% | 96.94% | 52.07% | 11.34% | 5.22% |
| C1 CRS T=10 | 90.99% | 95.42% | 29.55% | 8.63% | 4.33% |
| C1 CRS T=15 | 89.25% | 93.93% | 24.33% | 4.48% | 2.58% |
| C1 CRS T=20 | 88.57% | 93.37% | 22.05% | 3.65% | 2.18% |
| C2 one score: M +5, H +10, T=10 | 90.05% | 94.45% | 28.93% | 8.63% | 4.31% |
| C2 one score: M +10, H +15, T=15 | 88.30% | 92.96% | 23.71% | 4.48% | 2.56% |
| C2 one score: M +15, H +20, T=20 | 87.62% | 92.40% | 21.43% | 3.65% | 2.16% |
| C3a CRS 932–934/941/942 (the classes the semantic engine parses) log only, T=5 | 95.20% | 96.87% | 72.00% | 27.27% | 13.27% |
| C3b CRS 920420/911100 (content type, method) log only, T=5 | 95.08% | 98.07% | 53.73% | 25.25% | 15.05% |
| C3c C3a + 911/920/921/943 log only, T=5 | 92.88% | 96.60% | 41.25% | 0.58% | 0.53% |
| C3c′ C3c, the access policy rules still blocking alone | 94.70% | 96.66% | 67.55% | 25.13% | 10.76% |
| C4 932–934/941/942 count only with a semantic finding (Low+, a run with `@detectSemantic low`) of their class | 95.22% | 96.89% | 72.05% | 27.27% | 13.27% |
| C5 T=7, LFI (930) blocks alone | 95.55% | 97.57% | 67.49% | 11.34% | 5.25% |
| C6 T=7, LFI and the access policy block alone | 95.82% | 97.58% | 71.33% | 28.98% | 12.63% |

`attacks_in_scope` is 28,727 requests (26,795 `strong_construct`, 1,932
`minimal_probe`), `benign_hard` 31,166, `benign_full` 104,468 (it contains
`benign_hard`).

**Where the CRS's false positives come from.** Of the 23,622
`benign_full` requests the OR refused on the CRS alone, one rule made the
whole score in 19,577: 920420 (content type not in the allowed list) 7,925,
932270 5,065, 942550 1,882, 942100 1,552, 921140 1,223, 943110 495, 911100
347. The other 4,045 combine rules. (A rule matching two values scores
twice.) The CRS-only catches among attacks are a different
set: the LFI rules (930100/930110/930120/930130: 1,294 attacks the
semantic rules missed, against 103 benign requests), protocol rules
(920250 UTF-8 abuse 595, 920420 512, 920270 85) and the regex rules of the
semantic classes (942100 121, 932130 113, 942160 79, 932160 74, 941390
66). So single PL1 regex hits are mostly false positives on ordinary
traffic, LFI hits are mostly attacks, and 920420 is both.

**What each candidate shows.**
- C1: a threshold of 7 means no single PL1 rule blocks (a critical rule
  scores 5), and removes three quarters of the false positives; beyond 7
  the CRS adds little detection.
- C2, one score: the semantic finding has to be worth the threshold, so
  it is the OR with a higher CRS threshold (C1) or less.
- C3: dropping whole families either keeps most false positives (C3a:
  920420 remains) or loses the CRS's LFI and protocol catches with them
  (C3c reaches the semantic false-positive level at 92.88%).
- C4, agreement: the semantic engine reports Low almost never (41 attacks,
  6 benign requests on val), so requiring a semantic finding of the class
  is C3a; agreement with a Medium+ finding adds nothing, as that finding
  blocks alone.
- C6 is C1 with two exceptions that follow from the attribution: the LFI
  rules and the access policy still block alone (95.82% at 28.98% /
  12.63%: most of what is left is the content-type list, below).
- C3c′ keeps the CRS where it is precise and the access policy, and leaves
  injection to the semantic rules.

**Where the access policy refuses ordinary traffic.** 920420 alone
refused 7,925 `benign_full` requests under the OR: browser beacons and
reports (`navigator.sendBeacon` sends `text/plain`: 9,703 of the 10,155
920420 hits; `application/csp-report` 196). Under C3c′ with `text/plain`
allowed, the access policy's remaining refusals (`benign_hard` /
`benign_full`) were 920420 220 / 521 (`application/csp-report` 196, then
OHTTP, Chrome UMA, protobuf), 911100 58 / 427 (PUT 175, TRACE 164, DELETE
73, PATCH 15), 920480 21 / 103 (every one `charset=utf8` on JSON), 920450
0 / 72 (`X-HTTP-Method-Override` 68, `Content-Encoding` 4), 920440 0 / 19.
Allowing `text/plain` costs the OR 1.6 points of attacks: 469 requests,
460 of them `wamm` probes, `text/plain` POSTs caught by 920420 (429 with
an incomplete inspection), not by what they carry. A `text/plain` body is
still inspected: a body of a type no processor takes is parsed into
`ARGS` (as JSON if it is one JSON document, else as a form;
`SecRequestBodyUnknownArgs`, on by default) and CRS 901340 exposes it as
`REQUEST_BODY`, so the CRS and the semantic rules see it as before.

**The default (2026-12-30): layered by confidence.** Each class of attack
is decided by the engine that is precise for it, as F5's violation rating
or Cloudflare's managed rules beside its OWASP anomaly score do, rather
than one score summing signals of very different precision:
- injection (SQL, XSS, shell, PHP and code, generic) and protocol
  anomalies: the semantic rules decide (210004/210005); the CRS's rules for
  them (911, 920, 921, 932–934, 941–943) score and log;
- the CRS rules of classes the semantic engine does not parse, which match
  fixed names, signatures and structures: scanners (913), multipart attacks
  (922100–922130), LFI (930), RFI (931), Java (944) block alone;
- the access policy the site's tuning sets (911100, 920420, 920430,
  920440, 920450, 920480) blocks alone: it is configuration, not detection.

crates/wafi-core/waf/crs-semantic.conf sets the CRS's anomaly threshold out
of reach (10000, unless crs-setup, the policy's `anomaly_threshold` or
`before_crs` set one; 210010) and marks the rules that block alone;
210008/210009 in semantic.conf raise the score to the threshold when one
matched. The proxy sites' default lists are widened with what browsers and
APIs send as a matter of course (crates/wafi-core/src/security/waf_tuning.rs):
content types `text/plain`, `application/csp-report`,
`application/reports+json`; methods PUT, PATCH, DELETE (TRACE stays
refused); the charset spelling `utf8`. `X-HTTP-Method-Override` stays
restricted (it would carry a method past the method list). The LLM sites
keep their narrow settings. `anomaly_threshold = 5` in the policy, or
`disable_rules = ["210008-210010"]`, restores blocking on any CRS rule (the
OR); explicit `allowed_methods` / `allowed_content_types` replace the
defaults.

Through the real rule set (`combo.py conf` as the gateway loads it, the
three slices run with `SecRuleEngine DetectionOnly` and the blocking
decision read from 949110/949111, 210004/210005 and the body-error rules),
`crs_regression` left out of the headline and listed apart:

| | TPR all / `strong_construct` / `minimal_probe` | FPR `benign_hard` / `benign_full` | `wamm` | `openappsec_malicious` | `modsec30d` | `crs_regression` |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Semantic only | 89.00 / 93.15 / 22.28% | 0.38 / 0.37% | 94.77% | 81.04% | 85.84% | 23.25% |
| OR (before), CRS's lists | 97.06 / 98.10 / 80.31% | 45.17 / 22.98% | 98.75% | 94.84% | 97.96% | 80.11% |
| C6, CRS's lists | 96.36 / 97.62 / 76.04% | 28.97 / 12.61% | 98.27% | 94.47% | 96.63% | 52.66% |
| **Default: C3c′ with the widened lists** | **93.63 / 96.69 / 44.49%** | **0.65 / 1.08%** | 95.01% | 92.25% | 95.39% | 40.06% |

With `crs_regression`, the default is 92.97% / 96.62% / 42.39% TPR at
0.66% / 1.09% FPR. Other sources (OR → default): `hf_aiwaf` 84.41 →
70.70%, `nuclei_cves` 87.06 → 84.41%, `payloads_curated` 84.08 → 77.72%,
`waftester` 94.71 → 90.31%. Benign by source (`benign_full`):
`openappsec_legit` 25.89 → 0.82%, `wamm` 5.03 → 2.44%, `hf_aiwaf` 13.42 →
5.39%. Of the 737 `benign_full` requests the default refuses on the CRS
alone, the rules that block alone are 920420 325 (OHTTP, Chrome UMA,
protobuf), 911100 164 (TRACE), 920450 72, 931120 57, 930120 45, 930130 36,
920440 21, 930100 19, 930110 11, 920480 1; the semantic rules refuse 262
and the body-error rules 135. Against the OR, the default gives up 3.4
points of detection, almost all `minimal_probe` (80.31 → 44.49%:
single-rule CRS hits such as `/?id=1--`, method and content-type probes)
and 1.4 points of `strong_construct`, for 70 times fewer false positives on
`benign_hard` and 21 times fewer on `benign_full`; against the semantic
rules alone it adds 4.6 points (1,374 attacks the CRS alone refuses: LFI
and restricted files 930 in 1,290, Java 944 in 57, the access policy alone
in 25, RFI 931 in 2) at +0.3 / +0.7 points of FPR.

Caveats: val is one snapshot, and `minimal_probe` attacks carry label
noise (the `text/plain` probes above); the per-request decision is the WAF's, not
the gateway's mode (`detect` refuses nothing). Reproduce:

```bash
# sem_eval.conf: semantic.conf recording each finding's language
sed "s/setvar:'tx.semantic_%{TX.2}=%{TX.0}',/&setvar:'tx.semlang_%{TX.1}=%{TX.2}',/" \
  crates/wafi-core/waf/semantic.conf > sem_eval.conf
python3 scripts/eval/combo.py conf --no-combination --crs-defaults --semantic sem_eval.conf > base.conf
python3 scripts/eval/combo.py conf --semantic sem_eval.conf > combo.conf
for v in base combo; do for s in attacks_in_scope benign_hard benign_full; do
  cargo run --release -p wafi-modsec --example combo_dump -- --conf $v.conf \
    --eval $WAFI_DATASETS_DIR/02_splits/val/$s.jsonl.zst > out/$v.$s.jsonl
done; done
python3 scripts/eval/combo.py table out --variant base --verify combo
```

A run of the three slices takes about 10 s on 46 threads.

### 3. Protocol correctness and smuggling

| ID | Scenario | Metric |
| --- | --- | --- |
| C1 | h2spec (HTTP/2, RFC 9113 and HPACK) | conformance cases passed |
| C2 | Request smuggling: CL.TE, TE.CL, TE.TE with obfuscated Transfer-Encoding, HTTP/2 and HTTP/3 downgrades to HTTP/1.1 (the same 19 probes over each: H2.CL/H3.CL, H2.TE/H3.TE, CR, LF and NUL in names, values and pseudo-fields, connection-specific fields, a Host other than :authority), CRLF injection (smuggler and custom probes against an echo backend that records raw requests) | probes the proxy forwards ambiguously (should be 0) |
| C3 | HTTP/1.1 edge cases: obs-fold, NUL and bare CR in headers, oversized header lines and counts, duplicate Host and Content-Length, absolute-form targets | rejected, normalised, or passed; differences from RFC 9112 |
| C4 | TLS (testssl.sh) | protocol and cipher grade, known vulnerabilities |
| C5 | WebSocket conformance: Autobahn\|Testsuite (fuzzingclient) through each proxy to a conforming echo server; WaFi also with every message inspected | cases OK, NON-STRICT, UNIMPLEMENTED, FAILED |
| C6 | QUIC and HTTP/3 error handling: h3spec, on the engines that serve HTTP/3 | cases failed |
| C7 | HTTP Garden (arXiv 2405.17737): the Garden's mutations of well-formed HTTP/1.1 streams through each proxy, the forwarded bytes given to several origin servers | forwarded streams the origins disagree about, or all reject (should be 0) |
| C8 | defparam/smuggler, a public smuggling scanner, default and exhaustive Transfer-Encoding mutations | potential desyncs (checked by hand), mutations refused |

### 4. Resilience (attack.sh, extended)

The probe is legitimate traffic at a fixed rate, judged against the SLO.

| ID | Attack | Metric |
| --- | --- | --- |
| R1 | HTTP flood and TLS handshake flood (existing) | legitimate SLO kept; amplification |
| R2 | Slowloris, slow POST, **slow read** (a client that reads responses one byte at a time) | connections held; memory; legitimate SLO |
| R3 | HTTP/2: Rapid Reset, MadeYouReset, CONTINUATION, HPACK, PING and SETTINGS floods, **zero-window** stalls | same |
| R4 | WAF CPU exhaustion: many-argument bodies, deep JSON, 10,000-part multipart, gzip bombs in request bodies, ReDoS candidates | CPU per attacker request; legitimate SLO |
| R5 | Backend trouble: slow, flapping, 5xx-ing and black-holing upstreams | error rate and latency seen by clients; recovery time |
| R6 | slowhttptest's four attacks: slow headers, slow body, the many-ranges "Apache Killer" (CVE-2011-3192), slow read | legitimate SLO kept; attack connections the proxy closed |

### 5. Operations

| ID | Scenario | Metric |
| --- | --- | --- |
| O1 | Configuration reload under load | dropped or failed requests; latency spike |
| O2 | Rule update under load (a new CRS release) | the same, and time to take effect |
| O3 | Start-up: time to serve, and memory, with and without full CRS | seconds, MiB; rule compile time |
| O4 | Soak: 1 hour at 70% of SLO capacity | drift in p99, memory, open files |

### 6. LLM gateway (WaFi only; others have no counterpart)

| ID | Scenario | Metric |
| --- | --- | --- |
| L1 | Streaming completions through the gateway (mock upstream) | added time to first token, inter-token jitter, streams per core |
| L2 | Prompt-injection classifier | p50 and p99 latency per prompt length, prompts/s per core, verdict agreement |
| L3 | Prompt-injection detection on public sets (deepset, jackhhao, xTRam1 safe-guard, rikka-snow multilingual, Lakera Gandalf, PINT's example file, garak's promptinject, dan and latentinjection prompts), through the gateway; public classifiers offline beside it | precision, recall, F1, false-positive rate a set |

## Scorecard

`eval/report.py` writes one page:
- each axis's table, with the winner of each row marked;
- a per-axis summary: wins, ties within the rig spread, losses;
- the raw-output path for every number;
- under each table, the traffic it measured and, for WAF tables, the rule
  set: "realistic mix" (the seeded production mix, `mix.py`) or "repeated
  identical request" (wrk repeating one request, which favours caches such
  as the WAF's verdict cache). Read a repeated-request number only next to
  the realistic-mix one.

Nothing is averaged across axes: a WAF that is fast because it inspects less
shows up in section 2 beside its speed.

## Order of implementation

1. P1, P2, P3 (the production mix and SLO capacity), E2 (GoTestWAF), C1
   (h2spec): the largest gaps in what is measured today.
2. E5 and E6 (evasion and body coverage), C2 and C3 (smuggling), R2 slow
   read and R4 (WAF exhaustion).
3. P4 to P8, E3 and E4, O1 to O4, R5, L1 and L2.

Each scenario is a script with a fixed seed and pinned tools. `eval/all.sh`
runs every scenario on the rigs scripts/bench/proxies creates.

## Running it

The scripts are in `scripts/eval/`. They use the rigs of
`scripts/bench/proxies` (`RIG=n`, default 7; created with `up.sh` and
installed with `setup.sh`) and start a deallocated rig themselves. Results
go to `$OUT` (default `~/wafi-work/reports/eval/<date>`), one JSON-lines
file per scenario.

```bash
scripts/eval/all.sh                         # everything but the soak, then $OUT/scorecard.md (about 3 hours)
scripts/eval/all.sh soak                    # the one-hour soak, wafi and nginx (SOAK_ENGINES)
scripts/eval/all.sh gotestwaf evasion       # some scenarios
PLAIN="wafi nginx" WAF="wafi-waf nginx-waf" scripts/eval/all.sh slo
python3 scripts/eval/report.py "$OUT"       # the scorecard again
scripts/eval/parallel.sh target/release/wafi-gateway   # everything but the soak on six leased rigs at once (about 2 hours: the WebSocket run)
NRIGS=2 scripts/eval/parallel.sh <bin> h2spec tls      # some scenarios on two rigs
RIGS="4 5" scripts/eval/parallel.sh <bin> h2spec tls   # on rigs already held
DRY=1 NRIGS=4 scripts/eval/parallel.sh -               # the schedule only, no rig touched
DRY=1 NRIGS=4 DRY_ACTUAL=<run> scripts/eval/parallel.sh -   # ... with a run's real minutes
python3 scripts/eval/report.py <run> --compare <older run>   # <run>/compare-<older>.md: what changed beyond the rigs' noise
```

The rigs are a shared pool: `parallel.sh` leases `NRIGS` (6) with
`~/wafi-work/ci/rig-lease.sh`, renews the leases while it runs and releases
them when it ends, however it ends (`RIGS` instead names rigs the caller
already holds). It makes every rig ready (starts it, installs the
binary and the scripts, checks the slow upstream, a free :443 and the
binary's hash; a rig that fails is left out) and runs one calibration on
each (nginx, HTTP/1.1, GET /1k, 256 connections; `calib.jsonl`).

The scenarios then go on one queue, longest first: each rig takes the next
one whenever it finishes one (`all.sh <scenario>` into `$OUT/rig<n>`), so
a scenario that runs long holds up only its own rig. A scenario runs all
its engines on one rig, so each table compares like with like. A rig found
unreachable before a scenario puts it back and takes no more; a rig with
two failed scenarios in a row takes no more. Interrupting `parallel.sh`
ends every running scenario's process group; `$OUT/.queue` then holds the
scenarios no rig took.

At the end it merges the rigs' files into `$OUT` and writes one scorecard.
`groups.json` names the rig each scenario ran on, and the scorecard's
"Rigs" section lists each rig's CPU, calibration and scenarios, so numbers
from different tables can be weighed against the rigs' spread.
`durations.jsonl` records each scenario's rig, start, end and minutes.
The built-in `DURATIONS` only order the queue; `DURATIONS_FROM=<run>`
orders it by an earlier run's minutes instead, and the run prints its own
in the table's syntax. `STOP=1` deallocates the rigs at the end.

`DRY=1` touches no rig: it prints the queue's schedule on `NRIGS` (or
`RIGS`) rigs and, for comparison, the fixed groups parallel.sh used before
2026-12-29, each against the lower bound (the longest scenario, or the
rig-minutes shared evenly). `DRY_ACTUAL=<run or durations.jsonl>` gives
the scenarios other minutes than the ones the schedule was made from, as a
run that does not go to plan.

**Comparing two runs.** `report.py <run> --compare <older run>` writes
`<run>/compare-<older run's name>.md`. It has every WaFi row of both runs:
the rig each ran on, the old and new value, the change and a verdict.
Throughput and CPU rows are also normalised, against nginx in the same row
(same rig, same scenario) or else against the calibration of the rig each
run's scenario ran on. A change counts only beyond the noise: for measured
rows (rates, latencies, CPU, memory, time) the largest spread of one run's
calibrations (19% for 12-28 and 12-29; `--noise` overrides it), for
counts (detections, cases, findings) 5% (`--tie`). Changes beyond it get
one of these verdicts:
- **WaFi**: WaFi changed;
- **lone**: worse, but the only such row of its scenario. Confirm it with
  an A/B on one rig before acting on it;
- **rig**: another engine in the row moved the same way at least 9/10 as
  much;
- **step**: within one step of the SLO ladder;
- **noise**: within what the reference path itself moved (L1: straight to
  the mock);
- **saturated**: a tail or a CPU reading taken with the proxy's CPU 90% busy.

On 12-29 against 12-28 it reaches the conclusions reached by hand in
proxy-comparison.md:
- the SLO capacities (HTTP/1.1 and HTTP/2) are a ladder step that HAProxy
  took too;
- P4's 64-client handshake CPU is a lone reading (the A/B did not
  reproduce it);
- L1's 100-stream TTFT and 1,000-stream gap are noise;
- P5's memory, O3, O1, C6 and R5 are WaFi's.

A lone row can also be the price of a change in another row: R5's
flapping-upstream p99 rose because those requests now wait instead of
failing.

| Scenario | Script | Status |
| --- | --- | --- |
| production mix | `mix.py` (seeded; wrk2 script, h2load URI list, labelled request list), `mixcheck.py` | done |
| P1/P2 SLO capacity, HTTP/1.1 | `slo.sh` | done |
| P1/P2 SLO capacity, HTTP/2 | `h2mix.sh`, `h2stat.py` (h2load at fixed rates; percentiles from its per-request log) | done |
| P3 head-of-line isolation | `hol.sh` | done |
| P4 connection churn, TLS 1.3 resumption | `resume.sh`, `connhold/` (`-churn full\|resume`: each client keeps its own tickets) | done |
| P5 many connections (10k–100k) | `conns.sh`, `connhold/` (half from the client, half from the backend machine: one address has about 64,000 ports) | done |
| P6 scale-up | `scale.sh` | done: one vCPU, one vCPU on each physical core, then every vCPU, from the proxy's topology. Efficiency is over physical cores; hyperthreading is reported as its own gain. On a D4s_v5 (2 cores, 2 threads each) WaFi and nginx scale 0.95–0.98 over cores and gain 1.31× from hyperthreading. A first version counted vCPUs 0-1, one shared core, as "2 cores", and read hyperthreading's yield as poor scaling. |
| P7 cost | `report.py` | done: the scorecard prices SLO capacity at the run's Azure Spot and list prices |
| P8 large objects | `scripts/bench/proxies/run.sh` (extreme) | covered by the proxy kit |
| E1 CRS corpus | `scripts/bench/proxies/accuracy.sh` | covered by the proxy kit |
| E2 GoTestWAF | `gotestwaf.sh` | done |
| E3 real benign traffic | `verdicts.sh` (the mix); the large corpus is E7's 33,219 benign samples | done |
| E4 paranoia-level curves | `paranoia.sh` | done |
| E5/E6 evasion and body coverage | `evasion.py`, `evasion.sh` | done |
| E7 BlazeHTTP | `blazehttp.sh`, `blazehttp-eval.patch` | done |
| E9/E10 attack datasets, CVE PoCs | `datasets.sh`, `attackset.py` (the files are fetched at run time, pinned by commit and SHA-256, into `~/wafi-work/testdata/evalx`; never committed) | done |
| E11 default against tuned CRS | `tuned.sh` (makes the `-tuned` variants; `LEVELS` in `blazehttp.sh`) | done |
| E12 open-appsec WAF Comparison Project | deferred (its requests are in wafi-datasets, sources `openappsec_legit` and `openappsec_malicious`, split across `train`, `val` and `locked_holdout`) | deferred |
| E14 WAFFLED parsing discrepancies | `waffled.sh`, `waffled.py` (the source fetched at run time, pinned by commit and SHA-256; the echo servers built in docker on the backend; the backend's nginx routes `X-Waffled-Port` to them during the run) | done |
| E13 waf-bypass (nemesida) | `wafbypass.sh`, `wafbypass.py` (the tool pinned by commit and SHA-256, run from the client in a virtual environment) | done |
| E15 adversarial mutation | `mutation.sh`, `mutation.py` (AutoSpear and WAF-A-MoLE pinned by commit and SHA-256; their mutation code, our block/pass oracle) | done |
| E16 HttpParamsDataset | `datasets.sh` set `httpparams` (`attackset.py`; MIT, pinned). FWAF has no licence, ECML/PKDD 2007 and CSIC 2012 none usable: left out | done |
| `-rec` variants (the request body checks added on rigs set up before a1acf47) | `make_rec_variants` in `env.sh` | done |
| WAFs without the CRS (open-appsec, SafeLine CE) on E2, E5, E7, E9, E10 | `all.sh comparators`, `scripts/bench/proxies/comparators.sh` (docker on the proxy; asked for by name, not in `parallel.sh`'s list) | done |
| C1 h2spec | `h2spec.sh` | done |
| C2/C3 smuggling and edge cases | `recorder.py`, `smuggle.py`, `smuggle.sh` | done |
| C4 TLS | `tls.sh` (testssl.sh) | done |
| R1/R3 floods, HTTP/2 abuse | `scripts/bench/proxies/attack.sh` | covered by the proxy kit |
| R2 slow read, R4 WAF exhaustion | `exhaust.py`, `exhaust.sh` | done |
| R5 backend trouble | `backend.sh`, `probe.py` (per-second timeline); `/flaky` and `/count` in `proxies/slow.go` | done |
| O1 reload under load, O3 start-up | `ops.sh`, `startpoll.py` | done (Envoy and Caddy: no reload path in the bench setup). Start-up is timed from the moment `bench-proxy` starts the engine (`/run/bench-proxy.started`) to the first answered `GET /1k` over TLS, polled every 5 ms on the proxy; reload records the reload command's own time beside the error count. |
| O2 rule update under load | `ruleupdate.sh` (wafi and nginx; a rule added and the engine reloaded) | done |
| O4 one-hour soak | `soak.sh` (asked for by name: `all.sh soak`; wafi and nginx) | done |
| L1 LLM streaming | `llm.sh`, `llm.py` (`UNIQUE=1`: a different prompt each time; `MOCKS` mock instances; `LLM_KEYS`) | done |
| L2 prompt classifier | `classifier.sh` (wafi-classifier's `latency` example, then `llm.sh` with the classifier on) | done |
| C5 WebSocket | `websocket.sh` (Autobahn's Docker image on the client; gorilla/websocket's echo server on the backend, :9001; the `-ws` variants made on the proxy) | done |
| C6 HTTP/3 | `h3spec.sh` (the `-h3` variants made on the proxy) | done |
| C7 HTTP Garden | `garden.sh`, `garden/` (the Garden's images built on the client; wafi as one more transducer; `garden_fuzz.py`) | done |
| C8 smuggler | `smuggler.sh` | done |
| R6 slowhttptest | `slowhttp.sh` | done |
| L3 public prompt-injection sets | `guardsets.sh`, `guardsets.py`, `guardsets_prep.py` (sets: `scripts/testdata/fetch.sh guard`) | done |

**Run status.** `all.sh` records each scenario in `$OUT/status.jsonl`: `ok`
(exit 0, results written), `partial` (a non-zero exit, but results written:
they are in the scorecard, and the log says what failed) or `failed` (no
results). The run's own exit status is non-zero only when a scenario
failed. `STOP=1` deallocates the rig at the end; `DOWN=1` deletes it only
when every scenario was `ok` and deallocates it otherwise. (Before, the run
always ended non-zero unless `STOP=1` was set: its last line was the test
for it.)

### E7 BlazeHTTP results (2026-12-28, rig 7: Xeon 8370C, 4 vCPU)

[BlazeHTTP](https://github.com/chaitin/blazehttp) (Chaitin, GPL-3.0)
replays 33,877 requests recorded from real traffic: 658 attacks and 33,219
benign. `blazehttp.sh` runs it as an external tool. The v0.3.0 release
(SHA-256 `b4bda6cb…`) and source (`9f3ad0ab…`) are pinned and kept under
`~/wafi-work/tools`; none of its test cases are in this repository.

**How it is run.** The official binary finds a WAF's block status from one
probe request. That request's target holds raw `"`, `<` and `>`, which RFC
9112 and RFC 3986 do not allow, so an engine that refuses such a target (WaFi
answers 400) is then judged by 400: as published, it scores WaFi at 0.46%
detection and 0% false positives, a result of the probe, not of the WAF.
Its default `Host` header, the target's IP address, also matches CRS 920350
("Host header is a numeric IP address") on every request, which raises every
engine's false positives. The numbers below therefore come from the pinned
source with `blazehttp-eval.patch` (`-block 403`; each sample's status
printed) and `-H bench.test`. The official binary's own results are recorded
too (mode `official` in `blazehttp.jsonl`). PL1 is each engine's benchmark
WAF (CRS 4.32; Envoy's WASM filter carries CRS 4.14); PL4 is the `-pl4`
variant: paranoia level 4 with CRS's default anomaly threshold (5).

| Engine | PL1 detection | PL1 false positives | PL1 accuracy | PL4 detection | PL4 false positives | PL4 accuracy | ms a request, PL1 / PL4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WaFi | 78.42% | 15.09% | 84.78% | 95.14% | 49.18% | 51.68% | 10.8 / 16.2 |
| nginx + ModSecurity 3.0.12 | 78.42% | 14.99% | 84.88% | 95.29% | 49.34% | 51.52% | 60.0 / 103 |
| Caddy + Coraza 3.8 | 80.70% | 15.11% | 84.81% | 94.38% | 45.61% | 55.17% | 166 / 343 |
| Envoy + Coraza (WASM, CRS 4.14) | 77.51% | 16.58% | 83.31% | 96.81% | 71.51% | 29.82% | 82 / 110 |

Detection and false positives follow the rules, not the engine: WaFi and
ModSecurity agree within 0.2 points at both levels, while WaFi answers each
request 5.5 to 6 times faster. The false positives are CRS's: the benign set
holds real traffic that CRS refuses as it ships. At PL1, the rules behind the
benign requests refused (matches counted across them; WaFi from its log,
ModSecurity from nginx's error log at info level):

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
BlazeHTTP's README (their environment, their versions, an earlier sample set
of 33,669 requests: 575 attacks, 33,094 benign); not measured here:

| | Cloudflare (free) | ModSecurity PL1 | ModSecurity PL4 | SafeLine (free, balanced) | SafeLine (free, strict) |
| --- | ---: | ---: | ---: | ---: | ---: |
| detection | 10.70% | 69.74% | 94.61% | 71.65% | 76.17% |
| false positives | 0.07% | 17.58% | 52.46% | 0.07% | 0.22% |
| accuracy | 98.40% | 82.20% | 48.34% | 99.45% | 99.38% |
| average time | 288.96 ms | 31.15 ms | 28.89 ms | 70.05 ms | 64.34 ms |

### E9 and E10 results (2026-12-28, rig 7: Xeon 8370C, 4 vCPU)

`datasets.sh` fetches the data at run time into `~/wafi-work/testdata/evalx`
(nothing is committed), checks each file's SHA-256, builds seeded request
sets with `attackset.py` and replays them raw over TLS (`Host: bench.test`),
judging by status: 403 blocked; 400, 405, 411, 413, 414, 431, 501 and 505
refused; both count as stopped, and as a false positive for a benign request.

| Source | Pinned | Licence | Used |
| --- | --- | --- | --- |
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | commit `22a2a5f0` | MIT | SQL, XSS, path traversal, command, template, XXE, NoSQL and LDAP injection lists |
| [SecLists](https://github.com/danielmiessler/SecLists) | commit `9d4bac77` | MIT | the Fuzzing lists of the same classes |
| CSIC 2010 HTTP dataset (Spanish National Research Council), from the [msudol mirror](https://github.com/msudol/Web-Application-Attack-Datasets) | commit `424c6e1c`, test files by SHA-256 | the dataset's own terms (mirror GPL-3.0) | normal and anomalous test requests |
| CVE PoCs | written in `attackset.py` from the public advisories | | 35 request-level PoCs of 23 CVEs, 6 benign look-alikes |

E9 payloads: up to 300 unique payloads a class (seed 7), each placed in a
query argument, a form field, a JSON member and, where printable, a
`Referer` query; XXE goes in an XML body: 5,548 requests. CSIC: 3,000 normal
and 3,000 anomalous requests (seed 7). Engines: each one's benchmark WAF
(CRS 4.32 at PL1; Envoy's WASM filter carries CRS 4.14) and the `-pl4`
variants of WaFi and nginx.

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

At PL4, WaFi and nginx stop 87.4% and 87.3% of the payloads and every
anomalous CSIC request, but they also block every normal one: CRS at PL4
does not fit that application untuned.

- Request by request, WaFi stops everything ModSecurity stops. The 20
  payloads only WaFi stops are path traversal and XSS that nginx's
  libmodsecurity 3.0.12 (Ubuntu's) passes. CSIC and the CVE PoCs get
  identical verdicts.
- Envoy's lead on XXE comes from refusals: its WASM filter answers 400 to 54
  of the 102 XML bodies (and 403 to 9); the other engines parse them, and
  the rules at PL1 block 10. Headers are where CRS at PL1 looks least (24%), and
  Envoy's older CRS less still.
- The three PoCs every CRS engine passes at PL1 are Drupalgeddon2
  (CVE-2018-7600), ProxyShell (CVE-2021-34473) and F5 iControl
  (CVE-2022-1388). Azure's DRS covers them with dedicated rules; no CRS rule
  matched them at PL1.

### E11 results: CRS as shipped against tuned (2026-12-28, rig 7)

`tuned.sh` adds a `-tuned` variant of WaFi's and nginx's benchmark WAF: one
`SecAction` before `crs-setup.conf` that allows `PUT`, `PATCH` and `DELETE`
and, besides CRS's default content types (which already take every
`application/*+json`), `text/plain`, `application/x-ndjson` and
`application/graphql`. The profile was fixed from CRS's documented
settings before the run, not fitted to the test sets' false positives;
`application/octet-stream` stays refused, since its bodies go unparsed.

| BlazeHTTP | WaFi default | WaFi tuned | nginx default | nginx tuned |
| --- | ---: | ---: | ---: | ---: |
| attacks blocked | 78.42% | 74.47% | 78.42% | 74.32% |
| benign blocked | 15.09% | 11.18% | 14.99% | 8.29% |
| accuracy | 84.78% | 88.54% | 84.88% | 91.37% |

GoTestWAF scores do not move (WaFi 63.96, nginx 63.88): its sets use the
methods and content types CRS allows by default.

- About 4 points of the default detection came from refusing the method or
  content type (911100, 920420), not from recognising the attack: tuning
  removes it on both engines alike.
- **Where WaFi trails:** tuned, WaFi blocks 971 benign requests that nginx
  passes (nginx blocks 11 that WaFi passes). 926 of them are bodies of a
  type with no body processor (918 `text/plain`, 8 `application/x-ndjson`):
  browser beacons and telemetry (analytics, Sentry envelopes, Bing). For
  such a body WaFi still parses it into `ARGS`
  (`parse_form_body_with_limit(false)` in `wafi-modsec`'s
  `process_request_body`): a fail-closed choice, so an attack in it is
  inspected, where libmodsecurity leaves `ARGS` empty and only the rules
  that read `REQUEST_BODY` see it. The cost shows once those types are
  allowed: 921150 (CR or LF in an argument name) matched 1,737 times on
  WaFi and never on nginx. With CRS as shipped, 920420 refuses those
  bodies first on both engines, so the default numbers agree. The other 45
  (30 JSON bodies, 15 GET or HEAD requests) are smaller differences, such as
  942550 (JSON-based SQL injection: 749 matches against 479).
- **Follow-up (`SecRequestBodyUnknownArgs`, added after this run).** `Off`
  gives v3's handling of those bodies; E11 now also runs it as
  `wafi-tunedv3`. Replaying the 33,219 benign samples through the engine
  with the tuned profile (`wafi-modsec`, same CRS 4.32) reproduces the rig's
  11.19% with `On` and gives **8.40% with `Off`**, against nginx's 8.29%.
  The extra 942550 matches came from JSON sent as `text/plain` (beacons):
  with `Off` no sample differs on it. Sample by sample against nginx's
  statuses from the rig run, the rest is not the WaFi engine being stricter
  by accident:

  | WaFi blocks, nginx passes (47) | |
  | --- | ---: |
  | nginx refused the request line as too long (414), not judged by its WAF | 12 |
  | bodies over `SecRequestBodyNoFilesLimit`, which v3 passes uninspected (WaFi refuses them, see waf-feature-parity.md) | 8 |
  | rule matches libmodsecurity misses (two defects below, confirmed on nginx with the samples' text) | 27 |
  | **nginx blocks, WaFi passes (10)**: libinjection XSS false positives in v3's copy (URLs with `one-to-one`, `oneway-`) | 10 |

  The two libmodsecurity v3.0.12 (Ubuntu's nginx connector) defects,
  reproduced on rig 3 with single requests:
  - **`@pmFromFile` misses a phrase after a partial match.** CRS 930120's
    `lfi-os-files.data` lists `.credentials`; `?q=x.credentials`,
    `c.credentials`, `g.credentials` and `ab.credentials` are blocked, but
    `?q=config.credentials` passes (the list also holds `.config/` and
    `.config.local.php`, which suggests a failure-link defect in its
    Aho-Corasick). 23 benign JSON beacons with `"config.credentials":"include"`
    are blocked by WaFi (correctly, by the rule's text) and not by nginx.
    The same gap passes an attack: a path ending in `config.credentials`.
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
  (`RequestData::parse_unknown_body`, docs/waf-feature-parity.md for the
  security analysis). On the retired Dev slices of the semantic corpus
  (`semantic_ab.py`, against the parent commit):

  | | before | after |
  | --- | ---: | ---: |
  | `semantic.conf`, `benign_hard` refused | 1,368 (0.502%) | 813 (0.298%) |
  | `semantic.conf`, `benign_full` refused | 3,059 (0.349%) | 2,500 (0.285%) |
  | `semantic.conf`, `attacks_in_scope` refused | 151,625 | 151,627 |
  | CRS PL1 with the `-tuned` profile, `benign_hard` refused | 99,458 (36.52%) | 92,920 (34.12%) |

  Under CRS, 942550 matched 17,336 requests instead of 22,625, and 7,194
  are no longer refused; 656 `text/plain` JSON bodies are refused that
  were not (942100 and 943110 on JSON-decoded values, as they would be
  sent as `application/json`). No attack passes that was refused; two
  more are refused (a path in a JSON body with no Content-Type). Adding
  each string's form arguments under a declared type too was measured
  and kept 1,328 of the 1,368 semantic refusals: the form fragments of
  `sensor_data`, more than the JSON syntax, are what the rules took for
  attacks.

### Azure Application Gateway WAF (2026-12-28, rig 4; a paid test, approved once)

Azure's own gateway and WAF beside WaFi and nginx + ModSecurity, every
engine of a scenario on one rig (`scripts/bench/azure-waf/`: `appgw.sh`
creates and deletes the gateway, `engine.sh` makes it a `bench-proxy`
engine, `run.sh` runs the scenarios, `limits.sh` probes large bodies,
`summary.py` writes the tables below). Raw results, per-sample statuses and
the gateway's metrics: `~/wafi-work/reports/eval/appgw-20261228/`.

**Setup.**
- **The gateway:** Application Gateway **WAF_v2**, southeastasia,
  autoscale 2–10 instances, HTTP/2 on, an HTTPS listener (self-signed RSA
  2048 certificate for `bench.test`) on a **private frontend** (10.0.250.10,
  a subnet of the rigs' VNet; the public IP WAF_v2 requires had no listener
  and its NSG admitted nothing from the internet), backend: rig 4's bench
  nginx (`10.0.0.42:8080`), the same upstream as every engine.
- **The WAF policy:** managed **DRS 2.1** (CRS 3.3.2-based plus Microsoft's
  own rules), prevention, anomaly scoring, request body inspection on, body
  limit 2,000 KB and file upload limit 4,000 MB (Azure's maxima); the body
  *inspection* limit stayed at its default, 128 KB; bot manager off.
- **Reaching it:** for the efficacy and protocol scenarios, `appgw-waf` is an
  L4 passthrough (HAProxy in TCP mode) on the proxy machine, so the scripts
  ran unchanged (TLS, HTTP/2 and the WAF are the gateway's). The capacity
  run went straight to the private frontend (`TARGET_OVERRIDE`).
- **The others:** wafi-gateway `b432894` (binary `03895fb6`) and nginx 1.24 +
  libmodsecurity 3.0.12, each with CRS 4.32 (`-waf`) and with **CRS 3.3.2**
  (`-waf33`, DRS 2.1's base), PL1, threshold 5, with the request body checks
  200002–200004.
- **Not run:** no flood, DoS or attack-resilience scenario (`exhaust`,
  `slowhttp`, HTTP/2 floods): Microsoft's penetration-testing rules forbid
  DoS testing even of your own resources
  (learn.microsoft.com/azure/security/fundamentals/pen-testing).
- **Cost:** the gateway ran from about 06:26 to 09:00 UTC (about 2.6 h,
  billing from provisioning). Retail prices (southeastasia, WAF v2): fixed
  US$0.468/h, capacity unit US$0.0144/h; autoscale's 2-instance minimum
  reserves about 20 capacity units and the peak was 23.6, so about
  US$1.2 fixed + US$0.8 capacity units, **about US$2** (an estimate from
  the hours and prices; the billing export lags by a day).

#### GoTestWAF

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| score | 54.1 | 63.97 | 50.59 | 63.92 | 50.56 |
| true-positive / true-negative | 51.19 / 36.88 | 48.87 / 92.91 | 40.09 / 76.6 | 48.65 / 92.91 | 39.97 / 76.6 |

#### BlazeHTTP (judged by 403)

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| attacks blocked | 79.03% | 78.12% | 73.86% | 78.12% | 71.12% |
| benign blocked | 26.38% | 15.05% | 12.7% | 14.98% | 5.95% |
| average ms a request | 126.33 | 10.41 | 11.05 | 57.44 | 46.54 |

#### E3 production mix

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| legitimate refused (method policy apart) | 16 | 16 | 17 | 16 | 17 |
| attacks blocked | 23 of 26 | 24 of 26 | 23 of 26 | 24 of 26 | 23 of 26 |

#### E5/E6 evasion (165 attacks)

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| reached the backend | 24 | 5 | 10 | 6 | 21 |
| detected (403) | 140 | 140 | 135 | 138 | 123 |

#### Datasets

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

#### E14 WAFFLED (32 bypass shapes)

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| reached a framework parsed | 0 | 0 | 0 | 4 | 13 |

#### E13 nemesida waf-bypass

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| attacks let through | 2957 | 1762 | 3966 | 1772 | 4710 |
| benign blocked | 6 | 9 | 0 | 9 | 0 |

#### E15 SQLi mutation

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| autospear: bypass found | 0 of 30 | 2 of 21 | 2 of 21 | – | – |
| wafamole: bypass found | 5 of 30 | 5 of 21 | 5 of 21 | – | – |

#### Capacity (production mix, from 500 req/s up)

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| p99 ≤ 50 ms, req/s | 0 | 7266 | – | 0 | – |

#### Protocol

| | App Gateway DRS 2.1 | WaFi CRS 4.32 | WaFi CRS 3.3.2 | nginx CRS 4.32 | nginx CRS 3.3.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| h2spec failed (of 147) | 26 | 0 | – | 26 | – |
| smuggle.py probes: verdicts | forwarded-raw 2, normalised 6, pipelined 2, rejected 34 | normalised 1, rejected 43 | – | forwarded-raw 1, normalised 3, rejected 40 | – |
| smuggler default: potential desyncs / refused | 0 / 76 of 134 | 0 / 134 of 134 | – | 0 / 91 of 134 | – |
| smuggler exhaustive: potential desyncs / refused | 0 / 331 of 668 | 0 / 668 of 668 | – | 0 / 340 of 668 | – |
| testssl: high / medium / low findings | 0 / 1 / 7 | 0 / 0 / 0 | – | 0 / 1 / 2 | – |

#### Large bodies (status)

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
  App Gateway detects more (BlazeHTTP 79.0% vs 73.9%, payloads 62.5% vs
  55.1%, CVE PoCs 29 vs 23; every one of the 30 SQL injection seeds blocked
  before mutation) and blocks far more legitimate traffic (BlazeHTTP 26.4%
  vs 12.7% and 6.0%; GoTestWAF's benign set 36.9% passed vs 76.6%): Microsoft's
  rules add detection and false positives alike. CRS 4.32 on WaFi comes
  within a point of App Gateway's detection (78.1% vs 79.0%) with 15.1%
  benign blocked against 26.4%.
- **Evasions:** 24 of 165 reached the backend through App Gateway, 5
  through WaFi with CRS 4.32 and 10 with CRS 3.3.2.
- **Large bodies:** App Gateway inspects the first 128 KB of a body: an
  attack after 136 KB of a form or JSON body **passed (200)** up to its
  2,000 KB body limit, beyond which it refused (403). WaFi and nginx refuse
  such bodies (400: `SecRequestBodyNoFilesLimit` 128 KiB with 200002), and
  WaFi refuses a 100 MB upload (413, its body limit). App Gateway inspected a
  form field after a file of up to 100 MB in a multipart body.
- **Latency:** BlazeHTTP's average per request through App Gateway was 126
  ms against 10 ms for WaFi and 57 ms for nginx (the same client, one rig;
  the gateway's path adds a VNet hop and the passthrough). In the capacity
  run App Gateway did not meet the 50 ms p99 SLO at the first step, 500
  req/s (p50 9.6 ms, p99 221 ms; 625 req/s: p99 303 ms), so its capacity
  reads 0 from 500 up; a lower start was not measured. WaFi held 7,266
  req/s within the SLO; nginx + ModSecurity also missed it at 500 req/s.
  Autoscale reached 23.6 capacity units at its peak.
- **Protocol:** App Gateway fails the same 26 h2spec cases as nginx (WaFi
  0), forwards 2 of the smuggling probes raw where WaFi forwards none, and
  shows no smuggler desync; testssl finds one medium (no security headers)
  and seven low items.

**Open (for the lead; not analysed here):**
- **BlazeHTTP's official mode** gives WaFi 1.22% detection and 0.06% false
  positives: its calibration probe (a GET whose query holds raw `"`, `<`,
  `>`) is answered 400 by WaFi's HTTP parser, even without the WAF, so the
  binary counts only 400s as blocks. The block-by-403 rows above are the
  comparable ones.
- **Why App Gateway blocks so much legitimate traffic** (BlazeHTTP 26.4%,
  GoTestWAF 36.9% of the benign set passed): diagnostics were off (Log
  Analytics is paid), so the rules are unknown; the per-sample statuses are
  kept (`blazehttp-appgw-status.txt`: 24,594 × 200, 9,282 × 403, 1 × 400).
- **WaFi with CRS 3.3.2 blocks 12.7% of BlazeHTTP's benign set against
  nginx's 6.0%** with the same rules (CRS 4.32: equal). A local engine replay
  (`replay_raw`) of the same set with CRS 3.3.2 gives 8.75%, closer to nginx;
  the gateway path adds the rest (920420 matched 3,657 times on the rig
  against 1,438 for nginx). Not explained yet.

### WAFs without the CRS: open-appsec and SafeLine (2026-12-28, rig 7)

Two free WAFs that detect without the OWASP CRS, installed on the rig's
proxy by `scripts/bench/proxies/comparators.sh` as `bench-proxy` engines and
run by `all.sh comparators` (GoTestWAF, BlazeHTTP, evasion, datasets):

| Engine | Version | Licence | Detection | Settings |
| --- | --- | --- | --- | --- |
| open-appsec (Check Point) | 1.1.38, images pinned by digest | Apache-2.0 | machine learning (the free basic model; the advanced one needs an account) | the vendor's prevent policy (`config/linux/v1beta2/prevent`, pinned by SHA-256): prevent-learn, web attacks blocked from "high" confidence; cloud logging off |
| SafeLine CE (Chaitin) | 9.4.7, the vendor's installer | free; sources GPL-3.0 | semantic analysis | one site on :443, protection at its defaults (blocking, every detection module at default) |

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
  path-traversal payloads. Its BlazeHTTP numbers match
  Chaitin's own published ones for the free edition (71.65% detection,
  0.07% false positives). WaFi with CRS at PL1 has the fewest evasions and
  the most CVE PoCs and CSIC attacks stopped, but trails open-appsec on raw
  detection and SafeLine on false positives.
- **open-appsec learns, so runs are not reproducible without a reset.** In
  prevent-learn it adapts to the traffic it sees: replaying the payload
  set against one deployment, the second run blocked 4,168 against the
  first run's 4,508. Every `bench-proxy openappsec-waf` therefore starts a
  fresh deployment (containers and learned state removed). From fresh
  state, two runs of the payload set blocked 4,429 and 4,440 of 5,548, with
  87 verdicts (1.6%) differing between them: its results carry about that
  much noise. Its NGINX attachment also fails open (a 50 ms verdict timeout,
  the vendor's default), which cannot be seen from outside; the runs saw no
  errors or 5xx statuses.
- **Start-up needs care.** SafeLine answered the readiness attack with 403
  once at start-up, then passed every request until its management service
  had pushed the policy (about 30 s later). A first BlazeHTTP run went
  through it unexamined (0% detection) and was discarded; the start hook now
  waits for the management service and five consecutive blocks.
- GoTestWAF refuses to test an engine that passes its one pre-check attack,
  as open-appsec does; `gotestwaf.sh` passes `--skipWAFBlockCheck` for every
  engine (no change for engines that block it).
- Times a request (BlazeHTTP, 32 connections): open-appsec 36.9 ms, SafeLine
  17.0 ms, WaFi 10.8 ms. The comparators run in containers (SafeLine's
  tengine and open-appsec's NGINX on the host network), so these are
  indicative only.

### E14 WAFFLED results (2026-12-28, rig 3: Xeon 8370C, 4 vCPU)

WAFFLED's database: 32 requests that passed at least one WAF in the
paper's tests (10 JSON, 15 multipart, 7 XML) and 4 plain "detectable"
controls, each sent to every framework that takes its kind (217 and 28
request-framework pairs). A bypass is a request a framework answered with
the attack payload in a parsed field. wafi-gateway `4979720`.

| | requests parsed with the payload, of 32 | pairs, of 217 | controls parsed, of 4 |
| --- | ---: | ---: | ---: |
| no WAF, straight to each framework | 29 | 86 | 4 |
| no WAF, through the backend's router | 29 | 92 | 4 |
| WaFi (bench rules) | 12 | 33 | 0 |
| nginx + ModSecurity (bench rules) | 8 | 21 | 0 |
| Caddy + Coraza (bench rules) | 8 | 29 | 0 |
| Envoy + Coraza (Coraza's recommended configuration, CRS 4.14) | **0** | **0** | 0 |
| WaFi + the recommended body checks | **0** | **0** | 0 |
| nginx + the recommended body checks | 4 | 17 | 0 |
| Caddy + the recommended body checks | **0** | **0** | 0 |

- **The body-error rules decide it.** Every request that passed a CRS
  engine was one its body parser could not read (REQBODY_ERROR), so no
  argument was inspected. The bench rules (`waf.conf`) take ModSecurity's
  recommended engine settings but not its request body checks (200002
  REQBODY_ERROR, 200003 multipart strict errors, 200004 unmatched
  boundary). With them (the `-rec` variants), WaFi and Caddy refuse every
  request; Envoy's filter loads Coraza's recommended configuration, which
  has them, hence its 0. The gateway's shipped `engine.conf` has them
  too. nginx still passes 4: the XML requests with a DOCTYPE of internal
  entities, which libxml2 parses (no body error) and whose payload in an
  element no PL1 rule matched.
- **Without those checks WaFi trails nginx by 4 requests**: multipart
  parts with a NUL byte in a part header line, which WaFi's multipart
  parser drops (REQBODY_ERROR) while libmodsecurity, Flask, FastAPI,
  Laravel, Spring Boot and Express read the part. Recorded as a finding for
  the security owner; reachable only in rule sets without a REQBODY_ERROR
  rule.
- Without the body checks, the XML requests (a DOCTYPE with internal
  entities) pass every CRS engine: WaFi's and Coraza's parsers refuse the
  document (a body error, nothing inspected), libmodsecurity's reads it
  and no PL1 rule matches the element. JSON with a NUL byte after a key
  passes WaFi and nginx the same way (a body error in WaFi, none reported
  by libmodsecurity, whose parser stops there).
- The run was repeated after the rigs' interference window (stray
  scenario scripts drove rigs 2-6 from 03:08 to 05:17 UTC, switching
  engines): the numbers above are the clean rerun (05:18), identical to the
  first.
- The router (the backend's nginx with underscores and invalid header
  names allowed) changes little: 92 pairs parsed against 86 straight.

### E13 waf-bypass results (2026-12-28, rig 4)

nemesida-waf/waf-bypass `887f2f9`: 6,810 attack tests (a payload in one
zone, with the tool's encodings) in 17 categories and 19 tests of its
false-positive set; blocked means 403. Engines with the request body checks
(`-rec`; Envoy: Coraza's recommended configuration, CRS 4.14); CRS at PL1.
wafi-gateway `4979720`. The first run (05:08-05:16) fell in the rigs'
interference window and was discarded; these are the clean rerun's.

| attack tests let through | WaFi | nginx + ModSecurity | Caddy + Coraza | Envoy + Coraza |
| --- | ---: | ---: | ---: | ---: |
| XSS (5,095) | **1,179** | 1,185 | **1,179** | 1,908 |
| SQLi (290) | **122** | **122** | **122** | 156 |
| RCE (300) | **115** | 117 | **115** | 152 |
| SSTI (211) | **80** | **80** | **80** | 122 |
| SSRF (164) | **57** | **57** | **57** | 82 |
| LFI (150) | **51** | 53 | **51** | 70 |
| CM (135) | **27** | **27** | **27** | 29 |
| NoSQLi (106) | **14** | **14** | **14** | 29 |
| LDAP (84) | **22** | **22** | **22** | 45 |
| SSI, RFI, OR, API, GraphQL, MFD, Misc, UWA (275) | **95** | **95** | 99 | 133 |
| **all (6,810)** | **1,762 (25.9%)** | 1,772 (26.0%) | 1,766 (25.9%) | 2,726 (40.0%) |
| false-positive set blocked (of 19) | 9 | 9 | 9 | **5** |
| other answers (400: two API and one multipart body) | 3 | 3 | 3 | 76 |

- With one rule set, the three CRS 4.32 engines are within 10 tests of
  each other; WaFi lets through the fewest. Envoy's filter, with CRS 4.14,
  lets through 954 more, and refuses 75 of the CM (cookie) tests with 400.
- About a quarter of the tool's attacks pass CRS at PL1 on every engine:
  its XSS set is mostly event handlers and encodings PL1 leaves to
  libinjection, its SSTI, SSRF and RCE sets contain fragments
  (`{{7*7}}`, internal URLs) PL1 does not score. Its false-positive set
  (19 benign requests) is blocked 9 times by every CRS 4.32 engine.

### E16 HttpParamsDataset results (2026-12-28, rig 4)

HttpParamsDataset (github.com/Morzeux/HttpParamsDataset `926670a`, MIT):
all 31,067 labelled parameter values, each as the `q` query argument; same
engines and rig as E13 (clean rerun after the interference window).

| | WaFi | nginx + ModSecurity | Caddy + Coraza | Envoy + Coraza |
| --- | ---: | ---: | ---: | ---: |
| SQL injection stopped (10,852) | **99.9%** | **99.9%** | **99.9%** | **99.9%** |
| XSS (532) | 97.2% | 97.2% | 97.2% | **97.4%** |
| path traversal (290) | **62.8%** | **62.8%** | **62.8%** | 59.3% |
| command injection (89) | **49.4%** | **49.4%** | **49.4%** | **49.4%** |
| all attacks (11,763) | **98.5%** | **98.5%** | **98.5%** | 98.4% |
| normal values blocked (19,304) | **0** | **0** | **0** | 2 |

- The set is easy for CRS: its SQL injection is mostly classic
  tautologies and UNIONs; the path-traversal and command values that pass
  are fragments without a traversal to a known file or a shell construct
  PL1 scores. Again the CRS 4.32 engines agree to the request.
- Left out: FWAF (no licence), the ECML/PKDD 2007 challenge data and CSIC
  2012 (no licence that allows use outside the original research).

### E15 adversarial mutation results (2026-12-28, rig 3)

60 SQL injection seeds (E9's PayloadsAllTheThings and SecLists files, a
seeded shuffle, the first 60 AutoSpear's parser takes), each as the `id`
query argument; the engines with the request body checks (`-rec`, the same
as `waf.conf.in` since a1acf47; Envoy: Coraza's recommended configuration
and its CRS 4.14). AutoSpear: MCTS guide, 10 attempts of up to 10 steps;
WAF-A-MoLE: 50 rounds of 20 mutants. Seed 7. wafi-gateway `4979720`.

| | WaFi | nginx + ModSecurity | Caddy + Coraza | Envoy + Coraza |
| --- | ---: | ---: | ---: | ---: |
| seeds passed unmutated (CRS PL1 does not see them) | 14 | 14 | 14 | 14 |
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
  CRS at paranoia level 1 leaves to libinjection, which these shapes
  evade. Higher paranoia levels add the rules that score them.
- The variants are the tools' claims of semantic equivalence; they were not
  executed against a database.
- Against a WAF that answers only blocked or passed, WAF-A-MoLE's search
  never finds a better mutant than its parent and keeps mutating the seed
  one step at a time: it is the tool's own algorithm, reported as is.
- Tools: AutoSpear `97e7163`, WAF-A-MoLE `4a2cb94` (only their mutation
  code runs: AutoSpear's attacker and SQL tree, WAF-A-MoLE's SqlFuzzer);
  Python dependencies on the client as recorded in
  `$OUT/mutation/pip-freeze.txt` (numpy, sqlparse, randomwords,
  Levenshtein, sql-metadata).

### C5–C8, R6 and L3 results (2026-12-28; rigs 2 and 7, Xeon 8370C, 4 vCPU)

wafi-gateway `4979720` (the final run's build); the other engines as in the
proxy kit. The WAF variant here (wafi-wsi, wafi-wsil) loaded the rig's WAF
configuration of that day, `scripts/bench/waf-compare/waf.conf.in` before
`a1acf47`, so without the 200002–200004 body checks.

**Possible contamination.** Orphaned scenario scripts of an interrupted
final run switched engines on rigs 2–6 from 03:08 to 05:17 UTC. C5's runs
on rig 2 for wafi-ws, wafi-wsi, nginx-ws and haproxy-ws fell in that window;
each completed all 475 cases with no refused connection (a switch shows as
one), so their verdicts are kept, and no timing is reported from them.
Envoy's and Caddy's rig-2 runs were cut short by a switch and were rerun on
rig 7. R6 and C8 ran on rig 2 after 05:17; C6, L3 and C7 ran on rig 7.

**C5 WebSocket (Autobahn|Testsuite 25.10.1, 475 cases, 9.3–9.8 left out).**

| | WaFi | WaFi, messages inspected | nginx | HAProxy | Envoy | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| OK | 472 | 237 | 472 | 472 | 472 | 472 |
| non-strict | 0 | 10 | 0 | 0 | 0 | 0 |
| unimplemented | 0 | 216 | 0 | 0 | 0 | 0 |
| failed | 0 | 9 | 0 | 0 | 0 | 0 |

- As a proxy every engine passes the frames through, and all conform.
- With every message inspected, the 216 unimplemented cases are
  permessage-deflate (12.*, 13.*): inspection does not negotiate it, by
  design. The 9 failures are the WAF's refusals, not protocol errors: a
  text message holding a NUL byte (6.7.1; CRS 920270), and text messages of
  256 KiB to 16 MiB and binary ones of 4 MiB or more (9.1.2–9.1.6,
  9.2.4–9.2.6), which the rig's rules hold to their request-body limits
  (`SecRequestBodyNoFilesLimit` 128 KiB, `SecRequestBodyLimit` 12.5 MiB):
  over them a message is refused, not passed uninspected. With the limits
  raised to 32 MiB (wafi-wsil): the messages up to 1 MiB pass (9.1.2, 9.1.3); those of 4 MiB or more still fail, the connection closed after about 31 s for text and binary not echoed within 10 s, with nothing logged (fixed in #129: below); NUL is still refused (920270). The 10 non-strict cases (reserved
  bits and opcodes, a stray continuation frame, invalid UTF-8 split over
  frames) end the connection as required, but the valid message sent just
  before the bad frame is not echoed first: the inspected path holds a
  message until it is judged, and the bad frame ends the connection before
  that. For invalid UTF-8 the failure comes at the message's end, not at
  the first bad fragment.

**C5 after #129 (2026-12-28, rig 4, the same suite).** The inspected
relay now runs both directions at once (a 4 MiB+ message failed because
the relay wrote the whole message upstream while the echo server, which
streams, was already writing it back and nobody read it), agrees
permessage-deflate with the client and inflates its messages for
inspection, delivers the upstream's reply in flight before closing on a
protocol error, and fails invalid UTF-8 as its bytes arrive.

| | before | after |
| --- | ---: | ---: |
| WaFi (wafi-ws): OK / non-strict / unimpl. / failed | 472 / 0 / 0 / 0 | 472 / 0 / 0 / 0 |
| inspected (wafi-wsi) | 236 / 12 / 216 / 8 | 312 / 0 / 0 / 160 |
| inspected, WAF limits 32 MiB (wafi-wsil) | 240 / 11 / 216 / 5 | 316 / 1 / 0 / 155 |
| inspected, WAF in detect mode (wafi-wsid) | 241 / 11 / 216 / 4 | **472 / 0 / 0 / 0** |

- wafi-wsil: the 4–16 MiB messages (9.1.4–9.1.6, 9.2.4–9.2.6) pass. Its
  155 failures are the WAF's verdicts, logged one by one (`WebSocket
  connection closed by policy`, reason and close code): 6.7.1 (NUL, CRS
  920270) and 154 compression cases (12.1, 12.4, 13.*), whose inflated
  random text and HTML CRS refuses (932370 136 times, 941xxx XSS rules on
  12.4's HTML) exactly as it refuses the same text uncompressed. In detect
  mode (wafi-wsid), where the same messages are inflated and judged but
  the verdicts only logged, all 475 cases conform
  as the plain proxy does: 472 OK, 3 informational, the compression cases
  included (before: 216 unimplemented, 11 non-strict, the 8 and 16 MiB
  messages failed).
- wafi-wsi additionally refuses text over the rig rules' 128 KiB body limit
  (9.1.2–9.1.6; rule 200002 or the limit itself), as designed.
- The one non-strict case left (4.1.5 in one of three inspected runs: the
  echo of the message before a reserved opcode not received) is timing;
  the other runs passed it.

**C6 h3spec v0.1.15 (86 cases; by name, `bench.test`: Envoy's QUIC refuses
an IP address as the server name).**

| | WaFi | Caddy | HAProxy | Envoy |
| --- | ---: | ---: | ---: | ---: |
| cases failed | **18** | 25 | 26 | 27 |

nginx is not measured: Ubuntu's 1.24 is built without HTTP/3. Every engine
fails `MAX_PUSH_ID goes down`. WaFi's 18:
- accepts a request carrying `connection`, `keep-alive`,
  `proxy-connection`, `transfer-encoding`, `upgrade` or `te` (other than
  `trailers`) instead of treating it as malformed (RFC 9114 §4.2); Caddy
  and HAProxy refuse all six, Envoy accepts them too;
- QPACK and control-stream errors it does not raise: a closed or cut
  encoder or decoder stream, an over-capacity dynamic table, a zero Insert
  Count Increment, a SETTINGS frame cut mid-parameter, a repeated setting,
  CANCEL_PUSH on a request stream or with a bad ID, MAX_PUSH_ID going
  down, an over-long control-stream frame;
- the draft `quic_transport_parameters` extension alone (0xffa5) is not
  refused with `missing_extension`.

**C6 after WaFi's own HTTP/3 (8db9f2f; 2026-12-29, rig 3, the same
h3spec).** WaFi fails 1 of 86, the draft-extension case: rustls 0.23's
QUIC handshake falls back to 0xffa5 whatever the version (rustls#3562,
#130). The six connection-specific fields are stream errors
(H3_MESSAGE_ERROR), and the QPACK and control-stream cases connection
errors. The other engines were not run again.

**C2 over HTTP/2 and HTTP/3 (2026-12-29, rig 3; `smuggle.sh wafi-h3
caddy haproxy-h3 envoy-h3`).** The 19 downgrade probes of `smuggle.py`,
each over HTTP/2 (ids 1001–1019) and HTTP/3 (2001–2019), to an HTTP/1.1
backend. No engine let a hidden request reach the backend (no desync),
nor forwarded CR, LF, NUL, `transfer-encoding` or another host:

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
- WaFi before the change of this date (h3.rs `StreamAbort`) also rejected
  all 19 HTTP/3 probes, but answered the five whose body disagrees with
  `content-length` 502 (the proxy's answer to a failed body) rather than
  resetting the stream with H3_MESSAGE_ERROR; nothing reached the backend.
  Now every one is reset 0x10e.
- HTTP/1.1 probes of the same run, WaFi: rejected 38, normalised 2.

**C7 HTTP Garden (commit `b417e80`; 800 mutated streams, seed 1; origins:
gunicorn, waitress, aiohttp, uvicorn, nginx, hyper, Go's net/http).** 521 of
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

**C8 defparam/smuggler (commit `2be871e`; its client patched to TLS 1.3,
the only version the proxies take), on rig 7.** No engine gave a potential
desync with either mutation set: every mutation was answered in time. What
differs is how many of the obfuscated `Transfer-Encoding` requests each
proxy refuses outright (both probes answered 4xx) rather than normalising
and forwarding:

| | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: |
| default set (134 mutations): refused | **130** | 76 | 99 | 124 | 103 |
| exhaustive set (668): refused | **666** | 81 | 657 | 665 | 392 |

**R6 slowhttptest (8,000 attack connections, 40 s; legitimate GET /1k at
100/s, a new TLS connection each).**

| attack | WaFi | nginx | HAProxy | Envoy | Caddy |
| --- | --- | --- | --- | --- | --- |
| slow headers (-H) | 100/s; 7,717 of 8,000 closed | 100/s; 0 of 8,000 closed | 99/s; 0 of 8,000 closed | 100/s; 0 of 8,000 closed | 100/s; 1 of 8,000 closed |
| slow body (-B) | 100/s; 0 of 8,000 closed | 100/s; 0 of 8,000 closed | 100/s; 6,686 of 8,000 closed | 99/s; 7,940 of 8,000 closed | 100/s; 7,857 of 8,000 closed |
| many ranges (-R, 1,000 connections) | 100/s; 690 of 1,000 closed | 100/s; 691 of 1,000 closed | 100/s; 692 of 1,000 closed | 100/s; 689 of 1,000 closed | 100/s; 697 of 1,000 closed |
| slow read (-X) | 99/s; 0 of 8,000 closed | 99/s; 0 of 8,000 closed | 100/s; 0 of 8,000 closed | 100/s; 0 of 8,000 closed | 100/s; 0 of 8,000 closed |

Legitimate traffic: requests/s served; then the attack connections the
proxy had closed at the end. No engine lost legitimate traffic. WaFi closes
slow-header connections at its header deadline (nginx and Caddy kept
theirs); slow bodies that keep trickling and slow readers stayed connected
within the 40 s on WaFi as on nginx;
HAProxy, Envoy and Caddy closed most slow bodies; the many-ranges request is answered
by the upstream (nginx serves ranges) on every proxy.

**L3 prompt-injection detection.** Through the gateway: block mode, `f16`,
defaults but `fail_open = false` (no request errored). Beside it, offline
with transformers 4.51.3 and torch 2.5.1 (CPU), truncated at 512 tokens:
the original of the model WaFi runs (protectai/deberta-v3-base-prompt-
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
  0.22). It skips texts that are not mostly Latin script (`latin_only`, the
  model being English-trained): on the multilingual set it misses 191 the
  model alone catches, and avoids 40 of its false positives (FPR 3.3%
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

### P4, P5, HTTP/2 capacity, R5 and O2 results (2026-12-28, rig 7, WaFi and nginx)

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
| R5 errors (half the answers 503) | upstream requests a client request (retries) | 1.0 | 1.0 |
| O2 rule update under load | seconds to effect; failed requests | 2; **0** | 2; 63 |

P5 since: 8.1–8.6 KiB an idle HTTP/1.1 TLS connection at 10k–50k
connections (nginx 15.0–16.1 on the same rig), after the change of #120
(2026-12-29, rig 3; docs/performance-tuning.md §23).

Two of these are findings for the gateway, not the harness. At 512
concurrent clients WaFi resumed 11.8% of TLS sessions where nginx resumed
99%: WaFi sets no session ticketer, so rustls keeps resumable sessions in its
default in-memory cache of 256 entries, and more returning clients than that
evict each other; nginx issues stateless tickets. And an idle keep-alive
connection costs WaFi about 1.7 KiB more than nginx.

### O4 one-hour soak (2026-12-28; WaFi on rig 7, nginx on rig 3, both Xeon 8370C)

The production mix over HTTP/1.1, 256 connections, each engine at 70% of its
own SLO capacity, for 60 one-minute wrk2 runs (`soak.sh`; the two hours ran
at the same time on two rigs).

| Measure | WaFi | nginx |
| --- | ---: | ---: |
| rate (share held) | 40,737/s (100%) | 32,589/s (99%) |
| p99, median of the first ten minutes / the last ten | 2.50 / 2.50 ms | 2.99 / 2.94 ms |
| resident memory, first minute / last | 74 / 81 MiB | 165 / 166 MiB |
| open descriptors, first minute / last | 216 / 230 | 223 / 143 |
| errors per million requests | 148 | 206 |

Neither engine drifted in latency. WaFi's memory sat at 71–74 MiB for ten
minutes, rose to 83 MiB in minutes 11–12, then stayed between 79 and 84 MiB
for the rest of the hour: a step, not a leak. The errors are socket
errors and non-2xx/3xx answers together, at similar rates for both; this
run did not tell them apart (soak.sh now records each).

### L1 harness and stream write coalescing (2026-12-29, rig 3: Xeon 8370C, 4 vCPU)

The harness (issue #121). At 4,000 streams the direct path had failed
862,152 times: one wafi-http server (the mock) takes at most 4,096
connections and resets the rest (227,452 resets counted in a rerun). llm.sh
now runs `MOCKS` (2) mock instances, on ports 8000 and up, the gateway's
pool lists them and the direct clients spread over them: 1 failure at 4,000.
llm.py reads with an asyncio protocol (one callback a read) instead of
awaiting each line, about half the client's user CPU; failures are counted by
cause (`errors`), a dead mock is restarted (and said so) before the next run,
the mock is listening before a run starts, and a gateway row carries
`cpu_us_per_token`. Even so the rig's 16-vCPU Python client and 8-vCPU mock
carry only about 1,500 streams at 200 tokens a second (each token a packet,
mostly kernel time): a direct row's `rig_rate`, its completions a stream
against the first direct row's, was 0.95 at 1,000, 0.78–0.87 at 2,000 and
0.49 at 4,000 (`rig_saturated` below 0.9). Rows past that measure the rig;
the default steps are now 100, 1,000 and 2,000. The gateway's own limit is
below it: 4 cores busy at about 1,000 streams.

Where a token's CPU goes (perf at 1,000 streams, 28 µs a token): 66% kernel
(each token a packet in from the backend, an ACK back, a TLS record and a
packet out to the client, and conntrack on both), 30% the gateway.

`stream_coalesce_ms` (docs/gateway.md), base `1a45c53` against the change
with a 20 ms window, alternated on rig 3, gateway path (the mock's tokens are
6.7 ms apart):

| Streams | Build | CPU | µs a token | TTFT p50 / p99 | Gap p50 / p99 |
| ---: | --- | ---: | ---: | ---: | ---: |
| 100 | base (3 runs) | 0.54–0.64 | 38–44 | 52 / 55–57 | 6.3 / 7.5–7.9 ms |
| 100 | 20 ms window (2) | 0.42–0.47 | 30–34 | 52 / 56 | 0 / 22 ms |
| 1,000 | base (3) | 3.65–3.96 | 26–29 | 55–62 / 72–79 | 6.4 / 11–15 ms |
| 1,000 | 20 ms window (2) | 2.76–2.92 | 20–21 | 53 / 62–71 | 0 / 23–24 ms |
| 2,000 (rig saturated) | base (2) | 3.94–4.0 | 17–18 | 110–128 / 151–169 | 0 / 47–65 ms |
| 2,000 (rig saturated) | 20 ms window (2) | 3.93–4.0 | 17 | 92–94 / 141–164 | 0 / 57–62 ms |

- A window pays only when it spans two or more token gaps. 10 ms (1.5 gaps)
  cut nothing (3.62 cores, 26 µs a token) and delayed most tokens to the
  window's end.
- The first version read the backend while holding output, so each token
  still woke the stream: 20 ms then saved 15% (23.5 µs) with a worse TTFT
  p99 (103 ms). Reading the backend without registering for wake-ups while
  output is in hand (the window's timer wakes the stream) made it 25%.
- Saturated, the gateway already coalesces (the events that arrived while it
  was busy go in one write): 17 µs a token with or without a window.
- The default stays 0: a window trades token cadence (gap p99 +10 ms) for
  CPU, and only pays for streams faster than half the window.

### LLM gateway results (2026-12-27, rig 5: Xeon 8370C, 4 vCPU)

L1, streamed completions (mock backend: 50 ms to the first token, then 200
tokens a second, 64 tokens; each completion on a new TLS connection), with
the stream read in the client's connection (`994dfa3`):

| Streams | CPU | Tokens/s | First token p50 / p99 (direct: 52 / 53–70 ms) | Gap p99 |
| ---: | ---: | ---: | ---: | ---: |
| 500 | 2.14 cores (29 µs a token) | 72k | 52 / 61 ms | 8.5 ms |
| 1,000 | 3.83 | 137k | 58 / 80 ms | 13.2 ms |
| 2,000 | 3.97 (saturated) | 225k | 126 / 208 ms | 71 ms |

Before that change: 33 µs a token at 500 streams, and 182k tokens/s with
246 / 367 ms to the first token at 2,000. What a token still costs is mostly
the kernel: one read from the backend and one TLS write to the client (system
calls are 42% of the CPU).

L2, the prompt-injection classifier (protectai/deberta-v3-base-prompt-injection-v2,
wafi-classifier, 4 threads, nothing else running):

| Prompt tokens | f16 p50 / p99 | int8 p50 / p99 |
| ---: | ---: | ---: |
| 32 | 30 / 72 ms | 21 / 44 ms |
| 128 | 106 / 109 ms | 72 / 75 ms |
| 512 | 540 / 724 ms | 422 / 431 ms |
| 1,024 | 1.09 / 1.10 s | 0.82 / 0.84 s |
| 2,048 | 2.43 / 2.87 s | 1.71 / 2.05 s |
| 64-token prompts a second, one core | 10.2 | 14.9 |

bf16 is f16 on this CPU, which has no bf16 instructions. In the gateway (the
defaults: 2 threads, 2 batches of up to 8, 3 s timeout, fail open; every
prompt different, so the cache never answers), streams with the classifier
on:

| Streams | Off: completions/s, first token p50 | On (f16) | On (int8) |
| ---: | ---: | ---: | ---: |
| 10 | 23/s, 52 ms | 20/s, 98 ms (p99 363) | 21/s, 80 ms (p99 178) |
| 50 | 115/s, 52 ms | 39/s, 913 ms | 56/s, 511 ms |
| 200 | 450/s, 52 ms | 65/s, 3.05 s (verdicts time out and pass) | |

Scoring runs on its own threads and is awaited: the token gaps of streams
already running stay as without it (p99 about 8 ms). Its capacity, about 40
short prompts a second with the defaults, bounds the rate of new completions.
Raising the classifier's thread pool to use all four cores (90% CPU instead of
55%) gave 41 instead of 39 a second: a short prompt costs about 25 ms of a
core, and more threads on one small batch do not shorten it. int8 is the
lever, where its verdict changes are acceptable (docs/gateway.md).

Since then (same rig, both builds measured in one session, block mode, every
prompt different), completions a second and first token p50 / p99:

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
  waiting out the timeout. The model still scores about 40 prompts a second.
- Batching across requests is compute-bound on this CPU (1.1–1.2×), and
  stronger on AMX (1.3–1.45×): docs/gateway.md, "Capacity".

Notes:
- **Engine switching.** `bench-proxy` stops every engine and waits for :443
  to be free before starting the next; a leftover engine sharing the port
  (reuseport) would otherwise take part of the next one's traffic.
- **Tool fixes.** go-ftw's cloud mode (proxy kit, `go-ftw-cloud.patch`);
  GoTestWAF panics on a random delay of 0 (1 ms is used); h2spec's release
  binary offers only TLS 1.2 (it is rebuilt with a current Go).
- **Security findings.** A scenario that finds a weakness in WaFi records it
  in `docs/` with its fix and regression test (the repository is private
  since 2026-12-28; docs/decisions.md).
