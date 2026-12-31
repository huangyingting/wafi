# WAF engine benchmark: wafi-modsec against libmodsecurity and Coraza

How fast WaFi's WAF engine (`wafi-modsec`) evaluates the same rules as the
two other ModSecurity-compatible engines: libmodsecurity v3 (C++, the
reference implementation) and Coraza v3 (Go). It measures the engines
alone, each through its own API, on one pinned CPU of an otherwise idle
machine: no proxy, no network, no TLS. For the engines inside their proxies
(nginx + ModSecurity, Caddy and Envoy + Coraza) on the evaluation rigs, see
[benchmarks/proxy-results.md](proxy-results.md); for which
ModSecurity features each engine implements, see
[waf/feature-parity.md](../waf/feature-parity.md).

**Latest results:** 2026-12-31, on Intel Ice Lake, AMD Zen 4 and Arm
Neoverse N2: the `dev` branch at `93519a1f`, and release v0.1.0 beside it
(the same speed). Earlier figures are under [History](#history).

## Method

`scripts/perf/waf-engine/run.sh [rounds]` builds the three engines and
times them. It is meant for a quiet machine of the CPU family under test
([machines.md](../development/machines.md)): the job runs the working tree
there, pinned to one CPU, and keeps the results:

```bash
scripts/dev/machine run --class quiet --cpu zen4 --results waf-compare \
  -- bash -c 'mkdir -p waf-compare && cd waf-compare && ../scripts/perf/waf-engine/run.sh 5'
scripts/dev/machine fetch <job id>    # waf-compare/results.md, results/*.txt
```

`--cpu` takes `icelake`, `zen4` (AMD Zen 4) and `cobalt` (Azure Cobalt
100, Arm). Results of each run are kept in
`~/wafi-work/reports/waf-compare/`.

- **Engines:**
  - libmodsecurity 3.0.19, built from the release tarball (SHA-256 checked) with PCRE2 and its JIT;
  - Coraza 3.9.0, default build (Go's `regexp`; the optional `coraza-wasilibs` regex plugin not used);
  - wafi-modsec from the working tree, built fresh on the VM (the `waf_compare` example of `wafi-modsec`).
- **Rules:** `scripts/perf/waf-engine/waf.conf.in`, identical for all three:
  - the engine settings of ModSecurity's `modsecurity.conf-recommended` that matter for a request (bodies on, the XML/JSON body processor rules, the request-body checks 200002–200004, audit log off). The body checks were added on 2026-12-28 (`a1acf47`); the runs under History ran without them;
  - then the shipped OWASP CRS (`third_party/coreruleset`, 4.32), paranoia level 1.
- **Requests:** `scripts/perf/waf-engine/fixtures.json`: a browser GET with cookies, a form POST, a small and a 2 KB JSON POST, a multipart upload, a SQL injection and an XSS attempt.
- **Lifecycle per request:** connection, URI, headers, phases 1 and 2, logging. Each harness first checks every fixture's verdict (pass, or 403) and the report flags a mismatch.
- **Like with like:** one rule file and one CRS for all three. In the runs of 2026-12-31 all three also refused ten attack probes (SQL injection and XSS in the query string, a form field, a short and a 2 KB JSON body and a multipart field), so none is fast because it does not read a body.
- **Two versions of wafi-modsec** are compared by running their `waf_compare` binaries alternately on one machine (7 rounds of 4,000 requests each, median).
- **Timing:** one CPU (`taskset`), warm-up, then repeated requests. Five rounds with the order of the engines rotated; the median and range per request.

**Warm and cold.** wafi-modsec keeps a cross-request verdict cache
(`crates/wafi-modsec/src/engine/cross.rs`): a value it has judged before
under the same rules is not judged again. The benchmark repeats each
request, so the cache serves every repetition after the first: its best
case, reported as **warm**. With `WAF_COMPARE_COLD=1` the cache is emptied
before each timed request: its worst case, reported as **cold**. Real
traffic sits between the two: headers repeat across requests, bodies mostly
don't. libmodsecurity and Coraza have no such cache, so **the ratios below
use cold**.

## Results

µs per request, one CPU, `dev` at `93519a1f` on 2026-12-31. All three
engines gave every expected verdict on every CPU. Ours cold, libmodsecurity
and Coraza are the medians of 5 rounds of one run of `run.sh`; ours warm is
the median of the 7 rounds of the comparison with v0.1.0 below, on the same
machine. Between the rounds of `run.sh`, wafi-modsec varied by up to 5%,
libmodsecurity by up to 4% and Coraza by up to 7%; in the alternating runs
of the two versions, wafi-modsec by up to 9% (Neoverse N2, warm).

### Intel Xeon Platinum 8370C (Ice Lake, D8ds_v5)

| request | ours warm | ours cold | libmodsecurity 3.0.19 | Coraza 3.9.0 | libmodsecurity ÷ ours cold | Coraza ÷ ours cold |
| --- | --- | --- | --- | --- | --- | --- |
| GET | 39.0 | 62.2 | 1,596 | 1,891 | 25.7× | 30.4× |
| form POST | 40.7 | 70.4 | 1,595 | 2,049 | 22.7× | 29.1× |
| JSON | 36.8 | 58.8 | 1,675 | 2,029 | 28.5× | 34.5× |
| JSON, 2 KB | 81.2 | 324.2 | 8,185 | 15,116 | 25.2× | 46.6× |
| multipart | 53.0 | 82.3 | 1,253 | 1,857 | 15.2× | 22.6× |
| SQL injection (blocked) | 43.7 | 63.1 | 1,203 | 1,412 | 19.1× | 22.4× |
| XSS (blocked) | 45.3 | 71.1 | 1,392 | 1,666 | 19.6× | 23.4× |

### AMD EPYC 9V74 (Zen 4, D8ads_v6)

| request | ours warm | ours cold | libmodsecurity 3.0.19 | Coraza 3.9.0 | libmodsecurity ÷ ours cold | Coraza ÷ ours cold |
| --- | --- | --- | --- | --- | --- | --- |
| GET | 33.3 | 52.8 | 1,281 | 1,537 | 24.3× | 29.1× |
| form POST | 35.2 | 59.6 | 1,279 | 1,666 | 21.5× | 28.0× |
| JSON | 31.5 | 49.5 | 1,335 | 1,657 | 27.0× | 33.5× |
| JSON, 2 KB | 71.7 | 232.4 | 6,377 | 12,583 | 27.4× | 54.1× |
| multipart | 46.7 | 70.7 | 993 | 1,519 | 14.1× | 21.5× |
| SQL injection (blocked) | 37.9 | 54.2 | 975 | 1,120 | 18.0× | 20.7× |
| XSS (blocked) | 39.5 | 61.5 | 1,132 | 1,356 | 18.4× | 22.0× |

### Azure Cobalt 100 (Arm Neoverse N2, D8pds_v6)

| request | ours warm | ours cold | libmodsecurity 3.0.19 | Coraza 3.9.0 | libmodsecurity ÷ ours cold | Coraza ÷ ours cold |
| --- | --- | --- | --- | --- | --- | --- |
| GET | 51.1 | 83.4 | 1,607 | 1,789 | 19.3× | 21.5× |
| form POST | 53.5 | 98.4 | 1,604 | 1,968 | 16.3× | 20.0× |
| JSON | 46.2 | 76.4 | 1,689 | 1,942 | 22.1× | 25.4× |
| JSON, 2 KB | 113.4 | 344.5 | 7,813 | 13,647 | 22.7× | 39.6× |
| multipart | 79.3 | 120.7 | 1,278 | 1,791 | 10.6× | 14.8× |
| SQL injection (blocked) | 61.3 | 92.3 | 1,242 | 1,308 | 13.5× | 14.2× |
| XSS (blocked) | 63.8 | 108.9 | 1,426 | 1,548 | 13.1× | 14.2× |

Cold, against the previous figures (2026-12-28; Ice Lake 2026-12-26): GET
is 24% (Zen 4), 26% (Neoverse N2) and 41% (Ice Lake) faster, the 2 KB JSON
request 41%, 32% and 46%. Those runs used 4-vCPU machines and ran without
the request-body checks; libmodsecurity's figures on them were within 5% of
today's.

Two machines of one size can differ. A run of the same engine code on
another Cobalt machine earlier that day gave cold GET 79.0 and multipart
111.8 µs, against 83.4 and 120.7 here (libmodsecurity and Coraza were 2–7%
faster there too); the x86 runs agreed within 2%. Compare engines and
versions within one run.

### `dev` against release v0.1.0

Cold, µs per request, the two binaries alternating on one machine:

| request | Ice Lake v0.1.0 | Ice Lake `dev` | Zen 4 v0.1.0 | Zen 4 `dev` | Neoverse N2 v0.1.0 | Neoverse N2 `dev` |
| --- | --- | --- | --- | --- | --- | --- |
| GET | 62.6 | 62.0 | 52.2 | 52.9 | 83.3 | 83.7 |
| form POST | 70.4 | 70.7 | 59.8 | 59.5 | 98.1 | 98.8 |
| JSON | 59.2 | 58.6 | 49.4 | 49.3 | 74.8 | 76.2 |
| JSON, 2 KB | 322.3 | 321.6 | 231.3 | 233.3 | 343.3 | 345.8 |
| multipart | 82.7 | 82.0 | 70.4 | 71.1 | 120.5 | 120.6 |
| SQL injection (blocked) | 63.3 | 62.6 | 54.5 | 54.0 | 92.9 | 94.0 |
| XSS (blocked) | 71.7 | 71.2 | 62.1 | 61.8 | 109.5 | 109.2 |

Every request on every CPU, cold and warm, is within 2% of v0.1.0, inside
the range between rounds, so the ratios above hold for the release too.

## Where the difference comes from

- **Coraza** spends about 40% of its time in Go's standard `regexp`
  (profile: `regexp.(*machine).add`, `step`, `tryBacktrack`). Its optional
  `coraza-wasilibs` plugin swaps in RE2 and would narrow the gap.
- **wafi-modsec** avoids work the other two repeat on every request:
  - the setup rules at the start of phase 1 that only set transaction
    variables run once, when the rules load, and their result is restored
    per request;
  - a rule whose targets a request lacks is skipped (the engine plans, per
    rule, which targets are present and how wide they are);
  - transformation chains are cached per value within a transaction;
  - literal prefilters run before regexes: the strings each rule's regex
    needs, for all the rules of a phase, are found in one pass over a text
    by an in-house multi-literal DFA (`wafi_common::multi_literal`, about
    2× the `aho-corasick` crate on the CRS's groups), shared by every
    transformation chain that leaves the value as it is, and a rule none
    of whose strings occur is passed over;
  - each value's byte profile (its length and which byte values occur) is
    worked out once and shared by every rule and every transformation
    chain that leaves the value unchanged; a regex's requirements (a byte
    every match needs, the alphabet it can match, a minimum length) then
    rule a value out in constant time, however many rules ask;
  - regexes run on linear-time automata (`regex-automata`'s lazy DFA,
    compiled once at load), not a backtracking matcher: no ReDoS, and no
    per-match setup; the PCRE-only patterns the CRS never uses go to a
    bounded backtracking matcher;
  - few allocations per transaction.

  Each of these is gated on the CRS regression corpus (5,463 of 5,463
  tests) and the ModSecurity suites.

## Caveats

- The CRS alone. The gateway's default also runs WaFi's semantic rules,
  which this benchmark does not load (the other engines have no such
  operator).
- Three CPU families: Intel Ice Lake, AMD Zen 4 and Arm Neoverse N2. The
  lead is smallest on Arm, where our per-request time is highest relative
  to the others; Zen 5, Emerald/Granite Rapids and Cobalt 200 are not
  measured yet (docs/performance/azure-vm-sizes.md).
- Request phases only. Response inspection (phases 3 and 4) is not in this
  benchmark.
- Paranoia level 1. Higher levels run more rules and regexes.
- Speed is not coverage. The engines differ in the ModSecurity features
  they implement (`scripts/waf/feature-inventory.py` lists them;
  waf/feature-parity.md).

## History

### 2026-12-28, AMD and Arm (`de48ccc`)

µs per request, median of 5 rounds, one CPU. The "2026-12-26" column is ours
(cold path, before the engine work of 2026-12-27) for comparison.

**AMD EPYC 9V74 (Zen 4, D4as_v6)**

| request | ours warm | ours cold | 2026-12-26 | libmodsecurity 3.0.19 | Coraza 3.9.0 | libmodsecurity ÷ ours cold | Coraza ÷ ours cold |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET | 47.4 | 69.4 | 92 | 1,262 | 1,542 | 18.2× | 22.2× |
| form POST | 58.1 | 86.5 | 112 | 1,253 | 1,717 | 14.5× | 19.8× |
| JSON | 48.7 | 68.3 | 85 | 1,315 | 1,658 | 19.3× | 24.3× |
| JSON, 2 KB | 182.6 | 392.7 | 440 | 6,256 | 12,437 | 15.9× | 31.7× |
| multipart | 66.9 | 92.1 | 115 | 997 | 1,519 | 10.8× | 16.5× |
| SQL injection (blocked) | 54.3 | 72.4 | 96 | 952 | 1,122 | 13.2× | 15.5× |
| XSS (blocked) | 59.6 | 84.4 | 105 | 1,109 | 1,299 | 13.1× | 15.4× |

**Azure Cobalt 100 (Arm Neoverse N2, D4ps_v6)**

| request | ours warm | ours cold | 2026-12-26 | libmodsecurity 3.0.19 | Coraza 3.9.0 | libmodsecurity ÷ ours cold | Coraza ÷ ours cold |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET | 74.8 | 112.7 | 140 | 1,555 | 1,662 | 13.8× | 14.7× |
| form POST | 93.5 | 144.8 | 175 | 1,543 | 1,853 | 10.7× | 12.8× |
| JSON | 75.2 | 111.0 | 130 | 1,627 | 1,892 | 14.7× | 17.0× |
| JSON, 2 KB | 252.6 | 509.7 | 553 | 7,725 | 13,379 | 15.2× | 26.3× |
| multipart | 112.7 | 161.7 | 187 | 1,236 | 1,702 | 7.6× | 10.5× |
| SQL injection (blocked) | 91.8 | 132.3 | 162 | 1,183 | 1,285 | 8.9× | 9.7× |
| XSS (blocked) | 101.2 | 152.1 | 172 | 1,360 | 1,510 | 8.9× | 9.9× |

Cold, every request is faster than on 2026-12-26 on both CPUs: GET by 25%
(AMD) and 20% (Arm); 2 KB JSON by 11% and 8%. Warm, by 40–50%, and 2 KB
JSON 2.2–2.4×. The run's checks: `cargo test --release` for wafi-modsec,
wafi-common and wafi-classifier passed on both CPUs, on the SIMD and the
portable path (`WAFI_SIMD=portable`; 133 test binaries each), and
`scripts/perf/micro/callgrind-check.sh` passed on AMD (it is x86-64 only).

### 2026-12-26, Intel Xeon Platinum 8370C (Ice Lake, D4s_v5), `4a7178e`

Before the engine work of 2026-12-27. One number for ours: there was no warm/cold split yet. Range
over the five rounds in brackets.

| request | wafi-modsec | libmodsecurity 3.0.19 | Coraza 3.9.0 | libmodsecurity ÷ ours | Coraza ÷ ours |
| --- | --- | --- | --- | --- | --- |
| GET | 105 (104–106) | 1,594 (1,590–1,597) | 1,887 (1,874–1,906) | 15.1× | 17.9× |
| form POST | 129 (128–131) | 1,591 (1,587–1,595) | 2,064 (2,012–2,103) | 12.3× | 16.0× |
| JSON | 99 (98–101) | 1,670 (1,668–1,673) | 2,057 (1,994–2,117) | 16.9× | 20.8× |
| JSON, 2 KB | 599 (597–603) | 8,038 (7,976–8,303) | 14,922 (14,753–15,618) | 13.4× | 24.9× |
| multipart | 138 (136–139) | 1,269 (1,265–1,294) | 1,805 (1,797–1,865) | 9.2× | 13.1× |
| SQL injection (blocked) | 110 (109–111) | 1,201 (1,198–1,210) | 1,385 (1,350–1,418) | 10.9× | 12.6× |
| XSS (blocked) | 123 (121–125) | 1,380 (1,379–1,383) | 1,643 (1,606–1,693) | 11.2× | 13.4× |

Against the first Ice Lake run (before the multi-literal matcher), the 2
KB JSON request went from 643 to 599 µs; the small requests did not move
beyond the run-to-run range.

### 2026-12-26, after the multi-literal matcher (`4a7178e`), AMD and Arm

µs per request, median of 5 rounds (range in brackets), one CPU. Replaced
by the 2026-12-28 runs.

**AMD EPYC 9V74 (Zen 4, D4as_v6)**

| request | wafi-modsec | libmodsecurity 3.0.19 | Coraza 3.9.0 | libmodsecurity ÷ ours | Coraza ÷ ours |
| --- | --- | --- | --- | --- | --- |
| GET | 92 (91–93) | 1,263 (1,256–1,270) | 1,511 (1,478–1,527) | 13.7× | 16.4× |
| form POST | 112 (109–113) | 1,260 (1,245–1,263) | 1,705 (1,622–1,723) | 11.3× | 15.3× |
| JSON | 85 (84–86) | 1,317 (1,300–1,323) | 1,640 (1,632–1,661) | 15.5× | 19.3× |
| JSON, 2 KB | 440 (434–446) | 6,267 (6,227–6,327) | 12,344 (12,250–12,926) | 14.2× | 28.0× |
| multipart | 115 (113–115) | 997 (992–1,012) | 1,489 (1,455–1,519) | 8.7× | 13.0× |
| SQL injection (blocked) | 96 (95–96) | 950 (946–962) | 1,109 (1,102–1,127) | 9.9× | 11.6× |
| XSS (blocked) | 105 (104–106) | 1,104 (1,101–1,113) | 1,338 (1,298–1,366) | 10.5× | 12.7× |

**Azure Cobalt 100 (Arm Neoverse N2, D4ps_v6)**

| request | wafi-modsec | libmodsecurity 3.0.19 | Coraza 3.9.0 | libmodsecurity ÷ ours | Coraza ÷ ours |
| --- | --- | --- | --- | --- | --- |
| GET | 140 (139–142) | 1,537 (1,536–1,542) | 1,662 (1,656–1,682) | 11.0× | 11.9× |
| form POST | 175 (173–177) | 1,530 (1,528–1,536) | 1,852 (1,846–1,858) | 8.7× | 10.6× |
| JSON | 130 (129–133) | 1,613 (1,610–1,618) | 1,892 (1,883–1,895) | 12.4× | 14.6× |
| JSON, 2 KB | 553 (552–558) | 7,704 (7,694–7,748) | 13,428 (13,333–13,467) | 13.9× | 24.3× |
| multipart | 187 (186–188) | 1,223 (1,220–1,227) | 1,713 (1,666–1,729) | 6.5× | 9.2× |
| SQL injection (blocked) | 162 (159–163) | 1,171 (1,167–1,173) | 1,293 (1,246–1,316) | 7.2× | 8.0× |
| XSS (blocked) | 172 (170–173) | 1,346 (1,345–1,353) | 1,507 (1,469–1,552) | 7.8× | 8.8× |
