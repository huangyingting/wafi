# A semantic detection engine for the WAF (design)

How WaFi can detect attacks by understanding the payload's language instead
of matching patterns, built on the libinjection port it already has
(`crates/wafi-modsec/src/libinjection`, 4.0.3). Motivation and the
comparison with SafeLine and open-appsec: [waf-beyond-crs.md](waf-beyond-crs.md);
issues #112 (headers), #113 (grammar confirmation), #114 (risk tiers), #115
(decoder chain), #116 (frozen scorer), #118 (shadow mode).

**Goal.** Block a value when it is a working attack in some language the
application might hand it to, and only then: fewer false positives than CRS
regexes (BlazeHTTP PL1 15%), and obfuscated payloads that regexes miss
caught. Deterministic, in-process, linear time, no online learning.

## Status: framework for Phases 1–4 implemented (`v2.5` hardened, 13 dedicated languages)

`crates/wafi-semantic` implements the full 4-stage pipeline (`decode` → `guess`
→ `analyse` → `judge`) across 13 dedicated attack languages with strictly O(N)
scanners, unified work budgeting, incomplete-inspection reporting (`InspectionReport`),
and rich evidence (`matched_snippet`, `also_matched`, `TX.0..=TX.5` captures):

- **Step 1 (`decode.rs`, #115, #161)**: iterative bounded BFS decoder with
  decoy-resistant homogeneous chains (`max_depth = 4`, `max_variants = 16`,
  URL, expanded WHATWG HTML5 named/numeric entities, `\uXXXX`/`\xXX`/octal/RFC 2152 UTF-7,
  boundary-aware & MIME-wrapped & UTF-16LE Base64, contiguous & space-separated Hex)
  plus `Engine::inspect_with_variants` for pre-decoded variants. Each variant's
  `ByteProfile` is computed once, by the decoder (`DecodeResult.profiles`), and
  reused by the engine (#167). A finding on a decoded variant carries
  `raw_span`, its span in the raw value: `decode::span_map` replays the
  variant's decode path with each step's splices recorded (input range ->
  output range, the bytes between copied) and maps the span back through
  them; a bound inside a decoded region widens to the region. The replay
  runs only for findings, so the variant search pays nothing for it.
- **Step 2 (`profile.rs`)**: single-pass 32-bit `ByteProfile` prefilter,
  verified structural binary detection (`is_verified_binary`), localized
  two-sided telemetry noise checks (`has_local_telemetry_noise`), and head+tail
  windowed scanning (`head_tail_slices`) so prefix padding never hides attacks.
  `ByteProfile::of` also computes the head and tail window masks of each
  `SCAN_WINDOWS` size (16, 128, 256 KiB) shorter than the value, so an
  analyser takes its windows' profiles from the value's (`head_profile`,
  `tail_profile`) instead of profiling them again (#167).
- **Step 3 (analysers)** and **`wafi-modsec` operators** (each accepts an
  optional `[low|medium|high]` tier, defaulting to `medium`, and supports
  `capture` populating `TX.0 = construct`, `TX.1 = language`, `TX.2 = tier`,
  `TX.3 = decode_path`, `TX.4 = matched_snippet`, `TX.5 = also_matched`;
  `@detectSQLi` and `@detectXSS` are unchanged):
  - Phase 1: `sql` (`@detectSQLi2`), `lookup` (`@detectLookup`: Log4j/Text4Shell/EL/SpEL/OGNL), `path` (`@detectPath`: traversal, PHP wrappers, K8s/AWS/Docker/Actuator secrets, `/proc/<pid>/`, nginx alias traversal, Windows UNC)
  - Phase 2: `xss` (`@detectXSS2`: HTML5 tokenizer with monotonic O(N) caches, Alpine/htmx/Vue/Angular directives, `<noscript>`/`<svg><style>` mXSS, shared ECMAScript parser `js.rs` with tail-window budget coverage), `shell` (`@detectRCE`: POSIX sh / cmd.exe / PowerShell / argument injection; a POSIX command counts only if its line parses as `sh`, `shell/posix.rs`)
  - Phase 3: `template` (`@detectSSTI`: Jinja2/Twig/Freemarker/ERB/Velocity/Thymeleaf/Smarty/Razor/Handlebars/HFS/XWiki/Jelly/Pug), `nosql` (`@detectNoSQL`: MongoDB JSON/JS/`$where` + Redis RESP/inline/Lua), `ssrf` (`@detectSSRF`: WHATWG slash/IP spellings, K8s internal services, cloud metadata, OAST, strict per-directive W3C CSP check), `xml` (`@detectXXE`: XXE/DTD/XInclude/XSLT/Billion Laughs + W3C/Apple plist DTD allowlist)
  - Phase 4 (#164): `deser` (`@detectDeser`: Java `rO0ABX`/raw/hex with `Low` unknown-stream clue, Fastjson/Jackson `@type` & arrays, XStream/`XMLDecoder`, PHP `serialize`, Python `pickle`, .NET `$type`/`BinaryFormatter`, Ruby `Marshal`/YAML, `node-serialize`, YAML alias bombs, Prototype Pollution), `ldap` (`@detectLDAP`: RFC 4515/4526 filters + standalone distinction), `xpath` (`@detectXPath`: XPath 1.0/2.0 breakouts vs standalone queries), `code` (`@detectCode`: PHP/Python/Node.js/Java/Ruby code exec, JSP/ASP.NET & SSI directives)
- **Unified engine (`Engine`, `@detectSemantic [tier] [decode] [fail_open_budget] [incomplete=pass|structural|match] [oast=...] [langs=...] [kind=plain|url|richtext|code|querydsl]`)**:
  orchestrates bounded decoding, single-pass `ByteProfile` reuse, containment-first
  attribution (`DETECT_ORDER`), `InspectionReport` (`best`, `findings`, `incomplete`),
  transitional legacy `langs=` expansion with `!lang` exclusion (a load-time warning names
  each legacy spelling whose sibling the rule does not name), surface/RFC-header-aware
  `detect_field` (`ContentKind::Plain`/`Url`/`RichText`/`Code`/`QueryDsl`), and
  deterministic cross-surface HPP `detect_request` (`context.rs`).
- **Response-side leakage, DLP & L2 correlation (`response.rs`, `@detectResponseLeak [tier] [pii] [max_bytes=N]`, #147)**:
  strictly separate from request-side `Language::ALL`; L0 Content-Type gate
  (skips binary media/archives/SSE), Phase 3 `inspect_headers` (CRLF injection,
  version disclosure), O(1) memory (`256 B` rolling tail overlap) streaming
  `ResponseScanner`, streaming HTML5 context state machine from byte 0 for L2
  reflected-XSS confirmation, L1 SQL errors / multi-frame stack traces / raw
  source / `.env` / OS files / cloud metadata / PEM private keys / entropy+placeholder-filtered
  cloud secrets & DB URIs (JWT login tokens explicitly excluded; secret/PII snippets
  redacted to `prefix***[redacted]`), opt-in context-anchored Luhn PAN & ISO 7064 CN ID,
  and L2 confirmed SQLi/LFI/RCE/SSRF/reflected-XSS.
- **CVE data**: wafi-datasets' `nuclei_cves` source (upstream
  `projectdiscovery/nuclei-templates` + CISA KEV) feeds the `eval_temporal` split
  (CVEs from 2025 on) and `api_security` (docs/evaluation.md).
- **Tests & fuzz targets**: `tests/sql.rs`, `tests/framework.rs`, `tests/linearity.rs`
  (universal atom linearity across all 13 analysers + decoder + `detect_request` on 2 MiB stack),
  `tests/robustness.rs` (budget/exemption/mutation-retention invariants + business-context benign checks),
  `tests/review_rows.rs` (the v2.4 review issues' payload rows, #161–#166, through the engine at `medium` + decode),
  `tests/response.rs` (chunk-boundary invariance, L0/L1/L2, redaction, opt-in PII),
  and `fuzz/fuzz_targets/{sql_detect,semantic_detect,response_detect}.rs` (verified under ASan + libFuzzer).

### v2.5 hardened evaluation (2026-12-29)

These figures were measured on the retired Dev/Holdout slices; the current baseline,
on wafi-datasets `val`, is in docs/evaluation.md ("Baseline on wafi-datasets").

Two kinds of rows. The E7, E9, E10 and E5 rows are the shipped rule file
(`crates/wafi-core/waf/semantic.conf`) through `wafi-modsec`
(`replay_raw`). The Dev and Holdout rows are `semantic_eval`: the engine on
the evaluator's own field extraction, not the rule file (docs/evaluation.md,
"Semantic engine evaluation"). On Dev benign traffic the rule file refuses
two to three times as many requests ("Reproducing the numbers" below). The Holdout has
been reported for every version since v1, so its rows are "seen Holdout"
under the Holdout rule.

| Corpus | `n` | v2.4 (M+ / H) | **v2.5 (M+ / H)** | FPR (M+ / H) |
| --- | ---: | ---: | ---: | ---: |
| E7 BlazeHTTP (canonical `semantic.conf`) | 33,877 (658 atk / 33,219 ben) | 75.8% shipped / 86.02% full | **91.03% (599/658) / 81.16%** | **0.084% (28) / 0.066% (22)** |
| E9 Payloads (canonical `semantic.conf`) | 5,548 | 60.67% (3,366) | **62.44% (3,464)** (+98) | n/a |
| E10 CVE PoCs (canonical `semantic.conf`) | 41 (35 atk / 6 ben) | 85.71% (30/35) | **85.71% (30/35) / 82.86%** | **0.000% (0/6)** |
| E5 Evasion (canonical `semantic.conf`) | 198 (165 atk / 33 ben) | 89.09% (147/165) | **90.91% (150/165)** all 5 classes | 9.09% (3) / 6.06% (2) |
| Holdout (seen) Attacks (`semantic_eval`) | 40,692 | 90.544% / 82.127% | **90.811% / 82.434%** | — |
| Holdout (seen) `benign_hard` (`semantic_eval`) | 75,110 | 0.218% / 0.099% | **0.237% / 0.113%** (CRS PL1 App: 42.72%) | — |
| Holdout (seen) `benign_full` (`semantic_eval`) | 217,634 | 0.181% / 0.045% | **0.193% / 0.051%** | — |
| Dev Attacks (`semantic_eval`) | 176,660 | 85.303% / 77.728% | **85.821% / 78.289%** | — |
| Dev `benign_hard` (`semantic_eval`) | 272,340 | 0.145% / 0.118% | **0.173% / 0.143%** | — |
| 2020–2026 Synced Nuclei CVEs (blind, 2,541 CVEs) | 3,327 reqs | — | **75.53% / 68.47%** (KEV 256 CVEs: **64.07%**) | — |

### Reproducing the numbers (Dev, 2026-12-29)

These figures were measured on the retired Dev/Holdout slices; the current baseline,
on wafi-datasets `val`, is in docs/evaluation.md ("Baseline on wafi-datasets").

`scripts/eval/semantic-eval.sh --slices attacks_in_scope,benign_hard,benign_full`:
the build VM (Xeon 8370C, 48 vCPU, 24 threads), engine at `a20ac36`, decode on.
It prints every table below (`semantic_report.py`); docs/evaluation.md
has the report's fields and the Holdout rule. The evaluator's raw-body
check of a parsed body now runs rule 210003's languages (`xml`, `xpath`,
`nosql`, `deser`, `code`) instead of `xml` and `nosql` only: +20 M+ / +23 H
attacks, no benign request.

| Dev slice | `n` | engine (`semantic_eval`) M+ / H | rule file (`semantic.conf`), refused |
| --- | ---: | ---: | ---: |
| `attacks_in_scope` (recall) | 176,660 | 85.833% / 78.301% | 85.830% (151,627) |
| `benign_hard` (FPR) | 272,340 | 0.170% / 0.140% | **0.298% (813)** |
| `benign_full` (FPR) | 876,585 | 0.192% / 0.065% | **0.285% (2,500)** |

The rule file catches the same attacks as the engine but refuses more
benign traffic. Of the 1,368 `benign_hard` requests it refused before
2026-12-30, the engine passed 925:
- 877 sent a body as `text/plain` (592) or without a Content-Type (285),
  mostly bot-manager telemetry (`{"sensor_data":"…"}`) and CSP reports.
  wafi-modsec parsed a body of an unknown type as a form
  (`SecRequestBodyUnknownArgs On`, its default), so the JSON blob reached
  rule 210002 cut at every `&` and `=` into fragments that no longer look
  like telemetry: `sql.comment_truncation` (about 490), `xss.attr_breakout`
  (78), `sql.tautology` (55), `ssrf.loopback` (33). It now reads one JSON
  document of an unknown type as JSON (`RequestData::parse_unknown_body`;
  docs/evaluation.md, "Follow-up (JSON sniffing)"), as the evaluator does:
  1,368 refused became 813, and `benign_full`'s 3,059 became 2,500, with
  two more attacks refused and none fewer. What is left of them: the 285
  without a Content-Type are binary bodies, not JSON, and some
  `sensor_data` values are refused as one JSON string as well.
- 185 were rule 210003's `scan_bytes_truncated` (xml) on a large
  `REQUEST_BODY`, which matched as Medium by default since #158 although
  through the rule file it is 0.068% of `benign_hard` (the rule for a
  structural budget is below 0.001%). The XML window is a size limit, not a
  structural budget, and is no longer one: it scores like the other reasons.

Quote the rule file's row for what a deployment sees, and the engine's
for the analysers.

Per language (strict single-language `strong_construct` attacks, engine):

| Language | `n` | M+ recall | 95% CI | H recall |
| --- | ---: | ---: | --- | ---: |
| `sql` | 108,665 | 98.49% | 98.41–98.56% | 91.98% |
| `path` | 28,814 | 97.48% | 97.29–97.65% | 77.16% |
| `ssrf` | 1,651 | 97.52% | 96.65–98.21% | 93.70% |
| `xss` | 747 | 70.01% | 66.59–73.28% | 68.01% |
| `shell` | 583 | 95.88% | 93.94–97.34% | 94.17% |
| `template` | 514 | 70.62% | 66.48–74.53% | 64.40% |
| `xml` | 106 | 97.17% | 91.95–99.41% | 97.17% |
| `lookup` | 80 | 100.00% | 95.49–100.00% | 100.00% |
| `nosql` | 60 | 100.00% | 94.04–100.00% | 98.33% |
| micro (141,220) | | 98.01% | 97.93–98.08% | 88.77% |
| **macro** (9 languages) | | **91.91%** | | **87.21%** |

#### `detect_request` on Dev (#165)

Requests at M+ / H, each step added to the one before (`semantic_eval
--detect-request`, the same fields; fields with their own language set,
the structured raw body and raw-query smuggling, count alike in every
column):

| Dev slice | per-field | + field context | + HPP assembly | + cross-field promotion | CPU |
| --- | ---: | ---: | ---: | ---: | ---: |
| `attacks_in_scope` | 151,633 / 138,326 | +18 / +18 | +1 / +1 | +0 / +2 | +7.9% |
| `benign_hard` | 463 / 380 | +0 / +0 | +14 / +0 | +0 / +3 | +7.9% |
| `benign_full` | 1,686 / 570 | +1 / +1 | +25 / +0 | +0 / +3 | +6.5% |

- Field context (the key and `key=value` checks) is a gain: 18 attacks
  whose key carries the injection (`-1' OR 5*5` = `25`), one benign (a form
  key that is a whole JSON telemetry blob).
- HPP assembly gains one attack (at High) and adds 14 (`benign_hard`) or
  25 (`benign_full`) benign requests at Medium: GA4 batches whose
  duplicate `ep.link_url=javascript:void(0)` is exempt alone and not once
  joined.
- Cross-field promotion gains 2 attacks and adds 3 benign at High
  (relative `../../assets/*.png` paths in several JSON fields).

Neither promotion nor a Medium HPP assembly is a net gain on Dev. The
proposed change (#165, `context.rs`): drop the promotion and report an HPP
assembly only when it reaches High; on Dev that keeps +19 / +19 attacks
for +0 / +0 `benign_hard` and +1 / +1 `benign_full`.

#### Mutation retention on Dev (#160)

Of the attack requests detected at M+ before a transform, the share still
detected after it (`semantic_eval --mutations`; the transforms are
defined in docs/evaluation.md):

| Transform | Class | Applies to | M+ retained | H retained |
| --- | --- | ---: | ---: | ---: |
| `arg_pct_all` | wire | 16,619 | 100.00% | 100.00% |
| `arg_plus_space` | wire | 6,573 | 100.00% | 100.00% |
| `json_unicode_escape` | wire | 435 | 100.00% | 100.00% |
| `query_to_form` | surface | 12,119 | 99.95% | 99.97% |
| `query_to_json` | surface | 12,089 | 99.88% | 99.88% |
| `sql_inline_comment` | language | 4,353 | **98.01%** (81 lost) | 97.99% |
| `sql_keyword_case` | language | 4,284 | 100.00% | 100.00% |
| `xss_tag_case` | language | 397 | 100.00% | 100.00% |
| `path_dot_segment` | language | 728 | 100.00% | 100.00% |
| `shell_tab` | language | 310 | 100.00% | 100.00% |
| `arg_double_pct` | decode | 10,060 | 99.99% | 99.99% |
| all | | | 99.84% (62,955 / 63,057) | |

The SQL losses are payloads such as `1-1);/**/waitfor/**/delay/**/'0:0:15'/**/--/**/`
and `1-1)/**/OR/**/406=(SELECT/**/406/**/FROM/**/PG_SLEEP(15))--`. The
surface losses are mostly `&`-smuggled commands (`q=&&id`), which only
the evaluator's raw-query check catches, and which a form or JSON body
splits the same way.

### Compiler-frontend parser evaluation (v1 → v2)

These figures were measured on the retired Dev/Holdout slices; the current baseline,
on wafi-datasets `val`, is in docs/evaluation.md ("Baseline on wafi-datasets").

Measured with `wafi-modsec`'s `semantic_eval` (`decode=true`) against the
multi-source evaluation corpus (`modsec30d`, `nuclei-cves`, `waftester`,
`wamm`, `openappsec-legit`) split into Dev and locked Holdout:

| Slice | Metric | v1 (M / H) | v2 (M / H) | Delta (M / H) |
| --- | --- | ---: | ---: | ---: |
| Dev attacks (`strong_construct`, 155,625) | Any recall | 82.48% / 68.42% | **92.72% / 83.89%** | +10.23% / +15.47% |
| Dev attacks (`strong_construct`, 155,625) | Exact recall | 78.05% / 63.85% | **88.65% / 79.81%** | +10.60% / +15.96% |
| Dev `benign_hard` (272,340) | FPR | 1.72% / 0.89% | **0.20% / 0.17%** | -1.53% / -0.72% |
| Dev `benign_full` (876,585) | FPR | 0.82% / 0.36% | **0.20% / 0.07%** | -0.62% / -0.29% |
| Holdout attacks (`strong_construct`, 37,734) | Any recall | 84.78% / 69.93% | **94.89% / 85.70%** | +10.11% / +15.77% |
| Holdout attacks (`strong_construct`, 37,734) | Exact recall | 80.24% / 65.30% | **90.58% / 81.37%** | +10.35% / +16.07% |
| Holdout `benign_hard` (75,110) | FPR | 1.37% / 0.90% | **0.23% / 0.11%** | -1.14% / -0.78% |
| Holdout `benign_full` (217,634) | FPR | 0.64% / 0.33% | **0.19% / 0.05%** | -0.46% / -0.28% |

### Phase 1 SQL baseline

`crates/wafi-semantic` has the SQL analyser, and `wafi-modsec` the operator
`@detectSQLi2 [low|medium|high]` (the lowest tier that matches, `medium` when
omitted; `%{TX.0}` captures the construct, such as `sql.union_select`).
`@detectSQLi` is unchanged.

The analyser tries the value bare, inside `'…'`, `"…"` and `` `…` `` (with
and without backslash escapes when the value has a `\`), and as appended to a
value the application wrote (`id=5` + ` AND 1=1`; at most `medium`), and
judges what follows the breakout with a non-recursive grammar, at most 4096
tokens a context; past that it reports `sql.over_budget`. It reads the value
as given: decoding is left to the rule's transformations until step 1 exists.
It does not yet start from libinjection's tokenizer.

Run it in shadow mode beside CRS with log-only rules, ahead of the CRS
includes (otherwise 949110 ends phase 2 before them):

```
SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/*|XML://@* \
    "@detectSQLi2" \
    "id:10021,phase:2,pass,log,capture,logdata:'%{TX.0}',\
    t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls,multiMatch"
```

### First baseline

Log-only rules as above (also on User-Agent and Referer), tier `medium`,
beside CRS 4.32 PL1, one request at a time through the engine
(`wafi-modsec`'s `replay_raw` example). The sets are those of
[evaluation.md](evaluation.md) (E7, E9, E16); a request counts when any rule
matches.

| Set | CRS PL1 | `@detectSQLi2` | Either |
| --- | ---: | ---: | ---: |
| BlazeHTTP benign refused (33,219) | 5,015 (15.10%) | 17 (0.05%) | 5,019 (15.11%) |
| BlazeHTTP attacks, all classes (658) | 78.72% | 17.63% | 79.33% |
| HttpParams SQLi (10,852) | 99.87% | 97.83% | 99.94% |
| HttpParams benign (19,304) | 0 | 0 | 0 |
| E9 SQLi (1,198) | 60.18% | 65.11% | 74.12% |
| openappsec SQLi (916), held out | 85.37% | 82.75% | 94.10% |
| CSIC 2010 benign (3,000) | 4.83% | 0 | 4.83% |

The openappsec payloads were not looked at before this run; every other set
has informed the analyser.

A larger false-positive check, on the analyser alone rather than through the
engine: the 1,040,242 legitimate requests of
[openappsec's WAF comparison](https://github.com/openappsec/waf-comparison-project)
have 1,775,171 query, cookie, form and JSON values (distinct per site), of
which 7 are findings (random strings and an error message).

Much of the E9 figure is fuzzing suffixes (` ORDER BY 17-- `, ` AND 1=1`),
which work only if the application appends them to a value of its own. The
HttpParams misses left are mostly malformed statements. Outside those
suffixes SQL alone adds little detection over CRS, except on the openappsec
payloads; what it has for it is the low false-positive rate. The dialect
forms the grammar reads and the appended-value context were partly found from
the misses on the other sets, so their detection figures are not a held-out
measurement.

**Confirmation mode is not worth enabling yet.** An estimate from the same
runs (CRS 942 rules score only when the request has a `medium` finding; a
refused request is freed when every detection rule it matched is a 942 rule
and there is none):

| Set | Benign freed | Attacks lost |
| --- | ---: | ---: |
| BlazeHTTP | 153 of 5,015 refused | 9 |
| HttpParams | none refused | 227 |
| E9 | none refused | 118 |
| CSIC 2010 | 0 of 145 refused | 10 |

It is an upper bound on the gain (confirmation here is per request, not per
matched variable). BlazeHTTP's false positives are mostly protocol rules
(920420, 921150), which no SQL analyser changes.

Cost: replaying BlazeHTTP's benign requests single-threaded (shared 40-core
dev box, three runs), the rule above added about 15 µs of CPU a request
(1.25 s against 0.75 s with no rules, over 33,219); CRS PL1 took about
830 µs a request (27.7 s). The analyser's fuzz target is `sql_detect`.

## Pipeline, per inspected value

```
value ─▶ 1 decode ─▶ 2 guess ─▶ 3 analyse (per language) ─▶ 4 judge ─▶ finding
          (bounded)   (cheap)    lexer + grammar + context     risk tier, evidence
```

1. **Decode (issue #115).** The value and its decoded variants: URL (and
   double), HTML entities, `\uXXXX`/`\xXX`, base64 and hex runs that decode
   to text, JSON or XML inside a parameter, PHP-serialized, UTF-7, gzip/zip.
   Depth, total size and time are bounded; each variant keeps its
   provenance (which decodings produced it) for the evidence.
2. **Guess.** Cheap checks decide which languages are plausible, so most
   benign values leave here in nanoseconds. They reuse the engine's byte
   profiles and literal prefilter (`ValueCache`). SQL needs quotes,
   operators or keywords; HTML/JS needs `<`, `on…=` or `javascript:`;
   shell needs `;`, `|`, `` ` ``, `$(` or a newline; lookups and templates
   need `${`, `#{` or `{{`; paths need `..` or `%2e`.
3. **Analyse.** One analyser per language. Each has a lexer, a bounded
   parser, and a model of the injection contexts a value can land in:

   | Language | Contexts tried | An attack is |
   | --- | --- | --- |
   | SQL (MySQL incl. `/*! */`, MSSQL, PostgreSQL, Oracle, SQLite) | inside `'…'`, `"…"`, numeric, identifier, after `)` | the value breaks out of its context and forms valid SQL that changes the query: a new clause (`UNION SELECT`), a stacked statement, a tautology, a time or side-effect function (`SLEEP`, `pg_sleep`, `xp_cmdshell`), a comment that cuts the rest. Starts from libinjection's tokenizer and folding, which becomes a real lexer. |
   | HTML / JavaScript | HTML text, quoted or unquoted attribute, URL attribute, script body | an executable construct: an element or attribute that runs script (from libinjection's HTML5 tokenizer), then a JS parse of the script part, which must contain a call, an assignment to a sink, or `eval`/`import`. A tag alone is not enough. |
   | Shell (POSIX sh, cmd.exe, PowerShell) | after `;`, `\|`, `&`, `` ` ``, `$(`, a newline, or as an argument | a command word from a dangerous-command dictionary (fetchers, interpreters, shells, network tools), a redirection to a sensitive path, or a subshell. |
   | Lookups and templates (Log4j `${…}`, EL, OGNL, SpEL, Jinja2/Twig/Freemarker) | anywhere | evaluated *statically*: nested lookups such as `${${lower:j}ndi:…}` are resolved by an evaluator of the lookup grammar (no I/O), then judged (`jndi:` to a remote, `T(java.lang.Runtime)`, `__class__.__mro__`). This closes SafeLine's Log4Shell gap. |
   | Paths | file parameters, URL paths | the normalised path (every encoding, both separators) escapes its root or names a sensitive file (CRS's lists). |
   | URLs (SSRF) | URL-shaped values | the WHATWG parse (`wafi_http::url`), with every IP spelling resolved (decimal, octal, IPv6-mapped), points at internal ranges or cloud metadata. |
   | NoSQL, XML | JSON keys, XML bodies | operator keys (`$where`, `$ne`, `$regex`) where data is expected; DOCTYPE with external entities. |

4. **Judge.** A finding has the language, the construct, a risk tier
   (high: a complete, dangerous statement; medium: a valid fragment; low:
   suspicious tokens), the evidence span and the decoding path. Findings
   reach the rule engine as new operators and variables (e.g.
   `@detectSQLi2`, `@detectRCE`, `@detectLookup`). So CRS-style rules can
   score them, and per-site actions can block by tier (#114). A
   **confirmation mode** makes the noisy CRS classes (942 SQL, 941 XSS, 932
   RCE) add score only when the analyser confirms; it is per site and off
   by default until measured. An offline-trained, frozen scorer over the
   analysers' features may rank medium findings (#116), never online.

## Engineering rules

- **Where.** A new crate `wafi-semantic`: pure, no I/O, used by
  `wafi-modsec`'s operators. Its inputs are byte slices, so it works on
  any value the engine extracts.
- **Bounded.** Lexers are linear. Parsers are iterative or depth-limited
  (tested on a 2 MiB stack), with a per-value budget of tokens and time;
  over budget is never a silent pass: it is reported as incomplete
  inspection, and where configured as a finding of its own (fail-closed;
  "Budgets and exemptions" below). Each
  analyser has a fuzz target and a "grows linearly" test.
- **Cheap when benign.** The guess stage and the engine's per-value cache
  keep the cost of benign traffic within a few percent of a WAF request.
  Measure instructions per request on the build VM before and after
  (docs/performance-practices.md).
- **General.** Grammars come from the languages' specifications and
  documented dialect quirks, never from one test set's payloads (AGENTS.md
  §2). The test sets measure; they do not define the rules.

### Budgets and exemptions (#158, #159)

Two rules, each with an invariant test in `tests/p0_invariants.rs` and the
`semantic_detect` fuzz target:

- **No budget ends silently.** Every cap (tokens, strings, URLs, decode
  variants, scan windows, the engine's `max_work_bytes`, HPP groups, the
  `key=value` pair check) either still inspects the rest (head + tail
  windows, linear rescans) or adds an `IncompleteInspection` to the
  report. A cap whose loop is linear anyway is removed instead (the
  JSON-query token cap in `nosql`, the 64-string cap of the shell JSON
  scan). A decision taken on a share of the whole value is one padding
  controls, so it is taken per segment instead: UTF-16/UTF-32
  NUL-interleaved text is decoded wherever a run of it is, not when NULs
  make up 40% of the value. Likewise a check of only the first occurrence
  is a budget of one: the XSS NUL-smuggled sink (`/%00alert(1)`) now tries
  every NUL run, so a NUL in a file header in front cannot hide it.
  Invariant: any length of harmless padding in
  front of a detected sample leaves it detected or reported incomplete
  (19 samples x 15 paddings x 16 lengths, 0 to 262 KB).
- **An exemption may demote, never drop `High`.** An attacker writes every
  byte an exemption looks at: a structurally valid PNG/PDF/ZIP/GZIP/JPEG
  header, control bytes, telemetry symbol soup on both sides of the
  payload, an extra "ciphertext" shell argument. So `is_verified_binary`
  (`binary_policy`) and `has_local_telemetry_noise` only drop or demote
  findings below `High`; a ciphertext argument is ignored as evidence
  rather than vetoing the command. Transport headers (`detect_field`) skip
  a language only when the value parses completely in the header's own
  RFC grammar (media-range, language-range, token lists, directives,
  without quoted strings); `Accept: 1 UNION SELECT ...` does not parse and
  is inspected with every language. Invariant: 12 `High` samples behind 16
  forged headers, control-byte, noise and CSP wrappers stay detected.

`@detectSemantic` and the single-language operators (`@detectSQLi2`,
`@detectXSS2`, ..., which take `[low|medium|high] [incomplete=...]`)
decide per reason what a value with no finding and an incomplete
inspection does. `TX.0` is the reason and `TX.1` the language.
- `incomplete=structural` (default): a structural budget matches as tier
  (`TX.2`) `medium`, like a fail-closed over-budget finding; every other
  reason does not match. **A reason defaults to match when its benign rate
  is below 0.001% of Dev requests** (`benign_full`, no Medium finding) and
  it is not seen in attacks without a finding, per field and through the
  shipped rule file: `path:segment_budget`, `shell:shell_budget`,
  `template:template_budget`, `sql:token_budget` (table below; the `xml`
  256 KiB window is a size limit and was dropped from the list: through
  rule 210003 on `REQUEST_BODY` it is 0.068% of `benign_hard`;
  `is_structural_budget` in
  `wafi-modsec/src/operators/detection.rs`). Not under `fail_open_budget`,
  and not when the minimum tier is `high`.
- `incomplete=match`: every other reason matches too, as tier
  `incomplete`.
- `incomplete=pass`: nothing matches.

The canonical
`crates/wafi-core/waf/semantic.conf` inspects each value once with
`incomplete=match` and records `setvar:'tx.semantic_%{TX.2}=%{TX.0}'`:
`tx.semantic_medium`/`tx.semantic_high` deny (210004, 210005), while
`tx.semantic_incomplete=<reason>` is logged (audit log) and adds a warning
(3) to `tx.inbound_anomaly_score_pl1` (210006), so it counts with other
signals and never blocks alone; a structural budget denies (tier
`medium`). Under the CRS, the semantic rules decide injection and the
CRS's rules for it score and log; the CRS blocks alone only in the classes
the semantic engine does not parse and for the access policy
(`crs-semantic.conf`; docs/evaluation.md, "Combining the CRS and the
semantic rules"). Only the structural reasons match by default because of how
often normal traffic is incomplete (requests with at least one notice,
after these changes):
Dev `benign_hard` 1.40% (1.33% with no Medium finding; 0.016% of
fields), Dev `benign_full` 0.81% (0.78%; 0.015% of fields), Dev
`attacks_in_scope` 5.85% (almost all `decode_budget`). On `benign_hard`,
by field: the `xpath`/`ldap` 16 KiB windows (4,462 / 3,539), the
`nosql`/`ssrf`/`path`/`sql`/`xss`/`template`/`code`/`deser`/`lookup`
128 KiB windows (about 1,000 each), `decode_budget` (2,094),
`url_probe_budget` (1,982), `lookup:eval_budget` (1,919). Before, the
shell's 64-string JSON cap added 4,086 `shell_budget` notices (now 8)
and the rate was 1.75%. Per request (Dev, at least one notice of the reason and no Medium
finding): `benign_full` / `benign_hard` / `attacks_in_scope`

| Reason | `benign_full` | `benign_hard` | `attacks_in_scope` |
| --- | ---: | ---: | ---: |
| `decode_budget` | 0.360% | 0.532% | 5.037% |
| `xpath` 16 KiB window | 0.383% | 0.532% | 0.003% |
| `ldap` 16 KiB window | 0.328% | 0.420% | 0.002% |
| `lookup:eval_budget` | 0.256% | 0.309% | 0 |
| `ssrf:bare_oast_window` | 0.218% | 0.281% | 0 |
| other 128 KiB windows (each) | 0.04-0.10% | 0.08-0.16% | 0 |
| `ssrf:url_probe_budget` | 0.035% | 0.096% | 0 |
| `xss:xss_or_js_budget` | 0.025% | 0.080% | 0 |
| `sql:embedded_probe_budget` | 0.007% | 0.020% | 0 |
| `xml` 256 KiB window (per field; 0.068% of `benign_hard` through rule 210003, not structural) | 0.0009% | 0.003% | 0 |
| `path:segment_budget` | 0.0008% | 0.003% | 0 |
| `shell:shell_budget` | 0.0006% | 0.0007% | 0 |
| `template:template_budget`, `sql:token_budget` | 0 | 0 | 0 (35 `token_budget`, all with a finding) |

The attack figure for `decode_budget` is not a signal: 9,108 of the
9,115 attack fields behind it are the same browser `Referer` (a Google
sign-in URL nested five URL-encodings deep) that WAMM sends with its
attacks. The structural budgets at the bottom of the table are the ones
that match by default.

**A budget is a notice, not a finding** (2026-12-30). Batch 4's hardening
(7bb815d, d1478b4) turned budgets into Medium findings: the XSS
quote-breakout probe caps (32 unescaped, 8 escaped) and the `${` close
search, and the shell and template lexers' lookahead byte budgets (which
also became `shell_budget`/`template_budget`, structural reasons). Dev
`benign_hard` went from 0.17% to 6.30% Medium+ per request (33,635 of
321,128 values; JSON-in-JSON telemetry is full of `\":`, bot-sensor blobs
of `{`, `$(` and `${`). Now:
- XSS: past a probe cap, a quote is probed only when the code after it, up
  to the next quote, has what an executable breakout is made of (`(`, a
  backtick, an assignment `=`, `name[`, `new`; `may_execute` in `xss.rs`),
  up to 32 more; only when those run out is it Medium (with the tail
  probes). An over-budget `${...}` is Medium only while the part parsed is
  JavaScript, as for a quote breakout.
- The shell lexer's `$(`/backtick/`{a,b}` lookahead and the template
  block scan's close search report `shell_scan_budget` and
  `template_scan_budget`: size limits, not structural. A Medium
  `shell.over_budget` needs a pipe or subshell `sh` would run (`posix.rs`).
- Effect, Dev (`semantic_eval`, decode, Medium+ / High): `benign_hard`
  6.303% / 0.128% → 0.382% / 0.128%; `attacks_in_scope` 87.056% /
  78.336% → 87.047% / 78.329% (16 requests lost at Medium: attack
  requests whose benign telemetry bodies hit a cap; the payload is in
  another field). Per value, `benign_hard` Medium+ 33,635 → 592 (f58316e,
  before Batch 4C: 643). Regression test: `budgets_are_not_findings`
  (`tests/review_rows.rs`).

Effect on Dev (`semantic_eval` with decode, Medium+ per request,
2026-12-29, v2.5 `01deda4` -> this change):

| Slice | Before | After |
| --- | ---: | ---: |
| `attacks_in_scope` (176,660) | 151,612 (85.82%) | 151,613 (85.82%): none lost, 1 gained |
| `benign_hard` (272,340) | 472 (0.173%) | 463 (0.170%): 6 new, 15 gone |
| `benign_full` (876,585) | 1,697 (0.194%) | 1,686 (0.192%): 7 new, 18 gone |

Dropping the noise exemptions first raised `benign_hard` to 493: Akamai
`sensor_data` symbol soup, now told apart by structure. An XPath union
operand must be a well-formed location path that ends where an injected
union can end (`|//W]((4&` is not one). A shell command whose input is
redirected from no file (`id<YVw&`) or that has a redirection with no
target (`(id<}&`, a syntax error) never starts. A `}` glued to a command
word does not end the word (`zsh}fnS?`). What remains new: two prose
commands whose only non-ASCII argument used to veto them (`| make my
book® service`), two LDAP and two redirection hits in symbol soup, one
decoded backtick `id`.

CPU (callgrind instructions, whole evaluator including request parsing,
1 thread): `benign_hard` 2,000 requests -0.22% (528.5 M -> 527.3 M),
`attacks_in_scope` 3,000 requests -0.45% (689.2 M -> 686.1 M).

### GraphQL and gRPC values (#151)

The gateway's GraphQL and gRPC guards (`wafi-core` `api/protocols.rs`)
enforce the protocols' structure and extract their string values. The
values reach the WAF's body phase as the collections
`GQL_ARGS` (key `<field>.<argument>`), `GQL_VARS` (key the variable's path)
and `GRPC_FIELDS` (key the field path), filled by
`Transaction::add_protocol_value` before phase 2, and the canonical rule
210002 inspects them with the other parameters: the same tiers,
`incomplete=` policy, structural budgets, audit evidence and anomaly score.
Before (#151 as merged), the guards ran their own `Engine::detect`, which
dropped incomplete inspections, and the extraction cut each value to 4,096
characters: a padded argument was a silent pass (security-findings.md E10).
A gRPC stream is forwarded as it arrives: the WAF takes the fields of the
frames read before forwarding, and the guard judges the frames that follow
(and every frame when the WAF does not take them) with the same
`@detectSemantic` operator, when `[waf] semantic` is on
(`incomplete=match`: a finding refuses, any
other incomplete inspection is a detect-mode notice).

Each value is inspected once. GraphQL variables in a JSON body that the
JSON processor read are already `ARGS` (`json.variables.*`), so rule 210007
removes `GQL_VARS` from 210002 for that transaction
(`ctl:ruleRemoveTargetById`) unless the body had an error or hit the
argument limit; `GQL_ARGS` (inline literals, otherwise only inside the
whole `query` string) and `GRPC_FIELDS` (the WAF does not read a binary
Protobuf body) are always inspected. Cost (callgrind, 1 thread, 400
requests over four GraphQL fixtures, guard plus WAF with engine.conf
and semantic.conf, `api::protocols::tests::graphql_request_cost`):
307.0 K instructions per request with the guard's own engine pass, 306.8 K
with the values going to the WAF instead: the rule path costs nothing more
(measured on `7bb815d`, before Batch 6C's GraphQL parser changes).

### Binary values (#157 follow-up)

A 100 KiB random binary value (an upload) cost 1.29 G instructions per
`Engine::inspect` with decode: every analyser read it raw and again on
each of four decoded near-copies (incidental `%xx` and escapes in random
bytes). `deser` alone ran about 40 case-insensitive
`windows(n).any(eq_ignore_ascii_case)` scans per pass, at about 12
instructions per byte each.

One case-insensitive search for the whole crate (`profile::find_ci`:
candidates by the needle's first byte in either case, eight bytes at a
time) now replaces nine copies of that helper and 26 inline uses. It
gives the same results (Dev findings identical, request for request) and
runs at about 1 instruction per byte.

| Per inspect (callgrind) | Before | After |
| --- | ---: | ---: |
| 100 KiB random binary value | 1.29 G | 0.47 G |
| Dev `benign_hard`, 2,000 requests (whole evaluator) | 527.3 M | 476.8 M (-10%) |
| Dev `attacks_in_scope`, 3,000 requests (whole evaluator) | 686.1 M | 541.6 M (-21%) |

`tests/linearity.rs::random_binary_value_is_cheap` bounds the binary case;
a 64 KiB random PNG is a `semantic_detect` seed.

The remaining 0.47 G is mostly the four decoded near-copies. Tried and
not kept, because each broke an invariant or the false-positive rate:

- **Reading a binary value as text islands.** Binary here means at
  least 10% NUL, control bytes or invalid UTF-8; islands are runs of
  text. Analysing them joined, each on its own, or decoding only them:
  0.02–0.09 G per value.
  - Joined by `\n`, an unbalanced quote in one island captures the next:
    `benign_hard` went from 463 to 697.
  - Analysed one by one, short islands read as SQL comments: 1,051.
  - Keeping only `High` findings from the islands fixes the false
    positives. But the binary/text decision then moves with padding, and
    fuzzing found an attack that padding turned into a silent clean
    (#158).

A per-segment decoder (decode only the bytes around an encoding, rather
than copying the whole value) is the next step.

### Shell: a command must be one `sh` would run (#163)

v2.5 added command words (`make`, `cc`, `vi`, `git`, `timeout`, ...) and
v2.5's #159 fix removed the noise exemptions, so the shell analyser's
`benign_hard` Medium+ findings went from 13 (v2.4) to 47: command words in
bot-telemetry blobs (Akamai `sensor_data`: `|{id>i}~T`, `)cp>4iQ6sr}`,
`` `h=zA=2#)mv>6z` ``). The command parser reads `sh`, `cmd.exe` and
PowerShell at once and splits words at `{`, `}`, `(`, `)` anywhere, which is
what finds obfuscated payloads and also what finds these.

They are now told apart by the shell grammar, not by how random the bytes
look (`shell/posix.rs`): bash and dash parse a whole line before running
any of it, and stop at a syntax error (`echo a; )` prints nothing). So a
POSIX command counts only if it starts where `sh` starts a simple command
and the rest of its line parses. One linear pass per value, only once a
dangerous command word is found. What is not held against a command,
because the value is one piece of a larger command line or document:

- text before it: after a syntax error the scan restarts as if the value
  began there (`x(y;cat /etc/passwd` is detected);
- anything left open at the end (a quote, `(`, `{`, `$(`), which the
  application's suffix may close; an unclosed `${` or `$((` is read as
  plain text and a here-document's body as commands, so neither hides
  what follows (a `semantic_detect` find behind a `%PDF-1.4` line);
- a `)` or `}` with no opener, which closes a group the application opened
  (`1;cat /etc/passwd)`); only a separator or redirection may follow it;
- empty commands (`a; ;cat /etc/passwd`, a CSP list in front);
- the text around a command substitution: `` `id` `` and `$(id)` also run
  inside PHP, Ruby and Perl code, so each body is read on its own
  (`` <%= `id` %> ``, `<language>$(echo x>y)</language>`);
- `() { :;};` at the start (Shellshock: the application writes the name).

A redirection to a sensitive file needs only its line to parse: it acts
whichever word the shell takes as the command, so noise glued in front
(`!@#{}?: <in >/tmp/boot.ini`, one sh word with the noise) keeps it
(`PosixView::parses_at`; a `semantic_detect` find, now a #159 invariant
sample).

zsh also reads `{id}` as a group, so a command zsh would run is kept
(`;{id}`), but only when the group closes (`{id>i}~T` never does).
cmd.exe and PowerShell commands are not checked (`;` separates nothing
there and `^` escapes). Four more checks follow from how commands run: an
output redirection to a directory (`tr>.`) fails first; an interpreter
with no arguments and nothing piped or redirected into it (`cmd>D[`)
reads empty input; a utility that needs operands (`cp`, `tr`, `curl`)
fails without them; `reg` needs a subcommand and `make` an option
(`make it manually` is prose).

Dev (`semantic_eval` with decode, Medium+ per request, against the
`a20ac36` baseline):

| Slice | Before | After |
| --- | ---: | ---: |
| `attacks_in_scope` (176,660) | 151,613 | 151,613: none lost (4 `High` -> `Medium`: a PHP `pearcmd` payload, not shell) |
| `benign_hard` (272,340) | 463 | 419: 44 gone, none new; shell 47 -> 2 requests |
| `benign_full` (876,585) | 1,686 | 1,631: 55 gone, none new |

Tests: `tests/review_rows.rs` `shell_commands_must_be_runnable` (one
synthetic blob per rule, and the attacks each rule must keep).

CPU (callgrind instructions, whole evaluator including request parsing,
1 thread, `a20ac36` against all the changes of this section and the next
three): `benign_hard` 2,000 requests 470.4 M -> 469.5 M (-0.2%),
`attacks_in_scope` 3,000 requests 412.3 M -> 414.3 M (+0.5%). The
POSIX reading runs only once a value holds a dangerous command word.

Against v2.4 (`300af96`, same evaluator, request for request), after this
section and the next three: `benign_hard` Medium+ 396 -> 415, 23 new and
4 gone. 18 of the 23 are values of exactly 65,536 bytes (page HTML and
JavaScript captured by session-replay and analytics scripts, cut at
64 KiB by the client) holding real `<script>`, `<iframe>` and
`javascript:` content, where v2.4 found nothing at any tier: its scans
stopped at budgets that #158 removed. A field that carries page HTML is
excluded, or declared (`kind=richtext` demotes the embeds). The other
five: two connect-src `wss://127.0.0.1:*` in CSP reports whose policy is
not strict W3C syntax (`.ucweb.com`), so the #159 CSP check does not
apply; one XPath and one shell hit in `sensor_data`; one template budget
on a 20 KB value.

The other analysers' Akamai `sensor_data` hits since v2.4 include four
LDAP breakouts (`)(M=nB*sSzj+NVX3bmj)`): a single injected assertion
narrows an AND filter unless its wildcard widens it, as a presence test
(`=*`) or an open end (`adm*`, `*min`); with stars only inside it is not
the wildcard evidence of an injection (`ldap.rs`). Dev: `benign_hard` 4
and `benign_full` 4 requests gone, no attack lost (High unchanged).
Test: `review_rows.rs` `ldap_wildcards_that_widen`.

### #163 rows still missed after v2.5

- **Framework directives.** Alpine `x-init`/`x-effect`/`x-on:*`, htmx
  `hx-on:*`, Vue `v-on:*` and the `@event` shorthand of both run their
  value like an `on*` handler, in a tag (`<div @click="alert(1)">`) and as
  an attribute breakout (`" x-init="alert(1)`, `" hx-on:click="...`, which
  were missed). Attribute names now also take `@` and `.`
  (`@click.prevent`). Random text forms `@name=` too
  (`<GMNa/@wwA=Eqal(W@6`: 97 new `benign_hard` findings in a first try),
  so `@` needs a well-formed script with a dangerous call or sink, as
  breakouts do. No Dev change in either direction.
- **PHP complex syntax.** `{${expr}}` in a double-quoted string or `eval`
  evaluates `expr`; any call in it runs, so `{${sleep(20)}}` is High
  `code.php_exec` (E9 lost it in v2.5). The call must close and the
  construct end with `}}`, as PHP requires (telemetry `{${ziR(` does not).
  Dev: attacks +92 (Medium+ 151,613 -> 151,705), no new benign finding.
  Tests: `framework_directive_rows`, `php_complex_syntax_call`.

### E9 misses, labelled (#163)

E9 (`semantic_ab.py ab --profiles semantic-decode --sets payloads`, 5,548
requests: 1,387 payloads in four positions) after these changes: 3,468
detected (62.51%), against 3,464 at `133cdf0` and 3,366 in v2.4; the four
gained are `%20{${sleep(20)}}`, none lost. A payload missed in every
position, 15 sampled per class (seed 7), labelled by hand:

| Class | Missed payloads | Of the sample: real misses | Not an attack alone, or not this class |
| --- | ---: | --- | --- |
| LDAP | 19 of 32 | 0 | 15 one-token wordlist entries (`(`, `*`, `!`, `//*`, `admin*`) |
| LFI | 117 of 300 | 8: absolute files outside the sensitive list (`/etc/vsftpd/vsftpd.conf`, `/var/adm/sulog`, `/proc/net/dev`, `c:\apache\logs\error.log`, Apache and FTP logs) | 4 `..2f` with no `%` (no decoder makes it a separator), 3 application files (`pass.dat`, `../_config.php`) |
| RCE | 141 of 300 | 1: `& sysinfo` (not in the command dictionary) | 11 punctuation and entity fragments (`&& `, `%0a`, `&#X003C`), `&id` (query-string `&`), a printf format string, a NUL path |
| SQLi | 52 of 300 | 5: MSSQL `declare @s ... exec(@s)` (2), `HAVING 1=1#`, `or isNULL(1/0) /*`, `"a"" or 3=3--"` | 6 fragments (`order by`, `'*'`, `tz_offset`), 4 malformed sqlmap output (`UNION ALL SELECTCHAR(`) |
| SSTI | 2 of 105 | 1: FreeMarker square-bracket syntax (`[#assign ex=...?new()]`) | `{{ request }}` (a probe) |
| NoSQL | 3 of 26 | 2: a JavaScript busy-wait (`do{...}while(pt-it<5000)`), `$comment` | `{"&exists":false}` (not an operator) |
| XSS | 124 of 300 | 2: `<<scr\0ipt/src=...>`, a `<script>` inside an `href` query | 11 bare event names (`onerror`), an IE-only `<XML SRC>` island |
| XXE | 29 (body only) | 0 | 9 XML with no DTD, 3 entity references without their declaration, 3 XSS inside XML |

About 19 of the 109 sampled misses (17%) are attacks the engine should
see; the rest are wordlist fragments, malformed output or another class.
The real ones point at the sensitive-file list (LFI), MSSQL
`declare`/`exec`, `HAVING`, FreeMarker's alternative syntax and a few
commands; they are the next coverage step, not done here.

### `'-'`: the implicit-cast fragment stays Low (#162)

`'-'`, `'+'`, `'*'` and the like close the application's string, apply
one arithmetic operator and reopen it: MySQL casts the strings to numbers,
which changes the query only together with more SQL. Alone it is Low
`sql.implicit_cast_fragment`. Dev, records with this construct and no
Medium finding, that is what Medium would add (`semantic_eval` with
decode, 2026-12-29):

| Slice | Would turn Medium+ | Of which the value is at most 8 / 64 bytes |
| --- | ---: | ---: |
| `attacks_in_scope` (176,660) | 747 (+0.42 pp recall) | 1 / 276 |
| `benign_hard` (272,340) | 68 (+16% on 419) | 0 / 0 |
| `benign_full` (876,585) | 119 (+7% on 1,631) | 3 / 3 |

The benign ones are JavaScript in long values (`/") { answersCookie`), so
Medium would raise the false-positive rate, and short values like `'-'`
itself are almost absent from Dev attacks (1 request). It stays Low. A
narrower Medium (the fragment is the whole value) would gain at most the
276 short attacks; it needs the SQL contexts to report where the fragment
starts and ends, which they do not yet.

### Business content: `kind=` and the expected tiers (#166)

Some values are attacks in one field and the field's purpose in another:
`{"$gt":18}` at a login is an attack, in a query API it is the API. The
engine cannot tell from the value, so a rule declares what the fields it
inspects hold, with `kind=` on `@detectSemantic` (`ContentKind`,
`context.rs`); the rule's variables choose the fields, per path with
`chain` or a location block:

```
SecRule ARGS:description|ARGS:body "@detectSemantic medium decode kind=richtext" ...
SecRule ARGS:snippet "@detectSemantic medium decode kind=code" ...
SecRule REQUEST_URI "@beginsWith /api/search" "chain,..."
    SecRule ARGS:filter "@detectSemantic medium decode kind=querydsl" ...
SecRule ARGS:webhook_url "@detectSemantic medium decode kind=url" ...
```

- `plain` (default): no policy.
- `url`: also bare `host:port` loopback and internal targets (`127.0.0.1:6379`).
- `richtext`: editor content; embeds (`xss.dangerous_tag`) and `on*`
  handlers that only call page code (`track('x')`) drop to Low; a handler
  with a dangerous call or sink stays High.
- `code`: tickets, docs, snippets; every finding is at most Low (logged).
- `querydsl`: Mongo operators and standalone LDAP/XPath queries drop to
  Low; `$where`, code execution and the other languages stay.

The rows of #166 in a form field, by tier (Low is logged, not blocked, by
the default rules; `tests/review_rows.rs` `business_context_rows_expected_tiers`,
`robustness.rs` for the rest):

| Value | `plain` | Declared kind |
| --- | --- | --- |
| ``Run `rm -rf node_modules && npm install` and try again.`` | Medium | `code`: Low |
| `What does ' OR 1=1 -- mean in SQL injection?` | High | `code`: Low |
| `cat /var/log/syslog \| grep error` | High: a pipeline reading a system log | `code`: Low; `richtext`: High |
| `x = 1; y = 2; echo $x` | Medium: `echo`/`printf` with no redirection only print (a probe) | `code`: Low |
| `/etc/nginx/nginx.conf is where the config lives` | Medium: words after the path name another file | `code`: Low |
| `{"filter":{"age":{"$gt":18}},...}`, `{"name":{"$regex":...}}` | High | `querydsl`: Low |
| `(&(objectClass=user)(cn=John))`, `//div[@class='item']/a[...]` | Medium (`*_standalone`) | `querydsl`: Low |
| `redirect_uri=http://127.0.0.1:8400/` | High: the bytes of an SSRF probe | `code`: Low; an OAuth endpoint excludes the field |
| `<a href=... onclick="track('x')">` | High | `richtext`: Low; with `fetch(...document.cookie)`: High |
| YouTube `<iframe>` | Medium | `richtext`: Low |

`echo` as a probe also gave detection: Dev attacks gained 2,059 requests
(`;echo <random> <random>` canaries, nuclei and WAMM), which v2.5 did not
detect at any tier because their arguments are not paths or flags.

False positives by traffic type (Dev `benign_hard`, Medium+ per request,
after these changes): `openappsec-legit` web browsing 0.135% (361 of
267,069); WAMM application traffic 1.02% (54 of 5,271), every one of them
an attack payload under WAMM's benign label (`sleep(15)`,
`${304322+796623}`, `<script>alert(1)`), so WAMM's rate measures its
labels. Dev has no UGC, query-API or CMS corpus yet (the `benign_ugc`,
`benign_api`, `benign_cms` sets of #166); until it has, the rates above
say nothing about those fields, which is what `kind=` is for.

#### Exact scans (2026-12-30, #171)

Verdict-identical changes (per-value fingerprints of `inspect` at Medium
and Low and of `detect` identical on all 250,000 Dev `benign_hard` and
84,283 Dev attack values; Dev `semantic_eval --decode` reports identical
on `attacks_in_scope`, `benign_hard` and `benign_full`):

- Byte-at-a-time anchor scans jump to the next candidate byte with exact
  SWAR finders in `profile.rs` (`find_byte`, `find_byte2`, `find_any`,
  `find`, the case-sensitive siblings of `find_ci`): Java/PHP/pickle/
  Ruby/Jackson anchors in `deser`, `.`/`:`/metadata IP in `ssrf`, `${`
  and gadget anchors in `lookup`, `<` and `(` in `code`, `%` in `path`,
  `)`/`w`/`u` in `sql`'s embedded-probe scan, `%`/`+`/`&` in the decoder (plain bytes copied whole), NULs in the
  UTF-16 scan, and quotes/close in the template lookahead (skipped bytes
  still charged to its budget one by one).
- Needle lists that share a lead byte are one pass (`find_each_ci`: the
  19 YAML tags, the 10 pickle protocol-0 patterns), each needle's first
  position as `find_ci` would give it.
- The Base64 pre-check stops as soon as its rejection is certain.

| Callgrind | a20ac36 | After |
| --- | ---: | ---: |
| 100 KiB random value, per `inspect` with decode | 469 M | 247 M |
| same, raw value only (no decode) | | 45 M |
| Dev `benign_hard`, engine only, first 5,000 requests | 3.73 G | 2.94 G |
| Dev `benign_full`, engine only, first 5,000 requests | 645 M | 521 M |

v2.4 (`300af96`) on the same runs: `benign_hard` 2.89 G, `benign_full`
664 M. What remains of the `benign_hard` gap is the v2.5 decoder (depth 4,
16 variants, homogeneous chains, Base64 subruns: about 600 M against
357 M); `sql`'s embedded-probe scan now jumps between its trigger bytes.

The 50 M target for the binary value is not met: the raw pass alone is
45 M, the decoder 29 M, and each of the four decoded near-copies another
full pass (about 45 M). Meeting it needs variants that cost only around
their decoded spans, which no exact change gives: an analyser's state
(quotes, comments, tokens) crosses the splices. Analysing each variant
only within a context window around its splices (findings in unchanged
bytes are the raw pass's already) is the candidate; it changes verdicts
and needs the Dev and #158 padding checks before it can be adopted.

## How it is measured

| Set | Shows |
| --- | --- |
| BlazeHTTP (E7), GoTestWAF false-positive texts, CSIC normal | false positives, the main gain expected |
| PayloadsAllTheThings/SecLists (E9), nemesida (E13), HttpParams (E16), CVE PoCs (E10) | detection, per language and per position |
| AutoSpear and WAF-A-MoLE (E15) | adversarial robustness: bypasses found per query budget |
| wafi-datasets `val` (and, at a release gate, `locked_holdout`): `scripts/eval/semantic-eval.sh` | recall per language with intervals, micro and macro; FPR per traffic type; the rule file against the engine; `detect_request`; mutation retention (docs/evaluation.md) |
| CRS regression corpus | confirmation mode's cost in CRS detections, counted and listed |
| shadow mode (#118) | disagreements on live traffic before switching on |

## Phases

1. **SQL, lookups (Log4j/EL), paths.** These grammars are contained and the
   value is highest: SQL is the most common class, and lookups are where
   CRS and SafeLine fail.
2. **HTML/JS and shell.**
3. **Templates, NoSQL, SSRF, XML.**

Each phase ships with its fuzz targets, the evaluation rows above, and
instructions per request, then runs in shadow mode before confirmation
mode is offered.

## Implementation status & quality evaluation

All nine analysers (`sql`, `xss`, `lookup`, `path`, `shell`, `template`,
`nosql`, `ssrf`, `xml`), the bounded iterative decoder (`decode`), the
single-pass `ByteProfile` prefilter (`profile`), the multi-language
`Engine` (`engine`), the `wafi-modsec` operators (`@detectSQLi2`,
`@detectXSS2`, `@detectLookup`, `@detectPath`, `@detectRCE`,
`@detectSSTI`, `@detectNoSQL`, `@detectSSRF`, `@detectXXE`,
`@detectSemantic`), and the `fuzz/fuzz_targets/semantic_detect.rs` target
are implemented.

- **Decoupling from `wafi-modsec::libinjection`:** `wafi-semantic` stays
  strictly decoupled from `wafi-modsec::libinjection`. The existing
  `libinjection` port preserves exact ModSecurity v3.0.19 `@detectSQLi` /
  `@detectXSS` compatibility and serves purely as a differential testing
  oracle.
- **Whole-class `over_budget` invariant:** Every analyser checks its
  `ByteProfile` prefilter first, bounds scanning to a prefix
  (`MAX_SCAN_BYTES`), and emits `*.over_budget` only when genuine
  language syntax exhausts its structural work budget (tokens,
  expansions, declarations, or non-empty path segments) — never on raw
  byte length of benign telemetry/JSON bodies.

### Quality-tuning results (76,534 HTTP requests, `replay_raw`)

| Dataset / class | Requests | Baseline v0 (`param_dec` / `full`) | Tuned v1 (`param_dec` / `full`) | Notes |
| --- | ---: | ---: | ---: | --- |
| **BlazeHTTP benign FP** | 33,220 | 312 (0.94%) / 338 (1.02%) | **35 (0.11%) / 30 (0.09%)** | 11.3× FP drop; 168× lower than CRS PL1 (15.10%); `path`/`lookup`/`template`/`nosql`/`xml` at 0 FP |
| **BlazeHTTP attack** | 658 | 534 (81.16%) / 490 (74.47%) | **528 (80.24%) / 483 (73.40%)** | 7 dropped requests were >8 KiB accidental `over_budget` hits; all semantic hits preserved or improved |
| **HttpParams benign FP** | 19,304 | 0 (0.00%) | **0 (0.00%)** | Zero FPs |
| **HttpParams SQLi / XSS / CMDi / Path** | 11,763 | 98.97% / 66% / 64% / 37% | **98.97% / 74.81% / 74.16% / 44.48%** | `+8.8%` XSS, `+10.2%` CMDi, `+7.5%` Path |
| **Payloads E9 NoSQL / SSTI / XSS / LFI / RCE** | 4,120 | 56% / 88% / 46% / 40% / 38% | **94.23% / 98.10% / 57.89% / 52.00% / 44.79%** | Large spec-driven gains (`param_raw` XSS jumped to 57.56% after WHATWG HTML5 attr-entity decoding) |
| **CVE E10 (23 CVEs + 6 benign)** | 41 | 0/6 benign FP | **30/35 attack, 0/6 benign FP** | 10/10 Log4Shell, 3/3 Text4Shell, 2/2 Spring4Shell, 1/1 F5 TMUI, 1/1 WebLogic, 1/1 Spring Cloud Function, 3/3 Confluence OGNL |
| **CSIC 2010 benign FP** | 3,000 | 0 (0.00%) | **0 (0.00%)** | Zero FPs |

### Held-out out-of-sample evaluation (`openappsec/malicious.zip`, 73,924 requests)

Kept strictly held out during all tuning; replayed on 8 cores via `replay_raw`:

| Class | Requests | `wafi-semantic` (`full`, 0.51s) | `libinjection` (0.23s) | OWASP CRS PL1 (1.80s) |
| --- | ---: | ---: | ---: | ---: |
| `xss` | 41,888 | **98.0%** (41,066) | 95.3% (39,906) | 100.0% (41,874) |
| `xxe` | 70 | **97.1%** (68) | 100.0% (70) | 100.0% (70) |
| `log4shell` | 220 | **95.5%** (210) | 0.0% (0) | 100.0% (220) |
| `cmdexe` | 2,468 | **91.9%** (2,268) | 11.8% (290) | 96.4% (2,380) |
| `sqli` | 916 | **83.4%** (764) | 69.4% (636) | 85.4% (782) |
| `shellshock` | 48 | **62.5%** (30) | 0.0% (0) | 100.0% (48) |
| `traversal` | 28,314 | **41.4%** (11,728) | 0.0% (0) | 82.8% (23,438) |
| **Total** | **73,924** | **75.9%** (56,134) | **55.3%** (40,902) | **93.1%** (68,812) |

`wafi-semantic` runs **3.5× faster than CRS PL1**, beats `libinjection`
on both held-out XSS (+2.7%) and SQLi (+14.0%) while covering seven
additional attack languages, and maintains **0.09% FP on BlazeHTTP**
(0.054% combined across 55,530 benign requests) vs CRS PL1's 15.10% FP.

### Large-scale Dev / Locked Holdout evaluation & OWASP CRS 4.32.0 PL1 head-to-head (`semantic_eval` / `crs_vs_semantic`)

Evaluated on the stratified multi-source corpus (the retired `semantic-eval` slices: `wamm`, `modsec30d`, `waftester`, `nuclei-cves`, `openappsec-legit`) with strict Dev/Holdout separation (Holdout raw samples never inspected during tuning).

These figures were measured on the retired Dev/Holdout slices; the current baseline,
on wafi-datasets `val`, is in docs/evaluation.md ("Baseline on wafi-datasets").

#### v1 → v2 → v2.1 → v2.2 → v2.3 → v2.4 progression (with bounded decode)

| Split / slice | Records | v1 (`M` / `H`) | v2 (`M` / `H`) | v2.2 (`M` / `H`) | v2.3 (`M` / `H`) | **v2.4 (`M` / `H`)** |
| --- | ---: | --- | --- | --- | --- | --- |
| Dev `strong_construct` recall | 155,625 | 82.48% / 68.42% | 92.72% / 83.89% | 93.01% / 84.18% | 95.24% / 86.76% | **95.38% / 86.91%** |
| Dev `benign_hard` FPR (`openappsec-legit`) | 272,340 (267,069) | 1.72% / 0.89% | 0.20% / 0.17% (0.18% / 0.15%) | 0.15% / 0.12% (0.13% / 0.10%) | 0.15% / 0.12% (0.13% / 0.10%) | **0.15% / 0.12%** (**0.13% / 0.10%**) |
| Dev `benign_full` FPR (`openappsec-legit`) | 876,585 (771,255) | 0.82% / 0.36% | 0.20% / 0.07% (0.08% / 0.06%) | 0.18% / 0.06% (0.07% / 0.04%) | 0.18% / 0.06% (0.06% / 0.04%) | **0.18% / 0.06%** (**0.06% / 0.04%**) |
| **Holdout `strong_construct` recall** | **37,734** | 84.78% / 69.93% | 94.89% / 85.70% | 95.15% / 85.97% | 96.30% / 87.35% | **96.47% / 87.52%** |
| **Holdout `benign_hard` FPR** (`openappsec`) | **75,110** (73,768) | 1.37% / 0.90% | 0.23% / 0.11% (0.21% / 0.10%) | 0.22% / 0.10% (0.20% / 0.08%) | 0.22% / 0.10% (0.20% / 0.08%) | **0.22% / 0.10%** (**0.20% / 0.08%**) |
| **Holdout `benign_full` FPR** (`openappsec`) | **217,634** (192,753) | 0.64% / 0.33% | 0.19% / 0.05% (0.09% / 0.04%) | 0.18% / 0.05% (0.08% / 0.03%) | 0.18% / 0.05% (0.08% / 0.03%) | **0.18% / 0.05%** (**0.08% / 0.03%**) |

- **v2.1** closed grammar blind spots across XSS (`ng-*` sink directives, HTML-comment URI schemes, CDATA-split mXSS, standalone `eval`/`Function`/DOM script, NUL-smuggled JS), Template (`{{=}}`, `| system` sink filters, Razor `@{...}`, Smarty `{php ...}` / `Class::method(...)`, Pug), NoSQL (MongoDB top-level update operators, Redis `SCRIPT LOAD`/`DEBUG`/`SET`), Shell (leading standalone redirections, `tr`), SSRF (OCI `192.0.0.192`, `rancher-metadata`, `jar:`, slashless `http:127.0.0.1/`), and SQL (PostgreSQL `COPY ... TO/FROM`), and added strict O(N) lookahead budgets to `shell/lexer.rs` and `template/lexer.rs`.
- **v2.2** delivered three orthogonal improvements (all 100% portable, `#![forbid(unsafe_code)]`):
  1. **P0 portable CPU optimization** (`5.95×` faster single-threaded on `benign_hard`: `322.80 → 54.26 µs/req` / `677 ns/field`; `9.47×` faster on attacks: `45.10 → 4.76 µs/req` via `semantic_profile`): single-pass `ByteProfile` reuse across decoding and all 9 analysers (`detect_with_profile`, `ByteClass::Plus`), 256-byte `HEX_LUT`/`B64_LUT` with stride-skipping in `decode.rs`, borrowed `Word<'a>` (`Cow<'a, [u8]>`) and zero-alloc fast paths in `shell/` and `path.rs`, and bounded lookahead in `template/lexer.rs`.
  2. **P1 benign-context precision & parse-surface fixes**: W3C CSP header guard in `ssrf.rs`, script-extension boundary matching + dense-telemetry redirection guard + V8 `eval at` stack-frame & `ping` prose guards in `shell/mod.rs`, `void(null)` no-op & bare `<link rel="stylesheet">` precision in `xss.rs`, embedded `));(SELECT ...)` breakout in `sql/mod.rs`, and scoped raw-query `&`-smuggling extraction (`Shell | NoSql`) in the eval harnesses.
  3. **P2 attribution, OAST & CVE coverage**: containment-first `DETECT_ORDER` in `Engine::detect`, opt-in `Config::with_ssrf_oast_domains` (`ssrf.oast_domain`), ServiceNow Apache Commons Jelly `<g:evaluate>` / `<g2:evaluate>` (`template.jelly_evaluate`), and strengthened differential invariants in `fuzz/fuzz_targets/semantic_detect.rs`.
- **v2.3** closed the remaining precision and semantic-recall gaps against SafeLine CE 9.4.7, open-appsec 1.1.38, and OWASP CRS 4.32.0 PL1 (pure `wafi-semantic`, zero Holdout FP regression):
  1. **FP elimination (BlazeHTTP FPR `-74.2%`: `0.280% → 0.072%`, beating SafeLine Strict `0.099%`)**: SQL `UNION SELECT` prose/alias grammar validation and `unterminated_prose_cmp` guard (`sql/grammar.rs`), NUL-safe `is_likely_binary` guard (`profile.rs`, `sql/mod.rs`), and exact 3-token Redis `SCRIPT LOAD` arity (`nosql/redis.rs`).
  2. **XSS & Unicode confusables**: IDNA dot (`。`/`｡`) and circled Latin/digit confusables (`decode.rs`), HTML5 abrupt-closing comments (`<!-->`/`<!--->`), inline comment-split tag names (`<scr<!--...-->ipt>`), `</script>` breakouts, closing-quote `*`/`,`/`in ` JS breakouts, and standalone JS exec sinks (`new Function`, `setTimeout`/`setInterval`, `open('java'+'script:...')`, `[n].map(alert)`, `.constructor`, `document.location='java\tscript:...'`).
  3. **Shell & Template RCE/SSTI**: strict `immediate_sep` for `;{id}`, standalone script interpreters (`python -c`, `perl -e`, `ruby -e`, `lua -e`, `php -r`, `node -e`, `awk`), Windows LOLBins (`reg`, `regsvr32`, `type`), `/dev/tcp/` in args, PowerShell `.NET` cradles, telemetry-filtered JSON-string unwrapping (`shell/`), symmetric JSON-escaped `\"...\"` string lexing in `template/lexer.rs`, Velocity `#set` RHS probes, Django `{% debug %}`/`secret_key`, XWiki `{{groovy}}`/`{{python}}`, SSI directives, SSTI polyglot, and inline `<?php ... ?>` fallback (`template/`).
  4. **SSRF (`40.67% → 97.00%` on Locked Holdout)**: built-in public OAST domain detection in URLs and bounded single-pass bare hostnames, `localhost.localdomain`, leading-IPv4/DNS-rebinding (`127.0.0.1.<tld>`, `1u.ms`, `rbndr.us`), and NUL/`%00` authority truncation (`ssrf.rs`).
- **v2.4** deepened semantic grammar coverage across 4 waves inside `wafi-semantic` (keeping `Language::ALL` at 9 variants, zero Holdout FP increase, faster single-threaded CPU):
  1. **Wave 1 — Core grammar & decoder deepening**: PostgreSQL `$tag$...$tag$` dollar-quoted strings (requiring matching closing delimiter) and MySQL `/*!50000...*/` version comments (`sql/lexer.rs`), SQLite `ATTACH DATABASE`/`load_extension`, MySQL `HANDLER`/`INTO DUMPFILE`, PostgreSQL `lo_import`/`lo_export`, MSSQL `OPENROWSET`/`sp_OACreate`, Oracle `UTL_HTTP`/`DBMS_XMLQUERY` (`sql/grammar.rs`), JS template-literal & tagged-template sinks (``alert`1` ``, ``Function`...`()``) + `Reflect`/`Proxy`/`import()`/`globalThis` (`js.rs`), bash brace expansion `{cat,/etc/passwd}`, process substitution `<(...)`, here-strings `<<<`, `${var:0:1}` slicing, and PowerShell `-enc`/`IEX`/backtick de-obfuscation (`shell/`), SVG `<animate>`/`<set>`/`<use>`/`<foreignObject>`, `<meta http-equiv=refresh>`, and `srcdoc`/`javascript:` entity-split sinks (`xss.rs`), plus raw 4-byte overlong UTF-8 and fraction-slash/vertical-dot confusables (`decode.rs`).
  2. **Wave 2 — High-impact missing grammars (inside existing 9 languages)**: RFC 4515 LDAP filter parser (`ldap.rs` under `Lookup`: `lookup.ldap_filter`, **6×** recall jump on E9 LDAP `3.12% → 18.75%`), XPath 1.0/2.0 injection detector with strict lowercase function names, bracket-only predicate breakouts, and protocol-relative host exclusion (`xml/mod.rs`: `xml.xpath_injection`), and Deserialization / Prototype Pollution parser (`deser.rs` under `NoSql`: Java `rO0AB`/`aced0005` serialized stream with header validation, PHP `O:<len>:"<class>":<n>:{` gadget chains, YAML `!!python/object`/`!!javax.*` tags, and `__proto__`/`constructor.prototype` pollution).
  3. **Wave 3 — Deeper existing parsers**: PHP stream wrappers (`php://filter`, `phar://`, `expect://`, `data://`) and IIS/UNC/UTF-8 path edge cases (`path.rs`: Holdout `path` `95.90% → 96.49%`), CRLF-smuggled Redis RESP/inline commands (`nosql/redis.rs`), and Jinja2/Twig/Freemarker/Velocity/ERB/Handlebars/Mako/Pug/Thymeleaf edge cases (`template/`).
  4. **Wave 4 — Request-level context, HPP & cross-field correlation (`context.rs`)**: new `Engine::detect_field` (surface-aware language selection & header-specific policies for `Path`, `QueryArg`, `BodyArg`, `JsonValue`, `Cookie`, `Header`, `RawBody`) and `Engine::detect_request` (duplicate-key HTTP Parameter Pollution split-payload reassembly and cross-field tier escalation), plus single-pass CPU hotspot optimizations in `xml/mod.rs` (**5.3×–9.9×** faster) and `deser.rs` / `nosql/mod.rs` (**2.2×** faster).

- **v2.5 (Security & Credibility Hardening, #156 / #157–#167)**: resolved every verified DoS, bypass, coverage, taxonomy, and evaluation-credibility gap from the v2.4 review:
  1. **P0 CPU amplification eliminated (#157)**: fixed all 4 quadratic loops (`code::find_php_tag`/`find_jsp_aspnet_directive`/`find_ssi_directive`, `xss::scan_html` `<!--` and `<style>` monotonic caches, `sql` incremental `prose_words`) and `deser::check_java_serialized` (`rO0ABX` + single-pass gadget matcher + probe cap). End-to-end 64 KiB `replay_raw` latency with `crates/wafi-core/waf/semantic.conf` dropped from **21.09 s → 7.1 ms** (`<?php `), **5.68 s → 4.9 ms** (`rO0ABQUJD`), **4.06 s → 7.2 ms** (`<style>`), **1.24 s → 8.9 ms** (`<!-- `), and **0.61 s → 6.8 ms** (`union `). Added unified `max_work_bytes` budgeting, `tests/linearity.rs`, and 5 pathological seeds in `fuzz/seeds/semantic_detect/`.
  2. **P0 silent budget drops & forgeable exemptions eliminated (#158, #159)**: added `InspectionReport` + `IncompleteInspection`, head+tail scanning across all length-bounded analysers, JS/template tail-window parsing, decoy-resistant homogeneous BFS decoding, verified structural binary checks (`is_verified_binary`), localized two-sided noise checks (`has_local_telemetry_noise`), strict per-directive W3C CSP validation, and RFC transport-header validation in `context.rs`.
  3. **P1 decoder, SQL, deserialization, code-exec & multi-language coverage (#161–#164)**: fixed all 10 verified decoder gaps (`data=<b64>`, `/api/<b64>`, `tok-<b64>`, MIME-wrapped Base64, UTF-16LE/control-tolerant Base64, depth 4, octal, spaced hex, full RFC 2152 UTF-7, WHATWG named entities) + `inspect_with_variants`; added Claroty PostgreSQL/MySQL/SQLite JSON operators, regex/compare/truthy SQL forms, `ATTACH DATABASE`/`HANDLER`/`PREPARE`/`DO`/`PRAGMA`/`VACUUM`/`MERGE`/`LOAD DATA`/`EXPLAIN`/`KILL`/`WITH`/`UNION TABLE`/`UNION VALUES`; promoted `Deser`, `Ldap`, `XPath`, and `Code` to dedicated `Language` variants (`Language::ALL.len() == 13`, with transitional `langs=` compat + `!lang` exclusion); added Fastjson/Jackson, XStream/`XMLDecoder`, Python `pickle`, .NET `BinaryFormatter`, Ruby `Marshal`/YAML, `node-serialize`, bare PHP/Python/Node/Java/Ruby code injection, CLI argument injection, K8s/AWS/Docker/Actuator/nginx-alias/UNC paths, Alpine/htmx/Vue/`<noscript>` mXSS, and RFC 4526 LDAP breakouts.
  4. **P1 `detect_request`, business-context precision, canonical ruleset & rich evidence (#160, #165–#167)**: eliminated HPP evidence double-counting, made `detect_request` 100% deterministic with cross-surface Query+Form HPP and >8-value tail coverage, added `ContentKind` policies + Apple plist allowlist + standalone LDAP/XPath + Markdown backtick demotion, updated canonical `crates/wafi-core/waf/semantic.conf` (IDs `210001–210003`) to `@detectSemantic medium decode` with `TX.0..=TX.5` captures.
  5. **Verified v2.5 end-to-end numbers via shipped `crates/wafi-core/waf/semantic.conf`** (`replay_raw`):
     - **BlazeHTTP E7** (`n = 33,877`): **599/658 (91.03%) attack recall** (+15.2 pp vs v2.4 shipped rules `75.8%`, +5.0 pp vs v2.4 eval `86.0%`), **28/33,219 (0.084%) benign FPR** (web browsing corpus; lower than SafeLine Strict `0.099%`).
     - **Payloads E9** (`n = 5,548`): **3,464/5,548 (62.44%, +98 attacks vs v2.4)** — LDAP **38.28%** (49/128, 2.04× vs v2.4), RCE **51.38%** (616/1199, +5.17 pp), LFI **53.42%**, NoSQL **82.69%**, SQLi **73.96%**, SSTI **98.10%**, XSS **58.56%**, XXE **71.57%**.
     - **Dev `benign_hard`** (`n = 272,340`, browsing/telemetry traffic): **0.173% M+ / 0.143% H** (Dev `attacks_in_scope` `n = 176,660`: **85.82% M+ / 78.29% H**, +914 M+ / +989 H attacks vs v2.4). `detect_request` against the per-field verdict: see "`detect_request` on Dev" below (the earlier "+36 H attacks against +3 H benign" was not reproducible).

> **Reporting note (#160):** On the Holdout table below, micro-averaged recall (`96.47%`) is heavily weighted toward SQL (69.3% of samples) and Path (19.9%). On the strict single-language `strong_construct` attacks (34,831, the per-language rows of `semantic_eval`'s v2.4 Holdout report) the micro average is 97.98% M / 88.31% H and the unweighted 9-language macro average **92.18% M / 85.99% H** (v1 78.84% / 72.77%, v2 83.63% / 77.31%, v2.1 85.29% / 79.06%, v2.2 85.53% / 79.30%, v2.3 92.12% / 85.92%, v2.5 92.20% / 86.00%, from each version's stored report; the 90.37% quoted here before was the competitor bench's stratified sample, not a macro average). Classes with `n < 100` (`template` `n=87`, `xml` `n=18`, `nosql` `n=16`, `lookup` `n=9`) have wide 95% Clopper-Pearson confidence intervals (`lookup` 66%–100%, `nosql` 48%–93%, `xml` 82%–100%, `template` 69%–87%). Benign FPR figures from `openappsec-legit` and BlazeHTTP reflect general web-browsing traffic; developer UGC, query-DSL APIs, and CMS editors should configure per-field `ContentKind` policies (`context.rs`) or rule exclusions (#166).

#### Locked Holdout head-to-head: `wafi-semantic` v2.4 vs OWASP CRS 4.32.0 PL1 (`crs_vs_semantic`)

Measured on the exact same 258,326 locked Holdout requests (40,692 attacks + 217,634 benign). `CRS-App` loads only CRS application-attack rules (`901`, `905`, `930–944`, `949` + XML/JSON body processors, excluding `911/913/920/921/922` protocol/method/scanner rules); `CRS-Full` loads all `REQUEST-*.conf`.

| Slice (Locked Holdout) | `n` | `wafi-semantic` M | `wafi-semantic` H | CRS 4.32 PL1 App | CRS 4.32 PL1 Full | Union (`App ∪ SemM`) | Strict Confirm (`App ∩ SemM`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Attack `strong_construct`** | 37,734 | **96.47%** | 87.52% | 48.20% | 48.78% | **98.21%** | 46.46% |
| **Attack `payload_unique`** | 16,590 | **93.17%** | 76.70% | 61.75% | 62.56% | **97.78%** | 57.15% |
| — `sql` (`strong_construct`) | 26,153 | **98.59%** | 91.87% | 33.36% | 33.52% | **99.69%** | 32.27% |
| — `path` (`strong_construct`) | 7,495 | 96.49% | 75.50% | **98.72%** | 98.75% | **99.80%** | 95.41% |
| — `shell` (`strong_construct`) | 3,188 | **81.87%** | 81.68% | 46.71% | 50.78% | **84.10%** | 44.48% |
| — `ssrf` (`strong_construct`) | 300 | **97.00%** | 90.33% | 44.67% | 48.33% | **97.33%** | 44.33% |
| — `xss` (`strong_construct`) | 241 | 85.06% | 83.82% | **92.53%** | 95.44% | **94.19%** | 83.40% |
| — `template` (`strong_construct`) | 87 | **79.31%** | 71.26% | 47.13% | 62.07% | **83.91%** | 42.53% |
| — `xml` (`strong_construct`) | 18 | **100.00%** | 94.44% | 22.22% | 22.22% | **100.00%** | 22.22% |
| — `nosql` (`strong_construct`) | 16 | **75.00%** | 75.00% | 68.75% | 68.75% | **75.00%** | 68.75% |
| — `lookup` (`strong_construct`) | 9 | **100.00%** | 100.00% | 100.00% | 100.00% | **100.00%** | 100.00% |
| **Benign `benign_hard` FPR** | 75,110 | **0.22%** | **0.10%** | 42.72% | 59.27% | 42.81% | **0.13%** |
| **Benign `benign_full` FPR** | 217,634 | **0.18%** | **0.05%** | 17.78% | 27.59% | 17.82% | **0.14%** |
| — `openappsec-legit` FPR | 192,753 | **0.08%** | **0.03%** | 19.87% | 30.62% | 19.90% | **0.04%** |
| **CPU cost (attacks / `benign_hard` / `benign_full`)** | — | **29.5 / 405.0 / 239.9 µs** | — | 133.3 / 1021.0 / 620.6 µs (**4.52× / 2.52× / 2.59×**) | 159.9 / 1093.7 / 678.6 µs (**5.42× / 2.70× / 2.83×**) | — | — |

Key takeaways:
- **CPU advantage:** End-to-end (including full HTTP/JSON/form/cookie extraction on 40 threads), `wafi-semantic` v2.4 is **4.52× faster than CRS-App (5.42× vs CRS-Full)** on attacks and **2.52×–2.59× faster than CRS-App (2.70×–2.83× vs CRS-Full)** on real-world benign traffic; single-threaded `semantic_profile` on Dev `benign_hard` is **302.8 µs/req** (`7.9 µs/req` on attacks, `13.9 µs/req` on `benign_full`).
- **6-corpus competitor Pareto lead** (same 40-core VM, 45,673 requests, `@detectSemantic <tier> decode`): `wafi-semantic` v2.4 Full-Medium achieves **86.02% recall (+1.37 pp vs v2.3) / 0.075% FPR** on BlazeHTTP E7 (beating SafeLine CE 9.4.7 Strict `80.85% / 0.099%` on both recall and FPR), **60.67% (+32 attacks, LDAP 6× `3.12% → 18.75%`, XSS `+7`, RCE `+4`, XXE `+1`)** on E9 Payloads (beating SafeLine Strict `43.81%` and CRS PL1 `57.58%`), **30/35 (85.7%, 0 FP)** on E10 CVE PoCs (vs SafeLine Strict `11/35`, open-appsec `26/35` with 2 FP), **89.09%** on E5 Evasions (vs SafeLine Strict `63.03%`), **90.37%** on Locked Holdout Stratified attacks (beating open-appsec `83.00%`, CRS PL1 `62.23%`, and SafeLine Strict `57.99%`), and **0.651% M / 0.338% H (+0 FP delta)** on Locked Holdout Hard Benign (lower FPR than both SafeLine Strict `0.729%` and SafeLine Default `0.416%`).
- **FPR advantage:** On untuned real-world browsing traffic (`openappsec-legit`), `wafi-semantic` Medium+ has **248× lower FPR** than CRS 4.32.0 PL1 App-Attack (**0.08% vs 19.87%**, driven on CRS by `942550`, `932270`, `932330`, `942100`, `932130`, `941100`); High tier is **662× lower** (**0.03%**).
- **Recall complementarity:** `wafi-semantic` dominates path-embedded SQLi (CRS `942xxx` skips `REQUEST_FILENAME`), XML/XXE (100% vs 22.2%), SSRF (97.0% vs 44.7%), SSTI (79.3% vs 47.1%), Shell/RCE (81.9% vs 46.7%), and NoSQL (75.0% vs 68.8%). CRS PL1 catches more regex-heavy XSS (92.5% vs 85.1%), LFI/path probes (98.7% vs 96.5%), and `minimal_probe` at high FP cost; `CRS App ∩ Semantic M` cuts CRS `openappsec-legit` FPs by **~473×** (`19.87% → 0.04%`).

### Reproducible A/B evaluation & FTW regression export

The canonical blocking SecLang ruleset (`crates/wafi-core/waf/semantic.conf`,
IDs `210001–210009`, with `crs-semantic.conf`'s 210010 under the CRS, using `@detectSemantic medium decode` with `TX.0..=TX.5`
captures) is wired into WaFi's evaluation suite for both local
in-process and 3-VM Azure rig A/B runs (`crs` vs `semantic` vs `crs+semantic`):

```bash
# Local in-process A/B (no Azure rig needed; supports 10%-attack mixed traffic
# and --csic-sample 0 for all 61,065 CSIC 2010 requests):
LOCAL=1 scripts/eval/semantic-ab.sh \
  --profiles crs,semantic,crs+semantic \
  --sets mix,cve,payloads,csic,blazehttp \
  --mix-count 1000 --attack-share 0.10

# The rule file on the wafi-datasets slices (semantic-eval.sh runs this too):
WAFI_DATASETS_DIR=<artifacts> LOCAL=1 scripts/eval/semantic-ab.sh --profiles semantic \
  --sets ds-val-attacks_in_scope,ds-val-benign_hard

# Inspect per-class and per-rule verdict deltas between two profiles:
python3 -I scripts/eval/semantic_ab.py diff \
  ~/wafi-work/reports/semantic-ab/latest/verdicts/crs-payloads.jsonl \
  ~/wafi-work/reports/semantic-ab/latest/verdicts/crs+semantic-payloads.jsonl

# Export missed attacks, FPs, or A/B deltas directly to go-ftw v2 YAML (or Rust):
python3 -I scripts/eval/semantic_ab.py export-ftw \
  ~/wafi-work/reports/semantic-ab/latest/verdicts/crs+semantic-payloads.jsonl \
  --baseline ~/wafi-work/reports/semantic-ab/latest/verdicts/crs-payloads.jsonl \
  --filter delta-catch --limit 25 --out /tmp/delta.yaml

# 3-VM Azure rig A/B (wafi-waf vs wafi-semantic vs wafi-waf-semantic):
RIG=7 scripts/eval/semantic-ab.sh
```


