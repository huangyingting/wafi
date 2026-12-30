# WAFs beyond CRS: open-appsec and SafeLine, and what WaFi takes from them

Most WAFs, WaFi's included, run the OWASP Core Rule Set (CRS): regular
expressions and phrase lists that add to an anomaly score. Two free WAFs
detect attacks differently: open-appsec scores keywords with a learned
model, and SafeLine parses values with grammars of the attack languages.
This document explains how each works, why their numbers in WaFi's
evaluation came out as they did, and which of their ideas WaFi adopted. It
is for readers who want to understand the design choices behind WaFi's
semantic engine ([waf/semantic-engine.md](semantic-engine.md)).

The analysis and measurements are of 2026-12-28; the status of each idea
in WaFi is of 2026-12-30. The full results:
[evaluation.md](../benchmarks/evaluation.md), "WAFs without the CRS", and
[benchmarks/proxy-results.md](../benchmarks/proxy-results.md).

**Sources and limits.**
- **open-appsec** 1.1.38: its agent and the Basic Model it ships are
  Apache-2.0. Read from source (github.com/openappsec/openappsec, the WAAP
  engine in `components/security_apps/waap`). The Advanced Model is
  downloaded from the vendor's portal under its own licence; it was not
  obtained and the measurements used the Basic Model.
- **SafeLine CE** 9.4.7 (Chaitin): the management side is GPL-3.0 and its
  T1K client SDK Apache-2.0; the detection engine is a closed binary.
  Described from the public repository, the shipped configuration, Chaitin's
  own articles, and the binaries' non-invasive metadata (linked libraries,
  exported symbols, strings). Nothing was disassembled, decompiled or run
  outside the test rig.
- No third-party code is in this repository; this page describes
  techniques. The full notes, with source paths, formulas and the binary
  metadata, are the appendices below.

## Measured (2026-12-28, one rig, vendor defaults)

Each engine ran on the same rig (proxy D4s_v5, Xeon 8370C) with the
vendor's default policy; WaFi ran the CRS 4.32 at paranoia level 1 (the
semantic rules did not exist yet). The payload rows are evaluation
scenario E9 (PayloadsAllTheThings and SecLists payloads), the evasions E5
and E6 (the same attacks hidden by encodings and body formats), the CVE
proofs of concept E10.

| | WaFi (CRS 4.32 PL1) | open-appsec (prevent policy) | SafeLine (default policy) |
| --- | ---: | ---: | ---: |
| BlazeHTTP attacks blocked | 78.4% | **91.5%** | 70.7% |
| BlazeHTTP benign blocked | 15.1% | 20.8% | **0.05%** |
| payloads stopped | 58.3% | **84.7%** | 32.7% |
| payloads in headers stopped | 24.2% | **83.9%** | 17.8% |
| evasions reaching the backend (of 165) | **5** | 6 | 63 |
| CVE PoCs stopped (of 35) | **32** | 28 | 10 |
| same verdicts on a rerun | yes | no (1.6% differ) | yes |

## open-appsec: keyword scoring with online learning

1. **Out of process.** An nginx module copies request chunks into a
   shared-memory ring read by the agent process and waits for the verdict;
   when the agent is late the request passes (fail-open).
2. **Deep parsing of every location**, headers included, up to 7 levels:
   URL and percent encoding, JSON, XML, GraphQL, multipart, HTML, PDF, gzip,
   PHP-serialized data, base64 runs inside values.
3. **Keyword extraction** with Hyperscan: about 1,600 regexes, each run
   only when a literal precondition hits (WaFi's literal prefilter, the same
   idea). Evasion markers (comments, quotes, full-width forms, control
   bytes) are keywords too.
4. **Scoring.** Every keyword and keyword pair has a score learned from
   labelled samples (the Basic Model: 3,714 entries from about 85,000 attack
   and 22,000 benign samples), combined by a fixed formula; the model format
   also carries a sparse logistic regression over the same features.
5. **A second stage per protected site** scales the score by the source's
   learned reputation and a false-positive factor learned per URL and per
   parameter, then maps it to a threat level (info, low, medium, high) that
   the policy blocks from.
6. **It keeps learning**: keyword scores are recomputed locally every few
   thousand requests, and a keyword or value type seen from enough sources
   over enough intervals becomes "normal" for that parameter.

**Why its numbers.** One generic model over every header and value finds
more (headers: 83.9% against CRS's 24.2%, as CRS at PL1 inspects few
headers), and without grammar confirmation it also blocks more legitimate
traffic. Its learning is online and order-dependent (periodic recomputation,
timers, concurrent updates): replaying a set taught it to pass 340 more
payloads on one deployment, and two fresh deployments differ on 1.6% of
verdicts. The same learning is open to poisoning: benign-looking traffic
from good-reputation sources teaches a parameter to tolerate keywords.

## SafeLine: grammar-based detection, high-risk-only by default

1. **Out of process.** Tengine (an nginx fork) sends each request to a
   detector over T1K, a simple tag-length-value framing of the request
   head, the (truncated) body and some metadata; the answer is pass or
   block.
2. **Policies compiled to native code**: the management compiles a site's
   policy into a small policy language whose bytecode the detector
   JIT-compiles (LLVM is linked in).
3. **The detection engine is written in Rust**: request parsing (form,
   JSON, XML, multipart, PHP-serialized, documents, some vendor formats),
   then **recursive decoding** (URL, base64, hex, Unicode, HTML entities,
   charsets, RFC 2047, gzip and zip, UTF-7), then a **guess** of which
   attack types a value could be, so only those detectors run.
4. **Semantic detectors** for SQL, XSS, shell and PHP: tokenise, parse the
   value with a real grammar of that language (SQL dialect quirks
   included), and judge the parsed construct. Chaitin's "semantic analysis
   3.0" (2025) adds small classifiers over grammar features and a shadow
   engine that collects disagreements for retraining.
5. **Many dedicated detectors**: Java and JSP, Log4j lookups,
   deserialisation (Java, Hessian, JDBC URLs, Shiro cookies decrypted with
   the published default keys), template injection, SSRF, webshells,
   uploads, and about a hundred product and CVE checks.
6. **Risk levels per finding**; the default policy blocks only high risk,
   logging medium and low (a strict mode blocks all three).

**Why its numbers.** Blocking only high-risk findings, and only values that
parse as a well-formed attack, gives 0.05% false positives. The same choices
cost detection: medium and low findings pass, fragments and syntax its
grammars lack are not attacks, and several modules ship off. The Java
module's lookup detection is off in the shipped default configuration, so
`${jndi:...}` in an arbitrary parameter passes (every Log4Shell variant
among the CVE proofs of concept).

## What WaFi takes from them

Each must hold for every rule set and input (AGENTS.md, generality), stay
deterministic, and run in-process. Most of them became the semantic engine
(`crates/wafi-semantic`, docs/waf/semantic-engine.md) and its rules
(`crates/wafi-core/waf/semantic.conf`); each item says where it stands.

1. **Generic detectors on every header**, not only those CRS names:
   libinjection SQLi/XSS and the command detectors on each header value,
   with per-header handling (cookies parsed, `User-Agent` and `Accept-*`
   formats). The largest measured gap (24.2% against 83.9%).
   *Status:* done. The semantic rules inspect every request header (rule
   210001) and the parsed cookies (210002).
2. **A grammar confirmation stage**: lexers and grammars for SQL dialects,
   JavaScript/HTML, shell, and expression languages (JNDI lookups, OGNL,
   SpEL, Jinja2), to confirm noisy regex hits before they score (fewer
   false positives) and to catch obfuscated payloads regexes miss.
   libinjection is a token-pattern approximation of this.
   *Status:* done, in 13 languages. Rather than confirming CRS hits, the
   default WAF policy lets the semantic rules decide the injection classes
   on their own (docs/benchmarks/evaluation.md, "Combining the CRS and the semantic
   rules").
3. **Risk tiers with a per-site action** ("block high only", "block all"):
   a precision/recall choice operators understand, beside paranoia level
   and threshold.
   *Status:* findings carry a tier (Low, Medium, High); the shipped rules
   block Medium and above, and a site or route can run the semantic rules
   in `detect` mode (docs/gateway.md).
4. **A recursive, type-sniffing decoder chain** with a depth limit (base64
   and hex runs, JSON in a parameter, XML, PHP-serialized, UTF-7, gzip and
   zip), its results inspected as nested arguments.
   *Status:* partly done. The semantic engine's decoder
   (`crates/wafi-semantic/src/decode.rs`) undoes URL encoding, HTML
   entities, escape sequences (including UTF-7), base64 and hex, bounded
   to 4 layers and 16 variants per value; JSON and XML bodies are parsed by
   the WAF's body processors. gzip, zip and PHP-serialized values inside a
   parameter are not decoded.
5. **Offline-trained scoring, shipped as frozen weights** (keyword and
   keyword-pair features, a linear model). **Never learn online on the
   request path**: non-reproducible verdicts and poisoning were both
   measured on open-appsec.
   *Status:* the rule holds (nothing learns on the request path); a frozen
   scorer for the WAF's findings is designed, not built
   (docs/waf/semantic-engine.md, "Judge").
6. **Product, CVE and deserialisation detectors**: CRS misses Drupalgeddon2,
   ProxyShell and F5 iControl at PL1 (the CVE proofs of concept); a detector pack closes such
   gaps.
   *Status:* not built as a pack. The semantic languages for lookups
   (Log4j and expression languages), deserialisation, templates and code
   cover some of these classes generically.
7. **A shadow mode** for candidate detectors: run beside the production
   verdict, log disagreements, never change a verdict.
   *Status:* `detect` mode records what the semantic rules would have
   blocked without refusing (`crates/wafi-core/waf/modes-semantic.conf`).
8. **Stay in-process.** Both pay an IPC round trip per request and pass
   requests when their detector falls behind; WaFi inspects on its own
   thread pool and refuses (503) rather than passes uninspected.

## Appendix A: open-appsec in detail

Version analysed: 1.1.38 agent (the one measured: basic model, vendor
`prevent` policy, `cloud: false`), source github.com/openappsec/openappsec
(cloned 2026-12-28; WAAP engine `components/security_apps/waap`, 46k lines
C++). Analysis 2026-12-28.

### Licence

- Agent source: Apache-2.0, including the **Basic Model** data
  (`components/security_apps/waap/resources/waap.data`, `1.data`,
  `2.data`, `8.data`, JSON).
- **Advanced Model**: downloaded from the open-appsec portal with an
  account, separate licence in its archive
  (https://docs.openappsec.io/getting-started/using-the-advanced-machine-learning-model).
  Not obtained, not analysed. Our benchmark used the basic model.
- Everything below is from the open source; nothing was decompiled.

### Pipeline (source evidence)

1. **Attachment**: an nginx module copies request chunks into a
   `/dev/shm` ring queue (`core/shmem_ipc/shared_ring_queue.c`) read by the
   agent process; verdict comes back; fail-open with timeouts
   (`is_fail_open_mode_enabled`, `fail_open_timeout`). Out-of-process.
2. **DeepParser** (`DeepParser.cc`, `MAX_DEPTH 7`): recursive parsing of
   every header, URL, cookie and body value: urlencode, percent, delimiter,
   pairs, JSON, "screened" JSON, XML, GraphQL, multipart, HTML, PDF, gzip,
   binary files, PHP serialized, base64 chunks inside values, Confluence,
   plus a known-benign skipper. All locations (incl. headers generally) go
   through the same scanner.
3. **Keyword extraction** (`WaapHyperscanEngine.cc`, `Signatures.cc`):
   ~1,180 word regexes, 93 pattern regexes, 306 "high accuracy" regexes,
   gated by 1,957 literal **preconditions** (a regex runs only when its
   literal precondition hit) — same idea as WaFi's literal prefilter.
   Evasion indicators are keywords too (`comment_ev`, `quotes_ev`,
   `%uff..` full-width, control bytes).
4. **Scoring** (`WaapScanner.cc`, `WaapScores.cc`): each keyword and each
   keyword *pair* has a learned score (basic model: 3,714 entries with
   TP/FP counts, e.g. `<form <input` 9.7, built from 84,579 TP / 22,021 FP
   samples). Basic model combines them as
   `s = 10 - (10 - s) * 10 / (k/3 + 10)` per keyword; if the model carries
   a linear model (`isLinModel`, presumably the advanced model) it is a
   **sparse logistic regression** over keyword/pair features with a
   `log(nnz+1)` term. Values below `SCORE_THRESHOLD 1.4` are dropped.
5. **Stage 2, per asset** (`D2Main.cc`, `BehaviorAnalysis.cc`,
   `FpMitigation.cc`):
   `final = min(2 * score * (10 - 0.8*relativeReputation)/10 * fpMitigation/10, 10)`.
   `relativeReputation` is learned per source+user-agent from its history;
   `fpMitigation` is learned per URL and per parameter from requests
   classified as false/true positives by the source's reputation
   (`TRUE/FALSE_POSITIVE_REPUTATION_THRESHOLD 1.5 / 5`), re-evaluated
   every N samples and persisted every 10 min.
6. **Threat level -> action** (`WaapConversions.cc`, `WaapEnums.h`):
   info < 1, low < 3, medium < 6, high >= 6. Blocking level low blocks
   high only, medium blocks medium+, high blocks all above info.
7. **Learning beyond scoring**: `ScoreBuilder` re-computes keyword scores
   locally after 5,000 samples (`SCORE_CALCULATION_THRESHOLD`) and builds
   false-positive keyword sets from 100 samples of good sources;
   `ConfidenceCalculator`/`KeywordIndicatorFilter`/`TypeIndicatorsFilter`
   learn that a keyword or value type is normal *for a parameter* once seen
   from `minSources` sources over `minIntervals` intervals, and then filter
   it (`IndicatorsFiltersManager`).

### Why its numbers look the way they do

- **High detection (BlazeHTTP 91.5%, payload lists 84.7%, headers 83.9%)**: every
  location, including all headers, is deep-parsed and scanned by one
  generic keyword model; no per-rule targeting as in CRS (which at PL1
  inspects only a few headers: WaFi 24.2% on payloads in headers).
- **High false positives (20.8%)**: keyword evidence without grammar
  confirmation, and the stage-2 learning that would suppress them needs
  traffic history the benchmark does not provide.
- **Learns from replayed traffic** (4,508 -> 4,168 blocked on one
  deployment): stage-2 reputation/FP mitigation, ScoreBuilder re-scoring
  and per-parameter indicator filters all adapt to what they see; repeated
  payloads to the same URL/parameter from a source with good reputation
  become "false positives" and lower the parameter's fpMitigation score.
- **Non-deterministic (1.6% of verdicts between fresh runs)**: online,
  order-dependent updates (counters re-evaluated every N samples, periodic
  10-minute serialisation timers, concurrent requests changing the order
  of updates), so the same request set in a different interleaving yields
  different scores near the thresholds.
- **Poisoning risk** (our observation, consistent with the code): an
  attacker who sends many benign-looking requests from good-reputation
  sources can train parameters to tolerate keywords.

### Performance architecture

- Out-of-process (shared-memory IPC per chunk) with fail-open on agent
  delay; Hyperscan with literal preconditions; scoring is cheap (table
  lookups); deep parsing up to depth 7 on every value is the main cost.

## Appendix B: SafeLine CE in detail

Version analysed: 9.4.7 (the one measured, default policy).
Sources: github.com/chaitin/SafeLine (cloned 2026-12-28), the Docker Hub
image `chaitin/safeline-detector:9.4.7` (layers fetched by the registry
API into ~/wafi-work/research/safeline/img-detector-9.4.7), Chaitin's
public articles. Analysis 2026-12-28.

### Licence and what was (not) done

- Repo: GPL-3.0 (management web server, controller, `yanshi`); the T1K
  client `sdk/lua-resty-t1k` is Apache-2.0.
- The detection engine is **closed**: `/detector/snserver` (23 MB),
  `/detector/libfusion2.so` (138 MB), `/detector/koopa` (static launcher),
  all stripped ELF x86-64, shipped in the image. No public EULA text with a
  reverse-engineering clause was found; the vendor's CE terms forbid
  commercial use of the free edition (third-party summary:
  https://www.pyyun.net/archives/1417.html). Being unsure, the analysis
  limited the binary work to **non-invasive static metadata**: ELF headers, NEEDED
  libraries, the exported dynamic symbol table, and printable strings
  (incl. embedded source paths and config keys). **No disassembly or
  decompilation.** The `mgt` binary is packed (no section headers) and was
  not unpacked. Nothing was executed.

### Architecture (evidence)

- **tengine (nginx fork) + detector over T1K** (`sdk/lua-resty-t1k`,
  `constants.lua`, `request.lua`): per request the proxy sends TLV frames
  (1-byte tag with first/last flags, 4-byte length): raw request head,
  body (truncated to a configured size), "extra" key:value metadata
  (UUID, addresses, scheme, server name, begin time); the detector answers
  `.` (pass) or `?` (block). Unix socket by default, TCP optional.
  Out-of-process, one round trip per request.
- **Detector = "fusion" framework + "skynet" engine** (`libfusion2.so`):
  - **FSL/FVM policy language**: the management compiles the site policy
    into FSL (a SQL-like table/selector/action language; see
    `management/webserver/pkg/fvm/generator.go`), compiled by `libfvm`
    (C++, `/builds/patronus/fvm/src/cpl`, `vm/JITCompiler.cpp`) and
    pushed as bytecode to `:8001/update/policy`. The library embeds
    **LLVM** (12,488 exported llvm:: symbols) and **asmjit**: the policy is
    JIT-compiled to native code. Also folly, boost, yaml-cpp, OpenSSL,
    snappy, Hyperscan, libgomp.
  - **skynet = `rskynet`, written in Rust** (`/builds/skynet-sec/skynet-rs`,
    122 source paths in strings; crates regex-automata, aho-corasick,
    hyperscan bindings, rayon, serde, winnow, scalable_cuckoo_filter).
    C API `skynet_*` (`skynet_classify_preprocess`, `skynet_classify_raw`,
    `skynet_payload_explain_*`, `skynet_detect_ssrf`, ...).
- **Pipeline** (module paths + Chaitin's own description,
  https://bbs.chaitin.cn/topic/703):
  1. HTTP parse; preprocess parsers: form, JSON, XML, multipart, chunked,
     PHP serialize, HTML/Office documents, vendor-specific formats
     (SmartBI, ...).
  2. **Recursive decoding** (`preprocess/decoder/*`): url, base64, hex,
     unicode, html entity, charset, RFC 2047 (base64/QP), gzip, zip,
     table-replace, and product-specific encodings (Apereo CAS, PrimeFaces,
     Esafenet, hjsoft, poserver). Default config decode methods: url, JSON,
     base64, hex, eval, XML, PHP deserialize, UTF-7.
  3. **Guess** (`detection/preprocess/guess.rs`, `generic_guess`): decide
     which attack types are plausible for a value, then **dispatch** only
     to those detectors (`detection/classify/dispatch`, with a result
     cache and per-session state).
  4. **Semantic detectors ("matrix")**: `sqli2`, `xss`, `cmdi`, `php`
     (`modules/matrix/*`, C API `rskynet_sqli2_detect_payload`, ...):
     lexer + grammar per attack language, as SQLChop (2015) did for SQL:
     tokenise the decoded value, check whether it parses as an attack in
     that language's grammar (incl. dialect quirks: MySQL `/*! */`,
     MSSQL exponent literals), then judge how malicious the parsed
     construct is. Strings show **`sqli2_score_by_features`,
     `sqli2_score_by_inter_features`, `enable_sa3`, `sa3_version`,
     `threat3_result_score`, `sqli2/shadow_mode.rs` with encrypted shadow
     data**: matching Chaitin's "semantic analysis 3.0" (2025): the
     grammar engine extracts lexical/syntactic/semantic **features** and
     small ML classifiers score them; a shadow engine runs beside the
     production one and disagreements are collected for retraining
     (https://safe.it168.com/a2025/0108/6874/000006874991.shtml).
  5. **Other detectors**: Java (code, JSP, **log4j2 with LOOKUP_PATTERNS
     and a quick check**), deserialisation (Java, Hessian, JDBC URLs,
     **Shiro rememberMe decrypted with known default keys**, Yonyou),
     SSTI (Jinja2, OGNL), SSRF/file include (URL parser), webshell
     (Godzilla, Behinder, XOR), file upload, info leak, scanner, HTTP
     compliance, and a rule engine (`public_rules`/`internal_rules`) with
     ~100 product/CVE detectors (`detect_weblogic`, `detect_spring`,
     `detect_fastjson`, `detect_log4j`, ...).
  6. **Risk level** high/medium/low per module; the policy maps each level
     to an action.

### Why its numbers look the way they do

- **0.05% false positives**: (a) the **default mode denies only
  high-risk** verdicts; medium and low are logged and passed
  (`model/policygroup.go`: `DefaultMode` = high deny, medium/low continue;
  `StrictMode` denies all three); (b) a value is blocked only if it parses
  as a well-formed attack in a real grammar, so English text with SQL
  words, or URLs, do not trip it.
- **Lower detection (BlazeHTTP 70.7%, payload lists 32.7%, evasions: 63 of 165
  reached the backend)**: medium/low-risk findings pass by default;
  several modules are off by default (`m_http`, `m_response`,
  `m_scanner`, `deep_detect: false`); payloads that are fragments rather
  than complete statements, or use syntax its grammars lack, are not
  "attacks" to a parser (Chaitin's own bypass write-up says exactly this).
- **Misses every Log4Shell variant**: the Java module's lookup detection
  is **off by default** (`m_java.detect_config.detect_lookup: false` in
  the shipped config; the engine has `log4j2::detector::LOOKUP_PATTERNS`),
  and the rule module's `detect_log4j` matches known exploit paths, not
  `${jndi:...}` in arbitrary parameters.

### Performance architecture

- Out-of-process detector behind tengine (T1K round trip per request);
  the policy layer is JIT-compiled (LLVM); detection is in Rust with
  Hyperscan/regex-automata prefilters and attack-type guessing so only a
  few detectors run per value; per-session/result caches. The CE limits
  the detector to one thread by default (vendor terms change, 5.4.0).
