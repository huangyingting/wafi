# AGENTS.md

General guidelines for working on WaFi. Details live in `docs/`; read the
document for an area before changing it.

## 1. What WaFi is

WaFi is a self-built gateway: a reverse proxy with a ModSecurity-compatible
WAF running the OWASP CRS, TLS, edge protection (rate limits, bots, XDP),
auth, an OpenAI-compatible LLM API with a pure-Rust prompt-injection
classifier, and proxy-wasm plugins. It began as "Fleet", a multi-region
Spot GPU LLM service for Asia (README.md).

| Crate | What it holds |
| --- | --- |
| `wafi-common` | in-house replacements: codecs, a bounded cache (S3-FIFO), per-request arenas (`arena`), metrics, YAML, Unicode (NFC/NFD/NFKC/UTS #39 skeletons/IDNA), ECMA-262 regex checker, SIMD level selection (`simd`), httpdate/glob/rand/ct_eq |
| `wafi-core` | gateway core: proxy, static files, WAF glue and its built-in rule files (`waf/`: engine settings, semantic rules), API protection (`api/`), TLS/ACME, edge security, JSON + JSON Schema, Redis/DNS clients, MaxMind reader, L4 protocol inspectors (PostgreSQL, MySQL, Redis, SSH) |
| `wafi-http-types` | the HTTP message model (Request, Response, Uri, headers, Method, StatusCode, Version, Extensions) and the body traits |
| `wafi-http` | HTTP/1.1, HTTP/2 and HTTP/3 codecs and server/client drivers on shared semantics and limits, router, WHATWG URL parser, SSE, WebSocket (docs/http-architecture.md) |
| `wafi-modsec` | the WAF engine: SecLang parser, ModSecurity v3.0.19 semantics, operators, transformations, libinjection port |
| `wafi-semantic` | semantic attack analysis across 13 languages (SQL, Lookup/Log4j/EL, Path, XSS, Shell, Template/SSTI, NoSQL, SSRF, XML/XXE, Deser, LDAP, XPath, Code) with bounded decoding, byte-profile prefiltering, and incomplete-inspection reporting, behind `@detectSQLi2`..`@detectSemantic`; pure, no I/O (docs/waf-semantic-engine.md) |
| `wafi-inspect` | the request analysis IR, stages and cascade, and the request/body parsers wafi-modsec uses |
| `wafi-runtime` | the compute pool (priorities, per-key fairness, deadlines, admission, reserved lanes, batching), the stage result cache (and re-exports the arenas) |
| `wafi-mem` | `memcpy`, `memmove`, `memset`, `memcmp`, `bcmp` for the static (musl) release (x86-64 SSE2), in place of musl's; linked by the gateway binaries, exported only on musl |
| `wafi-grammar` | declarative injection grammars: language specs compiled to lexer DFAs and token-pattern automata with derived prefilters (pilot: wafi-semantic's LDAP and XPath specs, docs/semantic-declarative-engine.md) |
| `wafi-classifier` | DeBERTa prompt-injection classifier and tokenizer, with per-CPU kernels |
| `wafi-auth`, `wafi-llm`, `wafi-wasm` | gateway auth (API keys, OAuth/OIDC, Entra, admin sessions), OpenAI-compatible LLM proxy + guardrails, Proxy-Wasm plugins |
| `wafi-gateway`, `wafi-edge` | the two gateway binaries (with and without the LLM API) |
| `wafi-controller`, `wafi-node-agent`, `wafi-mock-llm` | Fleet control-plane controller, GPU node agent, local mock LLM server |
| `tools/compare` | differential tests and benchmarks against the crates we replaced (own workspace) |
| `fuzz/` | cargo-fuzz targets (own workspace) |

Every protection takes one switch, `mode = "off" | "detect" | "block"`
(`wafi_core::mode::Mode`; sensitive data adds `redact`): `waf` (and its
`crs` and `semantic`), `api` and each of its parts, in the security
policy's profiles and attachments. gateway.toml says what serves a request
(sites by `name`, routes, a handler `kind` per route); security.toml how
it is protected, per site and route over a floor, chosen by the route the
edge guard resolved (docs/gateway.md, **Configuration model**). The
gateway assembles the WAF's rules itself from `[waf] crs` (the CRS
directory), `semantic` (on by default) and `rules` (extra files).

## 2. Goals

1. **Security first.** Hostile input must not crash the process, exhaust
   CPU or memory, or change a WAF/security verdict. Read
   docs/security-practices.md before changing any parser, protocol driver,
   codec, redactor or policy boundary.
   - Fix the whole bug class: search for sibling instances of the same
     pattern (other protocols, parsers, codecs, endpoints, validators,
     symmetric input/output/streaming paths) and fix them together.
   - Every security fix gets a regression test.
   - **Weigh security return against complexity and industry practice.**
     In every security review, check whether the target code is on the live
     request path, whether the scenario is a realistic threat, and how
     mainstream WAFs/gateways address it. When defensive patches stop
     converging ("patch-begets-patch" on polyglots or synthetic parser
     differentials) or introduce disproportionate code or memory cost, stop
     emulating incompatible third-party parser quirks: keep the parser small,
     strict, and bounded, and **fail closed** (flag or block structurally
     ambiguous input at the policy layer) instead
     (docs/engineering-lessons.md §4, #172).
   - **Bound security-review loops; never chase "zero findings" on semantic
     analysers.** Split findings into two classes:
     - *Must-fix defects*: crashes/panics, unbounded memory or `O(N^2)` CPU
       DoS (verified with a concrete reproducer at realistic input limits),
       request smuggling, auth/BOLA/tenant/CRS-isolation bypasses, and
       secret-redaction leaks.
     - *WAF detection edge cases* (`wafi-semantic` parser differentials,
       adversarial inputs targeting false-positive guards, rare budget-cap
       signalling gaps): do not fix blindly. Fix only if it is a realistic
       attack vector not already caught by normalization/CRS/classifier, and
       does not raise false positives (keep size/probe limits as
       `IncompleteInspection` signals, never findings).
     - **Hard stop:** cap automated audit→fix cycles at **2 rounds** per
       module/batch. After round 2, fix only verified must-fix defects and
       file remaining edge cases as issues; let real attack/FP corpora and
       benchmarks drive further detector changes.
   - **Strict + fail-closed; no open-ended salvage or duplicate parsers.**
     Keep request-body parsers strict, standard, and bounded. Do not add new
     malformed-input salvage paths or emulate backend parser quirks; emit
     `REQBODY_ERROR` / `IncompleteInspection` and handle malformed bodies at
     the policy layer (e.g., rule `210008`). For audit redaction, mask parsed
     spans on valid bodies and redact/truncate the whole body when malformed
     or ambiguous—never build a second parser in `audit.rs`.
   - **Tier reviews by trust boundary.** Adversarial multi-round audits apply
     only to live untrusted network/API paths and auth/tenant boundaries.
     Trusted operator configs (e.g., SecLang rule files) fail fast on syntax
     errors rather than adding error-recovery parsers; skip unwired/offline
     code.
   - **Complexity budget (hard stop before patching).** If a production file
     already exceeds **2,000 lines**, or a single security fix adds more than
     **+300 production lines** (excluding tests), stop and review the
     architecture before adding code—prefer a small policy/fail-closed rule
     or structural simplification over layering another state machine onto a
     bloated file (`docs/security-practices.md` §1.6).
2. **Own the code on the request path.** Third-party crates on the hot or
   untrusted-input path are replaced with in-house code, kept only if it is
   conformant (official suites, differential tests against the replaced
   crate), safe (fuzzed, limits tested), and faster than the replaced crate
   in every measured case: single-threaded, on the portable path (the
   architecture's baseline only: no run-time-selected instructions),
   and on every CPU family (docs/testing.md).
3. **Best in class.** Benchmark and read the fastest implementation in each
   class: nginx (HTTP), simdjson/sonic-rs (JSON), Hyperscan/Vectorscan
   (multi-pattern regex), libmodsecurity/Coraza (WAF), llama.cpp/ggml/oneDNN
   (CPU inference), simdutf/aklomp-base64 (codecs), hiredis (RESP),
   Caffeine/quick_cache (caches). Borrow techniques freely; verbatim code
   needs a licence check and a NOTICE.
4. **Gateway throughput vs nginx**, both plain serving and full-CRS WAF CPU
   cost (docs/proxy-benchmark-results.md, docs/performance-architecture.md).

### Optimisation policy

- Algorithm and data layout first, CPU instructions second.
- The portable path must win on its own. If a third-party crate is faster
  without SIMD, read its source to find out why before closing the gap.
- CPU instructions are selected at run time per CPU family, cached once,
  with a portable fallback. `WAFI_SIMD=portable` forces the baseline code
  (SSE2 on x86-64 and NEON on aarch64 are baseline); tests run every path
  against the portable one.
- In `#![deny(unsafe_code)]` crates, allow one narrow, `SAFETY`-commented
  call site per kernel; keep the crate-wide deny.
- Classifier precision: `f16` is the default (identical verdicts);
  `bf16`/`int8` are opt-in (docs/gateway.md).

### Generality

An optimisation must hold for every valid input, configuration, rule set
and CPU, not only for what it was measured on: derive it from properties
of the code and data, not from one rule set's shape (file names, IDs,
order, version) or one workload; prove it equivalent with differential
tests; make limits that change behaviour configurable.

## 3. Verifying a change

A change is verified when it builds, the relevant tests and suites pass,
clippy is clean and `cargo fmt --all --check` passes. Base performance
claims on instruction counts or a quiet machine, not timing on a shared one.

```bash
cargo test --release -p <crate>
WAFI_SIMD=portable cargo test --release -p <crate>      # the portable path
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check

# External conformance suites (pinned, SHA-256 checked); the ext_* runners
# skip when WAFI_TEST_DATA is unset. Run the WAF suites for any wafi-modsec change.
scripts/testdata/fetch.sh
WAFI_TEST_DATA=<dir> cargo test --release -p wafi-modsec --test 'ext_*'
WAFI_TEST_DATA=<dir> cargo test --release -p wafi-common --test 'ext_*'

scripts/security-audit-tests.sh          # security-invariant and audit suites
scripts/crs-conformance.sh               # OWASP CRS corpus, exact count gate
(cd tools/compare && cargo test --release)   # differential tests
fuzz/run.sh 60                           # fuzz/'s targets, a minute each
FUZZ_DIR=crates/wafi-http/fuzz fuzz/run.sh 60   # the HTTP/1.1 and HTTP/2 codecs
```

- `crates/wafi-modsec/tests/data/*.known` are ratchets: known failure
  counts only go down.
- Recursion is tested on a 2 MiB thread (tokio's stack) in release builds.
- Timing tests that can fail under load and pass on rerun:
  `deployments_share_threat_intelligence`, `http3_serves_the_same_router`.
- Full details: docs/testing.md.

## 4. Profiling

- `scripts/profile/profile.sh [scenario]`: the gateway under load with
  perf and per-crate CPU shares.
- `scripts/bench/callgrind-check.sh`: instructions per iteration of key
  `tools/compare` benchmarks against a stored baseline.
- For the WAF, compare instructions per transaction before and after a
  change.
- Read docs/performance-practices.md before optimising anything.

## 5. Documents

| Topic | Document |
| --- | --- |
| configuration and features | docs/gateway.md |
| threat model and controls; every finding and its fix | docs/security-model.md, docs/security-findings.md |
| security rules, review checklist, test catalog | docs/security-practices.md |
| unified contract-driven API security architecture | docs/api-security-contract.md |
| performance rules and pitfalls | docs/performance-practices.md, docs/performance-tuning.md |
| workflow and differential-testing lessons | docs/engineering-lessons.md |
| testing | docs/testing.md |
| results per component vs replaced crate and best in class | docs/component-results.md |
| gateway vs nginx, HAProxy, Envoy, Caddy: results, test cases | docs/proxy-benchmark-results.md, docs/proxy-benchmark-cases.md, docs/evaluation.md |
| WAF engine vs libmodsecurity/Coraza, feature parity; non-CRS WAFs | docs/waf-engine-benchmark.md, docs/waf-feature-parity.md, docs/waf-beyond-crs.md |
| semantic engine; languages as declarative specs | docs/waf-semantic-engine.md, docs/semantic-declarative-engine.md |
| test machines, build VM, rigs, CPU families | docs/agent-workloads.md, docs/build-and-rigs.md, docs/azure-vm-sizes.md |
| dated owner decisions | docs/decisions.md |

Add to these when a lesson recurs.

**Documents can be out of date**, the performance and benchmark results
most of all (each names the build and date it measured). Check a claim
against the code before relying on it, and update the documents as you
work: when a change makes a statement wrong, fix it in the same commit.
When you rename or move a file, module, crate, setting or command, search
`docs/` and the READMEs for the old name.
