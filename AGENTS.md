# AGENTS.md

General guidelines for working on WaFi. Details live in `docs/`; read the
relevant doc before changing an area.

## 1. Repository map

Self-built Rust gateway: HTTP/1.1–3 reverse proxy, ModSecurity-compatible WAF
(OWASP CRS + semantic engine), TLS, edge protection, auth, OpenAI-compatible
LLM proxy with pure-Rust prompt-injection classifier, and Proxy-Wasm plugins.

| Crate | Role |
| --- | --- |
| `wafi-common` | in-house primitives: codecs, S3-FIFO cache, arenas, YAML, Unicode/IDNA, ECMA-262 regex checker, SIMD dispatch, metrics |
| `wafi-core` | gateway core: proxy, static files, WAF glue (`src/waf.rs`, built-in rules in `crates/wafi-core/waf/`), API protection (`src/api/`), TLS/ACME, edge security, JSON/Schema, Redis/DNS/MaxMind, L4 inspectors |
| `wafi-http-types` | HTTP message model (`Request`, `Response`, `Uri`, headers, body traits) |
| `wafi-http` | HTTP/1.1, HTTP/2, HTTP/3 codecs and drivers on shared semantics/limits, router, WHATWG URL, SSE, WebSocket |
| `wafi-modsec` | WAF engine: SecLang parser, ModSecurity v3.0.19 semantics, operators, transformations, libinjection port |
| `wafi-semantic` | pure, I/O-free semantic attack analysis across 13 languages behind `@detectSQLi2`..`@detectSemantic` |
| `wafi-inspect` | request analysis IR, cascade stages, and request/body parsers used by `wafi-modsec` |
| `wafi-runtime` | priority/fair compute pool, deadlines, admission control, stage cache |
| `wafi-mem` | SSE2 `memcpy`/`memmove`/`memset`/`memcmp`/`bcmp` exported on x86-64 musl static builds |
| `wafi-grammar` | declarative injection grammar compiler (DFAs + token automata; pilot: LDAP, XPath) |
| `wafi-classifier` | pure-Rust DeBERTa prompt-injection classifier and tokenizer with per-CPU kernels |
| `wafi-auth`, `wafi-llm`, `wafi-wasm` | auth (API keys, OAuth/OIDC, Entra, sessions), LLM proxy + guardrails, Proxy-Wasm plugins |
| `wafi-gateway`, `wafi-edge` | gateway binaries (with and without the LLM API) |
| `wafi-mock-llm` | OpenAI-compatible test backend standing in for vLLM (LLM integration tests) |
| `tools/compare`, `fuzz/` | separate workspaces for differential tests/benchmarks and cargo-fuzz targets |

The Spot VM capacity manager that began here as "Fleet" (controller, node
agent, per-tenant actuator, Azure deployment scripts) is now
[spotkeeper](https://github.com/huangyingting/spotkeeper), which pins
WaFi's crates; the gateway's side is the dynamic backend pool API
(`PUT /admin/v1/nodes`, `wafi_llm::node_table`, `docs/gateway.md`).

Every protection takes one switch, `mode = "off" | "detect" | "block"`
(`wafi_core::mode::Mode`; sensitive data adds `redact`): `waf` (and its
`crs` and `semantic`), `api` and each of its parts, in the security
policy's profiles and attachments. `gateway.toml` says what serves a request
(sites by `name`, routes, a handler `kind` per route); `security.toml` how
it is protected, per site and route over a floor, chosen by the route the
edge guard resolved (`docs/gateway.md`, **Configuration model**). The
gateway assembles the WAF's rules itself from `[waf] crs` (the CRS
directory), `semantic` (on by default) and `rules` (extra files).

## 2. Goals

1. **Security first.** Hostile input must not crash the process, exhaust CPU
   or memory, or subvert a security verdict. Read `docs/security/practices.md`
   before editing any parser, protocol driver, codec, redactor, or policy
   boundary.
   - **Fix the whole bug class within its trust boundary.** Sweep sibling
     live untrusted paths (other HTTP versions, codecs, streaming/buffered
     variants) together, and add a regression test for every security fix.
     Adversarial audits apply to live untrusted network/API paths and
     auth/tenant boundaries; trusted operator configs (e.g. SecLang files)
     fail fast on syntax errors, and unwired/offline code is out of scope.
   - **Strict + fail-closed over salvage or emulation.** Keep parsers small,
     strict, and bounded. Never add open-ended malformed-input salvage,
     backend-quirk emulation, or duplicate protocol parsers in redactors:
     flag ambiguous/malformed input (`REQBODY_ERROR` / `IncompleteInspection`)
     and enforce at the policy layer, or fail closed (whole-body redaction on
     malformed bodies) (`docs/development/engineering-lessons.md` §4, #172).
   - **Work stays linear, tables stay bounded.** On any path fed by untrusted
     data, total work is linear in the bytes received: never re-copy or
     re-scan what is already held for each new chunk, compare a client's list
     pairwise, or scan per request a table that grows with clients. Every
     table keyed by client data has a capacity and O(1) eviction. Test by
     counting work (bytes copied, comparisons, entries), not by timing.
   - **Bound audit loops (max 2 rounds).** Separate *must-fix defects*
     (panics, verified `O(N^2)` CPU / unbounded memory DoS, smuggling,
     auth/BOLA/tenant bypasses, secret leaks) from *WAF detection edge cases*
     (semantic parser differentials, FP-guard edges, rare budget-cap gaps).
     Fix edge cases only for realistic attacks uncovered by CRS/normalization
     without raising false positives (limits stay `IncompleteInspection`,
     never findings). After 2 rounds per module/batch, fix only verified
     must-fix defects and file the rest as issues.
   - **Complexity budget.** If a production file exceeds **2,000 lines**, or
     a single security fix adds **> +300 production lines** (excluding
     tests), stop and review the architecture before patching
     (`docs/security/practices.md` §1.6).

2. **Own the code on the request path.** Replace third-party crates on hot or
   untrusted-input paths only with in-house code that is conformant (official
   suites + differential tests), safe (fuzzed, limits tested), and faster in
   every measured case—single-threaded, on the portable baseline, and on
   every CPU family (`docs/development/testing.md`). On untrusted request paths, security
   wins over permissive reference quirks: refuse what the reference wrongly
   accepts and record the reason in `.known` or `tools/compare/README.md`.

3. **Best in class.** Benchmark and study the fastest implementation in each
   class: nginx (HTTP), simdjson/sonic-rs (JSON), Hyperscan/Vectorscan
   (multi-pattern regex), libmodsecurity/Coraza (WAF), llama.cpp/ggml/oneDNN
   (CPU inference), simdutf/aklomp-base64 (codecs), hiredis (RESP),
   Caffeine/quick_cache (caches). Borrow ideas freely; verbatim code needs a
   licence check and a `NOTICE`.

4. **Gateway throughput vs nginx**, for both plain serving and full-CRS WAF
   CPU cost (`docs/benchmarks/proxy-results.md`,
   `docs/performance/architecture.md`).

### Optimisation policy & Generality

- **Algorithm and data layout first, SIMD second.** The portable baseline
  (x86-64 SSE2 / aarch64 NEON, forced via `WAFI_SIMD=portable`) must beat the
  replaced crate on its own; if a crate wins without SIMD, read its source to
  understand why before adding instructions.
- **Runtime dispatch & narrow `unsafe`.** Select CPU kernels once at runtime
  with a portable fallback and test every path against `WAFI_SIMD=portable`.
  In `#![deny(unsafe_code)]` crates, keep the crate-wide deny with one
  narrow, `SAFETY`-commented call site per kernel.
- **Generality.** Every optimisation must hold for all valid inputs, configs,
  rule sets, and CPUs—never fitted to one rule set's shape (file names, IDs,
  order, version) or one workload. Prove equivalence with differential tests
  and make behaviour-changing limits configurable.

## 3. Verifying a change

A change is verified when the gate (layer 1) passes: every test with its
data and services in strict mode (`WAFI_TEST_STRICT=1`: a missing
dependency fails), every conformance suite, the CRS corpus, the release
binary end to end, clippy and fmt. Tests run in four layers
(`docs/development/testing.md`). Base performance claims on instruction
counts or a quiet machine.

How work flows (`docs/development/releases.md`):
- Work starts from a GitHub issue and ends with it closed with evidence
  (`docs/development/issues.md`: templates, P0-P2 and ready/in-progress
  labels, milestones = versions). Vulnerabilities go to private advisories,
  never public issues.
- Develop on `dev` (the default branch). Before pushing, run
  `scripts/test/quick.sh`; push small commits. GitHub CI on the push is the
  gate (one required check, `ci-ok`).
- `dev` red: fix forward within minutes or revert; a `dev-red` issue opens
  and closes itself. Never leave `dev` red for others.
- Run the build-VM gate before pushing only for large or cross-cutting
  changes, end-to-end debugging, or when CI cannot run something.
- Machines (`docs/development/machines.md`): tier A, GitHub, is the default
  and works from anywhere (push, or `gh workflow run ci.yml --ref <branch>`).
  Tier B, our Azure Spot machines, is optional: use `scripts/dev/machine`
  only when `scripts/dev/machine doctor` passes (`machine run --class build
  -- <cmd>`; a gate job with `--fallback github` falls back to tier A).
- `main` is releases only: one click on the prepare-release workflow, a PR
  dev→main merged with a merge commit; the release builds itself. Never
  push to `main`.

```bash
scripts/test/quick.sh [--machine]                # layer 0: changed crates, before a commit
git push origin HEAD:dev                         # layer 1: GitHub CI runs scripts/test/gate.sh
scripts/dev/machine run --class build --priority gate -- scripts/test/gate.sh [step]...
                                                 # layer 1 on a build machine, for large changes
                                                 # (steps: test suites crs e2e clippy fmt)
scripts/dev/machine run --class fuzz --priority batch --testdata jsts,crs_tests,zstd,guard_model \
  --persist fuzz-corpus=fuzz/corpus --persist fuzz-corpus-http=crates/wafi-http/fuzz/corpus \
  --results daily -- scripts/dev/daily.sh daily  # layer 2 by hand: fuzz, differential, callgrind, WAF detection
scripts/dev/machine run --class rig --env SMOKE=1 --results eval-results -- scripts/eval/all.sh
                                                 # layer 3 smoke: rig scripts still work

# Inner loops (the gate profile: release's optimisation without LTO; use --lib / --test <target>):
cargo test --profile gate -p <crate>
cargo nextest run --cargo-profile gate -p <crate>  # as the gate runs them: every test in its own process
WAFI_SIMD=portable cargo test --profile gate -p <crate>
scripts/test/testdata/fetch.sh && WAFI_TEST_DATA=<dir> cargo test --profile gate -p <crate> --test 'ext_*'
scripts/test/security-audit-tests.sh             # security invariants & audit
scripts/test/deny.sh                             # dependency advisories, licences, duplicates (cargo-deny)
scripts/waf/regression.sh --fetch                # WAF detection vs scripts/waf/baseline.json
(cd tools/compare && cargo test --release)       # differential tests
fuzz/run.sh 60                                   # workspace fuzz targets
FUZZ_DIR=crates/wafi-http/fuzz fuzz/run.sh 60    # HTTP/1.1 & HTTP/2 codecs
```

- A layer-2 finding (fuzz crash, differential mismatch) is fixed with a
  regression test or recorded as a deliberate difference with its reason.
- `crates/wafi-modsec/tests/data/*.known` are ratchets (known failures only
  go down).
- Test recursion on a 2 MiB thread (tokio's stack) in `--release`.
- Known load-sensitive tests (pass on rerun):
  `deployments_share_threat_intelligence`, `http3_serves_the_same_router`.

## 4. Profiling

- `scripts/perf/profile/profile.sh [scenario]`: gateway CPU profile per crate.
- `scripts/perf/micro/callgrind-check.sh`: instructions/iter vs baseline (`tools/compare`).
- For WAF changes, compare instructions per transaction before and after.
- Read `docs/performance/practices.md` before optimising.

## 5. Documents

| Topic | Document |
| --- | --- |
| gateway config & features | `docs/gateway.md` |
| HTTP & performance architecture | `docs/architecture/http.md`, `docs/performance/architecture.md` |
| security model, rules & findings | `docs/security/model.md`, `docs/security/practices.md`, `docs/security/findings.md` |
| API security contract | `docs/security/api-contract.md` |
| performance rules & tuning | `docs/performance/practices.md`, `docs/performance/tuning.md` |
| WAF parity, semantic & grammar engines | `docs/waf/feature-parity.md`, `docs/waf/semantic-engine.md`, `docs/waf/declarative-engine.md` |
| testing, engineering lessons & decisions | `docs/development/testing.md`, `docs/development/engineering-lessons.md`, `docs/records/lessons/` (new lessons, one file each), `docs/development/decisions.md` |
| benchmarks & component results | `docs/performance/component-results.md`, `docs/benchmarks/proxy-results.md`, `docs/benchmarks/waf-engine.md` |

Other area docs (operations, HA, DDoS, build rigs, eval sets) live in `docs/` (index: `docs/README.md`; scripts: `scripts/README.md`).
**Documents can lag the code** (especially benchmarks): verify claims against
source, and update affected docs in the same commit when changing code,
names, settings, or commands.
