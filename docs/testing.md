# Testing: proving the in-house code correct, safe and fast

WaFi replaced many third-party crates with its own code:
- parsers: JSON, JSON Schema, YAML, MaxMind DB, safetensors, RESP, DNS;
- codecs: hex, Base64, percent-encoding, forms;
- Unicode and IDNA, an ECMA-262 regex checker and a tokenizer;
- metrics and an LRU cache;
- the WAF engine's transformations, operators and libinjection port.

Each replacement has to show three things, continuously and not just once:

1. **Correct.** It does what the specification, or the code it replaced, does.
2. **Safe.** Hostile input can't crash the process, exhaust CPU or memory, or
   change a security decision.
3. **Fast.** It beats the code it replaced, on the portable path alone and at
   the CPU's best level.

This page describes the tools for each, and (§7) what they found.

## 1. Conformance suites

Specifications come with official test suites. They catch what our own
tests don't think of.

### Suites with their own variables

| Suite | Code under test | Variable | Where |
| --- | --- | --- | --- |
| JSON-Schema-Test-Suite, required and optional | JSON Schema validator | `WAFI_TEST_JSON_SCHEMA` | `crates/wafi-common/src/json_schema/mod.rs` |
| Unicode 18 data: IdnaTestV2, NormalizationTest, GraphemeBreakTest | IDNA, NFC, grapheme segmentation | `WAFI_TEST_UCD` | `crates/wafi-common/src/{idna,unicode}.rs`, `crates/wafi-classifier/src/tokenizer/graphemes.rs` |
| PyTorch outputs of the model; Hugging Face tokenizer ids | the classifier and its tokenizer | `WAFI_TEST_GUARD_MODEL` | `crates/wafi-classifier/tests/{reference,tokenizer}.rs` |
| libpcre2 matches and groups, against generated patterns and subjects | the backtracking regex matcher (#106) | `WAFI_PCRE_REF` (built by `scripts/testdata/pcre-ref.sh`; `WAFI_PCRE_CASES`, `WAFI_PCRE_SEED` for more) | `crates/wafi-modsec/src/pcre.rs` |
| libfuzzy (ssdeep) digests and scores, against 800 generated inputs | `wafi_common::ssdeep` (`@fuzzyHash`) | `WAFI_SSDEEP_REF` (built by `scripts/testdata/ssdeep-ref.sh`) | `crates/wafi-common/src/ssdeep.rs` |
| OWASP CRS regression corpus (5463 cases) | the WAF engine with CRS | — | `scripts/crs-conformance.sh` (in CI) |

### Suites fetched by one script

These are run by `crates/*/tests/ext_*.rs`, read from `WAFI_TEST_DATA`.
`scripts/testdata/fetch.sh` downloads each at a pinned commit or URL and
checks its SHA-256 before extracting. It is idempotent, so CI can cache the
directory.

| Suite | Code under test | Runner |
| --- | --- | --- |
| nst/JSONTestSuite | JSON reader | `wafi-core/tests/ext_jsontestsuite.rs` |
| ModSecurity v3.0.19 unit tests, secrules-language-tests | WAF transformations and operators | `wafi-modsec/tests/ext_modsec_unit.rs` |
| ModSecurity v3.0.19 and v3.0.14 regression tests | the WAF engine | `wafi-modsec/tests/ext_modsec_regression.rs` |
| Coraza v3.9.0's engine test profiles (165 profiles, 462 stages), dumped with Go from the pinned source and checked by the dump's SHA-256 (`fetch.sh coraza`, skipped without Go); run when `WAFI_TEST_CORAZA` names `$WAFI_TEST_DATA/coraza` | the WAF engine against Coraza's semantics | `wafi-modsec/tests/ext_coraza_engine.rs` |
| libinjection test data | the libinjection port | `wafi-modsec/tests/ext_libinjection.rs` |
| NIST and RFC 1321 vectors | MD5, SHA-1 | `wafi-modsec/tests/ext_digests.rs` |
| tc39/test262 RegExp syntax | ECMA-262 regex checker | `wafi-common/tests/ext_test262_regexp.rs` |
| WPT `toascii.json`, RFC 3492 | IDNA, Punycode | `wafi-common/tests/ext_wpt_idna.rs` |
| WPT base64, percent-encoding, urlencoded parser | codecs | `wafi-common/tests/ext_wpt_codec.rs` |
| yaml/yaml-test-suite | YAML (a subset) | `wafi-common/tests/ext_yaml_test_suite.rs` |
| date and glob cases | HTTP dates, globs | `wafi-common/tests/ext_tools.rs` |
| MaxMind-DB test-data and bad-data | MMDB reader | `wafi-core/tests/ext_maxmind.rs` |
| safetensors header cases | safetensors reader | `wafi-classifier/tests/ext_safetensors.rs` |
| zstd v1.5.7 golden files, 300 decodecorpus frames | zstd decoder (against libzstd and the originals) | `tools/compare/tests/zstd.rs` |

```bash
scripts/testdata/fetch.sh                      # every suite into ~/wafi-work/testdata
WAFI_TEST_DATA=~/wafi-work/testdata cargo test -p wafi-modsec --test 'ext_*' -- --nocapture
WAFI_TEST_CORAZA=~/wafi-work/testdata/coraza cargo test --release -p wafi-modsec --test ext_coraza_engine -- --nocapture
```

The gates' `suites` step (scripts/ci/gates.sh) runs the ModSecurity
regression and unit suites and, when the dump is there, Coraza's profiles.

Each runner skips cleanly when its variable is unset, so a plain
`cargo test` is unaffected. The glob, HTTP-date and safetensors runners carry
their cases in the repository, so they always run. It prints passed, failed and unsupported counts,
with reasons.

Where only a subset is supported (YAML, some ModSecurity features), every
case is classed as one of:
- supported and passing;
- supported and failing (a bug);
- unsupported, which must give a clean error rather than wrong data.

### Redis tests

The Redis client tests need real servers: one plain, one with a password and
an ACL user, and one over TLS. Point them at the servers with:
- `WAFI_TEST_REDIS_URL`
- `WAFI_TEST_REDIS_AUTH_URL`
- `WAFI_TEST_REDIS_ACL_URL`
- `WAFI_TEST_REDIS_TLS_URL`, with `WAFI_TEST_REDIS_CA`
- `WAFI_TEST_REDIS_PASSWORD` (`wafi-gateway/tests/shared_state.rs`)

CI sets only `WAFI_TEST_REDIS_URL` today.

### ACME

WaFi's own ACME client (`wafi-core/src/acme_client.rs`, RFC 8555; it
replaced `instant-acme`) is tested without a network:
- unit tests: ES256 signatures verified with aws-lc, RFC 7638 thumbprints,
  key authorizations, problem documents, `Retry-After`, and stored accounts
  in `instant-acme`'s format (both forms it wrote) loading unchanged;
- `acme::issuance_tests`: a fake ACME CA in the test process. It verifies
  every request's JWS (the `jwk` of a new account, `kid` after, the `url`,
  one-time nonces), answers one `badNonce` (retried), makes the order poll
  through a `Retry-After`, checks the HTTP-01 answer against the key
  authorization it computes itself, signs the CSR with a test CA and serves
  the chain; the certificate must then serve, and a second instance must
  reuse the stored account. A wrong answer must fail with the CA's reasons.

Against a real CA: `scripts/acme-pebble-check.sh` (needs docker) runs
Pebble, Let's Encrypt's test CA, with pebble-challtestsrv answering DNS, so
every challenge is really validated: tls-alpn-01, http-01, dns-01 with a
wildcard, on-demand issuance (allow list, ask service, refusal) and the
certificate cache across restarts. All pass with WaFi's own ACME client
(2026-12-28). Its first run found that the client sent no `User-Agent`,
which RFC 8555 §6.1 requires and Pebble enforces; the fake CA above now
asserts it.

### Known bugs and deliberate deviations

Some runners carry a list of cases they expect to fail. For the ModSecurity
regression runner it is `crates/wafi-modsec/tests/data/ext_modsec_regression.known`;
for Coraza's profiles, `crates/wafi-modsec/tests/data/ext_coraza_engine.known`
(per profile; triaged 2026-12-29: 76 of 113 failing stages are deviations,
22 of them `block` without SecDefaultAction denying, and 37 are gaps,
follow-ups in #107 and #104). Each entry has a reason:
- a reported bug, with its severity;
- or a deliberate deviation, with why.

The run stays green while those cases fail. A new failure fails the run. So
does a listed case that starts passing: the fix is noticed and the entry is
removed.

## 2. Differential tests against the replaced crates

`tools/compare/` is a separate Cargo workspace. It depends on our crates by
path and on the original crates, pinned at the versions replaced (the
workspace's `Cargo.lock` at `6c09ae0`). So the originals never return to the
main `Cargo.lock`.

- **Inputs:** each test feeds both implementations random and generated
  input, edited valid input, and edge cases.
- **Agreement:** results and errors must agree, apart from deliberate
  differences. Those are listed with their reasons in each test file's
  module documentation, and are collected in tools/compare/README.md.
- **SIMD levels:** tests of SIMD code run at every level the CPU has.

The benchmarks in `tools/compare/benches/` compare speed. *In progress:* more
tests and benchmarks per replacement.

```bash
cd tools/compare && cargo test --release
```

## 3. Fuzzing, limits and hostile input

- **`fuzz/`:** 33 cargo-fuzz targets for every parser and decoder that sees
  untrusted input, plus differential targets against the original crates.
  Each target checks that nothing panics and that limits hold. CI fuzzes
  them nightly (`nightly.yml`, corpora kept between nights); long campaigns
  run on a big Spot VM (`fuzz/vm.sh`; the first, 2026-12-25: every target
  1 h × 8 processes on a D48s_v5).
- **Private parsers:** the RESP reply reader and the DNS answer parser are
  reached through `redis::read_replies` and `dns::parse_answer`. They exist
  only with the `test-hooks` feature of `wafi-core`, which production builds
  leave off.
- **Limits and security tests** in the crates' `tests/` (all run together by
  `./scripts/security-audit-tests.sh`, cataloged in
  [security-practices.md](security-practices.md) §8):
  - every depth, size and count limit;
  - truncated, oversized and deeply nested input;
  - crafted offsets in MMDB and safetensors files;
  - DNS answer validation;
  - regex size limits for schema patterns;
  - a statistical constant-time check of `ct_eq`;
  - every SIMD kernel against the portable code.

### Recursion runs on a 2 MiB stack

tokio's worker threads have 2 MiB stacks, so recursion tests run on a thread
of that size, in release and in debug builds. A parser that recurses without
a bound aborts the whole process there.

A nesting of about 10,000 `(` did exactly that in the ECMA-262 regex checker
(fixed in `7fbdb3d`, now limited to 256 levels).

### Time must grow with input, not faster

A function that takes 10× longer for 10× the input is fine. One that takes
100× longer is a denial of service waiting for a long enough input.

The sweep times each function on input of 1 KB, 10 KB and 100 KB, and flags
any whose time grows more than about 15× per 10× of input. It covers the WAF
transformations, multipart, the URL and form decoders, the tokenizer, YAML
and glob.

Punycode decoding was quadratic: 3 s for a 50 KB label, reachable from a
request body (fixed in `d1df19a`). The sweep lives in the crates' tests
(`hostile_bodies.rs` `transformations_and_detectors_grow_linearly`,
`bodies_grow_linearly`, `many_args.rs`, the limits tests); what it covered
and found is in §7.

### Tests on the process's compute pool

`Compute::global` is one pool per test binary, shared by every test that
runs at once. A key may always hold the key floor (1 MiB of cost); past
it, while other keys hold work, it gets only its share and is refused
`Busy(Throttled)`. So a unit test that offloads a job over 1 MiB under its
own key can fail when other tests' jobs are queued (2026-12-29: the 4 MiB
WebSocket message of `a_long_websocket_message_does_not_hold_up_the_core`).
Such a test takes a pool of its own (`test_offload` in `site_proxy.rs`).
Jobs under the floor are never throttled, and the gateway's integration
tests all connect from the loopback address, one key, which alone is never
over its share.

### Scratch files

A test's scratch directory or file is a `wafi_common::scratch::Scratch`
(`Scratch::dir`, `Scratch::dir_in`, `Scratch::file`): a fresh name under
the temp directory, removed when the guard drops, so also when the test
panics. Keep the guard alive while anything reads the path (a gateway
started on it, a child process). It is the one helper (tempfile is not a
dependency); checked 2026-12-29 by running the workspace's tests with
`TMPDIR` set to an empty directory, which was empty again afterwards. The
v3 regression suite's uploads stay under `/tmp` whatever `TMPDIR` says:
its cases match `FILES_TMPNAMES` against `/tmp/`.

## 4. Oracles

Where a reference implementation exists, run it beside ours:

| Ours | Reference |
| --- | --- |
| classifier | PyTorch (`crates/wafi-classifier/scripts/reference.py`) |
| tokenizer | Hugging Face tokenizers |
| libinjection port | the C libinjection built from its pinned release |
| WAF engine behaviour | ModSecurity v3 source, pinned with its tests |

A difference from the oracle is a bug in ours, a bug in theirs, or a
deliberate deviation. Each must be decided and written down.

## 5. Performance

The rules (the checklist in [performance tuning](performance-tuning.md)):

- **Two comparisons, reported as separate tables:**
  - **Portable vs portable:** our code with `WAFI_SIMD=portable` (or
    `WAFI_CLASSIFIER_ISA=portable`) against the original crate's portable path,
    e.g. `sha1` built with `force-soft`.
  - **Best vs best:** each side's fastest path on the CPU.
- **Alternate A and B within each round** and report medians.
- **Use load-independent measures on a shared machine:**
  - instruction counts from `valgrind --tool=callgrind`;
  - CPU time per operation.

  Run a null A/B (the same code on both sides) first, to see the noise.
- **Confirm on a quiet machine.** Results from the shared development
  machine are rechecked on a quiet Azure Spot VM before they count, and
  multi-threaded results in particular:

  ```bash
  scripts/bench/verify-vm.sh <vm> <size> <bench dir under ~/wafi-work> <command>
  ```

  It ships the working tree and the bench directory there through
  run-command and brings the results back to `~/wafi-work/verify/<vm>/`.

  Twice a result flipped on the quiet VM:
  - an LRU workload that had won on the busy machine lost (0.89×);
  - Redis `HSET` at 256 tasks did the same (0.93–0.96×).
- **Benchmarks of our own code** live in the repository, such as
  `crates/wafi-modsec/benches/`, with the harness in `benches/harness/`.
  Comparisons against the original crates live in `tools/compare/`.

## 6. CI

- `.github/workflows/ci.yml`: unit and integration tests, clippy and fmt;
  `waf-conformance` (the CRS corpus, exact count) and
  `waf-modsecurity-suites` (the ModSecurity v3 suites against their
  `.known` ratchets) gate every push; XDP, ACME, actuator, end-to-end and
  Bicep jobs.
- `.github/workflows/conformance.yml`: the gated suites with their data
  (fetched at pinned versions, SHA-256 checked, cached), Redis with AUTH,
  an ACL user and TLS (`scripts/ci/redis-servers.sh`), the guard model at
  every instruction-set level, the codecs at every SIMD level; the
  `tools/compare` differential tests; a benchmark smoke run with the
  callgrind instruction gate (`scripts/bench/callgrind-check.sh`).
- `.github/workflows/nightly.yml`: fuzzing in shards, the `ct_eq` timing
  test (dudect), and the differential tests at twenty times the inputs
  with a new seed each night.

Local runs of the same gates on the build VM: docs/build-and-rigs.md. Since the repository became private (2026-12-28) the workflows do not start until the account's Actions billing is fixed; until then the build VM's gates are the gate.

## 7. What the tests found (2026-12-25 → 28)

Bugs, by the method that found them. Every one has a regression test and a
fix unless marked; security write-ups are in the commit messages.

| Found by | Bug | Severity | Fix |
| --- | --- | --- | --- |
| recursion on a 2 MiB stack | `ecma_regex` checker: `(`×10,000 overflowed the stack and aborted the process (JSON Schema `format: regex` on request strings) | high | `7fbdb3d`, 256 levels |
| super-linear sweep | IDNA: quadratic Punycode decoding before any length check (50 KB label 3.1 s) | medium | `d1df19a` |
| super-linear sweep | `uniqueItems` quadratic: 100k strings 58.6 s against jsonschema's 30 ms | high | `0731f65` |
| super-linear sweep | cyclic `$ref`s looped forever or overflowed the stack | medium | `dcc3b9d` |
| differential (unicode) | Punycode accepted a leading delimiter: two names normalised to one | low–medium | fixed with `d1df19a`'s round |
| crafted files | MaxMind: an offset underflow (panic), and `networks()` enumerating every path of a tree with shared children (OOM) | low (operator files) | `1a9de9f`, `b509e5f` |
| yaml-test-suite, fuzzing | YAML: ten conformance points (tabs after indentation broke OpenAPI files with tab-indented code), then four more from the VM campaign | low | `2538ee9`, `da59070`, `5a4f186` |
| VM fuzz campaign | `time`/`date-time` formats panicked on a non-ASCII value (a panic per request) | medium | `34b53b2` |
| VM fuzz campaign | httpdate trimmed Unicode white space (HTTP's OWS is SP and HTAB) | low | `46e00ef` |
| libinjection differential (253,872 verdicts against C 4.0.2) | `@detectSQLi`/`@detectXSS` read the engine's stand-in for non-UTF-8 bytes: `?q=1%a0OR%a01%3d1` passed CRS PL1 | high | `f347b7d` |
| ModSecurity v3.0.19 suites | JSON (and XML) argument names repeating a long parent key, no byte budget: a 54 KB body cost 9 s of CPU | medium-high | v3.0.19's argument budget (docs/waf-request-bodies.md) |
| upstream advisory GHSA-r97g-xfh2-h3jj | libinjection 4.0.2: TAB/CR/LF in URL schemes (`ja&Tab;vascript:`) | medium | `f347b7d`, libinjection 4.0.3 |
| ModSecurity v3.0.19 suites | `t:utf8toUnicode` leaked stand-ins (`\xc0\xbc` → `%uf7c0%uf7bc`, not `%u003c`); `t:base64Decode` too strict; `t:htmlEntityDecode` without `;`; `t:normalisePath` cases v3.0.19 fixed | medium–low | `4b72d51` and earlier |
| ModSecurity v3.0.19 suites | multipart: `filename*` hid `filename`, repeated Content-Disposition, nested multipart; XML DTD internal subsets and non-1.0 versions | high–medium | `5fbb631` and the v3.0.19 port (docs/waf-request-bodies.md) |

What the external suites cover (pinned in `scripts/testdata/fetch.sh`):

| Suite | Cases | Result (2026-12-25) |
| --- | ---: | --- |
| JSONTestSuite | 318 + nesting | all y_/n_; i_ no panic |
| ModSecurity unit (secrules-language-tests + v3.0.19) | 4,565 | 4,418 then, 4,527 now; the rest refused at load or unsupported, ratcheted |
| ModSecurity regression v3.0.19 / v3.0.14 | 1,736 / 641 | ratcheted (`*.known`), counts only go down |
| libinjection tests and corpora (v4.0.2) | 85,802 SQLi, 81,420 XSS, 423 FP lines | within upstream thresholds, equal to C |
| test262 RegExp syntax (u flag) | 3,952 patterns | all |
| WPT toascii, urltestdata hosts, forgiving-base64, urlencoded-parser | 87 / 313 / 80 / 35 | all but documented deviations |
| RFC 3492, RFC 1321, NIST CAVP SHA-1 | 38 / 7 / 129 + Monte Carlo | all |
| MaxMind-DB test and bad data | 10,974 + 102 hostile files | no panic, no hang |
| yaml-test-suite | 402 | 253 + 43 correctly refused; YAML 1.2 differences documented |
| CPython fnmatch, Go `net/http` dates, safetensors, hiredis reader, DNS RFCs | 647 / 18 / 31 / 32 / 15 | all but documented deviations |
| zstd golden files and decodecorpus frames (2026-12-28) | 7 + 300 | all agree with libzstd 1.5.7; the 300 decode to their originals |

Deliberate differences from the replaced crates and the suites, each with
its reason: tools/compare/README.md and the `.known` files. Not covered yet:
libinjection's tokenizer cases (the port exposes no tokenizer API), test262
v-flag and non-u patterns, fuzz coverage measurement (`cargo fuzz
coverage`).
