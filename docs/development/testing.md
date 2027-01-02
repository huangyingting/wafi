# Testing: proving the in-house code correct, safe and fast

This document is for anyone changing WaFi's code: it lists every layer of
tests, what each proves, and the command that runs it. WaFi replaced many
third-party crates on the request path with its own code:

- parsers: JSON, JSON Schema, YAML, MaxMind DB (GeoIP), safetensors (model
  weights), RESP (Redis replies), DNS, XML, tar;
- codecs: hex, Base64, percent-encoding, forms, zstd;
- Unicode and IDNA, an ECMA-262 regex checker and the classifier's tokenizer;
- metrics and a bounded cache;
- the HTTP/1.1, HTTP/2 and HTTP/3 stack;
- the WAF engine's transformations, operators and libinjection port.

Each replacement has to show three things, continuously and not just once:

1. **Correct.** It does what the specification, or the code it replaced, does.
2. **Safe.** Hostile input cannot crash the process, exhaust CPU or memory, or
   change a security decision.
3. **Fast.** It beats the code it replaced, on the portable path alone (the
   CPU's baseline instructions only) and with the best instructions the CPU
   has.

Contents:

- [When each test runs: four layers](#when-each-test-runs-four-layers)
- [Strict mode: a skipped test is a failed test](#strict-mode-a-skipped-test-is-a-failed-test)
- [Build profiles](#build-profiles)
- [Running tests: cargo-nextest](#running-tests-cargo-nextest)
- [Layer 0: before a commit](#layer-0-before-a-commit)
- [Layer 1: the gate, before every push](#layer-1-the-gate-before-every-push)
- [Layer 2: every night](#layer-2-every-night)
- [Layer 3: measurement campaigns and their smoke mode](#layer-3-measurement-campaigns-and-their-smoke-mode)
- [Coverage](#coverage)
- [1. Conformance suites](#1-conformance-suites)
- [2. Differential tests against the replaced crates](#2-differential-tests-against-the-replaced-crates)
- [3. Fuzzing, limits and hostile input](#3-fuzzing-limits-and-hostile-input)
- [4. Oracles](#4-oracles)
- [5. Performance](#5-performance)
- [6. What the tests found (2026-12-25 to 28)](#6-what-the-tests-found-2026-12-25-to-28)

## When each test runs: four layers

Tests differ in cost: a format check takes seconds, the whole workspace's
tests with every external suite about half an hour, a fuzzing campaign
hours, a benchmark campaign needs three rented VMs. So they run in four
layers, each with one entry point. A layer runs everything the layer
before it runs, and more.

```mermaid
flowchart LR
    L0["Layer 0: before a commit<br/>scripts/test/quick.sh<br/>minutes, the changed crates"]
    L1["Layer 1: the gate, before every push<br/>scripts/test/gate.sh<br/>GitHub CI on every push to dev; a build machine by hand<br/>about 7 min on GitHub, everything, strict"]
    L2["Layer 2: every night<br/>.github/workflows/nightly.yml<br/>scripts/dev/daily.sh on a fuzz machine<br/>fuzzing, differential tests,<br/>instruction counts, WAF detection"]
    L3["Layer 3: campaigns, by hand<br/>scripts/eval, scripts/perf/proxies as rig jobs<br/>SMOKE=1: minutes, proves the scripts work"]
    L0 --> L1 --> L2 --> L3
```

| Layer | When | Where | Entry point | What it runs | Time |
| --- | --- | --- | --- | --- | --- |
| 0 | before a commit | development machine (or a build machine with `--machine`) | `scripts/test/quick.sh` | format check, clippy and the release tests of the crates the branch changed | minutes |
| 1 | before every push; on every push to `dev` and every pull request to it | GitHub Actions (`ci.yml`); a build machine by hand (`scripts/dev/machine run --class build`) | `scripts/test/gate.sh` | every test of the workspace with all its data and services, in strict mode; every conformance suite; the CRS corpus; the release binary end to end; clippy; format; on GitHub also the differential tests, a build of the benchmarks and the dependency policy | about 7 minutes on GitHub (warm cache) |
| 2 | every night (02:17 UTC); by hand for longer runs | GitHub Actions (`nightly.yml`); a fuzz machine (`scripts/dev/machine run --class fuzz`) | the workflow; `scripts/dev/daily.sh` | fuzzing of every target; the differential tests at twenty times their inputs; instruction counts against the stored baseline; the WAF detection regression check; on GitHub also the dependencies against that night's security advisories | about an hour |
| 3 | before a release or a performance claim | benchmark rigs (three Spot VMs each; `scripts/dev/machine run --class rig`) | `scripts/eval/all.sh`, `scripts/eval/parallel.sh`, `scripts/perf/proxies/all.sh` | the evaluation's scenarios and the proxy comparison; `SMOKE=1` runs each for seconds | hours; smoke about an hour |

A change is verified when layer 1 passes. Layers 2 and 3 find what a
change's own tests cannot: inputs nobody thought of, slow drifts in speed
or detection, and scripts that broke silently.

## Strict mode: a skipped test is a failed test

Many tests need something from outside the repository: an external test
suite, the classifier's model, a reference program built from C, a Redis
server. Without it they used to print "skipping" and pass, so a green run
could hide tests that never ran. When the gate was first made strict, one
of them failed at once: it still expected a setting value that had been
renamed, and nothing had run it since.

`WAFI_TEST_STRICT=1` turns that skip into a failure:
`wafi_common::test_env::require("<VARIABLE>")` returns the variable's value,
or `None` when it is unset, and panics with "`<VARIABLE>` is not set
(WAFI_TEST_STRICT)" in strict mode. Every test with an outside dependency
asks for it through this function. Layer 1 runs strict and provides every
dependency; a plain `cargo test` on a laptop still skips them.

## Build profiles

The tests build with Cargo's `gate` profile (`Cargo.toml`), not with
`release`:

| Profile | Optimisation | LTO | Code-generation units | Used by |
| --- | --- | --- | --- | --- |
| `release` | 3 | thin | 1 | release packages, benchmarks, performance measurements |
| `gate` | 3 (inherited from `release`) | off | 16 | `scripts/test/gate.sh` (every step, so CI), `scripts/test/quick.sh`, test runs by hand |

The code is optimised as much as in a release, so a test with a time bound
(the linearity, hostile-body and declarative-engine timing tests) sees the
speed it would see in a release. What the profile drops is the link-time
optimisation: with thin LTO and one code-generation unit, every test
binary had the whole program optimised again at link time. Building every
test of the workspace from nothing took 67 minutes on an 8-core machine
under `release` and 10 minutes under `gate`; after a change to
`wafi-gateway`, 25 minutes and 2.5.

```bash
cargo test --profile gate -p <crate>     # the gate's build of one crate's tests
cargo build --profile gate -p wafi-gateway   # target/gate/wafi-gateway, as the gate's e2e step uses
```

The linker is the toolchain's default, `rust-lld` (the default on
x86_64-unknown-linux-gnu since Rust 1.90). mold links the largest test
binary in 0.12 s against lld's 0.24 s: too little to be worth another tool.

## Running tests: cargo-nextest

The gate runs the tests with [cargo-nextest](https://nexte.st), which
runs every test in a process of its own. `cargo test` runs a test binary's
tests as threads of one process, one binary after the other; nextest runs
the tests of every binary side by side, as many at a time as the machine
has cores, so the slowest binary no longer holds up the rest. The
workspace's tests took 155 seconds under `cargo test` and 62 under
nextest on an 8-core machine. And a test can no longer see another's
process state: a global tracing subscriber, an environment variable, the
installed product (`wafi_core::ext::install`), a counting allocator.

Its settings are in `.config/nextest.toml`:

- **A time limit per test.** A test running longer than a minute is
  reported as `SLOW`; at five minutes it is stopped and fails as
  `TIMEOUT`. The longest tests take about 20 seconds.
- **Retries only for the two load-sensitive tests**
  (`deployments_share_threat_intelligence`, `http3_serves_the_same_router`):
  up to two more tries. A pass on a retry is reported as `FLAKY`, in the
  output and in the summary line (`1 passed (1 flaky)`), and the gate's
  report keeps those lines. No other test is retried.
- **The growth tests run alone.** A test that times how work grows with
  its input (four times the input in at most so many times the time) has
  `linear` or `grow` in its name, and runs with no other test beside it
  (`threads-required`), before the others (`priority`, so that no core
  waits idle for one): otherwise one size could be timed on a busy machine
  and the other on an idle one, as `bodies_grow_linearly` once was on CI.
  There are about 50; running them alone adds about 30 seconds to the
  workspace's 63 on an 8-core machine.
- **The conformance runners' counts.** The `ext_*` runners and the CRS
  corpus print their counts; nextest keeps a passing test's output for
  them, as `cargo test -- --nocapture` showed it.
- **The `ci` profile** (`--profile ci`, the gate's): every test runs even
  after a failure, and the failures are listed again at the end.

nextest does not run doctests: the gate runs them after it, with
`cargo test --doc`.

```bash
cargo install cargo-nextest --locked                      # once (CI installs a pinned release)
cargo nextest run --cargo-profile gate -p wafi-modsec     # one crate's tests
cargo nextest run --cargo-profile gate -p wafi-modsec linear     # tests whose name contains "linear"
cargo nextest run --cargo-profile gate -p wafi-modsec many_args::   # one test file's (tests/it/many_args.rs)
cargo nextest run --cargo-profile gate -p wafi-modsec -E 'test(=many_args::many_parameters_take_linear_time)'   # one test
cargo nextest list --cargo-profile gate -p wafi-modsec    # the tests, by binary
cargo test --profile gate --doc -p wafi-modsec            # its doctests
```

`cargo test` still works (`scripts/test/quick.sh` falls back to it when
nextest is not installed): `cargo test --profile gate -p wafi-modsec --test
it many_args::` runs one test file's tests.

### One test binary per crate

Each integration test file used to be a test binary of its own: 219 of
them, each linking the crate and everything it depends on (a
`wafi-gateway` test binary is 60 MB). Now a crate's test files are the
modules of one binary, `tests/it/main.rs`, which declares one module per
file (`tests/it/many_args.rs` is `mod many_args;`); a shared helper such as
`tests/it/common/mod.rs` is a module too, which the files `use
crate::common`. A test keeps its name inside its module: `many_args.rs`'s
`many_parameters_take_linear_time` is now
`many_args::many_parameters_take_linear_time` in the binary `it`.

| | 219 binaries | one per crate |
| --- | --- | --- |
| test binaries (integration and unit tests) | 239 | 53 |
| every test built from nothing (8 cores, `gate`) | 10.2 min, 3,435 CPU-s | 7.3 min, 2,547 CPU-s |
| rebuild after a change to `wafi-gateway` | 145 s | 43 s |
| rebuild after a change to one test file of `wafi-modsec` | 1 s | 10 s |

Editing one test file now builds its crate's whole test binary again; any
change to a library builds far less. These files stay binaries of their
own:

- the conformance runners, `tests/ext_*.rs` (the gate's `suites` step and
  `--test 'ext_*'` select them by name);
- `wafi-modsec`'s `tests/crs_conformance.rs`, which
  `scripts/test/crs-conformance.sh` runs alone with its exact pass count,
  and `tests/skipped_rule_allocation.rs`, which installs a counting global
  allocator;
- `wafi-auth`'s `tests/module.rs`, which installs the process's product
  (`wafi_core::ext::install`), the first a process sees;
- the single test file of `wafi-edge`, `wafi-grammar`, `wafi-mem`,
  `wafi-runtime` and `wafi-wasm`.

Tests that share one process under `cargo test` must not disturb each
other: the three tests that point the gateway at a stand-in Azure metadata
service (`WAFI_IMDS_ENDPOINT`, an environment variable) hold one lock,
`IMDS` in `wafi-gateway`'s `tests/it/main.rs`; the tests that run their own
binary again for one test (`simd_levels`, `simd_digests`) name it by its
module path.

## Layer 0: before a commit

```bash
scripts/test/quick.sh                 # the changed crates, on this machine
scripts/test/quick.sh --machine       # the same in one job on a build machine
scripts/test/quick.sh --dependants    # also the crates that depend on them
```

"Changed" means changed since the merge base with `origin/dev`
(committed, uncommitted and untracked); a change to `Cargo.toml` or
`Cargo.lock` tests the whole workspace. Tests with outside dependencies
skip here; the gate runs them.

## Layer 1: the gate, before every push

`scripts/test/gate.sh [step]...` defines the gate once; GitHub Actions
runs it, and so does a build machine by hand. Without steps it runs them all, in this order:

| Step | What it runs |
| --- | --- |
| `test` | `cargo nextest run --workspace` and the doctests (`cargo test --doc`), strict, with every dependency: the external test data, the classifier's model, the PCRE and ssdeep reference programs, the CRS corpus, Redis (plain, password, ACL user, TLS) and `wafi-core`'s test hooks; then the shared-state tests against the password-protected Redis, the codecs at the portable SIMD level, and the classifier at every instruction-set level |
| `test:<group>` | the same for one group of crates (`base`, `waf`, `core`, `rest`), so CI can run the groups side by side |
| `suites` | every crate's `ext_*` conformance runner (§1), strict, with its counts |
| `crs` | `scripts/test/crs-conformance.sh`: the OWASP CRS corpus, exact pass count |
| `e2e` | the release gateway end to end, one at a time (they use fixed ports): `scripts/test/proxy-e2e.py`, `scripts/test/console-smoke.sh` (the console in headless Chrome), `scripts/test/csp-smoke.sh` (Chrome's CSP reports of a page's scripts reaching `client_scripts`), `scripts/test/systemd-units.sh` (the shipped units' sandboxes under systemd: plugins with and without the drop-in, the CRS updater; skipped where there is no systemd, such as a build machine's container), `scripts/test/acme-pebble-check.sh` (certificates from Pebble, Let's Encrypt's test CA), `scripts/test/xdp.sh` (the XDP filter in a network namespace) |
| `clippy` | `cargo clippy --workspace --all-targets -- -D warnings` |
| `fmt` | `cargo fmt --all --check`, then `scripts/test/check-ids.sh`: the repository is public, so no Azure account identifier (subscription, tenant, client id) may appear in it; random-looking GUIDs in `infra/`, `docs/`, `scripts/`, `.github/` and `deploy/` fail unless they are well-known public ids, and the locally configured account's ids fail anywhere |

The summary goes to `report.txt`, each step's output to `logs/<step>.log`
(under `OUT`, default `target/gate-report`). The tools are the machine's: cargo-nextest, a C
compiler, libpcre2, Go, redis-server, openssl, Python, and for `e2e` Chrome,
Docker, clang and sudo; `scripts/dev/install-tools.sh` installs them, and
the machines' job image has them.

**On GitHub.** `ci.yml` runs the lint steps, `test:<group>` for the four
groups in parallel, `suites`, `crs` and `e2e`, plus the `tools/compare`
differential tests at their normal size, `bench-build` (the benchmarks
compile; the nightly run runs them) and `deny`, the dependency policy
(`scripts/test/deny.sh`: known vulnerabilities, licences, duplicate
crates, sources). It starts on every push to `dev` (and to `hotfix/*`
branches), on every pull request to `dev`, and by hand on any branch; its last
job, `ci-ok`, passes only when every other job did, and is the check
branch protection requires. The test data and build artefacts are cached
between runs. [releases.md](releases.md#continuous-integration) describes
the workflow, and why a release does not run it again.

**On a build machine** (half of a 48-core Spot VM, created when a job
needs one and deleted when idle; [machines.md](machines.md)):

```bash
scripts/dev/machine run --class build --priority gate -- scripts/test/gate.sh                  # every step
scripts/dev/machine run --class build --priority gate -- scripts/test/gate.sh test clippy fmt  # some steps
scripts/dev/machine run --class build --priority gate --fallback github -- scripts/test/gate.sh            # on GitHub when no machine is free
```

The job runs the worktree as it is, uncommitted changes included, and its
log follows in the terminal; `--results target/gate-report` keeps the
report and logs, which `scripts/dev/machine fetch <job id>` downloads to
`~/wafi-work/machines/<job id>/`. Use it before pushing a large change: it
is faster than CI and shows failures before anyone else sees them.

```mermaid
flowchart LR
    tree["worktree"] -- "machine run: the source to storage" --> m
    subgraph m["build machine (Spot, 24 cores per slot)"]
        direction LR
        test["test"] --> suites["suites"] --> crs["crs"] --> e2e["e2e"] --> clippy["clippy"] --> fmt["fmt"]
    end
    m -- "log and results" --> fetch["~/wafi-work/machines/job id/"]
    push["git push"] --> gh["GitHub Actions: the same steps"]
```

## Layer 2: every night

Four parts, each with a clear verdict:

| Part | What it checks | Fails when |
| --- | --- | --- |
| fuzz | every target of `fuzz/` and `crates/wafi-http/fuzz` (§3), corpora kept between runs | an input crashes, hangs or exceeds memory and does so again when rerun alone |
| compare | the `tools/compare` differential tests (§2) at twenty times their inputs, a new seed each night, overflow checks and debug assertions on | a result differs from the replaced crate's, outside the recorded deliberate differences |
| callgrind | every comparison benchmark runs once; instructions per iteration of key benchmarks against `tools/compare/benches/callgrind-baseline.tsv` (§5); the gateway's instructions per request (plain proxying and CRS requests) against `scripts/perf/micro/request-baseline.tsv` | a benchmark fails, is more than 15% slower, or measured nothing |
| waf | `scripts/waf/regression.sh`: the gateway's default WAF over the wafi-datasets validation split, against `scripts/waf/baseline.json` ([evaluation.md](../benchmarks/evaluation.md#the-detection-regression-check)) | detection falls or false positives rise beyond the stated tolerance |

**On GitHub** (`nightly.yml`, 02:17 UTC, from the default branch `dev`;
also by hand with the seconds per fuzz target): fuzzing in eight shards of
about as many targets each, ten minutes per target (failing inputs are
uploaded as artefacts), and `compare` in three jobs. A fifth
part, `advisories`, checks every workspace's dependencies against
RustSec's advisory database fetched that night (`scripts/test/deny.sh
advisories`), so that a vulnerability published for a dependency shows the
next morning rather than at the next push. A sixth, `dev-latest`,
publishes the static package of the commit tested (without PGO) as the
pre-release `dev-latest`, replaced each night that every other part passed:
a build of `dev` to try
without a release ([releases.md](releases.md#the-nightly-build-dev-latest)).

**On a fuzz machine** (`scripts/dev/daily.sh`, by hand): the same parts
with thirty minutes per fuzz target, all targets at once, about an hour in
all, on the worktree it is started from:

```bash
scripts/dev/machine run --class fuzz --priority batch --testdata jsts,crs_tests,zstd,guard_model \
  --persist fuzz-corpus=fuzz/corpus --persist fuzz-corpus-http=crates/wafi-http/fuzz/corpus \
  --results daily -- scripts/dev/daily.sh daily [part...]
scripts/dev/machine fetch <job id>    # daily/status.txt, logs/, fuzz/ (failing inputs)
```

It writes `daily/status.txt`, one line per part; the job fails when a part
regressed or could not run. The fuzz corpora outlive the machine
(`--persist`: restored before the job, saved after one that succeeded), and
are in the results too (`daily/corpus/`).

A finding of layer 2 is triaged like any bug: fixed with a regression test,
or recorded as a deliberate difference with its reason.
A release requires a green nightly run on the code it releases
([releases.md](releases.md#the-nightly-run-a-release-needs)).

## Layer 3: measurement campaigns and their smoke mode

The evaluation ([evaluation.md](../benchmarks/evaluation.md)) and the proxy
comparison ([proxy-cases.md](../benchmarks/proxy-cases.md)) run as jobs on
benchmark rigs (three Spot VMs: proxy, client, backend). They take hours
and produce the published numbers.

Their scripts change with the code, and a broken script can fail silently:
a WAF variant that quietly runs the default configuration still produces a
plausible number. `SMOKE=1` runs every scenario for seconds, on one rig,
with two engines of each kind, into a directory of its own (`smoke-<date>`)
whose scorecard says it is a smoke run:

```bash
# One rig job each (scripts/dev/machine fetch <job id> brings the results back):
scripts/dev/machine run --class rig --env SMOKE=1 --results eval-results -- scripts/eval/all.sh          # about 50 minutes
scripts/dev/machine run --class rig --env SMOKE=1 --results proxies -- scripts/perf/proxies/all.sh proxies  # the proxy kit, about 10 minutes
SMOKE=1 scripts/eval/parallel.sh       # from the development machine: a rig job per scenario
```

Run it after changing anything under `scripts/eval` or `scripts/perf`, and
before a campaign. Its first run, after the scripts moved, found that every
WaFi WAF variant (paranoia levels, the API-tuned rules, WebSocket
inspection, the rule update) had silently been the default configuration
since a configuration change the same day.

## Coverage

```bash
scripts/test/coverage.sh           # line coverage of the workspace, on this machine
scripts/dev/machine run --class build --env COVERAGE_OUT=coverage --results coverage \
  -- bash -c 'scripts/test/testdata/fetch.sh && scripts/test/testdata/fetch.sh guard_model && scripts/test/coverage.sh'
                                   # on a build machine, about 20 minutes
scripts/test/coverage-gaps.py <report>        # files ranked by exposure x uncovered lines
scripts/test/coverage-gaps.py --fn <file>     # uncovered lines per function
```

It runs the gate's tests under `cargo llvm-cov` with every dependency, and
writes the summary, JSON and lcov under `~/wafi-work/reports/coverage/`.
It is not part of the gate: instrumentation slows the code down, and the
tests that bound time (linear-time checks) fail under it. On 2026-12-30 the
workspace was at 86.4% of lines; the measurement found four bugs on the way
(token expiry overflow in OAuth, quadratic event assembly in the LLM stream
reader, a race that gave a new API key's first requests the whole quota,
and API-key-in-query schemes flagged as schema drift). The ranked list of
what is still uncovered and matters is the starting point for new tests.

## 1. Conformance suites

Specifications come with official test suites. They catch what our own
tests don't think of.

### Suites with their own variables

These runners read their data from a variable of their own and skip when it
is unset.

| Suite | Code under test | Variable | Where |
| --- | --- | --- | --- |
| JSON-Schema-Test-Suite, required and optional | JSON Schema validator | `WAFI_TEST_JSON_SCHEMA` | `crates/wafi-common/src/json_schema/mod.rs` |
| Unicode 18 data: IdnaTestV2, NormalizationTest, GraphemeBreakTest | IDNA, NFC, grapheme segmentation | `WAFI_TEST_UCD` | `crates/wafi-common/src/{idna,unicode}.rs`, `crates/wafi-classifier/src/tokenizer/graphemes.rs` |
| PyTorch outputs of the model; Hugging Face tokenizer ids | the classifier and its tokenizer | `WAFI_TEST_GUARD_MODEL` | `crates/wafi-classifier/tests/{reference,tokenizer}.rs` |
| libpcre2 matches and groups, against generated patterns and subjects | the backtracking regex matcher for PCRE-only patterns | `WAFI_PCRE_REF` (built by `scripts/test/testdata/pcre-ref.sh`; `WAFI_PCRE_CASES`, `WAFI_PCRE_SEED` for more) | `crates/wafi-modsec/src/pcre.rs` |
| libfuzzy (ssdeep) digests and scores, against 800 generated inputs | `wafi_common::ssdeep` (the WAF's `@fuzzyHash`) | `WAFI_SSDEEP_REF` (built by `scripts/test/testdata/ssdeep-ref.sh`) | `crates/wafi-common/src/ssdeep.rs` |
| OWASP CRS regression corpus (5,463 judged cases at CRS v4.32.0) | the WAF engine with CRS | none | `scripts/test/crs-conformance.sh` ([crates/wafi-modsec/README.md](../../crates/wafi-modsec/README.md#conformance)) |

### Suites fetched by one script

These are run by `crates/*/tests/ext_*.rs`, which read the data from
`WAFI_TEST_DATA`. `scripts/test/testdata/fetch.sh` downloads each suite at a
pinned version and checks its SHA-256 before extracting it, into
`$WAFI_TEST_DATA` (default `~/wafi-work/testdata`). It is idempotent, so CI
can cache the directory; `fetch.sh <name>...` fetches only the named suites.
By default the suites come from WaFi's mirror of them on Hugging Face (next
section); `fetch.sh --source upstream` fetches them from their origins.

| Suite | Code under test | Runner |
| --- | --- | --- |
| nst/JSONTestSuite | JSON reader | `wafi-core/tests/ext_jsontestsuite.rs` |
| ModSecurity v3.0.19 unit tests, secrules-language-tests | WAF transformations and operators | `wafi-modsec/tests/ext_modsec_unit.rs` |
| ModSecurity v3.0.19 and v3.0.14 regression tests | the WAF engine | `wafi-modsec/tests/ext_modsec_regression.rs` |
| Coraza v3.9.0's engine test profiles (165 profiles, 462 stages), dumped as JSON from the pinned source and checked by the dump's SHA-256 (`fetch.sh coraza`; the mirror holds the dump, only `--source upstream` needs Go to make it); run when `WAFI_TEST_CORAZA` names `$WAFI_TEST_DATA/coraza` | the WAF engine against Coraza's semantics | `wafi-modsec/tests/ext_coraza_engine.rs` |
| libinjection test data | the libinjection port | `wafi-modsec/tests/ext_libinjection.rs` |
| NIST and RFC 1321 vectors | MD5, SHA-1 | `wafi-modsec/tests/ext_digests.rs` |
| tc39/test262 RegExp syntax | ECMA-262 regex checker | `wafi-common/tests/ext_test262_regexp.rs` |
| WPT `toascii.json`, RFC 3492 | IDNA, Punycode | `wafi-common/tests/ext_wpt_idna.rs` |
| WPT base64, percent-encoding, urlencoded parser | codecs | `wafi-common/tests/ext_wpt_codec.rs` |
| yaml/yaml-test-suite | YAML (a subset) | `wafi-common/tests/ext_yaml_test_suite.rs` |
| date and glob cases | HTTP dates, globs | `wafi-common/tests/ext_tools.rs` |
| MaxMind-DB test-data and bad-data | MMDB reader | `wafi-core/tests/ext_maxmind.rs` |
| safetensors header cases | safetensors reader | `wafi-classifier/tests/ext_safetensors.rs` |
| hiredis reply-reader cases, DNS RFC vectors (in the repository; needs `--features test-hooks`) | RESP reply reader, DNS answer reader | `wafi-core/tests/ext_protocols.rs` |
| zstd v1.5.7 golden files, 300 decodecorpus frames | zstd decoder (against libzstd and the originals) | `tools/compare/tests/zstd.rs` |

```bash
scripts/test/testdata/fetch.sh                      # every suite into ~/wafi-work/testdata
WAFI_TEST_DATA=~/wafi-work/testdata cargo test --profile gate -p wafi-modsec --test 'ext_*' -- --nocapture
WAFI_TEST_DATA=~/wafi-work/testdata cargo test --profile gate -p wafi-common --test 'ext_*'
WAFI_TEST_CORAZA=~/wafi-work/testdata/coraza cargo test --profile gate -p wafi-modsec --test ext_coraza_engine -- --nocapture
```

Each runner skips cleanly when its variable is unset, so a plain
`cargo test` is unaffected. The glob, HTTP-date, safetensors and protocol
runners carry their cases in the repository, so they always run. Each
prints its passed, failed and unsupported counts, with reasons.

Where only a subset is supported (YAML, some ModSecurity features), every
case is classed as one of:
- supported and passing;
- supported and failing (a bug);
- unsupported, which must give a clean error rather than wrong data.

### Where the suites come from: the Hugging Face mirror

The suites live in about fifteen places: GitHub repositories, the WHATWG
and Unicode sites, the RFC Editor, NIST, Hugging Face datasets. Two of them
had to be generated on the machine (Coraza's profiles with Go, zstd's frames
with a C compiler). Test machines that boot fresh for every use and CI would
download from all of them, every time a cache is cold. So WaFi mirrors them,
unchanged, in one public Hugging Face dataset,
[huangyingting/wafi-testdata](https://huggingface.co/datasets/huangyingting/wafi-testdata),
the same way the evaluation data lives in `huangyingting/wafi-datasets`.

```mermaid
flowchart LR
  O["origins: GitHub, unicode.org,<br/>rfc-editor.org, NIST, ..."] -->|"fetch.sh --source upstream<br/>(upstream SHA-256 pins)"| M["mirror.sh: stage, archive,<br/>manifest, card"]
  M -->|"hf upload, tag vYYYY.MM.DD"| H["huangyingting/wafi-testdata<br/>(one revision)"]
  H -->|"fetch.sh (default):<br/>curl, SHA-256 per archive or file"| D["$WAFI_TEST_DATA"]
  O -->|"fetch.sh --source upstream"| D
```

- **What it holds.** One directory per suite with exactly what
  `fetch.sh --source upstream` extracts (only the parts the runners read),
  including Coraza's profile dump and zstd's generated frames, so neither Go
  nor a C compiler is needed any more. Each directory also has an
  `UPSTREAM.md` (the repository and commit or the URL, the SHA-256 of the
  download, the licence) and, where the suite as extracted carries no
  licence file, the upstream licence text as `LICENSE`. `archives/` packs
  each extracted suite into one deterministic `.tar.gz` (symbolic links and
  empty directories included, which a Hugging Face repository cannot hold
  as files), and `manifest.json` lists every file's SHA-256 and size.
- **How fetch.sh uses it.** `fetch.sh` pins a commit of the dataset
  (`MIRROR_REV`, tagged `v2026.12.31`) and, for every suite, the SHA-256 of
  its archive (`MIRRORED`). It downloads the archive with plain `curl` from
  the dataset's `resolve` URL, checks the SHA-256 before extracting, and
  stamps the directory with the same pin as an upstream fetch, so the two
  sources are interchangeable. Suites that are single files (WPT, the RFCs,
  the Unicode files, WHATWG's entities, the guard evaluation sets) are
  fetched file by file and checked against the same upstream SHA-256 as
  before. A cold fetch of every suite is about 30 requests and 40 MB. On
  2026-12-31 it took 13 to 30 seconds on a development VM in Azure (against
  70 to 80 seconds from the origins, Go and C builds included), and on
  GitHub's runners the gate's whole dependency step (every suite with a
  cold cache, the reference programs built, the guard model from its cache)
  took 7 to 17 seconds. The guard model is not mirrored: it is fetched
  from its own Hugging Face repository at the revision
  `crates/wafi-llm/src/guard/injection_model.rs` pins, the one the gateway
  itself downloads.
- **Nothing changed.** `scripts/test/testdata/mirror.sh --check` fetches
  every suite from the origins and again from the pinned mirror into two
  empty directories and compares them byte for byte, symbolic links
  included. The revision `v2026.12.31` was checked that way, and against an
  older upstream fetch: 8,772 files and links, no difference.
- **Updating it.** When an upstream pin in `fetch.sh` changes (or a suite is
  added), run `scripts/test/testdata/mirror.sh` (with `hf auth login` done,
  Go and a C compiler installed): it fetches from the origins, stages and
  uploads a new revision, tags it `vYYYY.MM.DD` (or `--tag`), rewrites the
  mirror block of `fetch.sh` (revision and archive SHA-256s) and runs the
  comparison against the new revision. Commit `fetch.sh` with the change.
  `mirror.sh --stage DIR` builds the revision locally without uploading.
- **CI.** The workflows' test-data caches are keyed on the mirror revision
  (`fetch.sh --revision`), so they change only when the revision does.

Only suites whose licence clearly allows redistribution are mirrored: MIT,
BSD, Apache-2.0, the Unicode License v3, CC0 or Creative Commons
Attribution, public-domain works, and documents whose own notice allows
verbatim copies. Anything else is fetched from its origin even in the
default mode:

| Directory | Suite | Licence | Redistribution | Mirrored |
| --- | --- | --- | --- | --- |
| `jsontestsuite` | nst/JSONTestSuite | MIT | allowed, with the notice | yes |
| `modsecurity`, `modsecurity-v3.0.14` | OWASP ModSecurity v3.0.19 and v3.0.14 tests | Apache-2.0 | allowed, with the licence (no NOTICE file upstream) | yes |
| `secrules-language-tests` | OWASP secrules-language-tests | none stated (converted from ModSecurity's Apache-2.0 tests, but the repository has no licence) | unclear | **no**, from GitHub |
| `libinjection` | libinjection v4.0.2 tests and corpora | BSD-3-Clause | allowed, with the notice | yes |
| `test262` | tc39/test262 RegExp tests | BSD-3-Clause (Ecma International) | allowed, with the notice | yes |
| `maxmind-db` | MaxMind DB test databases | Apache-2.0 or MIT | allowed, with the notice | yes |
| `yaml-test-suite` | yaml-test-suite data release 2022-01-17 | MIT (the repository's; the data release ships no licence file, the mirror adds it) | allowed, with the notice | yes |
| `html5lib-tests` | html5lib tokenizer tests | MIT | allowed, with the notice | yes |
| `whatwg` | WHATWG HTML `entities.json` | CC-BY-4.0 | allowed, with attribution | yes |
| `wpt` | web-platform-tests data files | BSD-3-Clause | allowed, with the notice | yes |
| `rfc` | RFC 3492, RFC 1321 | the RFCs' own notices (RFC 3492: may be copied in full; RFC 1321: distribution unlimited) | allowed, verbatim | yes |
| `nist-cavp` | NIST CAVP SHA-1 vectors | public domain (US Government work) | allowed | yes |
| `hiredis` | redis/hiredis `test.c` | BSD-3-Clause | allowed, with the notice | yes |
| `safetensors` | huggingface/safetensors sources | Apache-2.0 | allowed, with the licence | yes |
| `json-schema-test-suite` | JSON-Schema-Test-Suite | MIT | allowed, with the notice | yes |
| `ucd18` | Unicode 18.0.0 test files | Unicode-3.0 (the mirror adds its text) | allowed, with the notice | yes |
| `crs`, `crs-tests` | OWASP CRS v4.32.0 | Apache-2.0 | allowed, with the licence | yes |
| `zstd` | facebook/zstd v1.5.7 golden files and decodecorpus frames | BSD-3-Clause (zstd is BSD-3-Clause or GPL-2.0-only) | allowed, with the notice | yes |
| `coraza` | Coraza v3.9.0 profiles and test data | Apache-2.0 | allowed, with the licence | yes |
| `guard-eval` (opt-in) | deepset (Apache-2.0), rikka-snow (MIT), jackhhao (Apache-2.0), Lakera Gandalf (MIT), PINT example (MIT) | as listed | allowed | yes |
| `guard-eval/xTRam1-safe-guard-prompt-injection` (opt-in) | xTRam1/safe-guard-prompt-injection | none stated | unclear | **no**, from Hugging Face |
| `guard-model` (opt-in) | protectai/deberta-v3-base-prompt-injection-v2 | Apache-2.0 | allowed | **no**, by choice: its own repository at the pinned revision |

Outside `fetch.sh`, `ssdeep-ref.sh` downloads five libfuzzy sources
(GPL-2.0, built for testing only) from GitHub, and `pcre-ref.sh` builds
against the system's libpcre2; neither is mirrored.

### Known bugs and deliberate deviations: the `.known` ratchets

Some runners carry a list of the cases they expect to fail:
`crates/wafi-modsec/tests/data/ext_modsec_regression.known` for the
ModSecurity regression suite, and
`crates/wafi-modsec/tests/data/ext_coraza_engine.known` (per profile) for
Coraza's. Each entry has a reason:
- a reported bug, with its severity;
- or a deliberate deviation, with why.

The run stays green while those cases fail. A new failure fails the run. So
does a listed case that starts passing: the fix is noticed and the entry is
removed. The lists are ratchets: their counts only go down. (Coraza's list
as of 2026-12-31: of 96 failing stages, 94 are deliberate deviations, most
of them a `block` without a `SecDefaultAction`, which WaFi turns into a deny;
two are gaps, tracked in issue #107.)

### Redis tests

The Redis client tests need real servers: one plain, one with a password and
an ACL user, and one over TLS requiring client certificates.
`scripts/test/redis-servers.sh <dir>` starts
such a set. Point the tests at them with:
- `WAFI_TEST_REDIS_URL`
- `WAFI_TEST_REDIS_AUTH_URL`
- `WAFI_TEST_REDIS_ACL_URL`
- `WAFI_TEST_REDIS_TLS_URL`, with `WAFI_TEST_REDIS_CA`,
  `WAFI_TEST_REDIS_CLIENT_CERT` and `WAFI_TEST_REDIS_CLIENT_KEY`
- `WAFI_TEST_REDIS_PASSWORD` (`crates/wafi-gateway/tests/it/shared_state.rs`)

### ACME

WaFi's own ACME client (`crates/wafi-core/src/acme_client.rs`, RFC 8555; it
replaced `instant-acme`) is tested without a network:
- unit tests: ES256 signatures verified with aws-lc, RFC 7638 thumbprints,
  key authorizations, problem documents, `Retry-After`, and stored accounts
  in `instant-acme`'s format (both forms it wrote) loading unchanged;
- `acme::issuance_tests` (`crates/wafi-core/src/acme.rs`): a fake ACME CA in
  the test process. It verifies every request's JWS (the `jwk` of a new
  account, `kid` after, the `url`, one-time nonces), answers one `badNonce`
  (retried), makes the order poll through a `Retry-After`, checks the
  HTTP-01 answer against the key authorization it computes itself, checks
  the `User-Agent` RFC 8555 §6.1 requires, signs the CSR with a test CA and
  serves the chain; the certificate must then serve, and a second instance
  must reuse the stored account. A wrong answer must fail with the CA's
  reasons.

Against a real CA: `scripts/test/acme-pebble-check.sh` (needs docker) runs
Pebble, Let's Encrypt's test CA, with pebble-challtestsrv answering DNS, so
every challenge is really validated: tls-alpn-01, http-01, dns-01 with a
wildcard, on-demand issuance (allow list, ask service, refusal) and the
certificate cache across restarts. All passed with WaFi's own ACME client on
2026-12-28. Its first run found that the client sent no `User-Agent`, which
Pebble enforces.

## 2. Differential tests against the replaced crates

`tools/compare/` is a separate Cargo workspace. It depends on WaFi's crates
by path and on the original crates, pinned at the versions WaFi replaced
(the main workspace's `Cargo.lock` as of 2026-12-25, commit `6c09ae0`), so
the originals never return to the main `Cargo.lock`.

- **Inputs:** each test feeds both implementations random and generated
  input, edited valid input, and edge cases.
- **Agreement:** results and errors must agree, apart from deliberate
  differences. Those are listed with their reasons in each test file's
  module documentation, and are collected in
  [tools/compare/README.md](../../tools/compare/README.md).
- **SIMD levels:** tests of vector code run at every instruction-set level
  the CPU has.

The benchmarks in `tools/compare/benches/` compare speed (§5).

```bash
cd tools/compare && cargo test --release
```

## 3. Fuzzing, limits and hostile input

- **`fuzz/`:** cargo-fuzz targets for every parser and decoder that sees
  untrusted input, plus differential targets against the original crates;
  `crates/wafi-http/fuzz` holds the HTTP/1.1 and HTTP/2 codec and driver
  targets ([fuzz/README.md](../../fuzz/README.md)). Each target checks that
  nothing panics and that limits hold. CI fuzzes both workspaces nightly
  (`.github/workflows/nightly.yml`, corpora kept between nights); long
  campaigns run on a fuzz machine (`scripts/dev/machine run --class fuzz --
  fuzz/run.sh ...`, [fuzz/README.md](../../fuzz/README.md); the first, on
  2026-12-25, ran every target for an hour with 8 processes on a D48s_v5).
- **Private parsers:** the RESP reply reader and the DNS answer parser are
  reached through `redis::read_replies` and `dns::parse_answer`. They are
  public only with the `test-hooks` feature of `wafi-core`, which production
  builds leave off.
- **Limits and security tests** in the crates' `tests/` (all run together by
  `scripts/test/security-audit-tests.sh`, cataloged in
  [security/practices.md](../security/practices.md) §8):
  - every depth, size and count limit;
  - truncated, oversized and deeply nested input;
  - crafted offsets in MMDB and safetensors files;
  - DNS answer validation;
  - regex size limits for schema patterns;
  - a statistical constant-time check of `ct_eq` (dudect, nightly);
  - every SIMD kernel against the portable code.

### Bypasses by re-encoding

Most WAF bypasses come from the WAF and the application reading a request
differently. One relation catches that class without knowing any attack: a
value the WAF refuses in one spelling must be refused in every spelling an
application reads as the same value.

```mermaid
flowchart LR
  V[one value] --> Q[query]
  V --> F[form]
  V --> M[multipart]
  V --> J[JSON]
  V --> X[XML]
  Q & F & M & J & X --> W{the gateway's<br/>default rules}
  W -->|refused in one| A[must be refused in all]
```

- The spellings are in
  `crates/wafi-gateway/tests/it/waf_reencode/carriers.rs`: percent-encoding,
  the parameter's place, media type case and parameters, multipart part
  headers, JSON escapes and content types, XML references, CDATA, comments
  and processing instructions, and file names in multipart uploads.
- The gate's test (`waf_reencode.rs`) runs a fixed set of attack and benign
  values through every spelling, and over HTTP/1.1 (with a length, chunked,
  in split writes), HTTP/2, HTTP/3, gzip and deflate.
- The fuzz target `waf_reencode` checks the relation on generated values:
  among the spellings that become `ARGS` (query, form, multipart, JSON),
  and among the XML ones (`XML:/*`). Rules target the two variables
  differently, so it compares them only in report mode:
  `WAF_REENCODE_REPORT=<dir>` records every distinct difference there
  instead of stopping at the first.
- A body sent under a content type that names another format than its own
  is not compared: only an application that ignores the type reads it as
  the WAF did not.
- A difference that lets an attack through is a vulnerability: report it
  privately (AGENTS.md §3), not in a test or a public issue.

### Ports that refuse, and ports for a child process

A test that needs an address nothing answers on takes
`wafi_http::testing::refusing_addr()`: a socket that stays bound and never
listens. Do not bind port 0, read the address and close the listener: the
port can be given to the next test's server, and "connection refused"
becomes a connection, by chance and more often under nextest.
`reserve_addr()` returns the socket too, to start answering there later.
A port handed to a child process cannot be held this way: pick it, start
the process, and try again with another port if the process exits (as
`failover.rs` does).

### Recursion runs on a 2 MiB stack

tokio's worker threads have 2 MiB stacks, so recursion tests run on a thread
of that size, in release and in debug builds. A parser that recurses without
a bound aborts the whole process there.

A nesting of about 10,000 `(` did exactly that in the ECMA-262 regex checker,
reachable through a JSON Schema `format: regex` on request strings (fixed in
`7fbdb3d`, now limited to 256 levels).

### Time must grow with input, not faster

A function that takes 10× longer for 10× the input is fine. One that takes
100× longer is a denial of service waiting for a long enough input.

The sweep times each function on input of 1 KB, 10 KB and 100 KB, and flags
any whose time grows more than about 15× per 10× of input. It covers the WAF
transformations, multipart, the URL and form decoders, the tokenizer, YAML
and glob. It lives in the crates' tests: `transformations_and_detectors_grow_linearly`
and `bodies_grow_linearly` in `crates/wafi-modsec/tests/it/hostile_bodies.rs`,
`crates/wafi-modsec/tests/it/many_args.rs`, and the limits tests.

Punycode decoding was quadratic: 3 s for a 50 KB label, reachable from a
request body (fixed in `d1df19a`). §6 lists what else the sweep found.

### Work stays linear, however the input is cut

A decoder fed as bytes arrive has a second way to grow too fast: searching or
copying what it already holds with every read, so that a message sent a few
bytes at a time costs far more than the same message sent whole.
`wafi_common::work` measures both. A test binary installs its
`CountingAllocator`, and `assert_linear` feeds a shape of input in one piece
and in small pieces, at one size and at 16 times it, counting the bytes
allocated and the CPU time of the thread (a rescan allocates nothing). It
fails when 16 times the input costs much more than 16 times as much, or when
small pieces cost more than a bounded multiple of one piece.

These tests are `tests/it/work.rs` in wafi-core (the layer-4 inspectors),
wafi-http (WebSocket frames, chunked bodies), wafi-llm (the streamed-completion
processor) and wafi-semantic (the streaming response scanner). A new decoder
of data that arrives in pieces gets a case there. The fuzz targets that
compare split with whole delivery assert the same split cost
(`assert_split_confirmed`): the CPU time of one run under a sanitizer takes in
its pauses, so a run over the allowance is taken again from a fresh state and
fails only if every run is over.

For a table keyed by what clients send (addresses, users, tokens), the shared
flood test is `wafi_common::work::assert_bounded`: ten times the capacity in
keys, never more entries than the capacity.

### Tests on the shared compute pool

The gateway runs CPU work too long for a connection's core (the WAF on a
large or compressed body, a large schema check) on a compute pool
(`crates/wafi-core/src/compute.rs`, built on `wafi_runtime::ComputePool`). `Compute::global`
is one pool per test binary, shared by every test that runs at the same
time. The pool is fair per client key: a key may always hold the key floor
(1 MiB of queued cost); past it, while other keys hold work, it gets only its
share and is refused with `Busy(Throttled)`. So a unit test that offloads a
job over 1 MiB under its own key can fail when other tests' jobs are queued
(seen on 2026-12-29 with the 4 MiB WebSocket message of
`a_long_websocket_message_does_not_hold_up_the_core`). Such a test takes a
pool of its own (`test_offload` in `crates/wafi-core/src/site_proxy/websocket/inspect.rs`).
Jobs under the floor are never throttled, and the gateway's integration
tests all connect from the loopback address, one key, which alone is never
over its share.

### Scratch files

A test's scratch directory or file is a `wafi_common::scratch::Scratch`
(`Scratch::dir`, `Scratch::dir_in`, `Scratch::file`): a fresh name under
the temp directory, removed when the guard drops, so also when the test
panics. Keep the guard alive while anything reads the path (a gateway
started on it, a child process). It is the one helper (`tempfile` is not a
dependency). Checked on 2026-12-29 by running the workspace's tests with
`TMPDIR` set to an empty directory, which was empty again afterwards. The
ModSecurity v3 regression suite's uploads stay under `/tmp` whatever
`TMPDIR` says: its cases match `FILES_TMPNAMES` against `/tmp/`.

## 4. Oracles

Where a reference implementation exists, run it beside ours:

| Ours | Reference |
| --- | --- |
| classifier | PyTorch (`crates/wafi-classifier/scripts/reference.py`) |
| tokenizer | Hugging Face tokenizers |
| libinjection port | the C libinjection built from its pinned release |
| WAF engine behaviour | ModSecurity v3 source, pinned with its tests ([v3-compatibility.md](../../crates/wafi-modsec/docs/v3-compatibility.md)) |
| PCRE-only regex matcher | libpcre2 (`scripts/test/testdata/pcre-ref.sh`) |

A difference from the oracle is a bug in ours, a bug in theirs, or a
deliberate deviation. Each must be decided and written down.

## 5. Performance

The rules (the checklist in [performance/tuning.md](../performance/tuning.md)
and [performance/practices.md](../performance/practices.md)):

- **Two comparisons, reported as separate tables:**
  - **Portable vs portable:** our code with `WAFI_SIMD=portable` (or
    `WAFI_CLASSIFIER_ISA=portable` for the classifier) against the original
    crate's portable path, e.g. `sha1` built with `force-soft`
    (`cargo bench --features soft` in `tools/compare`).
  - **Best vs best:** each side's fastest path on the CPU.
- **Alternate A and B within each round** and report medians.
- **Use load-independent measures on a shared machine:**
  - instruction counts from `valgrind --tool=callgrind`
    (`scripts/perf/micro/callgrind-check.sh` checks key benchmarks against
    `tools/compare/benches/callgrind-baseline.tsv`; `--update` rewrites it;
    `scripts/perf/micro/request-callgrind.py` counts the gateway's
    instructions per request, comparing two builds, or one build with
    `--check scripts/perf/micro/request-baseline.tsv`, where a request more
    than 3% over its baseline fails the nightly; record a new baseline with
    `--update` from a `gate` build, with the reason in the commit);
  - CPU time per operation.

  Run a null A/B (the same code on both sides) first, to see the noise.
- **Confirm on a quiet machine.** Timings on the shared development machine
  are noise; results count once they are rechecked on a quiet Azure Spot VM,
  multi-threaded results in particular. A rig's proxy VM is the quiet
  machine for its CPU; for another CPU family, a `quiet` machine
  ([machines.md](machines.md)):

  ```bash
  scripts/dev/machine run --class quiet --cpu zen4 --results <dir> -- <command>   # icelake, zen4 or cobalt
  ```

  The job runs the worktree as it is on a machine of its own; `--results`
  keeps what the command wrote, and `scripts/dev/machine fetch <job id>`
  downloads it ([machines.md](machines.md)).

  Twice a result flipped on the quiet VM:
  - an LRU workload that had won on the busy machine lost (0.89×);
  - Redis `HSET` at 256 tasks did the same (0.93–0.96×).
- **Benchmarks of our own code** live in the repository, such as
  `crates/wafi-modsec/benches/`, with the harness in `benches/harness/`.
  Comparisons against the original crates live in `tools/compare/`.

## 6. What the tests found (2026-12-25 to 28)

Bugs, by the method that found them. Every one has a regression test and a
fix unless marked; security write-ups are in the commit messages (the Fix
column names the commit).

| Found by | Bug | Severity | Fix |
| --- | --- | --- | --- |
| recursion on a 2 MiB stack | `ecma_regex` checker: `(`×10,000 overflowed the stack and aborted the process (JSON Schema `format: regex` on request strings) | high | `7fbdb3d`, 256 levels |
| super-linear sweep | IDNA: quadratic Punycode decoding before any length check (50 KB label 3.1 s) | medium | `d1df19a` |
| super-linear sweep | `uniqueItems` quadratic: 100k strings 58.6 s against jsonschema's 30 ms | high | `0731f65` |
| super-linear sweep | cyclic `$ref`s looped forever or overflowed the stack | medium | `dcc3b9d` |
| differential (unicode) | Punycode accepted a leading delimiter: two names normalised to one | low–medium | fixed with the Punycode fix, `d1df19a` |
| crafted files | MaxMind: an offset underflow (panic), and `networks()` enumerating every path of a tree with shared children (out of memory) | low (operator files) | `1a9de9f`, `b509e5f` |
| yaml-test-suite, fuzzing | YAML: ten conformance points (tabs after indentation broke OpenAPI files with tab-indented code), then four more from the VM fuzz campaign | low | `2538ee9`, `da59070`, `5a4f186` |
| VM fuzz campaign | `time`/`date-time` formats panicked on a non-ASCII value (a panic per request) | medium | `34b53b2` |
| VM fuzz campaign | httpdate trimmed Unicode white space (HTTP's optional white space is SP and HTAB) | low | `46e00ef` |
| libinjection differential (253,872 verdicts against C 4.0.2) | `@detectSQLi`/`@detectXSS` read the engine's stand-in characters for non-UTF-8 bytes: `?q=1%a0OR%a01%3d1` passed CRS at paranoia level 1 | high | `f347b7d` |
| ModSecurity v3.0.19 suites | JSON (and XML) argument names repeating a long parent key, with no byte budget: a 54 KB body cost 9 s of CPU | medium-high | v3.0.19's argument budget ([waf/request-bodies.md](../waf/request-bodies.md)) |
| upstream advisory GHSA-r97g-xfh2-h3jj | libinjection 4.0.2: TAB/CR/LF in URL schemes (`ja&Tab;vascript:`) | medium | `f347b7d`, libinjection 4.0.3 |
| ModSecurity v3.0.19 suites | `t:utf8toUnicode` leaked stand-ins (`\xc0\xbc` → `%uf7c0%uf7bc`, not `%u003c`); `t:base64Decode` too strict; `t:htmlEntityDecode` without `;`; `t:normalisePath` cases v3.0.19 fixed | medium–low | `4b72d51` and earlier |
| ModSecurity v3.0.19 suites | multipart: `filename*` hid `filename`, repeated Content-Disposition, nested multipart; XML DTD internal subsets and non-1.0 versions | high–medium | `5fbb631` and the v3.0.19 port ([waf/request-bodies.md](../waf/request-bodies.md)) |

What the external suites cover (pinned in `scripts/test/testdata/fetch.sh`),
measured on 2026-12-25 unless dated otherwise:

| Suite | Cases | Result |
| --- | ---: | --- |
| JSONTestSuite | 318 + nesting | all `y_` and `n_` cases; `i_` cases do not panic |
| ModSecurity unit (secrules-language-tests + v3.0.19) | 4,565 | 4,418 passed on 2026-12-25, 4,527 later; the rest refused at load or unsupported, ratcheted |
| ModSecurity regression v3.0.19 / v3.0.14 | 1,736 / 641 | ratcheted (`*.known`), failure counts only go down |
| libinjection tests and corpora (v4.0.2) | 85,802 SQLi, 81,420 XSS, 423 false-positive lines | within upstream thresholds, equal to C |
| test262 RegExp syntax (u flag) | 3,952 patterns | all |
| WPT toascii, urltestdata hosts, forgiving-base64, urlencoded-parser | 87 / 313 / 80 / 35 | all but documented deviations |
| RFC 3492, RFC 1321, NIST CAVP SHA-1 | 38 / 7 / 129 + Monte Carlo | all |
| MaxMind-DB test and bad data | 10,974 + 102 hostile files | no panic, no hang |
| yaml-test-suite | 402 | 253 passed + 43 correctly refused; YAML 1.2 differences documented |
| CPython fnmatch, Go `net/http` dates, safetensors, hiredis reader, DNS RFCs | 647 / 18 / 31 / 32 / 15 | all but documented deviations |
| zstd golden files and decodecorpus frames (2026-12-28) | 7 + 300 | all agree with libzstd 1.5.7; the 300 decode to their originals |

Deliberate differences from the replaced crates and the suites, each with
its reason: [tools/compare/README.md](../../tools/compare/README.md) and the
`.known` files. Not covered yet: libinjection's tokenizer cases (the port
exposes no tokenizer API), test262 v-flag and non-u patterns, fuzz coverage
measurement (`cargo fuzz coverage`).
