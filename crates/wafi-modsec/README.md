# wafi-modsec

The WAF engine of WaFi: it loads rules written in SecLang, ModSecurity's
rule language, and runs them against each request and response with
ModSecurity v3's semantics. The gateway runs the OWASP Core Rule Set (CRS,
the standard open-source WAF rule set) on it, through
`crates/wafi-core/src/waf.rs`.

It started as WaFi's own copy of the
[zentinel-modsec](https://github.com/zentinelproxy/zentinel-modsec) engine
(0.20.0, Apache-2.0), taken so it could be fixed and extended in step with
new CRS releases; it has since diverged far from upstream (below).

| To ... | Read |
| --- | --- |
| see how a rule file becomes a decision | [docs/architecture.md](docs/architecture.md) |
| check where it differs from ModSecurity v3, and why | [docs/v3-compatibility.md](docs/v3-compatibility.md) |
| see what it supports against ModSecurity v3 and Coraza | [waf/feature-parity.md](../../docs/waf/feature-parity.md) |
| see its speed against libmodsecurity and Coraza | [benchmarks/waf-engine.md](../../docs/benchmarks/waf-engine.md), [component-results.md](../../docs/performance/component-results.md) |

## Working on it

```bash
cargo test --profile gate -p wafi-modsec                  # unit and engine tests (about 1,200)
scripts/test/crs-conformance.sh                            # CRS regression corpus, pinned release
scripts/test/crs-conformance.sh v4.33.0                    # the corpus of another CRS release (report only)
```

The ModSecurity v3 and Coraza suites run with fetched data
([testing.md](../../docs/development/testing.md#suites-fetched-by-one-script)):

```bash
scripts/test/testdata/fetch.sh
WAFI_TEST_DATA=~/wafi-work/testdata cargo test --profile gate -p wafi-modsec --test 'ext_*'
```

The conformance suite runs every case of the CRS regression corpus (the
CRS checkout's `tests/regression`, kept in `test-rules/crs` here) through
the engine. Against the pinned release it must pass an exact count
(`MIN_PASSING` in `tests/crs_conformance.rs`): raise it with the fix that
earns it, never lower it without naming the rules that regressed. Against
other releases the script reports the count and the failing cases, which is
where to start when a new CRS release needs engine work; then check the
release in the gateway with `wafi-gateway waf update-crs --file ...` or the
smoke test in `crates/wafi-gateway/tests/it/crs_update.rs`.

The libinjection port (`@detectSQLi`, `@detectXSS`) follows libinjection
4.0.3. Upstream's README, changelog and guides were removed on 2026-12-28
(they described 0.20.0); they are in the git history and at the upstream
repository.

## Changes from upstream 0.20.0

The main ones (the full list is the git history):

| Change | Why |
| --- | --- |
| Renamed to wafi-modsec / wafi_modsec | Distinguish it from the upstream crate |
| rustfmt with the workspace toolchain | CI formatting check |
| Corpus tests skip when neither `CRS_DIR` nor a local checkout exists; mandatory when `CRS_DIR` is set | `cargo test --workspace` works without the corpus; CI sets `CRS_DIR` |
| `CRS_CONFORMANCE_REPORT=1` makes the corpus test report without asserting the pinned count; `CRS_CONFORMANCE_LIST=1` lists every failing case | Measure other CRS releases (`scripts/test/crs-conformance.sh <ref>`) |
| `REQBODY_PROCESSOR` is set from Content-Type (MULTIPART, URLENCODED) when request headers are processed, and by `ctl:requestBodyProcessor` as soon as the action runs | As libmodsecurity v3; CRS 920400 tests it in phase 1 |
| `SecRequestBodyVariable Always\|Processor` (default `Always`); `ctl:forceRequestBodyVariable` honoured | `Processor` is ModSecurity v2's `REQUEST_BODY` (form bodies, or forced for unknown types), which CRS assumes; `REQBODY_PROCESSOR` is then empty rather than absent without a processor, so CRS 901340 can force it |
| `SecRequestBodyUnknownArgs On\|Off` (default `On`) | `On` parses a body no processor takes (`text/plain`, no Content-Type) into `ARGS`, fail-closed: one JSON document as JSON (with no media type, also its strings' form arguments), anything else as a form; `Off` leaves `ARGS` empty, as v3 |
| `SecJsonArgNames V3\|V2` (default `V3`) | `V2` names JSON arguments as ModSecurity v2 (`a.b`, `list.list`), which CRS assumes |
| The request model and body parsers (`model/`, `bytes.rs`, `xml.rs`) moved to `crates/wafi-inspect` (2026-12-28), re-exported at their old paths | One parse shared by the WAF and the gateway's other checks ([performance/architecture.md](../../docs/performance/architecture.md) §9) |
| libinjection 4.0.3, operators v3 has and upstream lacked (`@rbl`, `@geoLookup`, `@inspectFile`, `@fuzzyHash`, `@validateDTD`), persistent collections, XPath for `XML:` targets, PCRE-only patterns, the audit log, ModSecurity v3.0.19 body-parser semantics | [waf/feature-parity.md](../../docs/waf/feature-parity.md) |
| WaFi's semantic detectors as operators (`@detectSQLi2` … `@detectSemantic`, from `wafi-semantic`) | [waf/semantic-engine.md](../../docs/waf/semantic-engine.md) |

## Conformance

`scripts/test/crs-conformance.sh` pins CRS **v4.32.0**: all 5463 corpus stages the
engine can be judged on pass, none are skipped, and 21 stages that only check
an HTTP status set by the web server (Apache's 400 for a malformed request)
are counted separately. The harness reproduces the reference setup: go-ftw's
request building, Apache's framing and header merging, the albedo backend for
response rules, the regression plugins, the logging phase, v2 body semantics
and v2-format log lines for `match_regex`. The gateway runs the engine with
the same body semantics (`crates/wafi-core/waf/engine.conf`).

Vocabulary: a **stage** is one request of a corpus test and its expected
result (rules that must or must not fire, or a status); go-ftw is the CRS
project's test runner, and albedo its test backend.

### Reading a count change

1. The count means something only against the pinned release, on a tree
   rebased on the current shared branch.
2. The run lists "rules that should have fired" and "rules that fired but
   must not"; compare them with the same run on the shared branch to see
   which stages moved.
3. A gain: set `MIN_PASSING` to the new count in the same commit and name
   the rules that gained.
4. A loss: find the regressed rules first. Lower `MIN_PASSING` only for a
   deliberate trade, naming the rules and why; never to make a gate pass.
5. Two changes that both move the count conflict even when git merges them
   cleanly: the second rebases, re-runs the corpus and sets the measured
   number.
6. A change that should not affect matching but moves the count is a bug
   until shown otherwise.

To move to a new CRS release, change `PINNED` in `scripts/test/crs-conformance.sh`
and `MIN_PASSING` in `tests/crs_conformance.rs` together, in a change of its
own; read new failures as new upstream tests first, engine regressions
second.
