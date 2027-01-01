#!/usr/bin/env bash
# Line and region coverage of the workspace's tests (cargo-llvm-cov), with
# the external test data, the OWASP CRS corpus and Redis, so the tests that
# skip without them run too.
#
#   scripts/test/coverage.sh [<cargo llvm-cov test args>...]
#   scripts/dev/machine run --class build --env COVERAGE_OUT=coverage --results coverage \
#     -- bash -c 'scripts/test/testdata/fetch.sh && scripts/test/testdata/fetch.sh guard_model && scripts/test/coverage.sh'
#                    # on a build machine, with all the test data; the report in its results
#
# It runs in this tree on this machine: needs rustup's
# llvm-tools (installed if missing), cargo-llvm-cov (installed with
# `cargo install` if missing), redis-server and openssl
# (scripts/test/redis-servers.sh), git (the CRS checkout), and the test
# data in WAFI_TEST_DATA (scripts/test/testdata/fetch.sh).
#
# Extra arguments go to `cargo llvm-cov test`, e.g. `-p wafi-auth -p wafi-llm`
# for a few crates (the default is --workspace).
#
# Settings: release (opt-level 3, no debug assertions, as the gate runs the
# tests) but without LTO and symbol stripping, which coverage
# instrumentation does not survive. Lines of `#[cfg(test)]` modules inside
# src/ files count as covered production lines; files under tests/,
# benches/ and examples/ are left out of the report.
#
# Expect: tests that bound time fail under instrumentation, which makes
# code several times slower (on 2026-12-30: wafi-semantic's
# batch_7a_engine_and_spec_security_regressions, 256 KiB XPath in 487 ms;
# wafi-llm's pass38_sub_timeout_own_backlog_and_depth_inflation_never_fail_open);
# their lines still count. "N functions have mismatched data": generic and
# inlined functions instantiated differently in different test binaries
# (a crate built for its own tests and as a dependency); llvm-cov keeps
# one instance's counts, so those lines may read as uncovered. The guard
# model's tests run when WAFI_TEST_DATA holds it (fetch.sh guard_model,
# about 740 MB). The libpcre2 and libfuzzy reference programs are built as
# the gate builds them (a C compiler, libpcre2-dev), so their differential
# tests run too. scripts/test/coverage-gaps.py ranks the report's files by
# risk.
#
# The report goes to $COVERAGE_OUT (default
# ~/wafi-work/reports/coverage/<date>/, outside the repository; a relative
# path is the tree's):
#   summary.txt    per-file lines/regions/functions table (llvm-cov report)
#   coverage.json  the same as JSON (cargo llvm-cov report --json --summary-only)
#   lcov.info      per-line hit counts, for tools and editors
#   crates.txt     lines % per crate, summed from coverage.json
#   gaps.txt       files ranked by risk (scripts/test/coverage-gaps.py)
#   test.log       the test run's output
# Environment: WAFI_TEST_DATA (default ~/wafi-work/testdata),
# REDIS_BASE_PORT (default 16379: four servers from there, away from a
# Redis of another user on 6379), COVERAGE_TARGET (target directory,
# default CARGO_TARGET_DIR, else target/; the build goes to its
# llvm-cov-target/).
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DATE=$(date +%Y-%m-%d)
OUT=${COVERAGE_OUT:-$HOME/wafi-work/reports/coverage/$DATE}

cd "$ROOT" || exit 1
mkdir -p "$OUT"
export CARGO_TARGET_DIR=${COVERAGE_TARGET:-${CARGO_TARGET_DIR:-$ROOT/target}} # cargo-llvm-cov builds in llvm-cov-target/ there
export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_STRIP=false
export CARGO_TERM_COLOR=never

rustup component list --installed 2>/dev/null | grep -q '^llvm-tools' || rustup component add llvm-tools
command -v cargo-llvm-cov >/dev/null || cargo install --locked cargo-llvm-cov

# Test data: the ext_* runners (WAFI_TEST_DATA) and the in-crate
# conformance tests that take their own directories.
if [ -z "${WAFI_TEST_DATA:-}" ]; then
  [ -d "$HOME/wafi-work/testdata" ] && WAFI_TEST_DATA=$HOME/wafi-work/testdata
fi
if [ -n "${WAFI_TEST_DATA:-}" ]; then
  export WAFI_TEST_DATA
  [ -d "$WAFI_TEST_DATA/ucd18" ] && export WAFI_TEST_UCD=$WAFI_TEST_DATA/ucd18
  [ -d "$WAFI_TEST_DATA/json-schema-test-suite/validation" ] && export WAFI_TEST_JSON_SCHEMA=$WAFI_TEST_DATA/json-schema-test-suite/validation
  [ -f "$WAFI_TEST_DATA/coraza/profiles.json" ] && export WAFI_TEST_CORAZA=$WAFI_TEST_DATA/coraza
  [ -d "$WAFI_TEST_DATA/guard-model" ] && export WAFI_TEST_GUARD_MODEL=$WAFI_TEST_DATA/guard-model
  if scripts/test/testdata/pcre-ref.sh >/dev/null; then
    export WAFI_PCRE_REF=$WAFI_TEST_DATA/pcre-ref/pcre-ref
  fi
  if scripts/test/testdata/ssdeep-ref.sh >/dev/null; then
    export WAFI_SSDEEP_REF=$WAFI_TEST_DATA/ssdeep-ref/ssdeep-ref
  fi
else
  echo "coverage.sh: no test data (WAFI_TEST_DATA); the ext_* suites will skip" >&2
fi

# The CRS corpus at the commit the conformance gate pins, kept next to the
# report's target directory (not in the tree: --vm's rsync would delete it).
PINNED=$(sed -n 's/^PINNED=\([0-9a-f]*\).*/\1/p' scripts/test/crs-conformance.sh)
CRS=$CARGO_TARGET_DIR/crs
if [ ! -d "$CRS/.git" ]; then
  git clone --quiet https://github.com/coreruleset/coreruleset.git "$CRS"
fi
if git -C "$CRS" -c advice.detachedHead=false checkout --quiet "$PINNED" 2>/dev/null ||
  { git -C "$CRS" fetch --quiet --tags origin && git -C "$CRS" -c advice.detachedHead=false checkout --quiet "$PINNED"; }; then
  cp "$CRS/crs-setup.conf.example" "$CRS/crs-setup.conf"
  export CRS_DIR=$CRS
else
  echo "coverage.sh: no CRS checkout; the CRS corpus tests will skip" >&2
fi

# Redis: plain, AUTH, ACL and TLS servers; stopped on exit.
REDIS=$(mktemp -d /tmp/wafi-cov-redis.XXXXXX)
stop_redis() {
  for p in "$REDIS"/*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
  rm -rf "$REDIS"
}
trap stop_redis EXIT
if REDIS_BASE_PORT=${REDIS_BASE_PORT:-16379} scripts/test/redis-servers.sh "$REDIS" >/dev/null; then
  # shellcheck disable=SC1091
  source "$REDIS/env.sh"
else
  echo "coverage.sh: Redis did not start; the Redis tests will skip" >&2
fi

ARGS=("$@"); [ ${#ARGS[@]} = 0 ] && ARGS=(--workspace)
IGNORE='(/tests/|/benches/|/examples/)'
start=$SECONDS
cargo llvm-cov test --release --no-report --no-fail-fast "${ARGS[@]}" >"$OUT/test.log" 2>&1
status=$?
echo "tests: exit $status ($((SECONDS - start))s), $(grep -c '^test result:' "$OUT/test.log") test binaries, $(grep -c 'test result: FAILED' "$OUT/test.log") failed"
cargo llvm-cov report --release --ignore-filename-regex "$IGNORE" >"$OUT/summary.txt"
cargo llvm-cov report --release --ignore-filename-regex "$IGNORE" --json --summary-only --output-path "$OUT/coverage.json"
cargo llvm-cov report --release --ignore-filename-regex "$IGNORE" --lcov --output-path "$OUT/lcov.info"

# Lines % per crate, from the per-file summary.
python3 - "$OUT/coverage.json" "$ROOT" >"$OUT/crates.txt" <<'PY'
import json, sys, collections
data, root = json.load(open(sys.argv[1])), sys.argv[2].rstrip("/") + "/"
crates = collections.defaultdict(lambda: [0, 0])
for f in data["data"][0]["files"]:
    name = f["filename"].removeprefix(root)
    if not name.startswith("crates/"):
        continue
    lines = f["summary"]["lines"]
    crate = crates[name.split("/")[1]]
    crate[0] += lines["covered"]; crate[1] += lines["count"]
print(f"{'crate':<20} {'lines':>8} {'covered':>8} {'%':>6}")
for name, (cov, count) in sorted(crates.items()):
    print(f"{name:<20} {count:>8} {cov:>8} {100 * cov / max(count, 1):>6.1f}")
total = data["data"][0]["totals"]["lines"]
print(f"{'TOTAL':<20} {total['count']:>8} {total['covered']:>8} {total['percent']:>6.1f}")
PY
cat "$OUT/crates.txt"
python3 scripts/test/coverage-gaps.py "$OUT" "$ROOT" >"$OUT/gaps.txt"
echo "report: $OUT"
exit $status
