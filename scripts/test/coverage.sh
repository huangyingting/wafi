#!/usr/bin/env bash
# Line and region coverage of the workspace's tests (cargo-llvm-cov), with
# the external test data, the OWASP CRS corpus and Redis, so the tests that
# skip without them run too.
#
#   scripts/test/coverage.sh [--vm] [<cargo llvm-cov test args>...]
#
# Without --vm it runs in this tree on this machine: needs rustup's
# llvm-tools (installed if missing), cargo-llvm-cov (installed with
# `cargo install` if missing), redis-server and openssl
# (scripts/test/redis-servers.sh), git (the CRS checkout), and the test
# data in WAFI_TEST_DATA (scripts/test/testdata/fetch.sh).
# With --vm it copies the tree to the build VM (as scripts/dev/vm-cargo.sh
# does: /mnt/build/src-<name>), runs itself there and copies the report back.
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
# model's tests run only with WAFI_TEST_GUARD_MODEL (not part of the test
# data). scripts/test/coverage-gaps.py ranks the report's files by risk.
#
# The report goes to $COVERAGE_OUT (default
# ~/wafi-work/reports/coverage/<date>/, outside the repository):
#   summary.txt    per-file lines/regions/functions table (llvm-cov report)
#   coverage.json  the same as JSON (cargo llvm-cov report --json --summary-only)
#   lcov.info      per-line hit counts, for tools and editors
#   crates.txt     lines % per crate, summed from coverage.json
#   gaps.txt       files ranked by risk (scripts/test/coverage-gaps.py)
#   test.log       the test run's output
# Environment: WAFI_TEST_DATA (default /mnt/build/testdata, then
# ~/wafi-work/testdata), REDIS_BASE_PORT (default 16379: four servers
# from there, away from a Redis of another user on 6379),
# COVERAGE_TARGET (target directory, default target/; the build goes to
# its llvm-cov-target/).
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DATE=$(date +%Y-%m-%d)
OUT=${COVERAGE_OUT:-$HOME/wafi-work/reports/coverage/$DATE}

if [ "${1:-}" = --vm ]; then
  shift
  VM=${BUILD_VM:-azureuser@10.0.0.5}
  NAME=$(basename "$ROOT"); NAME=${NAME#wt-}; [ "$ROOT" = "$HOME/Fleet" ] && NAME=main
  STATE=${WAFI_CI_STATE:-$HOME/wafi-work/ci}
  mkdir -p "$STATE/active"; touch "$STATE/active/coverage-$NAME.$$"
  trap 'rm -f "$STATE/active/coverage-$NAME.$$"; date +%s > "$STATE/last-active"' EXIT
  # A gate slot and the tree's lock, as scripts/dev/vm.sh takes them.
  while :; do
    for i in $(seq 1 "${VM_SLOTS:-2}"); do
      exec {slot}>"$STATE/vm-slot.$i"; flock -n "$slot" && break 2; exec {slot}>&-
    done
    sleep 20
  done
  exec {tree_lock}>"$STATE/vm-tree-$NAME.lock"; flock "$tree_lock"
  "$ROOT/scripts/dev/vm-ensure.sh" || exit 1
  rsync -a --delete --exclude /target --exclude /tools/compare/target --exclude /fuzz/target \
    "$ROOT"/ "$VM:/mnt/build/src-$NAME/"
  args=$(printf '%q ' "$@")
  remote=/mnt/build/coverage-$NAME
  ssh "$VM" "source ~/.cargo/env; ulimit -n 1048576 2>/dev/null; cd /mnt/build/src-$NAME && \
    COVERAGE_OUT=$remote COVERAGE_TARGET=/mnt/build/target-$NAME-cov WAFI_TEST_DATA=/mnt/build/testdata \
    scripts/test/coverage.sh $args"
  status=$?
  mkdir -p "$OUT"
  rsync -a "$VM:$remote/" "$OUT/"
  echo "report: $OUT"
  exit $status
fi

cd "$ROOT" || exit 1
mkdir -p "$OUT"
export CARGO_TARGET_DIR=${COVERAGE_TARGET:-$ROOT/target} # cargo-llvm-cov builds in llvm-cov-target/ there
export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_STRIP=false
export CARGO_TERM_COLOR=never

rustup component list --installed 2>/dev/null | grep -q '^llvm-tools' || rustup component add llvm-tools
command -v cargo-llvm-cov >/dev/null || cargo install --locked cargo-llvm-cov

# Test data: the ext_* runners (WAFI_TEST_DATA) and the in-crate
# conformance tests that take their own directories.
if [ -z "${WAFI_TEST_DATA:-}" ]; then
  for d in /mnt/build/testdata "$HOME/wafi-work/testdata"; do
    [ -d "$d" ] && { WAFI_TEST_DATA=$d; break; }
  done
fi
if [ -n "${WAFI_TEST_DATA:-}" ]; then
  export WAFI_TEST_DATA
  [ -d "$WAFI_TEST_DATA/ucd18" ] && export WAFI_TEST_UCD=$WAFI_TEST_DATA/ucd18
  [ -d "$WAFI_TEST_DATA/json-schema-test-suite/validation" ] && export WAFI_TEST_JSON_SCHEMA=$WAFI_TEST_DATA/json-schema-test-suite/validation
  [ -f "$WAFI_TEST_DATA/coraza/profiles.json" ] && export WAFI_TEST_CORAZA=$WAFI_TEST_DATA/coraza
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

# The Proxy-Wasm test plugin, where crates/wafi-wasm/tests/plugins.rs
# reads it: its own build there follows CARGO_TARGET_DIR (set above) and
# would put it elsewhere.
(unset CARGO_TARGET_DIR; cargo build --quiet --release --target wasm32-wasip1 \
  --manifest-path crates/wafi-wasm/tests/plugin/Cargo.toml) ||
  echo "coverage.sh: the Wasm test plugin did not build (rustup target add wasm32-wasip1)" >&2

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
