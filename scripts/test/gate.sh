#!/usr/bin/env bash
# The gate (layer 1, docs/development/testing.md): every step a change must
# pass before it is pushed, the same on any machine. GitHub Actions
# (.github/workflows/ci.yml) runs it, and a build machine by hand:
#   scripts/dev/machine run --class build --priority gate -- scripts/test/gate.sh [step]...
#
#   scripts/test/gate.sh [step]...   (in order; no step: test suites crs e2e clippy fmt)
#
#   test        cargo nextest run --workspace (every test in a process of its
#               own, .config/nextest.toml) and the doctests, strict
#               (WAFI_TEST_STRICT=1: a missing dependency fails the test)
#               with every dependency:
#               the test data, the guard model, the regex and ssdeep reference
#               programs, the CRS corpus, Redis (plain, AUTH, ACL, TLS) and
#               wafi-core's test-hooks; then shared_state with a password, the
#               codecs at the portable SIMD level and the classifier at every
#               instruction-set level
#   test:<group>  the same for a group of crates (CI runs them side by side):
#               base, waf, core, or rest (every crate in none of the others)
#   suites      every crate's ext_* conformance runner, strict, with counts
#   crs         scripts/test/crs-conformance.sh (exact pass count)
#   e2e         the gateway end to end: proxy-e2e.py,
#               console-smoke.sh, csp-smoke.sh, systemd-units.sh (skipped where
#               there is no systemd), acme-pebble-check.sh, xdp.sh (one e2e at
#               a time on the machine: they use fixed ports)
#   clippy      cargo clippy --workspace --all-targets -D warnings, and every
#               unsafe block with its SAFETY comment
#   fmt         cargo fmt --all --check, and scripts/test/check-ids.sh (no
#               Azure account ids in the public repository)
#
# Every step builds with Cargo.toml's [profile.gate]: the release profile's
# optimisation level without LTO, built several times faster.
#
# Each step prints its start, then every test binary it runs and its
# result as they happen (so a long step shows progress, on a terminal and
# in a machine job's log); its whole output is in logs/<step>.log.
#
# Environment:
#   OUT          report.txt and logs/ go here (default target/gate-report)
#   TESTDATA     the test data, fetched there (default $WAFI_TEST_DATA or
#                ~/wafi-work/testdata)
# The tools are the machine's: cargo, cargo-nextest, a C compiler, libpcre2-dev, Go (the
# Coraza profiles), redis-server, openssl, curl, python3, and for e2e
# Chrome, Docker, clang and sudo (scripts/dev/install-tools.sh installs
# them; the machines' job image has them). Exits 0 when every step passed.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT" || exit 1
OUT=${OUT:-$ROOT/target/gate-report}
TESTDATA=${TESTDATA:-${WAFI_TEST_DATA:-$HOME/wafi-work/testdata}}
mkdir -p "$OUT/logs" "$TESTDATA"
: > "$OUT/report.txt"
[ $# -gt 0 ] || set -- test suites crs e2e clippy fmt
export CARGO_TERM_COLOR=never NEXTEST_HIDE_PROGRESS_BAR=1
PROFILE=gate

say() { echo "$*" | tee -a "$OUT/report.txt"; }
# Totals of a log: cargo nextest's summary line, or cargo test's
# "test result:" lines.
counts() {
  awk '/^ *Summary \[/ { sub(/.*\] */, ""); print "  " $0; next }
    /^test result:/ { for (i = 1; i <= NF; i++) { if ($i ~ /^passed|^failed|^ignored/) t[$i] += $(i-1) } n++ }
    END { if (n) printf "  %d passed, %d failed, %d ignored (%d test binaries)\n", t["passed;"], t["failed;"], t["ignored;"], n }' "$1"
}
# A step's whole output goes to its log; its start, the end of its build,
# nextest's start and summary (or each cargo test binary and its result),
# and every failure show on the terminal (and in a machine job's log) as
# they happen, so a long step shows progress.
run() { # name, command...
  local name=$1; shift
  local start=$SECONDS
  echo "== $name: started $(date -u +%T)"
  "$@" 2>&1 | tee "$OUT/logs/$name.log" |
    grep --line-buffered -E '^(test result:|     Running |error(\[|:)| *(Finished|Starting|Summary|FAIL|TIMEOUT) )' |
    sed -u "s/^ */   $name: /"
  local code=${PIPESTATUS[0]}
  say "== $name: exit $code ($((SECONDS - start))s)"
  {
    # How long cargo took to build (the rest of the step ran the tests).
    grep -E "^ *Finished " "$OUT/logs/$name.log" | sed 's/^ */  /'
    counts "$OUT/logs/$name.log"
    grep -E "test result: FAILED|panicked at|^error|FAILED|FAIL|FEWER|passed.*failed|^warning: unused|: skipping$|FLAKY|TRY [0-9]|TIMEOUT" "$OUT/logs/$name.log" \
      | grep -v " 0 failed" | head -40
  } >> "$OUT/report.txt"
  return $code
}

# The crates of a test group (-p arguments); "rest" is every workspace
# crate in no other group, so a new crate is never left out.
declare -A TEST_GROUPS=(
  [base]="wafi-common wafi-http-types wafi-http wafi-mem wafi-classifier"
  [waf]="wafi-modsec wafi-semantic wafi-inspect wafi-grammar wafi-runtime"
  [core]="wafi-core wafi-auth wafi-llm wafi-wasm"
)
group() {
  local name=$1 crates=() all named
  if [ "$name" = rest ]; then
    named=" ${TEST_GROUPS[*]} "
    all=$(cargo metadata --no-deps --format-version 1 | python3 -c \
      'import json, sys; print(" ".join(p["name"] for p in json.load(sys.stdin)["packages"]))')
    for c in $all; do [[ $named == *" $c "* ]] || crates+=("$c"); done
  else
    [ -n "${TEST_GROUPS[$name]:-}" ] || { echo "no test group $name" >&2; return 1; }
    read -ra crates <<<"${TEST_GROUPS[$name]}"
  fi
  printf -- '-p\n%s\n' "${crates[@]}"
}

# Everything the tests read, once per run: the suites, the guard model, the
# reference programs; then the variables naming them.
deps_ready=
deps() {
  [ -n "$deps_ready" ] && return; deps_ready=1
  local start=$SECONDS log=$OUT/logs/deps.log
  echo "== deps: started $(date -u +%T)"
  {
    WAFI_TEST_DATA=$TESTDATA scripts/test/testdata/fetch.sh || echo "FAIL: fetch.sh"
    WAFI_TEST_DATA=$TESTDATA scripts/test/testdata/fetch.sh guard_model || echo "FAIL: fetch.sh guard_model"
    WAFI_TEST_DATA=$TESTDATA scripts/test/testdata/pcre-ref.sh || echo "FAIL: pcre-ref.sh"
    WAFI_TEST_DATA=$TESTDATA scripts/test/testdata/ssdeep-ref.sh || echo "FAIL: ssdeep-ref.sh"
  } > "$log" 2>&1
  say "== deps ($((SECONDS - start))s)"; grep -E "^FAIL|^fetch.sh:" "$log" >> "$OUT/report.txt"
  export WAFI_TEST_STRICT=1 WAFI_TEST_DATA=$TESTDATA WAFI_TEST_UCD=$TESTDATA/ucd18 \
    WAFI_TEST_JSON_SCHEMA=$TESTDATA/json-schema-test-suite/validation \
    WAFI_TEST_CORAZA=$TESTDATA/coraza WAFI_TEST_GUARD_MODEL=$TESTDATA/guard-model \
    WAFI_PCRE_REF=$TESTDATA/pcre-ref/pcre-ref WAFI_SSDEEP_REF=$TESTDATA/ssdeep-ref/ssdeep-ref \
    CRS_DIR=$TESTDATA/crs
}

# Redis servers of this run (plain, AUTH, ACL, TLS) on ports of its own
# (REDIS_BASE_PORT, default from 16400 by the output directory), stopped
# when the run ends.
REDIS=
redis_up() {
  [ -n "$REDIS" ] && return
  REDIS=$OUT/redis
  # A run here that died left its servers behind: ours to stop.
  # shellcheck disable=SC2046 # one PID per file
  [ -d "$REDIS" ] && kill $(cat "$REDIS"/*.pid 2>/dev/null) 2>/dev/null && sleep 1
  rm -rf "$REDIS"
  local base=${REDIS_BASE_PORT:-$((16400 + ($(echo "$OUT" | cksum | cut -d' ' -f1) % 500) * 4))}
  if ! REDIS_BASE_PORT=$base scripts/test/redis-servers.sh "$REDIS" > "$OUT/logs/redis.log" 2>&1; then
    say "== redis failed (logs/redis.log)"; return
  fi
  trap 'kill $(cat "$REDIS"/*.pid 2>/dev/null) 2>/dev/null' EXIT
  # shellcheck disable=SC1091
  source "$REDIS/env.sh"
}

# test [group]: the tests of the group (default the workspace) and the
# extra runs of the crates in it.
test_step() {
  local name=test packages=(--workspace)
  if [ -n "${1:-}" ]; then
    name=test-$1
    if [ "$1" != rest ] && [ -z "${TEST_GROUPS[$1]:-}" ]; then say "unknown step test:$1"; return 1; fi
    mapfile -t packages < <(group "$1")
  fi
  has() { [ "${packages[0]}" = --workspace ] || [[ " ${packages[*]} " == *" $1 "* ]]; }
  local features=()
  # wafi-core's test hooks, for the groups that build wafi-core.
  { has wafi-core || has wafi-gateway; } && features=(--features wafi-core/test-hooks)
  deps; redis_up
  # Every test in a process of its own; then the doctests, which nextest
  # does not run.
  local nextest=(cargo nextest run --cargo-profile "$PROFILE" --profile ci)
  run "$name" "${nextest[@]}" "${packages[@]}" "${features[@]}"
  run "$name-doc" cargo test --profile "$PROFILE" --no-fail-fast --doc "${packages[@]}" "${features[@]}"
  # The runs below select the same packages and features as the one above
  # and filter its tests: another selection would unify the dependencies'
  # features differently and build them again.
  # The shared state through Redis with a password (URL and password apart).
  if has wafi-gateway && [ -f "$REDIS/auth.env" ]; then
    # shellcheck disable=SC1091 # written by redis-servers.sh
    (set -a; source "$REDIS/auth.env"; set +a
      run "$name-redis-auth" "${nextest[@]}" "${packages[@]}" "${features[@]}" \
        -E 'package(wafi-gateway) & binary(it) & test(/^shared_state::/)')
  fi
  local portable=()
  has wafi-common && portable+=("package(wafi-common)")
  has wafi-modsec && portable+=("package(wafi-modsec)")
  if [ ${#portable[@]} -gt 0 ]; then
    WAFI_SIMD=portable run "$name-portable" "${nextest[@]}" "${packages[@]}" "${features[@]}" \
      -E "kind(lib) & ($(IFS='|'; echo "${portable[*]}"))"
  fi
  if has wafi-classifier; then
    for isa in portable x86-64-v3 x86-64-v4; do
      WAFI_CLASSIFIER_ISA=$isa run "$name-classifier-$isa" "${nextest[@]}" "${packages[@]}" "${features[@]}" \
        -E 'package(wafi-classifier) & binary(it) & test(/^reference::/)'
    done
  fi
  return 0
}

for step in "$@"; do
  case $step in
    test) test_step ;;
    test:*) test_step "${step#test:}" ;;
    suites)
      deps
      for dir in crates/*/tests; do
        args=(); for f in "$dir"/ext_*.rs; do [ -f "$f" ] && args+=(--test "$(basename "$f" .rs)"); done
        [ ${#args[@]} -gt 0 ] || continue
        crate=$(basename "$(dirname "$dir")"); features=()
        [ "$crate" = wafi-core ] && features=(--features test-hooks)
        run "suites-$crate" cargo test --profile "$PROFILE" -p "$crate" "${features[@]}" "${args[@]}" -- --nocapture
        grep -E "^[a-zA-Z0-9_ .:/-]+: [0-9]+ (passed|cases)|passed.*(failed|unsupported)|FEWER" \
          "$OUT/logs/suites-$crate.log" | grep -v "^test result:" | sort -u | head -20 | sed 's/^/  /' >> "$OUT/report.txt"
      done ;;
    crs) run crs env PROFILE="$PROFILE" scripts/test/crs-conformance.sh; tail -5 "$OUT/logs/crs.log" >> "$OUT/report.txt" ;;
    e2e)
      # Fixed ports: one e2e at a time on the machine.
      exec {e2e_lock}>/tmp/wafi-gate-e2e.lock
      flock -n "$e2e_lock" || { say "   e2e: waiting for another gate's e2e"; flock "$e2e_lock"; }
      if run e2e-build cargo build --profile "$PROFILE" -p wafi-gateway; then
        bin=${CARGO_TARGET_DIR:-$ROOT/target}/$PROFILE
        run e2e-proxy python3 scripts/test/proxy-e2e.py --binary "$bin/wafi-gateway"
        run e2e-console env GW="$bin/wafi-gateway" scripts/test/console-smoke.sh
        run e2e-csp env GW="$bin/wafi-gateway" scripts/test/csp-smoke.sh
        run e2e-systemd env GW="$bin/wafi-gateway" scripts/test/systemd-units.sh
        # Docker without a new login when the docker group is new.
        if docker info >/dev/null 2>&1; then
          run e2e-acme env GW="$bin/wafi-gateway" scripts/test/acme-pebble-check.sh
        else
          run e2e-acme sg docker -c "GW='$bin/wafi-gateway' scripts/test/acme-pebble-check.sh"
        fi
        run e2e-xdp env GW="$bin/wafi-gateway" scripts/test/xdp.sh
      fi
      exec {e2e_lock}>&- ;;
    clippy) run clippy cargo clippy --workspace --all-targets -- -D warnings -D clippy::undocumented_unsafe_blocks
      # The fuzz targets are workspaces of their own: only the nightly builds
      # them otherwise. They are fuzzed on x86-64 only (diff_mem compares
      # wafi-mem, which has no other code).
      # --locked: a lock file behind the manifests fails here, as CI's deny
      # job would, instead of being rewritten.
      if [ "$(uname -m)" = x86_64 ]; then
        run fuzz-check cargo check --locked --manifest-path fuzz/Cargo.toml --all-targets
        run fuzz-http-check cargo check --locked --manifest-path crates/wafi-http/fuzz/Cargo.toml --all-targets
      fi
      run compare-lock cargo metadata --locked --format-version 1 --manifest-path tools/compare/Cargo.toml ;;
    fmt) run fmt cargo fmt --all --check; run ids scripts/test/check-ids.sh ;;
    *) say "unknown step $step" ;;
  esac
done
failed=$(grep -cE "^== .*: exit [1-9]|^== .* failed|^unknown step" "$OUT/report.txt")
say "== done: $failed failed"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { echo '```'; cat "$OUT/report.txt"; echo '```'; } >> "$GITHUB_STEP_SUMMARY"
  # The counts and failures in the job's log too (gh run view --log).
  echo "::group::report.txt"; cat "$OUT/report.txt"; echo "::endgroup::"
fi
[ "$failed" = 0 ]
