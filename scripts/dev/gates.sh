#!/bin/bash
# The gate of AGENTS.md §3 for one worktree, on the build VM (run there by
# scripts/dev/vm.sh, or by scripts/dev/verify-vm.sh: then the tree is at
# /root/Fleet and this directory is the bench directory). The label keeps a
# target directory per worktree (tar keeps mtimes: one tree's files must
# never meet another tree's artifacts).
#   gates.sh <label> [step]...   (in order; no step: test suites crs e2e clippy fmt)
#   test      cargo test --workspace --release, strict (WAFI_TEST_STRICT=1: a
#             missing dependency fails the test) with every dependency: the
#             test data, the guard model, the regex and ssdeep reference
#             programs, the CRS corpus, Redis (plain, AUTH, ACL, TLS) and
#             wafi-core's test-hooks; then shared_state with a password, the
#             codecs at the portable SIMD level and the classifier at every
#             instruction-set level
#   suites    every crate's ext_* conformance runner, strict, with counts
#   crs       scripts/test/crs-conformance.sh (exact pass count)
#   e2e       the release binaries end to end: proxy-e2e.py, console-smoke.sh,
#             acme-pebble-check.sh, xdp.sh, fleet/scripts/local-e2e.py (one
#             e2e at a time on the machine: they use fixed ports)
#   clippy    cargo clippy --workspace --all-targets -D warnings
#   fmt       cargo fmt --all --check
#   compare:<t1,t2>      tools/compare tests
#   bench:<name>:<filter> tools/compare bench (soft features)
# A summary goes to report.txt, full output to logs/. Test data is fetched
# into TESTDATA (scripts/test/testdata/fetch.sh) and kept in ~/persist when
# that exists (the build VM's OS disk; /mnt is wiped on deallocation).
set -uo pipefail
# As root (run-command): a toolchain every user can run, the tree and the
# test data for azureuser, then this script again as azureuser (tests
# check permissions, which root passes), with many open files allowed.
if [ "$(id -u)" = 0 ]; then
  export RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo
  if [ ! -x /opt/cargo/bin/cargo ]; then
    curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal --no-modify-path >/dev/null 2>&1
  fi
  /opt/cargo/bin/rustup component add clippy rustfmt >/dev/null 2>&1
  /opt/cargo/bin/rustup target add wasm32-wasip1 >/dev/null 2>&1
  command -v clang >/dev/null || apt-get install -y -q clang cmake pkg-config >/dev/null 2>&1
  chmod -R a+rwX /opt/rustup /opt/cargo
  mkdir -p /home/azureuser/wafi-work
  rm -rf /home/azureuser/Fleet && cp -a /root/Fleet /home/azureuser/Fleet
  [ -d /root/wafi-work/testdata ] && [ ! -d /home/azureuser/wafi-work/testdata ] \
    && cp -a /root/wafi-work/testdata /home/azureuser/wafi-work/
  rm -rf "/home/azureuser/wafi-work/ci" && cp -a "$(pwd)" /home/azureuser/wafi-work/ci
  chown -R azureuser: /home/azureuser/Fleet /home/azureuser/wafi-work
  ulimit -n 1048576
  runuser -u azureuser -- env HOME=/home/azureuser RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo \
    PATH=/opt/cargo/bin:/usr/bin:/bin bash -c "cd /home/azureuser/wafi-work/ci && ./gates.sh $*"
  code=$?
  # The results where verify-vm.sh collects them.
  cp -a /home/azureuser/wafi-work/ci/report.txt /home/azureuser/wafi-work/ci/logs "$(pwd)/"
  exit $code
fi
HERE=${OUT:-$(pwd)}
mkdir -p "$HERE/logs"
: > "$HERE/report.txt"
LABEL=${1:?label}; shift
[ $# -gt 0 ] || set -- test suites crs e2e clippy fmt
# One target directory per worker (TARGET_NAME, default the label), so a
# new label of the same worker starts warm.
export CARGO_TARGET_DIR=${TARGET_ROOT:-$HOME}/target-${TARGET_NAME:-$LABEL}
export CARGO_TERM_COLOR=never
TESTDATA=${TESTDATA:-$HOME/wafi-work/testdata}
cd "${TREE:-$HOME/Fleet}" || exit 1
say() { echo "$*" | tee -a "$HERE/report.txt"; }
# Totals of the "test result:" lines of a log.
counts() {
  awk '/^test result:/ { for (i = 1; i <= NF; i++) { if ($i ~ /^passed|^failed|^ignored/) t[$i] += $(i-1) } n++ }
    END { if (n) printf "  %d passed, %d failed, %d ignored (%d test binaries)\n", t["passed;"], t["failed;"], t["ignored;"], n }' "$1"
}
run() { # name, command...
  local name=$1; shift
  local start=$SECONDS
  "$@" > "$HERE/logs/$name.log" 2>&1
  local code=$?
  say "== $name: exit $code ($((SECONDS - start))s)"
  counts "$HERE/logs/$name.log" >> "$HERE/report.txt"
  grep -E "test result: FAILED|panicked at|^error|FAILED|FAIL|FEWER|passed.*failed|^warning: unused|: skipping$" "$HERE/logs/$name.log" \
    | grep -v " 0 failed" | head -40 >> "$HERE/report.txt"
  return $code
}

# The machine's tools (scripts/dev/build-vm-provision.sh; quick when
# installed), once per run, one caller at a time.
provisioned=
provision() {
  [ -n "$provisioned" ] && return; provisioned=1
  [ -d "$HOME/persist" ] || return 0 # not the build VM: the tools are the caller's business
  ( flock 9; scripts/dev/build-vm-provision.sh ) 9>"$HOME/persist/.provision.lock" > "$HERE/logs/provision.log" 2>&1 \
    || say "== provision failed (logs/provision.log)"
}

# Everything the tests read, once per run: the suites, the guard model,
# the reference programs; then the variables naming them.
deps_ready=
deps() {
  [ -n "$deps_ready" ] && return; deps_ready=1
  provision
  local start=$SECONDS log=$HERE/logs/deps.log
  {
    WAFI_TEST_DATA=$TESTDATA scripts/test/testdata/fetch.sh || echo "FAIL: fetch.sh"
    WAFI_TEST_DATA=$TESTDATA scripts/test/testdata/pcre-ref.sh || echo "FAIL: pcre-ref.sh"
    WAFI_TEST_DATA=$TESTDATA scripts/test/testdata/ssdeep-ref.sh || echo "FAIL: ssdeep-ref.sh"
    model=$TESTDATA/guard-model
    if ! [ -f "$model/model.safetensors" ] || ! [ -f "$model/tokenizer.json" ] || ! [ -f "$model/config.json" ]; then
      cargo run --release -q -p wafi-gateway -- guard fetch-model --dir "$model" || echo "FAIL: guard fetch-model"
    fi
    # Keep what was fetched on the OS disk (vm-ensure.sh restores /mnt from it).
    [ -d "$HOME/persist/testdata" ] && rsync -a "$TESTDATA/" "$HOME/persist/testdata/"
  } > "$log" 2>&1
  say "== deps: ($((SECONDS - start))s)"; grep -E "^FAIL|^fetch.sh:" "$log" >> "$HERE/report.txt"
  export WAFI_TEST_STRICT=1 WAFI_TEST_DATA=$TESTDATA WAFI_TEST_UCD=$TESTDATA/ucd18 \
    WAFI_TEST_JSON_SCHEMA=$TESTDATA/json-schema-test-suite/validation \
    WAFI_TEST_CORAZA=$TESTDATA/coraza WAFI_TEST_GUARD_MODEL=$TESTDATA/guard-model \
    WAFI_PCRE_REF=$TESTDATA/pcre-ref/pcre-ref WAFI_SSDEEP_REF=$TESTDATA/ssdeep-ref/ssdeep-ref \
    CRS_DIR=$TESTDATA/crs
}

# Redis servers of this run (plain, AUTH, ACL, TLS) on ports of its own,
# stopped when the run ends.
REDIS=
redis_up() {
  [ -n "$REDIS" ] && return
  REDIS=$HERE/redis
  # A run of this label that died left its servers behind: ours to stop.
  # shellcheck disable=SC2046 # one PID per file
  [ -d "$REDIS" ] && kill $(cat "$REDIS"/*.pid 2>/dev/null) 2>/dev/null && sleep 1
  rm -rf "$REDIS"
  local base=$((16400 + ($(echo "$LABEL" | cksum | cut -d' ' -f1) % 500) * 4))
  if ! REDIS_BASE_PORT=$base scripts/test/redis-servers.sh "$REDIS" > "$HERE/logs/redis.log" 2>&1; then
    say "== redis failed (logs/redis.log)"; return
  fi
  trap 'kill $(cat "$REDIS"/*.pid 2>/dev/null) 2>/dev/null' EXIT
  # shellcheck disable=SC1091
  source "$REDIS/env.sh"
}

for step in "$@"; do
  case $step in
    test)
      deps; redis_up
      run test cargo test --workspace --release --no-fail-fast --features wafi-core/test-hooks
      # The shared state through Redis with a password (URL and password apart).
      if [ -f "$REDIS/auth.env" ]; then
        (set -a; source "$REDIS/auth.env"; set +a
          run test-redis-auth cargo test --release -p wafi-gateway --features wafi-core/test-hooks --test shared_state)
      fi
      WAFI_SIMD=portable run test-portable cargo test --release -p wafi-common -p wafi-modsec --lib
      for isa in portable x86-64-v3 x86-64-v4; do
        WAFI_CLASSIFIER_ISA=$isa run "test-classifier-$isa" cargo test --release -p wafi-classifier --test reference
      done ;;
    suites)
      deps
      for dir in crates/*/tests; do
        args=(); for f in "$dir"/ext_*.rs; do [ -f "$f" ] && args+=(--test "$(basename "$f" .rs)"); done
        [ ${#args[@]} -gt 0 ] || continue
        crate=$(basename "$(dirname "$dir")"); features=()
        [ "$crate" = wafi-core ] && features=(--features test-hooks)
        run "suites-$crate" cargo test --release -p "$crate" "${features[@]}" "${args[@]}" -- --nocapture
        grep -E "^[a-zA-Z0-9_ .:/-]+: [0-9]+ (passed|cases)|passed.*(failed|unsupported)|FEWER" \
          "$HERE/logs/suites-$crate.log" | head -20 | sed 's/^/  /' >> "$HERE/report.txt"
      done ;;
    crs) run crs scripts/test/crs-conformance.sh; tail -5 "$HERE/logs/crs.log" >> "$HERE/report.txt" ;;
    e2e)
      provision
      # Fixed ports: one e2e at a time on the machine.
      exec {e2e_lock}>/tmp/wafi-gate-e2e.lock
      flock -n "$e2e_lock" || { say "   e2e: waiting for another gate's e2e"; flock "$e2e_lock"; }
      if run e2e-build cargo build --release -p wafi-gateway -p wafi-controller -p wafi-node-agent -p wafi-mock-llm; then
        bin=$CARGO_TARGET_DIR/release
        run e2e-proxy python3 scripts/test/proxy-e2e.py --binary "$bin/wafi-gateway"
        run e2e-console env GW="$bin/wafi-gateway" scripts/test/console-smoke.sh
        # Docker without a new login after provisioning added the group.
        run e2e-acme sg docker -c "GW='$bin/wafi-gateway' scripts/test/acme-pebble-check.sh"
        run e2e-xdp env GW="$bin/wafi-gateway" scripts/test/xdp.sh
        run e2e-fleet env WAFI_BIN_DIR="$bin" python3 fleet/scripts/local-e2e.py \
          --python "${ACTUATOR_PYTHON:-$HOME/persist/venv-actuator/bin/python}"
      fi
      exec {e2e_lock}>&- ;;
    clippy) run clippy cargo clippy --workspace --all-targets -- -D warnings ;;
    fmt) run fmt cargo fmt --all --check ;;
    compare:*)
      args=(); for t in $(echo "${step#compare:}" | tr , ' '); do args+=(--test "$t"); done
      (cd tools/compare && run compare cargo test --release "${args[@]}") ;;
    bench:*)
      rest=${step#bench:}; name=${rest%%:*}; filter=${rest#*:}
      (cd tools/compare && run "bench-$name" cargo bench --features soft --bench "$name" -- "$filter")
      grep -E "/(ours|[a-z-]+) " "$HERE/logs/bench-$name.log" | sed -E 's/ +\[[^]]*\]//' >> "$HERE/report.txt" ;;
    *) say "unknown step $step" ;;
  esac
done
failed=$(grep -cE "^== .*: exit [1-9]|^== .* failed" "$HERE/report.txt")
say "== done: $failed failed"
[ "$failed" = 0 ]
