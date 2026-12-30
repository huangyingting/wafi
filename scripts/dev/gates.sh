#!/bin/bash
# The gates of AGENTS.md §3 for one worktree, on a build VM (run by
# scripts/dev/verify-vm.sh: the tree is at /root/Fleet, this directory
# is the bench directory). The label keeps a target directory per worktree
# (tar keeps mtimes: one tree's files must never meet another tree's
# artifacts). Usage: gates.sh <label> <step>... (in order), steps among:
#   test      cargo test --workspace --release --no-fail-fast
#   suites    the ModSecurity v3 suites (ext_modsec*), with fetched data
#   crs       scripts/test/crs-conformance.sh
#   clippy    cargo clippy --workspace --all-targets -D warnings
#   fmt       cargo fmt --all --check
#   compare:<t1,t2>      tools/compare tests
#   bench:<name>:<filter> tools/compare bench (soft features)
# A summary goes to report.txt, full output to logs/.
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
# One target directory per worker (TARGET_NAME, default the label), so a
# new label of the same worker starts warm.
export CARGO_TARGET_DIR=${TARGET_ROOT:-$HOME}/target-${TARGET_NAME:-$LABEL}
export CARGO_TERM_COLOR=never
TESTDATA=${TESTDATA:-$HOME/wafi-work/testdata}
cd "${TREE:-$HOME/Fleet}"
say() { echo "$*" | tee -a "$HERE/report.txt"; }
run() { # name, command...
  local name=$1; shift
  local start=$SECONDS
  "$@" > "$HERE/logs/$name.log" 2>&1
  local code=$?
  say "== $name: exit $code ($((SECONDS - start))s)"
  grep -E "test result: FAILED|panicked at|^error|FAILED|FEWER|passed.*failed|^warning: unused" "$HERE/logs/$name.log" \
    | grep -v " 0 failed" | head -40 >> "$HERE/report.txt"
}
for step in "$@"; do
  case $step in
    test) run test cargo test --workspace --release --no-fail-fast ;;
    suites)
      [ -d "$TESTDATA" ] || WAFI_TEST_DATA=$TESTDATA scripts/test/testdata/fetch.sh > "$HERE/logs/fetch.log" 2>&1
      # Coraza's engine profiles too, once dumped (fetch.sh coraza needs Go).
      cz=; [ -f "$TESTDATA/coraza/profiles.json" ] && cz=$TESTDATA/coraza
      WAFI_TEST_DATA=$TESTDATA WAFI_TEST_CORAZA=$cz run suites cargo test --release -p wafi-modsec \
        --test 'ext_modsec*' --test ext_coraza_engine -- --nocapture
      grep -E "passed|failed|FEWER" "$HERE/logs/suites.log" | tail -14 >> "$HERE/report.txt" ;;
    crs) run crs scripts/test/crs-conformance.sh; tail -5 "$HERE/logs/crs.log" >> "$HERE/report.txt" ;;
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
say "== done"
