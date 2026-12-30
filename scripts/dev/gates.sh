#!/bin/bash
# The gate on the build VM for one worktree (run there by scripts/dev/vm.sh,
# or by scripts/dev/verify-vm.sh: then the tree is at /root/Fleet and this
# directory is the bench directory). The gate's steps are
# scripts/test/gate.sh's, as GitHub Actions runs them; around them this
# provisions the VM's tools (build-vm-provision.sh), keeps a target directory
# per worktree (tar keeps mtimes: one tree's files must never meet another
# tree's artifacts) and the fetched test data on the OS disk, and adds steps
# of its own.
#   gates.sh <label> [step]...   (in order; no step: test suites crs e2e clippy fmt)
#   test, test:<group>, suites, crs, e2e, clippy, fmt   see scripts/test/gate.sh
#   compare:<t1,t2>        tools/compare tests
#   bench:<name>:<filter>  tools/compare bench (soft features)
# A summary goes to report.txt, full output to logs/; exits 0 when every
# step passed.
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
run() { # name, command...
  local name=$1; shift
  local start=$SECONDS
  "$@" > "$HERE/logs/$name.log" 2>&1
  local code=$?
  say "== $name: exit $code ($((SECONDS - start))s)"
  grep -E "test result: FAILED|panicked at|^error|FAILED|^warning: unused" "$HERE/logs/$name.log" \
    | head -40 >> "$HERE/report.txt"
}

# The machine's tools (quick when installed), once per run, one caller at
# a time; only on the build VM (~/persist).
provisioned=
provision() {
  [ -n "$provisioned" ] && return; provisioned=1
  [ -d "$HOME/persist" ] || return 0
  ( flock 9; scripts/dev/build-vm-provision.sh ) 9>"$HOME/persist/.provision.lock" > "$HERE/logs/provision.log" 2>&1 \
    || say "== provision failed (logs/provision.log)"
}

# Consecutive gate steps go to scripts/test/gate.sh in one run (one
# fetch, one set of Redis servers).
pending=()
flush() {
  [ ${#pending[@]} -gt 0 ] || return 0
  provision
  OUT=$HERE TESTDATA=$TESTDATA GATE_APPEND=1 scripts/test/gate.sh "${pending[@]}"
  pending=()
  # What was fetched stays on the OS disk (vm-ensure.sh restores /mnt from it).
  [ -d "$HOME/persist/testdata" ] && rsync -a "$TESTDATA/" "$HOME/persist/testdata/"
}
for step in "$@"; do
  case $step in
    test|test:*|suites|crs|e2e|clippy|fmt) pending+=("$step") ;;
    compare:*)
      flush
      args=(); for t in $(echo "${step#compare:}" | tr , ' '); do args+=(--test "$t"); done
      (cd tools/compare && run compare cargo test --release "${args[@]}") ;;
    bench:*)
      flush
      rest=${step#bench:}; name=${rest%%:*}; filter=${rest#*:}
      (cd tools/compare && run "bench-$name" cargo bench --features soft --bench "$name" -- "$filter")
      grep -E "/(ours|[a-z-]+) " "$HERE/logs/bench-$name.log" | sed -E 's/ +\[[^]]*\]//' >> "$HERE/report.txt" ;;
    *) flush; say "unknown step $step" ;;
  esac
done
flush
failed=$(grep -cE "^== .*: exit [1-9]|^== .* failed|^unknown step" "$HERE/report.txt")
say "== done: $failed failed"
[ "$failed" = 0 ]
