#!/bin/bash
# The daily run on the build VM (docs/development/build-and-rigs.md, "The
# daily run"): the slow checks no gate runs, on the newest reviewed code,
# started by hand on the development machine.
#   daily.sh [part...]      parts: fuzz compare callgrind waf (default all)
# The nightly workflow (.github/workflows/nightly.yml) runs the same parts
# on GitHub every night; this is the run by hand, with 48 cores (every fuzz
# target at once, 30 minutes each).
# 1. Checks out DAILY_REF (origin/security/review, fetched) in its own
#    worktree, ~/wafi-work/wt-daily; the scripts it runs come from there.
# 2. Starts the build VM (vm-ensure.sh), copies the tree to
#    /mnt/build/src-daily (build directories /mnt/build/target-daily-*),
#    provisions what is missing (build-vm-provision.sh, vm-tools.sh) and
#    copies the guard model to the test data.
# 3. Runs scripts/dev/daily-vm.sh there: fuzzing, tools/compare's
#    differential tests, the callgrind instruction counts and the WAF
#    detection regression.
# 4. Brings the results back to ~/wafi-work/reports/daily/<date>/:
#    summary.txt (one line per part), logs/, fuzz/ (failing inputs).
# Exit 0 when every part is ok, 1 when one regressed or could not run, 2
# when the run itself failed (VM, sync). Marked active in
# $WAFI_CI_STATE/active/ while it runs, so vm-idle.sh leaves the VM up;
# one run at a time.
#   DAILY_FUZZ_SECONDS (1800) seconds per fuzz target, all targets at once
#   DAILY_COMPARE_SCALE (20) times the differential tests' inputs
#   DAILY_REF (origin/security/review) the commit to test
set -uo pipefail
STATE=${WAFI_CI_STATE:-$HOME/wafi-work/ci} # leases, activity marks, logs (not in the repo)
REPO=${WAFI_REPO:-$HOME/Fleet}
REF=${DAILY_REF:-origin/security/review}
TREE=${DAILY_TREE:-$HOME/wafi-work/wt-daily}
VM=${BUILD_VM:-azureuser@10.0.0.5}
GUARD_MODEL=${DAILY_GUARD_MODEL:-$HOME/models/deberta-v3-base-prompt-injection-v2}
mkdir -p "$STATE/active"

# One run at a time; the tree lock is vm.sh's, so a gate of this tree waits too.
exec {lock}>"$STATE/vm-tree-daily.lock"
flock -n "$lock" || { echo "daily.sh: a run is in progress"; exit 0; }
START=$(date -u +%FT%TZ)
case $REF in
  origin/*) for _ in 1 2 3; do git -C "$REPO" fetch -q origin "${REF#origin/}" && break; sleep 10; done ;;
esac
if [ ! -d "$TREE" ]; then
  git -C "$REPO" worktree add -q --detach "$TREE" "$REF" || exit 2
fi
git -C "$TREE" checkout -q --detach --force "$REF" && git -C "$TREE" clean -q -ffdx || exit 2
# vm-idle.sh keeps the VM while this process lives.
touch "$STATE/active/daily.$$"
trap 'rm -f "$STATE/active/daily.$$"; date +%s >"$STATE/last-active"' EXIT

DATE=$(date -u +%F)
REPORT=${DAILY_REPORT:-$HOME/wafi-work/reports/daily/$DATE}
[ -e "$REPORT" ] && REPORT=$REPORT-$(date -u +%H%M%S)
mkdir -p "$REPORT/logs"
COMMIT=$(git -C "$TREE" log -1 --format='%h %s')
SUMMARY=$REPORT/summary.txt
{
  echo "WaFi daily run, $START"
  echo "tree: $REF at $COMMIT"
} >"$SUMMARY"
fail() { # the run itself failed
  echo "result: ERROR - $*" >>"$SUMMARY"
  cat "$SUMMARY"
  exit 2
}

"$TREE/scripts/dev/vm-ensure.sh" >"$REPORT/logs/vm.log" 2>&1 || fail "the build VM did not start (logs/vm.log)"
# The fuzzers' corpora, artifacts and logs stay out of the copy (and so
# are not deleted by it).
x=()
for d in target tools/compare/target fuzz/{target,corpus,artifacts,logs} \
  crates/wafi-http/fuzz/{target,corpus,artifacts,logs}; do
  x+=(--exclude "/$d")
done
rsync -a --delete "${x[@]}" "$TREE"/ "$VM:/mnt/build/src-daily/" || fail "copying the tree failed"
# What the VM lacks: the shared provisioning (one at a time, as the gates
# run it), then the daily run's own tools.
ssh -n "$VM" 'cd /mnt/build/src-daily && if [ -x scripts/dev/build-vm-provision.sh ]; then
  ( flock 9; scripts/dev/build-vm-provision.sh ) 9>~/persist/.provision.lock; fi' >>"$REPORT/logs/vm.log" 2>&1 ||
  fail "provisioning the VM failed (logs/vm.log)"
ssh "$VM" bash -s <"$TREE/scripts/dev/vm-tools.sh" >>"$REPORT/logs/vm.log" 2>&1 ||
  fail "installing the VM's tools failed (logs/vm.log)"
echo "tools: $(tail -1 "$REPORT/logs/vm.log")" >>"$SUMMARY"
# The guard model, in the test data where the gate reads it too (kept on
# the OS disk, and in /mnt's copy).
if [ -d "$GUARD_MODEL" ]; then
  for d in persist/testdata/guard-model /mnt/build/testdata/guard-model; do
    ssh -n "$VM" mkdir -p "$d" &&
      rsync -a "$GUARD_MODEL"/{config.json,tokenizer.json,model.safetensors,LICENSE} "$VM:$d/" ||
      fail "copying the guard model failed"
  done
fi

ssh -o ServerAliveInterval=60 "$VM" "cd /mnt/build/src-daily && DAILY_COMMIT=$(git -C "$TREE" rev-parse --short HEAD) \
  DAILY_FUZZ_SECONDS=${DAILY_FUZZ_SECONDS:-1800} DAILY_COMPARE_SCALE=${DAILY_COMPARE_SCALE:-20} \
  TESTDATA=/mnt/build/testdata scripts/dev/daily-vm.sh /mnt/build/out-daily $*" >"$REPORT/logs/daily-vm.log" 2>&1
code=$?
rsync -a "$VM:/mnt/build/out-daily/" "$REPORT/" || fail "fetching the results failed"
[ -f "$REPORT/status.txt" ] || fail "daily-vm.sh exited $code without a result (logs/daily-vm.log)"
cat "$REPORT/status.txt" >>"$SUMMARY"
rm -f "$REPORT/status.txt"
case $code in
  0) echo "result: ok" ;;
  1) echo "result: REGRESSION" ;;
  *) echo "result: ERROR - daily-vm.sh exited $code (logs/daily-vm.log)" ;;
esac >>"$SUMMARY"
echo "finished: $(date -u +%FT%TZ); report: $REPORT" >>"$SUMMARY"
ln -sfn "$REPORT" "$(dirname "$REPORT")/latest"
cat "$SUMMARY"
[ $code -le 1 ] && exit $code
exit 2
