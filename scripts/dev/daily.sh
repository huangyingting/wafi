#!/bin/bash
# The daily run (docs/development/build-and-rigs.md, "The daily run"): the
# slow checks no gate runs, once a day from cron on the development machine,
# on the newest reviewed code.
#   daily.sh [part...]      parts: fuzz compare callgrind waf (default all)
# 1. Checks out DAILY_REF (origin/security/review, fetched) in its own
#    worktree, ~/wafi-work/wt-daily, and runs that tree's copy of this
#    script if it differs: cron runs a copy kept in $WAFI_CI_STATE, which
#    then follows the branch.
# 2. Starts the build VM (vm-ensure.sh), installs what is missing
#    (vm-tools.sh) and the guard model, and copies the tree to
#    /mnt/build/src-daily (build directories /mnt/build/target-daily-*).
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

if [ -z "${DAILY_SYNCED:-}" ]; then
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
  # The branch's own version of this script, when it has another.
  if [ -f "$TREE/scripts/dev/daily.sh" ] && ! cmp -s "$0" "$TREE/scripts/dev/daily.sh"; then
    DAILY_SYNCED=1 DAILY_START=$START exec bash "$TREE/scripts/dev/daily.sh" "$@"
  fi
fi
START=${DAILY_START:-${START:-$(date -u +%FT%TZ)}}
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
ssh "$VM" bash -s <"$TREE/scripts/dev/vm-tools.sh" >>"$REPORT/logs/vm.log" 2>&1 ||
  fail "installing the VM's tools failed (logs/vm.log)"
echo "tools: $(tail -1 "$REPORT/logs/vm.log")" >>"$SUMMARY"
if [ -d "$GUARD_MODEL" ]; then
  ssh -n "$VM" mkdir -p persist/guard-model &&
    rsync -a "$GUARD_MODEL"/{config.json,tokenizer.json,model.safetensors,LICENSE} "$VM:persist/guard-model/" ||
    fail "copying the guard model failed"
fi
# The fuzzers' corpora, artifacts and logs stay out of the copy (and so
# are not deleted by it).
x=()
for d in target tools/compare/target fuzz/{target,corpus,artifacts,logs} \
  crates/wafi-http/fuzz/{target,corpus,artifacts,logs}; do
  x+=(--exclude "/$d")
done
rsync -a --delete "${x[@]}" "$TREE"/ "$VM:/mnt/build/src-daily/" || fail "copying the tree failed"

ssh -o ServerAliveInterval=60 "$VM" "cd /mnt/build/src-daily && \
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
