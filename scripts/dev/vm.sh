#!/bin/bash
# The gates of one worktree on the build VM, over SSH (the VM is in this
# machine's VNet: docs/development/build-and-rigs.md). Starts the VM if it is
# deallocated (vm-ensure.sh); vm-idle.sh deallocates it when idle.
#   vm.sh <label> <worktree> [step]...   (steps: see gates.sh; none: all of
#                                          test suites crs e2e clippy fmt)
# Exits 0 when every step passed.
# The tree goes to /mnt/build/src-<name> by rsync (mtimes kept: cargo's
# freshness holds), builds land in /mnt/build/target-<name>; <name> is the
# worktree's (wt-mem -> mem, the main tree -> main), so a worker's builds
# stay warm and two trees never share artifacts. The report and logs come
# back to ~/wafi-work/verify/build-sea/<label>/.
set -uo pipefail
CI=$(cd "$(dirname "$0")" && pwd)
STATE=${WAFI_CI_STATE:-$HOME/wafi-work/ci} # leases, activity marks, logs (not in the repo)
mkdir -p "$STATE"
VM=${BUILD_VM:-azureuser@10.0.0.5}
LABEL=$1 TREE=$(cd "$2" && pwd); shift 2
NAME=$(basename "$TREE"); NAME=${NAME#wt-}; [ "$TREE" = "$HOME/Fleet" ] && NAME=main
mkdir -p "$STATE/active"; touch "$STATE/active/$LABEL.$$"; trap 'rm -f "$STATE/active/$LABEL.$$"; date +%s > "$STATE/last-active"' EXIT
# At most VM_SLOTS (2) gates run at once; the rest wait their turn here. Five
# at once took the VM to load 230 and each gate three times as long. A slot
# is a lock file held (flock) until this script exits.
SLOTS=${VM_SLOTS:-2} waited=0
while :; do
  for i in $(seq 1 "$SLOTS"); do
    exec {slot}>"$STATE/vm-slot.$i"
    flock -n "$slot" && break 2
    exec {slot}>&-
  done
  [ $waited = 0 ] && echo "vm.sh $LABEL: $SLOTS gates running, waiting for a slot ($(date +%T))"
  waited=1; sleep 20
done
[ $waited = 1 ] && echo "vm.sh $LABEL: slot $i ($(date +%T))"
# One gate at a time per tree: two runs of the same tree share
# /mnt/build/src-<name>, and the second rsync changed the first's sources
# under its build (2026-12-30: suites/crs/clippy of one run compiled a mix).
exec {tree_lock}>"$STATE/vm-tree-$NAME.lock"
flock -n "$tree_lock" || { echo "vm.sh $LABEL: another gate of $NAME is running, waiting"; flock "$tree_lock"; }
"$CI/vm-ensure.sh" || exit 1
# The CRS checkout crs-conformance.sh makes in the tree stays (excluded
# from --delete), so the crs step does not clone it again each run.
rsync -a --delete --exclude /target --exclude /tools/compare/target --exclude /fuzz/target \
  --exclude /crates/wafi-modsec/test-rules/ "$TREE"/ "$VM:/mnt/build/src-$NAME/"
# This label's own copy: another gate may be running another version.
ssh -n "$VM" "mkdir -p /mnt/build/out-$LABEL"
rsync -a "$CI/gates.sh" "$VM:/mnt/build/out-$LABEL/gates.sh"
ssh "$VM" "source ~/.cargo/env; ulimit -n 1048576 2>/dev/null; \
  cd /mnt/build/out-$LABEL && OUT=/mnt/build/out-$LABEL TREE=/mnt/build/src-$NAME TARGET_NAME=$NAME \
  TARGET_ROOT=/mnt/build TESTDATA=/mnt/build/testdata ./gates.sh $LABEL $*"
code=$?
# A run cut short (a Spot eviction wipes /mnt) must not leave an earlier
# run's report looking like this one's.
rm -rf ~/wafi-work/verify/build-sea/$LABEL && mkdir -p ~/wafi-work/verify/build-sea/$LABEL
if ! rsync -a --exclude /gates.sh --exclude /redis/ "$VM:/mnt/build/out-$LABEL/" ~/wafi-work/verify/build-sea/$LABEL/; then
  echo "vm.sh $LABEL: no report (the VM went away?): run it again" >&2
  exit 1
fi
cat ~/wafi-work/verify/build-sea/$LABEL/report.txt
exit $code
