#!/bin/bash
# The gates of one worktree on the build VM, over SSH (the VM is in this
# machine's VNet: docs/development/build-and-rigs.md). Starts the VM if it is
# deallocated (vm-ensure.sh); vm-idle.sh deallocates it when idle.
#   vm.sh <label> <worktree> <step>...   (steps: see gates.sh)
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
rsync -a --delete --exclude /target --exclude /tools/compare/target --exclude /fuzz/target \
  "$TREE"/ "$VM:/mnt/build/src-$NAME/"
rsync -a "$CI/gates.sh" "$VM:/mnt/build/"
ssh "$VM" "source ~/.cargo/env; ulimit -n 1048576 2>/dev/null; mkdir -p /mnt/build/out-$LABEL; \
  cd /mnt/build/out-$LABEL && OUT=/mnt/build/out-$LABEL TREE=/mnt/build/src-$NAME TARGET_NAME=$NAME \
  TARGET_ROOT=/mnt/build TESTDATA=/mnt/build/testdata /mnt/build/gates.sh $LABEL $*"
mkdir -p ~/wafi-work/verify/build-sea/$LABEL
rsync -a --delete "$VM:/mnt/build/out-$LABEL/" ~/wafi-work/verify/build-sea/$LABEL/
cat ~/wafi-work/verify/build-sea/$LABEL/report.txt
