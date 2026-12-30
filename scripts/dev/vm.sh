#!/bin/bash
# The gates of one worktree on a build VM, over SSH (the VMs are in this
# machine's VNet: docs/development/build-and-rigs.md). Starts the VM if it is
# deallocated (vm-ensure.sh); vm-idle.sh deallocates it when idle.
#   vm.sh [--vm <n>|any] <label> <worktree> [step]...
#       (steps: see gates.sh; none: all of test suites crs e2e clippy fmt)
# Exits 0 when every step passed.
# --vm (or BUILD_VM_N) names the build VM, 1 by default (vm-select.sh);
# "any" takes the first free gate slot of BUILD_VMS ("1 2"), trying first
# the VM this tree's last gate ran on (its builds are warm there).
# The tree goes to /mnt/build/src-<name> by rsync (mtimes kept: cargo's
# freshness holds), builds land in /mnt/build/target-<name>; <name> is the
# worktree's (wt-mem -> mem, the main tree -> main), so a worker's builds
# stay warm and two trees never share artifacts. The report and logs come
# back to ~/wafi-work/verify/<VM name>/<label>/ (build-sea, build-sea-2).
set -uo pipefail
CI=$(cd "$(dirname "$0")" && pwd)
STATE=${WAFI_CI_STATE:-$HOME/wafi-work/ci} # leases, activity marks, logs (not in the repo)
mkdir -p "$STATE"
VMS=${BUILD_VM_N:-1}
if [ "${1:-}" = --vm ]; then VMS=$2; shift 2; fi
LABEL=$1 TREE=$(cd "$2" && pwd); shift 2
NAME=$(basename "$TREE"); NAME=${NAME#wt-}; [ "$TREE" = "$HOME/Fleet" ] && NAME=main
if [ "$VMS" = any ]; then
  last=$(cat "$STATE/vm-last-$NAME" 2>/dev/null)
  VMS=$last
  for n in ${BUILD_VMS:-1 2}; do [ "$n" = "$last" ] || VMS="$VMS $n"; done
fi
# At most VM_SLOTS (2) gates run at once on a VM; the rest wait their turn
# here. Five at once took a VM to load 230 and each gate three times as
# long. A slot is a lock file of the VM (vm-select.sh's VM_STATE) held
# (flock) until this script exits.
SLOTS=${VM_SLOTS:-2} waited=0
while :; do
  for n in $VMS; do
    BUILD_VM_N=$n
    source "$CI/vm-select.sh"
    for i in $(seq 1 "$SLOTS"); do
      exec {slot}>"$VM_STATE/vm-slot.$i"
      flock -n "$slot" && break 3
      exec {slot}>&-
    done
  done
  [ $waited = 0 ] && echo "vm.sh $LABEL: $SLOTS gates running on build VM(s) $VMS, waiting for a slot ($(date +%T))"
  waited=1; sleep 20
done
export BUILD_VM_N # vm-ensure.sh's VM
echo "$VM_N" > "$STATE/vm-last-$NAME"
[ $waited = 1 ] || [ "$VMS" != "$VM_N" ] && echo "vm.sh $LABEL: $VM_NAME slot $i ($(date +%T))"
mkdir -p "$VM_STATE/active"; touch "$VM_STATE/active/$LABEL.$$"
trap 'rm -f "$VM_STATE/active/$LABEL.$$"; date +%s > "$VM_STATE/last-active"' EXIT
# One gate at a time per tree: two runs of the same tree share
# /mnt/build/src-<name>, and the second rsync changed the first's sources
# under its build (2026-12-30: suites/crs/clippy of one run compiled a mix).
exec {tree_lock}>"$VM_STATE/vm-tree-$NAME.lock"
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
REPORT=$HOME/wafi-work/verify/$VM_NAME/$LABEL
rm -rf "$REPORT" && mkdir -p "$REPORT"
if ! rsync -a --exclude /gates.sh --exclude /redis/ "$VM:/mnt/build/out-$LABEL/" "$REPORT/"; then
  echo "vm.sh $LABEL: no report (the VM went away?): run it again" >&2
  exit 1
fi
cat "$REPORT/report.txt"
exit $code
