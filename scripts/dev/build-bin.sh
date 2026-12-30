#!/bin/bash
# Release wafi-gateway of a worktree, built on a build VM (BUILD_VM_N,
# vm-select.sh; default 1):
#   build-bin.sh <label> <worktree> <output path>
set -euo pipefail
CI=$(cd "$(dirname "$0")" && pwd)
source "$CI/vm-select.sh"
LABEL=$1 TREE=$2 OUTBIN=$3
# Busy while it builds (vm-idle.sh), and the VM started if deallocated.
touch "$VM_STATE/active/bin-$LABEL.$$"
trap 'rm -f "$VM_STATE/active/bin-$LABEL.$$"; date +%s > "$VM_STATE/last-active"' EXIT
"$CI/vm-ensure.sh"
rsync -a --delete --exclude /target --exclude /tools/compare/target --exclude /fuzz/target \
  "$TREE"/ "$VM:/mnt/build/src-$LABEL/"
ssh "$VM" "source ~/.cargo/env; cd /mnt/build/src-$LABEL && CARGO_TARGET_DIR=/mnt/build/target-$LABEL \
  cargo build --release -q -p wafi-gateway 2>&1 | tail -5"
scp -q "$VM:/mnt/build/target-$LABEL/release/wafi-gateway" "$OUTBIN"
ls -la "$OUTBIN"
