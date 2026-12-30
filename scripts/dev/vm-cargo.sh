#!/bin/bash
# Any cargo command for a worktree, run on the build VM (starting it if
# need be), with the worktree's own target directory there (see vm.sh).
#   vm-cargo.sh <worktree> [--fetch <path in target dir>]... -- <cargo args>
# --fetch copies artifacts back to ~/wafi-work/verify/build-sea/bin/<name>/,
# e.g. --fetch release/wafi-gateway -- build --release -p wafi-gateway
# Output streams as it runs; the exit status is cargo's.
set -uo pipefail
CI=$(cd "$(dirname "$0")" && pwd)
STATE=${WAFI_CI_STATE:-$HOME/wafi-work/ci} # leases, activity marks, logs (not in the repo)
mkdir -p "$STATE"
VM=${BUILD_VM:-azureuser@10.0.0.5}
TREE=$(cd "$1" && pwd); shift
NAME=$(basename "$TREE"); NAME=${NAME#wt-}; [ "$TREE" = "$HOME/Fleet" ] && NAME=main
FETCH=()
while [ $# -gt 0 ] && [ "$1" != -- ]; do
  case $1 in --fetch) FETCH+=("$2"); shift 2 ;; *) echo "unknown option $1" >&2; exit 2 ;; esac
done
[ "${1:-}" = -- ] && shift
mkdir -p "$STATE/active"; touch "$STATE/active/cargo-$NAME.$$"; trap 'rm -f "$STATE/active/cargo-$NAME.$$"; date +%s > "$STATE/last-active"' EXIT
"$CI/vm-ensure.sh" || exit 1
rsync -a --delete --exclude /target --exclude /tools/compare/target --exclude /fuzz/target \
  "$TREE"/ "$VM:/mnt/build/src-$NAME/"
args=$(printf '%q ' "$@")
ssh "$VM" "source ~/.cargo/env; ulimit -n 1048576 2>/dev/null; cd /mnt/build/src-$NAME && \
  CARGO_TARGET_DIR=/mnt/build/target-$NAME WAFI_TEST_DATA=/mnt/build/testdata cargo $args"
status=$?
if [ ${#FETCH[@]} -gt 0 ]; then
  mkdir -p ~/wafi-work/verify/build-sea/bin/$NAME
  for f in "${FETCH[@]}"; do rsync -a "$VM:/mnt/build/target-$NAME/$f" ~/wafi-work/verify/build-sea/bin/$NAME/; done
  echo "fetched to ~/wafi-work/verify/build-sea/bin/$NAME/" >&2
fi
exit $status
