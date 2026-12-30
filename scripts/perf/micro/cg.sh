#!/bin/bash
# Callgrind instructions per iteration of tools/compare benchmarks of a
# worktree, on the build VM (portable path, --features soft, as
# scripts/perf/micro/callgrind-check.sh):
#   cg.sh <label> <worktree> <bench> "<group/fn>|<iters>" ...
set -euo pipefail
VM=${BUILD_VM:-azureuser@10.0.0.5}
CI=$(cd "$(dirname "$0")/../../dev" && pwd) # vm-ensure.sh
STATE=${WAFI_CI_STATE:-$HOME/wafi-work/ci} # leases, activity marks, logs (not in the repo)
mkdir -p "$STATE"
LABEL=$1 TREE=$2 BENCH=$3; shift 3
mkdir -p "$STATE/active"; touch "$STATE/active/cg-$LABEL.$$"; trap 'rm -f "$STATE/active/cg-$LABEL.$$"; date +%s > "$STATE/last-active"' EXIT
"$CI/vm-ensure.sh" >/dev/null
rsync -a --delete --exclude /target --exclude /tools/compare/target --exclude /fuzz/target \
  "$TREE"/ "$VM:/mnt/build/src-cg-$LABEL/"
printf -v cases '%q ' "$@"
ssh "$VM" "source ~/.cargo/env; cd /mnt/build/src-cg-$LABEL/tools/compare && export CARGO_TARGET_DIR=/mnt/build/target-cg-$LABEL WAFI_SIMD=portable
cargo bench --features soft --no-run -q --bench $BENCH 2>/dev/null
bin=\$(cargo bench --features soft --no-run --bench $BENCH 2>&1 | sed -n -E 's|.*Executable benches/.*\((.*)\)\$|\1|p')
count() { out=\$(mktemp); WAFI_BENCH_ITERS=\$2 valgrind --tool=callgrind --callgrind-out-file=\$out \$bin --bench \"\$1\" >/dev/null 2>&1; awk '/^summary:/ {print \$2}' \$out; rm -f \$out; }
for c in $cases; do f=\${c%|*} n=\${c##*|}; a=\$(count \"\$f\" \$n); b=\$(count \"\$f\" \$((2*n))); printf '%-70s %10d\n' \"\$f\" \$(((b-a)/n)); done"
