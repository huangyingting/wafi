#!/bin/bash
# Callgrind instructions per iteration of tools/compare benchmarks of this
# tree (portable path, --features soft, as scripts/perf/micro/callgrind-check.sh),
# here or on a build machine:
#   cg.sh <bench> "<group/fn>|<iters>" ...
#   scripts/dev/machine run --class build -- scripts/perf/micro/cg.sh <bench> "<group/fn>|<iters>" ...
set -euo pipefail
BENCH=$1; shift
cd "$(dirname "$0")/../../../tools/compare"
export WAFI_SIMD=portable
cargo bench --features soft --no-run -q --bench "$BENCH" 2>/dev/null
bin=$(cargo bench --features soft --no-run --bench "$BENCH" 2>&1 | sed -n -E 's|.*Executable benches/.*\((.*)\)$|\1|p')
count() { # filter, iterations
  local out; out=$(mktemp)
  WAFI_BENCH_ITERS=$2 valgrind --tool=callgrind --callgrind-out-file="$out" "$bin" --bench "$1" >/dev/null 2>&1
  awk '/^summary:/ {print $2}' "$out"; rm -f "$out"
}
for c in "$@"; do
  f=${c%|*} n=${c##*|}
  a=$(count "$f" "$n"); b=$(count "$f" $((2 * n)))
  printf '%-70s %10d\n' "$f" $(((b - a) / n))
done
