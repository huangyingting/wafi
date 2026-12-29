#!/bin/bash
# On a rig proxy (2 cores x 2 threads: cpus 0-1 and 2-3): the client and
# upstream on core 0, the gateway thread alone on cpu 2 (its sibling 3 idle);
# alloc_per_request's CPU_STATS line of the gateway thread per round. With
# freq.c's clock (gcc -O2 freq.c; taskset -c 2 ./a.out) and callgrind's
# instructions per request: instructions per cycle (§26 of
# docs/performance-tuning.md). alloc_per_request finds its configuration
# under the source path it was built in: copy deploy/gateway/waf,
# third_party/coreruleset and examples/alloc_sites.toml there.
#   [BIN=./alloc_per_request] native-cpu.sh <requests> <rounds> <mode>...
# For an A/B, BIN="a b" alternates two builds round by round.
N=$1 R=$2; shift 2
BINS=${BIN:-./alloc_per_request}
for m in "$@"; do
  for r in $(seq 1 $R); do for bin in $BINS; do
    CPU_STATS=1 WARMUP=5000 UPSTREAM=nginx taskset -c 0,1 $bin $m $N > out.$$ 2>&1 &
    pid=$!
    for i in $(seq 1 200); do
      tid=$(grep -l '^gateway$' /proc/$pid/task/*/comm 2>/dev/null | head -1 | cut -d/ -f5)
      [ -n "$tid" ] && break; sleep 0.05
    done
    taskset -pc 2 $tid > /dev/null
    wait $pid
    echo "$m round $r $bin: $(grep -E '^cpu gateway|requests' out.$$ | tr '\n' ' ')"
  done; done
done
rm -f out.$$
