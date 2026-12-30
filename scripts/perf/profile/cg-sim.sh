#!/bin/bash
# On the build VM: callgrind with cache and branch simulation over
# alloc_per_request, two request counts per mode, threads apart; then
# scripts/perf/profile/cg_costs.py on the gateway thread's two files (the one
# with wafi_core functions and the most instructions). Azure VMs expose no
# hardware counters, so misses are simulated (docs/performance/tuning.md §26).
#   cg-sim.sh <src dir> <out dir> <small> <large> <mode>...
set -euo pipefail
SRC=$1 OUT=$2 SMALL=$3 LARGE=$4; shift 4
source ~/.cargo/env
export CARGO_TARGET_DIR=/mnt/build/target-cpumeasure
cd "$SRC"
cargo build -q --release -p wafi-gateway --example alloc_per_request --config profile.release.strip=false --config 'profile.release.debug="line-tables-only"' 2>&1 | tail -3
BIN=$CARGO_TARGET_DIR/release/examples/alloc_per_request
mkdir -p "$OUT"; cp "$BIN" "$OUT/alloc_per_request"
# Ice Lake server (Xeon 8370C): L1I 32K 8-way, L1D 48K 12-way, L2 1.25M
# 20-way as the last level the simulator has.
SIM="--cache-sim=yes --branch-sim=yes --I1=32768,8,64 --D1=49152,12,64 --LL=1310720,20,64"
for m in "$@"; do
  for n in $SMALL $LARGE; do
    WARMUP=300 UPSTREAM=nginx valgrind --tool=callgrind --separate-threads=yes --dump-instr=yes $SIM \
      --callgrind-out-file="$OUT/$m-$n.out" "$BIN" "$m" "$n" > "$OUT/$m-$n.log" 2>&1 &
  done
done
wait
ls "$OUT" | head -50
