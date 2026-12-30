#!/bin/bash
# wafi-gateway with profile-guided optimisation (docs/performance/tuning.md
# §27), built and trained natively on the machine that runs it:
#   scripts/release/pgo.sh <output binary> [work dir (default target/pgo)]
# PGO_TARGET: the target triple (default the host's; e.g. the release's
# x86_64-unknown-linux-musl, scripts/release/package-gateway.sh PGO=1). The
# instrumented binary must run here: train on each architecture.
#
# 1. an instrumented build (-Cprofile-generate) of the gateway binary;
# 2. the training run (scripts/release/pgo-train.sh);
# 3. llvm-profdata merge (rustup component llvm-tools, rustc's own LLVM);
# 4. the release build with -Cprofile-use;
# 5. with BOLT=1, BOLT on top (llvm-bolt and merge-fdata on PATH, or
#    LLVM_BOLT / MERGE_FDATA): the PGO build linked with --emit-relocs and
#    symbols, instrumented by llvm-bolt (Azure VMs have no LBR or hardware
#    counters for perf sampling), the same training, then its blocks and
#    functions laid out by that profile, and stripped.
# PGO changes only optimisation decisions (inlining, block layout, hot/cold
# splitting), never the instruction set: no target-cpu or target-feature.
# The profile is per architecture: train on each one.
set -euo pipefail
OUT=$1
REPO=$(cd "$(dirname "$0")/../.." && pwd)
W=${2:-$REPO/target/pgo}
mkdir -p "$W" && W=$(cd "$W" && pwd)
HOST=$(rustc -vV | sed -n 's/^host: //p')
TARGET=${PGO_TARGET:-$HOST}
TOOLS=$(rustc --print sysroot)/lib/rustlib/$HOST/bin
[ -x "$TOOLS/llvm-profdata" ] || rustup component add llvm-tools
FLAGS=${RUSTFLAGS:-}
cd "$REPO"
build() { # <target dir> <rustflags> <cargo args>...
  local dir=$1 flags=$2; shift 2
  CARGO_TARGET_DIR=$dir RUSTFLAGS="$FLAGS $flags" \
    cargo build --release --locked --target "$TARGET" -p wafi-gateway "$@"
}

rm -rf "$W/prof"
start=$(date +%s)
build "$W/gen" "-Cprofile-generate=$W/prof"
echo "pgo: instrumented build $(($(date +%s) - start)) s" >&2

t=$(date +%s)
"$REPO/scripts/release/pgo-train.sh" "$W/gen/$TARGET/release/wafi-gateway" "$W/prof" "$W/train"
"$TOOLS/llvm-profdata" merge -o "$W/wafi-gateway.profdata" "$W/prof"
echo "pgo: training $(($(date +%s) - t)) s, $(ls "$W/prof" | wc -l) profiles" >&2

t=$(date +%s)
rm -f "$W/use/$TARGET/release/wafi-gateway"
build "$W/use" "-Cprofile-use=$W/wafi-gateway.profdata" 2>&1 | tee "$W/use.log" |
  grep -E '^(warning|error)' | grep -vE 'generated [0-9]+ warning' || true
# A profile that does not fit the code (another commit, other flags) shows
# as "hash mismatch" / "control flow change" warnings, or none applied.
echo "pgo: optimised build $(($(date +%s) - t)) s; $(grep -ciE 'hash mismatch|control flow change|profile data may' "$W/use.log" || true) profile warnings ($W/use.log)" >&2
if [ "${BOLT:-0}" != 1 ]; then
  install -m 0755 "$W/use/$TARGET/release/wafi-gateway" "$OUT"
  echo "pgo: $OUT, $(($(date +%s) - start)) s in all" >&2
  exit 0
fi

BOLTX=${LLVM_BOLT:-llvm-bolt} MERGE=${MERGE_FDATA:-merge-fdata}
t=$(date +%s)
# The same code as the PGO build (identical .text), with relocations kept
# for BOLT; -Cstrip=none comes after cargo's -Cstrip=symbols.
build "$W/relocs" "-Cprofile-use=$W/wafi-gateway.profdata -Clink-arg=-Wl,--emit-relocs -Cstrip=none" 2>&1 |
  grep -E '^error' || true
R=$W/relocs/$TARGET/release/wafi-gateway
rm -rf "$W/bolt" && mkdir -p "$W/bolt"
"$BOLTX" "$R" -instrument -o "$W/bolt/wafi-gateway.inst" --instrumentation-file="$W/bolt/prof" \
  --instrumentation-file-append-pid > "$W/bolt/instrument.log" 2>&1
"$REPO/scripts/release/pgo-train.sh" "$W/bolt/wafi-gateway.inst" "$W/bolt/unused" "$W/bolt/train"
"$MERGE" "$W"/bolt/prof.*.fdata > "$W/bolt/merged.fdata" 2> /dev/null
"$BOLTX" "$R" -o "$W/bolt/wafi-gateway" -data="$W/bolt/merged.fdata" -reorder-blocks=ext-tsp \
  -reorder-functions=cdsort -split-functions -split-all-cold -split-eh -icf=all -use-gnu-stack \
  -dyno-stats > "$W/bolt/optimize.log" 2>&1
grep -E 'have non-empty execution profile' "$W/bolt/optimize.log" >&2 || true
strip -o "$OUT" "$W/bolt/wafi-gateway"
echo "pgo: BOLT $(($(date +%s) - t)) s ($W/bolt/*.log)" >&2
echo "pgo: $OUT, $(($(date +%s) - start)) s in all" >&2
