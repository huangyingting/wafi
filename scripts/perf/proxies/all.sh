#!/usr/bin/env bash
# The whole proxy comparison (docs/benchmarks/proxy-cases.md) on one rig,
# from nothing to the report, as a rig job:
#   scripts/dev/machine run --class rig --priority measure --results proxies \
#     -- scripts/perf/proxies/all.sh proxies [step...]
#   scripts/dev/machine fetch <job id>        # proxies/report.md and the results
#
#   1. setup: the rig's software (setup.sh) with the wafi-gateway binary
#      WAFI_BIN, by default this tree's, built here in release;
#   2. campaign: every engine through every category (campaign.sh);
#   3. accuracy: each WAF against the CRS corpus of the version it loads
#      (accuracy.sh); attack: the attacks (attack.sh);
#   4. report: the tables (report.py: <out dir>/report.md).
#
#   all.sh <out dir> [step...]   (steps: setup campaign accuracy attack report; default all)
#
# ENGINES: "wafi nginx haproxy envoy caddy" by default, one after another on
# this rig (one rig's hosts for every engine: like is compared with like).
# The rig is deleted when the job ends (rigs default to --down).
#
# SMOKE=1: the whole comparison for seconds, to prove the scripts work, not
# to measure: ENGINES "wafi nginx", every workload for 3 s, 6 corpus files,
# 4 attacks of 12 s (run.sh, accuracy.sh, attack.sh say how). The report
# says so at its top. About 10 minutes, and the build.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
OUT=${1:?usage: all.sh <out dir> [step...]}; shift
STEPS=("$@")
source "$HERE/hosts.sh"
if [ "${SMOKE:-}" = 1 ]; then
  export SMOKE
  ENGINES=${ENGINES:-wafi nginx}
fi
export ENGINES=${ENGINES:-wafi nginx haproxy envoy caddy}
[[ "$ENGINES" =~ ^[a-z0-9\ -]+$ ]] || { echo "invalid ENGINES: $ENGINES" >&2; exit 2; }
[ ${#STEPS[@]} -eq 0 ] && STEPS=(setup campaign accuracy attack report)
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
has() { local s; for s in "${STEPS[@]}"; do [ "$s" = "$1" ] && return 0; done; return 1; }

# The CRS regression corpus at a CRS version: <dir>/tests/regression/tests.
corpus() { # version (e.g. 4.32.0) -> path
  local crs=$REPO/crates/wafi-modsec/test-rules/crs dir=${WAFI_TEST_DATA:-$HOME/wafi-work/testdata}/crs-v$1
  if [ ! -d "$dir/tests/regression/tests" ]; then
    [ -d "$crs/.git" ] || git clone -q https://github.com/coreruleset/coreruleset.git "$crs" >&2
    git -C "$crs" fetch -q --tags origin
    mkdir -p "$dir" && git -C "$crs" archive "v$1" tests/regression/tests | tar -x -C "$dir"
  fi
  echo "$dir/tests/regression/tests"
}

# A rig that is not set up would measure nothing, or the wrong build.
if has setup; then
  echo "== setup"
  BIN=${WAFI_BIN:-}
  if [ -z "$BIN" ]; then
    (cd "$REPO" && cargo build --release -q -p wafi-gateway) || { echo "build failed" >&2; exit 1; }
    BIN=${CARGO_TARGET_DIR:-$REPO/target}/release/wafi-gateway
  fi
  "$HERE/setup.sh" "$BIN" > "$OUT/setup.log" 2>&1 || { echo "setup failed: $OUT/setup.log"; tail -5 "$OUT/setup.log"; exit 1; }
fi
has campaign && { echo "== campaign"; "$HERE/campaign.sh" "$OUT"; }
if has accuracy; then
  echo "== accuracy"
  ours=$(head -1 "$REPO/third_party/coreruleset/VERSION" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
  for e in $ENGINES; do
    [ "$e" != haproxy ] || continue
    version=$ours
    if [ "$e" = envoy ]; then # coraza-proxy-wasm carries its own CRS
      v=$(ssh -n "$PROXY" "grep -aoE 'crs_setup_version=[0-9]+' /opt/bench/coraza-proxy-wasm.wasm | head -1")
      v=${v#*=}; version=$((v / 1000)).$((v / 10 % 100)).$((v % 10))
    fi
    "$HERE/accuracy.sh" "$OUT/acc-$e" "$(corpus "$version")" "$e" > "$OUT/acc-$e.log" 2>&1
  done
fi
# shellcheck disable=SC2086 # one engine a word
has attack && { echo "== attack"; "$HERE/attack.sh" "$OUT/attack.jsonl" $ENGINES > "$OUT/attack.log" 2>&1; }
if has report; then
  {
    [ "${SMOKE:-}" = 1 ] && printf '> **Smoke run (SMOKE=1):** every workload for seconds, to prove the scripts work. These numbers are not measurements.\n\n'
    python3 -I "$HERE/report.py" "$OUT"
  } > "$OUT/report.md"
  for f in "$OUT"/acc-*/summary.txt; do [ -f "$f" ] && { echo; echo '```'; cat "$f"; echo '```'; } >> "$OUT/report.md"; done
  echo "report: $OUT/report.md"
fi
