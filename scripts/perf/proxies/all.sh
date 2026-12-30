#!/usr/bin/env bash
# The whole proxy comparison (docs/benchmarks/proxy-cases.md), from nothing to the
# report:
#   1. a rig per engine (up.sh; 2 wafi, 3 nginx, 4 HAProxy, 5 Envoy, 6 Caddy)
#      and their software (setup.sh);
#   2. every category, all rigs at once (campaign.sh);
#   3. WAF accuracy (accuracy.sh), each WAF against the CRS corpus of the
#      version it loads, then the attacks (attack.sh), all rigs at once;
#   4. the tables (report.py: <out dir>/report.md);
#   5. the rigs deleted, unless KEEP=1.
#
#   all.sh <wafi-gateway binary> <out dir> [step...]
#
# Steps: up setup campaign accuracy attack report down (the default: all).
# Spot capacity: five rigs are 5 x (4 + 16 + 8) = 140 vCPUs.
# RIG_ENGINES: which rig runs which engines ("2:wafi 3:nginx 4:haproxy
# 5:envoy 6:caddy"; "7:wafi,nginx": both on rig 7, one after the other).
#
# SMOKE=1: the whole comparison for seconds on ONE rig that exists (RIG, a
# leased one: scripts/dev/rig-lease.sh), to prove the scripts work, not to
# measure: ENGINES ("wafi nginx") all on that rig, steps setup campaign
# accuracy attack report (no up or down: the rig is the pool's), every
# workload for 3 s, 6 corpus files, 4 attacks of 12 s (run.sh, accuracy.sh,
# attack.sh say how). The report says so at its top. About 10 minutes.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
BIN=$1 OUT=$2; shift 2
STEPS=("$@")
if [ "${SMOKE:-}" = 1 ]; then
  export SMOKE
  [[ "${RIG:-}" =~ ^[0-9]+$ ]] || { echo "SMOKE=1 runs on one rig: set RIG (a leased one)" >&2; exit 2; }
  ENGINES=${ENGINES:-wafi nginx}
  [[ "$ENGINES" =~ ^[a-z0-9\ -]+$ ]] || { echo "invalid ENGINES: $ENGINES" >&2; exit 2; }
  RIG_ENGINES=${RIG_ENGINES:-$RIG:${ENGINES// /,}}
  [ ${#STEPS[@]} -eq 0 ] && STEPS=(setup campaign accuracy attack report)
fi
[ ${#STEPS[@]} -eq 0 ] && STEPS=(up setup campaign accuracy attack report down)
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
export RIG_ENGINES=${RIG_ENGINES:-2:wafi 3:nginx 4:haproxy 5:envoy 6:caddy}
declare -A ENGINE=()
for pair in $RIG_ENGINES; do
  [[ "$pair" =~ ^[0-9]+:[a-z0-9,-]+$ ]] || { echo "invalid RIG_ENGINES: $pair" >&2; exit 2; }
  ENGINE[${pair%%:*}]=${pair#*:}
done
RIGS=("${!ENGINE[@]}")
has() { local s; for s in "${STEPS[@]}"; do [ "$s" = "$1" ] && return 0; done; return 1; }
each() { # run "$@" with RIG set, for every rig at once; logs in $OUT/<step>-rig<n>.log
  local step=$1 pids=() rig failed=; shift
  for rig in "${RIGS[@]}"; do RIG=$rig "$@" "$rig" > "$OUT/$step-rig$rig.log" 2>&1 & pids+=($!); done
  for i in "${!pids[@]}"; do wait "${pids[$i]}" || failed+=" ${RIGS[$i]}"; done
  [ -z "$failed" ] || { echo "$step failed on rig$failed: $OUT/$step-rig<n>.log"; return 1; }
}

# The CRS regression corpus at a CRS version: <dir>/tests/regression/tests.
corpus() { # version (e.g. 4.32.0) -> path
  local crs=$REPO/crates/wafi-modsec/test-rules/crs dir=$HOME/wafi-work/testdata/crs-v$1
  if [ ! -d "$dir/tests/regression/tests" ]; then
    [ -d "$crs/.git" ] || git clone -q https://github.com/coreruleset/coreruleset.git "$crs" >&2
    git -C "$crs" fetch -q --tags origin
    mkdir -p "$dir" && git -C "$crs" archive "v$1" tests/regression/tests | tar -x -C "$dir"
  fi
  echo "$dir/tests/regression/tests"
}

# A rig that is not up or not set up would measure nothing, or the wrong build.
has up && { echo "== up"; each up bash -c '"$0/up.sh"' "$HERE" || exit 1; }
has setup && { echo "== setup"; each setup bash -c '"$0/setup.sh" "$1"' "$HERE" "$BIN" || exit 1; }
has campaign && { echo "== campaign"; "$HERE/campaign.sh" "$OUT"; }
if has accuracy || has attack; then
  echo "== accuracy, attacks"
  ours=$(head -1 "$REPO/third_party/coreruleset/VERSION" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
  for rig in "${RIGS[@]}"; do
    (
      for e in ${ENGINE[$rig]//,/ }; do
        if has accuracy && [ "$e" != haproxy ]; then
          version=$ours
          if [ "$e" = envoy ]; then # coraza-proxy-wasm carries its own CRS
            v=$(ssh -n "azureuser@10.0.0.${rig}0" "grep -aoE 'crs_setup_version=[0-9]+' /opt/bench/coraza-proxy-wasm.wasm | head -1")
            v=${v#*=}; version=$((v / 1000)).$((v / 10 % 100)).$((v % 10))
          fi
          RIG=$rig "$HERE/accuracy.sh" "$OUT/acc-$e" "$(corpus "$version")" "$e" > "$OUT/acc-$e.log" 2>&1
        fi
      done
      has attack && RIG=$rig "$HERE/attack.sh" "$OUT/attack-rig$rig.jsonl" ${ENGINE[$rig]//,/ } > "$OUT/attack-rig$rig.log" 2>&1
    ) &
  done
  wait
fi
if has report; then
  {
    [ "${SMOKE:-}" = 1 ] && printf '> **Smoke run (SMOKE=1):** every workload for seconds, to prove the scripts work. These numbers are not measurements.\n\n'
    python3 -I "$HERE/report.py" "$OUT"
  } > "$OUT/report.md"
  for f in "$OUT"/acc-*/summary.txt; do [ -f "$f" ] && { echo; echo '```'; cat "$f"; echo '```'; } >> "$OUT/report.md"; done
  echo "report: $OUT/report.md"
fi
[ "${KEEP:-}" = 1 ] || ! has down || { echo "== down"; each down bash -c '"$0/up.sh" down' "$HERE"; }
