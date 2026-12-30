#!/usr/bin/env bash
# P1/P2 (docs/benchmarks/evaluation.md): SLO capacity under the production mix. For each
# engine, wrk2 replays mix.lua at rising fixed rates (coordinated omission
# corrected) until the rate cannot be held: the capacity is the highest rate
# achieved (at least 97% of it) with p99 within the SLO. Every point of the
# curve is kept: one JSON line each in $OUT/slo.jsonl, then a summary line
# (kind "capacity").
#
#   RIG=n [OUT=dir] slo.sh <engine>...      e.g. slo.sh wafi nginx wafi-waf nginx-waf
#
# SLO_MS     the p99 target (10 for plain engines, 50 for *-waf ones)
# START      first rate for plain engines (5000); WAF_START for *-waf ones (25:
#            the slowest WAFs miss a 50 ms p99 at a few hundred requests/s);
#            STEP the ratio between rates (1.25)
# SECS       each point's duration (20; wrk2 calibrates in the first seconds)
# CONNS      connections (256)
# POINTS     at most this many points an engine (unlimited: until two fail)
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
SECS=${SECS:-20} CONNS=${CONNS:-256} STEP=${STEP:-1.25}
validate_uint "$SECS" SECS
validate_uint "$CONNS" CONNS
validate_decimal "$STEP" STEP
[ -n "${SLO_MS:-}" ] && validate_uint "$SLO_MS" SLO_MS
[ -n "${START:-}" ] && validate_uint "$START" START
[ -n "${WAF_START:-}" ] && validate_uint "$WAF_START" WAF_START
[ -n "${POINTS:-}" ] && validate_uint "$POINTS" POINTS
for engine in "$@"; do validate_name "$engine" engine; done
rig_up
mkdir -p "$OUT/mix"
python3 -I "$EVAL/lib/mix.py" "$OUT/mix" --target "$TARGET" > "$OUT/mix/summary.json"
ssh -n "$CLIENT" 'mkdir -p ~/eval'
scp -q "$OUT/mix/mix.lua" "$OUT/mix/mix-h2.txt" "$CLIENT:eval/"
CPUS=$(ssh -n "$PROXY" nproc)

for engine in "$@"; do
  case $engine in *-waf) slo=${SLO_MS:-50} rate=${WAF_START:-25} ;; *) slo=${SLO_MS:-10} rate=${START:-5000} ;; esac
  use_proxy "$engine"
  best=0 fails=0 points=0
  while [ "$fails" -lt 2 ] && [ "$points" -lt "${POINTS:-1000000}" ]; do
    points=$((points + 1))
    sample_start $((SECS + 3)) "$OUT/.samples"
    printf -v wrk_cmd 'ulimit -n 1000000; wrk2 -t16 -c%q -d%qs -R%q --timeout 10s -s eval/mix.lua %q | tail -1' \
      "$CONNS" "$SECS" "$rate" "https://$TARGET/"
    m=$(ssh -n "$CLIENT" "$wrk_cmd")
    stats=$(sample_stats "$OUT/.samples" 3 $((SECS + 1)))
    line=$(echo "$m" | jq -c --argjson s "$stats" --arg e "$engine" --argjson rate "$rate" --argjson slo "$slo" --argjson cpus "$CPUS" \
      '. + $s + {kind: "point", engine: $e, rate: $rate, slo_ms: $slo,
        achieved: (.requests / .seconds | floor),
        ok: ((.requests / .seconds) >= 0.97 * $rate and .p99_us <= $slo * 1000),
        cpu_us_per_req: ($s.cpu_pct / 100 * $cpus * 1000000 / ((.requests / .seconds) + 0.001))}' 2>/dev/null)
    [ -z "$line" ] && line=$(jq -cn --arg e "$engine" --argjson rate "$rate" '{kind: "point", engine: $e, rate: $rate, ok: false, error: "no result"}')
    echo "$line" | tee -a "$OUT/slo.jsonl"
    if [ "$(echo "$line" | jq -r .ok)" = true ]; then best=$rate fails=0; else fails=$((fails + 1)); fi
    rate=$(awk -v r="$rate" -v s="$STEP" 'BEGIN { printf "%d", r * s }')
  done
  jq -cn --arg e "$engine" --argjson best "$best" --argjson slo "$slo" \
    '{kind: "capacity", engine: $e, slo_ms: $slo, capacity_rps: $best}' | tee -a "$OUT/slo.jsonl"
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
