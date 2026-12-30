#!/usr/bin/env bash
# P1/P2 over HTTP/2 (docs/benchmarks/evaluation.md): SLO capacity under the production
# mix's GET requests (mix-h2.txt: page views and static assets; h2load sends
# no per-request bodies), at rising fixed rates: CLIENTS (64) connections,
# STREAMS (10) streams each, every client at rate/CLIENTS requests a second.
# h2load's per-request log gives the latency percentiles. The capacity is
# the highest rate achieved (97% of it) with p99 within the SLO (SLO_MS: 10
# plain, 50 with a WAF). One JSON line per point in $OUT/h2mix.jsonl, then a
# summary line (kind "capacity"). POINTS: at most this many points an engine
# (unlimited: until two fail).
#
#   RIG=n [OUT=dir] h2mix.sh <engine>...
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
SECS=${SECS:-20} CLIENTS=${CLIENTS:-64} STREAMS=${STREAMS:-10} STEP=${STEP:-1.25}
for v in "$SECS" "$CLIENTS" "$STREAMS"; do validate_uint "$v" number; done
validate_decimal "$STEP" STEP
[ -n "${SLO_MS:-}" ] && validate_uint "$SLO_MS" SLO_MS
[ -n "${POINTS:-}" ] && validate_uint "$POINTS" POINTS
for engine in "$@"; do validate_name "$engine" engine; done
rig_up
mkdir -p "$OUT/mix"
[ -f "$OUT/mix/mix-h2.txt" ] || python3 -I "$EVAL/lib/mix.py" "$OUT/mix" --target "$TARGET" > "$OUT/mix/summary.json"
ssh -n "$CLIENT" 'mkdir -p ~/eval'
scp -q "$OUT/mix/mix-h2.txt" "$EVAL/perf/h2stat.py" "${CLIENT}:eval/"
CPUS=$(ssh -n "$PROXY" nproc)

for engine in "$@"; do
  case $engine in *-waf) slo=${SLO_MS:-50} rate=${WAF_START:-500} ;; *) slo=${SLO_MS:-10} rate=${START:-5000} ;; esac
  use_proxy "$engine"
  best=0 fails=0 points=0
  while [ "$fails" -lt 2 ] && [ "$points" -lt "${POINTS:-1000000}" ]; do
    points=$((points + 1))
    per=$(( (rate + CLIENTS - 1) / CLIENTS ))
    sample_start $((SECS + 3)) "$OUT/.samples"
    # Percentiles from h2load's per-request log (h2stat.py).
    printf -v cmd 'ulimit -n 1000000; rm -f /tmp/h2mix.log; h2load -c %q -m %q --rps %q -D %q -t 8 -i eval/mix-h2.txt --log-file /tmp/h2mix.log > /tmp/h2mix.out 2>&1; python3 -I eval/h2stat.py /tmp/h2mix.out /tmp/h2mix.log %q' \
      "$CLIENTS" "$STREAMS" "$per" "$SECS" "$SECS"
    m=$(ssh -n "$CLIENT" "$cmd")
    stats=$(sample_stats "$OUT/.samples" 3 $((SECS + 1)))
    line=$(echo "$m" | jq -c --argjson s "$stats" --arg e "$engine" --argjson rate "$rate" --argjson slo "$slo" --argjson cpus "$CPUS" \
      '. + $s + {kind: "point", engine: $e, rate: $rate, slo_ms: $slo, achieved: .rps,
        ok: (.rps >= 0.97 * $rate and .p99_us <= $slo * 1000 and .errors <= .requests * 0.001),
        cpu_us_per_req: ($s.cpu_pct / 100 * $cpus * 1000000 / (.rps + 0.001))}' 2>/dev/null)
    [ -z "$line" ] && line=$(jq -cn --arg e "$engine" --argjson rate "$rate" '{kind: "point", engine: $e, rate: $rate, ok: false, error: "no result"}')
    echo "$line" | tee -a "$OUT/h2mix.jsonl"
    if [ "$(echo "$line" | jq -r .ok)" = true ]; then best=$rate fails=0; else fails=$((fails + 1)); fi
    rate=$(awk -v r="$rate" -v s="$STEP" 'BEGIN { printf "%d", r * s }')
  done
  jq -cn --arg e "$engine" --argjson best "$best" --argjson slo "$slo" \
    '{kind: "capacity", engine: $e, slo_ms: $slo, capacity_rps: $best}' | tee -a "$OUT/h2mix.jsonl"
done
rm -f "$OUT/.samples"
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
