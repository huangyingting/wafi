#!/usr/bin/env bash
# O4 (docs/benchmarks/evaluation.md): a soak. For each engine (the run's SOAK_ENGINES:
# wafi and nginx by default, an hour each), the production mix (mix.lua) at
# 70% of the engine's own SLO capacity (from $OUT/slo.jsonl; RATE, 30000,
# when there is none) for MINUTES (60), one wrk2 run a minute: each minute's
# p99, the rate held, errors (socket errors and non-2xx/3xx answers, each
# counted too), and the proxy's resident memory, open file
# descriptors and CPU. Drift: the last ten minutes against the first ten
# (p99 median, memory, descriptors). One JSON line a minute (kind
# "soak_minute") and a summary per engine (kind "soak") in $OUT/soak.jsonl.
#
#   [RIG=7] [OUT=dir] soak.sh <engine>...
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
MINUTES=${MINUTES:-60} CONNS=${CONNS:-256}
validate_uint "$MINUTES" MINUTES
validate_uint "$CONNS" CONNS
[ -n "${RATE:-}" ] && validate_uint "$RATE" RATE
for engine in "$@"; do validate_name "$engine" engine; done
rig_up
mkdir -p "$OUT/mix"
[ -f "$OUT/mix/mix.lua" ] || python3 -I "$EVAL/lib/mix.py" "$OUT/mix" --target "$TARGET" > "$OUT/mix/summary.json"
ssh -n "$CLIENT" 'mkdir -p ~/eval'
scp -q "$OUT/mix/mix.lua" "${CLIENT}:eval/"
# The engine's processes: their memory and open descriptors together.
usage='pids=$(pgrep -d " " -f "wafi-gateway serve|nginx: |haproxy|envoy -c|caddy run"); rss=0; fds=0
  for p in $pids; do r=$(awk "/^VmRSS/ { print \$2 }" /proc/$p/status 2>/dev/null); rss=$((rss + ${r:-0}));
    fds=$((fds + $(sudo ls /proc/$p/fd 2>/dev/null | wc -l))); done; echo "$rss $fds"'

for engine in "$@"; do
  cap=$(jq -s --arg e "$engine" '[.[] | select(.kind == "capacity" and .engine == $e) | .capacity_rps] | last // empty' "$OUT/slo.jsonl" 2>/dev/null)
  rate=${RATE:-$([ -n "$cap" ] && echo $((cap * 7 / 10)) || echo 30000)}
  use_proxy "$engine"
  for m in $(seq "$MINUTES"); do
    sample_start 60 "$OUT/.samples"
    printf -v cmd 'ulimit -n 1000000; wrk2 -t16 -c%q -d60s -R%q --timeout 10s -s eval/mix.lua %q | tail -1' \
      "$CONNS" "$rate" "https://$TARGET/"
    r=$(ssh -n "$CLIENT" "$cmd")
    stats=$(sample_stats "$OUT/.samples" 3 58)
    read -r rss fds <<< "$(ssh -n "$PROXY" "$usage")"
    echo "$r" | jq -c --argjson s "$stats" --arg e "$engine" --argjson m "$m" --argjson rate "$rate" \
      --argjson rss "${rss:-0}" --argjson fds "${fds:-0}" \
      '{kind: "soak_minute", engine: $e, minute: $m, rate: $rate, achieved: (.requests / .seconds | floor),
        errors: (.errors + .non2xx), socket_errors: .errors, non2xx, p99_us, rss_kib: $rss, fds: $fds, cpu_pct: $s.cpu_pct}' 2>/dev/null \
      || jq -cn --arg e "$engine" --argjson m "$m" '{kind: "soak_minute", engine: $e, minute: $m, error: "no result"}'
  done | tee -a "$OUT/soak.jsonl" | tail -1
  jq -cs --arg e "$engine" '
    [.[] | select(.kind == "soak_minute" and .engine == $e and .p99_us)] as $m |
    def med: sort | .[length / 2 | floor];
    ($m[:10]) as $a | ($m[-10:]) as $b |
    {kind: "soak", engine: $e, minutes: ($m | length), rate: ($m[0].rate),
     p99_first10_ms: (($a | map(.p99_us) | med) / 1000), p99_last10_ms: (($b | map(.p99_us) | med) / 1000),
     rss_first_mib: (($a[0].rss_kib) / 1024 | round), rss_last_mib: (($b[-1].rss_kib) / 1024 | round),
     fds_first: $a[0].fds, fds_last: $b[-1].fds, errors: ($m | map(.errors) | add),
     socket_errors: ($m | map(.socket_errors) | add), non2xx: ($m | map(.non2xx) | add),
     requests: ($m | map(.achieved * 60) | add),
     held_pct: (($m | map(.achieved) | add) * 100 / (($m | length) * $m[0].rate) | floor)}' \
    "$OUT/soak.jsonl" | tee -a "$OUT/soak.jsonl"
done
rm -f "$OUT/.samples"
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
