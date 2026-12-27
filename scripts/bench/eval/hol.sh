#!/usr/bin/env bash
# P3 (docs/evaluation.md): head-of-line isolation. Small requests at a fixed
# rate (wrk2, GET /1k, all through the WAF) alone, then while a few
# connections keep sending large bodies the WAF must read (64 KiB JSON, or
# 1 MiB uploads): the small requests' p99 should not follow the large ones.
# One JSON line per engine and case in $OUT/hol.jsonl.
#
#   [RIG=7] [OUT=dir] hol.sh <engine>...       e.g. hol.sh wafi-waf nginx-waf
#
# RATE   the small requests' rate (200/s: within every WAF's capacity with
#        half its cores busy)
# HEAVY  the large requests (load.sh kind and size: "json 65536")
# HEAVY_CONNS  their connections (2: half the proxy's 4 cores)
set -uo pipefail
source "$(dirname "$0")/env.sh"
RATE=${RATE:-200} HEAVY=${HEAVY:-json 65536} HEAVY_CONNS=${HEAVY_CONNS:-2} SECS=${SECS:-30}
rig_up
push_client
for engine in "$@"; do
  use_proxy "$engine"
  for case_ in alone loaded; do
    heavy_pid=
    if [ "$case_" = loaded ]; then
      ssh -n "$CLIENT" "TARGET=$TARGET SECS=$((SECS + 15)) THREADS=$HEAVY_CONNS bench/load.sh heavy $HEAVY $HEAVY_CONNS" > "$OUT/.heavy" &
      heavy_pid=$!
      sleep 8
    fi
    probe=$(ssh -n "$CLIENT" "TARGET=$TARGET SECS=$SECS bench/load.sh small rate /1k $RATE")
    [ -n "$heavy_pid" ] && wait "$heavy_pid"
    heavy=$(cat "$OUT/.heavy" 2>/dev/null || echo '{}'); [ "$case_" = alone ] && heavy='{}'
    echo "$probe" | jq -c --arg e "$engine" --arg c "$case_" --argjson h "${heavy:-{\}}" --arg heavy "$HEAVY" \
      '{kind: "hol", engine: $e, case: $c, heavy: $heavy, rate: .n, achieved: .rps,
        p50_us, p99_us, p999_us, errors, non2xx, heavy_rps: ($h.rps // null)}' | tee -a "$OUT/hol.jsonl"
    rm -f "$OUT/.heavy"
  done
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
