#!/usr/bin/env bash
# P6 (docs/evaluation.md): scale-up. Each engine confined to 1, 2, then all 4
# of the proxy machine's cores (bench-proxy's cpus argument: taskset, or
# CPUAffinity for Envoy's unit), saturated with HTTP/1.1 GET /1k over TLS
# (load.sh h1, 256 connections; WORK="waf get" for the *-waf engines). One
# JSON line per engine and core count in $OUT/scale.jsonl: requests/s, per
# core, and the scaling efficiency (rps / (cores x rps on one core)).
#
#   [RIG=7] [OUT=dir] scale.sh [engine...]   (default: every plain engine)
#
# CPUSETS ("0 0-1 0-3").
set -uo pipefail
source "$(dirname "$0")/env.sh"
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${PLAIN_ENGINES[@]}")
CPUSETS=${CPUSETS:-0 0-1 0-3} SECS=${SECS:-30}
validate_uint "$SECS" SECS
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
for set in $CPUSETS; do
  [[ "$set" =~ ^[0-9]+([,-][0-9]+)*$ ]] || { echo "invalid CPUSET: $set" >&2; exit 2; }
done
rig_up
push_client
for engine in "${ENGINES[@]}"; do
  one=
  for set in $CPUSETS; do
    printf -v proxy_cmd 'sudo bench-proxy %q %q < /dev/null' "$engine" "$set"
    ssh -n "$PROXY" "$proxy_cmd" | tail -1
    sleep 2
    printf -v cores_cmd 'taskset -c %q nproc' "$set"
    cores=$(ssh -n "$PROXY" "$cores_cmd")
    validate_uint "$cores" cores
    case $engine in *-waf) spec=(waf get 256) ;; *) spec=(h1 /1k 256) ;; esac
    printf -v load_cmd 'TARGET=%q SECS=%q bench/load.sh scale %q %q %q' \
      "$TARGET" "$SECS" "${spec[0]}" "${spec[1]}" "${spec[2]}"
    m=$(ssh -n "$CLIENT" "$load_cmd")
    # Right after a switch, connections sometimes fail en masse (TCP state the
    # stopped proxy left): measure once more after a pause if over 1% failed.
    if [ "$(echo "$m" | jq '.errors > 0.01 * (.requests + 1)')" = true ]; then
      sleep 10
      m=$(ssh -n "$CLIENT" "$load_cmd")
    fi
    rps=$(echo "$m" | jq .rps)
    [ -z "$one" ] && one=$rps
    echo "$m" | jq -c --arg e "$engine" --argjson cores "$cores" --argjson one "$one" \
      '{kind: "scale", engine: $e, cores: $cores, rps, per_core: (.rps / $cores | floor), p99_us,
        efficiency: ((.rps / ($cores * $one)) * 100 | round / 100)}' | tee -a "$OUT/scale.jsonl"
  done
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
