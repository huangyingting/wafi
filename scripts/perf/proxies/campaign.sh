#!/usr/bin/env bash
# Every engine on a rig of its own, all at once (README.md): rig 2 wafi,
# 3 nginx, 4 HAProxy, 5 Envoy, 6 Caddy. Each rig first runs the calibration
# (the same nginx run everywhere, to compare the rigs), then its engine
# through every category (with its WAF variant where it has one). Results
# in <out dir>/rig<n>.jsonl, logs beside them.
#   [RIG_ENGINES="2:wafi 3:nginx ..."] campaign.sh <out dir> [category...]
# RIG_ENGINES says which rig runs which engines; several engines on one rig
# ("7:wafi,nginx") run one after the other, after one calibration.
# SMOKE=1 is passed to run.sh (seconds a workload).
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1; shift
CATEGORIES=("$@")
[ ${#CATEGORIES[@]} -eq 0 ] && CATEGORIES=(calib plain extreme latency waf wafbig)
mkdir -p "$OUT"
[ "${SMOKE:-}" = 1 ] || RATES=${RATES:-5000 20000 50000 80000}
export RATES
for pair in ${RIG_ENGINES:-2:wafi 3:nginx 4:haproxy 5:envoy 6:caddy}; do
  rig=${pair%%:*} engines=${pair#*:}
  [[ "$rig" =~ ^[0-9]+$ ]] && [[ "$engines" =~ ^[a-z0-9,-]+$ ]] || { echo "invalid RIG_ENGINES: $pair" >&2; exit 2; }
  (
    for category in "${CATEGORIES[@]}"; do
      for engine in ${engines//,/ }; do
        case $category in
          calib) proxies=(nginx) ;;
          waf|wafbig|wafsize) [ "$engine" = haproxy ] && continue; proxies=("$engine-waf") ;;
          *) proxies=("$engine") ;;
        esac
        RIG=$rig "$HERE/run.sh" "$OUT/rig$rig.jsonl" "$category" "${proxies[@]}" >> "$OUT/rig$rig.log" 2>&1
        [ "$category" = calib ] && break
      done
    done
    echo "rig $rig ($engines) done"
  ) &
done
wait
