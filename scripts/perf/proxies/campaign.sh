#!/usr/bin/env bash
# Every engine on a rig of its own, all at once (README.md): rig 2 wafi,
# 3 nginx, 4 HAProxy, 5 Envoy, 6 Caddy. Each rig first runs the calibration
# (the same nginx run everywhere, to compare the rigs), then its engine
# through every category (with its WAF variant where it has one). Results
# in <out dir>/rig<n>.jsonl, logs beside them.
#   campaign.sh <out dir> [category...]
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1; shift
CATEGORIES=("$@")
[ ${#CATEGORIES[@]} -eq 0 ] && CATEGORIES=(calib plain extreme latency waf wafbig)
mkdir -p "$OUT"
declare -A ENGINE=([2]=wafi [3]=nginx [4]=haproxy [5]=envoy [6]=caddy)
for rig in 2 3 4 5 6; do
  engine=${ENGINE[$rig]}
  (
    for category in "${CATEGORIES[@]}"; do
      case $category in
        calib) proxies=(nginx) ;;
        waf|wafbig|wafsize) [ "$engine" = haproxy ] && continue; proxies=("$engine-waf") ;;
        *) proxies=("$engine") ;;
      esac
      RIG=$rig RATES=${RATES:-5000 20000 50000 80000} "$HERE/run.sh" "$OUT/rig$rig.jsonl" "$category" \
        "${proxies[@]}" >> "$OUT/rig$rig.log" 2>&1
    done
    echo "rig $rig ($engine) done"
  ) &
done
wait
