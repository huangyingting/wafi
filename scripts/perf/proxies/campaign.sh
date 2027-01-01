#!/usr/bin/env bash
# Every engine through every category on the rig this job runs on
# (README.md, hosts.sh), one engine after another: first the calibration
# (the same nginx run on every rig, to compare rigs), then each category
# for each engine (with its WAF variant where it has one). Results in
# <out dir>/campaign.jsonl, the log beside them.
#   [ENGINES="wafi nginx ..."] campaign.sh <out dir> [category...]
# ENGINES: "wafi nginx haproxy envoy caddy" by default. SMOKE=1 is passed
# to run.sh (seconds a workload).
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1; shift
CATEGORIES=("$@")
[ ${#CATEGORIES[@]} -eq 0 ] && CATEGORIES=(calib plain extreme latency waf wafbig)
ENGINES=${ENGINES:-wafi nginx haproxy envoy caddy}
[[ "$ENGINES" =~ ^[a-z0-9\ -]+$ ]] || { echo "invalid ENGINES: $ENGINES" >&2; exit 2; }
mkdir -p "$OUT"
[ "${SMOKE:-}" = 1 ] || RATES=${RATES:-5000 20000 50000 80000}
export RATES
for category in "${CATEGORIES[@]}"; do
  for engine in $ENGINES; do
    case $category in
      calib) proxies=(nginx) ;;
      waf|wafbig|wafsize) [ "$engine" = haproxy ] && continue; proxies=("$engine-waf") ;;
      *) proxies=("$engine") ;;
    esac
    "$HERE/run.sh" "$OUT/campaign.jsonl" "$category" "${proxies[@]}" >> "$OUT/campaign.log" 2>&1
    [ "$category" = calib ] && break
  done
done
echo "campaign done ($ENGINES)"
