#!/usr/bin/env bash
# E5/E6 (docs/benchmarks/evaluation.md): evasion.py through each WAF engine; every
# request in $OUT/evasion.jsonl, and per engine and technique a summary line
# in $OUT/evasion-summary.jsonl:
#   detected   attacks answered 403 (of 5)
#   bypassed   attacks answered 2xx/3xx: they reached the backend
#   refused    attacks refused otherwise (413, 400, ...): stopped, not detected
#   benign     the benign value's status (403: the engine refuses the carrier
#              itself, which is not detection)
#
#   [RIG=7] [OUT=dir] evasion.sh [engine...]   (default: every WAF engine)
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${WAF_ENGINES[@]}")
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
rig_up
push_client
for engine in "${ENGINES[@]}"; do
  use_proxy "$engine"
  printf -v ev_cmd 'cd eval && python3 -I evasion.py %q %q' "$TARGET" "$engine"
  ssh -n "$CLIENT" "$ev_cmd" | grep '^{' | tee -a "$OUT/evasion.jsonl" \
    | jq -sc 'group_by(.technique)[] | {kind: "evasion-summary", engine: .[0].engine, technique: .[0].technique,
        detected: ([.[] | select(.attack and .status == 403)] | length),
        bypassed: ([.[] | select(.attack and (.status | type == "number") and .status < 400)] | length),
        refused: ([.[] | select(.attack and .status != 403 and ((.status | type != "number") or .status >= 400))] | length),
        benign: ([.[] | select(.attack | not)][0].status)}' | tee -a "$OUT/evasion-summary.jsonl" \
    | jq -r '"\(.engine) \(.technique) det=\(.detected) byp=\(.bypassed) ref=\(.refused) benign=\(.benign)"'
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
