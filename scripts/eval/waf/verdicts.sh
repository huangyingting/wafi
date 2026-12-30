#!/usr/bin/env bash
# E3 (docs/benchmarks/evaluation.md): every request of the production mix once through
# each WAF engine (mixcheck.py): legitimate requests refused (false positives;
# CRS's default method policy, which refuses PUT and DELETE, counted apart)
# and attacks let through. One line per engine in $OUT/verdicts.jsonl; each
# request's status in $OUT/verdicts/<engine>.json.
#
#   [RIG=7] [OUT=dir] verdicts.sh [engine...]   (default: every WAF engine)
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${WAF_ENGINES[@]}")
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
rig_up
mkdir -p "$OUT/mix" "$OUT/verdicts"
python3 -I "$EVAL/lib/mix.py" "$OUT/mix" --target "$TARGET" > "$OUT/mix/summary.json"
push_client
scp -q "$OUT/mix/mix.jsonl" "$CLIENT:eval/"
for engine in "${ENGINES[@]}"; do
  use_proxy "$engine"
  printf -v check_cmd 'cd eval && python3 -I mixcheck.py mix.jsonl %q %q' "$TARGET" "$engine"
  ssh -n "$CLIENT" "$check_cmd" > "$OUT/verdicts/$engine.json"
  jq -c 'del(.per_request)' "$OUT/verdicts/$engine.json" | tee -a "$OUT/verdicts.jsonl" \
    | jq -c '{engine, legit, legit_refused, legit_refused_excl_method_policy, attacks, attacks_blocked}'
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
