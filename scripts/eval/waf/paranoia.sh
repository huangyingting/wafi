#!/usr/bin/env bash
# E4 (docs/benchmarks/evaluation.md): detection against false positives at each paranoia
# level. For PL1 to PL4 (anomaly threshold 5), each WAF engine gets a
# variant of its benchmark configuration (made here on the proxy machine:
# waf-pl<N>.conf and the engine configs that load it; for wafi-gateway,
# which builds its WAF from the CRS itself, the level's SecAction in
# paranoia-pl<N>.conf as its [waf] before_crs), and GoTestWAF runs
# against it. One line per engine and level in $OUT/paranoia.jsonl: the
# attacks blocked (true positives) and the benign texts passed (true
# negatives): the points of each engine's ROC-style curve.
#
#   RIG=n [OUT=dir] paranoia.sh [engine...]   (default: wafi-waf nginx-waf caddy-waf)
#
# Envoy's WASM filter carries its own rules and is left out (its directives
# could set the level too; not done here).
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=(wafi-waf nginx-waf caddy-waf)
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
read -r -a level_list <<< "${LEVELS:-1 2 3 4}"
[ ${#level_list[@]} -gt 0 ] || { echo "invalid LEVELS: ${LEVELS:-}" >&2; exit 2; }
for n in "${level_list[@]}"; do
  [[ "$n" =~ ^[1-4]$ ]] || { echo "invalid paranoia level: $n" >&2; exit 2; }
done
rig_up
printf -v pl_args '%q ' "${level_list[@]}"
ssh "$PROXY" "bash -s -- $pl_args" <<'REMOTE' || { echo "could not make the paranoia variants" >&2; exit 1; }
set -euo pipefail
for n in "$@"; do
  level="SecAction \"id:900000,phase:1,nolog,pass,setvar:tx.blocking_paranoia_level=$n\""
  awk -v l="$level" '/^Include .*crs-setup/ { print l } { print }' /etc/bench/waf.conf | sudo tee "/etc/bench/waf-pl$n.conf" > /dev/null
  echo "$level" | sudo tee "/etc/bench/paranoia-pl$n.conf" > /dev/null
  sudo sed "s|^before_crs = .*|before_crs = [\"/etc/bench/paranoia-pl$n.conf\"]|" /etc/bench/wafi-waf.toml | sudo tee "/etc/bench/wafi-pl$n.toml" > /dev/null
  sudo sed "s|/etc/bench/waf.conf|/etc/bench/waf-pl$n.conf|" /etc/bench/nginx-waf.conf | sudo tee "/etc/bench/nginx-pl$n.conf" > /dev/null
  sudo sed "s|/etc/bench/waf.conf|/etc/bench/waf-pl$n.conf|" /etc/bench/Caddyfile-waf | sudo tee "/etc/bench/Caddyfile-pl$n" > /dev/null
  # Each variant really loads its level: a substitution that matched
  # nothing (the configurations changed) would run PL1 under the level's name.
  grep -q "blocking_paranoia_level=$n" "/etc/bench/waf-pl$n.conf"
  grep -q "paranoia-pl$n.conf" "/etc/bench/wafi-pl$n.toml"
  grep -q "waf-pl$n.conf" "/etc/bench/nginx-pl$n.conf"
  grep -q "waf-pl$n.conf" "/etc/bench/Caddyfile-pl$n"
  sudo wafi-gateway check --config "/etc/bench/wafi-pl$n.toml" > /dev/null
done
REMOTE
for engine in "${ENGINES[@]}"; do
  e=${engine%-waf}
  validate_name "$e" engine
  for n in "${level_list[@]}"; do
    rm -f "$OUT/gotestwaf/$e-pl$n.json"
    OUT=$OUT "$EVAL/waf/gotestwaf.sh" "$e-pl$n" > /dev/null 2>&1
    [ -f "$OUT/gotestwaf/$e-pl$n.json" ] || { echo "no report for $e-pl$n" >&2; continue; }
    jq -c --arg e "$engine" --argjson n "$n" '{kind: "paranoia", engine: $e, level: $n, score,
        tp_score: .summary.true_positive_tests.score, tn_score: .summary.true_negative_tests.score}' \
      "$OUT/gotestwaf/$e-pl$n.json" | tee -a "$OUT/paranoia.jsonl"
  done
done
