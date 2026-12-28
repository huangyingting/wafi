#!/usr/bin/env bash
# The whole evaluation (docs/evaluation.md) on one rig, every engine, into
# one run directory, then the scorecard ($OUT/scorecard.md).
#
#   [RIG=7] [OUT=dir] [STOP=1] all.sh [scenario...]
#
# Scenarios, in order (the default: all but soak): slo h2mix scale hol
# conns resume verdicts blazehttp gotestwaf tuned paranoia evasion datasets
# waffled wafbypass mutation h2spec tls smuggle exhaust backend ops ruleupdate llm websocket h3spec
# smuggler slowhttp, and soak (O4, an hour an engine: ask
# for it by name; SOAK_ENGINES, "wafi nginx" by default) and comparators (WAFs
# without the CRS, proxies/comparators.sh, installed with docker on the proxy:
# GoTestWAF, BlazeHTTP, evasion and the datasets through COMPARATORS,
# "openappsec-waf safeline-waf" by default; ask for it by name, after the
# performance scenarios, as it leaves the docker daemon on the proxy), garden
# (C7: the HTTP Garden's images built on the client, about 30 minutes; the
# wafi-gateway binary in WAFI_BIN, by default the proxy's own copy) and
# guardsets (L3: GUARD_SETS, the guardsets-prep.py output). MOCK: the
# wafi-mock-llm binary (default ~/wafi-work/verify/build-sea/bin/eval/).
# PLAIN and WAF override the engine lists ("wafi nginx" ...).
#
# Each scenario's exit code and the result lines it wrote are recorded in
# $OUT/status.jsonl: "ok" (exit 0), "partial" (a non-zero exit, but results
# written: the scorecard uses them, the log says what went wrong), "failed"
# (no results). The run exits non-zero only when a scenario failed.
# STOP=1 deallocates the rig at the end (up.sh stop); DOWN=1 deletes it, but
# only when every scenario was ok, and otherwise deallocates it.
# A full run takes about three hours.
set -uo pipefail
source "$(dirname "$0")/env.sh"
SCENARIOS=("$@")
[ ${#SCENARIOS[@]} -eq 0 ] && SCENARIOS=(slo h2mix scale hol conns resume verdicts blazehttp gotestwaf tuned paranoia
  evasion datasets waffled wafbypass mutation h2spec tls smuggle exhaust backend ops ruleupdate llm websocket h3spec smuggler slowhttp)
read -r -a PLAIN <<< "${PLAIN:-${PLAIN_ENGINES[*]}}"
read -r -a WAF <<< "${WAF:-${WAF_ENGINES[*]}}"
for engine in "${PLAIN[@]}" "${WAF[@]}"; do validate_name "$engine" engine; done
for s in "${SCENARIOS[@]}"; do
  case $s in
    slo|h2mix|scale|hol|conns|resume|verdicts|blazehttp|gotestwaf|tuned|paranoia|evasion|datasets|waffled|wafbypass|mutation|h2spec|tls|smuggle|exhaust|backend|ops|ruleupdate|llm|soak|comparators|websocket|h3spec|garden|smuggler|slowhttp|guardsets) ;;
    *) echo "unknown scenario: $s" >&2; exit 2 ;;
  esac
done
PARANOIA_WAF=()
for engine in "${WAF[@]}"; do
  [[ "$engine" == *envoy* ]] || PARANOIA_WAF+=("$engine")
done
export OUT RIG
rig_up
ssh -n "$PROXY" 'wafi-gateway version | head -1' > "$OUT/wafi-version.txt"
# The file a scenario writes its results to.
results_of() {
  case $1 in
    evasion) echo evasion-summary.jsonl ;;
    tuned) echo blazehttp.jsonl ;;
    comparators) echo datasets.jsonl ;;
    *) echo "$1.jsonl" ;;
  esac
}
lines() { [ -f "$1" ] && wc -l < "$1" || echo 0; }
read -r -a SOAK <<< "${SOAK_ENGINES:-wafi nginx}"
read -r -a CMP <<< "${COMPARATORS:-openappsec-waf safeline-waf}"
for engine in "${CMP[@]}"; do validate_name "$engine" engine; done
for engine in "${SOAK[@]}"; do validate_name "$engine" engine; done
failed=0 partial=0
for s in "${SCENARIOS[@]}"; do
  echo "== $s $(date -u +%T)"
  results="$OUT/$(results_of "$s")"
  before=$(lines "$results")
  case $s in
    slo) "$EVAL/slo.sh" "${PLAIN[@]}" "${WAF[@]}" ;;
    h2mix) "$EVAL/h2mix.sh" "${PLAIN[@]}" "${WAF[@]}" ;;
    conns) "$EVAL/conns.sh" "${PLAIN[@]}" ;;
    resume) "$EVAL/resume.sh" "${PLAIN[@]}" ;;
    blazehttp) "$EVAL/blazehttp.sh" $(printf '%s\n' "${WAF[@]}" | sed 's/-waf$//' | sort -u) ;;
    backend) "$EVAL/backend.sh" "${PLAIN[@]}" ;;
    ruleupdate) "$EVAL/ruleupdate.sh" "${WAF[@]}" ;;
    soak) "$EVAL/soak.sh" "${SOAK[@]}" ;;
    scale) "$EVAL/scale.sh" "${PLAIN[@]}" ;;
    hol) "$EVAL/hol.sh" "${WAF[@]}" ;;
    verdicts) "$EVAL/verdicts.sh" "${WAF[@]}" ;;
    gotestwaf) "$EVAL/gotestwaf.sh" "${WAF[@]}" ;;
    tuned) "$EVAL/tuned.sh" $(printf '%s\n' "${WAF[@]}" | sed -n 's/^\(wafi\|nginx\)-waf$/\1/p' | sort -u) ;;
    datasets) "$EVAL/datasets.sh" "${WAF[@]}" ;;
    waffled) "$EVAL/waffled.sh" "${WAF[@]}" ;;
    wafbypass) "$EVAL/wafbypass.sh" "${WAF[@]}" ;;
    mutation) "$EVAL/mutation.sh" "${WAF[@]}" ;;
    comparators) RIG=$RIG "$PROXIES_DIR/comparators.sh" install \
        && { "$EVAL/gotestwaf.sh" "${CMP[@]}"; LEVELS=waf "$EVAL/blazehttp.sh" "${CMP[@]%-waf}"
             "$EVAL/evasion.sh" "${CMP[@]}"; "$EVAL/datasets.sh" "${CMP[@]}"; } ;;
    paranoia) "$EVAL/paranoia.sh" "${PARANOIA_WAF[@]}" ;;
    ops) "$EVAL/ops.sh" "${WAF[@]}" "${PLAIN[@]}" ;;
    evasion) "$EVAL/evasion.sh" "${WAF[@]}" ;;
    h2spec) "$EVAL/h2spec.sh" "${PLAIN[@]}" ;;
    tls) "$EVAL/tls.sh" "${PLAIN[@]}" ;;
    llm) "$EVAL/llm.sh" "${MOCK:-$HOME/wafi-work/verify/build-sea/bin/eval/wafi-mock-llm}" ;;
    smuggle) "$EVAL/smuggle.sh" "${PLAIN[@]}" ;;
    exhaust) "$EVAL/exhaust.sh" "${WAF[@]}" "${PLAIN[@]}" ;;
    websocket) "$EVAL/websocket.sh" ;;
    h3spec) "$EVAL/h3spec.sh" ;;
    smuggler) "$EVAL/smuggler.sh" "${PLAIN[@]}" ;;
    slowhttp) "$EVAL/slowhttp.sh" "${PLAIN[@]}" ;;
    garden) bin=${WAFI_BIN:-}
      if [ -z "$bin" ]; then bin=$(mktemp); scp -q "$PROXY:/usr/local/bin/wafi-gateway" "$bin"; fi
      "$EVAL/garden.sh" "$bin" ;;
    guardsets) "$EVAL/guardsets.sh" "${MOCK:-$HOME/wafi-work/verify/build-sea/bin/eval/wafi-mock-llm}" "${GUARD_SETS:-}" ;;
  esac > "$OUT/$s.log" 2>&1
  code=$?
  added=$(( $(lines "$results") - before ))
  if [ "$code" -eq 0 ] && [ "$added" -gt 0 ]; then status=ok
  elif [ "$added" -gt 0 ]; then status=partial partial=$((partial + 1))
  else status=failed failed=$((failed + 1))
  fi
  jq -cn --arg s "$s" --argjson code "$code" --argjson added "$added" --arg status "$status" \
    --arg log "$OUT/$s.log" '{scenario: $s, exit: $code, results_added: $added, status: $status, log: $log}' \
    | tee -a "$OUT/status.jsonl"
  [ "$status" = ok ] || { echo "   $s: $status (exit $code); last lines of its log:"; tail -3 "$OUT/$s.log" | sed 's/^/     /'; }
done
python3 -I "$EVAL/report.py" "$OUT" > "$OUT/scorecard.md"
echo "scorecard: $OUT/scorecard.md ($failed failed, $partial partial)"
if [ "${DOWN:-}" = 1 ] && [ "$failed" -eq 0 ] && [ "$partial" -eq 0 ]; then
  RIG=$RIG "$PROXIES_DIR/up.sh" down > /dev/null
  echo "rig $RIG deleted: every scenario was ok"
elif [ "${DOWN:-}" = 1 ] || [ "${STOP:-}" = 1 ]; then
  RIG=$RIG "$PROXIES_DIR/up.sh" stop > /dev/null
  echo "rig $RIG deallocated"
fi
[ "$failed" -eq 0 ]
