#!/usr/bin/env bash
# The whole evaluation (docs/evaluation.md) on one rig, every engine, into
# one run directory, then the scorecard ($OUT/scorecard.md).
#
#   [RIG=7] [OUT=dir] [STOP=1] all.sh [scenario...]
#
# Scenarios, in order (the default: all): slo scale hol verdicts gotestwaf
# paranoia evasion h2spec tls smuggle exhaust ops llm (MOCK: the
# wafi-mock-llm binary; default ~/wafi-work/verify/build-sea/bin/eval/). PLAIN and WAF override the engine lists
# ("wafi nginx" ...). STOP=1 deallocates the rig at the end (up.sh stop).
# A full run takes about two hours.
set -uo pipefail
source "$(dirname "$0")/env.sh"
SCENARIOS=("$@"); [ ${#SCENARIOS[@]} -eq 0 ] && SCENARIOS=(slo scale hol verdicts gotestwaf paranoia evasion h2spec tls smuggle exhaust ops llm)
read -r -a PLAIN <<< "${PLAIN:-${PLAIN_ENGINES[*]}}"
read -r -a WAF <<< "${WAF:-${WAF_ENGINES[*]}}"
for engine in "${PLAIN[@]}" "${WAF[@]}"; do validate_name "$engine" engine; done
for s in "${SCENARIOS[@]}"; do
  case $s in
    slo|scale|hol|verdicts|gotestwaf|paranoia|evasion|h2spec|tls|smuggle|exhaust|ops|llm) ;;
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
for s in "${SCENARIOS[@]}"; do
  echo "== $s $(date -u +%T)"
  case $s in
    slo) "$EVAL/slo.sh" "${PLAIN[@]}" "${WAF[@]}" ;;
    scale) "$EVAL/scale.sh" "${PLAIN[@]}" ;;
    hol) "$EVAL/hol.sh" "${WAF[@]}" ;;
    verdicts) "$EVAL/verdicts.sh" "${WAF[@]}" ;;
    gotestwaf) "$EVAL/gotestwaf.sh" "${WAF[@]}" ;;
    paranoia) "$EVAL/paranoia.sh" "${PARANOIA_WAF[@]}" ;;
    ops) "$EVAL/ops.sh" "${WAF[@]}" "${PLAIN[@]}" ;;
    evasion) "$EVAL/evasion.sh" "${WAF[@]}" ;;
    h2spec) "$EVAL/h2spec.sh" "${PLAIN[@]}" ;;
    tls) "$EVAL/tls.sh" "${PLAIN[@]}" ;;
    llm) "$EVAL/llm.sh" "${MOCK:-$HOME/wafi-work/verify/build-sea/bin/eval/wafi-mock-llm}" ;;
    smuggle) "$EVAL/smuggle.sh" "${PLAIN[@]}" ;;
    exhaust) "$EVAL/exhaust.sh" "${WAF[@]}" "${PLAIN[@]}" ;;
  esac > "$OUT/$s.log" 2>&1
done
python3 -I "$EVAL/report.py" "$OUT" > "$OUT/scorecard.md"
echo "scorecard: $OUT/scorecard.md"
[ "${STOP:-}" = 1 ] && RIG=$RIG "$PROXIES_DIR/up.sh" stop > /dev/null
