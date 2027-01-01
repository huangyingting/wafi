#!/usr/bin/env bash
# The evaluation's scenarios against Azure Application Gateway WAF_v2
# (appgw.sh, engine.sh) beside WaFi and nginx + ModSecurity on the same rig
# (docs/benchmarks/evaluation.md, "Azure Application Gateway WAF"). No flood, DoS or
# attack-resilience scenario: Microsoft's penetration-testing rules forbid
# DoS testing even of your own resources.
#
#   OUT=dir run.sh [step...]   (in a rig job: scripts/dev/machine run --class rig)   steps: efficacy protocol perf limits (default: all)
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
EVAL=$HERE/../../eval
OUT=${OUT:?set OUT}
export OUT
FRONT=${FRONT:-10.0.250.10}
WAF=(appgw-waf wafi-waf wafi-waf33 nginx-waf nginx-waf33)
STEPS=("$@"); [ ${#STEPS[@]} -eq 0 ] && STEPS=(efficacy protocol perf limits)
for step in "${STEPS[@]}"; do
  echo "== $step $(date -u +%T)"
  case $step in
    efficacy)
      "$EVAL/waf/gotestwaf.sh" "${WAF[@]}"
      LEVELS=waf "$EVAL/waf/blazehttp.sh" appgw
      LEVELS="waf waf33" "$EVAL/waf/blazehttp.sh" wafi nginx
      "$EVAL/waf/verdicts.sh" "${WAF[@]}"
      "$EVAL/waf/evasion.sh" "${WAF[@]}"
      SETS="payloads csic cve" "$EVAL/waf/datasets.sh" "${WAF[@]}"
      SETS=httpparams "$EVAL/waf/datasets.sh" appgw-waf wafi-waf wafi-waf33
      "$EVAL/waf/waffled.sh" "${WAF[@]}"
      "$EVAL/waf/wafbypass.sh" "${WAF[@]}"
      N=${MUTATION_N:-30} "$EVAL/waf/mutation.sh" appgw-waf wafi-waf33 wafi-waf
      ;;
    protocol)
      "$EVAL/conformance/h2spec.sh" appgw-waf wafi-waf nginx-waf
      "$EVAL/conformance/smuggle.sh" appgw-waf wafi-waf nginx-waf
      "$EVAL/conformance/smuggler.sh" appgw-waf wafi-waf nginx-waf
      "$EVAL/conformance/tls.sh" appgw-waf wafi-waf nginx-waf
      ;;
    perf)
      # The gateway straight from the client (no L4 hop); WaFi and nginx on
      # the proxy machine as always. Moderate fixed rates only.
      TARGET_OVERRIDE=$FRONT START=500 WAF_START=500 "$EVAL/perf/slo.sh" appgw-waf
      START=500 WAF_START=500 "$EVAL/perf/slo.sh" wafi-waf nginx-waf
      ;;
    limits) "$HERE/limits.sh" ;;
    *) echo "unknown step: $step" >&2; exit 2 ;;
  esac
done
