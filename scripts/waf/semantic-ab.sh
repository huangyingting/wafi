#!/usr/bin/env bash
# The shipped semantic rule file through the WAF, A/B against CRS
# (docs/waf/semantic-engine.md): compares OWASP CRS alone (`wafi-waf`), the
# rule file standalone (`wafi-semantic`), and layered CRS + the rule file
# (`wafi-waf-semantic`). The engine's own evaluation on the datasets is
# semantic-eval.sh.
#
# Two modes:
#   1. Local in-process mode (no Azure rig needed; runs in seconds):
#        LOCAL=1 scripts/waf/semantic-ab.sh [--sets mix,cve,payloads,csic] [...]
#   2. Rig mode, in a rig job (idempotently creates wafi-semantic and
#      wafi-waf-semantic next to wafi-waf on the proxy VM, validates with
#      `wafi-gateway check`, then runs verdicts.sh and datasets.sh):
#        scripts/dev/machine run --class rig --results eval-results \
#          -- env [OUT=dir] [WITH_BLAZEHTTP=0|1] scripts/waf/semantic-ab.sh
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)

if [ "${LOCAL:-0}" = "1" ]; then
  exec python3 -I "$HERE/semantic_ab.py" ab "$@"
fi

source "$HERE/../eval/lib/env.sh"
rig_ready

# The gateway carries the semantic rules (crates/wafi-core/waf/semantic.conf):
# [waf] semantic = true inserts them before CRS's REQUEST-949 when crs = is
# set. Both variants keep the gateway's own engine settings, as wafi-waf
# (whose [waf] has crs = and semantic = false): wafi-semantic without the
# CRS, wafi-waf-semantic with it.
printf -v make 'sudo sh -c %q' '
set -e
sed -e "/^crs = /d" -e "s|^semantic = false$|semantic = true|" /etc/bench/wafi-waf.toml > /etc/bench/wafi-semantic.toml
sed "s|^semantic = false$|semantic = true|" /etc/bench/wafi-waf.toml > /etc/bench/wafi-waf-semantic.toml
grep -q "^semantic = true" /etc/bench/wafi-semantic.toml
! grep -q "^crs = " /etc/bench/wafi-semantic.toml
grep -q "^semantic = true" /etc/bench/wafi-waf-semantic.toml
grep -q "^crs = " /etc/bench/wafi-waf-semantic.toml

wafi-gateway check --config /etc/bench/wafi-semantic.toml > /dev/null
wafi-gateway check --config /etc/bench/wafi-waf-semantic.toml > /dev/null
'
ssh -n "$PROXY" "$make" || { echo "could not make the semantic variants" >&2; exit 1; }

VARIANTS=(wafi-waf wafi-semantic wafi-waf-semantic)
"$EVAL/waf/verdicts.sh" "${VARIANTS[@]}"
"$EVAL/waf/datasets.sh" "${VARIANTS[@]}"
if [ "${WITH_BLAZEHTTP:-0}" = "1" ]; then
  LEVELS="waf semantic waf-semantic" "$EVAL/waf/blazehttp.sh" wafi
fi
