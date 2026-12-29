#!/usr/bin/env bash
# A/B evaluation profile for wafi-semantic (docs/waf-semantic-engine.md):
# compares OWASP CRS alone (`wafi-waf`), `wafi-semantic` standalone
# (`wafi-semantic`), and layered CRS + `wafi-semantic` (`wafi-waf-semantic`).
#
# Two modes:
#   1. Local in-process mode (no Azure rig needed; runs in seconds):
#        LOCAL=1 scripts/bench/eval/semantic.sh [--sets mix,cve,payloads,csic] [...]
#   2. Azure 3-VM rig mode (idempotently creates wafi-semantic and
#      wafi-waf-semantic next to wafi-waf on the proxy VM, validates with
#      `wafi-gateway check`, then runs verdicts.sh and datasets.sh):
#        [RIG=7] [OUT=dir] [WITH_BLAZEHTTP=0|1] scripts/bench/eval/semantic.sh
set -uo pipefail
EVAL=$(cd "$(dirname "$0")" && pwd)

if [ "${LOCAL:-0}" = "1" ]; then
  exec python3 -I "$EVAL/semantic_ab.py" ab "$@"
fi

source "$EVAL/env.sh"
rig_up

scp -q "$EVAL/semantic-rules.conf" "${PROXY}:/tmp/wafi-semantic-rules.conf"
printf -v make 'sudo sh -c %q' '
set -e
install -m 0644 /tmp/wafi-semantic-rules.conf /etc/bench/semantic-rules.conf
rm -f /tmp/wafi-semantic-rules.conf

# Standalone semantic config: keep only non-CRS base directives + semantic-rules.conf
grep -Ev "^[[:space:]]*Include[[:space:]].*(crs-setup|rules/)" /etc/bench/waf.conf > /etc/bench/waf-semantic.conf
echo "Include /etc/bench/semantic-rules.conf" >> /etc/bench/waf-semantic.conf

# Layered CRS + semantic config
cat /etc/bench/waf.conf > /etc/bench/waf-waf-semantic.conf
echo "Include /etc/bench/semantic-rules.conf" >> /etc/bench/waf-waf-semantic.conf

sed "s|/etc/bench/waf.conf|/etc/bench/waf-semantic.conf|" /etc/bench/wafi-waf.toml > /etc/bench/wafi-semantic.toml
sed "s|/etc/bench/waf.conf|/etc/bench/waf-waf-semantic.conf|" /etc/bench/wafi-waf.toml > /etc/bench/wafi-waf-semantic.toml

wafi-gateway check --config /etc/bench/wafi-semantic.toml > /dev/null
wafi-gateway check --config /etc/bench/wafi-waf-semantic.toml > /dev/null
'
ssh -n "$PROXY" "$make" || { echo "could not make the semantic variants" >&2; exit 1; }

VARIANTS=(wafi-waf wafi-semantic wafi-waf-semantic)
"$EVAL/verdicts.sh" "${VARIANTS[@]}"
"$EVAL/datasets.sh" "${VARIANTS[@]}"
if [ "${WITH_BLAZEHTTP:-0}" = "1" ]; then
  LEVELS="waf semantic waf-semantic" "$EVAL/blazehttp.sh" wafi
fi
