#!/usr/bin/env bash
# O2 (docs/benchmarks/evaluation.md): a rule update under load. Each engine runs its WAF
# with an extra rule file (/etc/bench/waf-update.conf, empty at first: the
# <engine>-upd variants this script writes). probe.py sends GET /1k with the
# header X-Eval-Rule: on at RATE (500) a second for SECS (30); at second
# UPDATE_AT (10) a rule refusing that header is written into the file and the engine
# reloads its configuration (wafi-gateway reload; nginx -s reload). Measured:
# seconds until 99% of the probes were refused (the new rule in force), and
# requests that failed outright (neither the 200 before nor the 403 after)
# across the change. Envoy (no hot restart here) and Caddy (admin API off)
# are not run. One JSON line per engine in $OUT/ruleupdate.jsonl.
#
#   [OUT=dir] ruleupdate.sh <engine>...     e.g. wafi-waf nginx-waf
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
RATE=${RATE:-500} SECS=${SECS:-30}
validate_uint "$RATE" RATE
validate_uint "$SECS" SECS
UPDATE_AT=${UPDATE_AT:-10}
validate_uint "$UPDATE_AT" UPDATE_AT
for engine in "$@"; do validate_name "$engine" engine; done
rig_ready
push_client
# The -upd variants: the benchmark WAF plus the update file (nginx: included
# after waf.conf; wafi-gateway, which builds its WAF from the CRS itself: as
# its [waf] rules, loaded last). Checked to load it: a substitution that
# matched nothing would leave the rule out, and the update never take effect.
ssh -n "$PROXY" 'sudo sh -c "set -e
  : > /etc/bench/waf-update.conf
  { cat /etc/bench/waf.conf; echo Include /etc/bench/waf-update.conf; } > /etc/bench/waf-upd.conf
  sed \"/^before_crs = /a rules = [\\\"/etc/bench/waf-update.conf\\\"]\" /etc/bench/wafi-waf.toml > /etc/bench/wafi-upd.toml
  sed s,/etc/bench/waf.conf,/etc/bench/waf-upd.conf, /etc/bench/nginx-waf.conf > /etc/bench/nginx-upd.conf
  grep -q waf-update.conf /etc/bench/wafi-upd.toml
  grep -q waf-upd.conf /etc/bench/nginx-upd.conf
  wafi-gateway check --config /etc/bench/wafi-upd.toml > /dev/null"' || { echo "could not make the -upd variants" >&2; exit 1; }
RULE='SecRule REQUEST_HEADERS:X-Eval-Rule "@streq on" "id:1999001,phase:1,deny,status:403,log,msg:'"'"'rule update probe'"'"'"'

for engine in "$@"; do
  case $engine in
    wafi-waf) variant=wafi-upd
      reload='sudo wafi-gateway reload --config /etc/bench/wafi-upd.toml --pid "$(pgrep -o -f "wafi-gateway serve --config /etc/bench/wafi-upd.toml")" > /dev/null' ;;
    nginx-waf) variant=nginx-upd reload='sudo nginx -c /etc/bench/nginx-upd.conf -s reload 2> /dev/null' ;;
    *) jq -cn --arg e "$engine" '{kind: "ruleupdate", engine: $e, result: "n/a"}' | tee -a "$OUT/ruleupdate.jsonl"; continue ;;
  esac
  ssh -n "$PROXY" 'sudo sh -c ": > /etc/bench/waf-update.conf"'
  use_proxy "$variant"
  printf -v write 'echo %q | sudo tee /etc/bench/waf-update.conf > /dev/null' "$RULE"
  ( sleep "$UPDATE_AT"; date +%s.%N > "$OUT/.update-at"; ssh -n "$PROXY" "$write; $reload" ) &
  updater=$!
  start=$(date +%s.%N)
  printf -v cmd 'python3 -I eval/probe.py --target %q --path /1k --rate %q --secs %q --header %q' \
    "$TARGET" "$RATE" "$SECS" "X-Eval-Rule: on"
  ssh -n "$CLIENT" "$cmd" > "$OUT/.update-timeline"
  wait "$updater"
  python3 -I - "$OUT/.update-timeline" "$engine" "$(awk -v a="$(cat "$OUT/.update-at")" -v b="$start" 'BEGIN { printf "%.6f", a - b }')" <<'PY' | tee -a "$OUT/ruleupdate.jsonl"
import json, sys
path, engine, at = sys.argv[1], sys.argv[2], float(sys.argv[3])
rows = [json.loads(l) for l in open(path) if l.strip()]
secs = [r for r in rows if "t" in r]
summary = next((r for r in rows if r.get("summary")), {})
def refused(r):
    return r["status"].get("403", 0)
effect = next((r["t"] + 1 - at for r in secs if r["t"] + 1 > at and r["sent"] and refused(r) >= 0.99 * r["sent"]), None)
failed = sum(n for s, n in summary.get("status", {}).items() if s not in ("200", "403"))
print(json.dumps({"kind": "ruleupdate", "engine": engine, "seconds_to_effect": round(effect, 1) if effect is not None else None,
                  "failed": failed, "sent": summary.get("sent"), "p99_ms": summary.get("p99_ms"), "max_ms": summary.get("max_ms"),
                  "status": summary.get("status")}))
PY
done
ssh -n "$PROXY" 'sudo sh -c ": > /etc/bench/waf-update.conf"; sudo bench-proxy stop < /dev/null' > /dev/null
rm -f "$OUT/.update-timeline" "$OUT/.update-at"
