#!/usr/bin/env bash
# O1/O3 (docs/evaluation.md): operations.
#   O3 start-up: seconds from start to the first answered request (bench-proxy
#      polls every 0.2 s; its fixed 1.5 s pause after stopping the previous
#      proxy is taken off), and resident memory once idle; for the *-waf
#      engines that includes loading the full CRS.
#   O1 reload under load: requests at a fixed rate (wrk2, GET /1k; RATE,
#      20,000/s plain, 1,000/s with a WAF) for 30 s, the configuration
#      reloaded at 10 s and 20 s; failed requests and p99/max against the
#      same run without reloads. wafi: `wafi-gateway reload` (hands its
#      sockets to a new process); nginx: `nginx -s reload`; HAProxy: a new
#      process with -sf. Envoy (no hot-restart set up here) and Caddy (its
#      admin API is off here) are marked n/a.
# One JSON line per engine and measure in $OUT/ops.jsonl.
#
#   [RIG=7] [OUT=dir] ops.sh <engine>...
set -uo pipefail
source "$(dirname "$0")/env.sh"
SECS=${SECS:-30}
rig_up
push_client
reload_cmd() { # engine -> a command for the proxy machine, or nothing
  case $1 in
    wafi|wafi-*) echo "sudo wafi-gateway reload --config /etc/bench/$1.toml --pid \$(pgrep -o -f 'wafi-gateway serve --config /etc/bench/$1.toml') > /dev/null" ;;
    nginx|nginx-*) echo "sudo nginx -c /etc/bench/$1.conf -s reload" ;;
    haproxy) echo "sudo haproxy -D -f /etc/bench/haproxy.cfg -sf \$(pidof haproxy) < /dev/null > /dev/null 2>&1" ;;
  esac
}
for engine in "$@"; do
  ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
  sleep 2
  t=$(ssh -n "$PROXY" "s=\$(date +%s.%N); sudo bench-proxy $engine < /dev/null > /dev/null; e=\$(date +%s.%N); \
    echo \"\$e - \$s - 1.5\" | bc")
  sleep 3
  rss=$(ssh -n "$PROXY" "ps -eo rss,comm | awk '/wafi-gateway|nginx|haproxy|envoy|caddy/ { s += \$1 } END { print s + 0 }'")
  jq -cn --arg e "$engine" --argjson t "$t" --argjson rss "$rss" \
    '{kind: "ops", measure: "startup", engine: $e, seconds: ($t * 100 | round / 100), rss_idle_kib: $rss}' | tee -a "$OUT/ops.jsonl"
  cmd=$(reload_cmd "$engine")
  case $engine in *-waf) rate=${RATE:-1000} ;; *) rate=${RATE:-20000} ;; esac
  for case_ in steady reload; do
    if [ "$case_" = reload ] && [ -z "$cmd" ]; then
      jq -cn --arg e "$engine" '{kind: "ops", measure: "reload", engine: $e, result: "n/a"}' | tee -a "$OUT/ops.jsonl"
      continue
    fi
    if [ "$case_" = reload ]; then
      ( sleep 15; ssh -n "$PROXY" "$cmd"; sleep 10; ssh -n "$PROXY" "$cmd" ) &
      reloader=$!
    fi
    m=$(ssh -n "$CLIENT" "TARGET=$TARGET SECS=$SECS bench/load.sh ops rate /1k $rate")
    [ "$case_" = reload ] && wait "$reloader"
    echo "$m" | jq -c --arg e "$engine" --arg c "$case_" \
      '{kind: "ops", measure: $c, engine: $e, rate: .n, achieved: .rps, failed: (.errors + .non2xx), p99_us, p999_us}' \
      | tee -a "$OUT/ops.jsonl"
  done
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
