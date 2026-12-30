#!/usr/bin/env bash
# O1/O3 (docs/benchmarks/evaluation.md): operations.
#   O3 start-up: seconds from the moment bench-proxy starts the engine
#      (/run/bench-proxy.started, written once the previous engine is gone)
#      to the first answered request, found by startpoll.py on the proxy
#      machine trying a TLS connection and GET /1k every 5 ms; and resident
#      memory once idle. For the *-waf engines that includes loading the
#      full CRS. (bench-proxy's own check polls every 0.2 s, too coarse to
#      tell engines apart that differ by less.)
#   O1 reload under load: requests at a fixed rate (wrk2, GET /1k; RATE,
#      20,000/s plain, 1,000/s with a WAF) for SECS (30) s, the configuration
#      reloaded a third and two thirds of the way (at 10 s and 20 s); failed
#      requests and p99/max against the same run without reloads, and how
#      long each reload command took.
#      wafi: `wafi-gateway reload` (hands its
#      sockets to a new process); nginx: `nginx -s reload`; HAProxy: a new
#      process with -sf. Envoy (no hot-restart set up here) and Caddy (its
#      admin API is off here) are marked n/a.
# One JSON line per engine and measure in $OUT/ops.jsonl.
#
#   RIG=n [OUT=dir] ops.sh <engine>...
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
SECS=${SECS:-30}
validate_uint "$SECS" SECS
[ -n "${RATE:-}" ] && validate_uint "$RATE" RATE
for engine in "$@"; do validate_name "$engine" engine; done
rig_up
push_client
reload_cmd() { # engine -> a command for the proxy machine, or nothing
  validate_name "${1:-}" engine
  case $1 in
    wafi|wafi-*)
      printf 'sudo wafi-gateway reload --config %q --pid "$(pgrep -o -f %q)" > /dev/null' \
        "/etc/bench/$1.toml" "wafi-gateway serve --config /etc/bench/$1.toml" ;;
    nginx|nginx-*)
      printf 'sudo nginx -c %q -s reload' "/etc/bench/$1.conf" ;;
    haproxy)
      printf '%s' 'sudo haproxy -D -f /etc/bench/haproxy.cfg -sf $(pidof haproxy) < /dev/null > /dev/null 2>&1' ;;
  esac
}
for engine in "$@"; do
  ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
  sleep 2
  scp -q "$EVAL/ops/startpoll.py" "${PROXY}:bench/"
  printf -v start_cmd 'sudo rm -f /run/bench-proxy.started; python3 -I bench/startpoll.py > /tmp/startpoll.out & p=$!;
    sudo bench-proxy %q < /dev/null > /dev/null; wait $p; echo "$(cat /tmp/startpoll.out) $(cat /run/bench-proxy.started)"' "$engine"
  t=$(ssh -n "$PROXY" "$start_cmd" | awk 'NF == 2 { printf "%.4f", $1 - $2 }')
  sleep 3
  rss=$(ssh -n "$PROXY" "ps -eo rss,comm | awk '/wafi-gateway|nginx|haproxy|envoy|caddy/ { s += \$1 } END { print s + 0 }'")
  jq -cn --arg e "$engine" --argjson t "$t" --argjson rss "$rss" \
    '{kind: "ops", measure: "startup", engine: $e, seconds: ($t * 1000 | round / 1000), rss_idle_kib: $rss}' | tee -a "$OUT/ops.jsonl"
  cmd=$(reload_cmd "$engine")
  case $engine in *-waf) rate=${RATE:-1000} ;; *) rate=${RATE:-20000} ;; esac
  for case_ in steady reload; do
    if [ "$case_" = reload ] && [ -z "$cmd" ]; then
      jq -cn --arg e "$engine" '{kind: "ops", measure: "reload", engine: $e, result: "n/a"}' | tee -a "$OUT/ops.jsonl"
      continue
    fi
    if [ "$case_" = reload ]; then
      # (load.sh warms up for 5 s before the SECS it measures.)
      ( for wait_ in $((5 + SECS / 3)) $((SECS / 3)); do
          sleep "$wait_"
          a=$(date +%s.%N); ssh -n "$PROXY" "$cmd"; b=$(date +%s.%N)
          awk -v a="$a" -v b="$b" 'BEGIN { printf "%.3f\n", b - a }' >> "$OUT/.reload-times"
        done ) &
      reloader=$!
    fi
    rm -f "$OUT/.reload-times"
    printf -v load_cmd 'TARGET=%q SECS=%q bench/load.sh ops rate /1k %q' "$TARGET" "$SECS" "$rate"
    m=$(ssh -n "$CLIENT" "$load_cmd")
    [ "$case_" = reload ] && wait "$reloader"
    rt=$( [ -f "$OUT/.reload-times" ] && sort -n "$OUT/.reload-times" | tail -1 || echo null)
    echo "$m" | jq -c --arg e "$engine" --arg c "$case_" --argjson rt "${rt:-null}" \
      '{kind: "ops", measure: $c, engine: $e, rate: .n, achieved: .rps, failed: (.errors + .non2xx), p99_us, p999_us}
       + (if $c == "reload" then {reload_command_s: $rt} else {} end)' \
      | tee -a "$OUT/ops.jsonl"
  done
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
