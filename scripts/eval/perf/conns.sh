#!/usr/bin/env bash
# P5 (docs/benchmarks/evaluation.md): many connections. For each engine and each count
# (LEVELS: 10000 50000 100000), connhold opens that many TLS connections at
# RATE a second (5000), half from the client and half from the backend
# machine (one source address has about 64,000 ports), each makes one
# request (HTTP/1.1 keep-alive; H2=1 for HTTP/2), and all are held for HOLD
# seconds (20). Opening and holding stay under 45 s together, so the sample
# asked again is not a test of the engines' idle timeouts (60 s and more). The proxy's resident memory is read before and while they
# are held: memory a connection. Then a sample is asked again: still served?
# An engine stops climbing once it fails 5% of a level's connections or its
# memory passes MAX_RSS_MIB (10240: the D4s_v5 proxy has 16 GiB).
# One JSON line per engine and count in $OUT/conns.jsonl.
#
#   [RIG=7] [OUT=dir] conns.sh <engine>...
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
read -r -a LEVELS <<< "${LEVELS:-10000 50000 100000}"
RATE=${RATE:-5000} HOLD=${HOLD:-20} MAX_RSS_MIB=${MAX_RSS_MIB:-10240}
for v in "${LEVELS[@]}" "$RATE" "$HOLD" "$MAX_RSS_MIB"; do validate_uint "$v" number; done
for engine in "$@"; do validate_name "$engine" engine; done
H2FLAG=; [ "${H2:-}" = 1 ] && H2FLAG=-h2
rig_up
TOOL=${CONNHOLD:-$HOME/wafi-work/tools/connhold}
[ -x "$TOOL" ] || (cd "$EVAL/perf/connhold" && CGO_ENABLED=0 go build -o "$TOOL" .)
for h in "$CLIENT" "$BACKEND"; do scp -q "$TOOL" "${h}:connhold"; done
rss() { ssh -n "$PROXY" "ps -eo rss,comm | awk '/wafi-gateway|nginx|haproxy|envoy|caddy/ { s += \$1 } END { print s + 0 }'"; }

for engine in "$@"; do
  for n in "${LEVELS[@]}"; do
    use_proxy "$engine"
    sleep 3
    idle=$(rss)
    half=$((n / 2)) rate=$((RATE / 2))
    printf -v cmd 'ulimit -n 1000000; ./connhold -target %q -n %q -rate %q -hold %qs %s' \
      "$TARGET:443" "$half" "$rate" "$HOLD" "$H2FLAG"
    ssh -n "$CLIENT" "$cmd" > "$OUT/.conns-client" 2> "$OUT/.conns-client.err" &
    a=$!
    ssh -n "$BACKEND" "$cmd" > "$OUT/.conns-backend" 2> "$OUT/.conns-backend.err" &
    b=$!
    # Memory while every connection is held: both halves printed "held".
    for _ in $(seq $((n / RATE + 120))); do
      grep -q held "$OUT/.conns-client.err" 2>/dev/null && grep -q held "$OUT/.conns-backend.err" 2>/dev/null && break
      sleep 1
    done
    sleep 3
    held=$(rss)
    wait "$a" "$b"
    line=$(jq -cs --arg e "$engine" --argjson n "$n" --argjson idle "$idle" --argjson held "$held" '
      (map(.opened) | add) as $opened |
      {kind: "conns", engine: $e, n: $n, opened: $opened,
       failed: (map(.failed_connect + .failed_tls + .failed_request) | add),
       connect_p99_ms: (map(.connect_p99_ms) | max), handshake_p50_ms: (map(.handshake_p50_ms) | max),
       handshake_p99_ms: (map(.handshake_p99_ms) | max), first_response_p99_ms: (map(.first_response_p99_ms) | max),
       sample_served_pct: ((map(.sample_served) | add) * 100 / ([(map(.sample_asked) | add), 1] | max) | floor),
       rss_idle_kib: $idle, rss_held_kib: $held,
       kib_per_conn: (if $opened > 0 then (($held - $idle) / $opened * 10 | round / 10) else null end)}' \
      "$OUT/.conns-client" "$OUT/.conns-backend" 2>/dev/null)
    [ -z "$line" ] && line=$(jq -cn --arg e "$engine" --argjson n "$n" '{kind: "conns", engine: $e, n: $n, error: "no result"}')
    echo "$line" | tee -a "$OUT/conns.jsonl"
    # Climb only while the engine copes.
    if ! echo "$line" | jq -e --argjson n "$n" --argjson max "$((MAX_RSS_MIB * 1024))" \
        '(.failed // $n) <= $n * 0.05 and (.rss_held_kib // 0) < $max' > /dev/null; then
      break
    fi
  done
done
rm -f "$OUT"/.conns-*
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
