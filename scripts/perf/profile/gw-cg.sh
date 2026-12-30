#!/bin/bash
# Instructions and simulated cache misses per request of wafi-gateway
# binaries under callgrind (Ice Lake's L1I 32K, L1D 48K, L2 1.25M as the
# last level, as cg-sim.sh): the gateway on one CPU, instrumented once it
# serves (start-up and rule loading uninstrumented), counters zeroed after a
# warm-up, then exactly <requests> requests from h2load (HTTP/1.1,
# keep-alive) through it to an nginx upstream; totals of every thread over
# those requests. The mechanism check of code-layout builds (PGO, BOLT:
# docs/performance/tuning.md §27).
#   gw-cg.sh <out dir> <requests> <mode: plain|waf-get> <binary>...
set -euo pipefail
OUT=$1 N=$2 MODE=$3; shift 3
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
W=$(mktemp -d /tmp/gw-cg.XXXXXX)
UP=39380 PORT=39390
VPID= NPID=
trap 'kill $VPID $NPID 2>/dev/null || true; rm -rf "$W"' EXIT
mkdir -p "$OUT" "$W/nginx"
head -c 32 /dev/urandom | base64 > "$W/admin.token"; chmod 600 "$W/admin.token"
head -c 1024 /dev/zero | tr '\0' x > "$W/1k"
cat > "$W/nginx.conf" <<CONF
worker_processes 1;
pid $W/nginx/nginx.pid;
error_log $W/nginx/error.log;
events { worker_connections 1024; }
http {
  access_log off;
  client_body_temp_path $W/nginx/body; proxy_temp_path $W/nginx/proxy;
  fastcgi_temp_path $W/nginx/fcgi; uwsgi_temp_path $W/nginx/uwsgi; scgi_temp_path $W/nginx/scgi;
  server { listen 127.0.0.1:$UP; root $W; location / { try_files /1k =404; } }
}
CONF
nginx -p "$W/nginx" -c "$W/nginx.conf" -g 'daemon off;' > /dev/null 2>&1 &
NPID=$!
{
  printf 'listen = "127.0.0.1:%s"\nadmin_listen = "127.0.0.1:%s"\n' $PORT $((PORT + 1))
  printf 'admin_token_file = "%s"\nkeys_file = "%s"\n' "$W/admin.token" "$W/keys.json"
  printf '[edge]\nrequests_per_minute_per_ip = 1000000000\n'
  printf '[[sites]]\nname = "default"\nkind = "proxy"\nupstreams = ["http://127.0.0.1:%s"]\n' $UP
  if [ "$MODE" = waf-get ]; then
    # The CRS alone, as the nginx comparison runs it.
    # Blocking: the policy's mode.
    printf '[defaults]\nwaf = { mode = "block" }\n' > "$W/security.toml"
    printf '[security]\npolicy_file = "%s"\n' "$W/security.toml"
    printf '[waf]\ncrs = "%s"\nsemantic = false\n' "$REPO/third_party/coreruleset"
  fi
} > "$W/gw.toml"
URL="http://127.0.0.1:$PORT/products/search?q=wireless+headphones&category=audio&sort=price_asc&page=2"
HDRS=(-H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0' -H 'Accept: text/html,*/*;q=0.8'
  -H 'Accept-Language: en-US,en;q=0.9' -H 'Cookie: session=0123456789abcdef; theme=dark')
SIM="--cache-sim=yes --I1=32768,8,64 --D1=49152,12,64 --LL=1310720,20,64"
i=0
for bin in "$@"; do
  i=$((i + 1))
  "$bin" keys --file "$W/keys.json" create --name cg > /dev/null 2>&1 || true
  f=$OUT/$MODE-$i.out
  taskset -c 2 valgrind --tool=callgrind --instr-atstart=no $SIM --callgrind-out-file="$f" \
    "$bin" serve --config "$W/gw.toml" > "$OUT/$MODE-$i.log" 2>&1 &
  VPID=$!
  for _ in $(seq 1200); do curl -s -o /dev/null "$URL" && break; sleep 0.5; done
  callgrind_control -i on $VPID > /dev/null
  h2load --h1 -n 500 -c 1 "${HDRS[@]}" "$URL" > /dev/null
  callgrind_control -z $VPID > /dev/null
  h2load --h1 -n "$N" -c 1 "${HDRS[@]}" "$URL" | grep -E '^requests:'
  callgrind_control -d $VPID > /dev/null
  kill -TERM $VPID; wait $VPID || true; VPID=
  ir=$(grep -E '^(summary|totals):' "$f.1" | head -1)
  echo "$bin: events $(grep '^events:' "$f.1" | cut -d' ' -f2-)" | tee -a "$OUT/summary.txt"
  echo "$ir" | awk -v n="$N" -v b="$bin" '{ printf "%s per request:", b; for (k = 2; k <= NF; k++) printf " %.1f", $k / n; print "" }' |
    tee -a "$OUT/summary.txt"
done
