#!/bin/bash
# CPU time per request of wafi-gateway binaries, natively on one VM (A/B of
# builds, e.g. PGO: docs/performance/tuning.md §27). Each gateway runs
# pinned to one CPU (one per-core runtime: available_parallelism follows the
# affinity mask); the load generator and an nginx upstream share other CPUs.
# Its user and system CPU time (/proc/<pid>/stat) over a timed run of wrk or
# h2load, divided by the requests answered. Binaries alternate within each
# round; one line per run.
#   gw-cpu.sh <out file> <rounds> <secs> <binary>...
# MODES (default: plain tls tls-new h2 waf-get waf-form waf-json),
# WAF_EXTRA (rule files added after the CRS, for the binaries named in
# WAF_EXTRA_BIN: e.g. a copy of one binary, to measure what rules cost),
# GW_CPU (2), LOAD_CPUS (0,1). Needs nginx, wrk, h2load (nghttp2-client)
# and openssl; the WAF configuration comes from this checkout.
set -euo pipefail
OUT=$1 ROUNDS=$2 SECS=$3; shift 3
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
MODES=${MODES:-plain tls tls-new h2 waf-get waf-form waf-json}
GW_CPU=${GW_CPU:-2} LOAD_CPUS=${LOAD_CPUS:-0,1}
W=$(mktemp -d /tmp/gw-cpu.XXXXXX)
UP=39280 PORT=39290 TICK=$(getconf CLK_TCK)
GPID= NPID=
trap 'kill $GPID $NPID 2>/dev/null || true; rm -rf "$W"' EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/key.pem" \
  -out "$W/cert.pem" -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
head -c 32 /dev/urandom | base64 > "$W/admin.token"; chmod 600 "$W/admin.token"
head -c 1024 /dev/zero | tr '\0' x > "$W/1k"
python3 -I -c 'import json; print(json.dumps({"order": {"id": 1234, "items": [{"sku": f"SKU-{i}", "qty": i, "note": "gift wrap please"} for i in range(30)], "address": {"street": "1 Main St", "city": "Singapore"}}}))' > "$W/body.json"
mkdir -p "$W/nginx/logs"
cat > "$W/nginx.conf" <<CONF
worker_processes 1;
pid $W/nginx/nginx.pid;
error_log $W/nginx/logs/error.log;
events { worker_connections 4096; }
http {
  access_log off;
  keepalive_requests 1000000;
  client_body_temp_path $W/nginx/body; proxy_temp_path $W/nginx/proxy;
  fastcgi_temp_path $W/nginx/fcgi; uwsgi_temp_path $W/nginx/uwsgi; scgi_temp_path $W/nginx/scgi;
  server { listen 127.0.0.1:$UP; root $W; location / { try_files /1k =404; } }
}
CONF
taskset -c "$LOAD_CPUS" nginx -p "$W/nginx" -c "$W/nginx.conf" -g 'daemon off;' > /dev/null 2>&1 &
NPID=$!
cat > "$W/form.lua" < "$REPO/scripts/perf/profile/post_form.lua"
sed "s|os.getenv(\"WAFI_PROFILE_WORK\")|\"$W\"|" "$REPO/scripts/perf/profile/post_json.lua" > "$W/json.lua"

conf() { # <tls 0|1> <waf 0|1> [extra rule files]
  cat <<CONF
listen = "127.0.0.1:$PORT"
admin_listen = "127.0.0.1:$((PORT + 1))"
admin_token_file = "$W/admin.token"
keys_file = "$W/keys.json"
max_body_bytes = 16777216
[edge]
requests_per_minute_per_ip = 1000000000
max_connections = 1000000
max_connections_per_ip = 1000000
[[sites]]
name = "default"
kind = "proxy"
upstreams = ["http://127.0.0.1:$UP"]
CONF
  if [ "$2" = 1 ]; then
    # The CRS alone (as the nginx comparison runs it), and any rule files.
    # Blocking: the policy's mode.
    printf '[defaults]\nwaf = { mode = "block" }\n' > "$W/security.toml"
    printf '[security]\npolicy_file = "%s"\n' "$W/security.toml"
    printf '[waf]\ncrs = "%s"\nsemantic = false\nrules = [' "$REPO/third_party/coreruleset"
    sep=
    for f in $3; do printf '%s"%s"' "$sep" "$f"; sep=', '; done
    printf ']\n'
  fi
  [ "$1" = 1 ] && printf '[tls]\nmode = "files"\ncert_file = "%s"\nkey_file = "%s"\n' "$W/cert.pem" "$W/key.pem"
  return 0
}

cpu() { awk '{ print $14 + 0, $15 + 0 }' /proc/$1/stat; }

# load <mode> <secs>: prints the requests answered and how many were not
# 2xx/3xx (blocked by the WAF: a cheaper request, so a run with any is
# reported as such)
load() {
  local u=http://localhost:$PORT
  case $1 in
    plain) taskset -c "$LOAD_CPUS" wrk -t1 -c16 -d"$2"s "$u/1k" ;;
    tls) taskset -c "$LOAD_CPUS" wrk -t1 -c16 -d"$2"s "https://localhost:$PORT/1k" ;;
    tls-new) taskset -c "$LOAD_CPUS" wrk -t1 -c16 -d"$2"s -H 'Connection: close' "https://localhost:$PORT/1k" ;;
    h2) taskset -c "$LOAD_CPUS" h2load -t1 -c4 -m4 -D"$2" "https://localhost:$PORT/1k" ;;
    waf-get) taskset -c "$LOAD_CPUS" wrk -t1 -c16 -d"$2"s -s "$REPO/scripts/perf/profile/get_query.lua" "$u" ;;
    waf-form) taskset -c "$LOAD_CPUS" wrk -t1 -c16 -d"$2"s -s "$W/form.lua" "$u" ;;
    waf-json) taskset -c "$LOAD_CPUS" wrk -t1 -c16 -d"$2"s -s "$W/json.lua" "$u" ;;
  esac | awk '/requests in/ { n = $1 } /^requests:/ { n = $8 }
    /Non-2xx or 3xx responses:/ { bad = $NF } /^status codes:/ { bad = $7 + $9 }
    END { print n + 0, bad + 0 }'
}

"$1" keys --file "$W/keys.json" create --name cpu > /dev/null
for r in $(seq 1 "$ROUNDS"); do
  for m in $MODES; do
    tls=0; case $m in tls*|h2) tls=1 ;; esac
    waf=0; case $m in waf-*) waf=1 ;; esac
    for bin in "$@"; do
      extra=; for b in ${WAF_EXTRA_BIN:-}; do [ "$b" = "$bin" ] && extra=${WAF_EXTRA:-}; done
      conf $tls $waf "$extra" > "$W/gw.toml"
      taskset -c "$GW_CPU" "$bin" serve --config "$W/gw.toml" > "$W/gw.log" 2>&1 &
      GPID=$!
      for _ in $(seq 600); do
        curl -ks -o /dev/null "http$([ $tls = 1 ] && echo s)://localhost:$PORT/" && break; sleep 0.1
      done
      load $m 3 > /dev/null # warm-up
      read -r u0 s0 < <(cpu $GPID)
      read -r n bad < <(load $m "$SECS")
      read -r u1 s1 < <(cpu $GPID)
      kill -TERM $GPID; wait $GPID 2>/dev/null || true; GPID=
      awk -v b="$bin" -v m=$m -v r=$r -v n=$n -v bad=$bad -v u=$((u1 - u0)) -v s=$((s1 - s0)) -v t=$TICK -v secs=$SECS 'BEGIN {
        printf "%s round %d %s: %d req/s, user %.2f us/req, sys %.2f us/req, total %.2f us/req%s\n",
          m, r, b, n / secs, u / t * 1e6 / n, s / t * 1e6 / n, (u + s) / t * 1e6 / n,
          (bad > 0 ? sprintf(", %d not 2xx/3xx", bad) : "") }' | tee -a "$OUT"
    done
  done
done
