#!/usr/bin/env bash
# The machine under test (scripts/perf/proxies/README.md): every proxy on
# :443 with the same certificate (ECDSA P-256, TLS 1.3), the same upstream
# ($BACKEND:8080, the backend host setup.sh passes) and keep-alive to it, one at a time (`bench-proxy
# <name>`), each using every CPU:
#   wafi, wafi-waf            wafi-gateway (binary at ./wafi-gateway)
#   nginx, nginx-waf          nginx (Ubuntu's), + ModSecurity v3 (libmodsecurity3)
#   haproxy                   HAProxy (Ubuntu's)
#   envoy, envoy-waf          Envoy (release binary), + coraza-proxy-wasm
#   caddy, caddy-waf          Caddy built with coraza-caddy
# The WAF variants run the same rules (waf.conf: ModSecurity's recommended
# engine settings that matter for a request, then the OWASP CRS at
# paranoia level 1 from ./coreruleset), except Envoy's, whose WASM filter
# carries CRS inside (its version is printed).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
UP=${BACKEND:?BACKEND: the backend host}:8080
bash "$HERE/common.sh"
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq nginx libnginx-mod-http-modsecurity haproxy unzip git > /dev/null
systemctl disable --now nginx haproxy > /dev/null 2>&1 || true
mkdir -p /etc/bench /opt/bench

(umask 077 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj /CN=bench.test \
  -addext "subjectAltName=DNS:bench.test" -keyout /etc/bench/key.pem -out /etc/bench/cert.pem 2>/dev/null)
chmod 0644 /etc/bench/cert.pem
chmod 0600 /etc/bench/key.pem
(umask 077 && cat /etc/bench/cert.pem /etc/bench/key.pem > /etc/bench/both.pem)
chmod 0600 /etc/bench/both.pem

# The rules every WAF gets.
rm -rf /opt/bench/coreruleset && cp -r "$HERE/coreruleset" /opt/bench/coreruleset
sed "s|@CRS@|/opt/bench/coreruleset|" "$HERE/waf.conf.in" > /etc/bench/waf.conf
# The accuracy variants (*-acc, accuracy.sh): the same rules in blocking mode
# at paranoia level 4 with the regression corpus's own settings (its rule
# 900005) and an inbound anomaly threshold of 1, so any matching rule blocks.
ACC='SecAction "id:900005,phase:1,nolog,pass,ctl:ruleRemoveById=910000,setvar:tx.blocking_paranoia_level=4,setvar:tx.crs_validate_utf8_encoding=1,setvar:tx.arg_name_length=100,setvar:tx.arg_length=400,setvar:tx.total_arg_length=64000,setvar:tx.max_num_args=255,setvar:tx.max_file_size=64100,setvar:tx.combined_file_sizes=65535,setvar:tx.inbound_anomaly_score_threshold=1"'
awk -v acc="$ACC" '/^Include .*crs-setup/ { print acc } { print }' /etc/bench/waf.conf > /etc/bench/waf-acc.conf
echo "$ACC" > /etc/bench/acc.conf
# The paranoia level 4 variants (*-pl4, scripts/eval/waf/blazehttp.sh): the same rules at
# paranoia level 4 with CRS's default anomaly threshold (5), as a deployment
# would run them, and as BlazeHTTP's published "ModSecurity PARANOIA 4".
PL4='SecAction "id:900006,phase:1,nolog,pass,setvar:tx.blocking_paranoia_level=4"'
awk -v pl4="$PL4" '/^Include .*crs-setup/ { print pl4 } { print }' /etc/bench/waf.conf > /etc/bench/waf-pl4.conf
echo "$PL4" > /etc/bench/pl4.conf

# --- wafi-gateway ----------------------------------------------------------
install -m 0755 "$HERE/wafi-gateway" /usr/local/bin/wafi-gateway
(umask 077 && head -c 32 /dev/urandom | base64 > /etc/bench/admin.token)
chmod 0600 /etc/bench/admin.token
[ -f /etc/bench/keys.json ] || (umask 077 && wafi-gateway keys --file /etc/bench/keys.json create --name bench > /dev/null)
chmod 0600 /etc/bench/keys.json
base() {
cat <<CONF
listen = "0.0.0.0:443"
admin_listen = "127.0.0.1:9101"
admin_token_file = "/etc/bench/admin.token"
keys_file = "/etc/bench/keys.json"
max_body_bytes = 16777216
[tls]
mode = "files"
cert_file = "/etc/bench/cert.pem"
key_file = "/etc/bench/key.pem"
[edge]
requests_per_minute_per_ip = 1000000000
max_connections = 1000000
max_connections_per_ip = 1000000
CONF
}
{ base; printf '[[sites]]\nname = "default"\nkind = "proxy"\nupstreams = ["http://%s"]\n' $UP; } > /etc/bench/wafi.toml
# The WAF blocking: the policy's mode.
printf '[defaults]\nwaf = { mode = "block" }\n' > /etc/bench/security-block.toml
# wafi-gateway builds its WAF from the same CRS with its own engine settings
# (crates/wafi-core/waf/engine.conf: the recommended body rules of waf.conf,
# stricter) instead of waf.conf's; the variants' settings go before the CRS
# rules (before_crs). The semantic rules stay off: the CRS alone, as the
# other engines run it.
wafi_waf() { # before_crs files (quoted, comma-separated), [CRS directory]
  base
  printf '[waf]\ncrs = "%s"\nsemantic = false\nbefore_crs = [%s]\n' "${2:-/opt/bench/coreruleset}" "$1"
  printf '[security]\npolicy_file = "/etc/bench/security-block.toml"\n'
  printf '[[sites]]\nname = "default"\nkind = "proxy"\nupstreams = ["http://%s"]\n' $UP
}
wafi_waf '' > /etc/bench/wafi-waf.toml
wafi_waf '"/etc/bench/acc.conf"' > /etc/bench/wafi-acc.toml
wafi_waf '"/etc/bench/pl4.conf"' > /etc/bench/wafi-pl4.toml
for f in wafi wafi-waf wafi-acc wafi-pl4; do wafi-gateway check --config /etc/bench/$f.toml > /dev/null; done

# --- nginx (+ ModSecurity v3) ----------------------------------------------
nginx_conf() { # the WAF lines, or nothing
cat <<CONF
user www-data;
worker_processes auto;
worker_rlimit_nofile 1000000;
pid /run/nginx-bench.pid;
include /etc/nginx/modules-enabled/*.conf;
events { worker_connections 65536; multi_accept on; }
http {
  access_log off;
  client_max_body_size 16m;
  upstream backend { server $UP; keepalive 1024; }
  server {
    listen 443 ssl http2 reuseport backlog=65535;
    ssl_certificate /etc/bench/cert.pem;
    ssl_certificate_key /etc/bench/key.pem;
    ssl_protocols TLSv1.3;
    keepalive_requests 1000000;
    $1
    location / {
      proxy_pass http://backend;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_set_header Host \$host;
      proxy_set_header X-Forwarded-For \$remote_addr;
    }
  }
}
CONF
}
nginx_conf "" > /etc/bench/nginx.conf
nginx_conf "modsecurity on; modsecurity_rules_file /etc/bench/waf.conf;" > /etc/bench/nginx-waf.conf
nginx_conf "modsecurity on; modsecurity_rules_file /etc/bench/waf-acc.conf;" > /etc/bench/nginx-acc.conf
nginx_conf "modsecurity on; modsecurity_rules_file /etc/bench/waf-pl4.conf;" > /etc/bench/nginx-pl4.conf
nginx -t -c /etc/bench/nginx-waf.conf 2>&1 | tail -1

# --- HAProxy -----------------------------------------------------------------
cat > /etc/bench/haproxy.cfg <<CONF
global
  maxconn 400000
  nbthread $(nproc)
  tune.ssl.default-dh-param 2048
defaults
  mode http
  timeout connect 5s
  timeout client 300s
  timeout server 300s
  option http-keep-alive
  http-reuse always
frontend bench
  bind :443 ssl crt /etc/bench/both.pem alpn h2,http/1.1 ssl-min-ver TLSv1.3
  default_backend up
backend up
  server up1 $UP maxconn 0
CONF
haproxy -c -f /etc/bench/haproxy.cfg > /dev/null

# --- Envoy (+ coraza-proxy-wasm) ---------------------------------------------
if [ ! -x /usr/local/bin/envoy ]; then
  url=$(curl -fsSL https://api.github.com/repos/envoyproxy/envoy/releases/latest \
    | jq -r '.assets[] | select(.name | test("^envoy-[0-9.]+-linux-x86_64$")) | .browser_download_url')
  curl -fsSL -o /usr/local/bin/envoy "$url" && chmod +x /usr/local/bin/envoy
fi
if [ ! -f /opt/bench/coraza-proxy-wasm.wasm ]; then
  url=$(curl -fsSL https://api.github.com/repos/corazawaf/coraza-proxy-wasm/releases/latest \
    | jq -r '.assets[] | select(.name | test("zip$")) | .browser_download_url' | head -1)
  cpw_dir=$(mktemp -d)
  (
    trap 'rm -rf "$cpw_dir"' EXIT
    curl -fsSL -o "$cpw_dir/cpw.zip" "$url" && unzip -o -q "$cpw_dir/cpw.zip" -d "$cpw_dir/out"
    find "$cpw_dir/out" -name '*.wasm' -exec cp {} /opt/bench/coraza-proxy-wasm.wasm \;
  )
fi
envoy_conf() { # extra http filters
cat <<CONF
static_resources:
  listeners:
  - address: { socket_address: { address: 0.0.0.0, port_value: 443 } }
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            alpn_protocols: ["h2", "http/1.1"]
            tls_params: { tls_minimum_protocol_version: TLSv1_3 }
            tls_certificates:
            - certificate_chain: { filename: /etc/bench/cert.pem }
              private_key: { filename: /etc/bench/key.pem }
      filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: bench
          codec_type: AUTO
          route_config:
            virtual_hosts:
            - name: all
              domains: ["*"]
              routes: [{ match: { prefix: "/" }, route: { cluster: up } }]
          http_filters:
$1
          - name: envoy.filters.http.router
            typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }
  clusters:
  - name: up
    type: STATIC
    # (Raised like the other proxies' connection limits: the defaults, 1,024
    # requests at a time, answer 503 in the 10,000-connection run.)
    circuit_breakers:
      thresholds: [{ max_connections: 1000000, max_pending_requests: 1000000, max_requests: 1000000 }]
    load_assignment:
      cluster_name: up
      endpoints: [{ lb_endpoints: [{ endpoint: { address: { socket_address: { address: ${UP%:*}, port_value: ${UP#*:} } } } }] }]
CONF
}
envoy_conf "" > /etc/bench/envoy.yaml
coraza_filter() { # extra directives (JSON strings, each followed by a comma)
cat <<WASM
          - name: envoy.filters.http.wasm
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
              config:
                name: coraza
                root_id: ""
                vm_config:
                  runtime: envoy.wasm.runtime.v8
                  code: { local: { filename: /opt/bench/coraza-proxy-wasm.wasm } }
                configuration:
                  "@type": type.googleapis.com/google.protobuf.StringValue
                  value: |
                    {"directives_map": {"default": [
                      "Include @demo-conf",
                      "SecRuleEngine On",
                      "SecRequestBodyAccess On",
                      "SecResponseBodyAccess Off",
                      ${1:-}
                      "Include @crs-setup-conf",
                      "Include @owasp_crs/*.conf"
                    ]}, "default_directives": "default"}
WASM
}
envoy_conf "$(coraza_filter)" > /etc/bench/envoy-waf.yaml
envoy_conf "$(coraza_filter "\"${ACC//\"/\\\"}\",")" > /etc/bench/envoy-acc.yaml
envoy_conf "$(coraza_filter "\"${PL4//\"/\\\"}\",")" > /etc/bench/envoy-pl4.yaml

# --- Caddy built with coraza-caddy -------------------------------------------
if [ ! -x /usr/local/bin/caddy ]; then
  go=$(curl -fsSL 'https://go.dev/dl/?mode=json' | jq -r '.[0].version')
  curl -fsSL "https://go.dev/dl/$go.linux-amd64.tar.gz" | tar -xz -C /usr/local
  export PATH=/usr/local/go/bin:$HOME/go/bin:$PATH GOPATH=/root/go GOCACHE=/root/.cache/go
  # The Go module proxy drops HTTP/2 streams now and then (INTERNAL_ERROR):
  # HTTP/1.1, and three tries.
  export GODEBUG=http2client=0
  retry() { local i; for i in 1 2 3; do "$@" && return; sleep 5; done; return 1; }
  retry go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
  xcaddy_dir=$(mktemp -d)
  (
    trap 'rm -rf "$xcaddy_dir"' EXIT
    cd "$xcaddy_dir" && retry /root/go/bin/xcaddy build --with github.com/corazawaf/coraza-caddy/v2 --output /usr/local/bin/caddy > /var/log/bench-xcaddy.log 2>&1
  )
fi
cat > /etc/bench/Caddyfile <<CONF
{
	auto_https off
	admin off
}
:443 {
	tls /etc/bench/cert.pem /etc/bench/key.pem
	reverse_proxy $UP
}
CONF
cat > /etc/bench/Caddyfile-waf <<CONF
{
	auto_https off
	admin off
	order coraza_waf first
}
:443 {
	tls /etc/bench/cert.pem /etc/bench/key.pem
	coraza_waf {
		directives \`
		Include /etc/bench/waf.conf
		\`
	}
	reverse_proxy $UP
}
CONF

sed 's|/etc/bench/waf.conf|/etc/bench/waf-acc.conf|' /etc/bench/Caddyfile-waf > /etc/bench/Caddyfile-acc
sed 's|/etc/bench/waf.conf|/etc/bench/waf-pl4.conf|' /etc/bench/Caddyfile-waf > /etc/bench/Caddyfile-pl4

# CRS 3.3, the base of Azure's DRS 2.1 (accuracy.sh VARIANT=acc33): when
# setup.sh copied a CRS 3 release here (CRS3=<release dir>), the accuracy
# variants with it instead, at CRS 3's paranoia setting (tx.paranoia_level).
if [ -d "$HERE/crs3" ]; then
  rm -rf /opt/bench/crs3 && cp -r "$HERE/crs3" /opt/bench/crs3
  ACC3='SecAction "id:900005,phase:1,nolog,pass,ctl:ruleRemoveById=910000,setvar:tx.paranoia_level=4,setvar:tx.crs_validate_utf8_encoding=1,setvar:tx.arg_name_length=100,setvar:tx.arg_length=400,setvar:tx.inbound_anomaly_score_threshold=1"'
  sed "s|@CRS@|/opt/bench/crs3|" "$HERE/waf.conf.in" \
    | awk -v acc="$ACC3" '/^Include .*crs-setup/ { print acc } { print }' > /etc/bench/waf-acc33.conf
  echo "$ACC3" > /etc/bench/acc33.conf
  wafi_waf '"/etc/bench/acc33.conf"' /opt/bench/crs3 > /etc/bench/wafi-acc33.toml
  nginx_conf "modsecurity on; modsecurity_rules_file /etc/bench/waf-acc33.conf;" > /etc/bench/nginx-acc33.conf
  sed 's|/etc/bench/waf-acc.conf|/etc/bench/waf-acc33.conf|' /etc/bench/Caddyfile-acc > /etc/bench/Caddyfile-acc33
  wafi-gateway check --config /etc/bench/wafi-acc33.toml > /dev/null
fi

# --- the switch --------------------------------------------------------------
cat > /usr/local/bin/bench-proxy <<'CTL'
#!/usr/bin/env bash
# bench-proxy <wafi|nginx|haproxy|envoy|caddy[-waf|-acc]|stop> [cpus]
# cpus (taskset's list, e.g. 0 or 0-1) confines the proxy to those cores.
# Engines installed apart (scripts/perf/proxies/comparators.sh) add
# /etc/bench/ext/<name>.start and .stop: every .stop runs first (it must
# return at once when its engine is not running), <name>.start starts one
# (given CPUSET, to confine its containers).
[[ "${1:-}" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "invalid proxy: ${1:-}" >&2; exit 2; }
for f in /etc/bench/ext/*.stop; do [ -x "$f" ] && "$f" > /dev/null 2>&1; done
# (Patterns anchored at the start of the command line, so that no shell whose
# command merely mentions them, such as the caller's, is matched.)
pkill -f '^wafi-gateway serve' || true
# Every bench nginx, not just the PID file's: one still draining connections
# when another started has lost its PID file and would keep :443 (with
# reuseport, sharing the next proxy's connections).
pkill -f '^nginx: master process nginx -c /etc/bench/' || true
pkill -x haproxy || true; pkill -x caddy || true
systemctl stop 'bench-envoy*' 2> /dev/null || true
sleep 1.5
# Until nothing listens on :443: what has not gone after 10 s is killed.
for i in $(seq 50); do
  ss -Hltn 'sport = :443' | grep -q . || break
  if [ "$i" = 50 ]; then
    pkill -9 -f '^(wafi-gateway serve|nginx: (master|worker) process|haproxy |caddy run|envoy -c)' || true; sleep 0.5
  fi
  sleep 0.2
done
ulimit -n 1000000
CPUSET=${2:-}
[ -z "$CPUSET" ] || [[ "$CPUSET" =~ ^[0-9,-]+$ ]] || { echo "invalid cpus: $CPUSET" >&2; exit 2; }
PIN=(); AFFINITY=(); THREADS=$(nproc)
if [ -n "$CPUSET" ]; then
  PIN=(taskset -c "$CPUSET"); AFFINITY=(-p "CPUAffinity=${CPUSET//,/ }")
  THREADS=$(taskset -c "$CPUSET" nproc)
fi
# The moment the engine is started, for start-up timing (scripts/eval/ops/ops.sh).
date +%s.%N > /run/bench-proxy.started
case "$1" in
  wafi|wafi-*) setsid nohup "${PIN[@]}" wafi-gateway serve --config "/etc/bench/$1.toml" < /dev/null > "/var/log/bench-$1.log" 2>&1 & ;;
  nginx|nginx-*) "${PIN[@]}" nginx -c "/etc/bench/$1.conf" < /dev/null > /dev/null 2>&1 ;;
  haproxy) "${PIN[@]}" haproxy -D -f /etc/bench/haproxy.cfg < /dev/null > /dev/null 2>&1 ;;
  # (A transient unit: Envoy otherwise caught a SIGTERM as sudo's session ended.)
  envoy|envoy-*) systemd-run --quiet --unit="bench-$1" --collect -p LimitNOFILE=1000000 "${AFFINITY[@]}" \
      envoy -c "/etc/bench/$1.yaml" --concurrency "$THREADS" -l warning ;;
  caddy) setsid nohup "${PIN[@]}" caddy run --config /etc/bench/Caddyfile --adapter caddyfile < /dev/null > /var/log/bench-caddy.log 2>&1 & ;;
  caddy-*) setsid nohup "${PIN[@]}" caddy run --config "/etc/bench/Caddyfile-${1#caddy-}" --adapter caddyfile < /dev/null \
      > "/var/log/bench-$1.log" 2>&1 & ;;
  stop) exit 0 ;;
  *) if [ -x "/etc/bench/ext/$1.start" ]; then
       CPUSET=$CPUSET "/etc/bench/ext/$1.start" < /dev/null > "/var/log/bench-$1.log" 2>&1 \
         || { echo "$1 did not start"; tail -5 "/var/log/bench-$1.log"; exit 1; }
     else echo "unknown proxy: $1" >&2; exit 2
     fi ;;
esac
for _ in $(seq 150); do
  curl -sk -o /dev/null --resolve bench.test:443:127.0.0.1 https://bench.test/1k && { echo "$1 up"; exit 0; }
  sleep 0.2
done
echo "$1 did not start"; tail -5 "/var/log/bench-$1.log" 2>/dev/null; exit 1
CTL
chmod +x /usr/local/bin/bench-proxy

nproc; uname -r
nginx -v 2>&1; haproxy -v | head -1; envoy --version | tail -1; caddy version | head -1
wafi-gateway version | head -1; head -1 /opt/bench/coreruleset/VERSION
