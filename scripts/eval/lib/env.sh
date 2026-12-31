# Sourced by the evaluation scripts (docs/benchmarks/evaluation.md): the rig, and
# helpers to drive it. The scripts run in a rig job, on the rig's client
# (scripts/dev/machine run --class rig -- scripts/eval/all.sh ...); its
# hosts are scripts/perf/proxies/hosts.sh's.
#   OUT       the run directory (results as JSON lines; created)
#   SMOKE=1   the smoke mode (below): every knob at its smallest
EVAL=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PROXIES_DIR=$(cd "$EVAL/../perf/proxies" && pwd)
source "$PROXIES_DIR/hosts.sh"
# The external tools the scenarios copy to the rig's hosts (h2spec,
# GoTestWAF, ...): scripts/dev/install-tools.sh eval puts them here, and
# the machines' job image has them.
EVAL_TOOLS=${WAFI_EVAL_TOOLS:-/opt/wafi-eval-tools}
need_tool() { # path under EVAL_TOOLS
  [ -e "$EVAL_TOOLS/$1" ] || { echo "no $EVAL_TOOLS/$1: scripts/dev/install-tools.sh eval installs it" >&2; exit 1; }
}
# A managed gateway reached directly instead of through the proxy machine
# (scripts/waf/azure-appgw/: the App Gateway's private frontend).
[ -z "${TARGET_OVERRIDE:-}" ] || TARGET=$TARGET_OVERRIDE
[[ "$TARGET" =~ ^[0-9.]+$ ]] || { echo "invalid TARGET_OVERRIDE: $TARGET" >&2; exit 2; }

# The smoke mode (SMOKE=1): every scenario with the smallest durations and
# counts that still run its whole code path (seconds, a handful of requests,
# two engines of each kind), to prove the scripts work, not to measure.
# Results are written as in a real run, into a run directory of their own
# (smoke-<date>), so report.py renders them. The values are defaults: a
# variable the caller sets wins. They are by script, as scripts give one
# name different meanings (LEVELS: connection counts in conns.sh, paranoia
# levels in paranoia.sh).
if [ "${SMOKE:-}" = 1 ]; then
  export SMOKE
  case ${0##*/} in
    slo.sh) : "${SECS:=5}" "${POINTS:=2}" ;;
    h2mix.sh) : "${SECS:=3}" "${POINTS:=2}" ;;
    scale.sh|hol.sh) : "${SECS:=3}" ;;
    resume.sh) : "${SECS:=3}" "${WORKERS:=64}" ;;
    conns.sh) : "${LEVELS:=1000}" "${RATE:=1000}" "${HOLD:=3}" ;;
    backend.sh) : "${SECS:=12}" "${TROUBLE_AT:=4}" "${TROUBLE_SECS:=4}" "${RATE:=100}" ;;
    exhaust.sh) : "${SECS:=3}" "${ATTACKS:=many-args slow-read}" ;;
    slowhttp.sh) : "${SECS:=3}" "${CONNS:=200}" ;;
    ops.sh) : "${SECS:=6}" ;;
    ruleupdate.sh) : "${SECS:=8}" "${UPDATE_AT:=3}" "${RATE:=100}" ;;
    soak.sh) : "${MINUTES:=1}" ;;
    blazehttp.sh) : "${LEVELS:=waf}" "${BLAZE_SAMPLE:=10}" ;;
    gotestwaf.sh) : "${GTW_CASES:=1}" ;;
    paranoia.sh) : "${LEVELS:=4}" ;;
    datasets.sh) : "${PER_CLASS:=2}" "${SAMPLE:=10}" "${SET_LINES:=40}" ;;
    waffled.sh) : "${SET_LINES:=40}" ;;
    wafbypass.sh) : "${WAFBYPASS_EXCLUDE:=API,CM,GraphQL,LDAP,LFI,MFD,Misc,NoSQLi,OR,RCE,RFI,SSI,SSRF,SSTI,UWA,XSS}" ;;
    mutation.sh) : "${N:=2}" ;;
    smuggler.sh) : "${CONFIGS:=default}" ;;
    websocket.sh) : "${AUTOBAHN_CASES:=[\"1.1.1\", \"12.2.1\"]}" ;;
    garden.sh) : "${ITERATIONS:=20}" "${SEEDS:=1}" "${MAX_SECS:=120}" "${ORIGINS:=gunicorn nginx}" "${TRANSDUCERS:=wafi haproxy envoy caddy}" ;;
    llm.sh) : "${STREAMS:=10}" "${SECS:=3}" ;;
    classifier.sh) : "${STREAMS:=10}" "${SECS:=3}" "${LENGTHS:=32}" ;;
    guardsets.sh) : "${GARAK:=0}" "${REFS:=fmops/distilbert-prompt-injection}" "${SET_LINES:=20}" ;;
  esac
fi
RUN_NAME=$(date -u +%Y%m%d); [ "${SMOKE:-}" = 1 ] && RUN_NAME=smoke-$RUN_NAME
# In a job, under the tree, where --results can keep it.
if [ -n "${WAFI_JOB_ID:-}" ]; then OUT=${OUT:-$EVAL/../../eval-results/$RUN_NAME}
else OUT=${OUT:-$HOME/wafi-work/reports/eval/$RUN_NAME}; fi
mkdir -p "$OUT"

# SET_LINES=n keeps n of a request set's lines (JSON lines), spread evenly
# over the file so every class keeps some; unset, the whole set.
sample_lines() { # file
  [ -n "${SET_LINES:-}" ] || return 0
  validate_uint "$SET_LINES" SET_LINES
  local total
  total=$(wc -l < "$1")
  [ "$total" -gt "$SET_LINES" ] || return 0
  awk -v n="$SET_LINES" -v t="$total" 'int((FNR - 1) * n / t) != int(FNR * n / t)' "$1" > "$1.sample" && mv "$1.sample" "$1"
}

validate_name() {
  [[ "${1:-}" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]] || { echo "invalid ${2:-name}: ${1:-}" >&2; exit 2; }
}

validate_uint() {
  [[ "${1:-}" =~ ^[0-9]+$ ]] && [ "$((10#$1))" -gt 0 ] \
    || { echo "invalid ${2:-number}: ${1:-}" >&2; exit 2; }
}

validate_decimal() {
  [[ "${1:-}" =~ ^[0-9]+([.][0-9]+)?$ ]] && awk -v v="$1" 'BEGIN { exit !(v > 0) }' \
    || { echo "invalid ${2:-number}: ${1:-}" >&2; exit 2; }
}

# The rig ready for the scenarios: its hosts answer (a new rig's proxy and
# backend may still be starting), and they run this tree's wafi-gateway
# (WAFI_BIN, else the tree's release build, made here with wafi-mock-llm)
# and its rig scripts: setup.sh, once per rig and setup (a rig kept up
# with --no-down is set up again only when the binary or a script of
# scripts/perf/proxies changed).
rig_ready() {
  local h ok bin id
  for h in "$PROXY" "$CLIENT" "$BACKEND"; do
    ok=
    for _ in $(seq 60); do ssh -n -o ConnectTimeout=5 -o BatchMode=yes "$h" true 2>/dev/null && { ok=1; break; }; sleep 5; done
    [ -n "$ok" ] || { echo "rig host $h does not answer" >&2; exit 1; }
  done
  bin=${WAFI_BIN:-}
  if [ -z "$bin" ]; then
    (cd "$EVAL/../.." && cargo build --release -q -p wafi-gateway -p wafi-mock-llm) >&2 \
      || { echo "the build failed" >&2; exit 1; }
    bin=${CARGO_TARGET_DIR:-$EVAL/../../target}/release/wafi-gateway
  fi
  id=$( { sha256sum "$bin" | cut -c1-64; cat "$PROXIES_DIR"/*.sh "$PROXIES_DIR"/*.go; } | sha256sum | cut -c1-64)
  [ "$(ssh -n "$PROXY" 'cat bench/.setup-id 2>/dev/null')" = "$id" ] && return
  echo "setting the rig up with $bin" >&2
  "$PROXIES_DIR/setup.sh" "$bin" >&2 || { echo "the rig's setup failed" >&2; exit 1; }
  ssh -n "$PROXY" "echo $id > bench/.setup-id"
}

# Switch the proxy machine to one proxy (bench-proxy: wafi, nginx-waf, ...).
use_proxy() {
  validate_name "${1:-}" proxy
  case $1 in wafi-default | wafi-high) make_default_variants || exit 1 ;; esac
  local cmd
  printf -v cmd 'sudo bench-proxy %q < /dev/null' "$1"
  ssh -n "$PROXY" "$cmd" | tail -1
  sleep 2
}

# Copy the evaluation and load scripts to the client: every scenario's
# Python, side by side in ~/eval (the client runs eval/probe.py,
# eval/smuggle.py, ...).
push_client() {
  ssh -n "$CLIENT" 'mkdir -p ~/bench ~/eval'
  scp -q "$PROXIES_DIR/load.sh" "$CLIENT:bench/"
  scp -q "$EVAL"/*/*.py "$CLIENT:eval/"
}

# CPU and memory of the proxy machine over a run: start, then collect.
sample_start() {
  validate_uint "${1:-}" "sample duration"
  scp -q "$PROXIES_DIR/sample.sh" "$PROXY:bench/"
  local cmd
  printf -v cmd 'bench/sample.sh %q' "$1"
  ssh -n "$PROXY" "$cmd" > "$2" &
  SAMPLER=$!
}
sample_stats() { # samples file, first and last second to average
  wait "$SAMPLER" 2>/dev/null
  # (Only well-formed lines: five numbers, idle at most 100. A short mpstat
  # line once put the memory column in the idle one.)
  awk -v from="${2:-3}" -v to="${3:-1000000}" '
    NF != 5 || $4 > 100 || $4 < 0 { next }
    NR >= from && NR <= to { u += $1; s += $2; q += $3; i += $4; n++ }
    { if ($5 > peak) peak = $5 }
    END { if (!n) n = 1; printf "{\"usr_pct\":%.1f,\"sys_pct\":%.1f,\"soft_pct\":%.1f,\"cpu_pct\":%.1f,\"rss_peak_kib\":%d}",
          u / n, s / n, q / n, 100 - i / n, peak }' "$1"
}

# The -h3 variants of the engines that serve HTTP/3 (C6, and the HTTP/3
# probes of C2/C3): wafi-h3 (`http3 = true`), haproxy-h3 (Ubuntu's HAProxy
# 2.8 with `limited-quic`) and envoy-h3 (a QUIC listener beside the TCP one).
# Caddy serves HTTP/3 as it is.
h3_variants() {
ssh "$PROXY" "sudo bash -s" <<'EOF'
set -e
cd /etc/bench
sed 's|^\[tls\]$|http3 = true\n[tls]|' wafi.toml > wafi-h3.toml
wafi-gateway check --config wafi-h3.toml > /dev/null
awk '/^global$/ { print; print "  limited-quic"; next }
     /^  bind :443 / { print; print "  bind quic4@:443 ssl crt /etc/bench/both.pem alpn h3 ssl-min-ver TLSv1.3"; print "  http-response set-header alt-svc \"h3=\\\":443\\\";ma=60\""; next }
     { print }' haproxy.cfg > haproxy-h3.cfg
haproxy -c -f /etc/bench/haproxy-h3.cfg > /dev/null
mkdir -p ext
printf '#!/bin/sh\nexec haproxy -D -f /etc/bench/haproxy-h3.cfg\n' > ext/haproxy-h3.start
chmod +x ext/haproxy-h3.start
up=$(sed -n 's|.*socket_address: { address: \([0-9.]*\), port_value: \([0-9]*\) }.*|\1:\2|p' envoy.yaml | tail -1)
cat > /tmp/envoy-h3-listener.yaml <<YAML
  - address: { socket_address: { protocol: UDP, address: 0.0.0.0, port_value: 443 } }
    udp_listener_config: { quic_options: {}, downstream_socket_config: { prefer_gro: true } }
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.quic
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.quic.v3.QuicDownstreamTransport
          downstream_tls_context:
            common_tls_context:
              tls_certificates:
              - certificate_chain: { filename: /etc/bench/cert.pem }
                private_key: { filename: /etc/bench/key.pem }
      filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: h3
          codec_type: HTTP3
          http3_protocol_options: {}
          route_config:
            virtual_hosts:
            - name: all
              domains: ["*"]
              routes: [{ match: { prefix: "/" }, route: { cluster: up } }]
          http_filters:
          - name: envoy.filters.http.router
            typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }
YAML
awk '/^  clusters:$/ { while ((getline line < "/tmp/envoy-h3-listener.yaml") > 0) print line } { print }' envoy.yaml > envoy-h3.yaml
envoy --mode validate -c /etc/bench/envoy-h3.yaml > /dev/null
EOF
}

# wafi-default: the gateway as it ships, the CRS and the semantic rules
# blocking (wafi-waf is the CRS alone, as the other engines run it);
# wafi-high the same with semantic block_at = "high" (Medium findings are
# logged, not refused). use_proxy makes them from wafi-waf.
make_default_variants() {
  ssh -n "$PROXY" "sudo sh -c 'cd /etc/bench \
    && sed \"s/^semantic = false\$/semantic = true/\" wafi-waf.toml > wafi-default.toml \
    && grep -qx \"semantic = true\" wafi-default.toml \
    && printf \"[defaults]\\nwaf = { mode = \\\"block\\\", semantic = { block_at = \\\"high\\\" } }\\n\" > security-high.toml \
    && sed s/security-block.toml/security-high.toml/ wafi-default.toml > wafi-high.toml \
    && grep -q security-high.toml wafi-high.toml \
    && wafi-gateway check --config wafi-default.toml > /dev/null && wafi-gateway check --config wafi-high.toml > /dev/null'" \
    || { echo "could not make the wafi-default and wafi-high variants" >&2; return 1; }
}

# The engines with a WAF, and without.
WAF_ENGINES=(wafi-waf nginx-waf envoy-waf caddy-waf)
PLAIN_ENGINES=(wafi nginx haproxy envoy caddy)
# The smoke mode's: two of each.
[ "${SMOKE:-}" = 1 ] && WAF_ENGINES=(wafi-waf nginx-waf) PLAIN_ENGINES=(wafi nginx)

# The -rec variants: the same rules plus the request body checks of
# ModSecurity's modsecurity.conf-recommended (200002 REQBODY_ERROR, 200003
# MULTIPART_STRICT_ERROR, 200004 MULTIPART_UNMATCHED_BOUNDARY), for rigs
# set up before waf.conf.in had them (a1acf47; a rig keeps its waf.conf
# until setup.sh runs again): wafi-rec, nginx-rec, caddy-rec. Envoy's
# filter loads Coraza's recommended configuration (@demo-conf), which has
# them already, and so does wafi-gateway's built-in engine configuration
# (crates/wafi-core/waf/engine.conf): wafi-rec is wafi-waf under the -rec
# name.
make_rec_variants() {
cat > "$OUT/rec.conf" <<'REC'
SecRule REQBODY_ERROR "!@eq 0" "id:'200002',phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.',logdata:'%{reqbody_error_msg}',severity:2"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:'200003',phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation'"
SecRule MULTIPART_UNMATCHED_BOUNDARY "@eq 1" "id:'200004',phase:2,t:none,log,deny,msg:'Multipart parser detected a possible unmatched boundary.'"
REC
cat > "$OUT/mkrec.sh" <<'MK'
set -e
if grep -q "id:'200002'" /etc/bench/waf.conf; then cp /etc/bench/waf.conf /etc/bench/waf-rec.conf; else
awk 'NR == FNR { rec = rec $0 "\n"; next } { print } /id:.200001./ { printf "%s", rec }' \
  waffled-rec.conf /etc/bench/waf.conf > /etc/bench/waf-rec.conf; fi
sed 's,/etc/bench/waf.conf,/etc/bench/waf-rec.conf,' /etc/bench/wafi-waf.toml > /etc/bench/wafi-rec.toml
sed 's,/etc/bench/waf.conf,/etc/bench/waf-rec.conf,' /etc/bench/nginx-waf.conf > /etc/bench/nginx-rec.conf
sed 's,/etc/bench/waf.conf,/etc/bench/waf-rec.conf,' /etc/bench/Caddyfile-waf > /etc/bench/Caddyfile-rec
grep -c "id:'20000[234]'" /etc/bench/waf-rec.conf
MK
  scp -q "$OUT/rec.conf" "${PROXY}:waffled-rec.conf"
  scp -q "$OUT/mkrec.sh" "${PROXY}:waffled-mkrec.sh"
  [ "$(ssh -n "$PROXY" 'sudo sh waffled-mkrec.sh')" = 3 ] || { echo "could not make the -rec variants" >&2; return 1; }
}
