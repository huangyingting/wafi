#!/usr/bin/env bash
# Puts Azure Application Gateway (appgw.sh) on a rig as a bench-proxy engine,
# so the evaluation scripts run against it unchanged (docs/benchmarks/evaluation.md):
#   appgw-waf   HAProxy in TCP mode on the proxy machine's :443, passing the
#               bytes to the gateway's private frontend (10.0.250.10:443);
#               TLS, HTTP/2 and the WAF are the gateway's. The extra L4 hop
#               adds latency, so the performance runs target the gateway
#               directly (TARGET_OVERRIDE in scripts/eval/lib/env.sh) instead.
# and the like-for-like rule set for WaFi and nginx + ModSecurity:
#   wafi-waf33, nginx-waf33   CRS 3.3.2 (the base of DRS 2.1) at paranoia
#               level 1 and threshold 5, as the -waf variants (waf.conf.in,
#               with the request body checks 200002-200004).
#
#   RIG=n engine.sh install
set -euo pipefail
RIG=${RIG:?set RIG}
[[ "$RIG" =~ ^[0-9]+$ ]] || { echo "invalid RIG" >&2; exit 2; }
FRONT=${FRONT:-10.0.250.10}
PROXY=azureuser@10.0.0.${RIG}0
HERE=$(cd "$(dirname "$0")" && pwd)
[ "${1:-}" = install ] || { sed -n '2,16p' "$0"; exit 2; }
scp -q "$HERE/../../perf/waf-engine/waf.conf.in" "${PROXY}:waf.conf.in"
printf -v remote 'FRONT=%q bash -s' "$FRONT"
ssh "$PROXY" "$remote" <<'REMOTE'
set -euo pipefail
sudo mkdir -p /etc/bench/ext
sudo tee /etc/bench/appgw-tcp.cfg > /dev/null <<CFG
global
  maxconn 200000
defaults
  mode tcp
  timeout connect 5s
  timeout client 120s
  timeout server 120s
frontend in
  bind :443
  default_backend gw
backend gw
  server gw $FRONT:443
CFG
sudo tee /etc/bench/ext/appgw-waf.start > /dev/null <<'S'
#!/bin/sh
exec haproxy -D -f /etc/bench/appgw-tcp.cfg
S
# bench-proxy stops every haproxy before an engine starts (pkill -x haproxy).
printf '#!/bin/sh\ntrue\n' | sudo tee /etc/bench/ext/appgw-waf.stop > /dev/null
sudo chmod 755 /etc/bench/ext/appgw-waf.start /etc/bench/ext/appgw-waf.stop
# CRS 3.3.2 at PL1 (production settings), beside the CRS 4.32 -waf variants.
test -d /opt/bench/crs3 || { echo "no /opt/bench/crs3 (setup.sh copies it when testdata has CRS 3.3)"; exit 1; }
sed "s|@CRS@|/opt/bench/crs3|" waf.conf.in | sudo tee /etc/bench/waf33.conf > /dev/null
sudo sed 's|/opt/bench/coreruleset|/opt/bench/crs3|' /etc/bench/wafi-waf.toml | sudo tee /etc/bench/wafi-waf33.toml > /dev/null
sudo sed 's|/etc/bench/waf.conf|/etc/bench/waf33.conf|' /etc/bench/nginx-waf.conf | sudo tee /etc/bench/nginx-waf33.conf > /dev/null
sudo wafi-gateway check --config /etc/bench/wafi-waf33.toml > /dev/null
sudo nginx -t -c /etc/bench/nginx-waf33.conf 2> /dev/null
echo installed
REMOTE
