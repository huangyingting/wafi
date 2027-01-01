#!/usr/bin/env bash
# Installs the rig this job runs on (hosts.sh): the backend, the client,
# and every proxy on the proxy machine with the given wafi-gateway binary.
#   setup.sh <wafi-gateway binary>
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
BIN=$1
source "$HERE/hosts.sh"
for h in "$PROXY" "$CLIENT" "$BACKEND"; do ssh -o StrictHostKeyChecking=accept-new -n "$h" 'mkdir -p bench'; done
scp -q "$HERE"/{common.sh,backend.sh,slow.go} "$BACKEND:bench/"
scp -q "$HERE"/{common.sh,client.sh} "$CLIENT:bench/"
scp -q -r "$HERE"/{common.sh,proxy.sh} "$HERE/../waf-engine/waf.conf.in" "$REPO/third_party/coreruleset" \
  "$PROXY:bench/"
scp -q -- "$BIN" "$PROXY:bench/wafi-gateway"
# A CRS 3 release for the acc33 variants (proxy.sh), if given: CRS3=<release dir>.
[ -n "${CRS3:-}" ] && ssh -n "$PROXY" 'rm -rf bench/crs3' && scp -q -r -- "$CRS3" "$PROXY:bench/crs3"
# Each machine's installer; a failure (sudo refused, a step failing) fails
# the whole setup instead of passing unnoticed.
ssh -n "$BACKEND" 'sudo -n bash bench/backend.sh < /dev/null > bench/setup.log 2>&1; s=$?; tail -2 bench/setup.log; exit $s' &
pb=$!
ssh -n "$CLIENT" 'sudo -n bash bench/client.sh < /dev/null > bench/setup.log 2>&1; s=$?; tail -1 bench/setup.log; exit $s' &
pc=$!
ssh -n "$PROXY" "$(printf 'cd bench && sudo -n BACKEND=%q bash ./proxy.sh < /dev/null > setup.log 2>&1; s=$?; tail -7 setup.log; exit $s' "$BACKEND_IP")" &
pp=$!
failed=""
wait $pb || failed+=" backend"
wait $pc || failed+=" client"
wait $pp || failed+=" proxy"
[ -z "$failed" ] || { echo "setup failed on:$failed (bench/setup.log there)" >&2; exit 1; }
