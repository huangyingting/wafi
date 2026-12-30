#!/usr/bin/env bash
# Installs rig n (RIG, 2 by default; up.sh made it): the backend, the
# client, and every proxy on the proxy machine with the given wafi-gateway
# binary.
#   RIG=n setup.sh <wafi-gateway binary>
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
RIG=${RIG:-2} BIN=$1
[[ "$RIG" =~ ^[0-9]+$ ]] || { echo "invalid RIG: $RIG" >&2; exit 2; }
P=10.0.0.${RIG}0 C=10.0.0.${RIG}1 B=10.0.0.${RIG}2
# Not deallocated by rig-idle.sh while installing (a lease the caller holds
# already is kept).
"$REPO/scripts/dev/rig-lease.sh" hold "$RIG" setup.sh 90 2>/dev/null &&
  trap '"$REPO/scripts/dev/rig-lease.sh" release "$RIG" setup.sh' EXIT || true
for h in "$P" "$C" "$B"; do ssh -o StrictHostKeyChecking=accept-new -n "azureuser@$h" 'mkdir -p bench'; done
scp -q "$HERE"/{common.sh,backend.sh,slow.go} "azureuser@$B:bench/"
scp -q "$HERE"/{common.sh,client.sh} "azureuser@$C:bench/"
scp -q -r "$HERE"/{common.sh,proxy.sh} "$HERE/../waf-engine/waf.conf.in" "$REPO/third_party/coreruleset" \
  "azureuser@$P:bench/"
scp -q -- "$BIN" "azureuser@$P:bench/wafi-gateway"
# A CRS 3 release for the acc33 variants (proxy.sh), if given: CRS3=<release dir>.
[ -n "${CRS3:-}" ] && ssh -n "azureuser@$P" 'rm -rf bench/crs3' && scp -q -r -- "$CRS3" "azureuser@$P:bench/crs3"
# Each machine's installer; a failure (sudo refused, a step failing) fails
# the whole setup instead of passing unnoticed.
ssh -n "azureuser@$B" 'sudo -n bash bench/backend.sh < /dev/null > bench/setup.log 2>&1; s=$?; tail -2 bench/setup.log; exit $s' &
pb=$!
ssh -n "azureuser@$C" 'sudo -n bash bench/client.sh < /dev/null > bench/setup.log 2>&1; s=$?; tail -1 bench/setup.log; exit $s' &
pc=$!
ssh -n "azureuser@$P" "$(printf 'cd bench && sudo -n BACKEND=%q bash ./proxy.sh < /dev/null > setup.log 2>&1; s=$?; tail -7 setup.log; exit $s' "$B")" &
pp=$!
failed=""
wait $pb || failed+=" backend"
wait $pc || failed+=" client"
wait $pp || failed+=" proxy"
[ -z "$failed" ] || { echo "setup failed on:$failed (bench/setup.log there)" >&2; exit 1; }
