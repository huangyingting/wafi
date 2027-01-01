#!/usr/bin/env bash
# The attacker, the rig's client: trafgen floods the gateway (GW) from this
# host's own address (xdp.py), which reads this host's MAC from the line
# "mac <address>".
set -euo pipefail
bash /tmp/bench/common.sh
apt-get install -y -qq netsniff-ng sysstat ethtool jq iptables > /dev/null
GW=${GW:?GW: the gateway address}
# Replies to the flood's SYNs are not answered (no RST to the gateway).
iptables -C OUTPUT -d "$GW" -p tcp --tcp-flags RST RST -j DROP 2>/dev/null || iptables -A OUTPUT -d "$GW" -p tcp --tcp-flags RST RST -j DROP
echo "mac $(cat /sys/class/net/eth0/address)"
{ trafgen -v 2>&1 || true; } | sed -n 1p; nproc
