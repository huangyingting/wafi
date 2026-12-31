#!/usr/bin/env bash
# Kernel and limits for benchmarking (the rig's three hosts).
set -euo pipefail
# No service restarted by apt's needrestart (scripts/perf/proxies/common.sh).
mkdir -p /etc/needrestart/conf.d
echo "\$nrconf{restart} = 'l';" > /etc/needrestart/conf.d/90-bench.conf
cat > /etc/sysctl.d/90-bench.conf <<'SYS'
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.core.netdev_max_backlog = 250000
net.ipv4.ip_local_port_range = 1024 65000
net.ipv4.tcp_tw_reuse = 1
fs.file-max = 2000000
SYS
sysctl --system > /dev/null
cat > /etc/security/limits.d/90-bench.conf <<'LIM'
* soft nofile 1000000
* hard nofile 1000000
root soft nofile 1000000
root hard nofile 1000000
LIM
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
