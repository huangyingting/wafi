#!/usr/bin/env bash
# Kernel limits and packages for benchmarking (every rig machine).
set -euo pipefail
cat > /etc/sysctl.d/90-bench.conf <<'SYS'
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.core.netdev_max_backlog = 250000
net.ipv4.ip_local_port_range = 1024 65000
net.ipv4.tcp_tw_reuse = 1
fs.file-max = 4000000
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
apt-get install -y -qq jq curl sysstat linux-tools-common "linux-tools-$(uname -r)" > /dev/null 2>&1 \
  || apt-get install -y -qq jq curl sysstat > /dev/null
