#!/usr/bin/env bash
# On the proxy machine: one line a second for <seconds> seconds, the CPU
# split (user, system, softirq, idle; all CPUs, %) and the proxies' resident
# memory (KiB, every process of theirs together):
#   sample.sh <seconds>   ->   "usr sys soft idle rss_kib" lines
for _ in $(seq "$1"); do
  cpu=$(LC_ALL=C mpstat 1 1 | awk '$2 == "all" && $NF ~ /^[0-9.]+$/ { print $3 + $4, $5, $8, $NF; exit }')
  rss=$(ps -eo rss,comm | awk '/wafi-gateway|nginx|haproxy|envoy|caddy/ { s += $1 } END { print s + 0 }')
  echo "$cpu $rss"
done
