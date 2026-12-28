#!/bin/bash
# Run from cron (crontab: */5 * * * * <repo>/scripts/ci/rig-idle.sh): deallocates a proxy-comparison rig
# (scripts/bench/proxies/up.sh; RIG n = resource group wafi-bench-sea[n],
# VMs at 10.0.0.n0-n2) that holds no lease (rig-lease.sh): 5 minutes after
# it was released, or, used without a lease, once all three of its VMs have
# been quiet for about 10 minutes (5-minute load average under 0.3) and up
# for more than 10 minutes. A leased rig is never deallocated.
set -uo pipefail
CI=$(cd "$(dirname "$0")" && pwd)
STATE=${WAFI_CI_STATE:-$HOME/wafi-work/ci} # leases, activity marks, logs (not in the repo)
mkdir -p "$STATE"
log() { echo "$(date -u +%FT%TZ) $*" >> "$STATE/rig-idle.log"; }
for rig in ${RIGS:-2 3 4 5 6 7}; do
  rg=wafi-bench-sea; [ "$rig" != 2 ] && rg=wafi-bench-sea$rig
  lease=$STATE/leases/rig$rig
  if [ -f "$lease" ] && [ "$(cut -d' ' -f2 "$lease")" -gt "$(date +%s)" ]; then continue; fi
  # Released and not leased again for 5 minutes: free, whatever its load.
  if [ -f "$lease.released" ] && [ $(( $(date +%s) - $(cat "$lease.released") )) -ge 300 ]; then
    ids=$(az vm list -g "$rg" --query "[].id" -o tsv 2>/dev/null)
    if [ -n "$ids" ]; then
      log "rig $rig released: deallocating"
      az vm deallocate --ids $ids --no-wait -o none 2>> "$STATE/rig-idle.log"
    fi
    rm -f "$lease.released"
    continue
  fi
  quiet=1 seen=0
  for h in 0 1 2; do
    l=$(ssh -n -o ConnectTimeout=4 -o BatchMode=yes azureuser@10.0.0.$rig$h \
      "awk '{ print \$2, \$3 }' /proc/loadavg; cut -d. -f1 /proc/uptime" 2>/dev/null) || continue
    seen=$((seen + 1))
    set -- $l
    awk -v a="$1" -v u="$3" 'BEGIN { exit !(a < 0.3 && u > 600) }' || quiet=0
  done
  # Nothing reachable: deallocated already, or not there.
  [ "$seen" -eq 0 ] && continue
  [ "$quiet" -eq 1 ] || continue
  ids=$(az vm list -g "$rg" --query "[].id" -o tsv 2>/dev/null)
  [ -n "$ids" ] || continue
  log "rig $rig quiet: deallocating"
  az vm deallocate --ids $ids --no-wait -o none 2>> "$STATE/rig-idle.log"
done
