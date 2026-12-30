#!/bin/bash
# Run from cron, one line per build VM (crontab: */5 * * * * [BUILD_VM_N=<n>]
# <repo>/scripts/dev/vm-idle.sh): deallocates the build VM once nothing has
# used it for IDLE seconds (default 20 minutes). Busy means a live caller
# (<VM state>/active/<label>.<pid> with that process alive), activity within
# IDLE (<VM state>/last-active), or load on the VM itself (someone working
# over SSH). The VM state is vm-select.sh's: ci/ for VM 1, ci/vm<n>/ else.
set -uo pipefail
source "$(dirname "$0")/vm-select.sh"
IDLE=${IDLE:-1200}
log() { echo "$(date -u +%FT%TZ) $*" >> "$VM_STATE/vm-idle.log"; }
for f in "$VM_STATE"/active/*; do
  [ -e "$f" ] || continue
  if kill -0 "${f##*.}" 2>/dev/null; then exit 0; fi
  rm -f "$f"
done
last=$(cat "$VM_STATE/last-active" 2>/dev/null || echo 0)
[ $(( $(date +%s) - last )) -lt "$IDLE" ] && exit 0
exec 9> "$VM_STATE/.vm.lock"
flock -n 9 || exit 0
state=$(az vm get-instance-view -g "$VM_RG" -n "$VM_NAME" \
  --query "instanceView.statuses[?starts_with(code,'PowerState/')].code | [0]" -o tsv 2>/dev/null)
[ "$state" = "PowerState/running" ] || exit 0
load=$(ssh -n -o ConnectTimeout=5 -o BatchMode=yes "$VM" "cut -d' ' -f1 /proc/loadavg" 2>/dev/null || echo 0)
if awk -v l="$load" 'BEGIN { exit !(l > 2) }'; then log "idle by our count but load $load: kept"; exit 0; fi
log "idle for $(( $(date +%s) - last ))s, load $load: deallocating"
az vm deallocate -g "$VM_RG" -n "$VM_NAME" --no-wait -o none 2>> "$VM_STATE/vm-idle.log"
