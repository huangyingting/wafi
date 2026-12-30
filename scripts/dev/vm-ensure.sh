#!/bin/bash
# Makes sure a build VM is up (docs/development/build-and-rigs.md; which one:
# BUILD_VM_N, vm-select.sh): starts it if deallocated, waits for SSH, and puts back what its temporary disk (/mnt,
# wiped on deallocation) lost: the test data, kept on the OS disk under
# ~/persist. Serialised with a lock, so workers may call it together.
# Every caller also marks itself active (the VM's active/), which vm-idle.sh reads.
set -uo pipefail
source "$(dirname "$0")/vm-select.sh"
exec 9> "$VM_STATE/.vm.lock"
flock 9
state=$(az vm get-instance-view -g "$VM_RG" -n "$VM_NAME" \
  --query "instanceView.statuses[?starts_with(code,'PowerState/')].code | [0]" -o tsv 2>/dev/null)
if [ "$state" != "PowerState/running" ]; then
  echo "build VM $VM_NAME is ${state:-unknown}: starting it" >&2
  if ! az vm start -g "$VM_RG" -n "$VM_NAME" -o none 2>&1 >&2; then
    echo "build VM $VM_NAME did not start (Spot capacity?): build locally or on another build VM" >&2
    exit 1
  fi
fi
for _ in $(seq 60); do ssh -n -o ConnectTimeout=5 -o BatchMode=yes "$VM" true 2>/dev/null && break; sleep 5; done
ssh -n "$VM" '[ -d /mnt/build ] || sudo install -d -o azureuser -g azureuser /mnt/build
  [ -d /mnt/build/testdata ] || rsync -a ~/persist/testdata/ /mnt/build/testdata/' >&2
date +%s > "$VM_STATE/last-active"
