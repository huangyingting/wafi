#!/bin/bash
# Makes sure the build VM is up (docs/development/build-and-rigs.md): starts it if
# deallocated, waits for SSH, and puts back what its temporary disk (/mnt,
# wiped on deallocation) lost: the test data, kept on the OS disk under
# ~/persist. Serialised with a lock, so workers may call it together.
# Every caller also marks itself active (ci/active/), which vm-idle.sh reads.
set -uo pipefail
VM_NAME=${BUILD_VM_NAME:-build-sea} VM_RG=${BUILD_VM_RG:-wafi-build-sea}
VM=${BUILD_VM:-azureuser@10.0.0.5}
CI=$(cd "$(dirname "$0")" && pwd)
STATE=${WAFI_CI_STATE:-$HOME/wafi-work/ci} # leases, activity marks, logs (not in the repo)
mkdir -p "$STATE"
mkdir -p "$STATE/active"
exec 9> "$STATE/.vm.lock"
flock 9
state=$(az vm get-instance-view -g "$VM_RG" -n "$VM_NAME" \
  --query "instanceView.statuses[?starts_with(code,'PowerState/')].code | [0]" -o tsv 2>/dev/null)
if [ "$state" != "PowerState/running" ]; then
  echo "build VM is ${state:-unknown}: starting it" >&2
  if ! az vm start -g "$VM_RG" -n "$VM_NAME" -o none 2>&1 >&2; then
    echo "build VM did not start (Spot capacity?): build locally instead" >&2
    exit 1
  fi
fi
for _ in $(seq 60); do ssh -n -o ConnectTimeout=5 -o BatchMode=yes "$VM" true 2>/dev/null && break; sleep 5; done
ssh -n "$VM" '[ -d /mnt/build ] || sudo install -d -o azureuser -g azureuser /mnt/build
  [ -d /mnt/build/testdata ] || rsync -a ~/persist/testdata/ /mnt/build/testdata/' >&2
date +%s > "$STATE/last-active"
