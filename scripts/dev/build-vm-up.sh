#!/bin/bash
# (Re)creates a build VM (docs/development/build-and-rigs.md): a Spot D48ds_v5 in
# this machine's VNet (VM 1: build-sea at 10.0.0.5; BUILD_VM_N=2: build-sea-2
# at 10.0.0.6, vm-select.sh), evicted by DEALLOCATION (its disk, toolchain,
# warm builds and test data survive an eviction; the first one, with the
# Delete policy, lost all of it on 2026-12-28), then provisions it: build
# packages, Rust (clippy, rustfmt, wasm32-wasip1, llvm-tools, cargo-llvm-cov)
# for azureuser, the tools of the gate and the daily run
# (build-vm-provision.sh: Redis, Docker, Node.js, Go, Chrome, valgrind,
# nightly, cargo-fuzz, ...), and the test data in ~/persist (vm-ensure.sh
# restores it to /mnt after a start), with the guard model in
# testdata/guard-model (the gate's and tools/compare's tests).
#   [BUILD_VM_N=<n>] build-vm-up.sh       create and provision
# The test data and the guard model come from this machine
# (~/wafi-work/testdata, GUARD_MODEL); with BUILD_VM_FROM=<n>, ~/persist's
# testdata, guard-model and wafi-datasets-v2 (scripts/waf/regression.sh's
# slices) come from build VM n instead, which must be running.
set -euo pipefail
source "$(dirname "$0")/vm-select.sh"
RG=$VM_RG NAME=$VM_NAME LOC=southeastasia
IP=$VM_IP SIZE=${BUILD_VM_SIZE:-Standard_D48ds_v5}
# Busy while it runs: vm-idle.sh must not deallocate a VM half provisioned.
touch "$VM_STATE/active/up.$$"
trap 'rm -f "$VM_STATE/active/up.$$"; date +%s > "$VM_STATE/last-active"' EXIT
SUBNET=$(az network vnet subnet show -g agentos --vnet-name AgentOS-vnet -n default --query id -o tsv)
az group create -n "$RG" -l $LOC -o none
az network nsg show -g "$RG" -n "$NAME-nsg" -o none 2>/dev/null || az network nsg create -g "$RG" -n "$NAME-nsg" -l $LOC -o none
az network public-ip show -g "$RG" -n "$NAME-ip" -o none 2>/dev/null || \
  az network public-ip create -g "$RG" -n "$NAME-ip" -l $LOC --sku Standard -o none
az network nic show -g "$RG" -n "$NAME-nic" -o none 2>/dev/null || \
  az network nic create -g "$RG" -n "$NAME-nic" -l $LOC --subnet "$SUBNET" --private-ip-address $IP \
    --public-ip-address "$NAME-ip" --network-security-group "$NAME-nsg" --accelerated-networking true -o none
az vm create -g "$RG" -n "$NAME" -l $LOC --image Canonical:ubuntu-24_04-lts:server:latest --size "$SIZE" \
  --nics "$NAME-nic" --priority Spot --eviction-policy Deallocate --max-price -1 \
  --admin-username azureuser --ssh-key-values ~/.ssh/id_rsa.pub --os-disk-size-gb 256 -o none
ssh-keygen -q -f ~/.ssh/known_hosts -R $IP >/dev/null 2>&1 || true
for _ in $(seq 60); do ssh -n -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 azureuser@$IP true 2>/dev/null && break; sleep 5; done
ssh -n azureuser@$IP 'set -e
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential clang cmake pkg-config git jq rsync valgrind curl redis-server >/dev/null
  # Redis only for the tests (scripts/test/redis-servers.sh starts its own).
  sudo systemctl disable --now redis-server >/dev/null 2>&1 || true
  echo "* soft nofile 1048576" | sudo tee -a /etc/security/limits.conf >/dev/null
  echo "* hard nofile 1048576" | sudo tee -a /etc/security/limits.conf >/dev/null
  curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal >/dev/null 2>&1
  source ~/.cargo/env
  rustup component add clippy rustfmt >/dev/null 2>&1
  rustup target add wasm32-wasip1 >/dev/null 2>&1
  # Coverage (scripts/test/coverage.sh): llvm-tools and cargo-llvm-cov.
  rustup component add llvm-tools >/dev/null 2>&1
  command -v cargo-llvm-cov >/dev/null || cargo install --locked -q cargo-llvm-cov
  sudo install -d -o azureuser -g azureuser /mnt/build
  cargo --version'
ssh -n azureuser@$IP "mkdir -p ~/persist/testdata/guard-model"
# What the gate and the daily run need besides (Redis, Node.js, Go, Chrome,
# Docker, nightly, cargo-fuzz, ...): build-vm-provision.sh, which gates.sh
# and daily.sh also run to catch up.
rsync -a "$(dirname "$0")/build-vm-provision.sh" azureuser@$IP:persist/
ssh -n azureuser@$IP persist/build-vm-provision.sh
if [ -n "${BUILD_VM_FROM:-}" ]; then
  # VM to VM through this machine, a stream: nothing lands here.
  FROM=azureuser@10.0.0.$((4 + BUILD_VM_FROM)) # vm-select.sh's addresses
  ssh -n "$FROM" 'cd ~/persist && tar cf - $(ls -d testdata guard-model wafi-datasets-v2 2>/dev/null)' |
    ssh azureuser@$IP 'cd ~/persist && tar xf -'
else
  rsync -a ~/wafi-work/testdata/ azureuser@$IP:persist/testdata/
  MODEL=${GUARD_MODEL:-$HOME/models/deberta-v3-base-prompt-injection-v2}
  rsync -a "$MODEL"/{config.json,tokenizer.json,model.safetensors,LICENSE} azureuser@$IP:persist/testdata/guard-model/
fi
ssh -n azureuser@$IP 'rsync -a ~/persist/testdata/ /mnt/build/testdata/ && du -sh /mnt/build/testdata'
echo "build VM $NAME ($IP) ready"
