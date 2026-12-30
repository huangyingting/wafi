#!/bin/bash
# (Re)creates the build VM (docs/development/build-and-rigs.md): a Spot D48ds_v5 in
# this machine's VNet at 10.0.0.5, evicted by DEALLOCATION (its disk, toolchain,
# warm builds and test data survive an eviction; the first one, with the
# Delete policy, lost all of it on 2026-12-28), then provisions it: build
# packages, Rust (clippy, rustfmt, wasm32-wasip1, llvm-tools, cargo-llvm-cov)
# for azureuser, the tools of the gate and the daily run
# (build-vm-provision.sh: Redis, Docker, Node.js, Go, Chrome, valgrind,
# nightly, cargo-fuzz, ...), and the test data in ~/persist (vm-ensure.sh
# restores it to /mnt after a start), with the guard model in
# testdata/guard-model (the gate's and tools/compare's tests).
#   build-vm-up.sh            create and provision
set -euo pipefail
RG=${BUILD_VM_RG:-wafi-build-sea} NAME=${BUILD_VM_NAME:-build-sea} LOC=southeastasia
IP=10.0.0.5 SIZE=${BUILD_VM_SIZE:-Standard_D48ds_v5}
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
ssh azureuser@$IP bash -s <"$(dirname "$0")/vm-tools.sh"
ssh -n azureuser@$IP "mkdir -p ~/persist/testdata/guard-model"
# What the gate needs besides (Redis, Node.js, Go, Chrome, Docker, ...):
# build-vm-provision.sh, which gates.sh also runs to catch up.
rsync -a "$(dirname "$0")/build-vm-provision.sh" azureuser@$IP:persist/
rsync -a "$(dirname "$0")/../../fleet/actuator/requirements.txt" azureuser@$IP:persist/actuator-requirements.txt
ssh -n azureuser@$IP 'ACTUATOR_REQUIREMENTS=~/persist/actuator-requirements.txt ~/persist/build-vm-provision.sh'
rsync -a ~/wafi-work/testdata/ azureuser@$IP:persist/testdata/
MODEL=${GUARD_MODEL:-$HOME/models/deberta-v3-base-prompt-injection-v2}
rsync -a "$MODEL"/{config.json,tokenizer.json,model.safetensors,LICENSE} azureuser@$IP:persist/testdata/guard-model/
ssh -n azureuser@$IP 'rsync -a ~/persist/testdata/ /mnt/build/testdata/ && du -sh /mnt/build/testdata'
echo "build VM ready"
