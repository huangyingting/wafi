#!/usr/bin/env bash
# A proxy comparison rig (scripts/perf/proxies/README.md): three Spot VMs
# in this machine's VNet, reached by SSH on their private addresses. Each
# has a public IP for outbound access only: its NIC's security group keeps
# Azure's default inbound rules (the VNet only). Rig n (RIG, 2 by default):
#   proxy   10.0.0.<n>0  $PROXY_SIZE   (Standard_D4s_v5)   the proxy under test
#   client  10.0.0.<n>1  $CLIENT_SIZE  (Standard_D16s_v5)  wrk, wrk2, h2load
#   backend 10.0.0.<n>2  $BACKEND_SIZE (Standard_D8s_v5)   nginx upstream
#
#   RIG=n up.sh        create them (and the resource group); again: recreate
#                      the machines that are missing. Spot eviction
#                      deallocates (Delete once lost rig 2's client and its
#                      setup; the build VM learned the same, build-and-rigs.md)
#   RIG=n up.sh down   delete the resource group
#   RIG=n up.sh stop   deallocate its VMs (no compute charges; disks and
#                      setup kept)
#   RIG=n up.sh start  start them again
set -euo pipefail
RIG=${RIG:-2}
RG=wafi-bench-sea; [ "$RIG" != 2 ] && RG=wafi-bench-sea$RIG
LOC=southeastasia
SUFFIX=; [ "$RIG" != 2 ] && SUFFIX=$RIG
# The VNet of the machine that runs the scripts (SSH on private addresses).
SUBNET=$(az network vnet subnet show -g "${VNET_RG:-agentos}" --vnet-name "${VNET:-AgentOS-vnet}" -n "${SUBNET_NAME:-default}" --query id -o tsv)
if [ "${1:-}" = down ]; then
  az group delete -n "$RG" --yes --no-wait
  exit
fi
if [ "${1:-}" = stop ] || [ "${1:-}" = start ]; then
  verb=deallocate; [ "$1" = start ] && verb=start
  ids=$(az vm list -g "$RG" --query "[].id" -o tsv)
  [ -n "$ids" ] && az vm $verb --ids $ids -o none
  az vm list -g "$RG" -d --query "[].{vm:name, state:powerState}" -o tsv
  exit
fi
# Held while it is created and set up: rig-idle.sh deallocating a rig
# during its first boot left it with empty SSH host keys and sudoers files.
LEASE="$(dirname "$0")/../../dev/rig-lease.sh"
# Released when up.sh ends (a hold left behind blocked the rig for 90 minutes).
"$LEASE" hold "$RIG" up.sh 90 && trap '"$LEASE" release "$RIG" up.sh' EXIT || true
az group create -n "$RG" -l $LOC -o none
az network nsg create -g "$RG" -n bench-nsg -l $LOC -o none
vm() { # name, ip, size (a machine that exists is left as it is: running
       # up.sh again recreates only what an eviction removed)
  if az vm show -g "$RG" -n "$1" --query id -o tsv > /dev/null 2>&1; then echo "$1 $2 exists"; return; fi
  az network public-ip create -g "$RG" -n "$1-ip" -l $LOC --sku Standard -o none 2>/dev/null
  az network nic create -g "$RG" -n "$1-nic" -l $LOC --subnet "$SUBNET" --private-ip-address "$2" \
    --public-ip-address "$1-ip" --network-security-group bench-nsg --accelerated-networking true -o none
  az vm create -g "$RG" -n "$1" -l $LOC --image Canonical:ubuntu-24_04-lts:server:latest --size "$3" \
    --nics "$1-nic" --priority Spot --eviction-policy Deallocate --max-price -1 \
    --admin-username azureuser --ssh-key-values ~/.ssh/id_rsa.pub --os-disk-size-gb 64 \
    --os-disk-delete-option Delete -o none
  echo "$1 $2 up"
}
vm proxy$SUFFIX 10.0.0.${RIG}0 "${PROXY_SIZE:-Standard_D4s_v5}" &
vm client$SUFFIX 10.0.0.${RIG}1 "${CLIENT_SIZE:-Standard_D16s_v5}" &
vm backend$SUFFIX 10.0.0.${RIG}2 "${BACKEND_SIZE:-Standard_D8s_v5}" &
wait
