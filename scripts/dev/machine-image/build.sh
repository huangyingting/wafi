#!/usr/bin/env bash
# Builds a machine image (docs/development/machines.md, "Images") and keeps
# it as the only version of its definition in the gallery.
#
#   scripts/dev/machine-image/build.sh <build|rig|build-arm64>
#
# 1. A temporary Spot VM (Ubuntu 24.04, a managed OS disk, in the machines'
#    subnet and security group) with an SSH key made for this build only.
# 2. This tree's tracked and new files are copied there, and provision.sh
#    installs the image's software as root.
# 3. The VM is deprovisioned (waagent, cloud-init clean), deallocated,
#    generalised and captured into the gallery as a new version
#    (<year>.<month><day>.<hour><minute>, UTC).
# 4. The older versions are deleted, then the temporary VM with its disk,
#    NIC and public IP, and the key. The reaper deletes a temporary VM an
#    interrupted build left (tag wafi-image-build) after 6 hours.
# Needs Contributor on the resource group (VM, network and gallery writes).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
IMAGE=${1:?usage: build.sh <build|rig|build-arm64>}
inv() { python3 "$REPO/infra/machines/inventory.py" get "$@"; }
SUB=$(inv defaults.subscription) LOC=$(inv defaults.location) RG=$(inv defaults.resource_group)
GALLERY=$(inv defaults.gallery) NSG=$(inv defaults.nsg)
SUBNET=$(inv defaults.vnet)/subnets/$(inv defaults.subnet)
case $IMAGE in
  build) CLASS=build SIZE=Standard_D16ds_v5 BASE=Canonical:ubuntu-24_04-lts:server:latest ;;
  rig) CLASS=rig SIZE=Standard_D8ds_v5 BASE=Canonical:ubuntu-24_04-lts:server:latest ;;
  build-arm64) CLASS=build SIZE=Standard_D16pds_v6 BASE=Canonical:ubuntu-24_04-lts:server-arm64:latest ;;
  *) echo "build.sh: unknown image $IMAGE (build, rig, build-arm64)" >&2; exit 2 ;;
esac
SIZE=${IMAGE_BUILD_SIZE:-$SIZE}
VERSION=$(date -u +%Y).$((10#$(date -u +%m%d))).$((10#$(date -u +%H%M)))
NAME=img-$IMAGE-$(date -u +%m%d%H%M)
KEY=$(mktemp -d)
step() { echo "== $(date -u +%T) $*"; }
cleanup() {
  step "deleting the temporary VM $NAME"
  az vm delete -g "$RG" -n "$NAME" --yes -o none 2>/dev/null || true
  az network nic delete -g "$RG" -n "$NAME-nic" -o none 2>/dev/null || true
  az network public-ip delete -g "$RG" -n "$NAME-ip" -o none 2>/dev/null || true
  rm -rf "$KEY"
}
trap cleanup EXIT
az account set -s "$SUB"
ssh-keygen -q -t ed25519 -N '' -C "image build $NAME" -f "$KEY/id"
SSH=(ssh -i "$KEY/id" -o UserKnownHostsFile="$KEY/known_hosts" -o StrictHostKeyChecking=accept-new
  -o ServerAliveInterval=30 -o ConnectTimeout=10)

step "temporary VM $NAME ($SIZE, Spot)"
TAGS=(wafi-image-build="$IMAGE")
az network public-ip create -g "$RG" -n "$NAME-ip" -l "$LOC" --sku Standard --tags "${TAGS[@]}" -o none
az network nic create -g "$RG" -n "$NAME-nic" -l "$LOC" --subnet "$SUBNET" --public-ip-address "$NAME-ip" \
  --network-security-group "$NSG" --accelerated-networking true --tags "${TAGS[@]}" -o none
az vm create -g "$RG" -n "$NAME" -l "$LOC" --image "$BASE" --size "$SIZE" --nics "$NAME-nic" \
  --priority Spot --eviction-policy Delete --max-price -1 --admin-username azureuser \
  --ssh-key-values "$KEY/id.pub" --os-disk-size-gb 64 --storage-sku Premium_LRS --os-disk-delete-option Delete \
  --nic-delete-option Delete --security-type TrustedLaunch --enable-secure-boot true --enable-vtpm true \
  --tags "${TAGS[@]}" -o none
IP=$(az network nic show -g "$RG" -n "$NAME-nic" --query 'ipConfigurations[0].privateIPAddress' -o tsv)
for _ in $(seq 60); do "${SSH[@]}" -n "azureuser@$IP" true 2>/dev/null && break; sleep 5; done

step "copying the tree to $IP"
"${SSH[@]}" -n "azureuser@$IP" 'mkdir -p /tmp/wafi-src'
git -C "$REPO" ls-files -z --cached --others --exclude-standard |
  rsync -a --from0 --files-from=- -e "${SSH[*]}" "$REPO/" "azureuser@$IP:/tmp/wafi-src/"

step "provisioning ($CLASS)"
COMMIT=$(git -C "$REPO" rev-parse --short=12 HEAD)$(git -C "$REPO" diff --quiet HEAD || echo -dirty)
"${SSH[@]}" -n "azureuser@$IP" \
  "sudo bash /tmp/wafi-src/scripts/dev/machine-image/provision.sh $CLASS /tmp/wafi-src '$IMAGE $VERSION $COMMIT'"

step "deprovisioning"
"${SSH[@]}" -n "azureuser@$IP" 'sudo rm -rf /tmp/wafi-src && sudo cloud-init clean --logs --seed >/dev/null &&
  sudo truncate -s 0 /etc/machine-id && sudo waagent -deprovision+user -force >/dev/null 2>&1; sudo sync' || true
az vm deallocate -g "$RG" -n "$NAME" -o none
az vm generalize -g "$RG" -n "$NAME" -o none

step "capturing $GALLERY/$IMAGE $VERSION"
if ! az sig image-version create -g "$RG" -r "$GALLERY" -i "$IMAGE" -e "$VERSION" -l "$LOC" \
  --virtual-machine "$(az vm show -g "$RG" -n "$NAME" --query id -o tsv)" \
  --replica-count 1 --storage-account-type Standard_LRS -o none; then
  az sig image-version delete -g "$RG" -r "$GALLERY" -i "$IMAGE" -e "$VERSION" -o none 2>/dev/null || true
  echo "build.sh: capture failed" >&2
  exit 1
fi
for old in $(az sig image-version list -g "$RG" -r "$GALLERY" -i "$IMAGE" --query "[?name!='$VERSION'].name" -o tsv); do
  step "deleting the older version $old"
  az sig image-version delete -g "$RG" -r "$GALLERY" -i "$IMAGE" -e "$old" -o none
done
step "image $IMAGE $VERSION ready"
