#!/usr/bin/env bash
# Creates or checks everything the machines need in Azure, once
# (docs/development/machines.md, "Setting up"). Idempotent: a second run
# reports every item as present and changes nothing ("0 changes").
#
#   infra/machines/setup.sh [--user <UPN or object id>]... [--github]
#
#   --user     who may use the machines: the roles of the document's
#              permission table (default: the signed-in user)
#   --github   also the GitHub side of the reaper: the `machines`
#              environment (deployments from dev only) and its variables
#
# What it makes, in resource group wafi-machines (infra/machines.toml):
#   the storage account (shared key off, public blob access off), its
#   containers and lifecycle rules; the image gallery and its image
#   definitions; the network security group; the custom role
#   wafi-machine-self-delete; the reaper's identity (a user-assigned managed
#   identity with a federated credential for GitHub's OIDC tokens) and its
#   roles; the users' roles.
# Needs Owner (or Contributor and User Access Administrator) on the
# subscription.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO_SLUG=huangyingting/wafi
inv() { python3 "$HERE/inventory.py" get "$@"; }
SUB=$(inv defaults.subscription) LOC=$(inv defaults.location) RG=$(inv defaults.resource_group)
SA=$(inv defaults.storage_account) GALLERY=$(inv defaults.gallery) NSG=$(inv defaults.nsg)
VNET=$(inv defaults.vnet) SUBNET_NAME=$(inv defaults.subnet)
SUBNET=$VNET/subnets/$SUBNET_NAME
RGID=/subscriptions/$SUB/resourceGroups/$RG
SAID=$RGID/providers/Microsoft.Storage/storageAccounts/$SA
REAPER=wafi-machines-reaper
SELF_DELETE=wafi-machine-self-delete
CONTAINERS=(slots machines tickets jobs cache)

users=() github=0
while [ $# -gt 0 ]; do
  case $1 in
    --user) users+=("$2"); shift 2 ;;
    --github) github=1; shift ;;
    *) echo "usage: setup.sh [--user <UPN or object id>]... [--github]" >&2; exit 2 ;;
  esac
done
az account set -s "$SUB"
changes=0
have() { echo "  = $*"; }
made() { echo "  + $*"; changes=$((changes + 1)); }

echo "resource group $RG"
if [ "$(az group exists -n "$RG")" = true ]; then have "$RG"; else
  az group create -n "$RG" -l "$LOC" -o none; made "$RG"
fi

echo "storage account $SA"
want='{"allowBlobPublicAccess":false,"allowSharedKeyAccess":false,"enableHttpsTrafficOnly":true,"minimumTlsVersion":"TLS1_2"}'
props='{allowBlobPublicAccess:allowBlobPublicAccess,allowSharedKeyAccess:allowSharedKeyAccess,enableHttpsTrafficOnly:enableHttpsTrafficOnly,minimumTlsVersion:minimumTlsVersion}'
if ! got=$(az storage account show -g "$RG" -n "$SA" --query "$props" -o json 2>/dev/null); then
  az storage account create -g "$RG" -n "$SA" -l "$LOC" --sku Standard_LRS --kind StorageV2 \
    --access-tier Hot --allow-shared-key-access false --allow-blob-public-access false \
    --min-tls-version TLS1_2 --https-only true -o none
  made "$SA (Standard_LRS, shared key off, public blob access off)"
elif [ "$(jq -cS . <<<"$got")" = "$(jq -cS . <<<"$want")" ]; then have "$SA"; else
  az storage account update -g "$RG" -n "$SA" --allow-shared-key-access false --allow-blob-public-access false \
    --min-tls-version TLS1_2 --https-only true -o none
  made "$SA: settings corrected (was $got)"
fi
# Last-access tracking: the dependency bundles expire 14 days after their
# last download, not their upload.
if [ "$(az storage account blob-service-properties show -g "$RG" -n "$SA" \
    --query 'lastAccessTimeTrackingPolicy.enable' -o tsv)" = true ]; then have "last access tracking"; else
  az storage account blob-service-properties update -g "$RG" -n "$SA" --enable-last-access-tracking true -o none
  made "last access tracking"
fi
for c in "${CONTAINERS[@]}"; do
  if az storage container-rm show -g "$RG" --storage-account "$SA" -n "$c" -o none 2>/dev/null; then have "container $c"; else
    az storage container-rm create -g "$RG" --storage-account "$SA" -n "$c" --public-access off -o none
    made "container $c"
  fi
done
policy=$(jq -cS 'walk(if type == "number" then . + 0 else . end)' "$HERE/lifecycle.json")
got=$(az storage account management-policy show -g "$RG" --account-name "$SA" --query policy -o json 2>/dev/null |
  jq -cS '{rules: [.rules[] | del(.. | nulls)]} | walk(if type == "number" then . + 0 else . end)' || true)
if [ "$got" = "$policy" ]; then have "lifecycle rules"; else
  az storage account management-policy create -g "$RG" --account-name "$SA" --policy "@$HERE/lifecycle.json" -o none
  made "lifecycle rules (jobs/ 30 days, cache/ 14 days unread, tickets/ 1 day)"
fi

echo "image gallery $GALLERY"
if az sig show -g "$RG" -r "$GALLERY" -o none 2>/dev/null; then have "$GALLERY"; else
  az sig create -g "$RG" -r "$GALLERY" -l "$LOC" --description "WaFi machine images (docs/development/machines.md)" -o none
  made "$GALLERY"
fi
# Trusted Launch (secure boot, virtual TPM): the images are captured from
# Trusted Launch VMs, and the machines run as such.
for def in build:x64 rig:x64 build-arm64:Arm64; do
  name=${def%%:*} arch=${def#*:}
  sec=$(az sig image-definition show -g "$RG" -r "$GALLERY" -i "$name" \
    --query "features[?name=='SecurityType'].value | [0]" -o tsv 2>/dev/null || echo missing)
  if [ "$sec" = TrustedLaunch ]; then have "image definition $name"; continue; fi
  if [ "$sec" != missing ]; then # features cannot change: recreate a definition without versions
    if [ -n "$(az sig image-version list -g "$RG" -r "$GALLERY" -i "$name" --query '[].name' -o tsv)" ]; then
      echo "setup.sh: image definition $name has security type $sec and versions; delete them first" >&2; exit 1
    fi
    az sig image-definition delete -g "$RG" -r "$GALLERY" -i "$name" -o none
  fi
  az sig image-definition create -g "$RG" -r "$GALLERY" -i "$name" -l "$LOC" --os-type Linux --os-state Generalized \
    --hyper-v-generation V2 --architecture "$arch" --publisher WaFi --offer machines --sku "$name" \
    --features "SecurityType=TrustedLaunch IsAcceleratedNetworkSupported=true" -o none
  made "image definition $name ($arch, Trusted Launch)"
done

echo "network security group $NSG"
if az network nsg show -g "$RG" -n "$NSG" -o none 2>/dev/null; then
  rules=$(az network nsg rule list -g "$RG" --nsg-name "$NSG" --query "length([?direction=='Inbound'])" -o tsv)
  [ "$rules" = 0 ] || { echo "setup.sh: $NSG has $rules inbound rules of its own; remove them" >&2; exit 1; }
  have "$NSG (no inbound rules)"
else
  az network nsg create -g "$RG" -n "$NSG" -l "$LOC" -o none; made "$NSG"
fi

echo "custom role $SELF_DELETE"
role_json=$(jq --arg scope "$RGID" '.AssignableScopes = [$scope]' "$HERE/self-delete-role.json")
got=$(az role definition list --custom-role-only true --name "$SELF_DELETE" --scope "$RGID" -o json)
if [ "$(jq length <<<"$got")" = 0 ]; then
  az role definition create --role-definition "$role_json" -o none; made "$SELF_DELETE"
elif [ "$(jq -cS '.[0].permissions[0].actions | sort' <<<"$got")" = "$(jq -cS '.Actions | sort' <<<"$role_json")" ]; then
  have "$SELF_DELETE"
else
  az role definition update --role-definition "$(jq --arg id "$(jq -r '.[0].name' <<<"$got")" '.Id = $id' <<<"$role_json")" -o none
  made "$SELF_DELETE: actions updated"
fi
self_delete_id=""
for _ in $(seq 30); do # a new role definition takes a moment to be listed
  self_delete_id=$(az role definition list --custom-role-only true --name "$SELF_DELETE" --scope "$RGID" --query '[0].name' -o tsv)
  [ -n "$self_delete_id" ] && break
  sleep 5
done
[ -n "$self_delete_id" ] || { echo "setup.sh: $SELF_DELETE not listed" >&2; exit 1; }

# role <principal id> <principal type> <role name or id> <scope> [condition]
assigned=""
role() {
  local id=$1 type=$2 r=$3 scope=$4 cond=${5:-} rid
  rid=$(az role definition list --name "$r" --scope "$RGID" --query '[0].name' -o tsv 2>/dev/null || true)
  [ -n "$rid" ] || rid=$r
  if [ "${assigned%%|*}" != "$id" ]; then # "<role id> <scope>" lines, lower case
    assigned="$id|$(az role assignment list --assignee-object-id "$id" --all --query '[].[roleDefinitionId, scope]' -o tsv |
      sed -E 's|^.*/([^/	]+)	|\1 |' | tr '[:upper:]' '[:lower:]')"
  fi
  if grep -qxF "$(echo "$rid $scope" | tr '[:upper:]' '[:lower:]')" <<<"${assigned#*|}"; then
    have "$r on ${scope##*/}"
    return
  fi
  local args=(--assignee-object-id "$id" --assignee-principal-type "$type" --role "$rid" --scope "$scope" -o none)
  [ -z "$cond" ] || args+=(--condition "$cond" --condition-version 2.0)
  for _ in $(seq 12); do # a new principal takes a moment to replicate
    if az role assignment create "${args[@]}" 2>/dev/null; then made "$r on ${scope##*/}"; assigned=""; return; fi
    sleep 10
  done
  az role assignment create "${args[@]}"
}

echo "reaper identity $REAPER"
if ! reaper=$(az identity show -g "$RG" -n "$REAPER" -o json 2>/dev/null); then
  reaper=$(az identity create -g "$RG" -n "$REAPER" -l "$LOC" -o json); made "$REAPER"
else have "$REAPER"; fi
reaper_pid=$(jq -r .principalId <<<"$reaper") reaper_cid=$(jq -r .clientId <<<"$reaper")
# The subject of the repository's OIDC tokens for the environment: GitHub
# names the repository by name and immutable id when the repository uses
# immutable subjects ("repo:<owner>@<id>/<repo>@<id>"), which it reports.
prefix=$(gh api "repos/$REPO_SLUG/actions/oidc/customization/sub" --jq .sub_claim_prefix 2>/dev/null || true)
subject="${prefix:-repo:$REPO_SLUG}:environment:machines"
got=$(az identity federated-credential list -g "$RG" --identity-name "$REAPER" --query "[?name=='github-machines'].subject | [0]" -o tsv)
if [ "$got" = "$subject" ]; then have "federated credential $subject"; else
  verb=create; [ -n "$got" ] && verb=update
  az identity federated-credential $verb -g "$RG" --identity-name "$REAPER" -n github-machines \
    --issuer https://token.actions.githubusercontent.com --subject "$subject" --audiences api://AzureADTokenExchange -o none
  made "federated credential $subject"
fi
role "$reaper_pid" ServicePrincipal "Virtual Machine Contributor" "$RGID"
role "$reaper_pid" ServicePrincipal "Network Contributor" "$RGID"
for c in machines slots jobs; do
  role "$reaper_pid" ServicePrincipal "Storage Blob Data Contributor" "$SAID/blobServices/default/containers/$c"
done

echo "users"
[ ${#users[@]} -gt 0 ] || users=("$(az ad signed-in-user show --query id -o tsv)")
blob_id=ba92f5b4-2d11-453d-a403-e96b0029c9fe # Storage Blob Data Contributor
# Users assign the machines' identities their two roles, and only those.
cond="((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {$blob_id, $self_delete_id})) AND ((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR (@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {$blob_id, $self_delete_id}))"
for u in "${users[@]}"; do
  if [[ $u =~ ^[0-9a-f-]{36}$ ]]; then uid=$u; else uid=$(az ad user show --id "$u" --query id -o tsv); fi
  echo " $u"
  for r in "Virtual Machine Contributor" "Network Contributor" "Virtual Machine Administrator Login" \
      "Storage Blob Data Contributor" "Reader"; do
    role "$uid" User "$r" "$RGID"
  done
  role "$uid" User "Role Based Access Control Administrator" "$RGID" "$cond"
  # Joining the machines' NICs to the shared subnet.
  role "$uid" User "Virtual Machine Contributor" "$SUBNET"
done

if [ $github = 1 ]; then
  echo "GitHub environment machines ($REPO_SLUG)"
  env_json=$(gh api "repos/$REPO_SLUG/environments/machines" 2>/dev/null || true)
  if [ "$(jq -r '.deployment_branch_policy.custom_branch_policies // false' <<<"${env_json:-null}")" = true ]; then
    have "environment machines"
  else
    gh api -X PUT "repos/$REPO_SLUG/environments/machines" --input - >/dev/null <<<'{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}'
    made "environment machines (custom branch policy)"
  fi
  if gh api "repos/$REPO_SLUG/environments/machines/deployment-branch-policies" --jq '.branch_policies[].name' | grep -qx dev; then
    have "deployments from dev only"
  else
    gh api -X POST "repos/$REPO_SLUG/environments/machines/deployment-branch-policies" -f name=dev -f type=branch >/dev/null
    made "deployments from dev only"
  fi
  for kv in "AZURE_CLIENT_ID=$reaper_cid" "AZURE_TENANT_ID=$(az account show --query tenantId -o tsv)" "AZURE_SUBSCRIPTION_ID=$SUB"; do
    k=${kv%%=*} v=${kv#*=}
    if [ "$(gh variable get "$k" --env machines -R "$REPO_SLUG" 2>/dev/null)" = "$v" ]; then have "variable $k"; else
      gh variable set "$k" --env machines -R "$REPO_SLUG" --body "$v"; made "variable $k"
    fi
  done
fi
echo "setup.sh: $changes changes"
