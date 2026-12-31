#!/usr/bin/env bash
# Creates or checks everything the machines need in Azure, once
# (docs/development/machines.md, "Setting up"). Idempotent: a second run
# reports every item as present and changes nothing ("0 changes").
#
#   infra/machines/setup.sh [--subscription <id>] [--user <UPN or object id>]... [--github]
#
#   --subscription  the Azure subscription of the machines; written, with
#                   its tenant, to the local file ~/.config/wafi/machines.toml
#                   (scripts/dev/machinelib/account.py: the ids are not in
#                   the public repository); without it, that file's (or
#                   WAFI_MACHINES_SUBSCRIPTION)
#   --user          who may use the machines: the roles of the document's
#                   permission table (default: the signed-in user)
#   --github        also the GitHub side of the reaper: the `machines`
#                   environment (deployments from dev only) and its secrets
#   --teardown      delete all of it instead (asks first; --yes does not):
#                   the resource group with every machine, the storage and
#                   the reaper's identity; the custom roles and their
#                   assignments; the environment's secrets; the Network
#                   Watchers that Azure made only for the machines' VNets
#
# Every az call names the subscription (never `az account set`: the
# default subscription is shared with other work).
#
# What it makes, in resource group wafi-machines (infra/machines.toml):
#   the storage account (shared key off, public blob access off), its
#   containers and lifecycle rules; a VNet, subnet and network security
#   group per region of the inventory (vms.py network); the custom role
#   wafi-machine-self-delete; the reaper's identity (a user-assigned managed
#   identity with a federated credential for GitHub's OIDC tokens) and its
#   roles; the users' roles.
# Needs Owner (or Contributor and User Access Administrator) on the
# subscription.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO_SLUG=huangyingting/wafi
ACCOUNT=$HERE/../../scripts/dev/machinelib/account.py
inv() { python3 "$HERE/inventory.py" get "$@"; }

users=() github=0 SUB= teardown=0 yes=0
while [ $# -gt 0 ]; do
  case $1 in
    --subscription) SUB=$2; shift 2 ;;
    --user) users+=("$2"); shift 2 ;;
    --github) github=1; shift ;;
    --teardown) teardown=1; shift ;;
    --yes) yes=1; shift ;;
    *) echo "usage: setup.sh [--subscription <id>] [--user <UPN or object id>]... [--github] | --teardown [--yes]" >&2
       exit 2 ;;
  esac
done
# az with the machines' subscription, for the commands about one (not the
# directory's `az ad`).
az() {
  case "$1" in
    ad|rest|extension|login) command az "$@" ;;
    *) command az "$@" --subscription "$SUB" ;;
  esac
}
if [ -n "$SUB" ]; then
  TENANT=$(command az account show --subscription "$SUB" --query tenantId -o tsv)
  echo "the machines' account: $(python3 "$ACCOUNT" write "$SUB" "$TENANT")"
else
  SUB=$(python3 "$ACCOUNT" get subscription) || exit 1
  TENANT=$(python3 "$ACCOUNT" get tenant) || exit 1
fi
LOC=$(inv defaults.location) RG=$(inv defaults.resource_group)
SA=$(inv defaults.storage_account)
RGID=/subscriptions/$SUB/resourceGroups/$RG
SAID=$RGID/providers/Microsoft.Storage/storageAccounts/$SA
REAPER=wafi-machines-reaper
SELF_DELETE=wafi-machine-self-delete
DEFENDER_FREE=wafi-machine-defender-free
CONTAINERS=(slots machines tickets jobs cache usage persist)
changes=0

if [ $teardown = 1 ]; then
  echo "teardown: resource group $RG (every machine, the storage account $SA, the reaper's identity),"
  echo "  the custom roles $SELF_DELETE and $DEFENDER_FREE and their assignments, the GitHub environment's"
  echo "  secrets, and the Network Watchers of regions where only the machines had a VNet"
  if [ $yes = 0 ]; then
    read -r -p "type the resource group's name to go on: " answer
    [ "$answer" = "$RG" ] || { echo "setup.sh: nothing deleted" >&2; exit 1; }
  fi
  # The regions whose only VNets are the machines' (their Network Watcher,
  # which Azure made with the first VNet there, goes too).
  mapfile -t regions < <(inv defaults.regions)
  only_ours=()
  for region in "${regions[@]}"; do
    others=$(az network vnet list --query "[?location=='$region' && resourceGroup!='$RG'] | length(@)" -o tsv)
    [ "$others" = 0 ] && only_ours+=("$region")
  done
  if [ "$(az group exists -n "$RG")" = true ]; then
    az group delete -n "$RG" --yes; echo "  - resource group $RG"
  fi
  for name in "$SELF_DELETE" "$DEFENDER_FREE"; do
    id=$(az role definition list --custom-role-only true --name "$name" --query '[0].name' -o tsv)
    [ -n "$id" ] || continue
    for ra in $(az role assignment list --all --role "$id" --query '[].id' -o tsv); do
      az role assignment delete --ids "$ra"
    done
    az role definition delete --name "$id" --scope "$RGID" -o none 2>/dev/null ||
      az role definition delete --name "$id" -o none
    echo "  - custom role $name"
  done
  for region in "${only_ours[@]}"; do
    # Checked again: another project may have made a VNet there meanwhile.
    others=$(az network vnet list --query "[?location=='$region'] | length(@)" -o tsv)
    if [ "$others" = 0 ] && az network watcher show -g NetworkWatcherRG -n "NetworkWatcher_$region" -o none 2>/dev/null; then
      az network watcher configure -g NetworkWatcherRG -l "$region" --enabled false -o none
      echo "  - Network Watcher $region"
    fi
  done
  for k in AZURE_CLIENT_ID AZURE_TENANT_ID AZURE_SUBSCRIPTION_ID; do
    gh secret delete "$k" --env machines -R "$REPO_SLUG" 2>/dev/null && echo "  - secret $k" || true
  done
  echo "setup.sh: torn down (the local $(python3 "$ACCOUNT" path 2>/dev/null || echo "account file") is kept)"
  exit 0
fi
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
# Microsoft Defender for Storage off for this account only (the
# subscription's plan stays for other projects): it would scan every upload
# (dependency bundles, logs, results: our own build files) at a price per
# GB, and adds an Event Grid system topic.
defender=$SAID/providers/Microsoft.Security/defenderForStorageSettings/current
if [ "$(az rest --method get --url "https://management.azure.com$defender?api-version=2022-12-01-preview" \
    --query 'properties.[isEnabled, overrideSubscriptionLevelSettings]' -o tsv 2>/dev/null | tr '\t\n' '  ')" = "false true " ]; then
  have "Defender for Storage off for $SA"
else
  az rest --method put --url "https://management.azure.com$defender?api-version=2022-12-01-preview" \
    --body '{"properties":{"isEnabled":false,"overrideSubscriptionLevelSettings":true}}' -o none
  made "Defender for Storage off for $SA"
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

# One VNet, subnet and network security group (no inbound rule) per region
# machines run in; vms.py makes them the same way when a region is new.
for region in $(inv defaults.regions); do
  echo "network $region"
  if az network vnet show -g "$RG" -n "wafi-machines-$region-vnet" -o none 2>/dev/null &&
      az network nsg show -g "$RG" -n "wafi-machines-$region-nsg" -o none 2>/dev/null; then
    rules=$(az network nsg rule list -g "$RG" --nsg-name "wafi-machines-$region-nsg" \
      --query "length([?direction=='Inbound'])" -o tsv)
    [ "$rules" = 0 ] || { echo "setup.sh: wafi-machines-$region-nsg has $rules inbound rules; remove them" >&2; exit 1; }
    have "wafi-machines-$region-vnet, -nsg (no inbound rules)"
  else
    python3 "$HERE/vms.py" network "$region" >/dev/null; made "wafi-machines-$region-vnet, -nsg"
  fi
done

# custom_role <name> <definition file>: made or updated, assignable in the
# resource group only; its id in role_id.
role_id=
custom_role() {
  local name=$1 file=$2 role_json got id=""
  echo "custom role $name"
  role_json=$(jq --arg scope "$RGID" '.AssignableScopes = [$scope]' "$file")
  got=$(az role definition list --custom-role-only true --name "$name" --scope "$RGID" -o json)
  if [ "$(jq length <<<"$got")" = 0 ]; then
    # A role made moments ago may not be listed yet: "already exists" is it.
    if out=$(az role definition create --role-definition "$role_json" -o none 2>&1); then made "$name"
    elif grep -q "already exists" <<<"$out"; then have "$name (not listed yet)"
    else echo "$out" >&2; exit 1; fi
  elif [ "$(jq -cS '.[0].permissions[0].actions | sort' <<<"$got")" = "$(jq -cS '.Actions | sort' <<<"$role_json")" ]; then
    have "$name"
  else
    az role definition update --role-definition "$(jq --arg id "$(jq -r '.[0].name' <<<"$got")" '.Id = $id' <<<"$role_json")" -o none
    made "$name: actions updated"
  fi
  for _ in $(seq 30); do # a new role definition takes a moment to be listed
    id=$(az role definition list --custom-role-only true --name "$name" --scope "$RGID" --query '[0].name' -o tsv)
    [ -n "$id" ] && break
    sleep 5
  done
  [ -n "$id" ] || { echo "setup.sh: $name not listed" >&2; exit 1; }
  role_id=$id
}
custom_role "$SELF_DELETE" "$HERE/self-delete-role.json"
self_delete_id=$role_id
custom_role "$DEFENDER_FREE" "$HERE/defender-free-role.json"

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
blob_id=ba92f5b4-2d11-453d-a403-e96b0029c9fe # Storage Blob Data Contributor
# Deleting role assignments of the machines' two roles, and only those (a
# deleted machine's assignment on the storage account outlives it).
delete_cond="((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR (@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {$blob_id, $self_delete_id}))"
# Users also assign them to new machines' identities: those two roles only.
cond="((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {$blob_id, $self_delete_id})) AND $delete_cond"
role "$reaper_pid" ServicePrincipal "Virtual Machine Contributor" "$RGID"
role "$reaper_pid" ServicePrincipal "Network Contributor" "$RGID"
for c in machines slots jobs usage; do
  role "$reaper_pid" ServicePrincipal "Storage Blob Data Contributor" "$SAID/blobServices/default/containers/$c"
done
# The reaper deletes the role assignments of machines that are gone; it may
# make none.
role "$reaper_pid" ServicePrincipal "Role Based Access Control Administrator" "$RGID" \
  "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'}))) AND $delete_cond"

echo "users"
[ ${#users[@]} -gt 0 ] || users=("$(az ad signed-in-user show --query id -o tsv)")
for u in "${users[@]}"; do
  if [[ $u =~ ^[0-9a-f-]{36}$ ]]; then uid=$u; else uid=$(az ad user show --id "$u" --query id -o tsv); fi
  echo " $u"
  for r in "Virtual Machine Contributor" "Network Contributor" "Virtual Machine Administrator Login" \
      "Storage Blob Data Contributor" "Reader" "$DEFENDER_FREE"; do
    role "$uid" User "$r" "$RGID"
  done
  role "$uid" User "Role Based Access Control Administrator" "$RGID" "$cond"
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
  # Secrets, not variables: a public run log masks them. GitHub cannot
  # show a secret's value, so one that exists is kept (delete it to have it
  # set again).
  have_secrets=$(gh secret list --env machines -R "$REPO_SLUG" --json name --jq '.[].name')
  for kv in "AZURE_CLIENT_ID=$reaper_cid" "AZURE_TENANT_ID=$TENANT" "AZURE_SUBSCRIPTION_ID=$SUB"; do
    k=${kv%%=*} v=${kv#*=}
    if grep -qx "$k" <<<"$have_secrets"; then have "secret $k"; else
      gh secret set "$k" --env machines -R "$REPO_SLUG" --body "$v"; made "secret $k"
    fi
  done
fi
echo "setup.sh: $changes changes"
