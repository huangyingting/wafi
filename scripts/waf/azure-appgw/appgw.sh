#!/usr/bin/env bash
# Azure Application Gateway WAF_v2 with the managed DRS 2.1 rule set, as an
# engine of the evaluation (docs/benchmarks/evaluation.md, "Azure Application Gateway
# WAF"). A PAID service: the owner approved one test (docs/development/decisions.md,
# 2026-12-28); create it, measure, delete it the same hour.
#
#   [BACKEND_IP=10.0.0.42] appgw.sh up       create (about 10 minutes)
#   appgw.sh status                          provisioning state, instances
#   appgw.sh instances                       one line: time, instance count (metrics)
#   appgw.sh down                            delete everything it created
#
# What it creates:
# - resource group wafi-appgw-sea (southeastasia): the gateway, its WAF
#   policy, a Standard public IP (WAF_v2 requires one; no listener uses it
#   and the subnet's NSG admits nothing from the internet but Azure's
#   management ports), the NSG;
# - subnet appgw (10.0.250.0/24) in the development VNet (agentos /
#   AgentOS-vnet), where the rigs are: the gateway's PRIVATE frontend
#   10.0.250.10:443 is what the rig clients reach.
# Gateway: WAF_v2, autoscale 2-10 instances, HTTP/2 on, an HTTPS listener
# with a self-signed RSA 2048 certificate for bench.test (generated here, kept in
# ~/wafi-work/secrets/appgw, never committed), backend pool = a rig's
# backend VM (BACKEND_IP:8080, the bench nginx upstream all engines use),
# HTTP to it with the client's Host kept. WAF policy: DRS 2.1 (managed:
# CRS 3.3.2-based plus Microsoft's rules), prevention, request body
# inspection on with Azure's maximum limits (body 2 MB, files 4000 MB),
# bot manager off.
set -euo pipefail
RG=wafi-appgw-sea LOC=southeastasia NAME=appgw-bench
VNET_RG=agentos VNET=AgentOS-vnet SUBNET=appgw PREFIX=10.0.250.0/24 FRONT=10.0.250.10
BACKEND_IP=${BACKEND_IP:-10.0.0.42}
SECRETS=${SECRETS:-$HOME/wafi-work/secrets/appgw}

case "${1:-}" in
up)
  [[ "$BACKEND_IP" =~ ^10\.0\.0\.[0-9]+$ ]] || { echo "invalid BACKEND_IP" >&2; exit 2; }
  mkdir -p "$SECRETS"; chmod 700 "$SECRETS"
  if [ ! -f "$SECRETS/bench.pfx" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=bench.test \
      -addext subjectAltName=DNS:bench.test -keyout "$SECRETS/key.pem" -out "$SECRETS/cert.pem" 2>/dev/null
    openssl rand -hex 16 > "$SECRETS/pfx.pass"
    openssl pkcs12 -export -in "$SECRETS/cert.pem" -inkey "$SECRETS/key.pem" -out "$SECRETS/bench.pfx" \
      -passout "file:$SECRETS/pfx.pass"
  fi
  az group create -n $RG -l $LOC -o none
  az network nsg create -g $RG -n $NAME-nsg -l $LOC -o none
  az network nsg rule create -g $RG --nsg-name $NAME-nsg -n gateway-manager --priority 100 \
    --source-address-prefixes GatewayManager --destination-port-ranges 65200-65535 --protocol Tcp --access Allow -o none
  az network nsg rule create -g $RG --nsg-name $NAME-nsg -n azure-lb --priority 110 \
    --source-address-prefixes AzureLoadBalancer --destination-port-ranges '*' --protocol '*' --access Allow -o none
  az network nsg rule create -g $RG --nsg-name $NAME-nsg -n vnet-https --priority 120 \
    --source-address-prefixes VirtualNetwork --destination-port-ranges 443 --protocol Tcp --access Allow -o none
  az network nsg rule create -g $RG --nsg-name $NAME-nsg -n deny-internet --priority 4000 \
    --source-address-prefixes Internet --destination-port-ranges '*' --protocol '*' --access Deny -o none
  NSG_ID=$(az network nsg show -g $RG -n $NAME-nsg --query id -o tsv)
  az network vnet subnet show -g $VNET_RG --vnet-name $VNET -n $SUBNET -o none 2>/dev/null || \
    az network vnet subnet create -g $VNET_RG --vnet-name $VNET -n $SUBNET --address-prefixes $PREFIX \
      --network-security-group "$NSG_ID" -o none
  SUBNET_ID=$(az network vnet subnet show -g $VNET_RG --vnet-name $VNET -n $SUBNET --query id -o tsv)
  az network public-ip create -g $RG -n $NAME-pip -l $LOC --sku Standard --allocation-method Static -o none
  az network application-gateway waf-policy create -g $RG -n $NAME-policy -l $LOC \
    --type Microsoft_DefaultRuleSet --version 2.1 -o none
  az network application-gateway waf-policy policy-setting update -g $RG --policy-name $NAME-policy \
    --mode Prevention --state Enabled --request-body-check true \
    --max-request-body-size-in-kb 2000 --file-upload-limit-in-mb 4000 -o none
  POLICY_ID=$(az network application-gateway waf-policy show -g $RG -n $NAME-policy --query id -o tsv)
  az network application-gateway create -g $RG -n $NAME -l $LOC --sku WAF_v2 \
    --min-capacity 2 --max-capacity 10 --subnet "$SUBNET_ID" --public-ip-address $NAME-pip \
    --private-ip-address $FRONT --frontend-port 443 --http2 Enabled \
    --cert-file "$SECRETS/bench.pfx" --cert-password "$(cat "$SECRETS/pfx.pass")" \
    --servers "$BACKEND_IP" --http-settings-port 8080 --http-settings-protocol Http \
    --waf-policy "$POLICY_ID" --priority 100 -o none
  # The listener the create made is on the public frontend: move it to the
  # private one, so only the VNet reaches the gateway.
  PRIV=$(az network application-gateway frontend-ip list -g $RG --gateway-name $NAME \
    --query "[?privateIPAddress=='$FRONT'].name | [0]" -o tsv)
  LISTENER=$(az network application-gateway http-listener list -g $RG --gateway-name $NAME --query "[0].name" -o tsv)
  az network application-gateway http-listener update -g $RG --gateway-name $NAME -n "$LISTENER" \
    --frontend-ip "$PRIV" -o none
  # Keep the client's Host (the bench routes by bench.test) and allow long requests.
  HS=$(az network application-gateway http-settings list -g $RG --gateway-name $NAME --query "[0].name" -o tsv)
  az network application-gateway http-settings update -g $RG --gateway-name $NAME -n "$HS" \
    --host-name-from-backend-pool false --timeout 60 -o none
  "$0" status
  ;;
status)
  az network application-gateway show -g $RG -n $NAME \
    --query "{state:provisioningState, op:operationalState, sku:sku.name, autoscale:autoscaleConfiguration}" -o json
  az network application-gateway show-backend-health -g $RG -n $NAME \
    --query "backendAddressPools[].backendHttpSettingsCollection[].servers[].{ip:address,health:health}" -o tsv
  ;;
instances)
  ID=$(az network application-gateway show -g $RG -n $NAME --query id -o tsv)
  az monitor metrics list --resource "$ID" --metric "ComputeUnits" "CapacityUnits" "CurrentConnections" \
    --interval PT1M --aggregation Average Maximum -o json
  ;;
down)
  az network vnet subnet show -g $VNET_RG --vnet-name $VNET -n $SUBNET -o none 2>/dev/null && {
    az network application-gateway delete -g $RG -n $NAME 2>/dev/null || true
    az network vnet subnet delete -g $VNET_RG --vnet-name $VNET -n $SUBNET || true
  }
  az group delete -n $RG --yes || true
  echo "left in $RG: $(az resource list -g $RG --query 'length(@)' -o tsv 2>/dev/null || echo 'group gone')"
  az network vnet subnet show -g $VNET_RG --vnet-name $VNET -n $SUBNET -o none 2>/dev/null \
    && echo "subnet $SUBNET still there" || echo "subnet $SUBNET gone"
  ;;
*) sed -n '2,28p' "$0"; exit 2 ;;
esac
