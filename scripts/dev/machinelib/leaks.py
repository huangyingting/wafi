"""`machine gc --azure`: what of the machines lives outside their resource
group, and Defender settings on their resources that are not off.

Read-only: it lists, it does not delete (`vms.py reap` deletes what is
inside the resource group; `infra/machines/setup.sh --teardown` all of it).
"""
from __future__ import annotations

import re

from .azcli import AzError, az

# A machine's VM name: <class>-<6 hex digits> (alloc.machine_name), or a
# rig's role VM <class>-<6 hex>-<role>.
MACHINE_NAME = re.compile(r"^[a-z][a-z0-9]{0,11}-[0-9a-f]{6}(-[a-z]+)?$")


def outside(resources: list[dict], rg: str, classes) -> list[str]:
    """Resources outside the resource group that are tagged as, or named
    like, a machine's (pure: tested on a listing)."""
    out = []
    for r in resources:
        if (r.get("resourceGroup") or "").lower() == rg.lower():
            continue
        tags = r.get("tags") or {}
        name = r.get("name") or ""
        prefix = name.split("-", 1)[0]
        if "wafi-machine" in tags or (prefix in classes and MACHINE_NAME.match(name)):
            out.append(f"{r.get('type')} {name} in {r.get('resourceGroup')}")
    return out


def run(inv) -> list[str]:
    findings = []
    resources = az("resource", "list", "--query",
                   "[].{name:name, type:type, resourceGroup:resourceGroup, tags:tags}") or []
    findings += [f"outside {inv.resource_group}: {x}" for x in outside(resources, inv.resource_group, inv.classes)]
    rg = f"/subscriptions/{inv.subscription}/resourceGroups/{inv.resource_group}"
    account = f"{rg}/providers/Microsoft.Storage/storageAccounts/{inv.storage_account}"
    try:
        st = az("rest", "--method", "get", "--url", f"https://management.azure.com{account}/providers/"
                "Microsoft.Security/defenderForStorageSettings/current?api-version=2022-12-01-preview") or {}
        p = st.get("properties") or {}
        if p.get("isEnabled") or not p.get("overrideSubscriptionLevelSettings"):
            findings.append(f"Defender for Storage is not off for {inv.storage_account} "
                            "(infra/machines/setup.sh sets it)")
    except AzError as e:
        findings.append(f"Defender for Storage of {inv.storage_account}: {e}")
    for vm in az("vm", "list", "-g", inv.resource_group, "--query", "[].id") or []:
        try:
            p = (az("rest", "--method", "get", "--url", f"https://management.azure.com{vm}/providers/"
                    "Microsoft.Security/pricings/VirtualMachines?api-version=2024-01-01") or {}).get("properties", {})
            if p.get("pricingTier") != "Free":
                findings.append(f"Defender for Servers is {p.get('pricingTier')} on {vm.rsplit('/', 1)[1]}")
        except AzError as e:
            findings.append(f"Defender for Servers of {vm.rsplit('/', 1)[1]}: {e}")
        for ext in az("vm", "extension", "list", "--ids", vm, "--query", "[].name") or []:
            findings.append(f"extension {ext} on {vm.rsplit('/', 1)[1]} (vms.py installs none)")
    for ra in az("role", "assignment", "list", "--all", "--query",
                 "[?description && starts_with(description, 'wafi machine')].description") or []:
        vm = ra.split(" ", 2)[2]
        if not any(x.get("name") == vm for x in resources):
            findings.append(f"role assignment of {vm}, which is gone (vms.py reap deletes it)")
    return findings
