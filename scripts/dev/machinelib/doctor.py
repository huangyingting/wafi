"""`machine doctor`: everything tier B needs, each check with the exact fix.

Machines pull their jobs from storage, so the CLI needs no network path to
them: an Azure login with the roles below and the storage account are all
(the container image jobs run in is pinned in infra/machines.toml).
Permissions are read from Azure's effective-permissions API for the
signed-in identity at each scope (the resource group, the storage
account), so a role granted through a group counts too.
"""
from __future__ import annotations

import fnmatch
import shutil
import subprocess
from dataclasses import dataclass

from . import account, azcli
from .azcli import AzError, Unavailable, az
from .storage import CONTAINERS


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""
    fix: str = ""
    # A failed optional check is reported but does not fail the doctor.
    optional: bool = False

    def as_dict(self) -> dict:
        return {"name": self.name, "ok": self.ok, "detail": self.detail, "fix": self.fix,
                "optional": self.optional}


# (scope kind, action, data action?, role that grants it): what
# scripts/dev/machine and infra/machines/vms.py do with the user's login;
# infra/machines/setup.sh --user grants these roles.
NEEDED = [
    ("rg", "Microsoft.Compute/virtualMachines/write", False, "Virtual Machine Contributor"),
    ("rg", "Microsoft.Compute/virtualMachines/delete", False, "Virtual Machine Contributor"),
    ("rg", "Microsoft.Compute/virtualMachines/extensions/write", False, "Virtual Machine Contributor"),
    ("rg", "Microsoft.Network/networkInterfaces/write", False, "Network Contributor"),
    ("rg", "Microsoft.Network/publicIPAddresses/write", False, "Network Contributor"),
    ("rg", "Microsoft.Network/publicIPAddresses/delete", False, "Network Contributor"),
    ("rg", "Microsoft.Network/networkSecurityGroups/join/action", False, "Network Contributor"),
    ("rg", "Microsoft.Authorization/roleAssignments/write", False, "Role Based Access Control Administrator"),
    ("rg", "Microsoft.Security/pricings/write", False, "wafi-machine-defender-free"),
    ("rg", "Microsoft.Network/virtualNetworks/subnets/join/action", False, "Network Contributor"),
    ("storage", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", True, "Storage Blob Data Contributor"),
    ("storage", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write", True, "Storage Blob Data Contributor"),
    ("storage", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete", True, "Storage Blob Data Contributor"),
]


def _matches(patterns: list[str], action: str) -> bool:
    a = action.lower()
    return any(fnmatch.fnmatchcase(a, p.lower()) for p in patterns)


def allowed(perms: list[dict], action: str, data: bool) -> bool:
    """Azure's rule: some grant includes the action and does not exclude it."""
    key, not_key = ("dataActions", "notDataActions") if data else ("actions", "notActions")
    return any(_matches(p.get(key) or [], action) and not _matches(p.get(not_key) or [], action) for p in perms)


def permissions(scope: str) -> list[dict]:
    out = az("rest", "--method", "get", "--url",
             f"https://management.azure.com{scope}/providers/Microsoft.Authorization/permissions?api-version=2022-04-01")
    return (out or {}).get("value", [])


def run(inv, store) -> list[Check]:
    checks: list[Check] = []
    rg_scope = f"/subscriptions/{inv.subscription}/resourceGroups/{inv.resource_group}"
    st_scope = f"{rg_scope}/providers/Microsoft.Storage/storageAccounts/{inv.storage_account}"
    scopes = {"rg": rg_scope, "storage": st_scope}

    for tool, fix in (("az", "install the Azure CLI: https://learn.microsoft.com/cli/azure/install-azure-cli-linux"),
                      ("git", "sudo apt-get install -y git")):
        checks.append(Check(f"{tool} installed", bool(shutil.which(tool)), "", "" if shutil.which(tool) else fix))
    if not shutil.which("az"):
        return checks

    if not inv.subscription:
        checks.append(Check("the machines' Azure account", False, f"no subscription id in {account.path()} "
                            "or WAFI_MACHINES_SUBSCRIPTION", account.missing_fix()))
        return checks
    checks.append(Check("the machines' Azure account", True, f"{account.path()} (or WAFI_MACHINES_*)"))
    # The default subscription may be anything (another agent's work):
    # what matters is that this login can use the machines' subscription.
    try:
        subs = az("account", "list", "--query", f"[?id=='{inv.subscription}']", timeout=60) or []
    except (AzError, Unavailable) as e:
        checks.append(Check("Azure login", False, str(e), f"az login --tenant {inv.tenant or '<tenant id>'}"))
        return checks
    if not subs:
        checks.append(Check("Azure login", False, "this login has no access to the machines' subscription",
                            f"az login --tenant {inv.tenant or '<tenant id>'}"))
        return checks
    azcli.SUBSCRIPTION = inv.subscription
    user = (subs[0].get("user") or {}).get("name", "?")
    checks.append(Check("Azure login", True, f"{user}; every call names the machines' subscription "
                        "(the default does not matter)"))

    try:
        az("group", "show", "-n", inv.resource_group)
        checks.append(Check("resource group", True, inv.resource_group))
    except AzError as e:
        detail = "not found, or no read access" if e.code in ("ResourceGroupNotFound", "AuthorizationFailed") else e.stderr
        checks.append(Check("resource group", False, f"{inv.resource_group}: {detail}",
                            f"az role assignment create --assignee {user} --role Reader --scope {rg_scope}  "
                            "(by an owner; infra/machines/setup.sh creates the group and grants the roles)"))

    perms: dict[str, list[dict]] = {}
    for kind, scope in scopes.items():
        try:
            perms[kind] = permissions(scope)
        except (AzError, Unavailable) as e:
            perms[kind] = []
            checks.append(Check(f"permissions at {kind}", False, f"{scope}: {e}"))
    missing: dict[tuple[str, str], list[str]] = {}
    for kind, action, data, role in NEEDED:
        if not allowed(perms.get(kind, []), action, data):
            missing.setdefault((role, scopes[kind]), []).append(action)
    if not missing:
        checks.append(Check("roles", True, "every action the CLI needs is allowed"))
    for (role, scope), actions in missing.items():
        checks.append(Check(f"role {role}", False, f"missing {', '.join(actions)} at {scope}",
                            f"an owner runs: infra/machines/setup.sh --user {user}  (or: az role assignment "
                            f"create --assignee {user} --role \"{role}\" --scope {scope})"))

    for c in CONTAINERS:
        try:
            store.list(c, prefix="~none~")
            checks.append(Check(f"storage container {c}", True, f"{inv.storage_account}/{c}"))
        except Exception as e:
            checks.append(Check(f"storage container {c}", False, f"{inv.storage_account}/{c}: {e}",
                                f"az role assignment create --assignee {user} --role \"Storage Blob Data Contributor\" "
                                f"--scope {st_scope}  (by an owner; infra/machines/setup.sh creates the containers)"))

    need = max(_largest(spec) for spec in inv.classes.values())
    quotas = []
    for region in inv.regions:
        try:
            free = az("vm", "list-usage", "-l", region, "--query", "[?name.value=='lowPriorityCores'] | [0]")
            quotas.append(f"{region} {int(free['limit']) - int(free['currentValue'])}/{free['limit']}")
        except Exception as e:
            quotas.append(f"{region} ? ({e})")
    ok = any(int(q.split()[1].split("/")[0]) >= need for q in quotas if "?" not in q)
    checks.append(Check("Spot vCPU quota (free/limit)", ok, ", ".join(quotas),
                        "" if ok else "ask for more: az support in-subscription tickets create ...",
                        optional=True))

    gh = shutil.which("gh") and subprocess.run(["gh", "auth", "status"], capture_output=True).returncode == 0
    checks.append(Check("gh login (for --fallback github)", bool(gh), "",
                        "" if gh else "gh auth login", optional=True))
    return checks


def _largest(spec) -> int:
    from .config import vcpus
    return max(vcpus(s) for s in (spec.sizes or tuple(spec.sizes_by_cpu.values()) or spec.size_choices(None)))
