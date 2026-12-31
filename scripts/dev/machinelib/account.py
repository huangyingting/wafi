"""The Azure account the machines live in: its subscription and tenant ids.

They are not in the repository (it is public): they come from the
environment (WAFI_MACHINES_SUBSCRIPTION, WAFI_MACHINES_TENANT, as the
reaper workflow sets them from its environment's secrets), else from a
local file outside every worktree, ~/.config/wafi/machines.toml
(WAFI_MACHINES_LOCAL names another), which infra/machines/setup.sh writes:

    subscription = "00000000-0000-0000-0000-000000000000"
    tenant = "00000000-0000-0000-0000-000000000000"

Standard library only: infra/machines/vms.py and setup.sh use it too
(`python3 scripts/dev/machinelib/account.py get subscription`).
"""
from __future__ import annotations

import os
import re
import sys
import tomllib

GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
KEYS = ("subscription", "tenant")


def path() -> str:
    return os.environ.get("WAFI_MACHINES_LOCAL") or os.path.expanduser("~/.config/wafi/machines.toml")


def load() -> dict[str, str]:
    """{"subscription": ..., "tenant": ...}; a value missing everywhere is ""."""
    try:
        with open(path(), "rb") as f:
            data = tomllib.load(f)
    except (FileNotFoundError, tomllib.TOMLDecodeError):
        data = {}
    out = {}
    for k in KEYS:
        v = os.environ.get(f"WAFI_MACHINES_{k.upper()}") or data.get(k) or ""
        out[k] = v if isinstance(v, str) and GUID.match(v) else ""
    return out


def write(subscription: str, tenant: str) -> str:
    for k, v in (("subscription", subscription), ("tenant", tenant)):
        if not GUID.match(v):
            raise ValueError(f"{k} {v!r} is not an id (a GUID)")
    p = path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write("# The Azure account of WaFi's machines (docs/development/machines.md,\n"
                "# \"Azure accounts\"); written by infra/machines/setup.sh.\n"
                f'subscription = "{subscription}"\ntenant = "{tenant}"\n')
    return p


def missing_fix() -> str:
    return (f"create {path()} with the machines' ids: infra/machines/setup.sh --subscription <id> "
            "(or: python3 scripts/dev/machinelib/account.py write <subscription id> <tenant id>)")


def main(argv) -> int:
    if len(argv) == 2 and argv[0] == "get" and argv[1] in KEYS:
        v = load()[argv[1]]
        if not v:
            print(f"account.py: no {argv[1]}: {missing_fix()}", file=sys.stderr)
            return 1
        print(v)
        return 0
    if argv == ["path"]:
        print(path())
        return 0
    if len(argv) == 3 and argv[0] == "write":
        print(write(argv[1], argv[2]))
        return 0
    print("usage: account.py get subscription|tenant | write <subscription> <tenant> | path", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
