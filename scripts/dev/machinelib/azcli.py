"""Running the az CLI: one place for its timeout, its errors and its JSON.

An az call that cannot reach Azure (no network, no login) raises
Unavailable, which the CLI turns into exit code 3; an error Azure returned
raises AzError with Azure's error code when there is one.
"""
from __future__ import annotations

import json
import os
import re
import subprocess

# az retries a host it cannot resolve for about 90 seconds; a call that
# takes longer than this is treated as Azure being unreachable.
DEFAULT_TIMEOUT = 120


class Unavailable(Exception):
    """Azure or the storage account cannot be reached or used."""


class AzError(Exception):
    def __init__(self, args: list[str], code: int, stderr: str):
        self.argv = args
        self.returncode = code
        self.stderr = stderr.strip()
        self.code = error_code(self.stderr)
        super().__init__(f"az {' '.join(args[:3])}: {self.stderr or f'exit {code}'}")


_CODE = re.compile(r"(?:ErrorCode|Code|\"code\")[\"':\s]+([A-Za-z]+)")
_UNREACHABLE = ("Failed to resolve", "Max retries exceeded", "Connection refused",
                "Name or service not known", "Temporary failure in name resolution",
                "Please run 'az login'", "az login", "AADSTS", "TokenExpired",
                "Connection aborted", "timed out")


def error_code(stderr: str) -> str:
    m = _CODE.search(stderr)
    if m:
        return m.group(1)
    for code in ("InvalidRange", "LeaseAlreadyPresent", "LeaseNotPresent", "LeaseIdMismatch", "LeaseLost",
                 "BlobAlreadyExists", "BlobNotFound", "ContainerNotFound", "ConditionNotMet",
                 "AuthorizationPermissionMismatch", "AuthorizationFailure"):
        if code in stderr:
            return code
    return ""


# Every call names the machines' subscription, which also selects its
# tenant: the shared default (`az account set`) may be another agent's.
# Set once from the inventory (account.py); "" leaves the default.
SUBSCRIPTION = ""
# Commands that take no --subscription: the URL names it (rest), or they
# are not about one (extension, account list, login, ad, bicep).
_NO_SUBSCRIPTION = {("rest",), ("extension",), ("account", "list"), ("login",), ("logout",), ("ad",),
                    ("bicep",), ("version",)}


def argv_for(args) -> list[str]:
    """The az arguments as run: the machines' subscription added."""
    argv = list(args)
    if SUBSCRIPTION and "--subscription" not in argv and not (
            tuple(argv[:1]) in _NO_SUBSCRIPTION or tuple(argv[:2]) in _NO_SUBSCRIPTION):
        argv += ["--subscription", SUBSCRIPTION]
    return argv


def az(*args: str, timeout: float = DEFAULT_TIMEOUT, parse: bool = True, check: bool = True):
    """Runs `az ARGS -o json` and returns the parsed output (None when
    empty). Raises Unavailable when Azure cannot be reached, AzError when
    Azure refused."""
    argv = argv_for(args)
    if parse and "-o" not in argv and "--output" not in argv:
        argv += ["-o", "json"]
    argv.append("--only-show-errors")
    env = dict(os.environ, AZURE_CORE_COLLECT_TELEMETRY="false", AZURE_CORE_NO_COLOR="true")
    try:
        p = subprocess.run(["az", *argv], capture_output=True, text=True, timeout=timeout, env=env,
                           stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        raise Unavailable("the az CLI is not installed (https://learn.microsoft.com/cli/azure/install-azure-cli-linux)") from None
    except subprocess.TimeoutExpired:
        raise Unavailable(f"az {' '.join(args[:3])} took more than {timeout:.0f} s (Azure unreachable?)") from None
    if p.returncode != 0:
        if check:
            err = AzError(argv, p.returncode, p.stderr)
            if not err.code and any(s in p.stderr for s in _UNREACHABLE):
                raise Unavailable(f"az {' '.join(args[:3])}: {err.stderr}")
            raise err
        return None
    if not parse:
        return p.stdout
    out = p.stdout.strip()
    return json.loads(out) if out else None
