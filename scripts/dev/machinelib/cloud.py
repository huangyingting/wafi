"""Azure: machines are created (one region per call), deleted and
reaped by infra/machines/vms.py, the infrastructure's one implementation
(the reaper workflow runs it too); the CLI adds the Spot quota per region
that allocation weighs.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from dataclasses import dataclass

from .azcli import AzError, Unavailable, az
from .config import ROOT, Inventory

VMS = os.path.join(ROOT, "infra", "machines", "vms.py")
# vms.py create's exit code when no size has Spot capacity or quota in
# the region.
VMS_UNAVAILABLE = 3


@dataclass
class CreateResult:
    ok: bool
    # "", "capacity" or "quota" (none for any size in the region), or "error".
    failure: str = ""
    message: str = ""
    size: str = ""
    private_ip: str = ""


def vms_py(*args: str, timeout: float = 1800, progress=None) -> subprocess.CompletedProcess:
    """Runs infra/machines/vms.py; its progress lines (stderr) go to
    `progress` as they come when given."""
    if not os.path.exists(VMS):
        raise Unavailable(f"{os.path.relpath(VMS, ROOT)} is missing")
    with subprocess.Popen([sys.executable, VMS, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          stdin=subprocess.DEVNULL, text=True) as p:
        timer = threading.Timer(timeout, p.kill)
        timer.start()
        err = []
        try:
            for line in p.stderr:
                err.append(line)
                if progress:
                    progress(line.rstrip())
            out = p.stdout.read()
            p.wait()
        finally:
            timer.cancel()
    if p.returncode < 0:
        raise Unavailable(f"vms.py {' '.join(args)}: no answer in {timeout:.0f} s")
    return subprocess.CompletedProcess(p.args, p.returncode, out, "".join(err))


class AzCloud:
    def __init__(self, inv: Inventory, say=None):
        self.inv = inv
        self.say = say or (lambda msg: None)

    def create_machine(self, klass: str, machine: str, cpu: str | None, region: str) -> CreateResult:
        """vms.py create: adopts the record the CLI wrote, tries the class's
        sizes in order in the region, and returns once the VMs run; the
        supervisor marks the record ready a minute or two later."""
        # A test of the region fallback: these regions answer "no capacity"
        # without asking Azure.
        if region in os.environ.get("WAFI_MACHINES_FAIL_REGIONS", "").split(","):
            return CreateResult(False, "capacity", f"no capacity (forced by WAFI_MACHINES_FAIL_REGIONS={region})")
        args = ["create", klass, "--name", machine, "--region", region]
        if cpu:
            args += ["--cpu", cpu]
        p = vms_py(*args, progress=lambda line: self.say(f"vms.py: {line}"))
        if p.returncode == 0:
            try:
                out = json.loads(p.stdout.strip().splitlines()[-1])
            except (ValueError, IndexError):
                return CreateResult(False, "error", f"vms.py create printed {p.stdout!r}")
            vms = out.get("vms") or []
            main = next((v for v in vms if v.get("role") in ("main", "client")), vms[0] if vms else {})
            size = out.get("size")
            return CreateResult(True, size=size if isinstance(size, str) else json.dumps(size),
                                private_ip=main.get("ip", ""))
        # Its failure: {"error": "capacity" | "quota" | "error", "message"}.
        kind = "capacity" if p.returncode == VMS_UNAVAILABLE else "error"
        try:
            err = json.loads(p.stdout.strip().splitlines()[-1])
            message = str(err.get("message"))
            if p.returncode == VMS_UNAVAILABLE and err.get("error") in ("capacity", "quota"):
                kind = err["error"]
        except (ValueError, IndexError, AttributeError):
            message = ((p.stderr or "").strip().splitlines() or [f"exit {p.returncode}"])[-1]
        return CreateResult(False, kind, message)

    def delete_machine(self, machine: str) -> None:
        p = vms_py("delete", machine)
        if p.returncode != 0:
            raise Unavailable(f"vms.py delete {machine}: {(p.stderr or '').strip()}")

    def reap(self, dry_run: bool) -> tuple[int, list[str]]:
        p = vms_py("reap", *(["--dry-run"] if dry_run else []))
        return p.returncode, [x for x in (p.stderr or "").splitlines() if x.strip()]

    def quota(self, region: str) -> int | None:
        """Free Spot (low-priority) vCPUs in the region, None when unknown."""
        try:
            out = az("vm", "list-usage", "-l", region,
                     "--query", "[?name.value=='lowPriorityCores'] | [0]")
        except AzError:
            return None
        if not out:
            return None
        return int(out["limit"]) - int(out["currentValue"])

    def list_vms(self) -> list[dict]:
        """The resource group's VMs that belong to a machine."""
        q = "[?tags.\"wafi-machine\"].{name:name, machine:tags.\"wafi-machine\", role:tags.\"wafi-role\"}"
        return az("vm", "list", "-g", self.inv.resource_group, "--query", q) or []
