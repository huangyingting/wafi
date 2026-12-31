#!/usr/bin/env python3
"""Creates, deletes and reaps WaFi machines in Azure (docs/development/machines.md).

    vms.py create <class> [--name NAME] [--region REGION] [--cpu FAMILY] [--size SIZE]
                  [--idle-minutes N] [--ssh]
        Creates a machine of the class in the region (default: the
        inventory's first): one Spot VM of stock Ubuntu 24.04, or for a rig
        three (NAME-proxy, NAME-client, NAME-backend). cloud-init installs
        Docker (its data on /mnt), loads the kTLS module, keeps containers
        on Docker's bridge away from the instance metadata service, pulls
        the class's job image and starts the supervisor. Adopts the record
        machines/NAME that scripts/dev/machine wrote (state "creating"), or
        writes it; tries the class's sizes in order, grants the VMs'
        identities their roles (--ssh: also the Entra SSH extension, for
        debugging with az ssh vm), and prints one JSON line:
        {"name", "class", "size", "region", "vms": [{"role", "vm", "id", "ip"}]}.
        Exit 0: the VMs run (the supervisor marks the record "ready" a
        minute or two later); 3: no Spot capacity or quota for any size in
        the region ({"error": "capacity"|"quota", "message"} on stdout);
        1: another failure. The VMs are deleted on failure; an adopted
        record stays for its writer.
    vms.py network <region>
        The region's VNet, subnet and network security group (no inbound
        rule): made when missing, by create and by infra/machines/setup.sh.
    vms.py delete <name>
        Deletes a machine now: its VMs (with their NICs, public IPs and
        disks), its record and slots; jobs it ran are marked failed.
    vms.py reap [--dry-run]
        What the reaper workflow runs every 30 minutes: deletes machines
        whose supervisor stopped (no heartbeat for stale_minutes), machines
        stuck creating, machines past their class's limits, records without
        VMs, and orphaned NICs, public IPs and disks in the resource group.

Azure is reached with the caller's `az login` (tokens from `az account
get-access-token`), storage with the same identity (Entra only).
"""

import argparse
import base64
import concurrent.futures
import datetime
import json
import os
import pathlib
import secrets
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts/dev/machine-supervisor"))
sys.path.insert(0, str(REPO / "scripts/dev/machinelib"))
import account  # noqa: E402 (the subscription and tenant: not in the repository)
import blob  # noqa: E402

COMPUTE_API = "2024-07-01"
NETWORK_API = "2024-05-01"
AUTH_API = "2022-04-01"
SKU_API = "2021-07-01"
DEFENDER_API = "2024-01-01"
BLOB_CONTRIBUTOR = "ba92f5b4-2d11-453d-a403-e96b0029c9fe"
SELF_DELETE = "wafi-machine-self-delete"
# Errors that mean "try the next size": no Spot capacity, no quota.
CAPACITY = ("SkuNotAvailable", "AllocationFailed", "ZonalAllocationFailed", "OverconstrainedAllocationRequest",
            "OverconstrainedZonalAllocationRequest", "SpotAllocationFailed", "InsufficientCapacity",
            "AllocationFailure")
QUOTA = ("QuotaExceeded", "OperationNotAllowed", "SpotQuotaExceeded")
EXIT_UNAVAILABLE = 3


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def age(stamp):
    """Seconds since an RFC 3339 time (Azure's, with fractions and offset, or ours)."""
    if not stamp:
        return 0
    s = stamp.replace("Z", "+00:00")
    if "." in s:
        head, tail = s.split(".", 1)
        frac = "".join(c for c in tail if c.isdigit())[:6]
        tz = tail[len("".join(c for c in tail if c.isdigit())):]
        s = f"{head}.{frac}{tz}"
    return time.time() - datetime.datetime.fromisoformat(s).timestamp()


class Unavailable(Exception):
    """No capacity ("capacity") or quota ("quota") for any size."""

    def __init__(self, kind, msg):
        super().__init__(msg)
        self.kind = kind


def fail(kind, msg):
    """create's answer on failure: a JSON line, exit 3 for capacity or quota."""
    print(json.dumps({"error": kind, "message": msg}))
    return EXIT_UNAVAILABLE if kind in ("capacity", "quota") else 1


def record_metadata(rec):
    sys.path.insert(0, str(REPO / "scripts/dev/machine-supervisor"))
    import supervisor  # noqa: E402 (the same mirror the supervisor writes)
    return supervisor.record_metadata(rec)


class Inventory:
    def __init__(self):
        with open(REPO / "infra/machines.toml", "rb") as f:
            self.data = tomllib.load(f)
        self.d = self.data["defaults"]

    def cls(self, name):
        if name not in self.data["class"]:
            raise SystemExit(f"vms.py: no class {name!r} in infra/machines.toml")
        c = {**self.d, **self.data["class"][name], "class": name}
        # The job image: a name in [images], or a reference.
        c["image_ref"] = self.data.get("images", {}).get(c["image"], c["image"])
        return c

    def regions(self):
        return list(self.d.get("regions") or [self.d["location"]])


class Azure:
    def __init__(self, inv):
        self.inv = inv
        self.sub = account.load()["subscription"]
        if not self.sub:
            raise SystemExit(f"vms.py: no Azure subscription for the machines: {account.missing_fix()}")
        self.tokens = blob.Tokens(os.environ.get("WAFI_MACHINE_TOKEN", "az"), subscription=self.sub)
        self.rg = f"/subscriptions/{self.sub}/resourceGroups/{inv.d['resource_group']}"
        self.blobs = blob.Blobs(inv.d["storage_account"], self.tokens)

    def call(self, method, path, api, body=None, ok=(200, 201, 202, 204)):
        return blob.arm(self.tokens, method, path, api, body, ok)

    def get(self, path, api):
        try:
            return self.call("GET", path, api)[1]
        except blob.HttpError as e:
            if e.status == 404:
                return None
            raise

    def list(self, path, api):
        """Every item of an ARM list, following nextLink."""
        out, url = [], f"https://management.azure.com{path}?api-version={api}"
        while url:
            h = {"Authorization": "Bearer " + self.tokens.get(blob.ARM)}
            data = json.loads(blob.http("GET", url, headers=h)[1])
            out += data.get("value", [])
            url = data.get("nextLink")
        return out

    def delete(self, path, api):
        try:
            self.call("DELETE", path, api)
        except blob.HttpError as e:
            if e.status != 404:
                raise

    def vms(self):
        return self.list(f"{self.rg}/providers/Microsoft.Compute/virtualMachines", COMPUTE_API)

    def role_id(self, name):
        scope = self.rg
        data = self.call("GET", f"{scope}/providers/Microsoft.Authorization/roleDefinitions", AUTH_API)[1]
        for r in data["value"]:
            if r["properties"]["roleName"] == name:
                return r["name"]
        raise SystemExit(f"vms.py: no role {name} (run infra/machines/setup.sh)")

    def assign(self, scope, role, principal, description):
        rid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{scope.lower()}|{role}|{principal}"))
        body = {"properties": {
            "roleDefinitionId": f"/subscriptions/{self.sub}/providers/Microsoft.Authorization/roleDefinitions/{role}",
            "principalId": principal, "principalType": "ServicePrincipal", "description": description}}
        for attempt in range(24):
            try:
                self.call("PUT", f"{scope}/providers/Microsoft.Authorization/roleAssignments/{rid}", AUTH_API, body)
                return
            except blob.HttpError as e:
                if e.status == 409 and b"RoleAssignmentExists" in e.body:
                    return
                if e.status in (400, 403) and b"PrincipalNotFound" in e.body and attempt < 23:
                    time.sleep(5)  # a new identity reaches the directory's replicas in seconds
                    continue
                raise


def error_code(e):
    try:
        err = json.loads(e.body).get("error", {})
        return err.get("code", ""), err.get("message", "")
    except (ValueError, AttributeError):
        return "", e.body.decode(errors="replace")[:300]


def network(az, region):
    """The region's VNet (10.<n>.0.0/16, n from the region's place in the
    inventory), subnet and network security group with no inbound rule of
    its own (Azure's defaults admit only the VNet and the load balancer):
    made when missing. Returns the subnet's and the group's ids."""
    regions = az.inv.regions()
    n = 100 + (regions.index(region) if region in regions else len(regions) + sum(map(ord, region)) % 50)
    nsg = f"{az.rg}/providers/Microsoft.Network/networkSecurityGroups/wafi-machines-{region}-nsg"
    vnet = f"{az.rg}/providers/Microsoft.Network/virtualNetworks/wafi-machines-{region}-vnet"
    if not az.get(nsg, NETWORK_API):
        log(f"network: creating {nsg.rsplit('/', 1)[1]}")
        az.call("PUT", nsg, NETWORK_API, {"location": region, "properties": {"securityRules": []}})
    if not az.get(vnet, NETWORK_API):
        log(f"network: creating {vnet.rsplit('/', 1)[1]} (10.{n}.0.0/16)")
        az.call("PUT", vnet, NETWORK_API, {"location": region, "properties": {
            "addressSpace": {"addressPrefixes": [f"10.{n}.0.0/16"]},
            "subnets": [{"name": "default", "properties": {"addressPrefix": f"10.{n}.0.0/20",
                                                           "networkSecurityGroup": {"id": nsg}}}]}})
        for _ in range(60):
            state = (az.get(vnet, NETWORK_API) or {}).get("properties", {}).get("provisioningState")
            if state == "Succeeded":
                break
            time.sleep(2)
    return f"{vnet}/subnets/default", nsg


def ubuntu(size):
    """Stock Ubuntu 24.04 (Canonical's marketplace image), for x64 or Arm
    sizes (a "p" in the family: Standard_D8pds_v6)."""
    family = size.split("_")[1] if "_" in size else ""
    arm = "p" in "".join(ch for ch in family if ch.isalpha())[1:]
    return {"publisher": "Canonical", "offer": "ubuntu-24_04-lts", "sku": "server-arm64" if arm else "server",
            "version": "latest"}


def gz64(path):
    import gzip
    return base64.b64encode(gzip.compress(pathlib.Path(path).read_bytes(), 9)).decode()


def cloud_init(c, rig_key=None):
    """The machine's first boot: Docker with its data on the local disk,
    the kTLS module, containers on Docker's bridge kept away from the
    instance metadata service (169.254.169.254: the VM's identity), the
    supervisor, and the job image pulled ahead of the first job."""
    sup = REPO / "scripts/dev/machine-supervisor"
    files = [
        ("/etc/docker/daemon.json", '{"data-root": "/mnt/docker", "log-driver": "json-file", '
                                    '"log-opts": {"max-size": "50m", "max-file": "2"}}\n', None),
        ("/etc/systemd/system/docker.service.d/wafi.conf",
         "[Unit]\nRequiresMountsFor=/mnt\n[Service]\nExecStartPost=/bin/sh -c 'iptables -C DOCKER-USER -d "
         "169.254.169.254/32 -j DROP 2>/dev/null || iptables -I DOCKER-USER -d 169.254.169.254/32 -j DROP'\n", None),
        ("/etc/modules-load.d/wafi-tls.conf", "tls\n", None),
        # A job's own apt-get on the host (a rig's roles install there) must
        # not restart what runs the jobs: needrestart only lists, and the
        # container runtime's packages are held.
        ("/etc/needrestart/conf.d/90-wafi.conf", "$nrconf{restart} = 'l';\n", None),
        ("/opt/wafi-machine/supervisor.py", gz64(sup / "supervisor.py"), "gz+b64"),
        ("/opt/wafi-machine/blob.py", gz64(sup / "blob.py"), "gz+b64"),
        ("/etc/systemd/system/wafi-machine-supervisor.service", gz64(sup / "wafi-machine-supervisor.service"),
         "gz+b64"),
        ("/opt/wafi-machine/image", c["image_ref"] + "\n", None),
    ]
    if rig_key:
        # The job on the client signs in to the rig's three hosts as their
        # admin user (passwordless sudo) with this key: the rig's roles
        # (scripts/perf/proxies/proxy.sh, backend.sh, client.sh) install
        # their engines on the stock hosts, which go when the rig goes.
        priv, pub = rig_key
        files += [("/opt/wafi-machine/rig/id_ed25519", priv, None), ("/opt/wafi-machine/rig/id_ed25519.pub", pub, None)]
    out = ["#cloud-config", "package_update: true", "packages: [docker.io, git, zstd]", "write_files:"]
    for path, content, enc in files:
        out.append(f"  - path: {path}")
        if enc:
            out += [f"    encoding: {enc}", f"    content: {content}"]
        else:
            out.append("    content: |")
            out += ["      " + line for line in content.rstrip("\n").split("\n")]
    run = ["  - [modprobe, tls]", "  - [apt-mark, hold, docker.io, containerd, runc]",
           "  - [systemctl, daemon-reload]", "  - [systemctl, restart, docker]"]
    if rig_key:
        run = ["  - [chmod, '0600', /opt/wafi-machine/rig/id_ed25519]",
               "  - [sh, -c, 'cat /opt/wafi-machine/rig/id_ed25519.pub >> /home/wafiadmin/.ssh/authorized_keys']"] + run
    out += ["runcmd:", *run,
            "  - [systemctl, enable, --now, wafi-machine-supervisor]",
            f"  - [docker, pull, -q, \"{c['image_ref']}\"]"]
    return "\n".join(out) + "\n"


def sku_disks(az, location):
    """size -> ephemeral OS disk placement ("ResourceDisk", "NvmeDisk") or None."""
    h = {"Authorization": "Bearer " + az.tokens.get(blob.ARM)}
    url = (f"https://management.azure.com/subscriptions/{az.sub}/providers/Microsoft.Compute/skus?"
           f"api-version={SKU_API}&$filter=location%20eq%20%27{location}%27")
    out = {}
    for s in json.loads(blob.http("GET", url, headers=h, timeout=120)[1])["value"]:
        if s.get("resourceType") != "virtualMachines":
            continue
        caps = {c["name"]: c["value"] for c in s.get("capabilities", [])}
        if caps.get("EphemeralOSDiskSupported") != "True":
            out[s["name"]] = None
        elif int(caps.get("MaxResourceVolumeMB", "0")) > 0:
            out[s["name"]] = "ResourceDisk"
        else:
            out[s["name"]] = "NvmeDisk"
    return out


def throwaway_key():
    """A public key whose private half is discarded: Azure requires an admin
    account; logins are Entra's (az ssh vm)."""
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/k"], check=True)
        return pathlib.Path(f"{d}/k.pub").read_text().strip()


def vm_body(az, c, vm, size, placement, image, tags, custom_data=None, security="TrustedLaunch", region="",
            subnet="", nsg=""):
    os_disk = {"createOption": "FromImage", "deleteOption": "Delete"}
    if placement:
        os_disk.update({"caching": "ReadOnly", "diffDiskSettings": {"option": "Local", "placement": placement}})
    else:
        os_disk.update({"caching": "ReadWrite", "managedDisk": {"storageAccountType": "Premium_LRS"}})
    body = {
        "location": region, "tags": tags, "identity": {"type": "SystemAssigned"},
        "properties": {
            "priority": "Spot", "evictionPolicy": "Delete", "billingProfile": {"maxPrice": -1},
            "hardwareProfile": {"vmSize": size},
            "storageProfile": {"imageReference": image, "osDisk": os_disk},
            "osProfile": {
                "computerName": vm, "adminUsername": "wafiadmin",
                "linuxConfiguration": {"disablePasswordAuthentication": True, "ssh": {"publicKeys": [
                    {"path": "/home/wafiadmin/.ssh/authorized_keys", "keyData": throwaway_key()}]}}},
            "networkProfile": {"networkApiVersion": "2022-11-01", "networkInterfaceConfigurations": [{
                "name": f"{vm}-nic", "properties": {
                    "primary": True, "deleteOption": "Delete", "enableAcceleratedNetworking": True,
                    "networkSecurityGroup": {"id": nsg},
                    "ipConfigurations": [{"name": "ipconfig1", "properties": {
                        "primary": True, "subnet": {"id": subnet},
                        # Outbound internet only; the security group admits
                        # nothing from outside the VNet.
                        "publicIPAddressConfiguration": {"name": f"{vm}-ip", "sku": {"name": "Standard"},
                                                         "properties": {"deleteOption": "Delete",
                                                                        "publicIPAllocationMethod": "Static"}}}}]}}]},
        },
    }
    if security == "TrustedLaunch":
        body["properties"]["securityProfile"] = {"securityType": "TrustedLaunch",
                                                 "uefiSettings": {"secureBootEnabled": True, "vTpmEnabled": True}}
    if custom_data:
        body["properties"]["osProfile"]["customData"] = base64.b64encode(custom_data.encode()).decode()
    return body


def wait_vm(az, path, timeout=900):
    t = time.time()
    while time.time() - t < timeout:
        vm = az.get(path, COMPUTE_API)
        state = vm and vm["properties"].get("provisioningState")
        if state == "Succeeded":
            return vm
        if state == "Failed":
            view = az.get(path + "/instanceView", COMPUTE_API) or {}
            msgs = "; ".join(f"{s.get('code')}: {s.get('message', '')}" for s in view.get("statuses", []))
            raise RuntimeError(f"provisioning failed: {msgs}")
        time.sleep(5)
    raise RuntimeError("provisioning timed out")


def create_vm(az, c, vm, sizes, tags, placements, custom_data, region, subnet, nsg):
    """One VM, the sizes tried in order. Returns (vm resource, size)."""
    path = f"{az.rg}/providers/Microsoft.Compute/virtualMachines/{vm}"
    last, kind = None, "capacity"
    for size in sizes:
        tags = dict(tags, **{"wafi-size": size})
        for placement in ([placements.get(size)] + ([None] if placements.get(size) else [])):
            log(f"{vm}: {size} (OS disk: {placement or 'managed'})")
            try:
                az.call("PUT", path, COMPUTE_API, vm_body(az, c, vm, size, placement, ubuntu(size), tags, custom_data,
                                                          region=region, subnet=subnet, nsg=nsg))
                return wait_vm(az, path), size
            except blob.HttpError as e:
                code, msg = error_code(e)
                last = f"{code}: {msg}"
                log(f"{vm}: {size}: {last}")
                az.delete(path, COMPUTE_API)
                if any(k in code or k in msg for k in CAPACITY + QUOTA):
                    kind = "quota" if any(k in code or k in msg for k in QUOTA) else "capacity"
                    break  # the next size
                if placement and ("ephemeral" in msg.lower() or "DiffDisk" in msg):
                    continue  # the same size with a managed OS disk
                raise RuntimeError(last) from None
            except RuntimeError as e:
                last = str(e)
                log(f"{vm}: {size}: {last}")
                delete_vm_wait(az, path)
                if any(k in last for k in CAPACITY):
                    kind = "capacity"
                    break
                raise
    raise Unavailable(kind, f"{vm}: no {kind} in {region} for {', '.join(sizes)} ({last})")


def delete_vm_wait(az, path, timeout=600):
    az.delete(path, COMPUTE_API)
    t = time.time()
    while time.time() - t < timeout and az.get(path, COMPUTE_API):
        time.sleep(5)


def nic_and_ip(az, vm):
    nic_id = vm["properties"]["networkProfile"]["networkInterfaces"][0]["id"]
    nic = az.get(nic_id, NETWORK_API)
    ipc = nic["properties"]["ipConfigurations"][0]["properties"]
    return nic_id, (ipc.get("publicIPAddress") or {}).get("id"), ipc["privateIPAddress"]


def rig_key():
    """The rig's own SSH key pair for the job user, so the job on the client
    drives the proxy and the backend (scripts/perf/proxies/); it exists only
    on the rig's three VMs and goes with them."""
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "wafi-rig", "-f", f"{d}/k"], check=True)
        return pathlib.Path(f"{d}/k").read_text(), pathlib.Path(f"{d}/k.pub").read_text().strip()


def create(args):
    inv = Inventory()
    c = inv.cls(args.cls)
    az = Azure(inv)
    name = args.name or f"{args.cls}-{secrets.token_hex(3)}"
    region = args.region or inv.regions()[0]
    if args.cls == "rig":
        roles = [(r, [s]) for r, s in c["roles"].items()]
    elif "sizes_by_cpu" in c:
        cpu = args.cpu or c.get("default_cpu")
        if cpu not in c["sizes_by_cpu"]:
            return fail("error", f"class {args.cls}: --cpu one of {', '.join(c['sizes_by_cpu'])}")
        roles = [("main", [c["sizes_by_cpu"][cpu]])]
    else:
        roles = [("main", c["sizes"])]
    if args.size and "=" in args.size:  # a rig: proxy=<size>+client=<size>+backend=<size>
        sizes = dict(part.split("=", 1) for part in args.size.split("+"))
        roles = [(r, [sizes.get(r, s[0])]) for r, s in roles]
    elif args.size:
        roles = [(r, [args.size]) for r, _ in roles]

    # The record is the lock on the name: scripts/dev/machine writes it
    # (create-only) before calling this, and it is adopted; otherwise it is
    # written here, create-only.
    record = az.blobs.get_json("machines", name)
    adopted = bool(record and record.get("state") == "creating" and not record.get("vms"))
    if not adopted:
        if record is not None:
            return fail("error", f"machines/{name} exists ({record.get('state')})")
        record = {"name": name, "class": args.cls, "state": "creating", "created": now()}
        if not az.blobs.put_json("machines", name, record, if_none_match=True, metadata=record_metadata(record)):
            return fail("error", f"machines/{name} exists")
    record.update({"name": name, "class": args.cls, "state": "creating", "vms": [], "size": None,
                   "slots": c["slots"], "region": region})
    record.setdefault("created", now())
    created = []
    try:
        subnet, nsg = network(az, region)
        placements = sku_disks(az, region)
        custom = cloud_init(c, rig_key() if args.cls == "rig" else None)
        tags = {"wafi-machine": name, "wafi-class": args.cls, "wafi-slots": str(c["slots"]),
                "wafi-idle-minutes": f"{args.idle_minutes or c['idle_minutes']:g}", "wafi-max-hours": str(c.get("max_hours", "")),
                "wafi-storage": c["storage_account"], "wafi-lease-seconds": str(c["lease_seconds"]),
                "wafi-stale-minutes": str(c["stale_minutes"]), "wafi-instance": record["created"]}

        def one(role_sizes):
            role, sizes = role_sizes
            vm = name if role == "main" else f"{name}-{role}"
            res, size = create_vm(az, c, vm, sizes, dict(tags, **{"wafi-role": role}), placements, custom, region,
                                  subnet, nsg)
            created.append(res["id"])
            nic, pip, ip = nic_and_ip(az, res)
            return {"role": role, "vm": vm, "id": res["id"], "ip": ip, "nic": nic, "pip": pip, "size": size,
                    "principal": res["identity"]["principalId"]}

        with concurrent.futures.ThreadPoolExecutor(len(roles)) as pool:
            futures = [pool.submit(one, rs) for rs in roles]
            vms = [f.result() for f in futures]  # raises the first failure
        record.update({"vms": [{k: v[k] for k in ("role", "vm", "id", "ip")} for v in vms],
                       "size": vms[0]["size"] if len(vms) == 1 else {v["role"]: v["size"] for v in vms}})
        # Written before the identities can reach storage: the supervisor
        # finds the VM list in place.
        az.blobs.put_json("machines", name, record, metadata=record_metadata(record))
        self_delete = az.role_id(SELF_DELETE)
        account = f"{az.rg}/providers/Microsoft.Storage/storageAccounts/{c['storage_account']}"
        primary = next((v for v in vms if v["role"] in ("main", "client")), vms[0])

        def grant(v):
            desc = f"wafi machine {v['vm']}"
            # Microsoft Defender for Servers off for this VM only (the
            # subscription's plan stays for other projects): a build machine
            # runs our own jobs for an hour, and the plan bills per server
            # and adds its agent's load to measurements.
            az.call("PUT", f"{v['id']}/providers/Microsoft.Security/pricings/VirtualMachines", DEFENDER_API,
                    {"properties": {"pricingTier": "Free"}})
            az.assign(account, BLOB_CONTRIBUTOR, v["principal"], desc)
            # Its own VM; the rig's client deletes the whole rig.
            targets = vms if v is primary else [v]
            for t in targets:
                for scope in (t["id"], t["nic"], t["pip"]):
                    if scope:
                        az.assign(scope, self_delete, v["principal"], desc)
            if not args.ssh:
                return
            ext = {"location": region, "properties": {
                "publisher": "Microsoft.Azure.ActiveDirectory", "type": "AADSSHLoginForLinux",
                "typeHandlerVersion": "1.0", "autoUpgradeMinorVersion": True}}
            path = f"{v['id']}/extensions/AADSSHLoginForLinux"
            az.call("PUT", path, COMPUTE_API, ext)
            t0 = time.time()
            while time.time() - t0 < 900:
                state = (az.get(path, COMPUTE_API) or {}).get("properties", {}).get("provisioningState")
                if state == "Succeeded":
                    return
                if state == "Failed":
                    raise RuntimeError(f"{v['vm']}: the Entra SSH extension failed")
                time.sleep(5)
            raise RuntimeError(f"{v['vm']}: the Entra SSH extension timed out")

        with concurrent.futures.ThreadPoolExecutor(len(vms)) as pool:
            for f in [pool.submit(grant, v) for v in vms]:
                f.result()
    except BaseException as e:
        log(f"vms.py: {name}: {e}; cleaning up")
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda i: delete_vm_wait(az, i), created))
        if not adopted:
            az.blobs.delete("machines", name)
        if isinstance(e, KeyboardInterrupt):
            raise
        if isinstance(e, Unavailable):
            return fail(e.kind, str(e))
        return fail("error", str(e))
    print(json.dumps({"name": name, "class": args.cls, "size": record["size"], "region": region,
                      "vms": record["vms"]}))
    return 0


# Deleting and reaping ---------------------------------------------------------


def machine_vms(az, vms=None):
    """Machine name -> its VMs (by the wafi-machine tag)."""
    out = {}
    for vm in az.vms() if vms is None else vms:
        name = (vm.get("tags") or {}).get("wafi-machine")
        if name:
            out.setdefault(name, []).append(vm)
    return out


def fail_jobs(az, record, reason):
    for job in (record or {}).get("jobs", {}).values():
        if not job:
            continue
        st = az.blobs.get_json("jobs", f"{job}/status.json") or {}
        if st.get("state") in ("starting", "running"):
            st.update({"state": "failed", "reason": reason, "ended": now(), "updated": now()})
            az.blobs.put_json("jobs", f"{job}/status.json", st)
            log(f"job {job}: failed ({reason})")


def stamp_usage(az, name, record):
    """The usage ledger's last_seen (scripts/dev/machinelib/cost.py) moved
    to now: the machine's hours end here."""
    created = (record or {}).get("created") or ""
    if not created:
        return
    blob_name = f"{created[:7]}/{name}"
    try:
        props = az.blobs.properties("usage", blob_name)
        if props is None:
            return
        md = {k[len("x-ms-meta-"):].lower(): v for k, v in props.items() if k.startswith("x-ms-meta-")}
        md["last_seen"] = now()
        az.blobs.set_metadata("usage", blob_name, md)
    except blob.HttpError as e:
        log(f"usage ledger of {name}: {e}")


def delete_machine(az, name, vms, record, reason, dry=False):
    log(f"{'would delete' if dry else 'deleting'} machine {name}: {reason}")
    if dry:
        return
    fail_jobs(az, record, f"machine deleted: {reason}")
    stamp_usage(az, name, record)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda v: az.delete(v["id"], COMPUTE_API), vms))
    for slot in az.blobs.list("slots", name + "/"):
        az.blobs.delete("slots", slot)
    az.blobs.delete("machines", name)


def delete(args):
    inv = Inventory()
    az = Azure(inv)
    vms = machine_vms(az).get(args.name, [])
    record = az.blobs.get_json("machines", args.name)
    if not vms and record is None:
        log(f"vms.py: no machine {args.name}")
        return 1
    delete_machine(az, args.name, vms, record, "deleted by hand (vms.py delete)")
    return 0


def reap(args):
    inv = Inventory()
    az = Azure(inv)
    dry = args.dry_run
    classes = inv.data["class"]
    all_vms = az.vms()
    by_machine = machine_vms(az, all_vms)
    records = {n: az.blobs.get_json("machines", n) for n in az.blobs.list("machines")}
    for name in sorted(set(by_machine) | set(records)):
        vms, rec = by_machine.get(name, []), records.get(name)
        cls = classes.get((rec or {}).get("class") or (vms[0]["tags"].get("wafi-class") if vms else ""), {})
        stale_s = inv.d["stale_minutes"] * 60
        vm_age = max((age(v["properties"].get("timeCreated")) for v in vms), default=0)
        if rec is None:
            if vm_age > 1800:
                delete_machine(az, name, vms, rec, f"no record, VMs {vm_age / 60:.0f} min old", dry)
            continue
        if not vms:
            if rec.get("state") == "creating" and age(rec.get("created")) < 1800:
                continue
            delete_machine(az, name, vms, rec, "record without VMs", dry)
            continue
        state = rec.get("state")
        beat = age(rec.get("heartbeat") or rec.get("created"))
        if state == "creating":
            if age(rec.get("created")) > 1800:
                delete_machine(az, name, vms, rec, "still creating after 30 minutes", dry)
            continue
        if beat > stale_s:
            delete_machine(az, name, vms, rec, f"no heartbeat for {beat / 60:.0f} min", dry)
            continue
        if state in ("evicted", "deleting") and beat > 300:
            delete_machine(az, name, vms, rec, f"{state} for {beat / 60:.0f} min", dry)
            continue
        busy = [j for j in (rec.get("jobs") or {}).values() if j]
        max_h = rec.get("max_hours") or cls.get("max_hours")
        idle_s = (rec.get("idle_minutes") or inv.d["idle_minutes"]) * 60
        if not busy and age(rec.get("last_job_end") or rec.get("created")) > idle_s + 1800:
            delete_machine(az, name, vms, rec, "idle and not deleting itself", dry)
            continue
        if busy and max_h:
            for job in busy:
                st = az.blobs.get_json("jobs", f"{job}/status.json") or {}
                if st.get("started") and age(st["started"]) > max_h * 3600 + 1800:
                    delete_machine(az, name, vms, rec, f"job {job} over max_hours ({max_h} h)", dry)
                    break
    # Temporary VMs of the earlier gallery image builds (tag wafi-image-build) left behind.
    for vm in all_vms:
        tags = vm.get("tags") or {}
        if tags.get("wafi-image-build") and age(vm["properties"].get("timeCreated")) > 6 * 3600:
            log(f"{'would delete' if dry else 'deleting'} image build VM {vm['name']}")
            if not dry:
                az.delete(vm["id"], COMPUTE_API)
    # Orphans: what a VM deleted without its delete options left.
    for kind, api, orphan in (
            ("networkInterfaces", NETWORK_API, lambda r: not r["properties"].get("virtualMachine")),
            ("publicIPAddresses", NETWORK_API, lambda r: not r["properties"].get("ipConfiguration")),
    ):
        for r in az.list(f"{az.rg}/providers/Microsoft.Network/{kind}", api):
            if orphan(r) and r["properties"].get("provisioningState") == "Succeeded":
                log(f"{'would delete' if dry else 'deleting'} orphaned {kind} {r['name']}")
                if not dry:
                    az.delete(r["id"], api)
    for r in az.list(f"{az.rg}/providers/Microsoft.Compute/disks", "2024-03-02"):
        if r["properties"].get("diskState") == "Unattached" and age(r["properties"].get("timeCreated")) > 1800:
            log(f"{'would delete' if dry else 'deleting'} orphaned disk {r['name']}")
            if not dry:
                az.delete(r["id"], "2024-03-02")
    clean_role_assignments(az, all_vms, dry)
    return 0


def clean_role_assignments(az, vms, dry):
    """Role assignments of deleted machines' identities ("wafi machine
    <vm>"). Needs the right to delete them (users have it, conditioned to
    the machines' two roles; the reaper does not, and says so)."""
    # A VM name can come back with a new identity: match the principal too.
    principals = {v["name"]: (v.get("identity") or {}).get("principalId") for v in vms}
    try:
        data = az.call("GET", f"{az.rg}/providers/Microsoft.Authorization/roleAssignments", AUTH_API)[1]
    except blob.HttpError as e:
        log(f"role assignments: not listed ({e.status})")
        return
    for ra in data.get("value", []):
        desc = ra["properties"].get("description") or ""
        vm = desc.split(" ", 2)[2] if desc.startswith("wafi machine ") else None
        if vm and principals.get(vm) != ra["properties"].get("principalId"):
            if dry:
                log(f"would delete role assignment of {desc}")
                continue
            try:
                az.delete(ra["id"], AUTH_API)
            except blob.HttpError as e:
                log(f"role assignment of {desc}: not deleted ({e.status}; vms.py reap as a user cleans it)")
                return


def net(args):
    az = Azure(Inventory())
    subnet, nsg = network(az, args.region)
    print(json.dumps({"subnet": subnet, "nsg": nsg}))
    return 0


def main(argv):
    p = argparse.ArgumentParser(prog="vms.py", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("cls", metavar="class")
    c.add_argument("--name")
    c.add_argument("--cpu")
    c.add_argument("--size")
    c.add_argument("--idle-minutes", type=float, help="instead of the inventory's (tests)")
    c.add_argument("--region", help="an Azure region (default: the inventory's first)")
    c.add_argument("--ssh", action="store_true", help="also the Entra SSH extension (debugging: az ssh vm)")
    n = sub.add_parser("network")
    n.add_argument("region")
    d = sub.add_parser("delete")
    d.add_argument("name")
    r = sub.add_parser("reap")
    r.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)
    try:
        return {"create": create, "delete": delete, "reap": reap, "network": net}[args.cmd](args)
    except blob.HttpError as e:
        log(f"vms.py: Azure or storage: {e}")
        return EXIT_UNAVAILABLE


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
