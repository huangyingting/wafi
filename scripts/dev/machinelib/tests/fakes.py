"""In-memory stand-ins for storage, Azure, SSH and the clock, with the
semantics the CLI relies on: blob leases that expire, create-only writes,
writes to a leased blob refused without its lease id, and a supervisor
that takes over a slot's lease when asked to start a job."""
from __future__ import annotations

import itertools
import json

from machinelib.cloud import CreateResult
from machinelib.storage import BlobInfo, Conflict, NotFound


class Clock:
    def __init__(self, now: float = 1_800_000_000.0):
        self.now = self.start = now
        self.hooks = []  # called on every sleep: other actors move

    def __call__(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.now += s
        if self.now - self.start > 7 * 86400:
            raise AssertionError("waited a fake week: the flow under test never ends")
        for h in list(self.hooks):
            h()


class FakeStore:
    def __init__(self, clock: Clock):
        self.clock = clock
        self.blobs: dict[tuple[str, str], dict] = {}
        self.etags = itertools.count(1)
        self.calls: list[tuple] = []
        self.before_acquire = None  # hook(container, name) before a lease is taken

    def _lease_held(self, b) -> bool:
        return b["lease"] is not None and b["expires"] > self.clock.now

    def _check_lease(self, b, lease_id):
        if self._lease_held(b) and b["lease"] != lease_id:
            raise Conflict("LeaseIdMissing")

    def _info(self, name, b) -> BlobInfo:
        state = "leased" if self._lease_held(b) else ("expired" if b["lease"] else "available")
        return BlobInfo(name=name, metadata=dict(b["metadata"]), lease_state=state, etag=str(b["etag"]),
                        size=len(b["data"]))

    def list(self, container, prefix=""):
        self.calls.append(("list", container))
        return [self._info(n, b) for (c, n), b in sorted(self.blobs.items())
                if c == container and n.startswith(prefix)]

    def show(self, container, name):
        b = self.blobs.get((container, name))
        if b is None:
            raise NotFound(name)
        return self._info(name, b)

    def put(self, container, name, data=b"", metadata=None, create_only=False, lease_id=None, if_match=None):
        self.calls.append(("put", container, name))
        b = self.blobs.get((container, name))
        if b is not None:
            if create_only:
                raise Conflict("BlobAlreadyExists")
            if if_match and str(b["etag"]) != if_match:
                raise Conflict("ConditionNotMet")
            self._check_lease(b, lease_id)
            b.update(data=data, metadata=dict(metadata or {}), etag=next(self.etags))
            return
        self.blobs[(container, name)] = {"data": data, "metadata": dict(metadata or {}), "lease": None,
                                         "expires": 0.0, "etag": next(self.etags)}

    def append(self, container, name, data: bytes):
        b = self.blobs.setdefault((container, name), {"data": b"", "metadata": {}, "lease": None,
                                                      "expires": 0.0, "etag": next(self.etags)})
        b["data"] += data

    def get(self, container, name, start=None, end=None):
        b = self.blobs.get((container, name))
        if b is None:
            raise NotFound(name)
        data = b["data"]
        if start is not None:
            data = data[start:(end + 1) if end is not None else None]
        return data

    def set_metadata(self, container, name, metadata, lease_id=None, if_match=None):
        b = self.blobs.get((container, name))
        if b is None:
            raise NotFound(name)
        if if_match and str(b["etag"]) != if_match:
            raise Conflict("ConditionNotMet")
        self._check_lease(b, lease_id)
        b["metadata"] = dict(metadata)
        b["etag"] = next(self.etags)

    def delete(self, container, name, lease_id=None):
        b = self.blobs.get((container, name))
        if b is None:
            return
        self._check_lease(b, lease_id)
        del self.blobs[(container, name)]

    def lease_acquire(self, container, name, lease_id, seconds):
        if self.before_acquire:
            self.before_acquire(container, name)
        b = self.blobs.get((container, name))
        if b is None:
            raise NotFound(name)
        if self._lease_held(b) and b["lease"] != lease_id:
            return False
        b["lease"], b["expires"] = lease_id, self.clock.now + seconds
        return True

    def lease_renew(self, container, name, lease_id):
        b = self.blobs.get((container, name))
        if b is None or b["lease"] != lease_id:
            return False
        b["expires"] = self.clock.now + 60
        return True

    def lease_release(self, container, name, lease_id):
        b = self.blobs.get((container, name))
        if b is not None and b["lease"] == lease_id:
            b["lease"], b["expires"] = None, 0.0

    def lease_break(self, container, name):
        b = self.blobs.get((container, name))
        if b is not None:
            b["lease"], b["expires"] = None, 0.0


def add_machine(store: FakeStore, name: str, klass: str = "build", slots: int = 2, state: str = "ready",
                labels: str = "", cpu: str = "", ip: str = "10.0.0.50", region: str = "centralindia",
                supervisor: int | None = None):
    """A machine as its supervisor registers it: the record and its slots
    (a current supervisor unless `supervisor` says otherwise)."""
    from machinelib import alloc, records
    now = store.clock.now
    version = alloc.MIN_SUPERVISOR if supervisor is None else supervisor
    store.put("machines", name, b"", {"class": klass, "state": state, "slots": str(slots), "labels": labels,
                                      "cpu": cpu, "private_ip": ip, "region": region, "size": "Standard_D48ds_v5",
                                      "created": records.iso(now), "heartbeat": records.iso(now),
                                      "supervisor": str(version)})
    for n in range(slots):
        store.put("slots", f"{name}/{n}", b"", {})


class FakeCloud:
    """infra/machines/vms.py as the CLI sees it: create (one region per
    call) adopts the record the CLI wrote and starts the VMs; the machine's
    supervisor registers at once (state ready, slots) unless `register` is
    off."""

    def __init__(self, store: FakeStore, outcomes: dict[str, str] | None = None,
                 quota: dict[str, int] | int | None = 240):
        self.store = store
        # Region -> "ok" (default), "capacity", "quota", "error".
        self.outcomes = dict(outcomes or {})
        # Free Spot vCPUs: one number for every region, or per region.
        self.free_quota = quota
        self.created: list[tuple[str, str, str | None, str]] = []
        self.deleted: list[str] = []
        self.register = True

    def create_machine(self, klass, machine, cpu, region):
        from machinelib import config
        spec = config.load().classes[klass]
        slots, size = spec.slots, spec.size_choices(cpu)[0]
        self.created.append((machine, klass, cpu, region))
        outcome = self.outcomes.get(region, "ok")
        if outcome in ("capacity", "quota"):
            return CreateResult(False, outcome, f"no Spot {outcome} in {region} for any size")
        if outcome == "error":
            return CreateResult(False, "error", "InvalidParameter")
        md = dict(self.store.show("machines", machine).metadata)
        assert md["state"] == "creating", md
        md.update(size=size, region=region, private_ip=f"10.0.1.{len(self.created)}")
        self.store.set_metadata("machines", machine, md)
        if self.register:
            from machinelib import alloc
            md["state"], md["supervisor"] = "ready", str(alloc.MIN_SUPERVISOR)
            self.store.set_metadata("machines", machine, md)
            for n in range(slots):
                self.store.put("slots", f"{machine}/{n}", b"", {})
        return CreateResult(True, "", "", size, md["private_ip"])

    def delete_machine(self, machine):
        self.deleted.append(machine)
        self.store.delete("machines", machine)

    def reap(self, dry_run):
        return 0, []

    def quota(self, region):
        if isinstance(self.free_quota, dict):
            return self.free_quota.get(region)
        return self.free_quota

    def list_vms(self):
        return []


class FakeSupervisors:
    """The supervisors of every machine, polling their slots as the real
    one does (on each tick of the fake clock): a slot leased with metadata
    naming a queued job is an assignment; the supervisor takes the lease
    over with the spec's lease id and marks the job running.

    `dead` machines never take a job; `decline` machines decline it."""

    def __init__(self, store: FakeStore, handoff: bool = True):
        self.store = store
        self.handoff = handoff
        self.dead: set[str] = set()
        self.decline: set[str] = set()
        self.started: list[str] = []
        store.clock.hooks.append(self.poll)

    def poll(self):
        for (c, name), b in list(self.store.blobs.items()):
            if c != "slots" or not self.store._lease_held(b):
                continue
            job = b["metadata"].get("job")
            machine = name.rpartition("/")[0]
            if not job or machine in self.dead or job in self.started:
                continue
            try:
                status = json.loads(self.store.get("jobs", f"{job}/status.json"))
                spec = json.loads(self.store.get("jobs", f"{job}/spec.json"))
            except Exception:
                continue
            if status["state"] != "queued" or status.get("declined") or b["lease"] != spec["lease_id"]:
                continue
            if machine in self.decline:
                status["declined"] = f"{machine}: deleting itself"
                self.store.put("jobs", f"{job}/status.json", json.dumps(status).encode(), {"state": "queued"})
                continue
            lease = spec["lease_id"] if self.handoff else "supervisor-own-lease"
            taken = [f"{machine}/{n}" for n in (spec.get("slots") or [spec["slot"]])]
            if any(not self.store._lease_held(self.store.blobs[("slots", t)]) for t in taken):
                continue  # the CLI is still leasing the job's slots
            if not self.handoff:
                for t in taken:
                    self.store.lease_break("slots", t)
            if not all(self.store.lease_acquire("slots", t, lease, 60) for t in taken):
                continue
            self.store.put("jobs", f"{job}/status.json",
                           json.dumps({"state": "running", "machine": machine}).encode(), {"state": "running"})
            self.started.append(job)

    def finish(self, job_id, state="succeeded", exit_code=0, log=b"done\n"):
        spec = json.loads(self.store.get("jobs", f"{job_id}/spec.json"))
        self.store.append("jobs", f"{job_id}/log", log)
        self.store.put("jobs", f"{job_id}/status.json",
                       json.dumps({"state": state, "exit_code": exit_code}).encode(), {"state": state})
        for n in spec.get("slots") or [spec["slot"]]:
            b = self.store.blobs.get(("slots", f"{spec['machine']}/{n}"))
            if b is not None:
                b["lease"], b["expires"] = None, 0.0
