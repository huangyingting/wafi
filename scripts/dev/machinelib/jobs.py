"""Jobs from the CLI's side: submit (upload the spec and the source,
allocate, create a machine when needed, assign the job to a slot), follow
the log, and cancel (`machine run`'s resubmission after a Spot eviction is
in cli.py).

The CLI never connects to a machine: a machine pulls its work. The slot's
lease, taken with the job's lease id, and the slot's metadata naming the
job are the assignment; the machine's supervisor sees it, takes the lease
over and runs the job from the spec and source in storage.

Everything outside this process comes in through `Services` (storage,
Azure, the clock), so the whole flow runs in the unit tests against fakes
(tests/fakes.py).
"""
from __future__ import annotations

import dataclasses
import json
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field

from . import alloc, cost, records
from .azcli import Unavailable
from .config import Inventory
from .storage import Conflict, NotFound

TERMINAL = ("succeeded", "failed", "cancelled", "evicted")
# Without a class max_hours or --timeout, a job is stopped after this.
DEFAULT_TIMEOUT_S = 4 * 3600
# How long a new machine may take to boot and register its supervisor.
READY_TIMEOUT_S = 15 * 60
# How long a ready machine may take to pick up a job assigned to it.
TAKE_TIMEOUT_S = 3 * 60


class JobError(Exception):
    """The job could not be submitted for a reason other than the machines
    being unavailable."""


class Cancelled(Exception):
    pass


@dataclass
class JobSpec:
    id: str
    klass: str
    label: str
    owner: str
    priority: str
    command: list[str]
    env: dict[str, str] = field(default_factory=dict)
    commit: str = ""
    dirty: bool = False
    cpu: str = ""
    timeout_seconds: int = DEFAULT_TIMEOUT_S
    # The job's directory, relative to the worktree.
    workdir: str = "."
    results: list[str] = field(default_factory=list)
    # Cargo profiles whose dependency bundle the supervisor restores and saves.
    cache: list[str] = field(default_factory=list)
    # Runs with the machine's privileges (end-to-end tests: XDP, network
    # namespaces, kTLS, Docker).
    privileged: bool = False
    # The container image the job runs in: its class's, or one it tries.
    image: str = ""
    # The machine deletes itself when the job ends and nothing else runs.
    down: bool = False
    # Directories of the tree kept in storage across machines:
    # [{"name", "path"}], restored before the job, saved after a success.
    persist: list[dict] = field(default_factory=list)
    # The test data suites the machine fetches for the job (names of
    # scripts/test/testdata/fetch.sh); WAFI_TEST_DATA points at them.
    testdata: list[str] = field(default_factory=list)
    lease_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    # Where the machine gets the tree: {repo, base, archive, sha256}.
    source: dict = field(default_factory=dict)
    machine: str = ""
    slot: int = -1
    # Every slot the job holds: [slot], or all of a machine's for a
    # privileged job, which needs the whole machine.
    slots: list[int] = field(default_factory=list)
    created: str = field(default_factory=records.iso)
    resubmit_of: str = ""
    # The machine creations tried for the job: {region, outcome, message, at}.
    attempts: list[dict] = field(default_factory=list)

    def to_json(self) -> bytes:
        d = dataclasses.asdict(self)
        d["class"] = d.pop("klass")
        return json.dumps(d, indent=2).encode()

    @classmethod
    def from_json(cls, data: bytes) -> "JobSpec":
        d = json.loads(data)
        d["klass"] = d.pop("class")
        known = {f.name for f in dataclasses.fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in known})

    def metadata(self) -> dict[str, str]:
        return {"owner": self.owner, "label": self.label, "class": self.klass,
                "priority": self.priority, "created": self.created}


class Services:
    """The outside world: storage, Azure, the clock and where messages go."""

    def __init__(self, inv: Inventory, store, cloud, clock=time.time, sleep=time.sleep,
                 say=None, threads: bool = True):
        self.inv = inv
        self.store = store
        self.cloud = cloud
        self.clock = clock
        self.sleep = sleep
        self.say = say or (lambda msg: print(msg, file=sys.stderr, flush=True))
        self.threads = threads


class Keeper:
    """Renews leases this process holds (a waiting ticket, a slot until the
    supervisor takes it over) every third of a lease, in a thread."""

    def __init__(self, svc: Services):
        self.svc = svc
        self.leases: dict[tuple[str, str], str] = {}
        self.lost: set[tuple[str, str]] = set()
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.thread = None
        if svc.threads:
            self.thread = threading.Thread(target=self._run, daemon=True)
            self.thread.start()

    def add(self, container: str, name: str, lease_id: str) -> None:
        with self.lock:
            self.leases[(container, name)] = lease_id

    def remove(self, container: str, name: str) -> None:
        with self.lock:
            self.leases.pop((container, name), None)

    def tick(self) -> None:
        with self.lock:
            items = list(self.leases.items())
        for key, lease_id in items:
            try:
                ok = self.svc.store.lease_renew(key[0], key[1], lease_id)
            except Exception:
                ok = True  # a passing storage error; the next tick tries again
            if not ok:
                with self.lock:
                    self.lost.add(key)

    def _run(self) -> None:
        period = max(5, self.svc.inv.lease_seconds // 3)
        while not self.stop_event.wait(period):
            self.tick()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=5)


def write_status(svc: Services, job_id: str, state: str, **extra) -> None:
    body = {"state": state, "updated": records.iso(svc.clock()), **extra}
    svc.store.put("jobs", f"{job_id}/status.json", json.dumps(body, indent=2).encode(), {"state": state})


def read_status(svc: Services, job_id: str) -> dict:
    try:
        return json.loads(svc.store.get("jobs", f"{job_id}/status.json"))
    except NotFound:
        raise JobError(f"no job {job_id}") from None


def read_spec(svc: Services, job_id: str) -> JobSpec:
    try:
        return JobSpec.from_json(svc.store.get("jobs", f"{job_id}/spec.json"))
    except NotFound:
        raise JobError(f"no job {job_id}") from None


def write_spec(svc: Services, spec: JobSpec) -> None:
    svc.store.put("jobs", f"{spec.id}/spec.json", spec.to_json(), spec.metadata())


def cancel_requested(svc: Services, job_id: str) -> bool:
    try:
        svc.store.show("jobs", f"{job_id}/cancel")
        return True
    except NotFound:
        return False


def with_azure(svc: Services, snap: alloc.Snapshot, klass: str, infos: dict) -> alloc.Snapshot:
    """The snapshot with what creating a machine depends on (read only when
    allocation wants a new machine): the free Spot quota of each candidate
    region, and the month's machine-hours so far."""
    quota = {r: q for r in svc.inv.regions_of(klass) if (q := svc.cloud.quota(r)) is not None}
    month = cost.month_of(svc.clock())
    entries = cost.refresh(svc.store, cost.read(svc.store, month), infos)
    return dataclasses.replace(snap, quota=quota, month_hours=cost.month_hours(entries, month))


class Submitter:
    """One submission: allocates until the job runs on a machine."""

    def __init__(self, svc: Services, spec: JobSpec, archive: bytes | None):
        self.svc = svc
        self.inv = svc.inv
        self.spec = spec
        self.archive = archive
        self.attempts: list[dict] = []
        self.keeper = Keeper(svc)
        self.ticket: alloc.Ticket | None = None
        self.ticket_lease = str(uuid.uuid4())
        self.no_capacity: set[str] = set()
        self.avoid: set[str] = set()
        self.failures = 0
        self.last_reason = ""

    def request(self) -> alloc.Request:
        t = self.ticket
        return alloc.Request(klass=self.spec.klass, owner=self.spec.owner, label=self.spec.label,
                             priority=self.spec.priority, cpu=self.spec.cpu or None,
                             ticket=t.name if t else None, created=t.created if t else float("inf"),
                             exclusive=self.spec.privileged,
                             min_supervisor=alloc.needed_supervisor(dataclasses.asdict(self.spec)))

    def snapshot(self):
        snap, infos = records.read_snapshot(self.svc.store, self.inv)
        now = self.svc.clock()
        for t in alloc.stale_tickets(snap.tickets, now, self.inv.lease_seconds):
            self.svc.store.delete("tickets", t.name)
        machines = tuple(m for m in snap.machines if m.name not in self.avoid)
        tickets = tuple(t for t in snap.tickets if t.live or now - t.created <= 2 * self.inv.lease_seconds)
        snap = dataclasses.replace(snap, machines=machines, tickets=tickets,
                                   no_capacity=frozenset(self.no_capacity))
        return snap, infos

    def run(self) -> None:
        svc, spec = self.svc, self.spec
        if self.archive is not None:
            svc.store.put("jobs", f"{spec.id}/source.tar.gz", self.archive)
        write_spec(svc, spec)
        self.queued()
        try:
            while True:
                if cancel_requested(svc, spec.id):
                    write_status(svc, spec.id, "cancelled", reason="cancelled while waiting")
                    raise Cancelled(f"job {spec.id} was cancelled while waiting")
                snap, infos = self.snapshot()
                d = alloc.allocate(self.inv, self.request(), snap)
                if isinstance(d, alloc.Create):
                    d = alloc.allocate(self.inv, self.request(), with_azure(svc, snap, spec.klass, infos))
                if isinstance(d, alloc.Use):
                    if self.assign(d):
                        return
                elif isinstance(d, alloc.Create):
                    self.create(d)
                elif isinstance(d, alloc.Wait):
                    self.wait(d.reason)
                else:
                    write_status(svc, spec.id, "failed", reason=f"unavailable: {d.reason}")
                    raise Unavailable(d.reason)
        except KeyboardInterrupt:
            write_status(svc, spec.id, "cancelled", reason="interrupted while waiting")
            raise
        except (Cancelled, JobError):
            raise  # their status is written
        except Unavailable as e:
            try:
                write_status(svc, spec.id, "failed", reason=f"unavailable: {e}")
            except Exception:
                pass  # storage itself may be what is unavailable
            raise
        except Exception as e:
            # A bug or an unexpected answer: the job must not stay queued.
            try:
                write_status(svc, spec.id, "failed", reason=f"the CLI failed: {e!r}")
            except Exception:
                pass
            raise
        finally:
            self.keeper.stop()
            if self.ticket:
                self.svc.store.delete("tickets", self.ticket.name, lease_id=self.ticket_lease)

    def wait(self, reason: str) -> None:
        if reason != self.last_reason:
            self.svc.say(f"job {self.spec.id}: waiting: {reason}")
            self.last_reason = reason
        self.ensure_ticket()
        self.svc.sleep(self.inv.poll_seconds)

    def ensure_ticket(self) -> None:
        """Writes and leases the request's ticket, its place in the queue."""
        if self.ticket is None:
            now = self.svc.clock()
            name = records.ticket_name(self.spec.klass, self.spec.priority, now, self.spec.id)
            self.svc.store.put("tickets", name, b"", {
                "owner": self.spec.owner, "label": self.spec.label, "priority": self.spec.priority,
                "cpu": self.spec.cpu, "created": records.iso(now), "job": self.spec.id,
                "exclusive": "1" if self.spec.privileged else "0"})
            if not self.svc.store.lease_acquire("tickets", name, self.ticket_lease, self.inv.lease_seconds):
                raise JobError(f"could not lease the new ticket {name}")
            self.keeper.add("tickets", name, self.ticket_lease)
            # Its time as stored (whole seconds), as other allocators read it.
            self.ticket = alloc.Ticket(name=name, klass=self.spec.klass, priority=self.spec.priority,
                                       created=records.parse_time(records.iso(now)), owner=self.spec.owner,
                                       cpu=self.spec.cpu, exclusive=self.spec.privileged)

    def queued(self, **extra) -> None:
        """status.json while the job waits: the region attempts so far."""
        write_status(self.svc, self.spec.id, "queued", created=self.spec.created,
                     attempts=self.attempts, **extra)

    def assign(self, d: alloc.Use) -> bool:
        """Assigns the job to the slot (every slot of the machine for a
        whole-machine job) and waits until its machine takes it; False when
        a slot was lost (another request won its lease) or the machine did
        not take the job (it is avoided from then on)."""
        svc, spec = self.svc, self.spec
        names = [f"{d.machine}/{n}" for n in d.all_slots()]
        held = []
        for slot in names:
            try:
                won = svc.store.lease_acquire("slots", slot, spec.lease_id, self.inv.lease_seconds)
            except NotFound:
                # The machine deleted itself (idle) after the snapshot that
                # chose it: its slots are gone.
                svc.say(f"job {spec.id}: {d.machine} is gone; allocating again")
                self.release(held)
                self.avoid.add(d.machine)
                return False
            if not won:
                svc.say(f"job {spec.id}: {slot} was taken by another request; allocating again")
                self.release(held)
                return False
            held.append(slot)
            self.keeper.add("slots", slot, spec.lease_id)
        spec.machine, spec.slot, spec.slots = d.machine, d.all_slots()[0], list(d.all_slots())
        spec.attempts = list(self.attempts)
        write_spec(svc, spec)
        for slot in names:
            svc.store.set_metadata("slots", slot, {"job": spec.id, "owner": spec.owner, "label": spec.label,
                                                   "since": records.iso(svc.clock())}, lease_id=spec.lease_id)
        where = f"{d.machine}/{','.join(map(str, d.all_slots()))}"
        svc.say(f"job {spec.id}: assigned to {where}{' (warm)' if d.warm else ''}; "
                "waiting for the machine to take it")
        deadline = svc.clock() + TAKE_TIMEOUT_S
        why = f"did not take the job in {TAKE_TIMEOUT_S // 60} minutes"
        while svc.clock() < deadline:
            st = read_status(svc, spec.id)
            if st.get("state") != "queued":
                # The supervisor renews the leases from now on.
                for slot in names:
                    self.keeper.remove("slots", slot)
                svc.say(f"job {spec.id}: {st.get('state')} on {where}")
                return True
            if st.get("declined"):
                why = f"declined it: {st['declined']}"
                break
            if any(("slots", slot) in self.keeper.lost for slot in names):
                why = "lost a slot's lease"
                break
            svc.sleep(5)
            self.keeper_tick()
        self.release(names)
        spec.machine, spec.slot, spec.slots = "", -1, []
        write_spec(svc, spec)
        self.queued()
        self.avoid.add(d.machine)
        self.failures += 1
        svc.say(f"job {spec.id}: {d.machine} {why}; allocating again")
        if self.failures >= 3:
            raise Unavailable(f"three machines did not take job {spec.id} (last: {d.machine} {why})")
        return False

    def release(self, slots: list[str]) -> None:
        for slot in slots:
            self.keeper.remove("slots", slot)
            self.svc.store.lease_release("slots", slot, self.spec.lease_id)

    def keeper_tick(self) -> None:
        # Without the renewal thread (unit tests), renew here.
        if not self.svc.threads:
            self.keeper.tick()

    def create(self, d: alloc.Create) -> None:
        # Waiting for a machine is waiting too: keep the request's place.
        self.ensure_ticket()
        try:
            r = make_machine(self.svc, d, self.spec.owner, f"job {self.spec.id}", self.attempted)
        except Unavailable as e:
            self.failures += 1
            self.svc.say(f"job {self.spec.id}: {e}; allocating again")
            if self.failures >= 3:
                write_status(self.svc, self.spec.id, "failed", reason=f"unavailable: {e}")
                raise
            return
        except JobError as e:
            write_status(self.svc, self.spec.id, "failed", reason=str(e))
            raise
        self.no_capacity |= r.no_capacity

    def attempted(self, attempt: dict) -> None:
        self.attempts.append(attempt)
        self.queued()


@dataclass
class Made:
    ok: bool
    # Regions without Spot capacity or quota right now.
    no_capacity: set[str] = field(default_factory=set)


def make_machine(svc: Services, d: alloc.Create, owner: str, who: str, attempted=None) -> Made:
    """Creates the machine of an allocation's Create decision, trying its
    regions in order, and waits until its supervisor reports it ready.
    Every attempt is printed and passed to `attempted` ({region, outcome,
    message, at}). The record is written first, create-only, and kept only
    if it is among the class's `max` oldest (alloc.keeps_place)."""
    spec_c = svc.inv.classes[d.klass]
    instance = records.iso(svc.clock())
    rec = {"name": d.machine, "class": d.klass, "state": "creating", "created": instance,
           "heartbeat": instance, "slots": spec_c.slots, "creator": owner}
    md = {k: str(v) for k, v in rec.items() if k != "name"}
    try:
        svc.store.put("machines", d.machine, json.dumps(rec, indent=2).encode(), md, create_only=True)
    except Conflict:
        return Made(False)
    snap, _ = records.read_snapshot(svc.store, svc.inv)
    if not alloc.keeps_place(svc.inv, d.klass, snap.machines, d.machine):
        svc.store.delete("machines", d.machine)
        svc.say(f"{who}: another request took the last {d.klass} machine place; allocating again")
        return Made(False)
    cost.record(svc.store, d.machine, d.klass, d.sizes[0], "", owner, svc.clock())
    made = Made(False)
    for why in d.skipped:
        region, _, reason = why.partition(": ")
        svc.say(f"{who}: skipping {region}: {reason}")
        if attempted:
            attempted({"region": region, "outcome": "skipped", "message": reason, "at": records.iso(svc.clock())})
    try:
        for region in d.regions:
            svc.say(f"{who}: creating {d.machine} in {region} ({', '.join(d.sizes)}, Spot); "
                    "this takes a few minutes")
            r = svc.cloud.create_machine(d.klass, d.machine, d.cpu, region)
            outcome = "created" if r.ok else r.failure
            attempt = {"region": region, "outcome": outcome, "message": r.message, "at": records.iso(svc.clock())}
            if attempted:
                attempted(attempt)
            if r.ok:
                cost.update(svc.store, d.machine, records.parse_time(instance), region=region, size=r.size or d.sizes[0])
                svc.say(f"{who}: {d.machine} runs in {region} ({r.size}); waiting for its supervisor to register")
                wait_ready(svc, d.machine, instance, who)
                made.ok = True
                return made
            svc.say(f"{who}: {region}: {outcome}: {r.message}")
            if r.failure in ("capacity", "quota"):
                made.no_capacity.add(region)
                continue
            raise JobError(f"creating {d.machine} in {region}: {r.message}")
        return made
    finally:
        if not made.ok and drop_creating_record(svc, d.machine, instance):
            cost.forget(svc.store, d.machine, records.parse_time(instance))


def drop_creating_record(svc: Services, machine: str, instance: str) -> bool:
    """The record of a machine this process failed to create, if it is
    still that record and still has no VM; True when it never ran."""
    try:
        info = records.read_machine(svc.store, machine, svc.inv)
    except NotFound:
        return True
    if info.instance == instance and info.machine.state == "creating" and not info.private_ip:
        svc.store.delete("machines", machine)
        return True
    return False


def wait_ready(svc: Services, machine: str, instance: str, who: str) -> None:
    deadline = svc.clock() + READY_TIMEOUT_S
    while svc.clock() < deadline:
        try:
            info = records.read_machine(svc.store, machine)
        except NotFound:
            raise Unavailable(f"{machine} went away while starting (Spot eviction?)") from None
        md = info.metadata
        if info.instance != instance:
            raise Unavailable(f"{machine} was replaced while starting")
        if md.get("state") == "ready":
            svc.say(f"{who}: {machine} is ready")
            return
        if md.get("state") in ("evicted", "deleting"):
            raise Unavailable(f"{machine} is {md['state']} while starting")
        svc.sleep(10)
    svc.say(f"{who}: {machine} did not register in {READY_TIMEOUT_S // 60} minutes; deleting it")
    svc.cloud.delete_machine(machine)
    raise Unavailable(f"{machine} did not start in {READY_TIMEOUT_S // 60} minutes")


def submit(svc: Services, spec: JobSpec, archive: bytes | None) -> str:
    """Uploads the source archive and the spec, and returns once a machine
    has taken the job (waiting in the queue first when no slot is free)."""
    Submitter(svc, spec, archive).run()
    return spec.id


def read_log(svc: Services, job_id: str, offset: int) -> bytes:
    try:
        return svc.store.get("jobs", f"{job_id}/log", start=offset)
    except NotFound:
        return b""


def follow(svc: Services, job_id: str, out=None, poll: float = 3.0, tail: bool = True) -> dict:
    """Prints the job's log as it grows until the job ends; returns its
    final status. With tail False, prints what there is and returns."""
    out = out or sys.stdout.buffer
    offset = 0
    while True:
        st = read_status(svc, job_id)
        data = read_log(svc, job_id, offset)
        if data:
            out.write(data)
            out.flush()
            offset += len(data)
        if st.get("state") in TERMINAL or not tail:
            if st.get("state") in TERMINAL:
                rest = read_log(svc, job_id, offset)
                if rest:
                    out.write(rest)
                    out.flush()
            return st
        svc.sleep(poll)


def cancel(svc: Services, job_id: str, wait_s: float = 60) -> dict:
    st = read_status(svc, job_id)
    if st.get("state") in TERMINAL:
        return st
    svc.store.put("jobs", f"{job_id}/cancel", b"", {"at": records.iso(svc.clock())})
    if st.get("state") == "queued":
        # Its waiting CLI may be gone; nothing runs yet.
        write_status(svc, job_id, "cancelled", reason="cancelled while waiting")
        return read_status(svc, job_id)
    deadline = svc.clock() + wait_s
    while svc.clock() < deadline:
        st = read_status(svc, job_id)
        if st.get("state") in TERMINAL:
            return st
        svc.sleep(5)
    return st
