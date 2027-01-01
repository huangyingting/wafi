"""Allocation: which slot a request gets, whether to create a machine, or
whether to wait. A pure function of the inventory, the machine records,
the slot leases, the tickets and the quota, so every rule is unit-tested
without Azure (docs/development/machines.md, "Leases, tickets and
allocation").

The decision is advice: two requests that see the same free slot both get
it, and the slot's lease decides which one runs (the loser allocates
again).
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field

from .config import PRIORITIES, Inventory, vcpus

# Machine states that hold (or will hold) slots of the class.
ACTIVE_STATES = ("creating", "ready", "draining")


@dataclass(frozen=True)
class Request:
    klass: str
    owner: str
    label: str
    priority: str = "interactive"
    cpu: str | None = None
    # The request's ticket, once it waits: its own entry in the queue.
    ticket: str | None = None
    created: float = float("inf")
    # Needs a whole machine (a privileged or end-to-end job): every slot.
    exclusive: bool = False
    # The oldest supervisor that can run it (needed_supervisor).
    min_supervisor: int = 0


@dataclass(frozen=True)
class Machine:
    name: str
    klass: str
    state: str
    slots: int
    cpu: str = ""
    size: str = ""
    # Worktree labels whose build output the machine holds, newest first.
    labels: tuple[str, ...] = ()
    created: float = 0.0
    heartbeat: float = 0.0
    region: str = ""
    # The machine's supervisor version (0: unknown, before versions).
    supervisor: int = 0


@dataclass(frozen=True)
class Slot:
    machine: str
    index: int
    leased: bool
    job: str = ""
    owner: str = ""
    label: str = ""
    since: float = 0.0


@dataclass(frozen=True)
class Ticket:
    name: str
    klass: str
    priority: str
    created: float
    owner: str
    cpu: str = ""
    # Its waiter still renews the ticket's lease.
    live: bool = True
    exclusive: bool = False


@dataclass(frozen=True)
class Use:
    machine: str
    slot: int
    warm: bool
    # Every slot the job takes: (slot,), or all of the machine's.
    slots: tuple[int, ...] = ()

    def all_slots(self) -> tuple[int, ...]:
        return self.slots or (self.slot,)


@dataclass(frozen=True)
class Create:
    klass: str
    machine: str
    # Where to try, in order (the inventory's price order, without the
    # regions that lack quota or just had no capacity).
    regions: tuple[str, ...]
    sizes: tuple[str, ...]
    cpu: str | None = None
    # The regions left out, with why: ("centralindia: 4 Spot vCPUs of quota free, 32 needed", ...).
    skipped: tuple[str, ...] = ()


@dataclass(frozen=True)
class Wait:
    reason: str


@dataclass(frozen=True)
class Unavailable:
    """Waiting cannot help: no machine of the class exists or will, and none
    can be created (no quota, no Spot capacity for any size)."""
    reason: str


@dataclass(frozen=True)
class Snapshot:
    machines: tuple[Machine, ...] = ()
    slots: tuple[Slot, ...] = ()
    tickets: tuple[Ticket, ...] = ()
    # Free Spot vCPUs per region; a region not in it is unknown.
    quota: dict[str, int] = field(default_factory=dict)
    # Regions where this request just found no Spot capacity or quota.
    no_capacity: frozenset[str] = field(default_factory=frozenset)
    # Machine-hours of the month so far (cost guard), None when unknown.
    month_hours: float | None = None


def rank(priority: str) -> int:
    return PRIORITIES.index(priority)


def _queue_key(priority: str, created: float, name: str) -> tuple:
    return (rank(priority), created, name)


def owner_jobs(snap: Snapshot, owner: str) -> int:
    """The owner's running jobs (a whole-machine job holds several slots)."""
    return len({s.job or f"{s.machine}/{s.index}" for s in snap.slots if s.leased and s.owner == owner})


# Spec fields a supervisor of at least this version understands: a machine
# made by an older tree would ignore them, so such a job goes elsewhere.
# The oldest supervisor any job may run on: before 4, a job's apt-get on
# the host could make Ubuntu's needrestart restart Docker and the supervisor
# under running jobs (a rig job hung that way), so such machines get no work
# and delete themselves when idle.
MIN_SUPERVISOR = 4
# Spec fields that need a newer supervisor than the minimum.
FEATURES = {"persist": 3}


def needed_supervisor(spec_fields: dict) -> int:
    return max([MIN_SUPERVISOR] + [v for k, v in FEATURES.items() if spec_fields.get(k)])


def machine_name(klass: str, token: str | None = None) -> str:
    """<class>-<6 hex digits>: a new name each time, so a machine never
    reuses the name of one Azure is still deleting."""
    return f"{klass}-{token or secrets.token_hex(3)}"


def keeps_place(inv: Inventory, klass: str, machines, name: str) -> bool:
    """After writing its record, a creator checks that its machine is
    among the class's `max` oldest active records: two allocators that
    both saw room for one more machine settle it here, the later one
    deleting its record."""
    active = sorted((m for m in machines if m.klass == klass and m.state in ACTIVE_STATES),
                    key=lambda m: (m.created, m.name))
    return name in [m.name for m in active[:inv.classes[klass].max]]


def _cpu_ok(m_cpu: str, want: str | None) -> bool:
    return not want or m_cpu == want


def allocate(inv: Inventory, req: Request, snap: Snapshot,
             token: str | None = None) -> Use | Create | Wait | Unavailable:
    spec = inv.classes[req.klass]
    running = owner_jobs(snap, req.owner)
    if running >= inv.max_jobs_per_owner:
        return Wait(f"{req.owner} already runs {running} jobs (at most {inv.max_jobs_per_owner} at once)")

    machines = [m for m in snap.machines if m.klass == req.klass]
    active = [m for m in machines if m.state in ACTIVE_STATES]
    by_name = {m.name: m for m in machines}
    slots_of: dict[str, list[Slot]] = {}
    for s in snap.slots:
        slots_of.setdefault(s.machine, []).append(s)

    ready = [m for m in active if m.state == "ready" and _cpu_ok(m.cpu, req.cpu)
             and m.supervisor >= req.min_supervisor]
    # Machines with every slot free (and registered), as a whole-machine
    # job needs them.
    whole = [m for m in ready
             if len([s for s in slots_of.get(m.name, []) if s.index < m.slots]) == m.slots
             and not any(s.leased for s in slots_of.get(m.name, []))]

    # Tickets ahead of this request: live, same class and CPU, earlier in
    # (priority, arrival), and of an owner who may run another job (a
    # waiter at its cap cannot use a slot, so it holds nobody back).
    mine = _queue_key(req.priority, req.created, req.ticket or "~")
    ahead = [t for t in snap.tickets
             if t.live and t.klass == req.klass and t.name != req.ticket
             and (not req.cpu or not t.cpu or t.cpu == req.cpu)
             and _queue_key(t.priority, t.created, t.name) < mine
             and owner_jobs(snap, t.owner) < inv.max_jobs_per_owner]
    ahead_whole = sum(1 for t in ahead if t.exclusive)

    def preference(m: Machine, index: int = 0):
        warm = req.label in m.labels
        busy = sum(1 for x in slots_of.get(m.name, []) if x.leased)
        # Warm first (its build output is there), then the busiest machine
        # (so an idle one can delete itself), then by name.
        return (not warm, m.labels.index(req.label) if warm else 0, -busy, m.name, index)

    if req.exclusive:
        # Whole machines; only whole-machine requests ahead compete for them.
        if ahead_whole < len(whole):
            best = min(whole, key=preference)
            return Use(best.name, 0, req.label in best.labels, tuple(range(best.slots)))
        free_units, k = len(whole), ahead_whole
    else:
        # Free slots; the whole machines that whole-machine requests ahead
        # wait for are kept for them. A label runs one job at a time on a
        # machine: its source and target directories are shared.
        kept = {m.name for m in sorted(whole, key=preference)[:ahead_whole]}
        free: list[Slot] = []
        for m in ready:
            ss = slots_of.get(m.name, [])
            if m.name in kept or any(s.leased and s.label == req.label for s in ss):
                continue
            free.extend(s for s in ss if not s.leased and s.index < m.slots)
        k = len(ahead) - ahead_whole
        if k < len(free):
            best = min(free, key=lambda s: preference(by_name[s.machine], s.index))
            return Use(best.machine, best.index, req.label in by_name[best.machine].labels)
        free_units = len(free)

    creating = [m for m in active if m.state == "creating" and _cpu_ok(m.cpu, req.cpu)]
    pending = len(creating) if req.exclusive else sum(m.slots for m in creating)
    if k < free_units + pending:
        return Wait(f"waiting for {', '.join(m.name for m in creating)} to start")

    if len(active) >= spec.max:
        why = f"all {spec.max} {req.klass} machines are busy"
        if k:
            why += f"; {k} request(s) ahead"
        return Wait(why)

    d = creation(inv, req.klass, req.cpu, snap, token)
    if isinstance(d, Unavailable) and active:
        return Wait(d.reason)
    return d


def creation(inv: Inventory, klass: str, cpu: str | None, snap: Snapshot,
             token: str | None = None) -> Create | Unavailable:
    """A new machine of the class, unless the month's machine-hours reached
    the cap: the regions to try, in the inventory's order (a quiet class
    has one), without those whose free Spot quota is below the smallest
    size and those that just had no capacity."""
    spec = inv.classes[klass]
    if snap.month_hours is not None and snap.month_hours >= inv.monthly_machine_hours:
        return Unavailable(f"this month's machine-hours ({snap.month_hours:.0f}) reached the cap of "
                           f"{inv.monthly_machine_hours} (monthly_machine_hours in infra/machines.toml); "
                           "machines that exist still take jobs")
    cpu = cpu or spec.default_cpu
    sizes = spec.size_choices(cpu)
    smallest = min(vcpus(x) for x in sizes)
    regions, skipped = [], []
    for r in inv.regions_of(klass):
        free_q = snap.quota.get(r)
        if r in snap.no_capacity:
            skipped.append(f"{r}: no Spot capacity or quota")
        elif free_q is not None and free_q < smallest:
            skipped.append(f"{r}: {free_q} Spot vCPUs of quota free, {smallest} needed")
        else:
            regions.append(r)
    if not regions:
        return Unavailable(f"no region can take a {klass} machine ({'; '.join(skipped)})")
    return Create(klass, machine_name(klass, token), tuple(regions), sizes, cpu if spec.sizes_by_cpu else None,
                  tuple(skipped))


def stale_tickets(tickets, now: float, lease_seconds: int) -> list[Ticket]:
    """Tickets whose waiter stopped renewing them (and that are older than
    a lease, so a ticket between its upload and its lease is kept)."""
    return [t for t in tickets if not t.live and now - t.created > 2 * lease_seconds]
