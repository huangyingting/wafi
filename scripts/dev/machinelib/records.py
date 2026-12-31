"""The records in storage, read into allocation's types and written back.

| Blob | Record |
| --- | --- |
| machines/<machine> | JSON (the supervisor's full record) and the same in metadata: class, state, slots, size, labels, private_ip, created, heartbeat |
| slots/<machine>/<n> | lease (the slot's lock); metadata: job, owner, label, since |
| tickets/<class>/<rank>-<time>-<job> | lease (held by the waiting CLI); metadata: owner, label, priority, cpu, created |
| jobs/<id>/spec.json, status.json | JSON; metadata on both (owner, label, class, state) for listings |
"""
from __future__ import annotations

import calendar
import json
import secrets
import time
from dataclasses import dataclass

from . import alloc
from .config import PRIORITIES


def iso(t: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if t is None else t))


def parse_time(s: str) -> float:
    if not s:
        return 0.0
    s = s.replace("+00:00", "Z")
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y%m%dT%H%M%SZ"):
        try:
            return float(calendar.timegm(time.strptime(s, fmt)))
        except ValueError:
            pass
    return 0.0


def new_job_id(now: float | None = None) -> str:
    """Sortable by time: 20261231-101500-3f9a."""
    return time.strftime("%Y%m%d-%H%M%S", time.gmtime(time.time() if now is None else now)) + "-" + secrets.token_hex(2)


@dataclass
class MachineInfo:
    machine: alloc.Machine
    private_ip: str
    # The record's creation time: tells one incarnation of a machine name
    # from the next.
    instance: str
    etag: str
    metadata: dict


def record_fields(md: dict, content: bytes = b"") -> dict:
    """The record's fields from its metadata, or from its JSON when the
    metadata lacks them (a record written before metadata was mirrored)."""
    if md.get("state") or not content:
        return dict(md)
    try:
        rec = json.loads(content)
    except ValueError:
        return dict(md)
    vms = rec.get("vms") or []
    main = next((v for v in vms if v.get("role") in ("main", "client")), vms[0] if vms else {})
    labels = rec.get("labels") or []
    return {"class": rec.get("class", ""), "state": rec.get("state", ""), "slots": str(rec.get("slots", 1)),
            "size": rec.get("size", ""), "labels": ",".join(labels) if isinstance(labels, list) else str(labels),
            "private_ip": main.get("ip", ""), "created": rec.get("created", ""), "heartbeat": rec.get("heartbeat", "")}


def machine_from_fields(name: str, md: dict, etag: str = "", inv=None) -> MachineInfo:
    labels = tuple(x for x in md.get("labels", "").split(",") if x)
    try:
        slots = int(md.get("slots", "1"))
    except ValueError:
        slots = 1
    cpu = md.get("cpu", "")
    spec = inv.classes.get(md.get("class", "")) if inv else None
    if not cpu and spec:
        cpu = spec.cpu_of(md.get("size", ""))
    m = alloc.Machine(name=name, klass=md.get("class", ""), state=md.get("state", "creating"),
                      slots=slots, cpu=cpu, size=md.get("size", ""), labels=labels,
                      created=parse_time(md.get("created", "")), heartbeat=parse_time(md.get("heartbeat", "")),
                      region=md.get("region", ""),
                      supervisor=int(md["supervisor"]) if md.get("supervisor", "").isdigit() else 0)
    return MachineInfo(m, md.get("private_ip", ""), md.get("created", ""), etag, md)


def read_machine(store, name: str, inv=None) -> MachineInfo:
    b = store.show("machines", name)
    md = b.metadata
    if not md.get("state"):
        md = record_fields(md, store.get("machines", name))
    return machine_from_fields(name, md, b.etag, inv)


def slot_from_blob(b) -> alloc.Slot | None:
    machine, _, n = b.name.rpartition("/")
    if not machine or not n.isdigit():
        return None
    md = b.metadata
    return alloc.Slot(machine=machine, index=int(n), leased=b.leased, job=md.get("job", ""),
                      owner=md.get("owner", ""), label=md.get("label", ""),
                      since=parse_time(md.get("since", "")))


def ticket_name(klass: str, priority: str, created: float, job_id: str) -> str:
    return f"{klass}/{PRIORITIES.index(priority)}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(created))}-{job_id}"


def ticket_from_blob(b) -> alloc.Ticket | None:
    klass, _, rest = b.name.partition("/")
    md = b.metadata
    prio = md.get("priority", "")
    if not klass or prio not in PRIORITIES:
        return None
    return alloc.Ticket(name=b.name, klass=klass, priority=prio, created=parse_time(md.get("created", "")),
                        owner=md.get("owner", ""), cpu=md.get("cpu", ""), live=b.leased,
                        exclusive=md.get("exclusive") == "1")


def read_snapshot(store, inv=None) -> tuple[alloc.Snapshot, dict[str, MachineInfo]]:
    infos = {}
    for b in store.list("machines"):
        md = b.metadata
        if not md.get("state"):
            md = record_fields(md, store.get("machines", b.name))
        mi = machine_from_fields(b.name, md, b.etag, inv)
        infos[mi.machine.name] = mi
    slots = tuple(s for s in (slot_from_blob(b) for b in store.list("slots")) if s)
    tickets = tuple(t for t in (ticket_from_blob(b) for b in store.list("tickets")) if t)
    snap = alloc.Snapshot(machines=tuple(mi.machine for mi in infos.values()), slots=slots, tickets=tickets)
    return snap, infos
