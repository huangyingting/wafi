"""Machine-hours and what they cost: the usage ledger in storage, the
monthly cap that stops new machines, and `machine cost`.

| Blob | What |
| --- | --- |
| `usage/<YYYY-MM>/<machine>` | one per machine, under the month it was created; metadata: class, size, region, owner, created, last_seen |

The CLI writes an entry when it creates a machine; the machine's
supervisor moves `last_seen` on while it runs; the CLI also moves it to
the machine record's heartbeat when it sees a live record. A machine's
hours are last_seen - created, split over the months they fall in.
"""
from __future__ import annotations

import calendar
import json
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass

from . import records
from .config import Inventory
from .storage import Conflict

CONTAINER = "usage"
# A live machine's last_seen is moved on when it is older than this.
REFRESH_S = 10 * 60


@dataclass(frozen=True)
class Entry:
    machine: str
    klass: str
    size: str
    region: str
    owner: str
    created: float
    last_seen: float
    name: str = ""


def month_of(t: float) -> str:
    return time.strftime("%Y-%m", time.gmtime(t))


def month_bounds(month: str) -> tuple[float, float]:
    y, m = map(int, month.split("-"))
    start = calendar.timegm((y, m, 1, 0, 0, 0))
    end = calendar.timegm((y + (m == 12), m % 12 + 1, 1, 0, 0, 0))
    return float(start), float(end)


def previous_month(month: str) -> str:
    y, m = map(int, month.split("-"))
    return f"{y - (m == 1):04d}-{(m - 2) % 12 + 1:02d}"


def hours_in(e: Entry, month: str) -> float:
    start, end = month_bounds(month)
    lo, hi = max(e.created, start), min(max(e.last_seen, e.created), end)
    return max(0.0, hi - lo) / 3600


def month_hours(entries, month: str) -> float:
    return sum(hours_in(e, month) for e in entries)


def entry_from_blob(b) -> Entry | None:
    month, _, machine = b.name.partition("/")
    md = b.metadata
    if not machine or not md.get("created"):
        return None
    created = records.parse_time(md["created"])
    return Entry(machine=machine, klass=md.get("class", ""), size=md.get("size", ""), region=md.get("region", ""),
                 owner=md.get("owner", ""), created=created,
                 last_seen=records.parse_time(md.get("last_seen", "")) or created, name=b.name)


def read(store, month: str) -> list[Entry]:
    """Entries that can have hours in the month: created in it or in the
    month before (a machine lives hours, at most a class's max_hours)."""
    out = []
    for m in (previous_month(month), month):
        for b in store.list(CONTAINER, prefix=f"{m}/"):
            e = entry_from_blob(b)
            if e:
                out.append(e)
    return out


def record(store, machine: str, klass: str, size: str, region: str, owner: str, created: float) -> None:
    """The ledger entry of a machine this CLI creates (create-only)."""
    md = {"class": klass, "size": size, "region": region, "owner": owner, "created": records.iso(created),
          "last_seen": records.iso(created)}
    try:
        store.put(CONTAINER, f"{month_of(created)}/{machine}", b"", md, create_only=True)
    except Conflict:
        pass


def update(store, machine: str, created: float, **fields) -> None:
    name = f"{month_of(created)}/{machine}"
    b = store.show(CONTAINER, name)
    store.set_metadata(CONTAINER, name, {**b.metadata, **fields})


def forget(store, machine: str, created: float) -> None:
    """A machine that was never created costs nothing."""
    store.delete(CONTAINER, f"{month_of(created)}/{machine}")


def refresh(store, entries: list[Entry], infos: dict) -> list[Entry]:
    """Moves last_seen on to the heartbeat of machines whose record is
    alive (the supervisor does too); returns the entries as updated."""
    out = []
    for e in entries:
        info = infos.get(e.machine)
        beat = info.machine.heartbeat if info and info.instance == records.iso(e.created) else 0.0
        if beat > e.last_seen + REFRESH_S:
            try:
                update(store, e.machine, e.created, last_seen=records.iso(beat))
                e = Entry(**{**e.__dict__, "last_seen": beat})
            except Exception:
                pass  # the cap errs on the low side for a moment; the next read retries
        out.append(e)
    return out


def report(inv: Inventory, entries, month: str) -> dict:
    """Machine-hours and US$ per class and owner, with the prices used."""
    rows: dict[tuple[str, str], dict] = {}
    missing = set()
    for e in entries:
        h = hours_in(e, month)
        if h <= 0:
            continue
        row = rows.setdefault((e.klass, e.owner), {"class": e.klass, "owner": e.owner, "machines": 0,
                                                   "hours": 0.0, "usd": 0.0})
        row["machines"] += 1
        row["hours"] += h
        price = inv.prices.hourly(e.size, e.region)
        if price is None:
            missing.add(f"{e.size} in {e.region or '?'}")
        else:
            row["usd"] += h * price
    out = sorted(rows.values(), key=lambda r: (-r["hours"], r["class"], r["owner"]))
    for r in out:
        r["hours"] = round(r["hours"], 2)
        r["usd"] = round(r["usd"], 2)
    total = month_hours(entries, month)
    return {"month": month, "rows": out, "hours": round(total, 2),
            "usd": round(sum(r["usd"] for r in out), 2), "cap_hours": inv.monthly_machine_hours,
            "prices": {"date": inv.prices.date, "source": inv.prices.source},
            "missing_prices": sorted(missing)}


PRICES_API = "https://prices.azure.com/api/retail/prices"


def fetch_prices(inv: Inventory) -> dict[str, dict[str, float]]:
    """Spot Linux prices of the inventory's sizes in its regions, from the
    Azure Retail Prices API (public, no login)."""
    sizes = set()
    for spec in inv.classes.values():
        sizes |= set(spec.sizes) | set(spec.sizes_by_cpu.values()) | set(spec.roles.values())
    regions = set(inv.regions) | {s.region for s in inv.classes.values() if s.region}
    out: dict[str, dict[str, float]] = {}
    for size in sorted(sizes):
        flt = f"serviceName eq 'Virtual Machines' and armSkuName eq '{size}' and priceType eq 'Consumption'"
        url = f"{PRICES_API}?{urllib.parse.urlencode({'$filter': flt})}"
        while url:
            with urllib.request.urlopen(url, timeout=60) as r:
                page = json.load(r)
            for it in page.get("Items", []):
                if (it.get("armRegionName") in regions and "Spot" in it.get("skuName", "")
                        and "Windows" not in it.get("productName", "")):
                    out.setdefault(size, {})[it["armRegionName"]] = it["retailPrice"]
            url = page.get("NextPageLink")
    return out


def prices_toml(prices: dict[str, dict[str, float]], date: str) -> str:
    lines = ["[prices]", f'date = "{date}"',
             'source = "https://prices.azure.com/api/retail/prices (Spot, Linux, Consumption)"', "",
             "[prices.spot_usd_per_hour]"]
    for size, by_region in prices.items():
        cells = ", ".join(f"{r} = {p:g}" for r, p in by_region.items())
        lines.append(f"{size} = {{ {cells} }}")
    return "\n".join(lines)
