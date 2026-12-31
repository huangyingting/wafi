"""infra/machines.toml: the inventory of machine classes, checked on load.

Every error names the file, the table and the key, so a typo is fixed in
one look (docs/development/machines.md, "The inventory").
"""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field

from . import account

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
DEFAULT_PATH = os.path.join(ROOT, "infra", "machines.toml")

# Highest first: a gate run before a push, someone waiting at the terminal,
# a measurement, then batch work (fuzzing, long runs).
PRIORITIES = ("gate", "interactive", "measure", "batch")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class ClassSpec:
    name: str
    max: int
    slots: int
    # The container image the class's jobs run in: a registry reference
    # pinned by digest.
    image: str
    sizes: tuple[str, ...] = ()
    sizes_by_cpu: dict[str, str] = field(default_factory=dict)
    # The CPU family of a quiet machine when none is asked for.
    default_cpu: str | None = None
    # Another image for some CPU families (a digest-pinned reference).
    images_by_cpu: dict[str, str] = field(default_factory=dict)
    roles: dict[str, str] = field(default_factory=dict)
    max_hours: float | None = None
    # The class's one region (a quiet machine measures on one known
    # platform); None: any region of the inventory, in its order.
    region: str | None = None
    # Minutes a machine of the class stays with no job before it deletes
    # itself; None: the inventory's idle_minutes.
    idle_minutes: int | None = None
    # Its jobs take the machine down when they end (one-off work: a
    # measurement, a fuzz campaign, a rig run); machine run --no-down keeps it.
    down: bool = False
    # The Cargo profiles whose dependency bundle its jobs use by default.
    cache: tuple[str, ...] = ("release",)

    def size_choices(self, cpu: str | None) -> tuple[str, ...]:
        """The sizes to try, in order, for a machine of this class (one
        per CPU family for a quiet machine; a rig's sizes are per role)."""
        if self.sizes_by_cpu:
            if cpu:
                return (self.sizes_by_cpu[cpu],)
            return (self.sizes_by_cpu[self.default_cpu or next(iter(self.sizes_by_cpu))],)
        if self.roles:
            return ("+".join(f"{r}={s}" for r, s in self.roles.items()),)
        return self.sizes

    def cpu_of(self, size: str) -> str:
        """The CPU family of a quiet machine of this size ("" otherwise)."""
        return next((cpu for cpu, s in self.sizes_by_cpu.items() if s == size), "")


@dataclass(frozen=True)
class Prices:
    """Spot prices, US$ per hour, by size and region, and where and when
    they were read."""
    date: str = ""
    source: str = ""
    spot_usd_per_hour: dict[str, dict[str, float]] = field(default_factory=dict)

    def hourly(self, size: str, region: str) -> float | None:
        """A size's price in a region; a rig's "role=size+..." is the sum
        of its VMs. None when a price is missing."""
        total = 0.0
        for part in size.split("+"):
            p = self.spot_usd_per_hour.get(part.split("=", 1)[-1], {}).get(region)
            if p is None:
                return None
            total += p
        return total


@dataclass(frozen=True)
class Inventory:
    # Where the storage account is.
    location: str
    # Where machines may run, cheapest first: tried in this order.
    regions: tuple[str, ...]
    resource_group: str
    storage_account: str
    idle_minutes: int
    lease_seconds: int
    heartbeat_seconds: int
    stale_minutes: int
    max_jobs_per_owner: int
    poll_seconds: int
    # No new machine once the month's machine-hours pass this.
    monthly_machine_hours: int
    classes: dict[str, ClassSpec]
    prices: Prices = field(default_factory=lambda: Prices())
    path: str = DEFAULT_PATH
    # The Azure account's ids: not in the repository (account.py).
    subscription: str = ""
    tenant: str = ""

    def regions_of(self, klass: str) -> tuple[str, ...]:
        spec = self.classes[klass]
        return (spec.region,) if spec.region else self.regions


_DEFAULT_KEYS = {
    "location": str, "regions": list, "resource_group": str,
    "storage_account": str, "idle_minutes": int, "lease_seconds": int, "heartbeat_seconds": int,
    "stale_minutes": int, "max_jobs_per_owner": int, "poll_seconds": int,
    "monthly_machine_hours": int,
}
_OPTIONAL_DEFAULTS = {"max_jobs_per_owner": 2, "poll_seconds": 10, "heartbeat_seconds": 60,
                      "stale_minutes": 15, "monthly_machine_hours": 400}
_CLASS_KEYS = {
    "sizes": list, "sizes_by_cpu": dict, "default_cpu": str, "images_by_cpu": dict, "roles": dict,
    "max": int, "slots": int, "image": str, "max_hours": (int, float), "region": str, "idle_minutes": int,
    "down": bool, "cache": list,
}
_REGION = re.compile(r"^[a-z][a-z0-9]{2,40}$")
# registry/path@sha256:<digest>: a tag can move, a digest cannot.
_IMAGE = re.compile(r"^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$")
# The only registry path a job may name an image from (machine run --image).
IMAGE_PREFIX = "ghcr.io/huangyingting/"
_TRIAL_IMAGE = re.compile(r"^ghcr\.io/huangyingting/[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
                          r"(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127}|@sha256:[0-9a-f]{64})$")


def trial_image(ref: str) -> str:
    """An image a job asks for instead of its class's (machine run
    --image): any tag or digest, but only from ghcr.io/huangyingting/."""
    if not ref.startswith(IMAGE_PREFIX):
        raise ConfigError(f"--image {ref!r}: only images from {IMAGE_PREFIX} are allowed")
    if not _TRIAL_IMAGE.match(ref):
        raise ConfigError(f"--image {ref!r}: not an image reference ({IMAGE_PREFIX}<name>:<tag> or @sha256:<digest>)")
    return ref


def _image(where: str, key: str, ref) -> None:
    if not isinstance(ref, str) or not _IMAGE.match(ref):
        raise ConfigError(f"{where}: {key} must be a container image pinned by digest "
                          f"(ghcr.io/<owner>/<name>@sha256:<64 hex digits>), not {ref!r}")
_SIZE = re.compile(r"^Standard_[A-Za-z]+[0-9]+[A-Za-z_0-9-]*$")
_NAME = re.compile(r"^[a-z][a-z0-9]{0,11}$")


def _type_name(t) -> str:
    if isinstance(t, tuple):
        return " or ".join(x.__name__ for x in t)
    return {str: "a string", int: "an integer", list: "a list", dict: "a table"}.get(t, t.__name__)


def _check(where: str, table: dict, keys: dict, required: set[str]) -> None:
    for k, v in table.items():
        if k not in keys:
            raise ConfigError(f"{where}: unknown key {k!r} (known: {', '.join(sorted(keys))})")
        t = keys[k]
        # bool is an int in Python; never accept it for a number.
        if (isinstance(v, bool) and t is not bool) or not isinstance(v, t):
            raise ConfigError(f"{where}: {k} must be {_type_name(t)}, not {v!r}")
    for k in sorted(required):
        if k not in table:
            raise ConfigError(f"{where}: missing key {k!r}")


def _sizes(where: str, key: str, sizes) -> None:
    for s in sizes:
        if not isinstance(s, str) or not _SIZE.match(s):
            raise ConfigError(f"{where}: {key}: {s!r} is not a VM size (Standard_D48ds_v5, ...)")


def parse(data: dict, path: str = DEFAULT_PATH) -> Inventory:
    name = os.path.relpath(path, ROOT) if path.startswith(ROOT) else path
    for k in data:
        if k not in ("defaults", "images", "class", "prices"):
            raise ConfigError(f"{name}: unknown table [{k}] (known: [defaults], [images], [class.<name>], [prices])")
    d = data.get("defaults")
    if not isinstance(d, dict):
        raise ConfigError(f"{name}: missing table [defaults]")
    _check(f"{name} [defaults]", d, _DEFAULT_KEYS, set(_DEFAULT_KEYS) - set(_OPTIONAL_DEFAULTS))
    d = {**_OPTIONAL_DEFAULTS, **d}
    for k in ("idle_minutes", "max_jobs_per_owner", "poll_seconds", "heartbeat_seconds", "stale_minutes",
              "monthly_machine_hours"):
        if d[k] < 1:
            raise ConfigError(f"{name} [defaults]: {k} must be at least 1, not {d[k]}")
    # Azure's blob leases last 15 to 60 seconds.
    if not 15 <= d["lease_seconds"] <= 60:
        raise ConfigError(f"{name} [defaults]: lease_seconds must be 15 to 60 (an Azure blob lease), not {d['lease_seconds']}")
    regions = d["regions"]
    if not regions or not all(isinstance(r, str) and _REGION.match(r) for r in regions):
        raise ConfigError(f"{name} [defaults]: regions must list Azure region names (centralindia, ...), not {regions!r}")
    if len(set(regions)) != len(regions):
        raise ConfigError(f"{name} [defaults]: regions lists a region twice")
    d["regions"] = tuple(regions)
    images = data.get("images", {})
    if not isinstance(images, dict):
        raise ConfigError(f"{name} [images]: must be a table")
    for iname, ref in images.items():
        if not _NAME.match(iname.replace("-", "")):
            raise ConfigError(f"{name} [images]: {iname!r} is not an image name (lower-case letters, digits, -)")
        _image(f"{name} [images]", iname, ref)
    classes_in = data.get("class")
    if not isinstance(classes_in, dict) or not classes_in:
        raise ConfigError(f"{name}: no machine class ([class.<name>] tables)")
    classes: dict[str, ClassSpec] = {}
    for cname, c in classes_in.items():
        where = f"{name} [class.{cname}]"
        if not _NAME.match(cname):
            raise ConfigError(f"{where}: a class name is 1-12 lower-case letters and digits")
        if not isinstance(c, dict):
            raise ConfigError(f"{where}: must be a table")
        _check(where, c, _CLASS_KEYS, {"max", "slots", "image"})
        # A name in [images] (one line for the image bot to bump), or a
        # reference of the class's own.
        if c["image"] in images:
            c = {**c, "image": images[c["image"]]}
        elif "/" not in c["image"] and "@" not in c["image"]:
            raise ConfigError(f"{where}: image {c['image']!r} is not in [images] ({', '.join(images) or 'empty'})")
        _image(where, "image", c["image"])
        kinds = [k for k in ("sizes", "sizes_by_cpu", "roles") if k in c]
        if len(kinds) != 1:
            raise ConfigError(f"{where}: give exactly one of sizes, sizes_by_cpu or roles (found {', '.join(kinds) or 'none'})")
        kind = kinds[0]
        if not c[kind]:
            raise ConfigError(f"{where}: {kind} is empty")
        if kind == "sizes":
            _sizes(where, kind, c[kind])
            if len(set(c[kind])) != len(c[kind]):
                raise ConfigError(f"{where}: sizes lists a size twice")
        else:
            _sizes(where, kind, c[kind].values())
        if c["max"] < 1:
            raise ConfigError(f"{where}: max must be at least 1, not {c['max']}")
        if not 1 <= c["slots"] <= 16:
            raise ConfigError(f"{where}: slots must be 1 to 16, not {c['slots']}")
        if kind == "roles" and c["slots"] != 1:
            raise ConfigError(f"{where}: a rig (roles) has one slot")
        if kind == "roles" and "client" not in c["roles"]:
            raise ConfigError(f"{where}: roles needs a client (the VM that runs the job)")
        for k in ("default_cpu", "images_by_cpu"):
            if k in c and kind != "sizes_by_cpu":
                raise ConfigError(f"{where}: {k} needs sizes_by_cpu")
        if c.get("default_cpu", next(iter(c.get("sizes_by_cpu", {"": ""})))) not in c.get("sizes_by_cpu", {"": ""}):
            raise ConfigError(f"{where}: default_cpu {c['default_cpu']!r} is not in sizes_by_cpu")
        by_cpu = {}
        for cpu, image in c.get("images_by_cpu", {}).items():
            if cpu not in c["sizes_by_cpu"]:
                raise ConfigError(f"{where}: images_by_cpu: {cpu!r} is not a CPU of sizes_by_cpu")
            by_cpu[cpu] = images.get(image, image)
            _image(where, f"images_by_cpu.{cpu}", by_cpu[cpu])
        if "region" in c and not _REGION.match(c["region"]):
            raise ConfigError(f"{where}: region {c['region']!r} is not an Azure region name")
        if not all(isinstance(p, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", p) for p in c.get("cache", [])):
            raise ConfigError(f"{where}: cache must list Cargo profile names, not {c['cache']!r}")
        if "idle_minutes" in c and not 1 <= c["idle_minutes"] <= 24 * 60:
            raise ConfigError(f"{where}: idle_minutes must be 1 to 1440, not {c['idle_minutes']}")
        mh = c.get("max_hours")
        if mh is not None and mh <= 0:
            raise ConfigError(f"{where}: max_hours must be positive, not {mh}")
        classes[cname] = ClassSpec(
            name=cname, max=c["max"], slots=c["slots"], image=c["image"],
            sizes=tuple(c.get("sizes", ())), sizes_by_cpu=dict(c.get("sizes_by_cpu", {})),
            default_cpu=c.get("default_cpu") or (next(iter(c["sizes_by_cpu"])) if kind == "sizes_by_cpu" else None),
            images_by_cpu=by_cpu, roles=dict(c.get("roles", {})),
            max_hours=float(mh) if mh is not None else None, region=c.get("region"),
            idle_minutes=c.get("idle_minutes"), down=c.get("down", False),
            cache=tuple(c.get("cache", ("release",))))
    acct = account.load()
    return Inventory(classes=classes, prices=_prices(name, data.get("prices", {})), path=path,
                     subscription=acct["subscription"], tenant=acct["tenant"], **d)


def _prices(name: str, p) -> Prices:
    where = f"{name} [prices]"
    if not isinstance(p, dict):
        raise ConfigError(f"{where}: must be a table")
    _check(where, p, {"date": str, "source": str, "spot_usd_per_hour": dict}, set())
    if p.get("date") and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", p["date"]):
        raise ConfigError(f"{where}: date must be YYYY-MM-DD, not {p['date']!r}")
    table = {}
    for size, by_region in p.get("spot_usd_per_hour", {}).items():
        _sizes(where, "spot_usd_per_hour", [size])
        if not isinstance(by_region, dict) or not all(
                isinstance(r, str) and _REGION.match(r) and isinstance(v, (int, float)) and not isinstance(v, bool)
                and v >= 0 for r, v in by_region.items()):
            raise ConfigError(f"{where}: spot_usd_per_hour.{size} must map regions to prices, not {by_region!r}")
        table[size] = {r: float(v) for r, v in by_region.items()}
    return Prices(p.get("date", ""), p.get("source", ""), table)


FETCH_SH = os.path.join(ROOT, "scripts", "test", "testdata", "fetch.sh")


def testdata_suites(path: str = FETCH_SH) -> tuple[str, ...]:
    """The test data suites scripts/test/testdata/fetch.sh knows: one
    suite_<name>() function each, so a suite added there can be named by a
    job at once."""
    with open(path) as f:
        return tuple(re.findall(r"^suite_([a-z0-9_]+)\(\)", f.read(), re.M))


def load(path: str | None = None) -> Inventory:
    path = path or os.environ.get("WAFI_MACHINES_TOML") or DEFAULT_PATH
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except FileNotFoundError:
        raise ConfigError(f"{path}: not found") from None
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: {e}") from None
    return parse(data, path)


def vcpus(size: str) -> int:
    """The vCPUs of a VM size from its name (Standard_D48ds_v5: 48); a rig's
    "role=size+..." string sums its VMs."""
    if "+" in size or "=" in size:
        return sum(vcpus(part.split("=", 1)[-1]) for part in size.split("+"))
    m = re.match(r"^Standard_[A-Za-z]+?(\d+)", size)
    if not m:
        raise ValueError(f"no vCPU count in {size!r}")
    return int(m.group(1))
