#!/usr/bin/env python3
"""The WaFi machine supervisor (docs/development/machines.md, "The supervisor").

A systemd service on every machine (wafi-machine-supervisor.service,
installed by cloud-init when infra/machines/vms.py creates the machine).
Machines pull their work: nothing connects to a machine. The supervisor

- registers the machine in storage (its record and one blob per slot) and
  rewrites the record every minute (the heartbeat);
- polls its slots: a slot leased with metadata naming a queued job is an
  assignment (scripts/dev/machine leased it with the job's lease id); it
  takes the lease(s) over with the same id, or declines the job;
- checks the job's spec (the image allow-list included), fetches the base
  commit from GitHub and applies the job's source archive, fetches the test
  data suites the job names, restores the dependency bundle;
- runs the job as a container of the job's image, in the slot's CPUs and
  memory (a privileged job: the whole machine, host network, Docker), and
  appends its log to storage as it grows;
- uploads the results, writes the final status, saves the dependency
  bundle, releases the slots;
- follows its containers again after a restart, watches for Spot eviction,
  moves the usage ledger's last_seen on, and deletes its own VM after the
  class's idle time.

The machine's settings come from its tags (vms.py writes them):
wafi-machine, wafi-class, wafi-role, wafi-slots, wafi-idle-minutes,
wafi-max-hours, wafi-storage, wafi-lease-seconds, wafi-stale-minutes,
wafi-instance. Storage and Azure are reached with the VM's managed
identity; there are no keys.
"""

import datetime
import hashlib
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blob  # noqa: E402

# The supervisor's version, in the machine record: scripts/dev/machine
# sends a job that needs a newer one (alloc.FEATURES) only to machines that
# have it (a machine runs the supervisor of the tree that created it).
VERSION = "4"
STATE_DIR = os.environ.get("WAFI_MACHINE_STATE", "/var/lib/wafi-machine")
LOG_DIR = "/var/log/wafi-jobs"
SRC, TARGET, CACHE = "/mnt/src", "/mnt/target", "/mnt/cache"
TESTDATA, CARGO_HOME = "/mnt/testdata", "/mnt/cargo-home"
# A rig's own SSH key (vms.py writes it on the rig's three VMs) and the
# hosts' user it signs in as (the VMs' admin, with passwordless sudo).
RIG_KEY, RIG_USER = "/opt/wafi-machine/rig/id_ed25519", "wafiadmin"
# What a job sees (bind mounts into its container).
WORK_SRC, WORK_TARGET, WORK_TESTDATA, WORK_LOG = "/work/src", "/work/target", "/work/testdata", "/work/.log"
JOB_HOME = "/home/wafi"
# The job image's user (ghcr.io/huangyingting/wafi-build: wafi, uid 1500).
JOB_UID = 1500
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
SUITE_RE = re.compile(r"^[a-z0-9_]{1,40}$")
PERSIST_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# The images a job may run in: scripts/dev/machinelib/config.trial_image's rule.
IMAGE_RE = re.compile(r"^ghcr\.io/huangyingting/[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
                      r"(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127}|@sha256:[0-9a-f]{64})$")
REPO_URL = "https://github.com/huangyingting/wafi.git"
LOG_CAP = 4 << 30
TERMINAL = ("succeeded", "failed", "cancelled", "evicted")


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()


def say(msg):
    print(msg, flush=True)


class Refused(Exception):
    """A job the supervisor does not run: its spec is wrong."""


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout


def relative(path, what):
    """A path inside the tree: relative, normalised, not leaving it."""
    if not isinstance(path, str) or not path or path.startswith("/") or "\0" in path:
        raise Refused(f"{what}: not a relative path: {path!r}")
    norm = os.path.normpath(path)
    if norm == ".." or norm.startswith("../"):
        raise Refused(f"{what}: leaves the tree: {path!r}")
    return norm


def validate(spec, job_id, machine):
    """Checks a job spec (jobs/ID/spec.json, written by scripts/dev/machine).
    Anyone who may write to storage can write one, so nothing in it is
    trusted: the image must come from ghcr.io/huangyingting/."""
    if not isinstance(spec, dict) or spec.get("id") != job_id:
        raise Refused("spec.json: id does not match the job")
    if spec.get("class") not in (None, machine.cls):
        raise Refused(f"spec.json: class {spec.get('class')!r}, this machine is {machine.cls}")
    label = spec.get("label")
    if not isinstance(label, str) or not LABEL_RE.match(label) or label in (".", ".."):
        raise Refused(f"spec.json: bad label {label!r}")
    cmd = spec.get("command")
    if not isinstance(cmd, list) or not cmd or not all(isinstance(a, str) and "\0" not in a for a in cmd):
        raise Refused("spec.json: command must be a non-empty list of strings")
    env = spec.get("env") or {}
    if not isinstance(env, dict) or not all(
            isinstance(k, str) and ENV_RE.match(k) and isinstance(v, str) and "\0" not in v for k, v in env.items()):
        raise Refused("spec.json: env must map names to strings")
    workdir = relative(spec.get("workdir") or ".", "workdir")
    results = [relative(p, "results") for p in spec.get("results") or []]
    cache = spec.get("cache") or []
    if not isinstance(cache, list) or not all(isinstance(p, str) and PROFILE_RE.match(p) for p in cache):
        raise Refused("spec.json: cache must list profile names")
    persist = spec.get("persist") or []
    if not isinstance(persist, list) or not all(
            isinstance(p, dict) and isinstance(p.get("name"), str) and PERSIST_RE.match(p["name"]) for p in persist):
        raise Refused("spec.json: persist must list {name, path}")
    persist = [{"name": p["name"], "path": relative(p.get("path"), f"persist {p['name']}")} for p in persist]
    testdata = spec.get("testdata") or []
    if not isinstance(testdata, list) or not all(isinstance(p, str) and SUITE_RE.match(p) for p in testdata):
        raise Refused("spec.json: testdata must list suite names")
    image = spec.get("image")
    if not isinstance(image, str) or not IMAGE_RE.match(image):
        raise Refused(f"spec.json: image {image!r} is not allowed (ghcr.io/huangyingting/ only)")
    limit = int((machine.max_hours or 24) * 3600)
    timeout = spec.get("timeout_seconds") or limit
    if not isinstance(timeout, int) or timeout <= 0:
        raise Refused("spec.json: timeout_seconds must be a positive integer")
    lease = spec.get("lease_id")
    if not (isinstance(lease, str) and UUID_RE.match(lease)):
        raise Refused("spec.json: lease_id must be a UUID")
    slots = spec.get("slots") or [spec.get("slot")]
    if not all(isinstance(n, int) and 0 <= n < machine.slots for n in slots) or len(set(slots)) != len(slots):
        raise Refused(f"spec.json: slots {slots!r} (this machine has 0..{machine.slots - 1})")
    src = spec.get("source") or {}
    base, archive = src.get("base"), src.get("archive")
    if not (isinstance(base, str) and SHA_RE.match(base)):
        raise Refused(f"spec.json: source.base {base!r} is not a commit id")
    # The job's own archive, or an earlier job's (a resubmission).
    if not (isinstance(archive, str) and re.fullmatch(r"jobs/[A-Za-z0-9][A-Za-z0-9._-]{0,79}/source\.tar\.gz",
                                                       archive)):
        raise Refused(f"spec.json: source.archive {archive!r}")
    return {"label": label, "command": cmd, "env": env, "workdir": workdir, "results": results, "cache": cache,
            "testdata": testdata, "image": image, "privileged": spec.get("privileged") is True,
            "down": spec.get("down") is True, "persist": persist,
            "timeout": min(timeout, limit), "owner": str(spec.get("owner", "")),
            "priority": str(spec.get("priority", "")), "class": machine.cls, "lease_id": lease,
            "slots": sorted(slots), "base": base, "archive": archive, "sha256": str(src.get("sha256") or "")}


def ascii_meta(meta):
    """Blob metadata values are ASCII strings."""
    return {k: ("" if v is None else str(v)).encode("ascii", "replace").decode() for k, v in meta.items()}


def record_metadata(rec):
    """The machine record's fields allocation reads, mirrored in the blob's
    metadata so that one listing of machines/ reads every machine."""
    vms = rec.get("vms") or []
    main = next((v for v in vms if v.get("role") in ("main", "client")), vms[0] if vms else {})
    size = rec.get("size")
    if isinstance(size, dict):
        size = "+".join(f"{k}={v}" for k, v in size.items())
    return ascii_meta({"class": rec.get("class"), "state": rec.get("state"), "slots": rec.get("slots", 1),
                       "size": size, "region": rec.get("region"), "labels": ",".join(rec.get("labels") or []),
                       "private_ip": main.get("ip"), "created": rec.get("created"),
                       "heartbeat": rec.get("heartbeat"), "supervisor": rec.get("supervisor")})


def workspace_entry(entry, workspace):
    """Whether an entry of target/<profile>/{deps,build,.fingerprint} is the
    workspace's own: Cargo's layout before 1.101 names entries
    lib<name>-<hash>.rlib, <name>-<hash>.d, <name>-<hash>/; from 1.101 on,
    build/ holds one directory per package, build/<name>/<hash>/."""
    return crate_of(entry) in workspace or entry.replace("-", "_") in workspace


def crate_of(entry):
    """The crate (normalised) an entry of the pre-1.101 layout belongs to."""
    base, ext = os.path.splitext(entry)
    if ext in (".rlib", ".rmeta", ".so", ".a", ".d", ".dylib", ".dll", ".o"):
        if ext != ".d" and base.startswith("lib"):
            base = base[3:]
    else:
        base = entry
    return base.rsplit("-", 1)[0].replace("-", "_")


class Machine:
    """This VM's settings, from the instance metadata service."""

    def __init__(self, meta):
        compute = meta["compute"]
        tags = {t["name"]: t["value"] for t in compute.get("tagsList", [])}
        self.vm = compute["name"]
        self.vm_id = compute["resourceId"]
        self.size = compute["vmSize"]
        self.region = compute.get("location", "").lower()
        self.ip = meta["network"]["interface"][0]["ipv4"]["ipAddress"][0]["privateIpAddress"]
        self.name = tags.get("wafi-machine", self.vm)
        self.cls = tags.get("wafi-class", "build")
        self.role = tags.get("wafi-role", "main")
        self.slots = int(tags.get("wafi-slots", "1"))
        self.idle_minutes = float(tags.get("wafi-idle-minutes", "20"))
        self.max_hours = float(tags["wafi-max-hours"]) if tags.get("wafi-max-hours") else None
        self.storage = tags.get("wafi-storage", "wafimachines")
        self.lease_seconds = int(tags.get("wafi-lease-seconds", "60"))
        self.stale_minutes = float(tags.get("wafi-stale-minutes", "15"))
        self.instance = tags.get("wafi-instance", "")
        # A rig's job runs on its client; the proxy and backend only follow.
        self.member = self.role in ("proxy", "backend")


def slot_resources(slots, cpus=None, mem_kib=None):
    """Each slot's CPU list and memory: the cores split evenly, in
    contiguous ranges (an SMT pair stays together), memory less a reserve
    for the system."""
    cpus = cpus or os.cpu_count()
    if mem_kib is None:
        with open("/proc/meminfo") as f:
            mem_kib = int(next(line for line in f if line.startswith("MemTotal:")).split()[1])
    per = max(1, cpus // slots)
    reserve = 2 * 1024 * 1024 + mem_kib // 20
    mem_mb = max(1024, (mem_kib - reserve) // slots // 1024)
    return [(f"{n * per}-{(n + 1) * per - 1}", per, mem_mb) for n in range(slots)]


# How often the supervisor lists its slots for assignments: a list call is
# priced like a write, so not at all while every slot is busy (nothing can
# be assigned), and less often once the machine has been without a job
# for a while (docs/development/machines.md, "Storage requests and cost").
POLL_BUSY_S, POLL_IDLE_S, POLL_IDLE_AFTER_S = 5, 15, 120


def poll_interval(free_slots, idle_seconds):
    """Seconds between two looks for assignments, or None: no free slot."""
    if free_slots <= 0:
        return None
    return POLL_BUSY_S if idle_seconds < POLL_IDLE_AFTER_S else POLL_IDLE_S


def saves_persist(state, exit_code, reason):
    """Whether a job's persistent directories are saved: when its command
    ran to its end, whatever its exit code (a fuzzing run that found a
    crash exits non-zero, and its corpus is the one to keep); not when it
    was stopped (cancelled, timed out, evicted, killed for memory) or never
    started, since a half-written directory is not worth keeping."""
    return state in ("succeeded", "failed") and exit_code is not None and reason is None


def cpu_list(ranges):
    """"0-23","24-47" -> "0-47" when contiguous, else a comma list."""
    lo = [int(r.split("-")[0]) for r in ranges]
    hi = [int(r.split("-")[1]) for r in ranges]
    if all(hi[i] + 1 == lo[i + 1] for i in range(len(lo) - 1)):
        return f"{lo[0]}-{hi[-1]}"
    return ",".join(ranges)


def chown_tree(path):
    """The job user's: only what is not yet (a chown changes the file's
    ctime, and a tree whose every file changed would look new)."""
    subprocess.run(["find", path, "(", "!", "-uid", str(JOB_UID), "-o", "!", "-gid", str(JOB_UID), ")",
                    "-exec", "chown", "-h", f"{JOB_UID}:{JOB_UID}", "{}", "+"], check=True)


def dirty_files(git, tree):
    """The files the previous job's source changed or added on top of its
    base (the tracked files that differ, and the untracked ones git does
    not ignore): path -> (SHA-256 of the content, mtime)."""
    out = {}
    names = run(git + ["diff", "--name-only", "-z", "HEAD"]).split("\0") + \
        run(git + ["ls-files", "-z", "--others", "--exclude-standard"]).split("\0")
    for name in filter(None, names):
        p = os.path.join(tree, name)
        if os.path.isfile(p) and not os.path.islink(p):
            with open(p, "rb") as f:
                out[name] = (hashlib.sha256(f.read()).hexdigest(), os.stat(p).st_mtime_ns)
    return out


def keep_mtimes(tree, before):
    """Files the new source left as they were get their old mtime back:
    Cargo decides what to rebuild by mtimes, and a file rewritten with the
    same content must not look changed."""
    kept = 0
    for name, (digest, mtime) in before.items():
        p = os.path.join(tree, name)
        try:
            with open(p, "rb") as f:
                same = hashlib.sha256(f.read()).hexdigest() == digest
        except OSError:
            continue
        if same:
            os.utime(p, ns=(mtime, mtime), follow_symlinks=False)
            kept += 1
    return kept


def apply_source(archive: bytes, tree: str) -> None:
    """The job's archive on top of the base checkout: patch.diff, then the
    untracked files (scripts/dev/machinelib/source.py makes it)."""
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        patch = tar.extractfile("patch.diff").read()
        if patch:
            p = subprocess.run(["git", "-c", "safe.directory=*", "-C", tree, "apply", "--binary",
                                "--whitespace=nowarn", "-"], input=patch, capture_output=True)
            if p.returncode != 0:
                raise RuntimeError(f"git apply: {p.stderr.decode(errors='replace').strip()}")
        members = [m for m in tar.getmembers() if m.name.startswith("files/")]
        for m in members:
            m.name = m.name[len("files/"):]
        tar.extractall(tree, members=members, filter="data")


class Job:
    def __init__(self, sup, job_id, spec, log_offset=0, started=None):
        self.sup, self.id, self.spec = sup, job_id, spec
        self.slots = spec["slots"]
        self.lease = spec["lease_id"]
        self.container = f"wafi-job-{job_id}"
        self.log_dir = os.path.join(LOG_DIR, job_id)
        self.log_path = os.path.join(self.log_dir, "log")
        self.log_offset = log_offset
        self.started = started or now()
        self.cancel = None  # the reason, once asked to stop
        self.done = threading.Event()
        self.truncated = False

    @property
    def tree(self):
        return os.path.join(SRC, self.spec["label"])

    @property
    def target(self):
        return os.path.join(TARGET, self.spec["label"])

    def save(self):
        state = {"id": self.id, "spec": self.spec, "log_offset": self.log_offset, "started": self.started}
        tmp = os.path.join(STATE_DIR, "jobs", self.id + ".tmp")
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, os.path.join(STATE_DIR, "jobs", self.id + ".json"))

    def note(self, msg):
        """A line of the supervisor's own in the job's log."""
        os.makedirs(self.log_dir, exist_ok=True)
        with open(self.log_path, "a") as f:
            f.write(f"[machine {now()}] {msg}\n")

    def status(self, state, **extra):
        doc = {"id": self.id, "state": state, "machine": self.sup.m.name, "vm": self.sup.m.vm,
               "region": self.sup.m.region, "slot": self.slots[0], "slots": self.slots, "started": self.started,
               "ended": None, "exit_code": None, "reason": None, "updated": now()}
        doc.update(extra)
        # Mirrored in metadata: a listing shows every job's state.
        meta = {"state": state, "owner": self.spec["owner"], "label": self.spec["label"], "class": self.spec["class"]}
        self.sup.blobs.put_json("jobs", f"{self.id}/status.json", doc, metadata=ascii_meta(meta))

    def flush_log(self):
        """Appends what the log file gained since the last call."""
        try:
            size = os.path.getsize(self.log_path)
        except FileNotFoundError:
            return
        if size <= self.log_offset or self.truncated:
            return
        with open(self.log_path, "rb") as f:
            f.seek(self.log_offset)
            while self.log_offset < size:
                data = f.read(min(4 << 20, size - self.log_offset))
                if not data:
                    break
                if self.log_offset + len(data) > LOG_CAP:
                    self.sup.blobs.append("jobs", f"{self.id}/log",
                                          b"\n[machine] log truncated at 4 GiB; the job goes on\n")
                    self.truncated = True
                    return
                self.sup.blobs.append("jobs", f"{self.id}/log", data)
                self.log_offset += len(data)
        self.save()

    # Preparing ---------------------------------------------------------

    def checkout(self):
        """The base commit from GitHub (shallow: only that commit), the tree
        reset to it (ignored files stay: build caches, the CRS checkout),
        then the job's archive applied."""
        tree, base = self.tree, self.spec["base"]
        # Git judges a file unchanged by its size and mtime only: ownership
        # changes (ctime) must not make it rewrite the whole tree.
        git = ["git", "-c", "safe.directory=*", "-c", "core.trustctime=false", "-c", "core.checkStat=minimal",
               "-C", tree]
        before = {}
        if not os.path.isdir(os.path.join(tree, ".git")):
            os.makedirs(tree, exist_ok=True)
            run(git + ["init", "-q"])
            run(git + ["remote", "add", "origin", REPO_URL])
        else:
            before = dirty_files(git, tree)
        t = time.time()
        have = subprocess.run(git + ["cat-file", "-e", f"{base}^{{commit}}"], capture_output=True).returncode == 0
        if not have:
            run(git + ["fetch", "-q", "--depth", "1", "origin", base], timeout=900)
        # Only the files that differ from the base are rewritten.
        run(git + ["checkout", "-q", "--force", "--detach", base])
        run(git + ["clean", "-q", "-fd"])
        # "jobs/<id>/source.tar.gz": the container, then the blob.
        data = self.sup.blobs.get("jobs", self.spec["archive"].split("/", 1)[1])
        if data is None:
            raise RuntimeError(f"no {self.spec['archive']} in storage")
        if self.spec["sha256"] and hashlib.sha256(data).hexdigest() != self.spec["sha256"]:
            raise RuntimeError("the source archive's SHA-256 does not match the spec")
        apply_source(data, tree)
        kept = keep_mtimes(tree, before)
        chown_tree(tree)
        self.note(f"source: {base[:12]} (fetched in {time.time() - t:.0f} s) + {len(data) >> 10} KiB archive"
                  + (f"; {kept} unchanged file(s) kept their mtime" if kept else ""))

    def testdata(self):
        """The suites the job names, fetched into /mnt/testdata with the
        tree's scripts/test/testdata/fetch.sh, in the job's image, one
        fetch at a time on the machine (fetch.sh skips what is there)."""
        suites = self.spec["testdata"]
        if not suites:
            return
        t = time.time()
        cmd = ["flock", os.path.join(TESTDATA, ".lock"), "docker", "run", "--rm", "--network", "bridge",
               "-e", f"WAFI_TEST_DATA={WORK_TESTDATA}", "-v", f"{TESTDATA}:{WORK_TESTDATA}",
               "-v", f"{self.tree}:{WORK_SRC}:ro", "-w", WORK_SRC, self.spec["image"],
               "scripts/test/testdata/fetch.sh", *suites]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
        if p.returncode != 0:
            raise RuntimeError(f"test data {', '.join(suites)}: {(p.stderr or p.stdout).strip()[-2000:]}")
        self.note(f"test data: {', '.join(suites)} ({time.time() - t:.0f} s)")

    def pull(self):
        if subprocess.run(["docker", "image", "inspect", self.spec["image"]], capture_output=True).returncode == 0:
            return
        t = time.time()
        p = subprocess.run(["docker", "pull", "-q", self.spec["image"]], capture_output=True, text=True,
                           timeout=1800)
        if p.returncode != 0:
            raise RuntimeError(f"docker pull {self.spec['image']}: {p.stderr.strip()}")
        self.note(f"image {self.spec['image']} pulled ({time.time() - t:.0f} s)")

    def docker_run(self):
        sup, spec = self.sup, self.spec
        ranges = [sup.resources[n][0] for n in self.slots]
        ncpu = sum(sup.resources[n][1] for n in self.slots)
        mem_mb = sum(sup.resources[n][2] for n in self.slots)
        for d in (self.target, CARGO_HOME):
            os.makedirs(d, exist_ok=True)
            os.chown(d, JOB_UID, JOB_UID)
        os.makedirs(self.log_dir, exist_ok=True)
        os.chown(self.log_dir, JOB_UID, JOB_UID)
        if os.path.exists(self.log_path):
            os.chown(self.log_path, JOB_UID, JOB_UID)
        env = {
            "CARGO_TARGET_DIR": WORK_TARGET, "CARGO_BUILD_JOBS": str(ncpu),
            "WAFI_TEST_DATA": WORK_TESTDATA, "WAFI_TEST_GUARD_MODEL": f"{WORK_TESTDATA}/guard-model",
            "TESTDATA": WORK_TESTDATA,
            "WAFI_JOB_ID": self.id, "WAFI_JOB_SLOT": ",".join(map(str, self.slots)), "WAFI_MACHINE": sup.m.name,
        }
        # A rig's job (on the client) reaches the proxy and the backend at
        # these, signing in as WAFI_RIG_USER with the rig's own key (in the
        # job's ~/.ssh).
        rig = [vm for vm in sup.record_base.get("vms", []) if vm.get("role") in ("proxy", "client", "backend")]
        for vm in rig:
            env[f"WAFI_RIG_{vm['role'].upper()}"] = vm["ip"]
        ssh_dir = None
        if rig and os.path.exists(RIG_KEY):
            env["WAFI_RIG_USER"] = RIG_USER
            ssh_dir = os.path.join(self.log_dir, "ssh")
            os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
            shutil.copyfile(RIG_KEY, os.path.join(ssh_dir, "id_ed25519"))
            with open(os.path.join(ssh_dir, "config"), "w") as f:
                f.write(f"Host {' '.join(vm['ip'] for vm in rig)}\n  User {RIG_USER}\n"
                        "  StrictHostKeyChecking accept-new\n")
            for name in ("", "id_ed25519", "config"):
                os.chown(os.path.join(ssh_dir, name), JOB_UID, JOB_UID)
            os.chmod(os.path.join(ssh_dir, "id_ed25519"), 0o600)
        env.update(spec["env"])
        # --init: a PID 1 that passes signals on, so a cancel stops the job at once.
        cmd = ["docker", "run", "-d", "--init", "--name", self.container, "--label", f"wafi-job={self.id}",
               "--cpuset-cpus", cpu_list(ranges), "--memory", f"{mem_mb}m", "--memory-swap", f"{mem_mb}m",
               "--ulimit", "nofile=1048576:1048576", "--pids-limit", "-1", "--stop-timeout", "30",
               "-v", f"{self.tree}:{WORK_SRC}", "-v", f"{self.target}:{WORK_TARGET}",
               "-v", f"{TESTDATA}:{WORK_TESTDATA}", "-v", f"{CARGO_HOME}:{JOB_HOME}/.cargo",
               "-v", f"{self.log_dir}:{WORK_LOG}", "-w", os.path.join(WORK_SRC, spec["workdir"])]
        if ssh_dir:
            cmd += ["-v", f"{ssh_dir}:{JOB_HOME}/.ssh"]
        if spec["privileged"]:
            # The end-to-end tests: XDP, network namespaces, kTLS, Docker
            # (the host's daemon), pinned BPF maps (the host's bpffs); the
            # whole machine is the job's.
            cmd += ["--privileged", "--network", "host", "-v", "/var/run/docker.sock:/var/run/docker.sock",
                    "-v", "/lib/modules:/lib/modules:ro", "-v", "/sys/fs/bpf:/sys/fs/bpf:rshared",
                    "--group-add", str(os.stat("/var/run/docker.sock").st_gid)]
        elif rig:
            # A rig job drives its hosts (SSH, the load it measures): the
            # host's network, not Docker's NAT, which a restart of Docker
            # would cut under it.
            cmd += ["--network", "host"]
        else:
            cmd += ["--network", "bridge"]
        for k, v in env.items():
            cmd += ["-e", f"{k}={v}"]
        # The output into the log file on the host, which outlives the
        # supervisor; the shell only redirects, then is the command.
        cmd += [spec["image"], "sh", "-c", f'exec "$@" >>{WORK_LOG}/log 2>&1', "sh", *spec["command"]]
        run(cmd)

    def container_state(self):
        p = subprocess.run(["docker", "inspect", "-f", "{{json .State}}", self.container], capture_output=True,
                           text=True)
        if p.returncode != 0:
            return None
        return json.loads(p.stdout)

    # The job's life ----------------------------------------------------

    def finish(self, state, exit_code=None, reason=None):
        """The job's end: log, results, status, then the bundle, then the
        slots. Called once, from the job's thread."""
        sup = self.sup
        ended = now()
        self.note(f"job {state}" + (f", exit code {exit_code}" if exit_code is not None else "")
                  + (f" ({reason})" if reason else ""))
        try:
            self.flush_log()
        except Exception as e:  # noqa: BLE001 (the status must still be written)
            say(f"{self.id}: log: {e}")
        if state != "evicted":
            try:
                self.upload_results()
            except Exception as e:  # noqa: BLE001
                say(f"{self.id}: results: {e}")
                reason = (reason + "; " if reason else "") + f"results not uploaded: {e}"
        self.status(state, ended=ended, exit_code=exit_code, reason=reason)
        if saves_persist(state, exit_code, reason):
            try:
                self.save_persist()
            except Exception as e:  # noqa: BLE001 (the next job starts from the old copy)
                self.note(f"persistent directories: not saved: {e}")
        if state == "succeeded":
            for profile in self.spec["cache"]:
                try:
                    sup.save_bundle(self, profile)
                except Exception as e:  # noqa: BLE001
                    self.note(f"dependency bundle {profile}: not saved: {e}")
        try:
            self.flush_log()  # the lines written since the status
        except Exception as e:  # noqa: BLE001
            say(f"{self.id}: log: {e}")
        subprocess.run(["docker", "rm", "-f", self.container], capture_output=True)
        sup.release(self)
        shutil.rmtree(self.log_dir, ignore_errors=True)
        self.done.set()

    def restore_persist(self):
        """The job's persistent directories (machine run --persist NAME=PATH)
        from the container persist (no lifecycle rule: they outlive
        machines), before the job."""
        for p in self.spec["persist"]:
            path = os.path.join(CACHE, f"persist-{self.id}-{p['name']}.tar.zst")
            try:
                if not self.sup.blobs.download_file("persist", f"{p['name']}.tar.zst", path):
                    self.note(f"persistent {p['name']}: none yet ({p['path']} starts as the source has it)")
                    continue
                dest = os.path.join(self.tree, p["path"])
                os.makedirs(dest, exist_ok=True)
                extract_bundle(path, {"": dest})
                chown_tree(dest)
                self.note(f"persistent {p['name']}: restored into {p['path']} ({os.path.getsize(path) >> 20} MiB)")
            finally:
                if os.path.exists(path):
                    os.unlink(path)

    def save_persist(self):
        for p in self.spec["persist"]:
            src = os.path.join(self.tree, p["path"])
            if not os.path.isdir(src):
                continue
            path = os.path.join(CACHE, f"persist-{self.id}-{p['name']}.tar.zst")
            try:
                tar = subprocess.Popen(["tar", "-C", src, "-cf", "-", "."], stdout=subprocess.PIPE)
                subprocess.run(["zstd", "-q", "-T0", "-3", "-f", "-o", path], stdin=tar.stdout, check=True)
                tar.stdout.close()
                if tar.wait() not in (0, 1):
                    raise RuntimeError(f"tar exited {tar.returncode}")
                self.sup.blobs.upload_file("persist", f"{p['name']}.tar.zst", path)
                self.note(f"persistent {p['name']}: saved {p['path']} ({os.path.getsize(path) >> 20} MiB)")
            finally:
                if os.path.exists(path):
                    os.unlink(path)

    def upload_results(self):
        paths = [p for p in self.spec["results"] if os.path.lexists(os.path.join(self.tree, p))]
        if not paths:
            return
        out = os.path.join(CACHE, f"results-{self.id}.tar.zst")
        try:
            tar = subprocess.Popen(["tar", "-C", self.tree, "-cf", "-", "--", *paths], stdout=subprocess.PIPE)
            subprocess.run(["zstd", "-q", "-T0", "-3", "-f", "-o", out], stdin=tar.stdout, check=True)
            tar.stdout.close()
            if tar.wait() not in (0, 1):  # 1: a file changed while read
                raise RuntimeError(f"tar exited {tar.returncode}")
            self.sup.blobs.upload_file("jobs", f"{self.id}/results.tar.zst", out)
            self.note(f"results: {', '.join(paths)} ({os.path.getsize(out) >> 20} MiB)")
        finally:
            if os.path.exists(out):
                os.unlink(out)

    def run(self, adopted):
        """The job's thread: prepare and start (unless adopted after a
        restart), then follow it to its end."""
        sup = self.sup
        try:
            if not adopted:
                cpus = cpu_list([sup.resources[n][0] for n in self.slots])
                self.note(f"job {self.id} on {sup.m.name} ({sup.m.vm}, {sup.m.size}, {sup.m.region}), "
                          f"slots {self.slots}: CPUs {cpus}; label {self.spec['label']}; image {self.spec['image']}"
                          f"{'; privileged' if self.spec['privileged'] else ''}; "
                          f"command {json.dumps(self.spec['command'])}")
                warm = os.path.isdir(self.target) and bool(os.listdir(self.target))
                self.note(f"target directory of {self.spec['label']}: {'warm' if warm else 'cold'}"
                          + (f"; a new machine, ready {sup.ready_seconds:.0f} s after it was asked for"
                             if sup.jobs_started == 1 and sup.ready_seconds is not None else ""))
                self.flush_log()
                self.pull()
                self.checkout()
                self.testdata()
                self.restore_persist()
                sup.trim_targets(self)
                for profile in self.spec["cache"]:
                    try:
                        sup.restore_bundle(self, profile)
                    except Exception as e:  # noqa: BLE001 (a cold build is slower, not wrong)
                        self.note(f"dependency bundle {profile}: not restored: {e}")
                if self.cancel:
                    return self.finish("cancelled", reason=self.cancel)
                self.docker_run()
                self.status("running")
                self.save()
            self.follow()
        except Exception as e:  # noqa: BLE001
            say(f"{self.id}: {traceback.format_exc()}")
            if not self.done.is_set():
                self.finish("failed", reason=f"start failed: {e}")

    def follow(self):
        start = parse_time(self.started)
        last_flush = last_cancel_check = 0.0
        while True:
            time.sleep(1)
            t = time.time()
            if self.sup.evicted:
                return self.finish("evicted", reason="evicted")
            st = self.container_state()
            if st is None:
                return self.finish("failed", reason="the job's container disappeared")
            if st.get("Status") in ("exited", "dead"):
                code = st.get("ExitCode")
                if self.cancel:
                    return self.finish("cancelled", exit_code=code, reason=self.cancel)
                if code == 0:
                    return self.finish("succeeded", exit_code=0)
                if st.get("OOMKilled"):
                    return self.finish("failed", exit_code=code, reason="out of memory")
                return self.finish("failed", exit_code=code)
            if t - start > self.spec["timeout"] and not self.cancel:
                self.note(f"the job ran longer than its timeout ({self.spec['timeout']} s): stopping it")
                self.cancel = "timeout"
                subprocess.Popen(["docker", "stop", self.container], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
            if t - last_flush >= (2 if t - start < 600 else 10):
                last_flush = t
                try:
                    self.flush_log()
                except blob.HttpError as e:
                    say(f"{self.id}: log append: {e}")
            if t - last_cancel_check >= 10:
                last_cancel_check = t
                try:
                    if self.sup.blobs.exists("jobs", f"{self.id}/cancel"):
                        self.stop("cancelled (jobs/ID/cancel)")
                except blob.HttpError as e:
                    say(f"{self.id}: cancel check: {e}")

    def stop(self, reason):
        if self.cancel:
            return
        self.cancel = reason
        self.note(f"stopping: {reason}")
        subprocess.Popen(["docker", "stop", self.container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class Supervisor:
    def __init__(self, machine, blobs, tokens):
        self.m, self.blobs, self.tokens = machine, blobs, tokens
        self.resources = slot_resources(machine.slots)
        self.jobs = {}  # slot -> Job (a whole-machine job: in every slot)
        self.lock = threading.Lock()
        self.bundle_lock = threading.Lock()
        self.state = "ready"
        self.evicted = False
        self.booted = time.time()
        self.last_activity = time.time()
        self.last_job_end = None
        self.record_base = {}
        # Seconds from the machine's request (its record's creation) to
        # registration, and the jobs taken so far: the first job's log
        # reports both, to check the idle setting against.
        self.ready_seconds = None
        self.jobs_started = 0
        # A job asked for the machine to go once it ends (machine run --down).
        self.down_now = False

    def running(self):
        return {j.id: j for j in self.jobs.values()}

    # The machine record --------------------------------------------------

    def record(self, state=None):
        if state:
            self.state = state
        cpus, ncpu, mem_mb = self.resources[0]
        rec = dict(self.record_base)
        rec.update({
            "name": self.m.name, "class": self.m.cls, "size": self.record_base.get("size") or self.m.size,
            "region": self.m.region, "state": self.state,
            "heartbeat": now(), "slots": self.m.slots, "cpus_per_slot": ncpu, "memory_mb_per_slot": mem_mb,
            "idle_minutes": self.m.idle_minutes, "max_hours": self.m.max_hours,
            "jobs": {str(n): (self.jobs[n].id if n in self.jobs else None) for n in range(self.m.slots)},
            "labels": sorted(os.listdir(TARGET)) if os.path.isdir(TARGET) else [],
            "last_job_end": self.last_job_end, "supervisor": VERSION,
        })
        rec.setdefault("created", self.m.instance or now())
        rec.setdefault("vms", [{"role": self.m.role, "vm": self.m.vm, "id": self.m.vm_id, "ip": self.m.ip}])
        self.blobs.put_json("machines", self.m.name, rec, metadata=record_metadata(rec))
        return rec

    def register(self):
        for _ in range(60):  # a new identity's storage role takes a while to apply
            try:
                existing = self.blobs.get_json("machines", self.m.name) or {}
                break
            except blob.HttpError as e:
                say(f"register: storage not reachable yet: {e}")
                time.sleep(10)
        else:
            raise SystemExit("register: storage unreachable for 10 minutes")
        self.record_base = {k: existing[k] for k in ("created", "vms", "size", "creator") if existing.get(k)}
        for n in range(self.m.slots):
            self.blobs.put("slots", f"{self.m.name}/{n}", b"", if_none_match=True)
        self.record("ready")
        created = self.record_base.get("created") or self.m.instance
        # A first registration (not a restart): the record is still the creator's.
        if created and existing.get("state") == "creating":
            try:
                self.ready_seconds = max(0.0, time.time() - parse_time(created))
            except ValueError:
                pass
        say(f"registered {self.m.name} ({self.m.cls}, {self.m.size}, {self.m.region}, {self.m.slots} slots: "
            f"{self.resources})")

    def ledger(self):
        """Moves the usage ledger's last_seen on (scripts/dev/machinelib/cost.py)."""
        created = self.record_base.get("created") or self.m.instance
        if not created:
            return
        name = f"{created[:7]}/{self.m.name}"
        props = self.blobs.properties("usage", name)
        if props is None:
            return
        md = {k[len("x-ms-meta-"):].lower(): v for k, v in props.items() if k.startswith("x-ms-meta-")}
        md["last_seen"] = now()
        self.blobs.set_metadata("usage", name, md)

    # Jobs ----------------------------------------------------------------

    def poll(self):
        """Assignments: this machine's slots leased with metadata naming a
        job this supervisor does not run yet."""
        if self.m.member or self.evicted:
            return
        mine = self.running()
        seen = set()
        for name, md, lease in self.blobs.list_detail("slots", f"{self.m.name}/"):
            job_id = md.get("job", "")
            if lease != "leased" or not job_id or job_id in mine or job_id in seen or not NAME_RE.match(job_id):
                continue
            seen.add(job_id)
            try:
                self.take(job_id)
            except Exception as e:  # noqa: BLE001 (one bad assignment must not stop the others)
                say(f"{job_id}: {traceback.format_exc()}")
                try:
                    self.blobs.put_json("jobs", f"{job_id}/status.json", {
                        "id": job_id, "state": "failed", "machine": self.m.name, "updated": now(),
                        "reason": f"the machine could not take the job: {e}"}, metadata={"state": "failed"})
                except blob.HttpError:
                    pass

    def take(self, job_id):
        status = self.blobs.get_json("jobs", f"{job_id}/status.json") or {}
        if status.get("state") != "queued" or status.get("declined"):
            return  # taken, cancelled, or already declined
        raw = self.blobs.get_json("jobs", f"{job_id}/spec.json")
        if (raw or {}).get("machine") != self.m.name:
            return  # the CLI has not written the assignment into the spec yet
        if self.state != "ready":
            status.update({"declined": f"{self.m.name} is {self.state}", "updated": now()})
            self.blobs.put_json("jobs", f"{job_id}/status.json", status, metadata={"state": "queued"})
            return
        try:
            spec = validate(raw, job_id, self.m)
        except Refused as e:
            self.blobs.put_json("jobs", f"{job_id}/status.json", {
                "id": job_id, "state": "failed", "machine": self.m.name, "updated": now(), "ended": now(),
                "reason": f"refused: {e}"}, metadata={"state": "failed"})
            for n in raw.get("slots") or [raw.get("slot")]:
                if isinstance(n, int):
                    self.blobs.lease_release("slots", f"{self.m.name}/{n}", raw.get("lease_id", ""))
            say(f"{job_id}: refused: {e}")
            return
        with self.lock:
            if any(n in self.jobs for n in spec["slots"]):
                return
            # The CLI holds the slots with the job's lease id; acquiring with
            # the same id takes them over.
            taken = []
            for n in spec["slots"]:
                if not self.blobs.lease_acquire("slots", f"{self.m.name}/{n}", self.m.lease_seconds, spec["lease_id"]):
                    for t in taken:
                        self.blobs.lease_release("slots", f"{self.m.name}/{t}", spec["lease_id"])
                    say(f"{job_id}: slot {n} is held by another lease; not taken")
                    return
                taken.append(n)
            job = Job(self, job_id, spec)
            for n in spec["slots"]:
                self.jobs[n] = job
            self.jobs_started += 1
        try:
            self.blobs.append_create("jobs", f"{job_id}/log")
            job.status("starting")
            job.save()
        except Exception:
            self.release(job)
            raise
        self.touch()
        say(f"{job_id}: taken (slots {spec['slots']})")
        threading.Thread(target=job.run, args=(False,), name=job_id, daemon=True).start()
        self.record()

    def release(self, job):
        for n in job.slots:
            name = f"{self.m.name}/{n}"
            try:
                self.blobs.set_metadata("slots", name, {}, lease=job.lease)
            except blob.HttpError:
                pass
            try:
                self.blobs.lease_release("slots", name, job.lease)
            except blob.HttpError as e:
                say(f"{job.id}: lease release: {e}")
        with self.lock:
            for n in job.slots:
                if self.jobs.get(n) is job:
                    del self.jobs[n]
        try:
            os.unlink(os.path.join(STATE_DIR, "jobs", job.id + ".json"))
        except FileNotFoundError:
            pass
        self.last_job_end = now()
        self.touch()
        if job.spec.get("down"):
            # One-off work: the machine goes as soon as nothing else runs.
            self.down_now = True
        try:
            self.record()
        except blob.HttpError as e:
            say(f"record: {e}")

    def recover(self):
        """Jobs whose containers ran when the supervisor (not the machine)
        restarted: their leases taken back with the same ids, followed again."""
        d = os.path.join(STATE_DIR, "jobs")
        for f in sorted(os.listdir(d)):
            if not f.endswith(".json"):
                continue
            with open(os.path.join(d, f)) as fh:
                s = json.load(fh)
            job = Job(self, s["id"], s["spec"], s["log_offset"], s["started"])
            lost = [n for n in job.slots if not self.blobs.lease_acquire(
                "slots", f"{self.m.name}/{n}", self.m.lease_seconds, job.lease)]
            if lost:
                say(f"{job.id}: slots {lost} leased by someone else; stopping the job")
                subprocess.run(["docker", "rm", "-f", job.container], capture_output=True)
                job.status("failed", ended=now(), reason="the supervisor restarted and lost the slot")
                os.unlink(os.path.join(d, f))
                continue
            for n in job.slots:
                self.jobs[n] = job
            started = job.container_state() is not None
            job.note("the supervisor restarted; " + ("following the job again" if started else "starting the job"))
            threading.Thread(target=job.run, args=(started,), name=job.id, daemon=True).start()

    def renew(self):
        for job in list(self.running().values()):
            for n in job.slots:
                name = f"{self.m.name}/{n}"
                try:
                    if not self.blobs.lease_renew("slots", name, job.lease):
                        # Expired (storage unreachable for a minute): take it again.
                        if not self.blobs.lease_acquire("slots", name, self.m.lease_seconds, job.lease):
                            say(f"{job.id}: slot {n} lost to another lease")
                except blob.HttpError as e:
                    say(f"{job.id}: lease renew: {e}")

    # Target directories and dependency bundles -----------------------------

    def trim_targets(self, job, limit=0.6):
        """When /mnt is fuller than the limit, removes the least recently used
        labels' target directories that no job uses; marks this job's label
        as used now."""
        os.makedirs(job.target, exist_ok=True)
        os.chown(job.target, JOB_UID, JOB_UID)
        os.utime(job.target)

        def used():
            st = os.statvfs(TARGET)
            return 1 - st.f_bavail / st.f_blocks

        if used() <= limit:
            return
        busy = {j.spec["label"] for j in self.running().values()}
        old = sorted((os.path.getmtime(os.path.join(TARGET, d)), d) for d in os.listdir(TARGET) if d not in busy)
        for _, label in old:
            shutil.rmtree(os.path.join(TARGET, label), ignore_errors=True)
            job.note(f"/mnt is more than {limit:.0%} full: removed the target directory of {label}")
            if used() <= limit:
                return

    def in_image(self, job, *cmd):
        """A command in the job's image, with its tree (read-only) and the
        machine's Cargo home."""
        return run(["docker", "run", "--rm", "--network", "bridge", "-v", f"{job.tree}:{WORK_SRC}:ro",
                    "-v", f"{CARGO_HOME}:{JOB_HOME}/.cargo", "-w", WORK_SRC, job.spec["image"], *cmd], timeout=600)

    def bundle_key(self, job, profile):
        """cache/deps/<profile>-<key>.tar.zst: key = SHA-256 of Cargo.lock, the
        compiler (rustc -vV, in the job's image) and the profile."""
        with open(os.path.join(job.tree, "Cargo.lock"), "rb") as f:
            lock = f.read()
        rustc = self.in_image(job, "rustc", "-vV").encode()
        digest = hashlib.sha256(lock + b"\0" + rustc + b"\0" + profile.encode()).hexdigest()[:32]
        return f"deps/{profile}-{digest}.tar.zst"

    def restore_bundle(self, job, profile):
        target = os.path.join(job.target, profile)
        if os.path.isdir(target) or not os.path.exists(os.path.join(job.tree, "Cargo.lock")):
            return  # warm, or nothing to restore
        key = self.bundle_key(job, profile)
        path = os.path.join(CACHE, f"get-{job.id}-{profile}.tar.zst")
        t = time.time()
        try:
            if not self.blobs.download_file("cache", key, path):
                job.note(f"dependency bundle {profile}: none for this Cargo.lock and compiler ({key})")
                return
            size = os.path.getsize(path)
            roots = {"cargo-home/": CARGO_HOME, "target/": job.target}
            with self.bundle_lock:
                extract_bundle(path, roots)
            for root in roots.values():
                chown_tree(root)
            job.note(f"dependency bundle {profile}: restored {key} ({size >> 20} MiB, {time.time() - t:.0f} s)")
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def save_bundle(self, job, profile):
        if not os.path.isdir(os.path.join(job.target, profile)) or not os.path.exists(
                os.path.join(job.tree, "Cargo.lock")):
            return
        key = self.bundle_key(job, profile)
        if self.blobs.exists("cache", key):
            return
        meta = json.loads(self.in_image(job, "cargo", "metadata", "--no-deps", "--offline", "--format-version", "1"))
        workspace = {p["name"].replace("-", "_") for p in meta["packages"]}
        path = os.path.join(CACHE, f"put-{job.id}-{profile}.tar.zst")
        t = time.time()
        try:
            with self.bundle_lock:
                n = make_bundle(path, CARGO_HOME, job.target, profile, workspace)
            self.blobs.upload_file("cache", key, path)
            job.note(f"dependency bundle {profile}: saved {key} ({n} entries, {os.path.getsize(path) >> 20} MiB, "
                     f"{time.time() - t:.0f} s)")
        finally:
            if os.path.exists(path):
                os.unlink(path)

    # Idle, eviction, the record ------------------------------------------

    def touch(self):
        self.last_activity = time.time()

    def idle_check(self):
        if self.jobs or self.state != "ready":
            return
        if not self.down_now and time.time() - self.last_activity < self.m.idle_minutes * 60:
            return
        with self.lock:
            if self.jobs:
                return
            self.state = "deleting"
        # An assignment that arrived since the last poll: run it instead.
        self.record("deleting")
        for _, md, lease in self.blobs.list_detail("slots", f"{self.m.name}/"):
            if lease == "leased" and md.get("job"):
                say(f"an assignment ({md['job']}) arrived while going idle: staying")
                self.record("ready")
                self.touch()
                self.down_now = False
                return
        say("the last job asked for the machine to go (--down): deleting it" if self.down_now
            else f"idle for {self.m.idle_minutes:g} minutes: deleting the machine")
        self.delete_machine()

    def delete_machine(self):
        try:
            try:
                self.ledger()
            except blob.HttpError as e:
                say(f"ledger: {e}")
            rec = self.record("deleting")
            for n in range(self.m.slots):
                self.blobs.delete("slots", f"{self.m.name}/{n}")
            self.blobs.delete("machines", self.m.name)
            vms = sorted(rec.get("vms") or [], key=lambda v: v["id"].lower() == self.m.vm_id.lower())
            for vm in vms:  # this VM last
                say(f"deleting {vm['id']}")
                blob.arm(self.tokens, "DELETE", vm["id"], "2024-07-01")
        except Exception as e:  # noqa: BLE001 (tried again later; the reaper is the backstop)
            say(f"delete failed: {e}")
            self.state = "ready"
            self.last_activity = time.time() - self.m.idle_minutes * 60 + 300

    def scheduled_events(self):
        try:
            _, body, _ = blob.http("GET", f"{blob.IMDS}/scheduledevents?api-version=2020-07-01",
                                   headers={"Metadata": "true"}, timeout=10)
        except blob.HttpError as e:
            say(f"scheduled events: {e}")
            return
        for ev in json.loads(body).get("Events", []):
            if ev.get("EventType") == "Preempt" and self.m.vm in ev.get("Resources", []):
                self.evict(ev)

    def evict(self, ev):
        if self.evicted:
            return
        say(f"Spot eviction notice: {ev}")
        self.evicted = True
        self.state = "evicted"
        for job in list(self.running().values()):
            job.note("Spot eviction notice: the machine goes away within 30 seconds")
        try:
            self.record("evicted")
        except blob.HttpError as e:
            say(f"record: {e}")
        # The job threads mark their jobs evicted and upload their logs.
        for job in list(self.running().values()):
            job.done.wait(20)

    def member_check(self):
        """A rig's proxy or backend: deleted with its rig. When the rig's
        record is gone, stale, deleting or evicted, it deletes itself."""
        try:
            rec = self.blobs.get_json("machines", self.m.name)
        except blob.HttpError as e:
            say(f"member check: {e}")
            return
        uptime = time.time() - self.booted
        gone = rec is None and uptime > 900
        if rec is not None:
            stale = time.time() - parse_time(rec.get("heartbeat") or rec.get("created") or now()) > \
                self.m.stale_minutes * 60
            gone = rec.get("state") in ("deleting", "evicted") or (stale and uptime > 900)
        if gone:
            say(f"rig {self.m.name} is gone ({rec and rec.get('state')}): deleting this {self.m.role}")
            try:
                blob.arm(self.tokens, "DELETE", self.m.vm_id, "2024-07-01")
            except blob.HttpError as e:
                say(f"delete failed: {e}")

    def loop(self):
        last = {"renew": 0.0, "record": time.time(), "events": 0.0, "idle": 0.0, "poll": 0.0, "ledger": 0.0}
        while True:
            time.sleep(1)
            t = time.time()
            if t - last["events"] >= 5:
                last["events"] = t
                self.scheduled_events()
            if self.m.member:
                if t - last["record"] >= 60:
                    last["record"] = t
                    self.member_check()
                continue
            every = poll_interval(self.m.slots - len(self.jobs), t - self.last_activity)
            if every is not None and t - last["poll"] >= every and self.state == "ready":
                last["poll"] = t
                try:
                    self.poll()
                except Exception as e:  # noqa: BLE001
                    say(f"poll: {e}")
            if t - last["renew"] >= max(5, self.m.lease_seconds // 3):
                last["renew"] = t
                self.renew()
            if t - last["record"] >= 60 and self.state in ("ready",):
                last["record"] = t
                try:
                    self.record()
                except blob.HttpError as e:
                    say(f"record: {e}")
            if t - last["ledger"] >= 600:
                last["ledger"] = t
                try:
                    self.ledger()
                except blob.HttpError as e:
                    say(f"ledger: {e}")
            if t - last["idle"] >= (1 if self.down_now else 15):
                last["idle"] = t
                self.idle_check()


def make_bundle(path, cargo_home, target, profile, workspace):
    """A dependency bundle: the Cargo registry and git checkouts, and the
    profile's compiled third-party crates (deps, build, .fingerprint less the
    workspace's own crates), as cargo-home/... and target/<profile>/...;
    zstd-compressed. Returns the number of entries."""
    count = 0
    z = subprocess.Popen(["zstd", "-q", "-T0", "-3", "-f", "-o", path], stdin=subprocess.PIPE)
    try:
        with tarfile.open(fileobj=z.stdin, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            for sub in ("registry", "git"):
                p = os.path.join(cargo_home, sub)
                if os.path.isdir(p):
                    tar.add(p, arcname=f"cargo-home/{sub}")
                    count += sum(len(f) for _, _, f in os.walk(p))
            for sub in ("deps", "build", ".fingerprint"):
                d = os.path.join(target, profile, sub)
                if not os.path.isdir(d):
                    continue
                for entry in sorted(os.listdir(d)):
                    if workspace_entry(entry, workspace):
                        continue
                    tar.add(os.path.join(d, entry), arcname=f"target/{profile}/{sub}/{entry}")
                    count += 1
    finally:
        z.stdin.close()
        if z.wait() != 0:
            raise RuntimeError(f"zstd exited {z.returncode}")
    return count


def extract_bundle(path, roots):
    """Extracts a bundle: each member under the root of its prefix
    ({"cargo-home/": ..., "target/": ...}), with tarfile's "data" filter
    (no absolute paths, no "..", no links leaving the root, no device or
    set-user-id files). Registry files that exist already are kept."""
    z = subprocess.Popen(["zstd", "-q", "-dc", path], stdout=subprocess.PIPE)
    try:
        with tarfile.open(fileobj=z.stdout, mode="r|") as tar:
            for member in tar:
                for prefix, root in roots.items():
                    if member.name.startswith(prefix):
                        member.name = member.name[len(prefix):]
                        if not member.name:
                            break
                        if prefix == "cargo-home/" and not member.isdir() and os.path.lexists(
                                os.path.join(root, member.name)):
                            break
                        os.makedirs(root, exist_ok=True)
                        tar.extract(member, root, filter="data")
                        break
    finally:
        z.stdout.close()
        if z.wait() != 0:
            raise RuntimeError(f"zstd exited {z.returncode}")


def prepare_dirs():
    for d in (STATE_DIR, os.path.join(STATE_DIR, "jobs")):
        os.makedirs(d, mode=0o700, exist_ok=True)
    os.makedirs(LOG_DIR, mode=0o755, exist_ok=True)
    for d in (SRC, TARGET, TESTDATA, CARGO_HOME):
        os.makedirs(d, exist_ok=True)
        os.chown(d, JOB_UID, JOB_UID)
    os.makedirs(CACHE, mode=0o700, exist_ok=True)


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    tokens = blob.Tokens()
    meta = json.loads(blob.http("GET", f"{blob.IMDS}/instance?api-version=2021-02-01",
                                headers={"Metadata": "true"}, timeout=30)[1])
    machine = Machine(meta)
    blobs = blob.Blobs(machine.storage, tokens)
    sup = Supervisor(machine, blobs, tokens)
    prepare_dirs()
    if machine.member:
        say(f"{machine.name}: the rig's {machine.role}")
    else:
        sup.register()
        sup.recover()
    sup.loop()


if __name__ == "__main__":
    main()
