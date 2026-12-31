#!/usr/bin/env python3
"""The WaFi machine supervisor (docs/development/machines.md, "The supervisor").

A systemd service on every machine (wafi-machine-supervisor.service). It
registers the machine in storage, runs jobs in slots (transient systemd
units with the slot's CPUs and memory), holds and renews their slot leases,
appends their logs to storage, uploads their results, restores and saves
the dependency bundles, watches for Spot eviction, and deletes its own VM
after the class's idle time with no job. Storage and Azure are reached with
the VM's managed identity; there are no keys.

The machine's settings come from its tags (create-vm.sh writes them):
wafi-machine, wafi-class, wafi-role, wafi-slots, wafi-idle-minutes,
wafi-max-hours, wafi-storage, wafi-lease-seconds.

Requests arrive on a Unix socket, root only, from `wafi-job` (run with sudo
over SSH by scripts/dev/machine): start, cancel, ping, status.
"""

import datetime
import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tarfile
import threading
import time
import traceback
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blob  # noqa: E402

VERSION = "1"
STATE_DIR = os.environ.get("WAFI_MACHINE_STATE", "/var/lib/wafi-machine")
SOCKET = os.environ.get("WAFI_MACHINE_SOCKET", "/run/wafi-machine/control.sock")
LOG_DIR = "/var/log/wafi-jobs"
SRC, TARGET, CACHE, TMP = "/mnt/src", "/mnt/target", "/mnt/cache", "/mnt/tmp"
WORK_SRC, WORK_TARGET = "/work/src", "/work/target"  # what a job sees (bind mounts)
JOB_USER = "wafi"
RUNUSER = "/usr/sbin/runuser"
TESTDATA = "/opt/wafi/testdata"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
LOG_CAP = 4 << 30
EXIT_BUSY = 75
TERMINAL = ("succeeded", "failed", "cancelled", "evicted")


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()


def say(msg):
    print(msg, flush=True)


class Refused(Exception):
    """A request the supervisor does not carry out; code is wafi-job's exit code."""

    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout


def relative(path, what):
    """A path inside the tree: relative, normalised, not leaving it."""
    if not isinstance(path, str) or not path or path.startswith("/") or "\0" in path:
        raise Refused(2, f"{what}: not a relative path: {path!r}")
    norm = os.path.normpath(path)
    if norm == ".." or norm.startswith("../"):
        raise Refused(2, f"{what}: leaves the tree: {path!r}")
    return norm


def validate(spec, job_id, machine):
    """Checks a job spec (jobs/ID/spec.json, written by scripts/dev/machine)."""
    if not isinstance(spec, dict) or spec.get("id") != job_id:
        raise Refused(2, "spec.json: id does not match the job")
    if spec.get("class") not in (None, machine.cls):
        raise Refused(2, f"spec.json: class {spec.get('class')!r}, this machine is {machine.cls}")
    label = spec.get("label")
    if not isinstance(label, str) or not LABEL_RE.match(label) or label in (".", ".."):
        raise Refused(2, f"spec.json: bad label {label!r}")
    cmd = spec.get("command")
    if not isinstance(cmd, list) or not cmd or not all(isinstance(a, str) and "\0" not in a for a in cmd):
        raise Refused(2, "spec.json: command must be a non-empty list of strings")
    env = spec.get("env") or {}
    if not isinstance(env, dict) or not all(
            isinstance(k, str) and ENV_RE.match(k) and isinstance(v, str) and "\0" not in v for k, v in env.items()):
        raise Refused(2, "spec.json: env must map names to strings")
    workdir = relative(spec.get("workdir") or ".", "workdir")
    results = [relative(p, "results") for p in spec.get("results") or []]
    cache = spec.get("cache") or []
    if not isinstance(cache, list) or not all(isinstance(p, str) and PROFILE_RE.match(p) for p in cache):
        raise Refused(2, "spec.json: cache must list profile names")
    limit = int((machine.max_hours or 24) * 3600)
    timeout = spec.get("timeout_seconds") or limit
    if not isinstance(timeout, int) or timeout <= 0:
        raise Refused(2, "spec.json: timeout_seconds must be a positive integer")
    lease = spec.get("lease_id")
    if lease is not None and not (isinstance(lease, str) and UUID_RE.match(lease)):
        raise Refused(2, "spec.json: lease_id must be a UUID")
    return {"label": label, "command": cmd, "env": env, "workdir": workdir, "results": results, "cache": cache,
            "timeout": min(timeout, limit), "owner": str(spec.get("owner", "")), "priority": str(spec.get("priority", "")),
            "class": machine.cls, "lease_id": lease}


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
                       "size": size, "labels": ",".join(rec.get("labels") or []), "private_ip": main.get("ip"),
                       "created": rec.get("created"), "heartbeat": rec.get("heartbeat")})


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
        try:  # "<image> <version> <commit>", written by scripts/dev/machine-image/build.sh
            with open("/opt/wafi-machine/image") as f:
                self.image = f.read().strip()
        except OSError:
            self.image = (compute.get("storageProfile", {}).get("imageReference", {}) or {}).get("id", "")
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


class Job:
    def __init__(self, sup, job_id, slot, spec, lease, unit=None, log_offset=0, started=None):
        self.sup, self.id, self.slot, self.spec, self.lease = sup, job_id, slot, spec, lease
        self.unit = unit or f"wafi-job-{job_id}"
        self.log_path = os.path.join(LOG_DIR, job_id + ".log")
        self.log_offset = log_offset
        self.started = started or now()
        self.cancel = None  # the reason, once asked to stop
        self.done = threading.Event()
        self.truncated = False

    @property
    def tree(self):
        return os.path.join(SRC, self.spec["label"])

    def save(self):
        state = {"id": self.id, "slot": self.slot, "spec": self.spec, "lease": self.lease, "unit": self.unit,
                 "log_offset": self.log_offset, "started": self.started}
        tmp = os.path.join(STATE_DIR, "jobs", self.id + ".tmp")
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, os.path.join(STATE_DIR, "jobs", self.id + ".json"))

    def note(self, msg):
        """A line of the supervisor's own in the job's log."""
        with open(self.log_path, "a") as f:
            f.write(f"[machine {now()}] {msg}\n")

    def status(self, state, **extra):
        doc = {"id": self.id, "state": state, "machine": self.sup.m.name, "vm": self.sup.m.vm, "slot": self.slot,
               "started": self.started, "ended": None, "exit_code": None, "reason": None, "updated": now()}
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

    def unit_state(self):
        out = run(["systemctl", "show", self.unit, "-p", "LoadState,ActiveState,SubState,Result,ExecMainCode,"
                   "ExecMainStatus"])
        return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)

    def start_unit(self):
        sup, spec = self.sup, self.spec
        cpus, ncpu, mem_mb = sup.resources[self.slot]
        label = spec["label"]
        target = os.path.join(TARGET, label)
        tmp = os.path.join(TMP, self.id)
        for d in (target, tmp):
            os.makedirs(d, exist_ok=True)
            shutil.chown(d, JOB_USER, JOB_USER)
        home = pwd.getpwnam(JOB_USER).pw_dir
        env = {
            "HOME": home, "USER": JOB_USER, "LOGNAME": JOB_USER, "TMPDIR": tmp,
            "PATH": f"{home}/.cargo/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "CARGO_TARGET_DIR": WORK_TARGET, "CARGO_BUILD_JOBS": str(ncpu),
            "WAFI_TEST_DATA": TESTDATA, "WAFI_TEST_GUARD_MODEL": f"{TESTDATA}/guard-model",
            "WAFI_JOB_ID": self.id, "WAFI_JOB_SLOT": str(self.slot), "WAFI_MACHINE": sup.m.name,
        }
        # A rig's job (on the client) reaches the proxy and the backend at these.
        for vm in sup.record_base.get("vms", []):
            if vm.get("role") in ("proxy", "client", "backend"):
                env[f"WAFI_RIG_{vm['role'].upper()}"] = vm["ip"]
        env.update(spec["env"])
        cmd = ["systemd-run", "--quiet", f"--unit={self.unit}", f"--description=wafi job {self.id}",
               f"--uid={JOB_USER}", f"--gid={JOB_USER}", "--working-directory=" + os.path.join(WORK_SRC,
                                                                                                 spec["workdir"]),
               "-p", "RemainAfterExit=yes", "-p", f"AllowedCPUs={cpus}", "-p", f"MemoryMax={mem_mb}M",
               "-p", "MemorySwapMax=0", "-p", "LimitNOFILE=1048576", "-p", "TasksMax=infinity",
               "-p", "TimeoutStopSec=30", "-p", f"RuntimeMaxSec={spec['timeout']}",
               "-p", f"BindPaths={self.tree}:{WORK_SRC}", "-p", f"BindPaths={target}:{WORK_TARGET}",
               "-p", f"StandardOutput=append:{self.log_path}", "-p", f"StandardError=append:{self.log_path}",
               "-p", "StandardInput=null"]
        cmd += [f"--setenv={k}={v}" for k, v in env.items()]
        cmd += ["--", *spec["command"]]
        run(cmd)

    def finish(self, state, exit_code=None, reason=None):
        """The job's end: log, results, status, then the bundle, then the
        slot. Called once, from the job's thread."""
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
        subprocess.run(["systemctl", "stop", self.unit], capture_output=True)
        subprocess.run(["systemctl", "reset-failed", self.unit], capture_output=True)
        sup.release(self)
        shutil.rmtree(os.path.join(TMP, self.id), ignore_errors=True)
        self.done.set()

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

    def run(self, prepared):
        """The job's thread: start (unless reattached after a restart), then
        follow it to its end."""
        sup = self.sup
        try:
            if not prepared:
                cpus, ncpu, mem_mb = sup.resources[self.slot]
                self.note(f"job {self.id} on {sup.m.name} ({sup.m.vm}, {sup.m.size}), slot {self.slot}: "
                          f"CPUs {cpus}, {mem_mb} MiB; label {self.spec['label']}; "
                          f"command {json.dumps(self.spec['command'])}")
                sup.trim_targets(self)
                for profile in self.spec["cache"]:
                    try:
                        sup.restore_bundle(self, profile)
                    except Exception as e:  # noqa: BLE001 (a cold build is slower, not wrong)
                        self.note(f"dependency bundle {profile}: not restored: {e}")
                if self.cancel:
                    return self.finish("cancelled", reason=self.cancel)
                self.start_unit()
                self.status("running")
                self.save()
            self.follow()
        except Exception as e:  # noqa: BLE001
            say(f"{self.id}: {traceback.format_exc()}")
            if not self.done.is_set():
                self.finish("failed", reason=f"start failed: {e}")

    def follow(self):
        start = time.time()
        last_flush = last_cancel_check = 0.0
        while True:
            time.sleep(1)
            t = time.time()
            if self.sup.evicted:
                return self.finish("evicted", reason="evicted")
            st = self.unit_state()
            ended = st.get("SubState") == "exited" or st.get("ActiveState") == "failed" or (
                st.get("LoadState") == "not-found" or (st.get("ActiveState") == "inactive"))
            if ended:
                if self.cancel:
                    return self.finish("cancelled", reason=self.cancel)
                result = st.get("Result", "")
                code = int(st.get("ExecMainStatus") or 0) if st.get("ExecMainCode") == "1" else None
                if st.get("LoadState") == "not-found":
                    return self.finish("failed", reason="the job's unit disappeared")
                if result == "success" and code == 0:
                    return self.finish("succeeded", exit_code=0)
                if result == "timeout":
                    return self.finish("failed", exit_code=code, reason="timeout")
                if code is None:
                    return self.finish("failed", reason=f"{result}: signal {st.get('ExecMainStatus')}")
                return self.finish("failed", exit_code=code, reason=None if result == "exit-code" else result)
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
        subprocess.run(["systemctl", "stop", "--no-block", self.unit], capture_output=True)


class Supervisor:
    def __init__(self, machine, blobs, tokens):
        self.m, self.blobs, self.tokens = machine, blobs, tokens
        self.resources = slot_resources(machine.slots)
        self.jobs = {}  # slot -> Job
        self.lock = threading.Lock()
        self.bundle_lock = threading.Lock()
        self.state = "ready"
        self.evicted = False
        self.booted = time.time()
        self.last_activity = time.time()
        self.last_job_end = None
        self.record_base = {}

    # The machine record --------------------------------------------------

    def record(self, state=None):
        if state:
            self.state = state
        cpus, ncpu, mem_mb = self.resources[0]
        rec = dict(self.record_base)
        rec.update({
            "name": self.m.name, "class": self.m.cls, "size": self.record_base.get("size") or self.m.size,
            "state": self.state,
            "heartbeat": now(), "slots": self.m.slots, "cpus_per_slot": ncpu, "memory_mb_per_slot": mem_mb,
            "idle_minutes": self.m.idle_minutes, "max_hours": self.m.max_hours,
            "jobs": {str(n): (self.jobs[n].id if n in self.jobs else None) for n in range(self.m.slots)},
            "labels": sorted(os.listdir(TARGET)) if os.path.isdir(TARGET) else [],
            "last_job_end": self.last_job_end, "image": self.m.image, "supervisor": VERSION,
        })
        rec.setdefault("created", now())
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
        self.record_base = {k: existing[k] for k in ("created", "vms", "size") if existing.get(k)}
        for n in range(self.m.slots):
            self.blobs.put("slots", f"{self.m.name}/{n}", b"", if_none_match=True)
        self.record("ready")
        say(f"registered {self.m.name} ({self.m.cls}, {self.m.size}, {self.m.slots} slots: "
            f"{self.resources})")

    # Jobs ----------------------------------------------------------------

    def start(self, job_id, slot):
        if self.m.member:
            raise Refused(2, f"this is the rig's {self.m.role}; jobs run on its client")
        if not isinstance(job_id, str) or not NAME_RE.match(job_id):
            raise Refused(2, f"bad job id {job_id!r}")
        if not isinstance(slot, int) or not 0 <= slot < self.m.slots:
            raise Refused(2, f"no slot {slot!r} (slots 0..{self.m.slots - 1})")
        if self.state != "ready":
            raise Refused(EXIT_BUSY, f"machine is {self.state}")
        spec = validate(self.blobs.get_json("jobs", f"{job_id}/spec.json"), job_id, self.m)
        status = self.blobs.get_json("jobs", f"{job_id}/status.json")
        if status and status.get("state") != "queued":
            raise Refused(2, f"job {job_id} is {status.get('state')} already")
        tree = os.path.join(SRC, spec["label"])
        if not os.path.isdir(os.path.join(tree, spec["workdir"])):
            raise Refused(2, f"no {os.path.join(tree, spec['workdir'])}: sync the tree first")
        with self.lock:
            if slot in self.jobs:
                raise Refused(EXIT_BUSY, f"slot {slot} runs {self.jobs[slot].id}")
            if self.state != "ready":
                raise Refused(EXIT_BUSY, f"machine is {self.state}")
            # The CLI holds the slot with the job's lease id while it copies
            # the tree; acquiring with the same id takes the lease over.
            lease = spec["lease_id"] or str(uuid.uuid4())
            name = f"{self.m.name}/{slot}"
            self.blobs.put("slots", name, b"", if_none_match=True)
            if not self.blobs.lease_acquire("slots", name, self.m.lease_seconds, lease):
                raise Refused(EXIT_BUSY, f"slot {slot} is leased")
            job = Job(self, job_id, slot, spec, lease)
            self.jobs[slot] = job
        try:
            self.blobs.set_metadata("slots", name, {"job": job_id, "owner": spec["owner"], "label": spec["label"],
                                                    "since": job.started}, lease=lease)
            open(job.log_path, "ab").close()
            os.chmod(job.log_path, 0o644)
            self.blobs.append_create("jobs", f"{job_id}/log")
            job.status("starting")
            job.save()
        except Exception:
            self.release(job)
            raise
        self.touch()
        threading.Thread(target=job.run, args=(False,), name=job_id, daemon=True).start()
        self.record()
        return {"job": job_id, "slot": slot, "unit": job.unit, "machine": self.m.name}

    def cancel(self, job_id):
        for job in list(self.jobs.values()):
            if job.id == job_id:
                job.stop("cancelled (wafi-job cancel)")
                return {"job": job_id, "stopping": True}
        raise Refused(1, f"no job {job_id!r} runs here")

    def release(self, job):
        name = f"{self.m.name}/{job.slot}"
        try:
            self.blobs.set_metadata("slots", name, {}, lease=job.lease)
        except blob.HttpError:
            pass
        try:
            self.blobs.lease_release("slots", name, job.lease)
        except blob.HttpError as e:
            say(f"{job.id}: lease release: {e}")
        with self.lock:
            if self.jobs.get(job.slot) is job:
                del self.jobs[job.slot]
        try:
            os.unlink(os.path.join(STATE_DIR, "jobs", job.id + ".json"))
        except FileNotFoundError:
            pass
        self.last_job_end = now()
        self.touch()
        try:
            self.record()
        except blob.HttpError as e:
            say(f"record: {e}")

    def recover(self):
        """Jobs that ran when the supervisor (not the machine) restarted."""
        d = os.path.join(STATE_DIR, "jobs")
        for f in sorted(os.listdir(d)):
            if not f.endswith(".json"):
                continue
            with open(os.path.join(d, f)) as fh:
                s = json.load(fh)
            job = Job(self, s["id"], s["slot"], s["spec"], s["lease"], s["unit"], s["log_offset"], s["started"])
            name = f"{self.m.name}/{job.slot}"
            if not self.blobs.lease_acquire("slots", name, self.m.lease_seconds, job.lease):
                say(f"{job.id}: slot {job.slot} leased by someone else; stopping the job")
                subprocess.run(["systemctl", "stop", job.unit], capture_output=True)
                job.status("failed", ended=now(), reason="the supervisor restarted and lost the slot")
                os.unlink(os.path.join(d, f))
                continue
            self.jobs[job.slot] = job
            job.note("the supervisor restarted; following the job again")
            threading.Thread(target=job.run, args=(True,), name=job.id, daemon=True).start()

    def renew(self):
        for job in list(self.jobs.values()):
            name = f"{self.m.name}/{job.slot}"
            try:
                if not self.blobs.lease_renew("slots", name, job.lease):
                    # Expired (storage unreachable for a minute): take it again.
                    if not self.blobs.lease_acquire("slots", name, self.m.lease_seconds, job.lease):
                        say(f"{job.id}: slot {job.slot} lost to another lease")
            except blob.HttpError as e:
                say(f"{job.id}: lease renew: {e}")

    # Target directories and dependency bundles -----------------------------

    def trim_targets(self, job, limit=0.6):
        """When /mnt is fuller than the limit, removes the least recently used
        labels' target directories that no job uses; marks this job's label
        as used now."""
        target = os.path.join(TARGET, job.spec["label"])
        os.makedirs(target, exist_ok=True)
        shutil.chown(target, JOB_USER, JOB_USER)
        os.utime(target)

        def used():
            st = os.statvfs(TARGET)
            return 1 - st.f_bavail / st.f_blocks

        if used() <= limit:
            return
        busy = {j.spec["label"] for j in list(self.jobs.values())}
        old = sorted((os.path.getmtime(os.path.join(TARGET, d)), d) for d in os.listdir(TARGET) if d not in busy)
        for _, label in old:
            shutil.rmtree(os.path.join(TARGET, label), ignore_errors=True)
            job.note(f"/mnt is more than {limit:.0%} full: removed the target directory of {label}")
            if used() <= limit:
                return


    def as_job_user(self, tree, *cmd):
        home = pwd.getpwnam(JOB_USER).pw_dir
        env = {"HOME": home, "PATH": f"{home}/.cargo/bin:/usr/local/bin:/usr/bin:/bin"}
        return run([RUNUSER, "-u", JOB_USER, "--", *cmd], cwd=tree, env=env)

    def bundle_key(self, job, profile):
        """cache/deps/<profile>-<key>.tar.zst: key = SHA-256 of Cargo.lock, the
        compiler (rustc -vV) and the profile."""
        with open(os.path.join(job.tree, "Cargo.lock"), "rb") as f:
            lock = f.read()
        rustc = self.as_job_user(job.tree, "rustc", "-vV").encode()
        digest = hashlib.sha256(lock + b"\0" + rustc + b"\0" + profile.encode()).hexdigest()[:32]
        return f"deps/{profile}-{digest}.tar.zst"

    def has_rust(self, job):
        """Bundles need Rust (not on a rig) and a Cargo project."""
        home = pwd.getpwnam(JOB_USER).pw_dir
        return os.path.exists(f"{home}/.cargo/bin/rustc") and os.path.exists(os.path.join(job.tree, "Cargo.lock"))

    def restore_bundle(self, job, profile):
        target = os.path.join(TARGET, job.spec["label"], profile)
        if os.path.isdir(target) or not self.has_rust(job):
            return  # warm, or nothing to restore
        key = self.bundle_key(job, profile)
        path = os.path.join(CACHE, f"get-{job.id}-{profile}.tar.zst")
        t = time.time()
        try:
            if not self.blobs.download_file("cache", key, path):
                job.note(f"dependency bundle {profile}: none for this Cargo.lock and compiler ({key})")
                return
            size = os.path.getsize(path)
            home = pwd.getpwnam(JOB_USER).pw_dir
            roots = {"cargo-home/": os.path.join(home, ".cargo"), "target/": os.path.join(TARGET, job.spec["label"])}
            with self.bundle_lock:
                extract_bundle(path, roots)
            for root in roots.values():
                subprocess.run(["chown", "-R", f"{JOB_USER}:{JOB_USER}", root], check=True)
            job.note(f"dependency bundle {profile}: restored {key} ({size >> 20} MiB, {time.time() - t:.0f} s)")
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def save_bundle(self, job, profile):
        target = os.path.join(TARGET, job.spec["label"])
        if not os.path.isdir(os.path.join(target, profile)) or not self.has_rust(job):
            return
        key = self.bundle_key(job, profile)
        if self.blobs.exists("cache", key):
            return
        meta = json.loads(self.as_job_user(job.tree, "cargo", "metadata", "--no-deps", "--offline",
                                           "--format-version", "1"))
        workspace = {p["name"].replace("-", "_") for p in meta["packages"]}
        path = os.path.join(CACHE, f"put-{job.id}-{profile}.tar.zst")
        t = time.time()
        try:
            home = pwd.getpwnam(JOB_USER).pw_dir
            with self.bundle_lock:
                n = make_bundle(path, os.path.join(home, ".cargo"), target, profile, workspace)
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
        if time.time() - self.last_activity < self.m.idle_minutes * 60:
            return
        say(f"idle for {self.m.idle_minutes:g} minutes: deleting the machine")
        with self.lock:
            if self.jobs:
                return
            self.state = "deleting"
        self.delete_machine()

    def delete_machine(self):
        try:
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
        for job in list(self.jobs.values()):
            job.note("Spot eviction notice: the machine goes away within 30 seconds")
        try:
            self.record("evicted")
        except blob.HttpError as e:
            say(f"record: {e}")
        # The job threads mark their jobs evicted and upload their logs.
        for job in list(self.jobs.values()):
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
        last = {"renew": 0.0, "record": time.time(), "events": 0.0, "idle": 0.0}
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
            if t - last["renew"] >= max(5, self.m.lease_seconds // 3):
                last["renew"] = t
                self.renew()
            if t - last["record"] >= 60 and self.state in ("ready",):
                last["record"] = t
                try:
                    self.record()
                except blob.HttpError as e:
                    say(f"record: {e}")
            if t - last["idle"] >= 15:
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


class Control(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def serve(sup):
    os.makedirs(os.path.dirname(SOCKET), mode=0o700, exist_ok=True)
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                req = json.loads(self.rfile.readline(1 << 16))
                op = req.get("op")
                if op != "status":
                    sup.touch()
                if op == "start":
                    out = sup.start(req.get("job"), req.get("slot"))
                elif op == "cancel":
                    out = sup.cancel(req.get("job"))
                elif op == "ping":
                    out = {"machine": sup.m.name, "state": sup.state}
                elif op == "status":
                    out = {"machine": sup.m.name, "class": sup.m.cls, "role": sup.m.role, "state": sup.state,
                           "slots": {str(n): (sup.jobs[n].id if n in sup.jobs else None)
                                     for n in range(0 if sup.m.member else sup.m.slots)},
                           "idle_seconds": int(time.time() - sup.last_activity), "supervisor": VERSION}
                else:
                    raise Refused(2, f"unknown request {op!r}")
                resp = {"code": 0, "out": out}
            except Refused as e:
                resp = {"code": e.code, "error": str(e)}
            except Exception as e:  # noqa: BLE001
                say(traceback.format_exc())
                resp = {"code": 1, "error": f"{type(e).__name__}: {e}"}
            self.wfile.write((json.dumps(resp) + "\n").encode())

    server = Control(SOCKET, Handler)
    os.chmod(SOCKET, 0o600)
    threading.Thread(target=server.serve_forever, name="control", daemon=True).start()


def prepare_dirs():
    for d in (STATE_DIR, os.path.join(STATE_DIR, "jobs")):
        os.makedirs(d, mode=0o700, exist_ok=True)
    os.makedirs(LOG_DIR, mode=0o755, exist_ok=True)
    for d in (SRC, TARGET, TMP, WORK_SRC, WORK_TARGET):
        os.makedirs(d, exist_ok=True)
        shutil.chown(d, JOB_USER, JOB_USER)
    os.makedirs(CACHE, mode=0o700, exist_ok=True)


def update_toolchain():
    """The image's toolchains to today's (a minute at most; a failure is
    only logged)."""
    home = pwd.getpwnam(JOB_USER).pw_dir
    try:
        subprocess.run([RUNUSER, "-u", JOB_USER, "--", f"{home}/.cargo/bin/rustup", "update", "--no-self-update"],
                       env={"HOME": home, "PATH": f"{home}/.cargo/bin:/usr/bin:/bin"}, capture_output=True,
                       timeout=600, check=True)
        say("toolchains: " + run([RUNUSER, "-u", JOB_USER, "--", f"{home}/.cargo/bin/rustc", "--version"],
                                 env={"HOME": home}).strip())
    except Exception as e:  # noqa: BLE001
        say(f"toolchain update failed: {e}")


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
        if os.environ.get("WAFI_MACHINE_UPDATE_TOOLCHAIN", "1") == "1":
            update_toolchain()
        sup.register()
        sup.recover()
    serve(sup)
    sup.loop()


if __name__ == "__main__":
    main()
