"""scripts/dev/machine: the command line (docs/development/machines.md,
"Command reference").

Exit codes: 0 success; 1 the job or a check failed; 2 usage or
configuration error; 3 the machines are unavailable (storage, Azure,
capacity, quota); 130 interrupted (a followed job goes on).
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import socket
import subprocess
import sys
import time
import uuid

from . import account, alloc, azcli, config, cost, doctor, jobs, leaks, records, source
from .azcli import AzError, Unavailable
from .config import PRIORITIES, ConfigError
from .storage import NotFound

EXIT_OK, EXIT_FAILED, EXIT_USAGE, EXIT_UNAVAILABLE, EXIT_INTERRUPTED = 0, 1, 2, 3, 130
RESULTS_ROOT = os.path.expanduser("~/wafi-work/machines")


class UsageError(Exception):
    pass


def say(msg: str) -> None:
    print(f"machine: {msg}", file=sys.stderr, flush=True)


def emit(args, data, text: str | None = None) -> None:
    if args.json:
        print(json.dumps(data, indent=2, default=str))
    elif text is not None:
        print(text)


def label_of(tree: str) -> str:
    """The worktree's directory name, made safe for paths and metadata."""
    name = re.sub(r"[^a-z0-9._-]+", "-", os.path.basename(os.path.abspath(tree)).lower()).strip("-.")
    return name[:40] or "tree"


def check_label(label: str) -> str:
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,39}", label):
        raise UsageError(f"--label {label!r}: 1-40 lower-case letters, digits, '.', '_' or '-'")
    return label


def git(tree: str, *args: str) -> str:
    p = subprocess.run(["git", "-C", tree, *args], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else ""


def find_tree(arg: str | None) -> str:
    if arg:
        if not os.path.isdir(arg):
            raise UsageError(f"--tree {arg}: not a directory")
        return os.path.abspath(arg)
    top = git(os.getcwd(), "rev-parse", "--show-toplevel")
    if not top:
        raise UsageError("not inside a git worktree: run from the worktree or give --tree DIR")
    return top


def parse_duration(s: str) -> int:
    m = re.fullmatch(r"(\d+)([smhd]?)", s.strip())
    if not m:
        raise UsageError(f"--timeout {s!r}: a number with s, m, h or d (90m, 2h)")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def owner_of(label: str) -> str:
    return os.environ.get("WAFI_OWNER") or f"{socket.gethostname()}/{label}"


def use_account(inv) -> None:
    """Every az call from here on names the machines' subscription."""
    if not inv.subscription:
        raise UsageError(f"no Azure subscription for the machines: {account.missing_fix()}")
    azcli.SUBSCRIPTION = inv.subscription


def services(inv, threads: bool = True) -> jobs.Services:
    from .cloud import AzCloud
    from .storage import AzBlobStore
    use_account(inv)
    return jobs.Services(inv, AzBlobStore(inv.storage_account), AzCloud(inv, say), say=say, threads=threads)


# ---------------------------------------------------------------- run, submit

def build_spec(args, inv) -> tuple[jobs.JobSpec, str]:
    if args.klass not in inv.classes:
        raise UsageError(f"--class {args.klass!r}: one of {', '.join(inv.classes)}")
    spec_c = inv.classes[args.klass]
    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        raise UsageError("no command: machine run --class C -- CMD...")
    if args.cpu and args.cpu not in spec_c.sizes_by_cpu:
        raise UsageError(f"--cpu {args.cpu!r}: the {args.klass} class has "
                         f"{', '.join(spec_c.sizes_by_cpu) or 'no CPU choice'}")
    tree = find_tree(args.tree)
    label = check_label(args.label) if args.label else label_of(tree)
    env = {}
    for kv in args.env or []:
        k, sep, v = kv.partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
            raise UsageError(f"--env {kv!r}: NAME=VALUE")
        env[k] = v
    cache = args.cache if args.cache is not None else list(spec_c.cache)
    for c in cache:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", c):
            raise UsageError(f"--cache {c!r}: a Cargo profile name (release, dev, ...)")
    for r in args.results or []:
        if os.path.isabs(r) or ".." in r.split("/"):
            raise UsageError(f"--results {r!r}: a path relative to the worktree")
    if args.timeout:
        timeout = parse_duration(args.timeout)
    elif spec_c.max_hours:
        timeout = int(spec_c.max_hours * 3600)
    else:
        timeout = jobs.DEFAULT_TIMEOUT_S
    dirty = bool(git(tree, "status", "--porcelain"))
    persist = []
    for kv in args.persist or []:
        name, sep, path = kv.partition("=")
        if not sep or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", name) or not path \
                or os.path.isabs(path) or ".." in path.split("/"):
            raise UsageError(f"--persist {kv!r}: NAME=PATH, PATH relative to the worktree")
        persist.append({"name": name, "path": path.rstrip("/")})
    privileged = args.privileged or needs_privileges(cmd)
    image = config.trial_image(args.image) if args.image else spec_c.image
    testdata = parse_testdata(args.testdata)
    spec = jobs.JobSpec(id=records.new_job_id(), klass=args.klass, label=label, owner=owner_of(label),
                        priority=args.priority, command=cmd, env=env, commit=git(tree, "rev-parse", "HEAD"),
                        dirty=dirty, cpu=args.cpu or "", timeout_seconds=timeout, results=list(args.results or []),
                        cache=cache, privileged=privileged, image=image, testdata=testdata,
                        down=spec_c.down if args.down is None else args.down, persist=persist)
    return spec, tree


def parse_testdata(arg: str | None) -> list[str]:
    if not arg:
        return []
    known = config.testdata_suites()
    names = [x.strip() for x in arg.split(",") if x.strip()]
    for n in names:
        if n not in known:
            raise UsageError(f"--testdata {n!r}: one of {', '.join(known)}")
    return list(dict.fromkeys(names))


# gate.sh's steps; with none it runs them all (scripts/test/gate.sh).
GATE_ALL_STEPS = ("test", "suites", "crs", "e2e", "clippy", "fmt")


def needs_privileges(cmd: list[str]) -> bool:
    """The gate's e2e step loads XDP programs, makes network namespaces,
    uses kTLS and Docker: a gate.sh command with that step (or with no
    step: all of them) runs privileged."""
    if not cmd or not cmd[0].endswith("scripts/test/gate.sh"):
        return False
    steps = cmd[1:] or GATE_ALL_STEPS
    return "e2e" in steps


def github_fallback(args, spec: jobs.JobSpec, tree: str, reason: str) -> int:
    """The gate on GitHub instead: the tree's HEAD pushed to ci/<label>
    and ci.yml run there by hand."""
    branch = f"ci/{spec.label}"
    say(f"machines unavailable ({reason}): running the gate on GitHub instead "
        f"(ci.yml on {branch}: the whole gate, not `{' '.join(spec.command)}`)")
    if spec.dirty:
        say("uncommitted changes are NOT in the GitHub run: it tests the commit " + (spec.commit[:12] or "HEAD"))
    head = spec.commit
    # ci/<label> is this worktree's own scratch branch, so it is replaced.
    p = subprocess.run(["git", "-C", tree, "push", "--force", "origin", f"HEAD:refs/heads/{branch}"],
                       capture_output=True, text=True)
    if p.returncode != 0:
        say(f"git push {branch} failed: {p.stderr.strip()}")
        return EXIT_UNAVAILABLE
    started = time.time()
    p = subprocess.run(["gh", "workflow", "run", "ci.yml", "--ref", branch], capture_output=True, text=True, cwd=tree)
    if p.returncode != 0:
        say(f"gh workflow run failed: {p.stderr.strip()}")
        return EXIT_UNAVAILABLE
    run = None
    for _ in range(30):
        time.sleep(4)
        out = subprocess.run(["gh", "run", "list", "--workflow", "ci.yml", "--branch", branch, "--limit", "5",
                              "--json", "databaseId,url,headSha,createdAt,event"],
                             capture_output=True, text=True, cwd=tree).stdout
        for r in json.loads(out or "[]"):
            if r["event"] == "workflow_dispatch" and r["headSha"] == head and \
                    records.parse_time(r["createdAt"]) >= started - 60:
                run = r
                break
        if run:
            break
    if not run:
        say(f"the run on {branch} did not appear; see: gh run list --workflow ci.yml --branch {branch}")
        return EXIT_UNAVAILABLE
    say(f"GitHub run {run['url']}")
    p = subprocess.run(["gh", "run", "watch", str(run["databaseId"]), "--exit-status", "--interval", "30"],
                       cwd=tree, stdout=sys.stderr if args.json else None)
    code = EXIT_OK if p.returncode == 0 else EXIT_FAILED
    emit(args, {"fallback": "github", "branch": branch, "run": run["url"], "commit": head,
                "ok": code == EXIT_OK})
    return code


def cmd_submit(args, inv, follow: bool) -> int:
    spec, tree = build_spec(args, inv)
    if args.fallback and not (spec.priority == "gate" or spec.command[0].endswith("scripts/test/gate.sh")):
        raise UsageError("--fallback github is for gate jobs (--priority gate or scripts/test/gate.sh)")
    try:
        src = source.pack(tree)
    except source.SourceError as e:
        raise UsageError(f"the source of {tree}: {e}") from None
    spec.source = src.spec(spec.id)
    svc = services(inv)
    say(f"job {spec.id}: {spec.klass}, label {spec.label}, priority {spec.priority}; source: "
        f"{src.base[:12]} + {src.patch_bytes >> 10} KiB of changes + {src.files} untracked file(s) "
        f"({len(src.archive) >> 10} KiB)")
    try:
        jobs.submit(svc, spec, src.archive)
    except Unavailable as e:
        if args.fallback == "github":
            return github_fallback(args, spec, tree, str(e))
        raise
    if not follow:
        emit(args, {"job": spec.id, "machine": spec.machine, "slot": spec.slot}, spec.id)
        return EXIT_OK
    return follow_job(args, svc, spec)


def follow_job(args, svc, spec: jobs.JobSpec) -> int:
    out = sys.stderr.buffer if args.json else sys.stdout.buffer
    job_id = spec.id
    resubmitted = None
    try:
        while True:
            st = jobs.follow(svc, job_id, out=out)
            if st.get("state") == "evicted" and resubmitted is None:
                # The same source: the first job's archive stays in storage.
                new = dataclasses.replace(spec, id=records.new_job_id(svc.clock()), lease_id=str(uuid.uuid4()),
                                          machine="", slot=-1, created=records.iso(svc.clock()),
                                          resubmit_of=job_id)
                svc.say(f"job {job_id} was evicted (Spot): resubmitting it once, as job {new.id}")
                jobs.submit(svc, new, None)
                resubmitted = job_id = new.id
                continue
            break
    except KeyboardInterrupt:
        if getattr(args, "cancel_on_exit", False):
            svc.say(f"cancelling job {job_id}")
            st = jobs.cancel(svc, job_id)
            emit(args, {"job": job_id, **st})
            return EXIT_INTERRUPTED
        svc.say(f"detached; job {job_id} goes on. Reattach: scripts/dev/machine logs -f {job_id}")
        return EXIT_INTERRUPTED
    state = st.get("state")
    ok = state == "succeeded"
    svc.say(f"job {job_id}: {state}" + (f" (exit {st.get('exit_code')})" if st.get("exit_code") is not None else "")
        + (f": {st['reason']}" if st.get("reason") else ""))
    emit(args, {"job": job_id, "resubmit_of": spec.id if resubmitted else None, **st})
    return EXIT_OK if ok else EXIT_FAILED


# ---------------------------------------------------------------- status, logs, fetch, cancel

def cmd_status(args, inv) -> int:
    svc = services(inv, threads=False)
    if args.id:
        st = jobs.read_status(svc, args.id)
        spec = jobs.read_spec(svc, args.id)
        data = {"job": args.id, **st, "class": spec.klass, "label": spec.label, "owner": spec.owner,
                "command": spec.command, "commit": spec.commit}
        text = "\n".join(f"{k}: {v}" for k, v in data.items())
        emit(args, data, text)
        return EXIT_OK
    now = time.time()
    prefixes = [time.strftime("%Y%m%d", time.gmtime(now - d * 86400)) for d in range(args.days)]
    rows = {}
    for p in prefixes:
        for b in svc.store.list("jobs", prefix=p):
            jid, _, leaf = b.name.partition("/")
            row = rows.setdefault(jid, {"job": jid})
            if leaf == "spec.json":
                row.update({k: b.metadata.get(k, "") for k in ("owner", "label", "class", "priority", "created")})
            elif leaf == "status.json":
                row["state"] = b.metadata.get("state", "")
    me = None if args.all else (os.environ.get("WAFI_OWNER") or owner_of(label_of(find_tree(None))))
    out = [r for r in sorted(rows.values(), key=lambda r: r["job"], reverse=True)
           if "owner" in r and (me is None or r["owner"] == me)]
    for r in out:
        if not r.get("state"):
            try:
                r["state"] = jobs.read_status(svc, r["job"]).get("state", "?")
            except jobs.JobError:
                r["state"] = "?"
    text = "\n".join(f"{r['job']}  {r.get('state', '?'):<10} {r.get('class', ''):<6} {r.get('label', '')}"
                     f"  {r.get('owner', '')}" for r in out) or "no jobs"
    emit(args, out, text)
    return EXIT_OK


def cmd_logs(args, inv) -> int:
    svc = services(inv, threads=False)
    if args.follow:
        out = sys.stderr.buffer if args.json else sys.stdout.buffer
        try:
            st = jobs.follow(svc, args.id, out=out)
        except KeyboardInterrupt:
            return EXIT_INTERRUPTED
        emit(args, {"job": args.id, **st})
        return EXIT_OK if st.get("state") == "succeeded" else EXIT_FAILED
    data = jobs.read_log(svc, args.id, 0)
    jobs.read_status(svc, args.id)  # an unknown id is an error, not an empty log
    if args.json:
        emit(args, {"job": args.id, "log": data.decode("utf-8", "replace")})
    else:
        sys.stdout.buffer.write(data)
    return EXIT_OK


def cmd_fetch(args, inv) -> int:
    svc = services(inv, threads=False)
    st = jobs.read_status(svc, args.id)
    dest = os.path.abspath(args.dest or os.path.join(RESULTS_ROOT, args.id))
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, "log"), "wb") as f:
        f.write(jobs.read_log(svc, args.id, 0))
    with open(os.path.join(dest, "status.json"), "w") as f:
        json.dump(st, f, indent=2)
    results = False
    try:
        data = svc.store.get("jobs", f"{args.id}/results.tar.zst")
        tar = os.path.join(dest, "results.tar.zst")
        with open(tar, "wb") as f:
            f.write(data)
        p = subprocess.run(["tar", "--zstd", "-xf", tar, "-C", dest], capture_output=True, text=True)
        if p.returncode != 0:
            raise jobs.JobError(f"unpacking {tar}: {p.stderr.strip()}")
        os.unlink(tar)
        results = True
    except NotFound:
        pass
    emit(args, {"job": args.id, "path": dest, "results": results, "state": st.get("state")},
         f"{dest}{'' if results else ' (log and status only: the job left no results)'}")
    return EXIT_OK


def cmd_cancel(args, inv) -> int:
    svc = services(inv, threads=False)
    st = jobs.cancel(svc, args.id)
    emit(args, {"job": args.id, **st}, f"job {args.id}: {st.get('state')}")
    return EXIT_OK if st.get("state") in jobs.TERMINAL else EXIT_FAILED


# ---------------------------------------------------------------- machines

def cmd_list(args, inv) -> int:
    svc = services(inv, threads=False)
    snap, infos = records.read_snapshot(svc.store, inv)
    now = time.time()
    machines = []
    for m in sorted(snap.machines, key=lambda m: m.name):
        info = infos[m.name]
        slots = sorted((s for s in snap.slots if s.machine == m.name), key=lambda s: s.index)
        machines.append({"name": m.name, "class": m.klass, "state": m.state, "size": m.size, "cpu": m.cpu,
                         "private_ip": info.private_ip, "labels": list(m.labels),
                         "heartbeat_age_s": int(now - m.heartbeat) if m.heartbeat else None,
                         "slots": [{"slot": s.index, "busy": s.leased, "job": s.job if s.leased else "",
                                    "owner": s.owner if s.leased else "", "label": s.label if s.leased else ""}
                                   for s in slots]})
    tickets = [{"ticket": t.name, "class": t.klass, "priority": t.priority, "owner": t.owner,
                "waiting_s": int(now - t.created), "live": t.live}
               for t in sorted(snap.tickets, key=lambda t: (alloc.rank(t.priority), t.created))]
    lines = []
    for m in machines:
        lines.append(f"{m['name']:<16} {m['state']:<9} {m['size']:<20} {m['private_ip'] or '-':<12} "
                     f"warm: {','.join(m['labels']) or '-'}")
        for s in m["slots"]:
            lines.append(f"  slot {s['slot']}: " + (f"{s['job']} {s['label']} ({s['owner']})" if s["busy"] else "free"))
    if not machines:
        lines.append("no machines")
    for t in tickets:
        lines.append(f"waiting: {t['class']} {t['priority']} {t['owner']} for {t['waiting_s']} s"
                     + ("" if t["live"] else " (abandoned)"))
    emit(args, {"machines": machines, "tickets": tickets}, "\n".join(lines))
    return EXIT_OK


def cmd_up(args, inv) -> int:
    if args.klass not in inv.classes:
        raise UsageError(f"class {args.klass!r}: one of {', '.join(inv.classes)}")
    spec_c = inv.classes[args.klass]
    if args.cpu and args.cpu not in spec_c.sizes_by_cpu:
        raise UsageError(f"--cpu {args.cpu!r}: the {args.klass} class has {', '.join(spec_c.sizes_by_cpu) or 'no CPU choice'}")
    svc = services(inv, threads=False)
    no_capacity: set[str] = set()
    while True:
        snap, infos = records.read_snapshot(svc.store, inv)
        active = [m for m in snap.machines if m.klass == args.klass and m.state in alloc.ACTIVE_STATES]
        if len(active) >= spec_c.max:
            raise Unavailable(f"the {args.klass} class already has its {spec_c.max} machines: "
                              f"{', '.join(m.name for m in active)}")
        d = alloc.creation(inv, args.klass, args.cpu,
                           dataclasses.replace(jobs.with_azure(svc, snap, args.klass, infos),
                                               no_capacity=frozenset(no_capacity)))
        if isinstance(d, alloc.Unavailable):
            raise Unavailable(d.reason)
        made = jobs.make_machine(svc, d, owner_of(label_of(os.getcwd())), "up")
        if made.ok:
            emit(args, {"machine": d.machine, "state": "ready"}, f"{d.machine} is ready")
            return EXIT_OK
        no_capacity |= made.no_capacity


def cmd_down(args, inv) -> int:
    svc = services(inv, threads=False)
    snap, _ = records.read_snapshot(svc.store, inv)
    busy = [s for s in snap.slots if s.machine == args.machine and s.leased]
    if busy and not args.force:
        raise UsageError(f"{args.machine} runs {', '.join(s.job for s in busy)}: "
                         "cancel them first, or --force to delete it anyway")
    say(f"deleting {args.machine}")
    svc.cloud.delete_machine(args.machine)
    emit(args, {"machine": args.machine, "deleted": True}, f"{args.machine} deleted")
    return EXIT_OK


def cmd_image(args, inv) -> int:
    """The container images jobs run in, as infra/machines.toml pins them."""
    rows = []
    for spec in inv.classes.values():
        rows.append({"class": spec.name, "image": spec.image})
        rows += [{"class": f"{spec.name} --cpu {cpu}", "image": ref} for cpu, ref in spec.images_by_cpu.items()]
    width = max(len(r["class"]) for r in rows)
    emit(args, {"classes": rows},
         "\n".join(f"{r['class']:<{width}}  {r['image']}" for r in rows))
    return EXIT_OK


def cmd_gc(args, inv) -> int:
    """infra/machines/vms.py reap (the reaper's rules), then the tickets
    whose waiter is gone."""
    svc = services(inv, threads=False)
    if args.azure:
        findings = leaks.run(inv)
        emit(args, {"findings": findings}, "\n".join(findings) or "nothing of the machines outside "
             f"{inv.resource_group}, and Defender off on all of their resources")
        return EXIT_FAILED if findings else EXIT_OK
    code, lines = svc.cloud.reap(args.dry_run)
    snap, _ = records.read_snapshot(svc.store, inv)
    tickets = alloc.stale_tickets(snap.tickets, time.time(), inv.lease_seconds)
    for t in tickets:
        if not args.dry_run:
            svc.store.delete("tickets", t.name)
        lines.append(f"{'would delete' if args.dry_run else 'deleted'} abandoned ticket {t.name}")
    emit(args, {"dry_run": args.dry_run, "reap_exit_code": code, "actions": lines},
         "\n".join(lines) or "nothing to do")
    return EXIT_OK if code == 0 else EXIT_FAILED


def cmd_cost(args, inv) -> int:
    """Machine-hours and their Spot price per class and owner for a month,
    from the usage ledger; --prices prints a fresh [prices] table."""
    if args.prices:
        table = cost.prices_toml(cost.fetch_prices(inv), time.strftime("%Y-%m-%d", time.gmtime()))
        emit(args, {"toml": table}, table)
        return EXIT_OK
    month = args.month or cost.month_of(time.time())
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month):
        raise UsageError(f"--month {month!r}: YYYY-MM")
    svc = services(inv, threads=False)
    _, infos = records.read_snapshot(svc.store, inv)
    entries = cost.refresh(svc.store, cost.read(svc.store, month), infos)
    rep = cost.report(inv, entries, month)
    lines = [f"{month}: {rep['hours']:.1f} machine-hours of a cap of {rep['cap_hours']}, US$ {rep['usd']:.2f}"]
    lines += [f"  {r['class']:<6} {r['owner']:<32} {r['machines']:>3} machines {r['hours']:>8.1f} h  US$ {r['usd']:>8.2f}"
              for r in rep["rows"]]
    lines.append(f"Spot prices of {rep['prices']['date'] or '?'} ({rep['prices']['source'] or 'no source'})")
    if rep["missing_prices"]:
        lines.append(f"no price for {', '.join(rep['missing_prices'])}: counted as US$ 0")
    emit(args, rep, "\n".join(lines))
    return EXIT_OK


def cmd_doctor(args, inv) -> int:
    from .storage import AzBlobStore
    checks = doctor.run(inv, AzBlobStore(inv.storage_account, timeout=30))
    ok = all(c.ok or c.optional for c in checks)
    lines = []
    for c in checks:
        mark = "ok  " if c.ok else ("warn" if c.optional else "FAIL")
        lines.append(f"{mark} {c.name}" + (f": {c.detail}" if c.detail else ""))
        if not c.ok and c.fix:
            lines.append(f"     fix: {c.fix}")
    lines.append("tier B (machines) is ready" if ok else
                 "tier B is not ready: fix the above, or use tier A (gh workflow run ci.yml --ref <branch>)")
    emit(args, {"ok": ok, "checks": [c.as_dict() for c in checks]}, "\n".join(lines))
    return EXIT_OK if ok else EXIT_FAILED


# ---------------------------------------------------------------- parser

def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(add_help=False)
    top.add_argument("--json", action="store_true", help="machine-readable output on stdout")
    # Accepted after the command too; SUPPRESS keeps a --json given before it.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                        help="machine-readable output on stdout")
    p = argparse.ArgumentParser(prog="scripts/dev/machine", parents=[top],
                                description="Build, measurement and fuzzing machines "
                                            "(docs/development/machines.md).")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    def job_args(sp):
        sp.add_argument("--class", dest="klass", required=True, help="build, quiet, rig or fuzz")
        sp.add_argument("--label", help="worktree label (default: the worktree's directory name)")
        sp.add_argument("--priority", choices=PRIORITIES, default="interactive")
        sp.add_argument("--cpu", help="CPU family of a quiet machine (icelake, zen4, cobalt)")
        sp.add_argument("--timeout", help="stop the job after this long (90m, 2h; default: the class's "
                                          "max_hours, else 4h)")
        sp.add_argument("--results", action="append", metavar="PATH",
                        help="a path (relative to the worktree) to keep as the job's results")
        sp.add_argument("--env", action="append", metavar="NAME=VALUE", help="environment of the job")
        sp.add_argument("--down", action=argparse.BooleanOptionalAction, default=None,
                        help="the machine deletes itself when the job ends and nothing else runs on it "
                             "(default: the class's `down`: on for quiet, rig and fuzz)")
        sp.add_argument("--privileged", action="store_true",
                        help="run with the machine's privileges (XDP, network namespaces, kTLS, Docker); "
                             "automatic for scripts/test/gate.sh with its e2e step")
        sp.add_argument("--image", metavar="REF",
                        help="run in this image instead of the class's (an unpinned tag to try; "
                             "only ghcr.io/huangyingting/ images)")
        sp.add_argument("--testdata", metavar="SUITE[,SUITE...]",
                        help="the test data suites the job needs (names of scripts/test/testdata/fetch.sh)")
        sp.add_argument("--cache", action="append", metavar="PROFILE",
                        help="Cargo profile whose dependency bundle to restore and save (default: the class's "
                             "`cache`: gate for build, release for the others)")
        sp.add_argument("--persist", action="append", metavar="NAME=PATH",
                        help="a directory of the tree kept in storage across machines: restored before the job, "
                             "saved when its command ran to its end, whatever its exit code "
                             "(e.g. fuzz-corpus=fuzz/corpus)")
        sp.add_argument("--tree", help="the worktree whose state the job runs (default: the one around the current directory)")
        sp.add_argument("--fallback", choices=["github"],
                        help="when no machine is available, run the gate on GitHub (gate jobs only)")
        sp.add_argument("command", nargs=argparse.REMAINDER, help="-- CMD...")

    sp = sub.add_parser("run", parents=[common], help="submit a job and follow its log")
    job_args(sp)
    sp.add_argument("--cancel-on-exit", action="store_true", help="Ctrl-C cancels the job instead of detaching")
    sp = sub.add_parser("submit", parents=[common], help="submit a job; prints its id")
    job_args(sp)
    sp = sub.add_parser("status", parents=[common], help="one job, or your recent jobs")
    sp.add_argument("id", nargs="?")
    sp.add_argument("--all", action="store_true", help="everyone's jobs")
    sp.add_argument("--days", type=int, default=2, help="how far back to list (default 2)")
    sp = sub.add_parser("logs", parents=[common], help="a job's log")
    sp.add_argument("-f", "--follow", action="store_true", help="follow until the job ends")
    sp.add_argument("id")
    sp = sub.add_parser("fetch", parents=[common], help="download a job's results")
    sp.add_argument("id")
    sp.add_argument("--dest", help=f"directory (default {RESULTS_ROOT}/ID)")
    sp = sub.add_parser("cancel", parents=[common], help="stop a job")
    sp.add_argument("id")
    sub.add_parser("list", parents=[common], help="machines, their slots and jobs, and waiting requests")
    sp = sub.add_parser("up", parents=[common], help="create a machine ahead of time")
    sp.add_argument("klass", metavar="CLASS")
    sp.add_argument("--cpu")
    sp = sub.add_parser("down", parents=[common], help="delete a machine now")
    sp.add_argument("machine")
    sp.add_argument("--force", action="store_true", help="even when it runs jobs")
    sub.add_parser("image", parents=[common], help="the container images jobs run in (pinned by digest)")
    sp = sub.add_parser("cost", parents=[common], help="machine-hours and their Spot price, per class and owner")
    sp.add_argument("--month", help="YYYY-MM (default: this month)")
    sp.add_argument("--prices", action="store_true",
                    help="print a [prices] table for infra/machines.toml from the Azure Retail Prices API")
    sp = sub.add_parser("gc", parents=[common], help="what the reaper does, by hand")
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("--azure", action="store_true",
                    help="only list leaks: machines' resources outside their resource group, Defender not off")
    sub.add_parser("doctor", parents=[common], help="check what tier B needs, with the fixes")
    return p


COMMANDS = {
    "run": lambda a, i: cmd_submit(a, i, follow=True),
    "submit": lambda a, i: cmd_submit(a, i, follow=False),
    "status": cmd_status, "logs": cmd_logs, "fetch": cmd_fetch, "cancel": cmd_cancel,
    "list": cmd_list, "up": cmd_up, "down": cmd_down, "image": cmd_image, "gc": cmd_gc, "cost": cmd_cost,
    "doctor": cmd_doctor,
}


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        inv = config.load()
        return COMMANDS[args.cmd](args, inv)
    except (UsageError, ConfigError) as e:
        say(str(e))
        emit(args, {"error": str(e), "kind": "usage"})
        return EXIT_USAGE
    except Unavailable as e:
        say(f"machines unavailable: {e}")
        if getattr(args, "klass", None) and args.cmd in ("run", "submit"):
            say("use tier A instead: push, or gh workflow run ci.yml --ref <branch> "
                "(or --fallback github for a gate job)")
        emit(args, {"error": str(e), "kind": "unavailable"})
        return EXIT_UNAVAILABLE
    except jobs.Cancelled as e:
        say(str(e))
        emit(args, {"error": str(e), "kind": "cancelled"})
        return EXIT_FAILED
    except jobs.JobError as e:
        say(str(e))
        kind = "usage" if str(e).startswith("no job ") else "failed"
        emit(args, {"error": str(e), "kind": kind})
        return EXIT_USAGE if kind == "usage" else EXIT_FAILED
    except AzError as e:
        say(str(e))
        emit(args, {"error": str(e), "kind": "azure"})
        return EXIT_UNAVAILABLE
    except KeyboardInterrupt:
        return EXIT_INTERRUPTED
