#!/usr/bin/env python3
"""A day-long soak of a released gateway on one machine (release validation).

  soak-day.py run --sha256 HEX [--version 0.2.0] [--minutes 1440] [--rate 2000]
  soak-day.py report LOG        # score a run, whole or cut short

The release package is downloaded, checked against --sha256 (verify its
attestation before passing it) and run with the CRS and the semantic rules
blocking, behind it a small backend, in front of it the production mix
(eval/lib/mix.py) from many client addresses over HTTP/1.1, some HTTP/2
(curl) and a few clients that break off. While it runs: WAF rule file and
security policy changes (reloaded live), SIGHUP, gateway.toml changes handed
over to a new process, and CRS updates and rollbacks. One JSON line a minute
(kind "minute") and one a change (kind "event") go to stdout, so a run cut
short (an evicted machine) keeps its samples in the job log.

Passes: the gateway always there, no panic; every change took effect; no 5xx
and almost no failed requests; legitimate requests refused and attacks let
through at the same rate around changes as elsewhere; each process's memory
flat after half an hour; descriptors and connections back to idle at the end.
"""

import argparse
import asyncio
import collections
import hashlib
import http.client
import json
import math
import multiprocessing as mp
import os
import pathlib
import queue
import random
import re
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
PORT, BACKEND_PORT, ADMIN_PORT = (int(os.environ.get(f"SOAK_{n}_PORT", d))
                                  for n, d in (("GATEWAY", 8443), ("BACKEND", 8080), ("ADMIN", 9101)))
HOST = "bench.test"
BENIGN_OK = {200, 204, 304}
ATTACK_OK = {403, 429}
PREVIOUS_CRS = "4.31.0"


def emit(record, out=None):
    line = json.dumps(record, separators=(",", ":"))
    print(line, flush=True)
    if out:
        out.write(line + "\n")
        out.flush()


# --- backend -----------------------------------------------------------------

async def serve_backend(reader, writer):
    small = b'{"ok":true}'
    bodies = {b"/1k": b"a" * 1024, b"/16k": b"b" * 16384}
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head.split(b"\r\n")
            method, path = lines[0].split(b" ")[:2]
            headers = {}
            for line in lines[1:]:
                if b":" in line:
                    k, v = line.split(b":", 1)
                    headers[k.strip().lower()] = v.strip()
            if headers.get(b"transfer-encoding", b"").lower() == b"chunked":
                while True:
                    size = int((await reader.readline()).split(b";")[0], 16)
                    if not size:
                        await reader.readline()
                        break
                    await reader.readexactly(size + 2)
            else:
                n = int(headers.get(b"content-length", b"0"))
                while n:
                    n -= len(await reader.read(min(n, 65536)) or b"\0" * n)
            base = path.split(b"?")[0]
            if method == b"OPTIONS":
                writer.write(b"HTTP/1.1 204 No Content\r\n\r\n")
            elif b"if-none-match" in headers:
                writer.write(b"HTTP/1.1 304 Not Modified\r\nETag: \"675f2a1c-4000\"\r\n\r\n")
            else:
                body = bodies.get(base, small)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n"
                             % (b"application/json" if body is small else b"text/html", len(body)))
                if method != b"HEAD":
                    writer.write(body)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError, ValueError, asyncio.LimitOverrunError):
        pass
    finally:
        writer.close()


async def backend_main():
    server = await asyncio.start_server(serve_backend, "127.0.0.1", BACKEND_PORT, backlog=4096)
    async with server:
        await server.serve_forever()


# --- load ---------------------------------------------------------------------

def client_ssl():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def load_items(path):
    mp_head = ('------WebKitFormBoundaryMix7a\r\nContent-Disposition: form-data; name="file"; '
               'filename="photo.jpg"\r\nContent-Type: image/jpeg\r\n\r\n')
    mp_tail = "\r\n------WebKitFormBoundaryMix7a--\r\n"
    items = []
    for line in open(path):
        r = json.loads(line)
        body = r.get("body", "")
        if "upload" in r:
            body = mp_head + "u" * r["upload"] + mp_tail
        body = body.encode()
        head = [f'{r["method"]} {r["path"]} HTTP/1.1', f"Host: {HOST}"]
        head += [f"{k}: {v}" for k, v in r["headers"].items()]
        if body or r["method"] in ("POST", "PUT"):
            head.append(f"Content-Length: {len(body)}")
        items.append(("\r\n".join(head).encode() + b"\r\n", body, r["method"],
                      r["kind"] == "attack", f'{r["kind"]}:{r.get("cls", "")}:{r["method"]} {r["path"][:60]}'))
    return items


async def read_response(reader, method):
    while True:
        head = await reader.readuntil(b"\r\n\r\n")
        status = int(head[9:12])
        if status >= 200:
            break
    low = head.lower()
    close = b"\r\nconnection: close" in low
    if method == "HEAD" or status in (204, 304):
        return status, close
    m = re.search(rb"\r\ncontent-length:\s*(\d+)", low)
    if m:
        await reader.readexactly(int(m.group(1)))
    elif b"\r\ntransfer-encoding: chunked" in low:
        while True:
            size = int((await reader.readline()).split(b";")[0], 16)
            if not size:
                while await reader.readline() not in (b"\r\n", b""):
                    pass
                break
            await reader.readexactly(size + 2)
    else:
        await reader.read()
        close = True
    return status, close


class Stats:
    def __init__(self):
        self.reset()

    def reset(self):
        self.sent = 0
        self.status = collections.Counter()
        self.unexpected = collections.Counter()
        self.attacks = 0
        self.errors = collections.Counter()
        self.examples = []
        self.ms = []

    def take(self):
        d = dict(sent=self.sent, attacks=self.attacks, status=dict(self.status),
                 unexpected=dict(self.unexpected), errors=dict(self.errors),
                 examples=self.examples[:5], ms=self.ms)
        self.reset()
        return d


def client_ip(rnd, attack):
    if not attack:
        n = rnd.randrange(50000)
        return f"10.{n >> 16}.{(n >> 8) & 255}.{n & 255}"
    # A few persistent attackers (banned again and again), many passing ones.
    n = rnd.randrange(10) if rnd.random() < 0.3 else rnd.randrange(10, 1000)
    return f"198.18.{n >> 8}.{n & 255}"


async def load_worker(wid, items, rate, conns, out, stop):
    stats, rnd, ctx = Stats(), random.Random(wid), client_ssl()
    loop = asyncio.get_running_loop()
    slot = [loop.time()]

    async def pace():
        now = loop.time()
        t = max(now - 0.5, slot[0])
        slot[0] = t + 1.0 / rate
        if t > now:
            await asyncio.sleep(t - now)

    async def connect():
        return await asyncio.wait_for(asyncio.open_connection("127.0.0.1", PORT, ssl=ctx,
                                                             server_hostname=HOST, limit=1 << 17), 10)

    async def connection(k):
        reader = writer = None
        used, i = 0, (wid * 997 + k * 131) % len(items)
        while not stop.is_set():
            await pace()
            i = (i + 1) % len(items)
            head, body, method, attack, name = items[i]
            request = head + b"X-Forwarded-For: %s\r\n\r\n" % client_ip(rnd, attack).encode() + body
            stats.sent += 1
            stats.attacks += attack
            for attempt in (0, 1):
                reused, started = used > 0, loop.time()
                try:
                    if writer is None:
                        reader, writer = await connect()
                        reused = False
                    writer.write(request)
                    await writer.drain()
                    status, close = await asyncio.wait_for(read_response(reader, method), 15)
                except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError, ValueError,
                        asyncio.LimitOverrunError) as e:
                    if writer is not None:
                        writer.close()
                    writer, used = None, 0
                    # A kept-alive connection the server closed as we wrote
                    # (a handover, an idle limit): retried, and counted.
                    stale = reused and attempt == 0 and (isinstance(e, ConnectionError) or (
                        isinstance(e, asyncio.IncompleteReadError) and not e.partial))
                    if stale:
                        stats.errors["stale_retry"] += 1
                        continue
                    stats.errors[type(e).__name__] += 1
                    if len(stats.examples) < 5:
                        stats.examples.append(f"{type(e).__name__} {name}")
                    break
                stats.ms.append(round((loop.time() - started) * 1000, 2))
                stats.status[status] += 1
                ok = status in (ATTACK_OK if attack else BENIGN_OK)
                if not ok:
                    stats.unexpected["passed" if attack else f"refused_{status}"] += 1
                    if len(stats.examples) < 5 and (not attack or status >= 500):
                        stats.examples.append(f"{status} {name}")
                used += 1
                if close or used >= 500:
                    writer.close()
                    writer, used = None, 0
                break
        if writer is not None:
            writer.close()

    async def rough():
        # Clients that give up: half an upload, half a head, no reading.
        while not stop.is_set():
            for payload in (b"POST /upload HTTP/1.1\r\nHost: bench.test\r\nContent-Length: 100000\r\n"
                            b"Content-Type: application/octet-stream\r\nX-Forwarded-For: 10.250.0.1\r\n\r\n" + b"x" * 5000,
                            b"GET /1k HTTP/1.1\r\nHost: ben",
                            b"GET /16k HTTP/1.1\r\nHost: bench.test\r\nX-Forwarded-For: 10.250.0.2\r\n\r\n"):
                try:
                    _, writer = await connect()
                    writer.write(payload)
                    await writer.drain()
                    await asyncio.sleep(rnd.random() * 2)
                    writer.transport.abort()
                    stats.errors["rough_client"] += 1
                except (OSError, asyncio.TimeoutError):
                    stats.errors["rough_connect"] += 1
            await asyncio.sleep(5)

    async def report():
        while not stop.is_set():
            await asyncio.sleep(5)
            out.put(stats.take())

    tasks = [asyncio.create_task(connection(k)) for k in range(conns)]
    if wid == 0:
        tasks.append(asyncio.create_task(rough()))
    reporter = asyncio.create_task(report())
    while not stop.is_set():
        await asyncio.sleep(1)
    await asyncio.wait(tasks, timeout=30)
    out.put(stats.take())
    reporter.cancel()


def load_process(wid, items, rate, conns, out, stop):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    asyncio.run(load_worker(wid, items, rate, conns, out, stop))


def pct(values, q):
    return values[min(len(values) - 1, int(q * len(values)))] if values else None


# --- the gateway and its configuration ----------------------------------------

class Gateway:
    def __init__(self, work):
        self.work = work
        self.gen = self.rule = self.policy = 0
        self.wrap = []

    def setup(self, version, sha256):
        url = (f"https://github.com/huangyingting/wafi/releases/download/v{version}/"
               f"wafi-gateway-{version}-linux-x86_64.tar.gz")
        dl = self.work / f"download-{secrets.token_hex(4)}"
        dl.mkdir()
        tarball = dl / "package.tar.gz"
        urllib.request.urlretrieve(url, tarball)
        got = hashlib.sha256(tarball.read_bytes()).hexdigest()
        if got != sha256:
            raise SystemExit(f"checksum of {url}: {got}, want {sha256}")
        pkg = self.work / f"package-{secrets.token_hex(4)}"
        pkg.mkdir()
        with tarfile.open(tarball) as t:
            t.extractall(pkg, filter="data")
        root = next(pkg.iterdir())
        self.bin = root / "bin" / "wafi-gateway"
        crs = self.work / "crs"
        init = (root / "coreruleset/rules/REQUEST-901-INITIALIZATION.conf").read_text()
        self.crs_version = re.search(r"ver:'OWASP_CRS/([0-9.]+)'", init).group(1)
        shutil.copytree(root / "coreruleset", crs / f"coreruleset-{self.crs_version}")
        os.symlink(f"coreruleset-{self.crs_version}", crs / "coreruleset")
        self.crs = crs / "coreruleset"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-days", "5", "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
                        "-keyout", str(self.work / "key.pem"), "-out", str(self.work / "cert.pem")],
                       check=True, capture_output=True)
        self.token = secrets.token_hex(32)
        token = self.work / "admin.token"
        token.write_text(self.token)
        token.chmod(0o600)
        (self.work / "state").mkdir()
        self.write_rules()
        self.write_policy()
        self.write_config()
        subprocess.run([str(self.bin), "check", "--config", str(self.work / "gateway.toml")], check=True)

    def replace(self, name, text):
        tmp = self.work / f".{name}.tmp"
        tmp.write_text(text)
        tmp.replace(self.work / name)

    def write_rules(self):
        self.replace("soak-rules.conf", f'SecRule REQUEST_HEADERS:X-Soak-Rule "@streq v{self.rule}" '
                     "\"id:1999001,phase:1,deny,status:403,log,msg:'soak rule probe'\"\n")

    def write_policy(self):
        self.replace("security.toml", f"""[defaults]
waf = {{ mode = "block" }}

[auto_ban]
threshold = 20
window_secs = 60
ban_secs = 300

[[rules]]
name = "soak-policy"
action = "block"
when = {{ path = ["/soak-policy-{self.policy}"] }}
""")

    def write_config(self):
        w = self.work
        self.replace("gateway.toml", f"""listen = "127.0.0.1:{PORT}"
admin_listen = "127.0.0.1:{ADMIN_PORT}"
admin_token_file = "{w}/admin.token"
request_log = "{w}/requests.jsonl"
request_log_sample = 0.01

[tls]
mode = "files"
cert_file = "{w}/cert.pem"
key_file = "{w}/key.pem"

[edge]
trusted_proxies = ["127.0.0.1/32"]
max_connections_per_ip = 100000

[security]
policy_file = "{w}/security.toml"
audit_log = "{w}/security.jsonl"
state_dir = "{w}/state"

[waf]
crs = "{w}/crs/coreruleset"
rules = ["{w}/soak-rules.conf"]

[[sites]]
name = "default"
kind = "proxy"
upstreams = ["http://127.0.0.1:{BACKEND_PORT}"]
  [sites.headers.response]
  set = {{ "X-Soak-Gen" = "{self.gen}" }}
""")

    def start(self):
        log = open(self.work / "gateway.log", "ab")
        self.proc = subprocess.Popen(self.wrap + [str(self.bin), "serve", "--config", str(self.work / "gateway.toml")],
                                     stdout=log, stderr=subprocess.STDOUT, start_new_session=True)

    def pids(self):
        """The serving processes, newest last."""
        if self.wrap:  # a profiler: its process, no handovers
            return [self.proc.pid]
        found, config = [], str(self.work / "gateway.toml").encode()
        for d in os.listdir("/proc"):
            if not d.isdigit():
                continue
            try:
                cmd = pathlib.Path(f"/proc/{d}/cmdline").read_bytes().split(b"\0")
                state = pathlib.Path(f"/proc/{d}/stat").read_text().rsplit(") ", 1)[1].split()
            except OSError:
                continue
            if (len(cmd) > 1 and cmd[0].endswith(b"wafi-gateway") and cmd[1] == b"serve" and config in cmd
                    and state[0] != "Z"):
                found.append((int(state[19]), int(d)))
        return [p for _, p in sorted(found)]

    def probe(self, path, headers=None, method="GET"):
        ctx = client_ssl()
        c = http.client.HTTPSConnection("127.0.0.1", PORT, context=ctx, timeout=10)
        try:
            n = random.randrange(1, 250)
            c.request(method, path, headers={"Host": HOST, "User-Agent": "soak-probe/1",
                                            "Accept": "*/*", "X-Forwarded-For": f"172.16.{n}.{n}",
                                            **(headers or {})})
            r = c.getresponse()
            r.read()
            return r.status, dict(r.getheaders())
        except (OSError, http.client.HTTPException) as e:
            return type(e).__name__, {}
        finally:
            c.close()


def wait_until(check, timeout=90):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        if check():
            return round(time.monotonic() - start, 1)
        time.sleep(0.5)
    return None


def command(args, timeout=300):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr)[-600:]
    except subprocess.TimeoutExpired:
        return -1, "timed out"


def change(gw, what):
    """One change under load; whether and how fast it took effect."""
    pid = gw.pids()[-1]
    detail = {}
    if what == "rules":
        # [waf] rules files are read again on SIGHUP, not when they change.
        old, gw.rule = gw.rule, gw.rule + 1
        gw.write_rules()
        os.kill(pid, signal.SIGHUP)
        took = wait_until(lambda: gw.probe("/1k", {"X-Soak-Rule": f"v{gw.rule}"})[0] == 403
                          and gw.probe("/1k", {"X-Soak-Rule": f"v{old}"})[0] == 200)
    elif what == "policy":
        old, gw.policy = gw.policy, gw.policy + 1
        gw.write_policy()
        took = wait_until(lambda: gw.probe(f"/soak-policy-{gw.policy}")[0] == 403
                          and gw.probe(f"/soak-policy-{old}")[0] == 200)
    elif what == "sighup":
        os.kill(pid, signal.SIGHUP)
        time.sleep(5)
        took = wait_until(lambda: gw.probe("/1k")[0] == 200, 30)
    elif what == "handover":
        gw.gen += 1
        gw.write_config()
        code, out = command([str(gw.bin), "reload", "--config", str(gw.work / "gateway.toml"), "--pid", str(pid)])
        took = wait_until(lambda: gw.probe("/1k")[1].get("x-soak-gen") == str(gw.gen)
                          or gw.probe("/1k")[1].get("X-Soak-Gen") == str(gw.gen))
        gone = wait_until(lambda: pid not in gw.pids(), 60)
        detail = dict(code=code, output=out if code else "", old_exit_s=gone, old_pid=pid, new_pid=gw.pids()[-1])
        if gone is None:
            took = None
    else:  # crs_update, crs_rollback
        want = PREVIOUS_CRS if what == "crs_update" else gw.crs_version
        args = [str(gw.bin), "waf", "update-crs" if what == "crs_update" else "rollback",
                "--config", str(gw.work / "gateway.toml"), "--dir", str(gw.crs)]
        code, out = command(args + (["--version", want] if what == "crs_update" else []))
        _, ver = command([str(gw.bin), "waf", "version", "--dir", str(gw.crs)], 60)
        attack = gw.probe("/1k?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")[0]
        detail = dict(code=code, output=out if code else "", version=ver.strip(), attack=attack)
        took = 0.0 if code == 0 and want in ver and attack == 403 else None
    return dict(kind="event", what=what, ok=took is not None, took_s=took, **detail)


def schedule(minutes, smoke):
    """{minute: change}. Every kind once early (checked after 20 minutes),
    then rules and policy every half hour, SIGHUP and CRS changes every few
    hours, a handover every six."""
    plan = {}
    if smoke:
        return {1: "rules", 2: "policy", 3: "sighup", 4: "handover", 5: "crs_update", 6: "crs_rollback"}
    plan.update({5: "rules", 7: "policy", 9: "sighup", 11: "handover", 13: "crs_update", 16: "crs_rollback"})
    for m in range(35, minutes - 5, 30):
        plan.setdefault(m, "rules")
        plan.setdefault(m + 15, "policy")
    for m in range(180, minutes - 5, 180):
        plan[m + 2] = "sighup"
    for m in range(360, minutes - 60, 360):
        plan[m + 4] = "handover"
    for m in range(200, minutes - 90, 360):
        plan[m] = "crs_update"
        plan[m + 60] = "crs_rollback"
    return plan


# --- sampling -----------------------------------------------------------------

def tcp_states():
    inbound, upstream = collections.Counter(), collections.Counter()
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            rows = open(f).read().splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            p = row.split()
            local, remote, state = int(p[1].split(":")[1], 16), int(p[2].split(":")[1], 16), p[3]
            if local == PORT and state != "0A":
                inbound[state] += 1
            if remote == BACKEND_PORT:
                upstream[state] += 1
    return inbound, upstream


class Sampler:
    def __init__(self, gw):
        self.gw, self.log_at, self.cpu = gw, 0, {}

    def sample(self):
        rss = fds = threads = 0
        cpu = 0.0
        pids = self.gw.pids()
        tick = os.sysconf("SC_CLK_TCK")
        for p in pids:
            try:
                status = pathlib.Path(f"/proc/{p}/status").read_text()
                rss += int(re.search(r"VmRSS:\s+(\d+)", status).group(1))
                threads += int(re.search(r"Threads:\s+(\d+)", status).group(1))
                fds += len(os.listdir(f"/proc/{p}/fd"))
                st = pathlib.Path(f"/proc/{p}/stat").read_text().rsplit(") ", 1)[1].split()
                total = (int(st[11]) + int(st[12])) / tick
                cpu += total - self.cpu.get(p, total)
                self.cpu[p] = total
            except (OSError, AttributeError):
                pass
        inbound, upstream = tcp_states()
        errors, panics, examples = 0, 0, []
        log = self.gw.work / "gateway.log"
        with open(log, "rb") as f:
            if f.seek(0, 2) < self.log_at:
                self.log_at = 0
            f.seek(self.log_at)
            for line in f:
                low = line.lower()
                if b"panic" in low:
                    panics += 1
                    examples.append(line.decode(errors="replace")[:300])
                elif b" error " in low or b'"level":"error"' in low:
                    errors += 1
                    if len(examples) < 3:
                        examples.append(line.decode(errors="replace")[:300])
            self.log_at = f.tell()
        sizes = {}
        for name in ("requests.jsonl", "security.jsonl", "gateway.log"):
            try:
                size = (self.gw.work / name).stat().st_size
            except OSError:
                continue
            sizes[name] = size >> 20
            if size > 400 << 20:
                os.truncate(self.gw.work / name, 0)
                if name == "gateway.log":
                    self.log_at = 0
        return dict(pids=pids, rss_mib=round(rss / 1024, 1), fds=fds, threads=threads, cpu_s=round(cpu, 1),
                    conns=inbound.get("01", 0), close_wait=inbound.get("08", 0), upstream_conns=upstream.get("01", 0),
                    log_errors=errors, panics=panics, log_examples=examples[:3], metrics=self.metrics(), log_mib=sizes)

    def metrics(self):
        try:
            c = http.client.HTTPConnection("127.0.0.1", ADMIN_PORT, timeout=10)
            c.request("GET", "/metrics", headers={"Authorization": f"Bearer {self.gw.token}"})
            text = c.getresponse().read().decode()
            c.close()
        except (OSError, http.client.HTTPException):
            return None
        keep = collections.Counter()
        for line in text.splitlines():
            if line.startswith("#") or not line:
                continue
            name = line.split("{")[0].split(" ")[0]
            if re.search(r"circuit_trips|evictions|panic|reload|shed|rejected_connections|bans?_total|_requests_total$", name):
                keep[name] += float(line.rsplit(" ", 1)[1])
        return dict(keep)


def h2_round(work, n):
    """HTTP/2 traffic: 300 requests, a few of them attacks, over curl."""
    lines = []
    for i in range(300):
        if i % 60 == 7:
            lines.append(f'url = "https://127.0.0.1:{PORT}/1k?q=1%27+OR+%271%27%3D%271&i={i}"')
        else:
            lines.append(f'url = "https://127.0.0.1:{PORT}/{("1k", "16k")[i % 7 == 0]}?i={i}&r={n}"')
        lines.append('output = "/dev/null"')
    cfg = work / "h2.curl"
    cfg.write_text("\n".join(lines) + "\n")
    r = subprocess.run(["curl", "-sk", "--http2", "--parallel", "--parallel-max", "64", "--max-time", "30",
                        "-H", f"Host: {HOST}", "-H", f"X-Forwarded-For: 10.251.{n % 250}.1", "-A", "Mozilla/5.0 soak",
                        "-w", "%{http_code} %{http_version}\\n", "-K", str(cfg)],
                       capture_output=True, text=True, timeout=120)
    got = collections.Counter(r.stdout.split("\n"))
    got.pop("", None)
    unexpected = 300 - got.get("200 2", 0) - got.get("403 2", 0)
    return dict(ok=got.get("200 2", 0), refused=got.get("403 2", 0), unexpected=unexpected,
                other={k: v for k, v in got.items() if k not in ("200 2", "403 2")}, curl_exit=r.returncode)


# --- run -----------------------------------------------------------------------

def run(a):
    if not re.fullmatch(r"[0-9a-f]{64}", a.sha256):
        raise SystemExit("--sha256: 64 hex digits")
    work = pathlib.Path(a.work or f"/tmp/soak-{secrets.token_hex(4)}")
    work.mkdir(parents=True)
    results = pathlib.Path(a.out)
    results.mkdir(parents=True, exist_ok=True)
    out = open(results / "soak-day.jsonl", "w")
    mix_dir = work / "mix"
    subprocess.run([sys.executable, "-I", str(HERE.parent / "lib" / "mix.py"), str(mix_dir),
                    "--target", "127.0.0.1", "--count", "5000"], check=True, capture_output=True)
    items = load_items(a.mix or mix_dir / "mix.jsonl")
    backend = subprocess.Popen([sys.executable, "-I", __file__, "backend"])
    gw = Gateway(work)
    gw.setup(a.version, a.sha256)
    if a.bin:
        gw.bin = pathlib.Path(a.bin).resolve()
    gw.wrap = a.wrap.split() if a.wrap else []
    gw.start()
    if wait_until(lambda: gw.probe("/1k")[0] == 200, 180) is None:
        print((work / "gateway.log").read_text()[-3000:])
        raise SystemExit("the gateway did not answer")
    sampler = Sampler(gw)
    time.sleep(30)
    idle = sampler.sample()
    plan = schedule(a.minutes, a.smoke)
    if a.every or a.no_changes:
        plan = {}
        for spec in a.every or []:
            what, every = spec.split("=")
            for m in range(int(every), a.minutes, int(every)):
                plan.setdefault(m, what)
    emit(dict(kind="start", version=a.version, minutes=a.minutes, rate=a.rate, workers=a.workers,
              conns=a.workers * a.conns, crs=gw.crs_version, idle=idle, cpus=os.cpu_count(),
              started=time.strftime("%FT%TZ", time.gmtime())), out)

    q, stop = mp.Queue(), mp.Event()
    procs = [mp.Process(target=load_process, args=(i, items, a.rate / a.workers, a.conns, q, stop))
             for i in range(a.workers)]
    for p in procs:
        p.start()
    events = []

    def do_change(what):
        try:
            record = change(gw, what)
        except Exception as e:  # a failed check is a result, not the soak's end
            record = dict(kind="event", what=what, ok=False, error=repr(e)[:300])
        events.append(record)

    t0 = time.monotonic()
    worker_thread = None
    minute_len = a.minute_secs
    for m in range(1, a.minutes + 1):
        if m in plan:
            worker_thread = threading.Thread(target=do_change, args=(plan[m],), daemon=True)
            worker_thread.start()
        merged = dict(sent=0, attacks=0, status=collections.Counter(), unexpected=collections.Counter(),
                      errors=collections.Counter(), examples=[], ms=[])

        def absorb(timeout):
            try:
                d = q.get(timeout=timeout)
            except queue.Empty:
                return
            merged["sent"] += d["sent"]
            merged["attacks"] += d["attacks"]
            for k in ("status", "unexpected", "errors"):
                merged[k].update(d[k])
            merged["examples"] += d["examples"]
            merged["ms"] += d["ms"]

        end = t0 + m * minute_len
        h2 = h2_round(work, m) if minute_len >= 30 else None
        while time.monotonic() < end:
            absorb(max(0.1, min(1.0, end - time.monotonic())))
        ms = sorted(merged.pop("ms"))
        load = dict(merged, p50_ms=pct(ms, 0.5), p99_ms=pct(ms, 0.99), max_ms=ms[-1] if ms else None,
                    examples=merged["examples"][:5])
        sample = sampler.sample()
        while events:
            e = events.pop(0)
            e["m"] = m
            emit(e, out)
        emit(dict(kind="minute", m=m, t=time.strftime("%FT%TZ", time.gmtime()), load=load, gw=sample, h2=h2,
                  backend_alive=backend.poll() is None, load_alive=sum(p.is_alive() for p in procs)), out)
    stop.set()
    deadline = time.monotonic() + 90
    while any(p.is_alive() for p in procs) and time.monotonic() < deadline:
        try:
            q.get(timeout=1)
        except queue.Empty:
            pass
    for p in procs:
        p.join(5)
        if p.is_alive():
            p.terminate()
    if worker_thread:
        worker_thread.join(120)
    for e in events:
        emit(e, out)
    time.sleep(a.drain_secs)
    emit(dict(kind="drained", gw=sampler.sample(), idle=idle), out)
    out.close()
    gw_pids = gw.pids()
    for p in gw_pids:
        os.kill(p, signal.SIGTERM)
    if gw.wrap:
        gw.proc.wait(timeout=300)
    backend.terminate()
    return report(results / "soak-day.jsonl")


# --- report ---------------------------------------------------------------------

def slope(points):
    """Least-squares slope of (x, y)."""
    n = len(points)
    mx, my = sum(x for x, _ in points) / n, sum(y for _, y in points) / n
    d = sum((x - mx) ** 2 for x, _ in points)
    return sum((x - mx) * (y - my) for x, y in points) / d if d else 0.0


def report(path):
    records = []
    for line in open(path, errors="replace"):
        i = line.find('{"kind":"')
        if i >= 0:
            try:
                records.append(json.loads(line[i:]))
            except ValueError:
                pass
    minutes = [r for r in records if r["kind"] == "minute"]
    events = [r for r in records if r["kind"] == "event"]
    start = next((r for r in records if r["kind"] == "start"), {})
    drained = next((r for r in records if r["kind"] == "drained"), None)
    if not minutes:
        print("no samples")
        return 1
    sent = sum(r["load"]["sent"] for r in minutes)
    status, unexpected, errors = collections.Counter(), collections.Counter(), collections.Counter()
    for r in minutes:
        status.update(r["load"]["status"])
        unexpected.update(r["load"]["unexpected"])
        errors.update(r["load"]["errors"])
    failed = sum(v for k, v in errors.items() if k not in ("stale_retry", "rough_client"))
    fivexx = sum(v for k, v in status.items() if str(k).startswith("5"))
    h2_bad = sum(r["h2"]["unexpected"] for r in minutes if r.get("h2"))

    def rate(r, key):
        n = r["load"]["sent"] or 1
        u = r["load"]["unexpected"]
        v = u.get("passed", 0) if key == "passed" else sum(x for k, x in u.items() if k != "passed")
        return v / n * 10000

    near = {e["m"] + d for e in events for d in (0, 1, 2)}
    around = [r for r in minutes if r["m"] in near]
    away = [r for r in minutes if r["m"] not in near]
    if len(away) < 10:  # (a short run changes something every minute)
        away = minutes
    mean = lambda rs, k: sum(rate(r, k) for r in rs) / len(rs) if rs else 0.0
    rates = {k: (round(mean(away, k), 2), round(mean(around, k), 2)) for k in ("refused", "passed")}

    # Memory: a segment per serving process, after its first 30 minutes.
    segments, current, pid = [], [], None
    for r in minutes:
        newest = r["gw"]["pids"][-1] if r["gw"]["pids"] else None
        if newest != pid:
            if current:
                segments.append(current)
            current, pid = [], newest
        current.append(r)
    segments.append(current)
    memory = []
    for seg in segments:
        tail = seg[30:] if len(seg) > 45 else []
        pts = [(r["m"] / 60, r["gw"]["rss_mib"]) for r in tail if len(r["gw"]["pids"]) == 1]
        memory.append(dict(from_m=seg[0]["m"], to_m=seg[-1]["m"],
                           rss_first=seg[0]["gw"]["rss_mib"], rss_last=seg[-1]["gw"]["rss_mib"],
                           rss_max=max(r["gw"]["rss_mib"] for r in seg),
                           slope_mib_per_h=round(slope(pts), 2) if len(pts) > 30 else None,
                           fds_max=max(r["gw"]["fds"] for r in seg)))
    hours = []
    for h in range(0, len(minutes), 60):
        block = minutes[h:h + 60]
        p99 = sorted(r["load"]["p99_ms"] for r in block if r["load"]["p99_ms"] is not None)
        hours.append(dict(hour=h // 60, sent=sum(r["load"]["sent"] for r in block),
                          p99_ms=pct(p99, 0.5), rss_mib=block[-1]["gw"]["rss_mib"], fds=block[-1]["gw"]["fds"],
                          conns=block[-1]["gw"]["conns"]))
    panics = sum(r["gw"]["panics"] for r in minutes)
    gone = [r["m"] for r in minutes if not r["gw"]["pids"]]
    failed_events = [e for e in events if not e["ok"]]
    slopes = [s["slope_mib_per_h"] for s in memory if s["slope_mib_per_h"] is not None]
    checks = {
        "gateway always there, no panic": not gone and panics == 0,
        f"all {len(events)} changes took effect": events != [] and not failed_events,
        "no 5xx": fivexx == 0,
        "failed requests under 1 in 100,000": failed <= sent / 100000,
        "refusals and passes level around changes (per 10,000)":
            all(b <= a + max(1.0, a * 0.5) for a, b in rates.values()),
        "memory flat after warm-up (slope under 5 MiB/h)": all(s < 5 for s in slopes) if slopes else None,
        # Upstream connections the pool keeps alive are not leaks.
        "descriptors and connections back to idle": None if drained is None else (
            drained["gw"]["fds"] - drained["gw"]["upstream_conns"]
            <= drained["idle"]["fds"] - drained["idle"]["upstream_conns"] + 20 and drained["gw"]["conns"] == 0),
    }
    print(json.dumps(dict(start={k: start.get(k) for k in ("version", "started", "rate", "minutes")},
                          minutes=len(minutes), last=minutes[-1].get("t"), sent=sent, status=dict(status),
                          unexpected=dict(unexpected), errors=dict(errors), h2_unexpected=h2_bad,
                          rates_per_10000_away_around=rates, memory=memory, failed_events=failed_events,
                          events=collections.Counter(e["what"] for e in events), panics=panics,
                          missing_minutes=gone[:20],
                          drained=None if drained is None else {k: drained["gw"][k] for k in ("fds", "conns", "upstream_conns", "rss_mib")},
                          idle={k: start.get("idle", {}).get(k) for k in ("fds", "conns", "upstream_conns", "rss_mib")}), indent=1))
    print("hour      sent  p99_ms  rss_mib   fds  conns")
    for h in hours:
        print(f'{h["hour"]:4} {h["sent"]:9} {h["p99_ms"]!s:>7} {h["rss_mib"]:8} {h["fds"]:5} {h["conns"]:6}')
    for name, ok in checks.items():
        print(f'{"PASS" if ok else "----" if ok is None else "FAIL"}  {name}')
    complete = len(minutes) >= start.get("minutes", math.inf) and drained is not None
    print("complete" if complete else f"incomplete: {len(minutes)} of {start.get('minutes')} minutes")
    return 0 if complete and all(v is not False for v in checks.values()) else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--version", default="0.2.0")
    r.add_argument("--sha256", required=True)
    r.add_argument("--minutes", type=int, default=1440)
    r.add_argument("--rate", type=float, default=2000)
    r.add_argument("--workers", type=int, default=4)
    r.add_argument("--conns", type=int, default=32, help="connections per worker")
    r.add_argument("--out", default="results")
    r.add_argument("--work")
    r.add_argument("--smoke", action="store_true", help="every change in the first minutes")
    r.add_argument("--every", action="append", metavar="CHANGE=MINUTES",
                   help="instead of the schedule: this change every so often")
    r.add_argument("--no-changes", action="store_true")
    r.add_argument("--mix", help="send this mix.jsonl instead of mix.py's")
    r.add_argument("--bin", help="run this gateway binary instead of the release's")
    r.add_argument("--wrap", help="run the gateway under this command (a profiler); no handovers")
    r.add_argument("--minute-secs", type=float, default=60.0)
    r.add_argument("--drain-secs", type=float, default=120.0)
    rep = sub.add_parser("report")
    rep.add_argument("log")
    sub.add_parser("backend")
    a = ap.parse_args()
    if a.cmd == "backend":
        asyncio.run(backend_main())
    elif a.cmd == "report":
        sys.exit(report(a.log))
    else:
        sys.exit(run(a))


if __name__ == "__main__":
    main()
