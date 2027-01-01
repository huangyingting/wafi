#!/usr/bin/env python3
"""Instructions per request of wafi-gateway builds.

  request-callgrind.py <out dir> <gateway binary A> <gateway binary B>
  request-callgrind.py --check <baseline.tsv> <out dir> <gateway binary>
  request-callgrind.py --update <baseline.tsv> <out dir> <gateway binary>

Each build serves a local upstream on plain HTTP, under callgrind: plain
proxying (the WAF off; HTTP/1.1 and HTTP/2 with prior knowledge) and the
CRS (PL1, blocking, semantic off, as the proxy comparison's wafi-waf) with
each request of scripts/perf/waf-engine/fixtures.json. Each is counted over
N requests on one connection after a warm-up. --check and --update run on two
CPUs with the portable kernels, so that counts agree between machines; a
comparison of two builds runs as the machine would.

Comparing two builds prints the counts, and for the requests that differ by
more than TOLERANCE (3%) the functions whose own instructions grew most.
--check fails if a request takes more than TOLERANCE more instructions than
the baseline; --update writes the baseline (record it from a build of the
same profile as the check's). Build with symbols to see functions:
CARGO_PROFILE_<P>_STRIP=false CARGO_PROFILE_<P>_DEBUG=line-tables-only."""
import http.client
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
N, WARMUP, PORT = 200, 20, 8443
TOLERANCE = float(os.environ.get("TOLERANCE", "0.03"))


class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "1024")
        self.end_headers()
        self.wfile.write(b"a" * 1024)

    do_GET = do_POST = answer

    def log_message(self, *args):
        pass


def config(out, upstream, waf="block"):
    os.makedirs(out, exist_ok=True)
    with open(f"{out}/security.toml", "w") as f:
        f.write(f'[defaults]\nwaf = {{ mode = "{waf}" }}\n')
    with open(f"{out}/admin.token", "w") as f:
        f.write("perf-token-0123456789abcdefghijklmnop\n")
    os.chmod(f"{out}/admin.token", 0o600)
    with open(f"{out}/gateway.toml", "w") as f:
        f.write(
            f'listen = "127.0.0.1:{PORT}"\nadmin_listen = "127.0.0.1:9101"\n'
            f'admin_token_file = "{out}/admin.token"\nkeys_file = "{out}/keys.json"\n'
            "max_body_bytes = 16777216\n[edge]\nrequests_per_minute_per_ip = 1000000000\n"
            "max_connections = 1000000\nmax_connections_per_ip = 1000000\n"
            f'[waf]\ncrs = "{REPO}/third_party/coreruleset"\nsemantic = false\n'
            f'[security]\npolicy_file = "{out}/security.toml"\n'
            f'[[sites]]\nname = "default"\nkind = "proxy"\nupstreams = ["http://127.0.0.1:{upstream}"]\n'
        )
    return f"{out}/gateway.toml"


def send(conn, fixture):
    headers = dict(fixture.get("headers", {}))
    headers = {k: v for k, v in headers.items() if k.lower() not in ("host", "content-length")}
    headers["Host"] = "bench.test"
    body = fixture.get("body")
    conn.request(fixture["method"], fixture["uri"], body.encode() if body else None, headers)
    response = conn.getresponse()
    response.read()
    return response.status


def curl_h2(count):
    """`count` GETs on one HTTP/2 connection (prior knowledge)."""
    url = f"http://127.0.0.1:{PORT}/products?category=books&page=2"
    args = ["curl", "-sS", "--http2-prior-knowledge", "-H", "Host: bench.test", "-w", "%{http_code}\\n"]
    for _ in range(count):
        args += ["-o", "/dev/null", url]
    codes = subprocess.run(args, check=True, capture_output=True, text=True).stdout.split()
    return {int(c) for c in codes}


def pinned():
    """The gateway on two CPUs, where there is taskset: its threads, and so
    its counts, do not depend on the machine's size."""
    cpus = sorted(os.sched_getaffinity(0))[:2]
    return ["taskset", "-c", ",".join(map(str, cpus))] if shutil.which("taskset") else []


def run(binary, label, out, cfg, fixtures, fixed):
    subprocess.run([binary, "keys", "--file", f"{out}/keys.json", "create", "--name", label],
                   check=True, stdout=subprocess.DEVNULL)
    dump = f"{out}/cg.{label}"
    log = open(f"{out}/{label}.log", "w")
    gw = subprocess.Popen([*(pinned() if fixed else []), "valgrind", "--tool=callgrind",
                           "--instr-atstart=no", f"--callgrind-out-file={dump}", binary, "serve",
                           "--config", cfg],
                          stdout=log, stderr=log,
                          env={**os.environ, "WAFI_SIMD": "portable"} if fixed else None)
    control = lambda *args: subprocess.run(["callgrind_control", *args, str(gw.pid)],
                                           check=True, stdout=subprocess.DEVNULL)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=600)
        for _ in range(1200):
            try:
                send(conn, fixtures[0])
                break
            except OSError:
                conn.close()
                time.sleep(0.5)
        else:
            raise SystemExit(f"{label}: gateway did not answer")
        results = {}
        # Instrumented from here on: each count is zeroed after its warm-up.
        control("-i", "on")
        for i, fixture in enumerate(fixtures, 1):
            if fixture.get("h2"):
                statuses = curl_h2(WARMUP)
                control("-z")
                statuses |= curl_h2(N)
            else:
                statuses = {send(conn, fixture) for _ in range(WARMUP)}
                control("-z")
                statuses |= {send(conn, fixture) for _ in range(N)}
            control(f"--dump={fixture['name']}")
            path = f"{dump}.{i}"
            with open(path) as f:
                lines = [line for line in f if line.startswith(("totals:", "summary:"))]
            total = int(lines[-1].split()[1]) if lines else 0
            if not total:
                raise SystemExit(f"{label} {fixture['name']}: no instructions counted in {path}")
            results[fixture["name"]] = (total / N, path, sorted(statuses))
        return results
    finally:
        gw.terminate()
        gw.wait(timeout=600)


def self_costs(path):
    text = subprocess.run(["callgrind_annotate", "--threshold=100", path], check=True,
                          capture_output=True, text=True).stdout
    costs = {}
    for line in text.splitlines():
        m = re.match(r"\s*([\d,]+)\s+\([^)]*\)\s+(.*)", line)
        if not m or "PROGRAM TOTALS" in line:
            continue
        name = re.sub(r"\s*\[[^\]]*\]$", "", m.group(2))
        name = re.sub(r"::h[0-9a-f]{16}", "", name.split(":", 1)[-1] if ":" in name else name)
        costs[name] = costs.get(name, 0) + int(m.group(1).replace(",", "")) / N
    return costs


PLAIN = [
    {"name": "plain", "method": "GET", "uri": "/products?category=books&page=2", "headers": []},
    {"name": "plain_h2", "h2": True},
]


def measure(binary, label, out, upstream, fixed):
    """Every request's (instructions, dump, statuses), for one build."""
    with open(f"{REPO}/scripts/perf/waf-engine/fixtures.json") as f:
        fixtures = json.load(f)
    results = {}
    for part, waf, requests in [("plain", "off", PLAIN), ("waf", "block", fixtures)]:
        where = f"{out}/{part}"
        results.update(run(binary, label, where, config(where, upstream, waf), requests, fixed))
    return results


def read_baseline(path):
    with open(path) as f:
        rows = [line.split("\t") for line in f if line.strip() and not line.startswith("#")]
    return {name: float(value) for name, value in rows}


def check(baseline_path, out, binary, upstream, update):
    results = measure(binary, "a", out, upstream, True)
    if update:
        with open(baseline_path, "w") as f:
            f.write("# Instructions per request (scripts/perf/micro/request-callgrind.py --update).\n")
            for name, (count, _, _) in results.items():
                f.write(f"{name}\t{count:.0f}\n")
        print(f"wrote {baseline_path}")
        return 0
    baseline = read_baseline(baseline_path)
    failed = []
    print("| request | baseline | now | change | statuses |\n| --- | ---: | ---: | ---: | --- |")
    for name, (count, _, statuses) in results.items():
        base = baseline.get(name)
        if base is None:
            failed.append(f"{name}: not in the baseline (--update)")
            continue
        change = count / base - 1
        print(f"| {name} | {base:,.0f} | {count:,.0f} | {change * 100:+.1f}% | {statuses} |")
        if change > TOLERANCE:
            failed.append(f"{name}: {change * 100:+.1f}% instructions (allowed {TOLERANCE * 100:.0f}%)")
    failed += [f"{name}: in the baseline, not measured" for name in baseline if name not in results]
    for line in failed:
        print(f"FAIL {line}")
    return 1 if failed else 0


def compare(out, a, b, upstream):
    ra = measure(a, "a", out, upstream, False)
    rb = measure(b, "b", out, upstream, False)
    print("| request | A instructions | B instructions | change | statuses A / B |\n| --- | ---: | ---: | ---: | --- |")
    for name, (ia, _, sa) in ra.items():
        ib, _, sb = rb[name]
        print(f"| {name} | {ia:,.0f} | {ib:,.0f} | {(ib / ia - 1) * 100:+.1f}% | {sa} / {sb} |")
    for name, (ia, pa, _) in ra.items():
        ib, pb, _ = rb[name]
        if abs(ib / ia - 1) <= TOLERANCE:
            continue
        ca, cb = self_costs(pa), self_costs(pb)
        grew = sorted(((cb.get(k, 0) - ca.get(k, 0), k) for k in set(ca) | set(cb)), reverse=True)
        print(f"\n== {name}: own instructions per request that grew most (B - A)")
        for d, k in grew[:25]:
            print(f"{d:>10,.0f}  {cb.get(k, 0):>10,.0f}  {k[:170]}")
        print("-- shrank most")
        for d, k in grew[-6:]:
            print(f"{d:>10,.0f}  {cb.get(k, 0):>10,.0f}  {k[:170]}")
    return 0


def main():
    args = sys.argv[1:]
    mode = args[0] if args and args[0] in ("--check", "--update") else None
    if mode:
        baseline, out, binary = args[1], os.path.abspath(args[2]), args[3]
    else:
        out, a, b = os.path.abspath(args[0]), args[1], args[2]
    os.makedirs(out, exist_ok=True)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    upstream = server.server_address[1]
    if mode:
        sys.exit(check(baseline, out, binary, upstream, mode == "--update"))
    sys.exit(compare(out, a, b, upstream))


main()
