#!/usr/bin/env python3
"""Instructions per request of wafi-gateway builds, by WAF request.

  request-callgrind.py <out dir> <gateway binary A> <gateway binary B>

Each build serves the CRS (PL1, blocking, semantic off, as the proxy
comparison's wafi-waf) on plain HTTP in front of a local upstream, under
callgrind; each request of scripts/perf/waf-engine/fixtures.json is counted
over N keep-alive requests after a warm-up. Prints the counts, and for the
requests that differ by more than 3% the functions whose own instructions
grew most. Build with symbols:
CARGO_PROFILE_RELEASE_STRIP=false CARGO_PROFILE_RELEASE_DEBUG=line-tables-only."""
import http.client
import http.server
import json
import os
import re
import subprocess
import sys
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
N, WARMUP, PORT = 200, 20, 8443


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


def config(out, upstream):
    with open(f"{out}/security.toml", "w") as f:
        f.write('[defaults]\nwaf = { mode = "block" }\n')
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


def run(binary, label, out, cfg, fixtures):
    subprocess.run([binary, "keys", "--file", f"{out}/keys.json", "create", "--name", label],
                   check=True, stdout=subprocess.DEVNULL)
    dump = f"{out}/cg.{label}"
    log = open(f"{out}/{label}.log", "w")
    gw = subprocess.Popen(["valgrind", "--tool=callgrind", "--instr-atstart=no",
                           f"--callgrind-out-file={dump}", binary, "serve", "--config", cfg],
                          stdout=log, stderr=log)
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


def main():
    out, a, b = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3]
    os.makedirs(out, exist_ok=True)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    cfg = config(out, server.server_address[1])
    with open(f"{REPO}/scripts/perf/waf-engine/fixtures.json") as f:
        fixtures = json.load(f)
    ra = run(a, "a", out, cfg, fixtures)
    rb = run(b, "b", out, cfg, fixtures)
    print("| request | A instructions | B instructions | change | statuses A / B |\n| --- | ---: | ---: | ---: | --- |")
    for name, (ia, _, sa) in ra.items():
        ib, _, sb = rb[name]
        print(f"| {name} | {ia:,.0f} | {ib:,.0f} | {(ib / ia - 1) * 100:+.1f}% | {sa} / {sb} |")
    for name, (ia, pa, _) in ra.items():
        ib, pb, _ = rb[name]
        if abs(ib / ia - 1) <= 0.03:
            continue
        ca, cb = self_costs(pa), self_costs(pb)
        grew = sorted(((cb.get(k, 0) - ca.get(k, 0), k) for k in set(ca) | set(cb)), reverse=True)
        print(f"\n== {name}: own instructions per request that grew most (B - A)")
        for d, k in grew[:25]:
            print(f"{d:>10,.0f}  {cb.get(k, 0):>10,.0f}  {k[:170]}")
        print("-- shrank most")
        for d, k in grew[-6:]:
            print(f"{d:>10,.0f}  {cb.get(k, 0):>10,.0f}  {k[:170]}")


main()
