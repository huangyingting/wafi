"""Markdown tables from the proxy comparison's JSON lines (run.sh, campaign.sh,
attack.sh), one table a category: a row a workload, a column an engine.

  report.py <result.jsonl>...    (or a campaign's directory)
"""

import collections
import json
import pathlib
import sys

ORDER = ["wafi", "nginx", "haproxy", "envoy", "caddy"]


def engine(proxy):
    return proxy.split("-")[0]


def load(args):
    rows = []
    for a in args:
        p = pathlib.Path(a)
        for f in sorted(p.glob("*.jsonl")) if p.is_dir() else [p]:
            rows += [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
    return rows


def workload(r):
    unit = {"slow": " ms", "upload": " B", "mpupload": " B", "form": " B", "json": " B", "rate": " rps"}.get(r["kind"], "")
    return f"{r['kind']} {r['what']}{unit} c={r['n']}" if r["kind"] != "rate" else f"rate {r['n']} rps"


def table(title, rows, cell, note=""):
    engines = [e for e in ORDER if any(engine(r["proxy"]) == e for r in rows)]
    by = collections.OrderedDict()
    for r in rows:
        by.setdefault(workload(r), {})[engine(r["proxy"])] = r
    print(f"\n### {title}\n")
    if note:
        print(note + "\n")
    print("| workload | " + " | ".join(engines) + " |")
    print("| --- |" + " ---: |" * len(engines))
    for w, cells in by.items():
        print(f"| {w} | " + " | ".join(cell(cells[e]) if e in cells else "" for e in engines) + " |")


def k(n):
    return f"{n:,}"


def main():
    rows = load(sys.argv[1:])
    bench = [r for r in rows if "category" in r]
    calib = [r for r in bench if r["category"] == "calib"]
    if calib:
        print("\n### Calibration (nginx, h1 /1k, the same on every rig)\n")
        print("| rig | CPU | rps | CPU % |")
        print("| --- | --- | ---: | ---: |")
        for r in sorted(calib, key=lambda r: r["rig"]):
            print(f"| {r['rig']} | {r['cpu_model']} | {k(r['rps'])} | {r['cpu_pct']} |")
    for cat in ["plain", "extreme", "latency", "waf", "wafbig", "wafsize"]:
        rs = [r for r in bench if r["category"] == cat]
        if not rs:
            continue
        if cat == "latency":
            table("Latency at a fixed rate (wrk2; p50 / p99 / p99.9 ms)", rs,
                  lambda r: f"{r['p50_us']/1000:.2f} / {r['p99_us']/1000:.2f} / {r['p999_us']/1000:.1f}"
                  + ("" if r["rps"] >= 0.97 * r["n"] else f" (only {k(r['rps'])} rps)"))
            continue
        table(f"{cat}: requests/s", rs, lambda r: k(r["rps"]) + (f" ({r['errors'] + r['non2xx']} err)"
              if (r["errors"] + r["non2xx"]) and r["kind"] != "waf" else ""))
        table(f"{cat}: CPU time a request (µs; usr/sys/softirq % of the machine)", rs,
              lambda r: f"{r['cpu_us_per_req']:.0f} ({r['usr_pct']:.0f}/{r['sys_pct']:.0f}/{r['soft_pct']:.0f})"
              if r.get("cpu_us_per_req") else "")
        table(f"{cat}: latency p50 / p99 (ms)", [r for r in rs if "p99_us" in r],
              lambda r: f"{r['p50_us']/1000:.1f} / {r['p99_us']/1000:.1f}")
        table(f"{cat}: memory, idle → peak (MiB)", rs,
              lambda r: f"{r['rss_idle_kib']/1024:.0f} → {r['rss_peak_kib']/1024:.0f}")
    attacks = [r for r in rows if "attack" in r and "legit" in r]
    if attacks:
        def legit(r):
            l = r["legit"]
            bad = l.get("errors", 0) + l.get("non2xx", 0)
            return (f"{k(l.get('rps', 0))} rps, p99 {l.get('p99_us', 0)/1000:.1f} ms"
                    + (f", {k(bad)} failed" if bad else ""))
        for r in attacks:
            r.update(kind=r["attack"], what="", n=0)
        by = collections.OrderedDict()
        for r in attacks:
            by.setdefault(r["attack"], {})[engine(r["proxy"])] = r
        engines = [e for e in ORDER if any(engine(r["proxy"]) == e for r in attacks)]
        for title, cell in [
            ("Under attack: legitimate requests (1,000/s wanted, new connection each)", legit),
            ("Under attack: proxy machine CPU % and peak memory (MiB)",
             lambda r: f"{r['cpu_pct']:.0f}%, {r['rss_peak_kib']/1024:.0f}"),
            ("Under attack: what the attacker saw", lambda r: json.dumps(r["attacker"]).replace("|", "/")),
        ]:
            print(f"\n### {title}\n")
            print("| attack | " + " | ".join(engines) + " |")
            print("| --- |" + " --- |" * len(engines))
            for a, cells in by.items():
                print(f"| {a} | " + " | ".join(cell(cells[e]) if e in cells else "" for e in engines) + " |")


main()
