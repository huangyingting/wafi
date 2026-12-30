"""The App Gateway run's results as markdown tables (docs/benchmarks/evaluation.md,
"Azure Application Gateway WAF"): every engine of run.sh side by side.

    python3 -I summary.py <run dir>
"""
import json
import os
import sys
from collections import defaultdict

RUN = sys.argv[1]
ENGINES = ["appgw-waf", "wafi-waf", "wafi-waf33", "nginx-waf", "nginx-waf33"]
NAMES = {"appgw-waf": "App Gateway DRS 2.1", "wafi-waf": "WaFi CRS 4.32", "wafi-waf33": "WaFi CRS 3.3.2",
         "nginx-waf": "nginx CRS 4.32", "nginx-waf33": "nginx CRS 3.3.2"}


def load(name):
    path = os.path.join(RUN, name)
    if not os.path.exists(path):
        return []
    rows = []
    for line in open(path):
        line = line.strip()
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
    return rows


def pct(a, b):
    return f"{100.0 * a / b:.1f}%" if b else "–"


table = []  # (section, row label, {engine: value})


def add(section, label, values):
    table.append((section, label, values))


gt = {r["engine"]: r for r in load("gotestwaf.jsonl") if r.get("kind") == "gotestwaf"}
add("GoTestWAF", "score", {e: gt[e]["score"] for e in gt})
add("GoTestWAF", "true-positive / true-negative", {e: f'{gt[e]["tp_score"]} / {gt[e]["tn_score"]}' for e in gt})

bz = {}
for r in load("blazehttp.jsonl"):
    if r.get("mode") == "block403":
        bz[r["engine"]] = r
add("BlazeHTTP (judged by 403)", "attacks blocked", {e: f'{r["detection_pct"]}%' for e, r in bz.items()})
add("BlazeHTTP (judged by 403)", "benign blocked", {e: f'{r["fp_pct"]}%' for e, r in bz.items()})
add("BlazeHTTP (judged by 403)", "average ms a request", {e: r["avg_ms"] for e, r in bz.items()})

mix = {r["engine"]: r for r in load("verdicts.jsonl") if r.get("kind") == "mixcheck"}
add("E3 production mix", "legitimate refused (method policy apart)",
    {e: r["legit_refused_excl_method_policy"] for e, r in mix.items()})
add("E3 production mix", "attacks blocked", {e: f'{r["attacks_blocked"]} of {r["attacks"]}' for e, r in mix.items()})

ev = defaultdict(lambda: [0, 0, 0])
for r in load("evasion-summary.jsonl"):
    v = ev[r["engine"]]
    v[0] += r["detected"]; v[1] += r["bypassed"]; v[2] += r["refused"]
add("E5/E6 evasion (165 attacks)", "reached the backend", {e: v[1] for e, v in ev.items()})
add("E5/E6 evasion (165 attacks)", "detected (403)", {e: v[0] for e, v in ev.items()})

ds = defaultdict(lambda: defaultdict(lambda: [0, 0]))
for r in load("datasets.jsonl"):
    if r.get("kind") != "dataset":
        continue
    key = (r["set"], r["label"])
    stopped = r.get("blocked", 0) + r.get("refused", 0)
    ds[key][r["engine"]][0] += stopped
    ds[key][r["engine"]][1] += r["n"]
    if r["set"] == "payloads":
        k2 = ("payloads-header", r["label"]) if r.get("position") == "header" else None
        if k2:
            ds[k2][r["engine"]][0] += stopped
            ds[k2][r["engine"]][1] += r["n"]
for (s, label), title in [(("payloads", "attack"), "E9 payloads stopped"),
                          (("payloads-header", "attack"), "E9 payloads in headers stopped"),
                          (("csic", "attack"), "CSIC 2010 anomalous stopped"),
                          (("csic", "benign"), "CSIC 2010 normal blocked"),
                          (("cve", "attack"), "E10 CVE PoCs stopped"),
                          (("cve", "benign"), "E10 benign look-alikes blocked"),
                          (("httpparams", "attack"), "E16 HttpParams attacks stopped"),
                          (("httpparams", "benign"), "E16 HttpParams normal blocked")]:
    got = ds.get((s, label))
    if not got:
        continue
    if s == "cve":
        add("Datasets", title, {e: f"{v[0]} of {v[1]}" for e, v in got.items()})
    else:
        add("Datasets", title, {e: pct(*v) for e, v in got.items()})

wf = {r["engine"]: r for r in load("waffled.jsonl") if r.get("requests") == "bypass-database"}
add("E14 WAFFLED (32 bypass shapes)", "reached a framework parsed", {e: r["reached_parsed"] for e, r in wf.items()})

wb = defaultdict(lambda: [0, 0])
for r in load("wafbypass.jsonl"):
    if r.get("kind") == "waf-bypass":
        wb[r["engine"]][0] += r.get("bypassed", 0)
        wb[r["engine"]][1] += r.get("falsed", 0)
add("E13 nemesida waf-bypass", "attacks let through", {e: v[0] for e, v in wb.items()})
add("E13 nemesida waf-bypass", "benign blocked", {e: v[1] for e, v in wb.items()})

for r in load("mutation.jsonl"):
    if r.get("kind") == "mutation":
        add("E15 SQLi mutation", f'{r["tool"]}: bypass found', {r["engine"]: f'{r["bypassed"]} of {r["attacked"]}'})

for r in load("slo.jsonl"):
    if r.get("kind") == "capacity":
        add("Capacity (production mix, from 500 req/s up)", f'p99 ≤ {r.get("slo_ms")} ms, req/s',
            {r["engine"]: r.get("capacity_rps")})

for r in load("h2spec.jsonl"):
    add("Protocol", "h2spec failed (of 147)", {r["engine"]: r["failed"]})
sm = defaultdict(lambda: defaultdict(int))
for r in load("smuggle.jsonl"):
    if r.get("kind") == "smuggle":
        sm[r["engine"]][r["verdict"]] += 1
add("Protocol", "smuggle.py probes: verdicts",
    {e: ", ".join(f"{k} {n}" for k, n in sorted(v.items())) for e, v in sm.items()})
for r in load("smuggler.jsonl"):
    if r.get("kind") == "smuggler":
        add("Protocol", f'smuggler {r["config"]}: potential desyncs / refused',
            {r["engine"]: f'{r["potential_clte"] + r["potential_tecl"]} / {r["refused_4xx"]} of {r["ok"]}'})
for r in load("tls.jsonl"):
    if r.get("kind") == "tls":
        add("Protocol", "testssl: high / medium / low findings",
            {r["engine"]: f'{r["high"]} / {r["medium"]} / {r["low"]}'})

lim = defaultdict(dict)
for r in load("limits.jsonl"):
    lim[(r["probe"], r["offset_kib"])][r["engine"]] = r["status"]
for (probe, kib), v in sorted(lim.items()):
    add("Large bodies (status)", f"{probe}, attack after {kib} KiB", v)

# Merge rows of one (section, label) and print.
merged = {}
order = []
for s, l, v in table:
    if not v:
        continue
    if (s, l) not in merged:
        merged[(s, l)] = {}
        order.append((s, l))
    merged[(s, l)].update(v)
section = None
for s, l in order:
    if s != section:
        section = s
        print(f"\n#### {s}\n")
        print("| | " + " | ".join(NAMES[e] for e in ENGINES) + " |")
        print("| --- |" + " ---: |" * len(ENGINES))
    v = merged[(s, l)]
    print(f"| {l} | " + " | ".join(str(v.get(e, "–")) for e in ENGINES) + " |")
