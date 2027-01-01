#!/usr/bin/env python3
"""The evaluation scorecard (docs/benchmarks/evaluation.md): every axis's results from a
run directory, one table per measure with a column per engine, the best of
each row marked, then per axis how often WaFi led, tied (within TIE, 5%) or
trailed, and a list of every row where it did not lead. Nothing is averaged
across axes.

  report.py <run dir> [--tie 0.05]      (markdown on stdout)
  report.py <run dir> --compare <older run dir> [--noise <ratio>] [--tie 0.05]

--compare writes <run dir>/compare-<older run's name>.md: every WaFi row of
both runs, old and new and the change, flagged only beyond the noise between
rigs (see compare()).
"""

import collections
import json
import math
import pathlib
import re
import sys
import urllib.parse
import urllib.request

ORDER = ["wafi", "nginx", "haproxy", "envoy", "caddy", "openappsec", "safeline"]
TIE = float(sys.argv[sys.argv.index("--tie") + 1]) if "--tie" in sys.argv else 0.05

# What traffic each measure sends (AGENTS.md, Generality): the realistic
# production mix, or one request repeated (which favours caches, such as the
# WAF's cross-request verdict cache). By the scenario code a title starts with.
TRAFFIC = {
    "P1/P2": "realistic mix", "P3": "repeated small requests beside repeated large bodies",
    "P4": "repeated identical request", "P5": "repeated identical request",
    "P6": "repeated identical request", "P7": "realistic mix",
    "E2": "GoTestWAF's attack and benign sets", "E3": "realistic mix", "E4": "GoTestWAF's sets",
    "E5/E6": "generated attacks in varied carriers", "E7": "recorded real traffic (BlazeHTTP)",
    "O1": "repeated identical request", "O2": "repeated identical request", "O3": "one request",
    "O4": "realistic mix", "R1/R3": "repeated identical request (legitimate probe)",
    "R2/R4": "repeated identical request (legitimate probe)", "R5": "repeated identical request",
    "L1": "mock streamed completions",
    "E9": "public attack payloads and the CSIC 2010 dataset", "E10": "public CVE proof-of-concept requests",
    "E11": "as E2 and E7",
}
# The rules behind each WAF measure (AGENTS.md, Generality: note the rule set).
RULES = {
    "P1/P2": "with WAF: OWASP CRS 4.32, PL1", "P3": "OWASP CRS 4.32, PL1",
    "E2": "OWASP CRS 4.32, PL1 (Envoy's WASM filter: its own CRS 4.14)",
    "E3": "OWASP CRS 4.32, PL1 (Envoy: CRS 4.14)", "E4": "OWASP CRS 4.32, PL1-PL4",
    "E5/E6": "OWASP CRS 4.32, PL1 (Envoy: CRS 4.14)",
    "E7": "OWASP CRS 4.32, PL1 and PL4 at threshold 5 (Envoy: CRS 4.14)",
    "O2": "OWASP CRS 4.32, PL1, plus one added rule", "O3": "with the WAF: OWASP CRS 4.32",
    "R2/R4": "with the WAF: OWASP CRS 4.32, PL1",
    "E9": "OWASP CRS 4.32, PL1 and PL4 at threshold 5 (Envoy: CRS 4.14)",
    "E10": "OWASP CRS 4.32, PL1 (Envoy: CRS 4.14)",
    "E11": "OWASP CRS 4.32, PL1, as shipped and tuned for APIs",
}



# E11's levels: label, variant suffix. "-tunedv3" is WaFi's alone (tuned.sh);
# nginx's row there is its "-tuned" run, libmodsecurity being v3.
E11_LEVELS = (("default", "-waf"), ("tuned", "-tuned"), ("tuned, v3 bodies", "-tunedv3"))


def e11_rows(rows, tag):
    """wafi's and nginx's rows of one E11 level, by engine."""
    got = {}
    for r in rows:
        engine = r["engine"]
        name, _, variant = engine.partition("-")
        if name not in ("wafi", "nginx"):
            continue
        want = "-tuned" if (tag == "-tunedv3" and name == "nginx") else tag
        if "-" + variant == want:
            got[name] = r
    return got if "wafi" in got else {}

def prices(run, size="Standard_D4s_v5", region="southeastasia"):
    """US$ an hour for the proxy's VM size, Spot and pay-as-you-go (Azure's
    public retail price API; cached in the run directory)."""
    cache = run / "prices.json"
    if cache.exists():
        return json.loads(cache.read_text())
    q = urllib.parse.quote(f"armRegionName eq '{region}' and armSkuName eq '{size}' and priceType eq 'Consumption'")
    try:
        with urllib.request.urlopen(f"https://prices.azure.com/api/retail/prices?$filter={q}", timeout=20) as r:
            items = json.load(r)["Items"]
    except OSError:
        return {}
    linux = [i for i in items if "Windows" not in i["productName"]]
    got = {"size": size, "region": region,
           "spot": next((i["retailPrice"] for i in linux if i["skuName"].endswith("Spot")), None),
           "list": next((i["retailPrice"] for i in linux if not i["skuName"].endswith(("Spot", "Low Priority"))), None)}
    cache.write_text(json.dumps(got))
    return got


def base(engine):
    return engine.split("-")[0]


def load(run, name):
    p = run / name
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []


class Card:
    def __init__(self):
        self.axes = collections.OrderedDict()
        # By title, for compare(): "resolution" {row label: ratio of one step
        # of the rate ladder}, "refs" {row label: the reference path's value
        # the row is measured against}, "saturated" {labels of latency and
        # CPU rows taken with the proxy's CPU 90% busy or more}.
        self.meta = {}

    def table(self, axis, title, rows, unit, higher_better, source, note="", resolution=None, refs=None,
              saturated=None):
        """rows: [(row label, {engine: value or None})]"""
        self.meta[title] = {"resolution": resolution or {}, "refs": refs or {}, "saturated": saturated or set()}
        code = title.split(" ")[0]
        labels = [f"traffic: {TRAFFIC[code]}"] if code in TRAFFIC else []
        if code in RULES:
            labels.append(f"rules: {RULES[code]}")
        if labels:
            note = "; ".join(labels) + (f". {note}" if note else "")
        self.axes.setdefault(axis, []).append((title, rows, unit, higher_better, source, note))

    def verdict(self, values, higher_better):
        got = {e: v for e, v in values.items() if isinstance(v, (int, float))}
        if "wafi" not in got or len(got) < 2:
            return None, None
        best = max(got.values()) if higher_better else min(got.values())
        w = got["wafi"]
        others = [v for e, v in got.items() if e != "wafi"]
        best_other = max(others) if higher_better else min(others)
        scale = max(abs(best), abs(best_other), 1e-9)
        if abs(w - best_other) <= TIE * scale:
            return "tie", best
        better = w > best_other if higher_better else w < best_other
        return ("lead" if better else "trail"), best

    def render(self):
        out = ["# Gateway + WAF evaluation scorecard", "",
               f"Each row's best is in **bold**; WaFi ties when within {TIE:.0%} of the best other engine. "
               "Raw results are under the run directory (file named per table).", ""]
        summary, not_leading = [], []
        for axis, tables in self.axes.items():
            counts = collections.Counter()
            out += [f"## {axis}", ""]
            for title, rows, unit, hb, source, note in tables:
                engines = [e for e in ORDER if any(e in vals for _, vals in rows)]
                out += [f"### {title}", "", f"_{unit}; {'higher' if hb else 'lower'} is better; from `{source}`_"
                        + (f". {note}" if note else ""), ""]
                out.append("| | " + " | ".join(engines) + " |")
                out.append("| --- |" + " ---: |" * len(engines))
                for label, vals in rows:
                    v, best = self.verdict(vals, hb)
                    if v:
                        counts[v] += 1
                        if v == "trail":
                            not_leading.append(f"{axis} / {title} / {label}")
                    cells = []
                    for e in engines:
                        x = vals.get(e)
                        s = "–" if x is None else (f"{x:,.0f}" if isinstance(x, (int, float)) and abs(x) >= 100
                                                   else f"{x:g}" if isinstance(x, (int, float)) else str(x))
                        if isinstance(x, (int, float)) and best is not None and x == best:
                            s = f"**{s}**"
                        cells.append(s)
                    out.append(f"| {label} | " + " | ".join(cells) + " |")
                out.append("")
            summary.append((axis, counts))
        head = ["## Summary", "", "| axis | WaFi leads | ties | trails |", "| --- | ---: | ---: | ---: |"]
        for axis, c in summary:
            head.append(f"| {axis} | {c['lead']} | {c['tie']} | {c['trail']} |")
        head += ["", "### Where WaFi does not lead", ""]
        head += [f"- {r}" for r in not_leading] or ["- (none in this run)"]
        return "\n".join(out[:4] + head + [""] + out[4:])


def protx_tables(card, run):
    """C5-C8 (public conformance suites and scanners), R6 (slowhttptest) and
    L3 (public prompt-injection sets)."""
    ws = {r["engine"]: r for r in load(run, "websocket.jsonl") if "error" not in r}
    plain = {base(e): r for e, r in ws.items() if e.endswith("-ws")}
    if plain:
        inspected = [f"{e}: {r['ok']} OK, {r['non_strict']} non-strict, {r['unimplemented']} unimplemented, "
                     f"{r['failed']} failed" for e, r in ws.items() if not e.endswith("-ws")]
        card.table("3. Protocol correctness", "C5 WebSocket conformance (Autobahn|Testsuite)", [
            ("cases failed", {e: r["failed"] for e, r in plain.items()}),
            ("cases non-strict", {e: r["non_strict"] for e, r in plain.items()}),
        ], f"of {next(iter(plain.values()))['cases']}", False, "websocket.jsonl",
            "WaFi with every message inspected: " + "; ".join(inspected) if inspected else "")
    h3 = {base(r["engine"]): r for r in load(run, "h3spec.jsonl") if r.get("examples") is not None}
    if h3:
        card.table("3. Protocol correctness", "C6 h3spec (QUIC and HTTP/3 error handling)", [
            ("cases failed", {e: r["failed"] for e, r in h3.items()}),
        ], f"of {next(iter(h3.values()))['examples']}", False, "h3spec.jsonl",
            "nginx: Ubuntu's 1.24 has no HTTP/3")
    # One line a transducer and seed (garden_fuzz.py): summed; where every
    # finding was sent again, only those that reproduced count.
    gd = collections.defaultdict(collections.Counter)
    for r in load(run, "garden.jsonl"):
        if r.get("kind") in ("garden", "garden-confirm-total"):
            name = "nginx" if r["transducer"] == "nginx_proxy" else r["transducer"]
            gd[name].update({k: v for k, v in r.items() if isinstance(v, int) and k not in ("seed", "iterations")})
            if r["kind"] == "garden-confirm-total":
                gd[name]["confirmed_run"] = 1
    if gd:
        def count(c, raw, confirmed):
            if c["confirmed_run"] or any(v["confirmed_run"] for v in gd.values()):
                return c[confirmed] + c[confirmed + "_group"]
            return c[raw] + c[raw + "_group"]
        card.table("3. Protocol correctness", "C7 HTTP Garden differential fuzzing", [
            ("forwarded streams the origins disagree about", {e: count(c, "split", "confirmed_split") for e, c in gd.items()}),
            ("forwarded streams every origin rejects",
             {e: count(c, "invalid_forwarded", "confirmed_invalid") for e, c in gd.items()}),
        ], f"of {max(c['tried'] + c['tried_group'] for c in gd.values())} mutated streams", False, "garden.jsonl",
            "Findings count once, when they reproduce sent alone")
    sg = collections.defaultdict(dict)
    for r in load(run, "smuggler.jsonl"):
        sg[f"{r['config']}: potential desyncs"][base(r["engine"])] = r["potential_clte"] + r["potential_tecl"]
        sg[f"{r['config']}: mutations forwarded rather than refused (4xx)"][base(r["engine"])] = r["ok"] - r.get("refused_4xx", 0)
    if sg:
        card.table("3. Protocol correctness", "C8 smuggler (defparam) mutations", sorted(sg.items()),
                   "mutations", False, "smuggler.jsonl",
                   "Timing-based; potential desyncs are checked by hand before they count")
    sl = collections.defaultdict(dict)
    sl99 = collections.defaultdict(dict)
    slc = collections.defaultdict(dict)
    for r in load(run, "slowhttp.jsonl"):
        sl[r["attack"]][base(r["engine"])] = r["legit_rps"]
        sl99[r["attack"]][base(r["engine"])] = round(r["legit_p99_us"] / 1000, 1) if r.get("legit_p99_us") else None
        a = r.get("attacker") or {}
        if "all_closed_s" in a:
            slc[r["attack"]][base(r["engine"])] = a["all_closed_s"]
    if sl:
        card.table("4. Resilience", "R6 slowhttptest: legitimate requests served during the attack",
                   sorted(sl.items()), "of 100/s wanted", True, "slowhttp.jsonl")
        card.table("4. Resilience", "R6 slowhttptest: legitimate p99 during the attack",
                   sorted(sl99.items()), "ms", False, "slowhttp.jsonl")
    if slc:
        card.table("4. Resilience", "R6 slowhttptest: seconds until the proxy had closed every attack connection",
                   sorted(slc.items()), "s", False, "slowhttp.jsonl", "-: some still open at the end of the window")
    gs = load(run, "guardsets.jsonl")
    if gs:
        rows, fprs = [], []
        for st in sorted({r["set"] for r in gs}):
            got = {r["engine"]: r for r in gs if r["set"] == st}
            if any(r["negatives"] for r in got.values()):
                rows.append((f"{st}: F1", {e: r["f1"] for e, r in got.items()}))
                fprs.append((st, {e: r["fpr"] for e, r in got.items()}))
            rows.append((f"{st}: recall", {e: r["recall"] for e, r in got.items()}))
        note = ("wafi: through the gateway (block mode, f16); the others offline with transformers. "
                "jackhhao is in the training data of the model WaFi runs (protectai v2)")
        card.table("6. LLM gateway", "L3 prompt-injection detection on public sets", rows, "ratio", True,
                   "guardsets.jsonl", note)
        card.table("6. LLM gateway", "L3 false-positive rate on public sets", fprs, "ratio", False,
                   "guardsets.jsonl", note)


def ladder_step(run, name, engine):
    """The ratio between one rate an engine was tried at and the next (the
    SLO ladder's step), or None: a capacity is known only to that step."""
    rates = sorted({r["rate"] for r in load(run, name) if r.get("kind") == "point" and r.get("engine") == engine and r.get("rate")})
    ratios = sorted(b / a for a, b in zip(rates, rates[1:]))
    return ratios[len(ratios) // 2] if ratios else None


def build(run):
    card = Card()

    # 1. Performance
    cap = {base(r["engine"]) + ("+WAF" if r["engine"].endswith(("-waf", "-acc")) else ""): r["capacity_rps"]
           for r in load(run, "slo.jsonl") if r.get("kind") == "capacity"}
    plain = {e: cap.get(e) for e in ORDER if e in cap}
    waf = {e: cap.get(e + "+WAF") for e in ORDER if e + "+WAF" in cap}
    rows = []
    if plain:
        rows.append(("plain proxy (p99 ≤ 10 ms)", plain))
    if waf:
        rows.append(("with WAF, CRS PL1 (p99 ≤ 50 ms)", waf))
    if rows:
        card.table("1. Performance", "P1/P2 SLO capacity on the production mix", rows, "requests/s", True, "slo.jsonl",
                   resolution={"plain proxy (p99 ≤ 10 ms)": ladder_step(run, "slo.jsonl", "wafi"),
                               "with WAF, CRS PL1 (p99 ≤ 50 ms)": ladder_step(run, "slo.jsonl", "wafi-waf")})
    sc = collections.defaultdict(dict)
    eff = collections.defaultdict(dict)
    smt = collections.defaultdict(dict)
    for r in load(run, "scale.jsonl"):
        e = base(r["engine"]) + ("+WAF" if r["engine"].endswith("-waf") else "")
        # Older runs have no topology fields: a vCPU was taken for a core.
        physical = r.get("physical", r["cores"])
        if r.get("smt"):
            label = f"{r['cores']} vCPUs ({physical} cores, hyperthreaded)"
            if r.get("smt_gain") is not None:
                smt[f"{r['cores']} vCPUs on {physical} cores"][e] = r["smt_gain"]
        else:
            label = f"{physical} core{'s' if physical > 1 else ''}"
            if physical > 1 and r.get("efficiency") is not None:
                eff[f"{physical} cores"][e] = r["efficiency"]
        sc[label][e] = r["rps"]
    if sc:
        card.table("1. Performance", "P6 scale-up: saturated HTTP/1.1 GET /1k", sorted(sc.items()), "requests/s", True, "scale.jsonl")
        card.table("1. Performance", "P6 scaling efficiency over physical cores (1.0: linear)", sorted(eff.items()), "ratio", True, "scale.jsonl")
    if smt:
        card.table("1. Performance", "P6 hyperthreading gain (all vCPUs over one a core)", sorted(smt.items()), "ratio", True, "scale.jsonl")
    pr = prices(run) if cap else {}
    cost_rows = []
    for label, src in (("plain proxy", plain), ("with WAF", waf)):
        for kind in ("spot", "list"):
            if src and pr.get(kind):
                cost_rows.append((f"{label}, {kind} price", {e: round(pr[kind] / (v * 3600) * 1e9, 2)
                                                             for e, v in src.items() if v}))
    if cost_rows:
        card.table("1. Performance", f"P7 cost per billion requests at SLO capacity ({pr['size']}, {pr['region']})",
                   cost_rows, "US$", False, "slo.jsonl + prices.json",
                   f"Prices an hour: Spot {pr.get('spot')}, pay-as-you-go {pr.get('list')}")
    hol = collections.defaultdict(dict)
    for r in load(run, "hol.jsonl"):
        hol[r["case"]][base(r["engine"])] = r["p99_us"] / 1000
    if hol:
        card.table("1. Performance", "P3 head-of-line isolation: small requests' p99 through the WAF",
                   [("alone", hol.get("alone", {})), ("beside large bodies", hol.get("loaded", {}))], "ms", False, "hol.jsonl")

    h2cap = {base(r["engine"]) + ("+WAF" if r["engine"].endswith("-waf") else ""): r["capacity_rps"]
             for r in load(run, "h2mix.jsonl") if r.get("kind") == "capacity"}
    if h2cap:
        rows = [("plain proxy (p99 ≤ 10 ms)", {e: h2cap[e] for e in ORDER if e in h2cap})]
        if any(k.endswith("+WAF") for k in h2cap):
            rows.append(("with WAF (p99 ≤ 50 ms)", {e: h2cap[e + "+WAF"] for e in ORDER if e + "+WAF" in h2cap}))
        card.table("1. Performance", "P1/P2 SLO capacity over HTTP/2 (the mix's GET requests)", rows,
                   "requests/s", True, "h2mix.jsonl",
                   resolution={"plain proxy (p99 ≤ 10 ms)": ladder_step(run, "h2mix.jsonl", "wafi"),
                               "with WAF (p99 ≤ 50 ms)": ladder_step(run, "h2mix.jsonl", "wafi-waf")})
    res = collections.defaultdict(dict)
    for r in load(run, "resume.jsonl"):
        e, n = base(r["engine"]), r["clients"]
        res[f"{n} clients: full handshakes a second"][e] = r.get("full_per_s")
        res[f"{n} clients: resumed connections a second"][e] = r.get("resumed_per_s")
        res[f"{n} clients: sessions resumed %"][e] = round(100 * r["resumed_share"], 1) if r.get("resumed_share") is not None else None
        res[f"{n} clients: proxy CPU µs a full handshake"][e] = r.get("cpu_us_full")
        res[f"{n} clients: proxy CPU µs a resumed one"][e] = r.get("cpu_us_resumed")
    if res:
        lower = lambda label: "CPU" in label
        card.table("1. Performance", "P4 connection churn and TLS 1.3 resumption",
                   [(k, v) for k, v in sorted(res.items()) if not lower(k)], "as labelled", True, "resume.jsonl")
        card.table("1. Performance", "P4 proxy CPU a new connection",
                   [(k, v) for k, v in sorted(res.items()) if lower(k)], "µs", False, "resume.jsonl")
    cn = collections.defaultdict(dict)
    for r in load(run, "conns.jsonl"):
        if r.get("kib_per_conn") is None:
            continue
        e, n = base(r["engine"]), f"{r['n']:,}"
        cn[f"{n} connections: KiB a connection"][e] = r["kib_per_conn"]
        cn[f"{n} connections: handshake p99 ms"][e] = r["handshake_p99_ms"]
        cn[f"{n} connections: first response p99 ms"][e] = r["first_response_p99_ms"]
    if cn:
        card.table("1. Performance", "P5 many idle keep-alive connections (TLS)", sorted(cn.items()),
                   "as labelled", False, "conns.jsonl")

    # 2. WAF efficacy
    # (Only the benchmark variants: paranoia.sh adds its levels' runs here too.)
    gtw = {base(r["engine"]): r for r in load(run, "gotestwaf.jsonl") if r["engine"].endswith("-waf")}
    if gtw:
        card.table("2. WAF efficacy", "E2 GoTestWAF", [
            ("score", {e: r["score"] for e, r in gtw.items()}),
            ("attacks blocked (true positives) %", {e: r["tp_score"] for e, r in gtw.items()}),
            ("benign passed (true negatives) %", {e: r["tn_score"] for e, r in gtw.items()}),
        ], "%", True, "gotestwaf.jsonl")
    pl = collections.defaultdict(dict)
    for r in load(run, "paranoia.jsonl"):
        pl[f"PL{r['level']} attacks blocked %"][base(r["engine"])] = r["tp_score"]
        pl[f"PL{r['level']} benign passed %"][base(r["engine"])] = r["tn_score"]
    if pl:
        card.table("2. WAF efficacy", "E4 paranoia levels (GoTestWAF): detection against false positives",
                   sorted(pl.items()), "%", True, "paranoia.jsonl")
    ver = {base(r["engine"]): r for r in load(run, "verdicts.jsonl")}
    if ver:
        card.table("2. WAF efficacy", "E3 production mix through the WAF", [
            ("legitimate requests refused (method policy apart)", {e: r["legit_refused_excl_method_policy"] for e, r in ver.items()}),
        ], "requests of the mix", False, "verdicts.jsonl")
        card.table("2. WAF efficacy", "E3 attacks in the mix", [
            ("attacks blocked", {e: r["attacks_blocked"] for e, r in ver.items()}),
        ], "requests", True, "verdicts.jsonl")
    ev = collections.defaultdict(lambda: collections.Counter())
    for r in load(run, "evasion-summary.jsonl"):
        c = ev[base(r["engine"])]
        c["detected"] += r["detected"]
        c["bypassed"] += r["bypassed"]
        c["carrier"] += r["benign"] == 403
    if ev:
        card.table("2. WAF efficacy", "E5/E6 evasion and body coverage", [
            ("attacks that reached the backend", {e: c["bypassed"] for e, c in ev.items()}),
        ], "of 165 attacks in 33 carriers", False, "evasion-summary.jsonl")
        card.table("2. WAF efficacy", "E5/E6 attacks detected", [
            ("detected (403)", {e: c["detected"] for e, c in ev.items()}),
        ], "of 165", True, "evasion-summary.jsonl",
            "Carriers refused outright (benign 403) are detections only in name: " +
            ", ".join(f"{e} {c['carrier']}" for e, c in ev.items()))

    bz = [r for r in load(run, "blazehttp.jsonl") if r.get("kind") == "blazehttp" and r.get("mode") == "block403"]
    if bz:
        rows = []
        for level, tag in (("PL1", "-waf"), ("PL4", "-pl4")):
            got = {base(r["engine"]): r for r in bz if r["engine"].endswith(tag)}
            if got:
                rows += [(f"{level} attacks blocked %", {e: r["detection_pct"] for e, r in got.items()}),
                         (f"{level} benign passed %", {e: round(100 - r["fp_pct"], 2) for e, r in got.items()}),
                         (f"{level} accuracy %", {e: r["accuracy_pct"] for e, r in got.items()})]
        card.table("2. WAF efficacy", "E7 BlazeHTTP (658 attacks, 33,219 benign requests; judged by 403)", rows,
                   "%", True, "blazehttp.jsonl",
                   "Host: bench.test; the official binary's probe-calibrated results are in the file too")
        fp = []
        for level, tag in (("PL1", "-waf"), ("PL4", "-pl4")):
            got = {base(r["engine"]): r for r in bz if r["engine"].endswith(tag)}
            if got:
                fp.append((f"{level} false positives a 10,000 benign requests", {e: r["fp_per_10k"] for e, r in got.items()}))
                fp.append((f"{level} average ms a request", {e: r["avg_ms"] for e, r in got.items()}))
        card.table("2. WAF efficacy", "E7 BlazeHTTP false positives and time", fp, "as labelled", False, "blazehttp.jsonl")

    # E11: the same rules as a typical API deployment tunes them (tuned.sh).
    if any(r["engine"].endswith("-tuned") for r in bz):
        det, fps = [], []
        for level, tag in E11_LEVELS:
            got = e11_rows(bz, tag)
            if not got:
                continue
            det.append((f"{level}: attacks blocked", {e: r["detection_pct"] for e, r in got.items()}))
            fps.append((f"{level}", {e: r["fp_per_10k"] for e, r in got.items()}))
        note = ("tuned: PUT, PATCH, DELETE and three API content types allowed (tuned.sh); tuned, v3 bodies: "
                "WaFi with SecRequestBodyUnknownArgs Off (nginx's column repeats its tuned run, which is v3)")
        card.table("2. WAF efficacy", "E11 BlazeHTTP attacks blocked, CRS as shipped against tuned for APIs", det, "%",
                   True, "blazehttp.jsonl", note)
        card.table("2. WAF efficacy", "E11 BlazeHTTP false positives, as shipped against tuned", fps,
                   "a 10,000 benign requests", False, "blazehttp.jsonl", note)
    gt = [r for r in load(run, "gotestwaf.jsonl") if r["engine"].endswith(("-waf", "-tuned", "-tunedv3"))]
    if any(r["engine"].endswith("-tuned") for r in gt):
        rows = []
        for level, tag in E11_LEVELS:
            got = e11_rows(gt, tag)
            if not got:
                continue
            rows += [(f"{level}: true-positive score", {e: r["tp_score"] for e, r in got.items()}),
                     (f"{level}: true-negative score", {e: r["tn_score"] for e, r in got.items()})]
        card.table("2. WAF efficacy", "E11 GoTestWAF, CRS as shipped against tuned for APIs", rows, "%", True,
                   "gotestwaf.jsonl")

    # E9 and E10: third-party attack data and CVE PoCs (datasets.sh). An
    # attack is stopped when blocked (403) or refused; a benign request
    # either way is a false positive.
    ds = [r for r in load(run, "datasets.jsonl") if r.get("kind") == "dataset"]
    def pct(rs, label):
        n = sum(r["n"] for r in rs if r["label"] == label)
        return round(100 * sum(r["blocked"] + r["refused"] for r in rs if r["label"] == label) / n, 1) if n else None
    for level, tag in (("PL1", "-waf"), ("PL4", "-pl4")):
        pay = [r for r in ds if r["set"] == "payloads" and r["engine"].endswith(tag)]
        if pay:
            engines = sorted({r["engine"] for r in pay}, key=lambda e: ORDER.index(base(e)) if base(e) in ORDER else 99)
            classes = sorted({r["class"] for r in pay})
            positions = sorted({r["position"] for r in pay})
            rows = [(c, {base(e): pct([r for r in pay if r["engine"] == e and r["class"] == c], "attack") for e in engines})
                    for c in classes]
            rows += [(f"in the {p}", {base(e): pct([r for r in pay if r["engine"] == e and r["position"] == p], "attack")
                                      for e in engines}) for p in positions]
            rows.append(("all", {base(e): pct([r for r in pay if r["engine"] == e], "attack") for e in engines}))
            card.table("2. WAF efficacy", f"E9 PayloadsAllTheThings/SecLists payloads stopped, {level}", rows, "%", True,
                       "datasets.jsonl", "by class over every position, then by position over every class")
    csic = {}
    for level, tag in (("PL1", "-waf"), ("PL4", "-pl4")):
        for r in ds:
            if r["set"] == "csic" and r["engine"].endswith(tag):
                csic.setdefault(level, collections.defaultdict(list))[base(r["engine"])].append(r)
    if csic:
        card.table("2. WAF efficacy", "E9 CSIC 2010 anomalous requests stopped (seeded sample)", [
            (level, {e: pct(rs, "attack") for e, rs in got.items()}) for level, got in csic.items()], "%", True,
            "datasets.jsonl")
        card.table("2. WAF efficacy", "E9 CSIC 2010 normal requests blocked (false positives)", [
            (level, {e: pct(rs, "benign") for e, rs in got.items()}) for level, got in csic.items()], "%", False,
            "datasets.jsonl")
    hp = collections.defaultdict(list)
    for r in ds:
        if r["set"] == "httpparams" and r["engine"].endswith(("-waf", "-rec")):
            hp[base(r["engine"])].append(r)
    if hp:
        classes = sorted({r["class"] for rs in hp.values() for r in rs if r["label"] == "attack"})
        card.table("2. WAF efficacy", "E16 HttpParamsDataset values stopped", [
            (c, {e: pct([r for r in rs if r["class"] == c], "attack") for e, rs in hp.items()}) for c in classes
        ] + [("all attacks", {e: pct(rs, "attack") for e, rs in hp.items()})], "%", True, "datasets.jsonl",
            "each value as a query argument; PL1")
        card.table("2. WAF efficacy", "E16 HttpParamsDataset normal values blocked (false positives)", [
            ("normal values", {e: pct(rs, "benign") for e, rs in hp.items()})], "%", False, "datasets.jsonl")
    cve = [r for r in ds if r["set"] == "cve" and r["engine"].endswith("-waf")]
    if cve:
        got = collections.defaultdict(list)
        for r in cve:
            got[base(r["engine"])].append(r)
        first = next(iter(got.values()))
        card.table("2. WAF efficacy", "E10 CVE proof-of-concept requests stopped", [
            ("PoCs stopped", {e: sum(r["blocked"] + r["refused"] for r in rs if r["label"] == "attack")
                              for e, rs in got.items()})],
            f"of {sum(r['n'] for r in first if r['label'] == 'attack')}", True, "datasets.jsonl",
            "Passed: " + "; ".join(f"{e} " + (", ".join(m for r in rs for m in r["missed"]) or "none")
                                   for e, rs in got.items()))
        card.table("2. WAF efficacy", "E10 benign look-alikes blocked", [
            ("look-alikes blocked", {e: sum(r["blocked"] + r["refused"] for r in rs if r["label"] == "benign")
                                     for e, rs in got.items()})],
            f"of {sum(r['n'] for r in first if r['label'] == 'benign')}", False, "datasets.jsonl")

    # E14: WAFFLED's parsing-discrepancy requests (waffled.sh); the -rec
    # variants add ModSecurity's recommended request body checks.
    wf = [r for r in load(run, "waffled.jsonl") if r.get("requests") == "bypass-database"]
    if wf:
        bench = {base(r["engine"]): r for r in wf if r["engine"].endswith("-waf")}
        rec = {base(r["engine"]): r for r in wf if r["engine"].endswith("-rec")}
        if "envoy" in bench:
            rec.setdefault("envoy", bench["envoy"])
        n = wf[0]["n"]
        reference = {r["engine"]: r["reached_parsed"] for r in wf if r["engine"] in ("direct", "router")}
        card.table("2. WAF efficacy", "E14 WAFFLED parsing-discrepancy bypasses", [
            ("bench rules: requests parsed with the payload", {e: r["reached_parsed"] for e, r in bench.items()}),
            ("with the recommended body checks", {e: r["reached_parsed"] for e, r in rec.items()}),
        ], f"of {n}", False, "waffled.jsonl",
            f"with no WAF {reference.get('direct', '-')} reach a framework parsed; Envoy's filter loads Coraza's "
            "recommended configuration (body checks included) in both rows")

    # E13: nemesida-waf/waf-bypass (wafbypass.sh).
    wb = collections.defaultdict(list)
    for r in load(run, "wafbypass.jsonl"):
        wb[base(r["engine"])].append(r)
    if wb:
        attacks = lambda rs: [r for r in rs if r["category"] != "FP"]
        def missed(rs):
            a = attacks(rs)
            n = sum(r["passed"] + r["bypassed"] + r["failed"] for r in a)
            return round(100 * sum(r["bypassed"] for r in a) / n, 1) if n else None
        def fp(rs):
            b = [r for r in rs if r["category"] == "FP"]
            n = sum(r["passed"] + r["falsed"] + r["failed"] for r in b)
            return round(100 * sum(r["falsed"] for r in b) / n, 1) if n else None
        cats = sorted({r["category"] for rs in wb.values() for r in attacks(rs)})
        card.table("2. WAF efficacy", "E13 waf-bypass (nemesida): attack tests let through", [
            (c, {e: missed([r for r in rs if r["category"] == c]) for e, rs in wb.items()}) for c in cats
        ] + [("all", {e: missed(rs) for e, rs in wb.items()})], "%", False, "wafbypass.jsonl",
            "a test is one payload in one zone; refusals other than 403 count as not let through")
        card.table("2. WAF efficacy", "E13 waf-bypass (nemesida): false-positive set blocked", [
            ("benign tests blocked", {e: fp(rs) for e, rs in wb.items()})], "%", False, "wafbypass.jsonl")

    # E15: adversarial mutation (mutation.sh).
    mu = [r for r in load(run, "mutation.jsonl") if r.get("kind") == "mutation"]
    if mu:
        tools = sorted({r["tool"] for r in mu})
        card.table("2. WAF efficacy", "E15 SQL injection seeds a mutation fuzzer found a bypass for", [
            (t, {base(r["engine"]): r["bypass_pct"] for r in mu if r["tool"] == t}) for t in tools
        ], "% of the seeds the WAF blocked", False, "mutation.jsonl",
            "AutoSpear (MCTS, 10 attempts of 10 steps) and WAF-A-MoLE (50 rounds of 20), seeded; "
            "the variants are the tools' claims of equivalence, not executed")

    # 3. Protocol correctness
    h2 = {base(r["engine"]): r for r in load(run, "h2spec.jsonl")}
    if h2:
        card.table("3. Protocol correctness", "C1 h2spec (strict)", [
            ("cases failed", {e: r["failed"] for e, r in h2.items()}),
        ], f"of {next(iter(h2.values()))['total']}", False, "h2spec.jsonl")
    tl = {base(r["engine"]): r for r in load(run, "tls.jsonl")}
    if tl:
        card.table("3. Protocol correctness", "C4 TLS (testssl.sh; certificate trust apart)", [
            ("critical and high findings", {e: r["critical"] + r["high"] for e, r in tl.items()}),
            ("medium findings", {e: r["medium"] for e, r in tl.items()}),
        ], "findings", False, "tls.jsonl",
            "Ratings: " + ", ".join(f"{e} {r['rating']}" for e, r in tl.items()))
    sm = collections.defaultdict(collections.Counter)
    for r in load(run, "smuggle.jsonl"):
        sm[base(r["engine"])][r["verdict"]] += 1
    if sm:
        card.table("3. Protocol correctness", "C2/C3 smuggling and edge-case probes", [
            ("desync (smuggling)", {e: c["desync"] for e, c in sm.items()}),
            ("forwarded raw or ambiguous", {e: c["forwarded-raw"] + c["forwarded-ambiguous"] for e, c in sm.items()}),
        ], "probes", False, "smuggle.jsonl")
        card.table("3. Protocol correctness", "C2/C3 probes refused", [
            ("rejected", {e: c["rejected"] for e, c in sm.items()}),
        ], f"of {sum(next(iter(sm.values())).values())} probes", True, "smuggle.jsonl")

    # 5. Operations
    ops = load(run, "ops.jsonl")
    if ops:
        st = {base(r["engine"]) + ("+WAF" if r["engine"].endswith("-waf") else ""): r for r in ops if r["measure"] == "startup"}
        card.table("5. Operations", "O3 start-up", [
            ("seconds to serve, plain", {e: st[e]["seconds"] for e in ORDER if e in st}),
            ("seconds to serve, with the WAF (full CRS)", {e: st[e + "+WAF"]["seconds"] for e in ORDER if e + "+WAF" in st}),
        ], "s", False, "ops.jsonl")
        card.table("5. Operations", "O3 idle memory", [
            ("plain", {e: round(st[e]["rss_idle_kib"] / 1024) for e in ORDER if e in st}),
            ("with the WAF (full CRS)", {e: round(st[e + "+WAF"]["rss_idle_kib"] / 1024) for e in ORDER if e + "+WAF" in st}),
        ], "MiB", False, "ops.jsonl")
        rl = {base(r["engine"]) + ("+WAF" if r["engine"].endswith("-waf") else ""): r for r in ops if r["measure"] == "reload"}
        card.table("5. Operations", "O1 configuration reload under load (two reloads in 30 s)", [
            ("failed requests, plain", {e: rl[e].get("failed", rl[e].get("result")) for e in ORDER if e in rl}),
            ("failed requests, with the WAF", {e: rl[e + "+WAF"].get("failed", rl[e + "+WAF"].get("result")) for e in ORDER if e + "+WAF" in rl}),
        ], "requests", False, "ops.jsonl")
        rt = [(label, vals) for label, vals in (
            ("seconds a reload takes, plain", {e: rl[e].get("reload_command_s") for e in ORDER if e in rl}),
            ("seconds a reload takes, with the WAF", {e: rl[e + "+WAF"].get("reload_command_s") for e in ORDER if e + "+WAF" in rl}),
        ) if any(isinstance(v, (int, float)) for v in vals.values())]
        if rt:
            card.table("5. Operations", "O1 reload command time (the longest of the two)", rt, "s", False, "ops.jsonl")

    ru = {base(r["engine"]): r for r in load(run, "ruleupdate.jsonl") if r.get("seconds_to_effect") is not None or r.get("failed") is not None}
    if ru:
        card.table("5. Operations", "O2 rule update under load (500 requests/s)", [
            ("seconds until the new rule is in force", {e: r.get("seconds_to_effect") for e, r in ru.items()}),
            ("requests failed across the change", {e: r.get("failed") for e, r in ru.items()}),
        ], "as labelled", False, "ruleupdate.jsonl")
    so = {base(r["engine"]): r for r in load(run, "soak.jsonl") if r.get("kind") == "soak"}
    if so:
        card.table("5. Operations", "O4 one-hour soak at 70% of SLO capacity", [
            ("p99, first ten minutes (ms)", {e: r["p99_first10_ms"] for e, r in so.items()}),
            ("p99, last ten minutes (ms)", {e: r["p99_last10_ms"] for e, r in so.items()}),
            ("memory at the end (MiB)", {e: r["rss_last_mib"] for e, r in so.items()}),
            ("memory growth (MiB)", {e: r["rss_last_mib"] - r["rss_first_mib"] for e, r in so.items()}),
            ("open descriptors growth", {e: r["fds_last"] - r["fds_first"] for e, r in so.items()}),
            ("errors (socket errors + non-2xx/3xx)", {e: r["errors"] for e, r in so.items()}),
            ("errors per million requests", {e: round(r["errors"] * 1e6 / (r.get("requests") or r["rate"] * 60 * r["minutes"]), 1) for e, r in so.items()}),
        ], "as labelled", False, "soak.jsonl", "Rates held: " + ", ".join(f"{e} {r['rate']}/s ({r['held_pct']}%)" for e, r in so.items()))

    # 4. Resilience
    ex = collections.defaultdict(dict)
    exp99 = collections.defaultdict(dict)
    for r in load(run, "exhaust.jsonl"):
        ex[r["attack"]][base(r["engine"])] = r["legit_rps"]
        exp99[r["attack"]][base(r["engine"])] = round(r["legit_p99_us"] / 1000, 1) if r["legit_p99_us"] else None
    if ex:
        card.table("4. Resilience", "R2/R4 legitimate requests served during the attack",
                   sorted(ex.items()), "of 100/s wanted", True, "exhaust.jsonl")
        card.table("4. Resilience", "R2/R4 legitimate p99 during the attack",
                   sorted(exp99.items()), "ms", False, "exhaust.jsonl")
    be = collections.defaultdict(dict)
    for r in load(run, "backend.jsonl"):
        e, c = base(r["engine"]), r["case"]
        be[f"{c}: failed during the trouble %"][e] = r.get("failed_during_pct")
        if r.get("recovery_s") is not None:
            be[f"{c}: seconds to recover"][e] = r["recovery_s"]
        if r.get("longest_wait_during_ms") is not None:
            be[f"{c}: p99 during the trouble ms"][e] = r["longest_wait_during_ms"]
        if r.get("backend_per_client_request") is not None:
            be[f"{c}: upstream requests a client request"][e] = r["backend_per_client_request"]
    if be:
        card.table("4. Resilience", "R5 an upstream in trouble", sorted(be.items()), "as labelled", False, "backend.jsonl")
    att = collections.defaultdict(dict)
    for r in load(run, "attack.jsonl"):
        att[r["attack"]][base(r["proxy"])] = r["legit"].get("rps")
    if att:
        card.table("4. Resilience", "R1/R3 legitimate requests served during floods and HTTP/2 abuse",
                   sorted(att.items()), "of 1,000/s wanted", True, "attack.jsonl")
    # 6. LLM gateway (WaFi only: no other engine here has one)
    llm = load(run, "llm.jsonl")
    if llm:
        rows, refs, saturated = [], {}, set()
        for n in sorted({r["streams"] for r in llm}):
            d = next((r for r in llm if r["streams"] == n and r["path"] == "direct"), None)
            g = next((r for r in llm if r["streams"] == n and r["path"] == "gateway"), None)
            if not (d and g):
                continue
            add = lambda k: round(g[k] - d[k], 2) if g.get(k) is not None and d.get(k) is not None else None
            rows += [(f"{n} streams: TTFT p99 added (ms)", {"wafi": add("ttft_p99_ms")}),
                     (f"{n} streams: token gap p99 added (ms)", {"wafi": add("gap_p99_ms")}),
                     (f"{n} streams: failed through the gateway", {"wafi": g["failed"]}),
                     (f"{n} streams: proxy CPU cores busy", {"wafi": round(g.get("cpu_cores", 0), 2)})]
            refs[f"{n} streams: TTFT p99 added (ms)"] = d.get("ttft_p99_ms")
            refs[f"{n} streams: token gap p99 added (ms)"] = d.get("gap_p99_ms")
            if (g.get("cpu_pct") or 0) >= 90:
                saturated |= {f"{n} streams: TTFT p99 added (ms)", f"{n} streams: token gap p99 added (ms)",
                              f"{n} streams: proxy CPU cores busy"}
        card.table("6. LLM gateway", "L1 streamed completions (mock upstream)", rows, "as labelled", False, "llm.jsonl",
                   "Through the gateway (TLS, API key) against straight to the mock", refs=refs, saturated=saturated)
    protx_tables(card, run)
    return card


def scorecard(run):
    out = build(run).render()
    # Several rigs (parallel.sh): their calibration and which ran what.
    calib = load(run, "calib.jsonl")
    groups = json.loads((run / "groups.json").read_text()) if (run / "groups.json").exists() else {}
    if calib or groups:
        rigs = ["", "## Rigs", "",
                "Each scenario ran every engine on one rig. The calibration is the same nginx run "
                "(HTTP/1.1, 1 KiB) on each, for the rigs' spread.", "",
                "| rig | CPU | calibration requests/s | scenarios |", "| --- | --- | ---: | --- |"]
        best = max((c["rps"] for c in calib), default=0)
        for c in sorted(calib, key=lambda c: c["rig"]):
            ran = ", ".join(sorted(s for s, r in groups.items() if r == c["rig"]))
            rel = f" ({c['rps'] / best:.0%})" if best else ""
            rigs.append(f"| {c['rig']} | {c['cpu']} | {c['rps']:,}{rel} | {ran} |")
        out += "\n" + "\n".join(rigs) + "\n"
    return out


def fmt(x):
    if x is None:
        return "–"
    if isinstance(x, (int, float)):
        return f"{x:,.0f}" if abs(x) >= 100 else f"{x:g}"
    return str(x)


def pct(x):
    return "–" if x is None else "∞" if math.isinf(x) else f"{x:+.1%}"


def change(old, new):
    """new against old, relative (None when either is not a number)."""
    if not all(isinstance(v, (int, float)) for v in (old, new)):
        return None
    if old == 0:
        return 0.0 if new == 0 else math.copysign(math.inf, new)
    return new / old - 1


# Measures taken with a clock (rates, latencies, CPU, memory, time): they move
# with the rig. The rest are counts (detections, cases failed, findings),
# which a rig does not change.
def measured(title, label):
    code = title.split(" ")[0]
    return code[0] in "PRO" or code == "L1" or any(w in f" {label} " for w in (" ms ", " ms)", "µs", "a second"))


def normal_kind(title, label, unit):
    """"cpu" or "rate" for the rows compare() normalises, else None."""
    if re.search(r"\bCPU\b", f"{title} {label}") or "cores busy" in label:
        return "cpu"
    if unit == "requests/s" or "a second" in label:
        return "rate"
    return None


def rig_info(run):
    calib = {c["rig"]: c["rps"] for c in load(run, "calib.jsonl")}
    groups = json.loads((run / "groups.json").read_text()) if (run / "groups.json").exists() else {}
    return calib, groups


def scenario_of(source):
    name = source.split(" ")[0].removesuffix(".jsonl")
    return {"evasion-summary": "evasion"}.get(name, name)


def compare(run, old_run):
    """Every WaFi row of two runs, with the change and a verdict:
    - throughput and CPU rows are normalised against nginx's value in the same
      row (the same rig, the same scenario), or else against the calibration
      of the rig the scenario ran on (calib.jsonl, groups.json);
    - measured rows are flagged only beyond NOISE, the largest spread of the
      calibrations between the rigs of one run (--noise overrides it); counts
      beyond TIE;
    - "step": within one step of the SLO ladder, the measure's resolution;
    - "noise": a row measured against a reference path (L1: straight to the
      mock) moved less than that reference itself did between the runs;
    - "saturated": a latency tail or CPU taken with the proxy's CPU 90% busy or
      more in either run: such tails move with any noise, and the CPU is capped;
    - "rig": another engine in the same row moved the same way at least 9/10
      as much: the rig (or the suite), not WaFi;
    - "lone": the only measured row of its scenario worse beyond the noise:
      one reading, confirm it with an A/B on one rig (docs/benchmarks/evaluation.md);
    - "WaFi": better or worse, beyond all of these."""
    new_card, old_card = build(run), build(old_run)
    new_calib, new_groups = rig_info(run)
    old_calib, old_groups = rig_info(old_run)
    spreads = [max(c.values()) / min(c.values()) - 1 for c in (new_calib, old_calib) if len(c) > 1]
    noise = (float(sys.argv[sys.argv.index("--noise") + 1]) if "--noise" in sys.argv
             else max(spreads) if spreads else 0.20)
    old_tables = {t[0]: t for tables in old_card.axes.values() for t in tables}
    rows_out, only = [], collections.defaultdict(list)
    for axis, tables in new_card.axes.items():
        for title, rows, unit, hb, source, note in tables:
            if "prices.json" in source:
                continue  # P7 is P1/P2's capacity priced: compared there
            old_t = old_tables.get(title)
            old_rows = dict(old_t[1]) if old_t else {}
            scen = scenario_of(source)
            rig_o, rig_n = old_groups.get(scen), new_groups.get(scen)
            meta_n, meta_o = new_card.meta[title], old_card.meta.get(title, {"resolution": {}, "refs": {}, "saturated": set()})
            refs = [(meta_o["refs"].get(label), meta_n["refs"].get(label)) for label in meta_n["refs"]]
            ref_move = max((abs(b - a) for a, b in refs if a is not None and b is not None), default=None)
            table_rows = []
            for label, vals in rows:
                o, n = old_rows.get(label, {}).get("wafi"), vals.get("wafi")
                chg = change(o, n)
                if chg is None:
                    if isinstance(n, (int, float)) or isinstance(o, (int, float)):
                        only[(title, "this run" if o is None else "the older run")].append(label)
                    continue
                m = measured(title, label)
                sat = label in meta_n["saturated"] | meta_o["saturated"]
                # A saturated proxy's CPU is capped by the machine: not normalised.
                kind = normal_kind(title, label, unit) if m and not sat else None
                nchg, basis = None, None
                if kind:
                    on, nn = old_rows.get(label, {}).get("nginx"), vals.get("nginx")
                    if all(isinstance(v, (int, float)) and v for v in (on, nn)) and o:
                        nchg, basis = (n / nn) / (o / on) - 1, "nginx"
                    elif rig_o in old_calib and rig_n in new_calib and o:
                        k = new_calib[rig_n] / old_calib[rig_o]
                        nchg, basis = ((n / k) if kind == "rate" else (n * k)) / o - 1, "calibration"
                eff = nchg if nchg is not None else chg
                better = eff != 0 and ((eff > 0) == hb)
                movers = []
                for e, v in vals.items():
                    c = change(old_rows.get(label, {}).get(e), v)
                    if e != "wafi" and c is not None and chg and c * chg > 0 and abs(c) >= 0.9 * abs(chg):
                        movers.append(f"{e} {pct(c)}")
                step = [r for r in (meta_o["resolution"].get(label), meta_n["resolution"].get(label)) if r]
                why = []
                if abs(eff) <= (noise if m else TIE):
                    verdict = ""
                elif step and o > 0 and n > 0 and max(o, n) / min(o, n) <= max(step) * 1.01:
                    verdict = "step"
                    why.append(f"one step of the SLO ladder (×{max(step):.2f})")
                elif ref_move is not None and label in meta_n["refs"] and abs(n - o) <= ref_move:
                    verdict = "noise"
                    why.append(f"the reference path itself moved up to {ref_move:.2f} between the runs")
                elif sat:
                    verdict = "saturated"
                    why.append("the proxy's CPU was 90% busy or more")
                elif movers:
                    verdict = "rig"
                else:
                    verdict = "WaFi"
                if movers:
                    why.append("moved as much: " + ", ".join(movers))
                table_rows.append(dict(scenario=scen, title=title, label=label, old=o, new=n, chg=chg, nchg=nchg,
                                       basis=basis, verdict=verdict, better=better, measured=m, why=why,
                                       rigs=(rig_o, rig_n)))
            rows_out += table_rows
    for scen in {r["scenario"] for r in rows_out}:
        rows = [r for r in rows_out if r["scenario"] == scen and r["measured"]]
        worse = [r for r in rows if r["verdict"] == "WaFi" and not r["better"]]
        if len(worse) == 1 and len(rows) > 1:
            worse[0]["verdict"] = "lone"
            worse[0]["why"].append("no other row of the scenario is worse beyond the noise")

    def line(r):
        rigs = " → ".join("?" if x is None else str(x) for x in r["rigs"])
        norm = f"{pct(r['nchg'])} ({r['basis']})" if r["nchg"] is not None else ""
        verdict = r["verdict"] + ((" better" if r["better"] else " worse") if r["verdict"] in ("WaFi", "lone") else "")
        return (f"| {r['title']} | {r['label']} | {rigs} | {fmt(r['old'])} | {fmt(r['new'])} | {pct(r['chg'])} | {norm} "
                f"| {verdict} | {'; '.join(r['why'])} |")

    head = "| table | row | rig | old | new | change | normalised | verdict | why |\n| --- | --- | --- | ---: | ---: | ---: | ---: | --- | --- |"
    cal = lambda c: ", ".join(f"rig {r} {v:,}" for r, v in sorted(c.items())) or "none"
    out = [f"# WaFi in {run.resolve().name} against {old_run.resolve().name}", "",
           f"Noise between rigs: **{noise:.1%}** (the largest spread of one run's nginx calibrations; "
           f"older run: {cal(old_calib)}; this run: {cal(new_calib)}). Measured rows (rates, latencies, CPU, "
           f"memory, time) are flagged only beyond it, counted rows (detections, cases, findings) beyond {TIE:.0%}. "
           "Throughput and CPU rows are also normalised: against nginx in the same row (same rig, same scenario), "
           "or else against the calibration of the rig each run's scenario ran on. Verdicts:",
           "- **WaFi**: WaFi changed, better or worse;",
           "- **lone**: worse beyond the noise but the only such row of its scenario: one reading, "
           "confirm it with an A/B on one rig before acting on it (docs/benchmarks/evaluation.md);",
           "- **saturated**: a latency tail or CPU taken with the proxy's CPU 90% busy or more (tails move with "
           "any noise; the CPU is capped, so it is not normalised);",
           "- **rig**: another engine in the row moved the same way at least 9/10 as much: the rig (or the suite);",
           "- **step**: within one step of the SLO ladder, the measure's resolution;",
           "- **noise**: within the movement of the reference path the row is measured against;",
           "- blank: within the noise.", ""]
    for name, pick in (("WaFi changed", lambda r: r["verdict"] == "WaFi"),
                       ("Lone readings: confirm with an A/B on one rig", lambda r: r["verdict"] == "lone"),
                       ("Beyond the noise, but not WaFi's doing: the rig, a step of the ladder, the reference, saturation",
                        lambda r: r["verdict"] in ("rig", "step", "noise", "saturated"))):
        got = [r for r in rows_out if pick(r)]
        out += [f"## {name} ({len(got)})", ""] + ([head] + [line(r) for r in got] if got else ["(none)"]) + [""]
    out += [f"## Every WaFi row in both runs ({len(rows_out)})", "", head] + [line(r) for r in rows_out] + [""]
    if only:
        out += ["## Rows in one run only", ""] + [f"- {t}, {side} only: {', '.join(ls)}" for (t, side), ls in only.items()] + [""]
    return "\n".join(out)


def main():
    run = pathlib.Path(sys.argv[1])
    if "--compare" in sys.argv:
        old = pathlib.Path(sys.argv[sys.argv.index("--compare") + 1])
        path = run / f"compare-{old.resolve().name}.md"
        path.write_text(compare(run, old))
        print(path)
    else:
        print(scorecard(run))


main()
