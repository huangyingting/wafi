#!/usr/bin/env python3
"""How the CRS and the semantic rules combine, from per-request rule matches.

docs/benchmarks/evaluation.md, "Combining the CRS and the semantic rules". Two steps:

  combo.py conf [--semantic FILE] [--no-combination] > combo.conf
      The gateway's rule set for a proxy site (engine.conf, crs-setup,
      the proxy defaults the tuning restores,
      crs-semantic.conf, the CRS rules with the semantic rules before
      REQUEST-949) with `SecRuleEngine DetectionOnly`, so that every rule
      runs. `--semantic` takes an eval copy of semantic.conf that also sets
      `tx.semlang_<language>=<tier>` (`sed` line in the document).
      `--no-combination` leaves crs-semantic.conf out (the CRS and the
      semantic rules as an OR); `--crs-defaults` uses the CRS's own method
      and content-type lists instead of the proxy sites' defaults.

  cargo run --release -p wafi-modsec --example combo_dump -- \\
      --conf combo.conf --eval $WAFI_DATASETS_DIR/02_splits/val/<slice>.jsonl.zst \\
      > <dir>/<variant>.<slice>.jsonl

  combo.py table <dir> [--variant base] [--verify combo]
      The policies, computed from the matches of `<variant>` (run without
      the combination): request-level TPR on attacks_in_scope (all,
      strong_construct, minimal_probe) and FPR on benign_hard and
      benign_full; the CRS rules behind the benign requests blocked; the
      per-source rates of the default's policy (C3c'). `--verify` reads the
      blocking decision of a run with the combination (CRS 949110/949111,
      semantic 210004/210005, the body-error rules) instead of computing it.

Stdlib only. Validation splits only (docs/benchmarks/evaluation.md's rule): never
locked_holdout.
"""

import argparse
import collections
import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
SLICES = ("attacks_in_scope", "benign_hard", "benign_full")
# CRS rule families of the classes the semantic engine parses (SQL, XSS,
# shell, PHP/code, generic injection) and the protocol/policy ones.
OWNED = ("932", "933", "934", "941", "942")
PROTOCOL = ("911", "920", "921", "943")
# The access policy the site's tuning sets (crs-semantic.conf).
POLICY = {"911100", "920420", "920430", "920440", "920450", "920480"}


def cmd_conf(args):
    crs = pathlib.Path(args.crs).resolve()
    waf = REPO / "crates/wafi-core/waf"
    semantic = pathlib.Path(args.semantic).resolve() if args.semantic else waf / "semantic.conf"
    out = [
        f'Include "{waf}/engine.conf"',
        "SecRuleEngine DetectionOnly",
        # Larger than any body of the slices (53 MB), so that every body is
        # judged by the rules rather than refused for its size.
        "SecRequestBodyLimit 67108864",
        f'Include "{crs}/crs-setup.conf.example"',
        # waf_tuning.rs's web-site defaults (WEB_METHODS, WEB_CONTENT_TYPES,
        # WEB_CHARSETS, WEB_RESTRICTED_HEADERS); `--crs-defaults`: the CRS's own lists.
        "SecAction \"id:9000100,phase:1,pass,nolog,t:none,"
        + ("setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS|',"
           "setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| "
           "|multipart/form-data| |text/xml| |application/xml| |application/soap+xml| "
           "|application/json|'\""
           if args.crs_defaults else
           "setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT| |PATCH| |DELETE|',"
           "setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| "
           "|multipart/form-data| |text/xml| |application/xml| |application/soap+xml| "
           "|application/json| |text/plain| |text/ping| |application/csp-report| |application/reports+json|',"
           "setvar:'tx.allowed_request_content_type_charset=|utf-8| |utf8| |iso-8859-1| "
           "|iso-8859-15| |windows-1252|',"
           # WEB_RESTRICTED_HEADERS: the CRS's less /content-encoding/.
           "setvar:'tx.restricted_headers_basic=/proxy/ /lock-token/ /content-range/ /if/ "
           "/x-http-method-override/ /x-http-method/ /x-method-override/ "
           "/x-middleware-subrequest/ /expect/'\""),
    ]
    if not args.no_combination:
        out.append(f'Include "{waf}/crs-semantic.conf"')
    for f in sorted((crs / "rules").glob("*.conf")):
        if f.name.startswith("REQUEST-949"):
            out.append(f'Include "{semantic}"')
        out.append(f'Include "{f}"')
    print("\n".join(out))


def crs_detection(rule):
    n = int(rule)
    return 911000 <= n < 945000 and n % 1000 >= 100


def load(path):
    rows = []
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            ids = [i for i, _ in r["m"]]
            tiers = {t for lang, t in r["sem"] if lang == "*"}
            rows.append({
                "source": r["source"],
                "grade": r["grade"],
                "crs": {i: p for i, p in r["m"] if crs_detection(i)},
                "pl1": r["pl1"],
                "inc": 3 if r["incomplete"] else 0,
                "semM": bool(tiers & {"medium", "high"}),
                "semH": "high" in tiers,
                "langs": {lang for lang, t in r["sem"] if lang != "*" and t in ("low", "medium", "high")},
                "bodyerr": any(200002 <= int(i) <= 200016 for i in ids),
                "blocked": bool(set(ids) & {"949110", "949111", "210004", "210005"})
                or any(200002 <= int(i) <= 200016 for i in ids),
            })
    return rows


def score(r, weights):
    """The PL1 score with CRS rule families (or rules) weighted; the
    longest matching prefix wins."""
    s = r["inc"]
    for rule, points in r["crs"].items():
        w = 1.0
        for prefix in sorted(weights, key=len):
            if rule.startswith(prefix):
                w = weights[prefix]
        s += points * w
    return s


def family(r, prefixes):
    return sum(p for i, p in r["crs"].items() if i.startswith(prefixes))


# The semantic language(s) whose finding backs a CRS family (C4).
CLASS_LANGS = {"942": {"sql"}, "941": {"xss"}, "932": {"shell", "code"},
               "934": {"shell", "code", "template"}, "933": {"code"}}


def agreement(r):
    s = r["inc"]
    for rule, points in r["crs"].items():
        langs = CLASS_LANGS.get(rule[:3])
        if langs is None or langs & r["langs"]:
            s += points
    return s


def policies():
    def sem(r):
        return r["semM"] or r["bodyerr"]
    zero = {**{k: 0 for k in OWNED}, **{k: 0 for k in PROTOCOL}}
    p = [
        ("Semantic only (M+)", sem),
        ("CRS only (PL1, T=5)", lambda r: r["pl1"] - r["inc"] >= 5 or r["bodyerr"]),
        ("OR (before): CRS T=5, semantic M+ blocks, incomplete +3", lambda r: r["pl1"] >= 5 or sem(r)),
    ]
    for t in (7, 10, 15, 20):
        p.append((f"C1 CRS T={t}, semantic M+ blocks", lambda r, t=t: r["pl1"] >= t or sem(r)))
    for wm, wh, t in ((5, 10, 10), (10, 15, 15), (15, 20, 20)):
        p.append((f"C2 one score: M +{wm}, H +{wh}, T={t}",
                  lambda r, wm=wm, wh=wh, t=t:
                  r["pl1"] + (wh if r["semH"] else wm if r["semM"] else 0) >= t or r["bodyerr"]))
    p += [
        ("C3a 932-934/941/942 log only, T=5", lambda r: score(r, {k: 0 for k in OWNED}) >= 5 or sem(r)),
        ("C3b 920420/911100 log only, T=5", lambda r: score(r, {"920420": 0, "911100": 0}) >= 5 or sem(r)),
        ("C3c 932-934/941/942 and 911/920/921/943 log only, T=5", lambda r: score(r, zero) >= 5 or sem(r)),
        ("C3c' C3c + access policy rules block alone",
         lambda r: score(r, zero) >= 5 or sum(p for i, p in r["crs"].items() if i in POLICY) >= 5 or sem(r)),
        ("C4 932-934/941/942 count with a semantic finding of the class", lambda r: agreement(r) >= 5 or sem(r)),
        ("C5 T=7, LFI (930) blocks alone", lambda r: r["pl1"] >= 7 or family(r, ("930",)) >= 5 or sem(r)),
        ("C6 T=7, LFI and access policy block alone",
         lambda r: r["pl1"] >= 7 or family(r, ("930",)) >= 5
         or sum(p for i, p in r["crs"].items() if i in POLICY) >= 5 or sem(r)),
    ]
    return p


def rate(rows, pol):
    return 100.0 * sum(1 for r in rows if pol(r)) / max(1, len(rows))


def cmd_table(args):
    d = pathlib.Path(args.dir)
    data = {s: load(d / f"{args.variant}.{s}.jsonl") for s in SLICES}
    atk = data["attacks_in_scope"]
    strong = [r for r in atk if r["grade"] == "strong_construct"]
    probe = [r for r in atk if r["grade"] == "minimal_probe"]
    print("| Policy | TPR | `strong_construct` | `minimal_probe` | FPR `benign_hard` | FPR `benign_full` |")
    print("| --- | ---: | ---: | ---: | ---: | ---: |")
    pols = policies()
    for name, pol in pols:
        print(f"| {name} | {rate(atk, pol):.2f}% | {rate(strong, pol):.2f}% | {rate(probe, pol):.2f}% "
              f"| {rate(data['benign_hard'], pol):.2f}% | {rate(data['benign_full'], pol):.2f}% |")
    # The OR, and the default's policy (C3c'), with the lists of the run.
    before = pols[2][1]
    after = next(pol for name, pol in pols if name.startswith("C3c'"))
    if args.verify:
        ver = {s: load(d / f"{args.verify}.{s}.jsonl") for s in SLICES}
        def blocked(r):
            return r["blocked"]
        vatk = ver["attacks_in_scope"]
        print(f"| {args.verify} (blocking decisions of the run) | {rate(vatk, blocked):.2f}% "
              f"| {rate([r for r in vatk if r['grade'] == 'strong_construct'], blocked):.2f}% "
              f"| {rate([r for r in vatk if r['grade'] == 'minimal_probe'], blocked):.2f}% "
              f"| {rate(ver['benign_hard'], blocked):.2f}% | {rate(ver['benign_full'], blocked):.2f}% |")
    print()
    for name, pol in (("before", before), ("after", after)):
        for s in ("benign_hard", "benign_full"):
            rules, alone, n = collections.Counter(), collections.Counter(), 0
            for r in data[s]:
                if pol(r) and not r["semM"] and not r["bodyerr"]:
                    n += 1
                    rules.update(r["crs"].keys())
                    if len(r["crs"]) == 1:
                        alone.update(r["crs"].keys())
            print(f"{name} {s}: {n} blocked by the CRS alone; rules: "
                  + ", ".join(f"{i} {c}" for i, c in rules.most_common(10)))
            print("    the only rule: " + ", ".join(f"{i} {c}" for i, c in alone.most_common(8)))
    print()
    for name, pol in (("before", before), ("after", after)):
        for s in SLICES:
            by = collections.defaultdict(list)
            for r in data[s]:
                by[r["source"]].append(r)
            print(f"{name} {s}: " + ", ".join(
                f"{src} {rate(rows, pol):.2f}% ({len(rows)})" for src, rows in sorted(by.items())))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("conf")
    c.add_argument("--crs", default=str(REPO / "third_party/coreruleset"))
    c.add_argument("--semantic")
    c.add_argument("--no-combination", action="store_true")
    c.add_argument("--crs-defaults", action="store_true")
    t = sub.add_parser("table")
    t.add_argument("dir")
    t.add_argument("--variant", default="base")
    t.add_argument("--verify")
    args = ap.parse_args()
    {"conf": cmd_conf, "table": cmd_table}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
