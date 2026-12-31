#!/usr/bin/env python3
"""The WAF detection regression check's metrics and comparison
(docs/benchmarks/evaluation.md, "The detection regression check").
regression.sh runs the measurement; this computes the rates from its
per-request lines and compares them with scripts/waf/baseline.json.

  regression.py check <out dir> --manifest <02_splits/manifest.json>
      [--lock <manifests/latest.lock.json>] [--commit C] [--baseline FILE] [--update]
  regression.py totals <out dir> --splits <02_splits> --split SPLIT [--commit C]
      [--snapshot S] [--revision R] [--crs-version V]

<out dir> holds one `<split>__<slice>.jsonl` per slice (the waf_verdicts
example's lines). `check` writes <out dir>/metrics.json and prints a
table. `totals` prints one split's rates as a Markdown table (counts and
rates only, no request, no source) and writes nothing: a release's numbers
on locked_holdout (regression.sh --totals).

Exit status: 0 every gated metric is within tolerance of the baseline (or
--update rewrote the baseline; `totals`: the table was printed), 1 a
regression, 2 the data or the files differ from what the baseline was
measured on (or another error).

The benign slices' requests that are attacks (RELABELLED) are left out of
the false-positive rates and counted.

Stdlib only (and the zstd command). `check` reads validation and evaluation splits only, never
locked_holdout. A record carries the split the dataset assigns it
(`eval_split`), and a slice can mix them: api_security/cves_api_security
holds 944 `locked_holdout` records beside its 681 `eval_temporal` ones, so
`check` reads cves_api_security_temporal (those 681) instead, and refuses
(exit 2) any line whose `eval_split` is `locked_holdout`. `totals` is the
one reader of locked_holdout: a release's numbers, totals only.
"""

import argparse
import base64
import collections
import datetime
import json
import pathlib
import re
import subprocess
import sys
import urllib.parse

# Slices and what is measured on each: attack slices give a detection rate
# (TPR, share refused), benign ones a false-positive rate (FPR).
SLICES = (
    ("val", "attacks_in_scope", "tpr"),
    ("val", "benign_hard", "fpr"),
    ("val", "benign_full", "fpr"),
    ("eval_temporal", "attacks_in_scope", "tpr"),
    ("eval_temporal", "benign_full", "fpr"),
    # Not cves_api_security: 944 of its records are locked_holdout.
    ("api_security", "cves_api_security_temporal", "tpr"),
)
# The slices of a split's totals (regression.sh --totals): the headline
# detection and false-positive rates, as `check` measures them on val.
TOTAL_SLICES = (
    ("attacks_in_scope", "tpr"),
    ("benign_hard", "fpr"),
    ("benign_full", "fpr"),
)
# Default tolerances, used when the baseline sets none: in percentage
# points by kind, and a change of at most `min_requests` requests always
# passes (on a slice of 186 requests one request is 0.5 points).
DEFAULT_TOLERANCE = {"tpr": 0.3, "fpr": 0.1, "min_requests": 2}
# Requests the benign slices label as legitimate that are attacks: left out
# of the false-positive rates, and counted. OWASP ZAP's external-redirect
# probe, a quoted `Refresh` redirect to a numbered host under owasp.org
# (the owner's decision, 2026-12-31; wafi-datasets v3.3 removed them from
# its benign values, the v2.1 request splits still carry them).
RELABELLED = re.compile(r"""(?i)url\s*=\s*['"]\s*https?://[0-9]+\.owasp\.org""")


def rate(rows):
    return round(100.0 * sum(1 for r in rows if r["refused"]) / len(rows), 3) if rows else None


def relabelled(splits, name):
    """The ids of the slice `name`'s requests that RELABELLED matches, in the
    URI, the body or a header, percent-decoded up to twice."""
    path = splits / json.loads((splits / "manifest.json").read_text())["files"][name]["file"]
    ids = set()
    with subprocess.Popen(["zstd", "-dcq", str(path)], stdout=subprocess.PIPE) as z:
        for line in z.stdout:
            r = json.loads(line)
            body = r.get("body") or ""
            if r.get("body_b64"):
                body = base64.b64decode(r["body_b64"]).decode("latin-1")
            for text in [r.get("uri") or "", body, *(v for _, v in r.get("headers") or [])]:
                once = urllib.parse.unquote(text)
                if RELABELLED.search(once) or RELABELLED.search(urllib.parse.unquote(once)):
                    ids.add(r["id"])
                    break
    if z.returncode:
        raise ValueError(f"{name}: zstd failed")
    return ids


def measure(out, slices=SLICES, holdout=False, splits=None):
    """Gated metrics (headline rates) and per-source rates (informational).
    `holdout`: the slices are a release's locked_holdout totals (`totals`).
    `splits` (02_splits): where the benign slices' RELABELLED requests are
    found, to be left out."""
    gated, info, dropped, excluded = {}, {}, {}, {}
    for split, slc, kind in slices:
        path = out / f"{split}__{slc}.jsonl"
        rows = [json.loads(line) for line in path.open()]
        name = f"{split}/{slc}"
        held = sum(1 for r in rows if r.get("eval_split") == "locked_holdout")
        if held and not (holdout and split == "locked_holdout"):
            raise ValueError(f"{name}: {held} locked_holdout records; the check never reads them")
        if any("eval_split" not in r for r in rows):
            raise ValueError(f"{name}: lines without eval_split (an older waf_verdicts)")
        dropped[name] = sum(1 for r in rows if r["dropped_headers"])
        if splits and kind == "fpr":
            ids = relabelled(splits, name)
            excluded[name] = sum(1 for r in rows if r["id"] in ids)
            rows = [r for r in rows if r["id"] not in ids]

        def put(key, sub):
            if sub:
                gated[key] = {"kind": kind, "n": len(sub), "refused": sum(r["refused"] for r in sub),
                              "rate": rate(sub)}
        put(f"{name} {kind}", rows)
        grades = {r["grade"] for r in rows if r["grade"] not in ("", "n/a")}
        if kind == "tpr" and len(grades) > 1:
            for grade in sorted(grades):
                put(f"{name} {kind} {grade}", [r for r in rows if r["grade"] == grade])
        elif slc == "benign_hard":
            for sub in sorted({r["subtype"] for r in rows if r.get("subtype")}):
                put(f"{name} {kind} {sub}", [r for r in rows if r.get("subtype") == sub])
        by = collections.defaultdict(list)
        for r in rows:
            by[r["source"]].append(r)
        for src, sub in sorted(by.items()):
            info[f"{name} {kind} source={src}"] = {"n": len(sub), "rate": rate(sub)}
    return gated, info, dropped, excluded


def dataset(manifest, lock, revision):
    man = json.loads(manifest.read_text())
    slices = {}
    for split, slc, _ in SLICES:
        f = man["files"].get(f"{split}/{slc}")
        if f is None:
            raise ValueError(f"{split}/{slc}: not in {manifest}")
        slices[f"{split}/{slc}"] = {"sha256": f["sha256"], "records": f["records"]}
    snapshot = None
    if lock and lock.is_file():
        snapshot = json.loads(lock.read_text()).get("snapshot_id")
    return {
        "snapshot": snapshot,
        # The Hugging Face dataset and the commit of it the data came from
        # (`regression.sh --fetch` downloads it); None when not known.
        "hf_repo": "huangyingting/wafi-datasets",
        "hf_revision": revision,
        "split_salt": man.get("split_salt"),
        "splits_generated_at": man.get("generated_at_utc"),
        "slices": slices,
    }


def tolerance(base, key, m):
    """The change in points allowed for metric `key`: its override, else
    its kind's, and never less than `min_requests` requests' worth."""
    tol = base.get("tolerance", {})
    points = tol.get("overrides", {}).get(key, tol.get(m["kind"], DEFAULT_TOLERANCE[m["kind"]]))
    floor = 100.0 * tol.get("min_requests", DEFAULT_TOLERANCE["min_requests"]) / m["n"]
    return round(max(points, floor), 3)


def check(args):
    out = pathlib.Path(args.out)
    gated, info, dropped, excluded = measure(out, splits=pathlib.Path(args.manifest).parent)
    data = dataset(pathlib.Path(args.manifest), pathlib.Path(args.lock) if args.lock else None,
                   args.revision)
    run = {
        "measured": {"commit": args.commit, "date": datetime.date.today().isoformat(),
                     "crs": args.crs_version},
        "dataset": data,
        "metrics": gated,
        "sources": info,
        "dropped_headers": dropped,
        "relabelled_left_out": excluded,
    }
    (out / "metrics.json").write_text(json.dumps(run, indent=1) + "\n")
    baseline_path = pathlib.Path(args.baseline)
    base = json.loads(baseline_path.read_text()) if baseline_path.is_file() else None

    if args.update:
        # Data not fetched by revision: keep the baseline's revision if the
        # data are the same.
        if data["hf_revision"] is None and base and base["dataset"]["slices"] == data["slices"]:
            data["hf_revision"] = base["dataset"].get("hf_revision")
        new = {
            "about": base.get("about") if base else
            "WAF detection regression baseline (scripts/waf/regression.sh). Rates in percent; "
            "tolerances in percentage points: a TPR may fall, an FPR rise, by at most its "
            "tolerance. Regenerate with `scripts/waf/regression.sh --update`.",
            "tolerance": base.get("tolerance") if base else {**DEFAULT_TOLERANCE, "overrides": {}},
            **run,
        }
        baseline_path.write_text(json.dumps(new, indent=1) + "\n")
        print(f"baseline written: {baseline_path}")
        report(gated, None, info, excluded)
        return 0
    if base is None:
        print(f"no baseline at {baseline_path}: run with --update", file=sys.stderr)
        return 2
    if base["dataset"]["slices"] != data["slices"]:
        print("the data differ from the baseline's (snapshot "
              f"{base['dataset'].get('snapshot')} -> {data.get('snapshot')}); rates on other data "
              "are not comparable: measure a new baseline with --update", file=sys.stderr)
        return 2
    if base["measured"].get("crs") != args.crs_version:
        print(f"note: CRS {base['measured'].get('crs')} in the baseline, {args.crs_version} now",
              file=sys.stderr)
    return report(gated, base, info, excluded)


def report(gated, base, info, excluded):
    status = 0
    for name, n in excluded.items():
        if n:
            print(f"left out of {name}: {n} relabelled requests (attacks labelled benign)")
    print(f"| metric | n | rate % | baseline % | change (points) | tolerance | |")
    print("| --- | ---: | ---: | ---: | ---: | ---: | --- |")
    for key, m in gated.items():
        if base is None:
            print(f"| {key} | {m['n']} | {m['rate']:.3f} | | | | |")
            continue
        b = base["metrics"].get(key)
        if b is None:
            print(f"| {key} | {m['n']} | {m['rate']:.3f} | (none) | | | new |")
            continue
        delta = m["rate"] - b["rate"]
        tol = tolerance(base, key, m)
        # Worse: fewer attacks refused, or more benign requests refused.
        worse = -delta if m["kind"] == "tpr" else delta
        verdict = ""
        if worse > tol + 1e-9:
            verdict, status = "REGRESSION", 1
        elif -worse > tol + 1e-9:
            verdict = "better: update the baseline"
        elif abs(delta) > 1e-9:
            verdict = "within tolerance"
        print(f"| {key} | {m['n']} | {m['rate']:.3f} | {b['rate']:.3f} | {delta:+.3f} | {tol} | {verdict} |")
    if base is not None:
        for key in base["metrics"]:
            if key not in gated:
                print(f"| {key} | | (missing) | {base['metrics'][key]['rate']:.3f} | | | REGRESSION |")
                status = 1
        moved = [(k, v, base.get("sources", {}).get(k)) for k, v in info.items()]
        moved = [(k, v, b) for k, v, b in moved if b is None or abs(v["rate"] - b["rate"]) > 1e-9]
        if moved:
            print("\nper source, changed from the baseline (not gated):")
            for k, v, b in moved:
                print(f"  {k}: {b['rate'] if b else '-'} -> {v['rate']} (n={v['n']})")
    print("\nresult: " + ("REGRESSION" if status else "within tolerance" if base else "baseline"))
    return status


def totals(args):
    """One split's rates, counts only: no request, no source."""
    gated, _, _, excluded = measure(pathlib.Path(args.out),
                                    [(args.split, slc, kind) for slc, kind in TOTAL_SLICES],
                                    holdout=True, splits=pathlib.Path(args.splits))
    about = ", ".join(f"{k} {v}" for k, v in (("commit", args.commit), ("CRS", args.crs_version),
                                               ("dataset snapshot", args.snapshot),
                                               ("revision", args.revision)) if v)
    print(f"Detection on wafi-datasets' `{args.split}` split ({about}): the gateway's default WAF "
          "(the CRS and the semantic rules, blocking). TPR: share of attacks refused; FPR: share "
          "of legitimate requests refused.\n")
    for name, n in excluded.items():
        if n:
            print(f"Left out of {name}: {n} relabelled requests (attacks labelled benign).")
    print("| metric | requests | refused | rate % |")
    print("| --- | ---: | ---: | ---: |")
    for key, m in gated.items():
        print(f"| {key} | {m['n']} | {m['refused']} | {m['rate']:.3f} |")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("out")
    c.add_argument("--manifest", required=True)
    c.add_argument("--lock")
    c.add_argument("--commit", default="unknown")
    c.add_argument("--revision", help="the Hugging Face dataset revision the data came from")
    c.add_argument("--crs-version", default="unknown")
    c.add_argument("--baseline", default=str(pathlib.Path(__file__).resolve().parent / "baseline.json"))
    c.add_argument("--update", action="store_true")
    t = sub.add_parser("totals")
    t.add_argument("out")
    t.add_argument("--splits", required=True, help="02_splits, to leave out relabelled requests")
    t.add_argument("--split", required=True)
    t.add_argument("--commit")
    t.add_argument("--snapshot")
    t.add_argument("--revision")
    t.add_argument("--crs-version")
    args = ap.parse_args()
    try:
        return totals(args) if args.cmd == "totals" else check(args)
    except Exception as e:  # an error is not a regression: exit 2, not 1
        print(f"regression.py: {type(e).__name__}: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
