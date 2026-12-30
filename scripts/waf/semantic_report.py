#!/usr/bin/env python3
"""Report of a semantic-engine evaluation run (docs/waf/semantic-engine.md, #160).

Reads the JSON reports `semantic_eval --json-out` wrote into one directory
(`<split>_<slice>.json`, as semantic-eval.sh names them) and prints, as
Markdown, the fields every release reports:

  1. the run: date, commit, machine, decode, raw-body languages, the
     wafi-datasets splits' manifest;
  2. headline: recall on the attack slice and FPR on the benign slices, M+ / H;
  3. per language (strict single-language `strong_construct` attacks): n,
     recall with a 95% Clopper-Pearson interval, and the macro average
     (unweighted mean over languages) next to the micro one;
  4. FPR per benign source, with the kind of traffic each source is;
  5. `detect_request` against per-field (#165), per tier and step, with time;
  6. mutation retention (#160) per transform, overall and as a macro average
     over languages.

  semantic_report.py <dir> [--manifest <02_splits/manifest.json>] [--commit C]

Stdlib only; run with `python3 -I`.
"""

import argparse
import datetime
import hashlib
import json
import math
import os
import pathlib
import platform
import sys

SLICE_ORDER = ("attacks_in_scope", "benign_hard", "benign_full")

TRAFFIC_TYPE = {
    "openappsec_legit": "web browsing (open-appsec WAF comparison, 692 sites)",
    "wamm": "web application traffic (WAMM `000 - Normal`)",
    "crs_regression": "CRS regression tests' benign cases (reported false positives)",
    "hf_aiwaf": "synthetic hard-benign requests (ai-waf-dataset)",
    "wafi_hard_benign": "synthetic hard-benign requests (wafi-datasets' own: attack syntax "
    "quoted in prose, encoded values, API payloads)",
}


def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction of the incomplete beta function (Lentz)."""
    tiny = 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = 1.0 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 400):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        d = 1.0 / (d if abs(d) > tiny else tiny)
        c = 1.0 + aa / c
        c = c if abs(c) > tiny else tiny
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        d = 1.0 / (d if abs(d) > tiny else tiny)
        c = 1.0 + aa / c
        c = c if abs(c) > tiny else tiny
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-12:
            break
    return h


def betai(a: float, b: float, x: float) -> float:
    """Regularized incomplete beta I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    lbeta = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
    front = math.exp(lbeta + a * math.log(x) + b * math.log1p(-x))
    if x < (a + 1.0) / (a + b + 2.0):
        return front * _betacf(a, b, x) / a
    return 1.0 - front * _betacf(b, a, 1.0 - x) / b


def beta_ppf(p: float, a: float, b: float) -> float:
    lo, hi = 0.0, 1.0
    for _ in range(100):
        mid = (lo + hi) / 2
        if betai(a, b, mid) < p:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    lo = 0.0 if k == 0 else beta_ppf(alpha / 2, k, n - k + 1)
    hi = 1.0 if k == n else beta_ppf(1 - alpha / 2, k + 1, n - k)
    return (lo, hi)


def pct(k: int, n: int) -> str:
    return f"{100.0 * k / n:.3f}%" if n else "n/a"


def ci(k: int, n: int) -> str:
    lo, hi = clopper_pearson(k, n)
    return f"{100 * lo:.2f}–{100 * hi:.2f}%"


def load(d: pathlib.Path) -> dict[tuple[str, str], dict]:
    reports = {}
    for p in sorted(d.glob("*.json")):
        for slc in SLICE_ORDER:
            if p.stem.endswith("_" + slc):
                reports[(p.stem[: -len(slc) - 1], slc)] = json.loads(p.read_text())
    return reports


def cpu_model() -> str:
    try:
        for line in open("/proc/cpuinfo", encoding="utf-8"):
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def run_section(reports, args) -> None:
    any_rep = next(iter(reports.values()))
    print("## Run\n")
    print("| Field | Value |")
    print("| --- | --- |")
    print(f"| date (UTC) | {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%d %H:%M} |")
    print(f"| commit | `{args.commit or 'unknown'}` |")
    print(f"| machine | {cpu_model()}, {os.cpu_count()} CPUs, threads {any_rep.get('threads')} |")
    print(f"| evaluator | `semantic_eval` (the engine on the evaluator's own fields, not the rule file's) |")
    print(f"| decode | {any_rep.get('decode')} |")
    langs = ",".join(any_rep.get("raw_body_doc_langs", []))
    print(f"| structured raw body languages (rule 210003) | `{langs}` |")
    if args.manifest and args.manifest.exists():
        man = json.loads(args.manifest.read_text())
        sha = hashlib.sha256(args.manifest.read_bytes()).hexdigest()[:16]
        print(f"| data | wafi-datasets `02_splits` built {man.get('generated_at_utc')}, "
              f"salt `{man.get('split_salt')}`, manifest sha256 `{sha}…` |")
    print(f"| splits | {', '.join(sorted({s for s, _ in reports}))} |")
    print()


def headline(reports) -> None:
    print("## Headline\n")
    print("| Split | Slice | n | M+ | H | Metric |")
    print("| --- | --- | ---: | ---: | ---: | --- |")
    for (split, slc), rep in sorted(reports.items(), key=lambda kv: (kv[0][0], SLICE_ORDER.index(kv[0][1]))):
        o = rep["stats"]["overall"]
        metric = "recall" if slc.startswith("attacks") else "FPR"
        print(f"| {split} | `{slc}` | {o['total']:,} | {pct(o['any_medium'], o['total'])} | "
              f"{pct(o['any_high'], o['total'])} | {metric} |")
    print()


def rule_file(d: pathlib.Path, reports) -> None:
    """The shipped rule file through wafi-modsec (semantic_ab.py), next to the engine."""
    summary = d / "rules" / "summary.jsonl"
    if not summary.exists():
        return
    print("## Shipped rule file (`crates/wafi-core/waf/semantic.conf` through `wafi-modsec`) against the engine\n")
    print("A request counts when the rule file refuses it (rules 210004/210005: Medium+). "
          "Engine: `semantic_eval` Medium+, on its own fields.\n")
    print("| Split | Slice | n | rule file | engine (`semantic_eval`) | Metric |")
    print("| --- | --- | ---: | ---: | ---: | --- |")
    for line in summary.read_text().splitlines():
        row = json.loads(line)
        split, _, slc = row["set"][len("ds-"):].partition("-")
        rep = reports.get((split, slc))
        if slc.startswith("attacks"):
            n, k, metric = row["attack_total"], row["attack_blocked"], "recall"
            eng = rep["stats"]["overall"]["any_medium"] if rep else None
        else:
            n, k, metric = row["benign_total"], row["benign_blocked"], "FPR"
            eng = rep["stats"]["overall"]["any_medium"] if rep else None
        eng_s = pct(eng, rep["stats"]["overall"]["total"]) if rep else "—"
        print(f"| {split} | `{slc}` | {n:,} | {pct(k, n)} ({k:,}) | {eng_s} | {metric} |")
    print()


def per_language(reports) -> None:
    for (split, slc), rep in sorted(reports.items()):
        if not slc.startswith("attacks"):
            continue
        by_lang = rep["stats"].get("by_strict_lang_strong", {})
        if not by_lang:
            continue
        print(f"## Per language: {split} `{slc}` (strict single-language `strong_construct`)\n")
        print("| Language | n | M+ recall | 95% CI | H recall | 95% CI |")
        print("| --- | ---: | ---: | --- | ---: | --- |")
        tot = med = high = 0
        macro_m, macro_h = [], []
        for lang, tc in sorted(by_lang.items(), key=lambda kv: -kv[1]["total"]):
            n, m, h = tc["total"], tc["any_medium"], tc["any_high"]
            tot, med, high = tot + n, med + m, high + h
            macro_m.append(m / n if n else 0.0)
            macro_h.append(h / n if n else 0.0)
            print(f"| `{lang}` | {n:,} | {pct(m, n)} | {ci(m, n)} | {pct(h, n)} | {ci(h, n)} |")
        print(f"| **micro** (all {len(by_lang)} languages) | {tot:,} | {pct(med, tot)} | {ci(med, tot)} | "
              f"{pct(high, tot)} | {ci(high, tot)} |")
        if macro_m:
            print(f"| **macro** (unweighted mean of {len(macro_m)}) | — | "
                  f"{100 * sum(macro_m) / len(macro_m):.3f}% | — | "
                  f"{100 * sum(macro_h) / len(macro_h):.3f}% | — |")
        print()


def fpr_by_source(reports) -> None:
    rows = []
    for (split, slc), rep in sorted(reports.items()):
        if slc.startswith("attacks"):
            continue
        for src, tc in sorted(rep["stats"].get("by_source", {}).items()):
            rows.append((split, slc, src, tc))
    if not rows:
        return
    print("## False positives per benign source\n")
    print("| Split | Slice | Source | Traffic | n | M+ FPR | 95% CI | H FPR |")
    print("| --- | --- | --- | --- | ---: | ---: | --- | ---: |")
    for split, slc, src, tc in rows:
        n = tc["total"]
        print(f"| {split} | `{slc}` | `{src}` | {TRAFFIC_TYPE.get(src, 'unknown')} | {n:,} | "
              f"{pct(tc['any_medium'], n)} | {ci(tc['any_medium'], n)} | {pct(tc['any_high'], n)} |")
    print()


def detect_request(reports) -> None:
    rows = [(k, rep["stats"]["request"]) for k, rep in sorted(reports.items()) if rep["stats"].get("request")]
    if not rows:
        return
    print("## `detect_request` against per-field (#165)\n")
    print("Requests at Medium+ / High; each step adds to the one before. "
          "Time: per-thread wall time of the two paths over the same fields (relative only).\n")
    print("| Split | Slice | n | per-field | + field context | + HPP | + promotion (`detect_request`) | change M+ / H | time per-field → `detect_request` |")
    print("| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |")
    for (split, slc), r in rows:
        def mh(h):
            return f"{h['medium']:,} / {h['high']:,}"
        dm = r["detect_request"]["medium"] - r["per_field"]["medium"]
        dh = r["detect_request"]["high"] - r["per_field"]["high"]
        n = max(r["total"], 1)
        t_pf = r["per_field_ns"] / 1e3 / n
        t_dr = r["detect_request_ns"] / 1e3 / n
        print(f"| {split} | `{slc}` | {r['total']:,} | {mh(r['per_field'])} | {mh(r['field_context'])} | "
              f"{mh(r['with_hpp'])} | {mh(r['detect_request'])} | {dm:+,} / {dh:+,} | "
              f"{t_pf:.1f} → {t_dr:.1f} µs ({100 * (t_dr / t_pf - 1) if t_pf else 0:+.1f}%) |")
    print()
    steps = {}
    for (split, slc), r in rows:
        for d in r.get("deltas", []):
            steps.setdefault((split, slc, d["label"], d["step"]), []).append(d)
    if steps:
        print("Sample of changed requests (step, construct, field):\n")
        for (split, slc, label, step), ds in sorted(steps.items()):
            sample = ", ".join(f"`{d['construct']}`@{d['field'] or '-'} ({d['per_field']}→{d['detect_request']})"
                               for d in ds[:6])
            print(f"- {split} `{slc}` {label} `{step}` ({len(ds)} sampled): {sample}")
        print()


def mutations(reports) -> None:
    for (split, slc), rep in sorted(reports.items()):
        m = rep["stats"].get("mutation")
        if not m:
            continue
        print(f"## Mutation retention: {split} `{slc}` (#160)\n")
        print("Of the requests detected before a transform, the share still detected after it. "
              "Macro: unweighted mean over the strict single-language classes the transform applies to.\n")
        print("| Transform | Class | Applies to | M+ retained | H retained | macro M+ | gained M+ |")
        print("| --- | --- | ---: | ---: | ---: | ---: | ---: |")
        tot_b = tot_k = 0
        for name, by_lang in sorted(m.items()):
            a = by_lang.get("all")
            if not a:
                continue
            langs = [r for lang, r in by_lang.items() if lang != "all" and r["base_medium"]]
            macro = (f"{100 * sum(r['kept_medium'] / r['base_medium'] for r in langs) / len(langs):.2f}% ({len(langs)})"
                     if langs else "—")
            tot_b += a["base_medium"]
            tot_k += a["kept_medium"]
            print(f"| `{name}` | {a['class']} | {a['applicable']:,} | "
                  f"{pct(a['kept_medium'], a['base_medium'])} ({a['kept_medium']:,}/{a['base_medium']:,}) | "
                  f"{pct(a['kept_high'], a['base_high'])} | {macro} | {a['gained_medium']:,} |")
        print(f"| **all transforms** | | | {pct(tot_k, tot_b)} ({tot_k:,}/{tot_b:,}) | | | |")
        print()
        lost = [(name, by_lang["all"].get("lost", [])) for name, by_lang in sorted(m.items()) if "all" in by_lang]
        if any(ids for _, ids in lost):
            print("Sample of requests a transform lost:\n")
            for name, ids in lost:
                if ids:
                    print(f"- `{name}`: {', '.join(f'`{i}`' for i in ids)}")
            print()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dir", type=pathlib.Path)
    ap.add_argument("--manifest", type=pathlib.Path)
    ap.add_argument("--commit", default="")
    args = ap.parse_args()
    reports = load(args.dir)
    if not reports:
        sys.exit(f"no <split>_<slice>.json reports in {args.dir}")
    run_section(reports, args)
    headline(reports)
    rule_file(args.dir, reports)
    per_language(reports)
    fpr_by_source(reports)
    detect_request(reports)
    mutations(reports)


if __name__ == "__main__":
    main()
