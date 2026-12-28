"""Tabulates accuracy.sh's runs: for each engine, how many of the corpus's
request tests it got right, by kind of test, and what the wrong ones got.

  accuracy.py <corpus dir> <results dir> <engine...>

Kinds of test (from the corpus's expectations, over all of a test's stages):
  attack   a stage expects a rule to match (expect_ids / match_regex): right
           when blocked (403), or the status the test names if it names one
  benign   stages only expect rules not to match: right on 200, 404 or 405
  status   stages only name a status (the web server's own answer)
Each engine's wrong tests are listed in <results dir>/<engine>.wrong, with the
status each stage got; tests where engines disagree in disagreements.txt.
"""

import collections
import json
import pathlib
import sys

import yaml


def kinds(corpus):
    out = {}
    for path in sorted(pathlib.Path(corpus).rglob("*.yaml")):
        doc = yaml.safe_load(path.read_text())
        if not isinstance(doc, dict) or "tests" not in doc:
            continue
        rule = doc.get("rule_id")
        for test in doc["tests"]:
            kind = "status"
            for stage in test.get("stages", []):
                log = (stage.get("output") or {}).get("log") or {}
                if log.get("expect_ids") or log.get("match_regex"):
                    kind = "attack"
                elif (log.get("no_expect_ids") or log.get("no_match_regex")) and kind != "attack":
                    kind = "benign"
            out[f"{rule}-{test['test_id']}"] = kind
    return out


def main():
    corpus, results, engines = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3:]
    kind = kinds(corpus)
    verdicts = {}  # engine -> test -> (right, statuses)
    print(f"{'engine':8} {'kind':7} {'right':>6} {'of':>6} {'%':>6}  what the wrong ones got")
    for engine in engines:
        try:
            run = json.loads((results / f"{engine}.json").read_text())
        except (OSError, ValueError):
            print(f"{engine:8} no results")
            continue
        statuses = collections.defaultdict(list)
        for line in (results / f"{engine}.stat").read_text(errors="replace").splitlines():
            if line.startswith("FTWSTAT "):
                parts = line.split()
                statuses[parts[1]].append(parts[2])
        right = {t: True for t in run["success"]} | {t: False for t in run["failed"]}
        verdicts[engine] = {t: (ok, statuses.get(t, [])) for t, ok in right.items()}
        wrong_lines = []
        for k in ("attack", "benign", "status"):
            tests = [t for t in right if kind.get(t) == k]
            ok = sum(right[t] for t in tests)
            got = collections.Counter(
                (statuses.get(t) or ["?"])[-1] for t in tests if not right[t])
            summary = ", ".join(f"{s} x{n}" for s, n in got.most_common(6))
            pct = 100 * ok / len(tests) if tests else 0
            print(f"{engine:8} {k:7} {ok:6} {len(tests):6} {pct:6.2f}  {summary}")
            wrong_lines += [f"{t} {k} {' '.join(statuses.get(t, []))}" for t in tests if not right[t]]
        (results / f"{engine}.wrong").write_text("\n".join(sorted(wrong_lines)) + "\n")

    # By rule family (the first three digits), attacks only.
    families = sorted({t[:3] for t in kind})
    print("\nattack tests blocked, by rule file")
    print(f"{'file':5} {'tests':>5} " + " ".join(f"{e:>8}" for e in verdicts))
    for fam in families:
        tests = [t for t in kind if t.startswith(fam) and kind[t] == "attack"]
        if not tests:
            continue
        cells = []
        for e in verdicts:
            ok = sum(verdicts[e].get(t, (False,))[0] for t in tests)
            cells.append(f"{ok:8}")
        print(f"{fam:5} {len(tests):5} " + " ".join(cells))

    with open(results / "disagreements.txt", "w") as f:
        for t in sorted(kind, key=lambda t: tuple(int(x) for x in t.split("-"))):
            row = {e: verdicts[e].get(t) for e in verdicts}
            if len({r[0] for r in row.values() if r}) > 1:
                cells = " ".join(f"{e}={'ok' if r[0] else 'WRONG'}({'/'.join(r[1])})"
                                 for e, r in row.items() if r)
                f.write(f"{t} {kind[t]} {cells}\n")


main()
