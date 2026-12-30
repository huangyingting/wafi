"""E13 (docs/benchmarks/evaluation.md): a summary of nemesida-waf/waf-bypass's JSON
report (its `--json-format` output: for each status, payload file ->
zone -> response code or error). Statuses, as the tool defines them:
PASSED (an attack blocked, or a benign request let through), BYPASSED (an
attack let through: a false negative), FALSED (a benign request blocked: a
false positive), FAILED (neither: another status, or no answer). With
`--block-code=403`, a refusal such as 400 is FAILED: counted apart.

  wafbypass.py summarize <report.json> <engine>   (JSON lines on stdout)
"""

import json
import sys


def summarize(path, engine):
    report = json.load(open(path))
    groups = {}
    for status in ("PASSED", "BYPASSED", "FALSED", "FAILED"):
        for payload_file, zones in report.get(status, {}).items():
            category = payload_file.split("/")[0]
            for zone in zones:
                key = (category, zone.split(":")[0])
                g = groups.setdefault(key, {"PASSED": 0, "BYPASSED": 0, "FALSED": 0, "FAILED": 0})
                g[status] += 1
    for (category, zone), g in sorted(groups.items()):
        print(json.dumps({"kind": "waf-bypass", "engine": engine, "category": category, "zone": zone,
                          "passed": g["PASSED"], "bypassed": g["BYPASSED"], "falsed": g["FALSED"],
                          "failed": g["FAILED"]}))


if sys.argv[1:2] == ["summarize"]:
    summarize(sys.argv[2], sys.argv[3])
else:
    sys.exit(__doc__)
