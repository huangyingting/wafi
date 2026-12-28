"""Converts go-ftw's old (v1) test files, as CRS 3.x ships them, into the
current schema (CRS 4's, go-ftw 2's), so accuracy.sh can replay a CRS 3
corpus through the WAF proxies.

  ftw-v1-to-v2.py <CRS 3 tests/regression/tests> <out dir>

Per stage: `log_contains` becomes `log.match_regex`, `no_log_contains`
`log.no_match_regex` (in cloud mode go-ftw counts the first as a test that
must be blocked, the second as one that must pass); a status list becomes its
first status; `raw_request` becomes `encoded_request`; `stop_magic: true`
becomes `autocomplete_headers: false`; `data` given as a list of lines is
joined with CRLF, as the old runner joined it.
"""

import base64
import pathlib
import re
import sys

import yaml


def stage_v2(stage):
    src_in, src_out = stage.get("input", {}), stage.get("output", {})
    inp = {}
    for key in ("dest_addr", "port", "method", "uri", "version", "headers", "protocol",
                "encoded_request"):
        if key in src_in:
            inp[key] = src_in[key]
    data = src_in.get("data")
    if isinstance(data, list):
        data = "\r\n".join(str(d) for d in data)
    if data is not None:
        inp["data"] = str(data)
    if "raw_request" in src_in:
        raw = src_in["raw_request"]
        if isinstance(raw, list):
            raw = "\r\n".join(raw)
        inp["encoded_request"] = base64.b64encode(raw.encode("latin-1", "replace")).decode()
    if src_in.get("stop_magic"):
        inp["autocomplete_headers"] = False
    out = {}
    log = {}
    if "log_contains" in src_out:
        log["match_regex"] = src_out["log_contains"]
    if "no_log_contains" in src_out:
        log["no_match_regex"] = src_out["no_log_contains"]
    if log:
        out["log"] = log
    status = src_out.get("status")
    if isinstance(status, list):
        status = status[0] if status else None
    if status is not None:
        out["status"] = int(status)
    for key in ("response_contains", "expect_error"):
        if key in src_out:
            out[key] = src_out[key]
    return {"input": inp, "output": out}


def main():
    src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    files = tests = 0
    for path in sorted(src.rglob("*.yaml")):
        doc = yaml.safe_load(path.read_text())
        if not isinstance(doc, dict) or "tests" not in doc:
            continue
        rule = re.match(r"(\d+)", path.stem)
        if not rule:
            continue
        converted = []
        for n, test in enumerate(doc["tests"], 1):
            title = str(test.get("test_title", ""))
            m = re.search(r"-(\d+)$", title)
            converted.append({
                "test_id": int(m.group(1)) if m else n,
                "desc": test.get("desc", title),
                "stages": [stage_v2(s.get("stage", s)) for s in test.get("stages", [])],
            })
        meta = doc.get("meta", {})
        out = {"meta": {"author": meta.get("author", ""), "description": meta.get("description", "")},
               "rule_id": int(rule.group(1)), "tests": converted}
        target = dst / path.relative_to(src)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(yaml.safe_dump(out, sort_keys=False, allow_unicode=True))
        files += 1
        tests += len(converted)
    print(f"{files} files, {tests} tests")


main()
