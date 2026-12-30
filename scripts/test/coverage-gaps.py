#!/usr/bin/env python3
"""Where the tests leave security-relevant code unrun, from the report of
scripts/test/coverage.sh.

  coverage-gaps.py <report dir> [<tree>]            files ranked by risk
  coverage-gaps.py <report dir> [<tree>] --fn <file substring>...
                                                     uncovered lines per function

Risk = exposure x uncovered lines. Exposure (a judgment, after the trust
boundaries of docs/security/model.md):
  3  live untrusted input or a policy/auth boundary: parsers, codecs,
     protocol drivers, auth, LLM guards, API protection, WAF glue, the edge
     guard, redactors
  2  input from semi-trusted parties (backends, identity providers, plugins,
     model files) or shared security state
  1  operator configuration, CLI, control plane, metrics, tooling
Line counts include trivial trait impls (Display, PartialEq, serde
plumbing) that no request reaches; --fn tells them from real gaps.
<tree> is the checkout the report was made from when it is not this one
(paths in the report are where the tests ran, e.g. the build VM's copy).
"""
import json
import re
import sys
from pathlib import Path

RULES = [
    # (exposure, area, regex on the path below crates/)
    (3, "auth", r"^wafi-auth/"),
    (3, "llm guard / proxy", r"^wafi-llm/src/(guard/|proxy|validate|limits|sse)"),
    (3, "http protocol", r"^wafi-http/src/(proto|server|router|url|headers|body|semantics|limits|ws|sse|buf|verifier)"),
    (3, "http types", r"^wafi-http-types/"),
    (3, "edge / waf glue", r"^wafi-core/src/(edge|waf|scope|paths|site_rules|site_proxy|sites|admin_auth|admin\.rs|origin|forward_auth|coding|compress|static_files|cache|grpc|filters|proxy_proto|inspect_runtime|jws)"),
    (3, "api protection", r"^wafi-core/src/api/"),
    (3, "security policy", r"^wafi-core/src/security/"),
    (3, "l4 / protocols", r"^wafi-core/src/(l4_protocols|tcp|udp)"),
    (3, "json / schema", r"^wafi-common/src/(json|json_schema)"),
    (3, "waf engine", r"^wafi-modsec/src/(engine|operators|transformations|actions|variables|libinjection)"),
    (3, "inspection", r"^wafi-inspect/"),
    (3, "semantic", r"^wafi-semantic/|^wafi-grammar/"),
    (3, "codecs", r"^wafi-common/src/(codec|form|unicode|idna|ecma_regex|tar|zstd|yaml|multi_literal|find|cidr|sha256|ssdeep)"),
    (3, "classifier tokenizer", r"^wafi-classifier/src/tokenizer"),
    (2, "tls / acme", r"^wafi-core/src/(tls_stream|acme|x509|ktls|http3|upstream_tls|upstream_auth)"),
    (2, "upstream client", r"^wafi-http/src/client"),
    (2, "shared state", r"^wafi-core/src/(redis|ratelimit|dns|compute|bulkhead|memory_pressure|balance|upstream_pool)|^wafi-common/src/(mmdb|cache|arena|sharded)"),
    (2, "wasm", r"^wafi-wasm/"),
    (2, "llm routing", r"^wafi-llm/"),
    (2, "classifier", r"^wafi-classifier/"),
    (2, "waf rule parser", r"^wafi-modsec/"),
    (2, "runtime", r"^wafi-runtime/"),
    (1, "other", r"."),
]


def classify(path):
    for exposure, area, pattern in RULES:
        if re.search(pattern, path):
            return exposure, area
    return 1, "other"


def crate_path(filename):
    """`crates/...` part of a report path, or None."""
    at = filename.find("/crates/")
    return filename[at + 1 :] if at >= 0 else None


def rank(report):
    data = json.load(open(report / "coverage.json"))
    rows = []
    for f in data["data"][0]["files"]:
        name = crate_path(f["filename"])
        if not name:
            continue
        lines = f["summary"]["lines"]
        uncovered = lines["count"] - lines["covered"]
        exposure, area = classify(name.removeprefix("crates/"))
        rows.append((exposure * uncovered, exposure, area, name, lines["count"], uncovered, lines["percent"]))
    rows.sort(reverse=True)
    print(f"{'risk':>6} {'exp':>3}  {'area':<22} {'file':<64} {'lines':>6} {'uncov':>6} {'%':>6}")
    for risk, exposure, area, name, count, unc, pct in rows:
        if unc:
            print(f"{risk:>6} {exposure:>3}  {area:<22} {name:<64} {count:>6} {unc:>6} {pct:>6.1f}")


def by_function(report, tree, subs):
    files = {}
    cur = None
    for line in open(report / "lcov.info"):
        if line.startswith("SF:"):
            cur = crate_path(line[3:].strip())
            files.setdefault(cur, {})
        elif line.startswith("DA:") and cur:
            n, c = line[3:].split(",")[:2]
            files[cur][int(n)] = files[cur].get(int(n), 0) + int(c)
    for name, hits in sorted(files.items()):
        if not name or not any(s in name for s in subs):
            continue
        src = (tree / name).read_text().split("\n")
        fns = []
        for i, text in enumerate(src, 1):
            m = re.match(r"\s*(pub(\([a-z]+\))?\s+)?(async\s+)?fn\s+(\w+)", text)
            if m:
                fns.append((i, m.group(4)))
        tests = next(
            (i for i, t in enumerate(src, 1) if t.startswith("#[cfg(test)]") and i < len(src) and src[i].startswith("mod ")),
            10**9,
        )
        per = {}
        for n, c in hits.items():
            if n >= tests:
                continue
            fn = max((f for f in fns if f[0] <= n), default=(0, "<top>"))
            p = per.setdefault(fn, [0, 0])
            p[1] += 1
            p[0] += c == 0
        print(f"== {name}")
        for (line, fn), (unc, total) in sorted(per.items(), key=lambda x: -x[1][0]):
            if unc:
                print(f"{unc:6} of {total:5}  {fn} (line {line})")


def main():
    args = sys.argv[1:]
    report = Path(args.pop(0))
    tree = Path(__file__).resolve().parents[2]
    if args and args[0] != "--fn":
        tree = Path(args.pop(0))
    if args and args[0] == "--fn":
        by_function(report, tree, args[1:])
    else:
        rank(report)


main()
