#!/usr/bin/env python3
"""False-positive rates per benign source on wafi-datasets' value-level
releases (docs/benchmarks/evaluation.md, "Benign values per source").

The v3.x releases publish values, not requests: each row is one value with
the place it was taken from (`surface`, `method`, `param_key`). This builds
one request per benign value with the value in that place, for the
waf_verdicts example to judge with the gateway's default WAF, and then
counts the refusals per source. Only the `val` split is read.

  value_fp.py requests <val.parquet> <out.jsonl>     (needs pyarrow)
  value_fp.py report <verdicts.jsonl> [<verdicts.jsonl>...]

The method is not what is measured: PUT, PATCH and DELETE are sent as
POST (the gateway's default access policy refuses them whatever they hold).
"""

import collections
import json
import pathlib
import sys
import urllib.parse

HEADERS = {
    "host": "www.example.com",
    "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/140.0 Safari/537.36",
    "accept": "*/*",
}
# The semantic rules' verdicts (a finding of the semantic engine); the other
# refusals are the CRS's rules that block alone and the body-error rules.
SEMANTIC_VERDICTS = {"210004", "210005"}


def quote(text, safe=""):
    return urllib.parse.quote(text, safe=safe, errors="surrogatepass")


def json_body(key, value):
    """`json.a.0.b` -> {"a": [{"b": value}]}; `json` alone: the value."""
    parts = key.split(".")[1:]
    node = value
    for part in reversed(parts):
        if part.isdigit() and int(part) < 1000:
            node = [""] * int(part) + [node]
        else:
            node = {part: node}
    return json.dumps(node, ensure_ascii=False)


def sniff(body):
    """A raw body's Content-Type, from how it starts."""
    start = body.lstrip()
    if start.startswith("--"):
        boundary = start.split("\n", 1)[0].strip()[2:]
        return f"multipart/form-data; boundary={boundary}"
    if start.startswith("<"):
        return "application/xml"
    if start.startswith(("{", "[")):
        return "application/json"
    return "application/x-www-form-urlencoded"


def request(row):
    method = row["method"] if row["method"] in ("GET", "HEAD", "OPTIONS", "POST") else "POST"
    method = "GET" if row["method"] == "TRACE" else method
    surface, key, value = row["surface"], row["param_key"] or "q", row["value"]
    headers = dict(HEADERS)
    uri, body, content_type = "/", None, None
    if surface == "query":
        uri = f"/?{quote(key, '[]._-')}={quote(value)}"
    elif surface == "uri_path":
        uri = quote(value, "/:@!$&'()*+,;=-._~%[]")
        if not uri.startswith("/"):
            uri = "/" + uri
    elif surface == "header":
        headers[key.lower()] = value
    elif surface == "cookie":
        headers["cookie"] = f"{key}={value}"
    else:
        method = "POST" if method in ("GET", "HEAD", "OPTIONS") else method
        if surface == "raw_body":
            content_type = sniff(value)
            # The dataset keeps LF line ends; multipart requires CRLF.
            body = value.replace("\r\n", "\n").replace("\n", "\r\n") if "boundary=" in content_type else value
        elif key == "json" or key.startswith("json."):
            body = json_body(key, value)
            content_type = "application/json"
        else:
            body = f"{quote(key, '[]._-')}={quote(value)}"
            content_type = "application/x-www-form-urlencoded"
    if body is not None:
        headers["content-type"] = content_type
        headers["content-length"] = str(len(body.encode("utf-8", "surrogatepass")))
    return {
        "id": row["record_id"],
        "source": row["source"],
        "benign_hard_subtype": surface,
        "eval_split": row["split"],
        "method": method,
        "uri": uri,
        "headers": list(headers.items()),
        "body": body or "",
    }


def requests(parquet, out):
    import pyarrow.parquet as pq

    columns = ["record_id", "source", "split", "label", "surface", "method", "param_key", "value"]
    written = 0
    with open(out, "w", encoding="utf-8") as f:
        for batch in pq.ParquetFile(parquet).iter_batches(columns=columns, batch_size=4096):
            for row in batch.to_pylist():
                if row["split"] != "val":
                    raise SystemExit(f"{parquet}: a {row['split']} record; only val is read")
                if row["label"] == 0:
                    f.write(json.dumps(request(row)) + "\n")
                    written += 1
    print(f"{written} benign requests", file=sys.stderr)


def table(rows, name, key):
    groups = collections.defaultdict(list)
    for r in rows:
        groups[r[key] or "-"].append(r)
    print(f"| {name} | values | refused | rate % | by the semantic rules | top rules |")
    print("| --- | ---: | ---: | ---: | ---: | --- |")
    for group, sub in sorted(groups.items(), key=lambda g: -len(g[1])):
        refused = [r for r in sub if r["refused"]]
        semantic = sum(1 for r in refused if SEMANTIC_VERDICTS & set(r["rules"]))
        top = collections.Counter(x for r in refused for x in set(r["rules"]))
        print(f"| {group} | {len(sub)} | {len(refused)} | {100 * len(refused) / len(sub):.2f} | {semantic} | "
              f"{', '.join(f'{k} ({v})' for k, v in top.most_common(3))} |")
    total = sum(1 for r in rows if r["refused"])
    print(f"| all | {len(rows)} | {total} | {100 * total / len(rows):.2f} | | |")


def report(paths):
    for path in paths:
        rows = [json.loads(line) for line in pathlib.Path(path).open()]
        print(f"\n## {pathlib.Path(path).name}\n")
        table(rows, "source", "source")
        print()
        table(rows, "surface", "subtype")
        dropped = sum(1 for r in rows if r["dropped_headers"])
        print(f"\nrequests with a header the parser would not take: {dropped}")
    if len(paths) == 2:
        a, b = ({r["id"]: r["refused"] for r in map(json.loads, pathlib.Path(p).open())} for p in paths)
        newly = sorted(i for i in a if b.get(i) and not a[i])
        lifted = sorted(i for i in a if a[i] and not b.get(i))
        print(f"\nnewly refused in {paths[1]}: {len(newly)} {newly[:20]}; no longer: {len(lifted)} {lifted[:20]}")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "requests":
        requests(sys.argv[2], sys.argv[3])
    elif len(sys.argv) >= 3 and sys.argv[1] == "report":
        report(sys.argv[2:])
    else:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
