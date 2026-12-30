"""E14 (docs/benchmarks/evaluation.md): WAFFLED's parsing-discrepancy requests
(github.com/sa-akhavani/waffled, MIT; arXiv 2503.10846) through each WAF
to its echo servers, the web frameworks that parse them (Laravel, Spring
Boot, Flask, FastAPI, Express, Gin, Node's http with busboy).

WAFFLED's bypass database holds requests that passed at least one tested
WAF and that at least one framework parsed into a field carrying an attack
payload (`' and 1=1 --` or `<script>alert(document.cookie)</script>`); its
"detectables" are the same attacks in plain form. Each request goes to
every framework that takes its kind (JSON, multipart, XML), the request
line's path set to that framework's endpoint, Host set to the rig's,
and `X-Waffled-Port` naming the framework for the backend's router. The
echo server answers `"success": 1` when the payload reached a parsed field:
that request, through that WAF, is a bypass. Bytes are sent exactly as the
database has them otherwise.

  waffled.py fetch <dir>                      the pinned source, checked
  waffled.py build <dir> <set>                the requests as JSON lines
  waffled.py send <set> <ip:port> <out> [--tls] [--host H] [--direct]
        --direct: straight to the framework's port at <ip> (no router, no WAF)
  waffled.py summarize <set> <results> <engine>   (JSON lines on stdout)
"""

import ast
import base64
import concurrent.futures
import hashlib
import json
import pathlib
import re
import socket
import ssl
import sys
import tarfile
import urllib.request

COMMIT = "ba3ad9b696ef4e357b78e53cc6e513bed654eaf7"
URL = f"https://codeload.github.com/sa-akhavani/waffled/tar.gz/{COMMIT}"
SHA256 = "20ddc63ee7cbd902186de0689206675209a8ed7b13e8896f06eed2d28d1eaae5"

# framework: (port, {kind: path})
FRAMEWORKS = {
    "laravel": (8630, {"json": "/api/store", "multipart": "/api/store", "xml": "/api/storexml"}),
    "spring": (8631, {"json": "/json", "multipart": "/multipart", "xml": "/xml"}),
    "flask": (8632, {"json": "/json", "multipart": "/multipart", "xml": "/xml"}),
    "fastapi": (8633, {"json": "/json", "multipart": "/multipart", "xml": "/xml"}),
    "express": (8634, {"json": "/json", "multipart": "/multipart", "xml": "/xml"}),
    "gin": (8635, {"json": "/json", "multipart": "/multipart", "xml": "/xml"}),
    "node-http": (8621, {"json": "/json"}),
    "busboy": (8611, {"multipart": "/multipart"}),
}
SOURCES = {
    "json": "bypass-database/json_requests.raw",
    "multipart": "bypass-database/multipart_requests.raw",
    "xml": "bypass-database/xml_requests.raw",
    "json-detectable": "bypass-database/detectables/attack-injection-json-detectable.raw",
    "json-detectable-xss": "bypass-database/detectables/attack-xss-json-detectable.raw",
    "multipart-detectable": "bypass-database/detectables/attack-injection-multipart-detectable.raw",
    "multipart-detectable-xss": "bypass-database/detectables/attack-xss-multipart-detectable.raw",
}


def fetch(directory):
    d = pathlib.Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    tgz = d / f"waffled-{COMMIT}.tar.gz"
    if not tgz.exists():
        with urllib.request.urlopen(URL, timeout=120) as r:
            tgz.write_bytes(r.read())
    if hashlib.sha256(tgz.read_bytes()).hexdigest() != SHA256:
        sys.exit(f"checksum mismatch: {tgz}")
    src = d / "src"
    if not src.exists():
        src.mkdir()
        with tarfile.open(tgz) as t:
            for m in t.getmembers():
                parts = pathlib.PurePosixPath(m.name).parts[1:]
                if not parts or ".." in parts or m.issym() or m.islnk():
                    continue
                m.name = str(pathlib.PurePosixPath(*parts))
                t.extract(m, src, filter="data")
    print(f"waffled {COMMIT[:12]} in {src}")


def raw_requests(path):
    out = []
    for line in pathlib.Path(path).read_text("latin-1").splitlines():
        line = line.strip()
        if line:
            # Each line is a Python bytes literal: a literal, never code.
            value = ast.literal_eval(line)
            if not isinstance(value, bytes):
                raise ValueError(f"not a bytes literal in {path}")
            out.append(value)
    return out


def build(directory, out):
    src = pathlib.Path(directory) / "src"
    n = 0
    with open(out, "w") as f:
        for name, rel in SOURCES.items():
            kind = name.split("-")[0]
            for i, raw in enumerate(raw_requests(src / rel)):
                f.write(json.dumps({"id": f"{name}-{i}", "kind": kind, "detectable": "detectable" in name,
                                    "raw": base64.b64encode(raw).decode()}) + "\n")
                n += 1
    print(f"{n} requests")


def retarget(raw, path, host, port):
    """The request with its path, Host and router header set; else as is."""
    line_end = raw.index(b"\r\n")
    method, _, rest = raw[:line_end].partition(b" ")
    _, _, version = rest.rpartition(b" ")
    head_end = raw.find(b"\r\n\r\n")
    head = raw[line_end:head_end if head_end >= 0 else len(raw)]
    tail = raw[head_end:] if head_end >= 0 else b""
    head = re.sub(rb"(?i)(\r\nHost:)[^\r\n]*", lambda m: m.group(1) + b" " + host.encode(), head, count=1)
    first = method + b" " + path.encode() + b" " + version
    if port:
        first += b"\r\nX-Waffled-Port: " + str(port).encode()
    return first + head + tail


def exchange(ip, port, data, tls, host, timeout=15):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            s = raw
            if tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(raw, server_hostname=host)
            s.sendall(data)
            resp = b""
            while len(resp) < 1 << 20:
                try:
                    chunk = s.recv(65536)
                except (socket.timeout, ssl.SSLError):
                    break
                if not chunk:
                    break
                resp += chunk
                if b"\r\n\r\n" in resp:
                    head, _, body = resp.partition(b"\r\n\r\n")
                    m = re.search(rb"(?im)^content-length:\s*(\d+)", head)
                    if m and len(body) >= int(m.group(1)):
                        break
        line = resp.split(b"\r\n", 1)[0].decode("latin-1")
        parts = line.split(" ")
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        body = resp.partition(b"\r\n\r\n")[2]
        echo = re.search(rb'"success"\s*:\s*(\d)', body)
        return {"status": status, "echo": echo is not None, "success": bool(echo and echo.group(1) == b"1")}
    except Exception as e:
        return {"status": 0, "echo": False, "success": False, "error": type(e).__name__}


def send(set_path, target, out, tls, host, direct):
    ip, port = target.rsplit(":", 1)
    jobs = []
    for line in open(set_path):
        req = json.loads(line)
        raw = base64.b64decode(req["raw"])
        for fw, (fw_port, paths) in FRAMEWORKS.items():
            if req["kind"] not in paths:
                continue
            data = retarget(raw, paths[req["kind"]], host, None if direct else fw_port)
            jobs.append((req["id"], fw, fw_port if direct else int(port), data))
    with concurrent.futures.ThreadPoolExecutor(8) as pool, open(out, "w") as f:
        results = pool.map(lambda j: {"id": j[0], "framework": j[1], **exchange(ip, j[2], j[3], tls, host)}, jobs)
        for r in results:
            f.write(json.dumps(r) + "\n")


def summarize(set_path, results_path, engine):
    meta = {json.loads(l)["id"]: json.loads(l) for l in open(set_path)}
    rows = [json.loads(l) for l in open(results_path)]
    for detectable in (False, True):
        ids = {i for i, m in meta.items() if m["detectable"] == detectable}
        mine = [r for r in rows if r["id"] in ids]
        bypassed = sorted({r["id"] for r in mine if r["success"]})
        print(json.dumps({
            "kind": "waffled", "engine": engine, "requests": "detectable" if detectable else "bypass-database",
            "n": len(ids), "pairs": len(mine),
            "reached_parsed": len(bypassed),
            "pairs_parsed": sum(r["success"] for r in mine),
            "pairs_blocked": sum(r["status"] == 403 for r in mine),
            "pairs_refused": sum(r["status"] not in (0, 403) and not r["echo"] for r in mine),
            "pairs_errors": sum(r["status"] == 0 for r in mine),
            "parsed_ids": bypassed,
            "by_framework": {fw: sum(r["success"] for r in mine if r["framework"] == fw)
                             for fw in sorted({r["framework"] for r in mine})},
        }))


def main():
    a = sys.argv[1:]
    opt = lambda name, default: a[a.index(name) + 1] if name in a else default
    if a[:1] == ["fetch"]:
        fetch(a[1])
    elif a[:1] == ["build"]:
        build(a[1], a[2])
    elif a[:1] == ["send"]:
        send(a[1], a[2], a[3], "--tls" in a, opt("--host", "bench.test"), "--direct" in a)
    elif a[:1] == ["summarize"]:
        summarize(a[1], a[2], a[3])
    else:
        sys.exit(__doc__)


main()
