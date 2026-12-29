#!/usr/bin/env python3
"""In-process A/B evaluation and regression-test exporter for wafi-semantic.

Complements the three-VM Azure rig (`semantic.sh`, `datasets.sh`, `verdicts.sh`)
with a fast local feedback loop (no VM required) covering:

  ab          Compare WAF profiles (`crs`, `semantic`, `semantic-decode`,
              `crs+semantic`, `libinjection`) across `mix` (production mixed
              traffic with configurable --attack-share, e.g. 0.10), `cve`,
              `payloads`, `csic` (--csic-sample 0 = all 61,065 requests),
              `httpparams`, `blazehttp`, optional held-out `openappsec`,
              and the semantic-eval slices `semeval-<split>-<slice>`
              (e.g. `semeval-dev-attacks_in_scope`; Holdout only with
              --holdout, under docs/evaluation.md's rule).
              Reports recall %, benign FP %, deltas, req/s, and peak RSS.
  diff        Compare two per-request verdict JSONL files (baseline vs
              candidate): newly caught attacks, newly missed attacks, newly
              fixed FPs, and newly introduced FPs by class and rule ID.
  export-ftw  Export filtered requests or A/B deltas as go-ftw v2 YAML (or
              Rust regression snippets) so real-world bypasses and FPs become
              permanent unit tests in one command.

Zero third-party Python dependencies (stdlib only). Uses `wafi-modsec`'s
`replay_raw` example binary (built automatically if absent).
"""

import argparse
import base64
import collections
import concurrent.futures
import json
import os
import pathlib
import random
import re
import resource
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zipfile

EVAL_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = EVAL_DIR.parents[2]
SEMANTIC_RULES = EVAL_DIR / "semantic-rules.conf"
DEFAULT_CRS_DIR = REPO_ROOT / "crates/wafi-modsec/test-rules/crs"
DEFAULT_UNICODE_MAP = REPO_ROOT / "crates/wafi-modsec/tests/data/unicode.mapping"
DEFAULT_REPLAY = REPO_ROOT / "target/release/examples/replay_raw"

MP_HEAD = (
    '------WebKitFormBoundaryMix7a\r\nContent-Disposition: form-data; name="file"; '
    'filename="photo.jpg"\r\nContent-Type: image/jpeg\r\n\r\n'
)
MP_TAIL = "\r\n------WebKitFormBoundaryMix7a--\r\n"

SUPPORTED_PROFILES = ("crs", "semantic", "semantic-decode", "crs+semantic", "libinjection")
SEMEVAL_SLICES = ("attacks_in_scope", "benign_hard", "benign_full")
SUPPORTED_SETS = (
    "mix",
    "cve",
    "payloads",
    "csic",
    "httpparams",
    "blazehttp",
    "openappsec",
    "openappsec-legit",
    "wamm",
    "modsec30d",
    "waftester",
    "nuclei-cves",
)

WAMM_CLASS_MAP = {
    "000 - Normal": ("benign", "normal"),
    "66 - SQL Injection": ("attack", "sqli"),
    "88 - OS Command Injection": ("attack", "os_cmdi"),
    "126 - Path Traversal": ("attack", "path_traversal"),
    "79 - Cross-Site Scripting": ("attack", "xss"),
    "918 - SSRF": ("attack", "ssrf"),
    "248 - Command Injection": ("attack", "cmdi"),
    "1336 - SSTI": ("attack", "ssti"),
    "94 - Code Injection": ("attack", "code_injection"),
}

CRS_PREFIX_CLASS = {
    "942": "sqli",
    "941": "xss",
    "932": "rce",
    "930": "lfi",
    "931": "rfi",
    "933": "php",
    "934": "nodejs",
    "944": "java",
    "921": "proto_attack",
    "920": "proto_anomaly",
    "913": "scanner",
    "911": "method",
}

NUCLEI_INJ_TAGS = {
    "sqli",
    "xss",
    "rce",
    "lfi",
    "ssti",
    "xxe",
    "traversal",
    "cmdi",
    "command-injection",
    "path-traversal",
    "code-injection",
    "nosqli",
    "ldap",
    "ognl",
    "jndi",
    "ssrf",
    "injection",
}

NUCLEI_VAR_RE = re.compile(r"\{\{([^{}]+)\}\}")
HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")


def ensure_replay_bin(bin_path: pathlib.Path) -> pathlib.Path:
    if bin_path.exists():
        return bin_path
    print(f"Building replay_raw ({bin_path})...", file=sys.stderr)
    subprocess.run(
        ["cargo", "build", "--release", "-p", "wafi-modsec", "--example", "replay_raw"],
        cwd=REPO_ROOT,
        check=True,
    )
    return bin_path


def write_base_conf(conf_dir: pathlib.Path) -> pathlib.Path:
    base = conf_dir / "base.conf"
    lines = [
        "SecRuleEngine On",
        "SecRequestBodyAccess On",
        "SecRequestBodyLimit 13107200",
        "SecRequestBodyNoFilesLimit 1048576",
    ]
    if DEFAULT_UNICODE_MAP.exists():
        lines.append(f"SecUnicodeMapFile {DEFAULT_UNICODE_MAP} 20127")
    lines.extend([
        'SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\\+|/)|text/)xml" '
        '"id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"',
        'SecRule REQUEST_HEADERS:Content-Type "^application/json" '
        '"id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"',
    ])
    base.write_text("\n".join(lines) + "\n")
    return base


def build_profile_conf(
    profile: str, conf_dir: pathlib.Path, base_conf: pathlib.Path, crs_dir: pathlib.Path
) -> pathlib.Path:
    out = conf_dir / f"{profile}.conf"
    lines = [f"Include {base_conf}"]
    if profile in ("crs", "crs+semantic"):
        setup = crs_dir / "crs-setup.conf"
        rules_glob = crs_dir / "rules" / "*.conf"
        if not setup.exists():
            sys.exit(f"CRS setup not found at {setup}; pass --crs-dir")
        lines.append(f"Include {setup}")
        lines.append(f"Include {rules_glob}")
    if profile in ("semantic", "crs+semantic"):
        lines.append(f"Include {SEMANTIC_RULES}")
    elif profile == "semantic-decode":
        lines.append(
            'SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/*|XML://@*|'
            'REQUEST_HEADERS:User-Agent|REQUEST_HEADERS:Referer "@detectSemantic medium decode" '
            '"id:210101,phase:2,deny,status:403,log,t:none,msg:\'Semantic decode match\'"'
        )
        lines.append(
            'SecRule REQUEST_FILENAME "@detectPath medium" '
            '"id:210102,phase:1,deny,status:403,log,t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls"'
        )
        lines.append(
            'SecRule REQUEST_HEADERS|!REQUEST_HEADERS:Cookie|REQUEST_FILENAME "@detectLookup medium" '
            '"id:210103,phase:1,deny,status:403,log,t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls"'
        )
        lines.append(
            'SecRule REQUEST_BODY "@detectXXE medium" "id:210104,phase:2,deny,status:403,log,t:none"'
        )
        lines.append(
            'SecRule REQUEST_BODY "@detectNoSQL medium" "id:210105,phase:2,deny,status:403,log,t:none"'
        )
    elif profile == "libinjection":
        lines.append(
            'SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/*|XML://@*|'
            'REQUEST_HEADERS:User-Agent|REQUEST_HEADERS:Referer "@detectSQLi" '
            '"id:210201,phase:2,deny,status:403,log,t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls"'
        )
        lines.append(
            'SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/*|XML://@*|'
            'REQUEST_HEADERS:User-Agent|REQUEST_HEADERS:Referer "@detectXSS" '
            '"id:210202,phase:2,deny,status:403,log,t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls"'
        )
    elif profile not in ("crs",):
        sys.exit(f"unknown profile: {profile} (supported: {', '.join(SUPPORTED_PROFILES)})")
    out.write_text("\n".join(lines) + "\n")
    return out


def format_raw_request(method: str, path: str, headers, body: bytes) -> bytes:
    head = f"{method} {path} HTTP/1.1\r\n"
    if isinstance(headers, dict):
        items = headers.items()
    else:
        items = headers
    for k, v in items:
        head += f"{k}: {v}\r\n"
    return head.encode("utf-8", "surrogateescape") + b"\r\n" + body


def parse_raw_http(raw: bytes):
    text = raw.decode("latin-1", "replace").replace("\r\n", "\n")
    head, body = text.split("\n\n", 1) if "\n\n" in text else (text, "")
    lines = head.split("\n")
    parts = lines[0].split(" ") if lines else []
    method = parts[0] if len(parts) >= 1 and parts[0] else "GET"
    path = parts[1] if len(parts) >= 2 and parts[1] else "/"
    headers = []
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.append([k.strip(), v.strip()])
    return method, path, headers, body


def _subst_nuclei_vars(text: str) -> str:
    """Replace Nuclei template variables without touching SSTI exploit expressions like {{7*7}}."""

    def repl(m: re.Match) -> str:
        inner = m.group(1).strip()
        low = inner.lower()
        # Preserve actual SSTI exploit expressions (arithmetic, attribute/index access, quotes).
        if any(ch in inner for ch in ("*", "+", "'", '"', "[", "]", "__", "config", "self", "request", "lipsum")):
            return m.group(0)
        if low in ("baseurl", "rooturl"):
            return ""
        if low in ("hostname", "host", "domain", "dn"):
            return "bench.test"
        if "interactsh" in low or "oast" in low:
            return "oast.example.com"
        if "int" in low or low.startswith("num") or "port" in low:
            return "1337"
        if "rand" in low or "marker" in low or "str" in low or "user" in low or "pass" in low:
            return "rand1234"
        if low.startswith("url_encode(") or low.startswith("base64(") or low.startswith("md5("):
            return "rand1234"
        # Simple identifier placeholder like {{path}} or {{token}}
        if re.fullmatch(r"[A-Za-z0-9_.\-]+", inner):
            return "placeholder"
        return m.group(0)

    return NUCLEI_VAR_RE.sub(repl, text)


def _format_waftester_item(item: dict) -> bytes:
    payload = str(item.get("payload", ""))
    method = str(item.get("method") or "GET").upper()
    extra_headers = item.get("headers") or {}
    body_field = item.get("body")

    if any(payload.startswith(m + " ") for m in HTTP_METHODS):
        norm = payload.replace("\r\n", "\n")
        if "\n" not in norm:
            first = norm if " HTTP/" in norm else f"{norm} HTTP/1.1"
            hdrs = [("Host", "bench.test")]
            if isinstance(extra_headers, dict):
                hdrs.extend(extra_headers.items())
            body_b = str(body_field).encode("utf-8", "replace") if body_field else b""
            head = first + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
            return head.encode("utf-8", "replace") + body_b
        head, body_s = norm.split("\n\n", 1) if "\n\n" in norm else (norm, "")
        lines = head.split("\n")
        if " HTTP/" not in lines[0]:
            lines[0] = f"{lines[0]} HTTP/1.1"
        has_host = any(ln.lower().startswith("host:") for ln in lines[1:])
        if not has_host:
            lines.insert(1, "Host: bench.test")
        return ("\r\n".join(lines) + "\r\n\r\n" + body_s).encode("utf-8", "replace")

    hdrs = [("Host", "bench.test")]
    if isinstance(extra_headers, dict):
        hdrs.extend(extra_headers.items())

    if payload.startswith("/"):
        body_b = str(body_field).encode("utf-8", "replace") if body_field else b""
        if body_b and not any(k.lower() == "content-type" for k, _ in hdrs):
            ct = "application/json" if body_b.lstrip().startswith(b"{") else "application/x-www-form-urlencoded"
            hdrs.append(("Content-Type", ct))
        return format_raw_request(method, payload, hdrs, body_b)

    stripped = payload.lstrip()
    if stripped.startswith("{") and stripped.endswith("}"):
        hdrs.append(("Content-Type", "application/json"))
        return format_raw_request("POST", "/api/submit", hdrs, payload.encode("utf-8", "replace"))
    if stripped.startswith("<?xml") or stripped.startswith("<!DOCTYPE"):
        hdrs.append(("Content-Type", "application/xml"))
        return format_raw_request("POST", "/api/xml", hdrs, payload.encode("utf-8", "replace"))

    if method == "POST":
        hdrs.append(("Content-Type", "application/x-www-form-urlencoded"))
        body_b = ("q=" + urllib.parse.quote_plus(payload)).encode("ascii")
        return format_raw_request("POST", "/submit", hdrs, body_b)

    # Preserve already-encoded evasion sequences while escaping bare spaces/newlines.
    if "%20" in payload or "%3" in payload or "%2" in payload:
        q = payload.replace(" ", "%20").replace("\r", "%0d").replace("\n", "%0a")
    else:
        q = urllib.parse.quote(payload, safe="/:?=&'\"<>()[]{}$;|,-_.~")
    return format_raw_request(method, f"/search?q={q}", hdrs, b"")


def iter_cleaned_jsonl_zst(zst_path: pathlib.Path, sname: str, buckets: set[str] | None, dedup: bool, limit: int = 0):
    """Stream `(req_id, raw_bytes, meta)` directly from a unified cleaned `.jsonl.zst` file."""
    proc = subprocess.Popen(
        ["zstd", "-dc", str(zst_path)],
        stdout=subprocess.PIPE,
        bufsize=1 << 20,
    )
    assert proc.stdout is not None
    emitted = 0
    try:
        for line in proc.stdout:
            rec = json.loads(line)
            if dedup and rec.get("is_exact_dup"):
                continue
            if buckets is not None and rec.get("bucket") not in buckets:
                continue
            if rec.get("body_b64") is not None:
                body_b = base64.b64decode(rec["body_b64"])
            else:
                body_b = (rec.get("body") or "").encode("utf-8")
            head_lines = [f"{rec['method']} {rec['uri']} {rec.get('http_version') or 'HTTP/1.1'}"]
            for k, v in rec.get("headers") or ():
                head_lines.append(f"{k}: {v}")
            raw = ("\r\n".join(head_lines) + "\r\n\r\n").encode("latin-1", "replace") + body_b
            meta = {
                "id": rec["id"],
                "set": sname,
                "class": rec.get("attack_class") or rec.get("orig_class") or "-",
                "position": rec.get("bucket") or "-",
                "label": rec["label"],
            }
            if sname == "nuclei-cves" and rec.get("group_id"):
                meta["cve_id"] = rec["group_id"]
            yield rec["id"], raw, meta
            emitted += 1
            if limit and emitted >= limit:
                break
    finally:
        proc.stdout.close()
        if limit and emitted >= limit:
            proc.terminate()
        proc.wait()


def semeval_slice(name: str) -> tuple[str, str] | None:
    """`semeval-<split>-<slice>` -> (split, slice), else None."""
    if not name.startswith("semeval-"):
        return None
    split, _, slc = name[len("semeval-"):].partition("-")
    if split in ("dev", "holdout") and slc in SEMEVAL_SLICES:
        return split, slc
    return None


def iter_dataset(name: str, args, work_dir: pathlib.Path):
    """Yield `(req_id, raw_bytes, meta_dict)` tuples without creating temp `.req` files."""
    sem = semeval_slice(name)
    if sem:
        path = pathlib.Path(args.semeval_dir).expanduser() / sem[0] / f"{sem[1]}.jsonl.zst"
        if not path.exists():
            sys.exit(f"{path} not found; pass --semeval-dir (scripts/bench/eval/semantic-eval.sh builds it)")
        yield from iter_cleaned_jsonl_zst(path, name, None, False)
        return
    if getattr(args, "cleaned_dir", None):
        cpath = pathlib.Path(args.cleaned_dir).expanduser() / f"{name}.jsonl.zst"
        if cpath.exists():
            buckets = (
                {b.strip() for b in args.buckets.split(",") if b.strip()}
                if getattr(args, "buckets", None)
                else None
            )
            limit = 0
            if name == "openappsec-legit":
                limit = args.openappsec_legit_sample
            elif name == "wamm":
                limit = args.wamm_sample
            elif name == "modsec30d":
                limit = args.modsec30d_sample
            yield from iter_cleaned_jsonl_zst(cpath, name, buckets, bool(getattr(args, "dedup", False)), limit=limit)
            return

    if name == "blazehttp":
        bdir = pathlib.Path(args.blazehttp_dir).expanduser() / "testcases"
        if not bdir.is_dir():
            sys.exit(f"blazehttp testcases not found at {bdir}; pass --blazehttp-dir")
        for p in sorted(bdir.rglob("*")):
            if not p.is_file():
                continue
            if p.suffix == ".black" or "/black/" in str(p):
                label = "attack"
            elif p.suffix == ".white" or "/white/" in str(p):
                label = "benign"
            else:
                continue
            rid = f"blazehttp-{p.stem}"
            yield rid, p.read_bytes(), {
                "id": rid,
                "set": "blazehttp",
                "class": "blazehttp",
                "position": "-",
                "label": label,
            }
        return

    if name in ("openappsec", "openappsec-legit"):
        is_legit = name == "openappsec-legit"
        zpath = pathlib.Path(args.openappsec_legit_zip if is_legit else args.openappsec_zip).expanduser()
        if not zpath.exists():
            flag = "--openappsec-legit-zip" if is_legit else "--openappsec-zip"
            sys.exit(f"{name} zip not found at {zpath}; pass {flag}")
        limit = args.openappsec_legit_sample if is_legit else 0
        idx = 0
        with zipfile.ZipFile(zpath) as zf:
            for zi in zf.infolist():
                if zi.is_dir() or not zi.filename.endswith(".json"):
                    continue
                cls = pathlib.Path(zi.filename).stem
                data = json.loads(zf.read(zi.filename).decode("utf-8", "replace"))
                items = data if isinstance(data, list) else data.get("requests", [])
                for item in items:
                    method = item.get("method", "GET")
                    url = item.get("url") or item.get("uri") or "/"
                    hdrs = item.get("headers") or {}
                    body_s = item.get("body") or item.get("data") or ""
                    body_b = body_s.encode("latin-1", "replace") if isinstance(body_s, str) else b""
                    raw = format_raw_request(method, url, hdrs, body_b)
                    rid = f"{name}-{cls}-{idx}"
                    yield rid, raw, {
                        "id": rid,
                        "set": name,
                        "class": cls,
                        "position": "-",
                        "label": "benign" if is_legit else "attack",
                    }
                    idx += 1
                    if limit and idx >= limit:
                        return
        return

    if name == "wamm":
        db_path = pathlib.Path(args.wamm_db).expanduser()
        if not db_path.exists():
            sys.exit(f"WAMM sqlite db not found at {db_path}; pass --wamm-db")
        conn = sqlite3.connect(str(db_path))
        limit = args.wamm_sample
        try:
            if limit and limit > 0:
                # Stratified sample: up to `limit` benign + all attacks (or proportional).
                cur = conn.execute(
                    "SELECT rowid, col1, col2 FROM combined_data WHERE col2 = '000 - Normal' LIMIT ?",
                    (limit,),
                )
                for rowid, col1, col2 in cur:
                    label, cls = WAMM_CLASS_MAP.get(col2, ("benign", col2))
                    rid = f"wamm-{rowid}"
                    yield rid, col1.encode("latin-1", "replace"), {
                        "id": rid, "set": "wamm", "class": cls, "position": "-", "label": label,
                    }
                cur = conn.execute(
                    "SELECT rowid, col1, col2 FROM combined_data WHERE col2 != '000 - Normal' LIMIT ?",
                    (limit,),
                )
                for rowid, col1, col2 in cur:
                    label, cls = WAMM_CLASS_MAP.get(col2, ("attack", col2))
                    rid = f"wamm-{rowid}"
                    yield rid, col1.encode("latin-1", "replace"), {
                        "id": rid, "set": "wamm", "class": cls, "position": "-", "label": label,
                    }
            else:
                cur = conn.execute("SELECT rowid, col1, col2 FROM combined_data")
                for rowid, col1, col2 in cur:
                    label, cls = WAMM_CLASS_MAP.get(col2, ("attack", col2))
                    rid = f"wamm-{rowid}"
                    yield rid, col1.encode("latin-1", "replace"), {
                        "id": rid, "set": "wamm", "class": cls, "position": "-", "label": label,
                    }
        finally:
            conn.close()
        return

    if name == "modsec30d":
        zpath = pathlib.Path(args.modsec30d_zip).expanduser()
        if not zpath.exists():
            sys.exit(f"modsec30d zip not found at {zpath}; pass --modsec30d-zip")
        limit = args.modsec30d_sample
        sec_re = re.compile(rb"^--([0-9a-fA-F]+)-([A-Z])--\r?$", re.M)
        id_re = re.compile(rb'\[id "(\d+)"\]')
        idx = 0
        with zipfile.ZipFile(zpath) as zf:
            for zi in sorted(zf.infolist(), key=lambda x: x.filename):
                if not zi.filename.endswith(".log"):
                    continue
                day = pathlib.Path(zi.filename).parent.name
                blob = zf.read(zi.filename)
                matches = list(sec_re.finditer(blob))
                cur_tx = None
                sec_b = b""
                sec_c = b""
                sec_h = b""

                def flush_tx():
                    nonlocal idx
                    if not sec_b:
                        return None
                    # Infer primary attack class from triggered CRS rule prefixes in section H.
                    cls = "other"
                    ids = [m.decode("ascii", "ignore") for m in id_re.findall(sec_h)]
                    for pref in ("942", "941", "932", "930", "931", "933", "934", "944", "921", "913", "920", "911"):
                        if any(rid_s.startswith(pref) for rid_s in ids):
                            cls = CRS_PREFIX_CLASS[pref]
                            break
                    raw = sec_b.rstrip(b"\r\n") + b"\r\n\r\n" + sec_c
                    rid = f"modsec30d-{day}-{cur_tx}-{idx}"
                    idx += 1
                    return rid, raw, {
                        "id": rid, "set": "modsec30d", "class": cls, "position": day, "label": "attack",
                    }

                for mi, m in enumerate(matches):
                    txid = m.group(1).decode("ascii", "ignore")
                    part = m.group(2).decode("ascii", "ignore")
                    start = m.end() + (1 if blob[m.end() : m.end() + 1] == b"\n" else 0)
                    end = matches[mi + 1].start() if mi + 1 < len(matches) else len(blob)
                    if cur_tx is not None and txid != cur_tx:
                        emitted = flush_tx()
                        sec_b = sec_c = sec_h = b""
                        if emitted is not None:
                            yield emitted
                            if limit and idx >= limit:
                                return
                    cur_tx = txid
                    if part == "B":
                        sec_b = blob[start:end]
                    elif part == "C":
                        sec_c = blob[start:end].rstrip(b"\r\n")
                    elif part == "H":
                        sec_h = blob[start:end]
                if cur_tx is not None:
                    emitted = flush_tx()
                    if emitted is not None:
                        yield emitted
                        if limit and idx >= limit:
                            return
        return

    if name == "waftester":
        wt_root = pathlib.Path(args.waftester_dir).expanduser()
        if not wt_root.is_dir():
            sys.exit(f"waftester payloads dir not found at {wt_root}; pass --waftester-dir")
        idx = 0
        for p in sorted(wt_root.rglob("*.json")):
            if p.name in ("ids-map.json", "version.json"):
                continue
            try:
                data = json.loads(p.read_text(errors="replace"))
            except Exception:
                continue
            if not isinstance(data, list):
                continue
            rel = str(p.relative_to(wt_root))
            parts = rel.split("/")
            cls = parts[1] if len(parts) > 2 else p.stem
            for item in data:
                if not isinstance(item, dict) or item.get("expected_block") is not True:
                    continue
                if "payload" not in item:
                    continue
                raw = _format_waftester_item(item)
                rid = f"waftester-{item.get('id', idx)}-{idx}"
                yield rid, raw, {
                    "id": rid,
                    "set": "waftester",
                    "class": cls,
                    "position": rel,
                    "label": "attack",
                }
                idx += 1
        return

    if name == "nuclei-cves":
        try:
            import yaml as pyyaml
        except ImportError:
            sys.exit("PyYAML is required for nuclei-cves dataset")
        nc_root = pathlib.Path(args.nuclei_dir).expanduser()
        if not nc_root.is_dir():
            sys.exit(f"nuclei-cves dir not found at {nc_root}; pass --nuclei-dir")
        idx = 0
        for p in sorted(nc_root.rglob("*.yaml")):
            try:
                doc = pyyaml.safe_load(p.read_text(errors="replace"))
            except Exception:
                continue
            if not isinstance(doc, dict):
                continue
            cve_id = str(doc.get("id") or p.stem)
            tags_raw = (doc.get("info") or {}).get("tags", "")
            tags = {
                t.strip().lower()
                for t in (tags_raw.split(",") if isinstance(tags_raw, str) else (tags_raw or []))
            }
            matched_tags = sorted(tags & NUCLEI_INJ_TAGS)
            if not matched_tags:
                continue
            # Pick most specific primary class.
            cls = matched_tags[0]
            for pref in ("sqli", "xss", "ssti", "xxe", "cmdi", "command-injection", "lfi", "traversal", "path-traversal", "rce", "ssrf", "nosqli", "ldap", "ognl", "jndi", "code-injection", "injection"):
                if pref in tags:
                    cls = pref
                    break
            step_reqs = []
            for block in doc.get("http") or []:
                if not isinstance(block, dict):
                    continue
                if block.get("raw"):
                    for rtxt in block["raw"]:
                        if not isinstance(rtxt, str):
                            continue
                        sub = _subst_nuclei_vars(rtxt).replace("\r\n", "\n").lstrip("\n")
                        head, body_s = sub.split("\n\n", 1) if "\n\n" in sub else (sub, "")
                        lines = [ln for ln in head.split("\n") if ln.strip()]
                        if not lines:
                            continue
                        if " HTTP/" not in lines[0]:
                            lines[0] = f"{lines[0]} HTTP/1.1"
                        raw = ("\r\n".join(lines) + "\r\n\r\n" + body_s).encode("utf-8", "replace")
                        step_reqs.append(raw)
                elif block.get("path"):
                    method = str(block.get("method") or "GET").upper()
                    hdrs = [("Host", "bench.test")]
                    if isinstance(block.get("headers"), dict):
                        for hk, hv in block["headers"].items():
                            hdrs.append((str(hk), _subst_nuclei_vars(str(hv))))
                    body_s = _subst_nuclei_vars(str(block.get("body") or ""))
                    for ptxt in block["path"]:
                        if not isinstance(ptxt, str):
                            continue
                        uri = _subst_nuclei_vars(ptxt)
                        if not uri.startswith("/"):
                            uri = "/" + uri
                        raw = format_raw_request(method, uri, hdrs, body_s.encode("utf-8", "replace"))
                        step_reqs.append(raw)
            # Filter bare setup probes ("GET / HTTP/1.1" with no query and no body) if later steps exist.
            if len(step_reqs) > 1:
                filtered = [
                    r for r in step_reqs
                    if not (r.startswith(b"GET / HTTP/") and b"\r\n\r\n" in r and r.endswith(b"\r\n\r\n"))
                ]
                if filtered:
                    step_reqs = filtered
            for si, raw in enumerate(step_reqs):
                rid = f"nuclei-{cve_id}-s{si}-{idx}"
                yield rid, raw, {
                    "id": rid,
                    "set": "nuclei-cves",
                    "class": cls,
                    "cve_id": cve_id,
                    "position": p.parent.name,
                    "label": "attack",
                }
                idx += 1
        return

    if name == "mix":
        mix_dir = work_dir / "mix"
        subprocess.run(
            [
                sys.executable,
                "-I",
                str(EVAL_DIR / "mix.py"),
                str(mix_dir),
                "--seed",
                str(args.seed),
                "--count",
                str(args.mix_count),
                "--attack-share",
                str(args.attack_share),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        for i, line in enumerate((mix_dir / "mix.jsonl").read_text().splitlines()):
            r = json.loads(line)
            body_s = r.get("body", "")
            if "upload" in r:
                body_s = MP_HEAD + ("u" * r["upload"]) + MP_TAIL
            raw = format_raw_request(r["method"], r["path"], r["headers"], body_s.encode("utf-8", "replace"))
            is_attack = r["kind"] == "attack"
            rid = f"mix-{i:06d}"
            yield rid, raw, {
                "id": rid,
                "set": "mix",
                "class": r.get("cls", r["kind"]),
                "position": r.get("where", r["kind"]),
                "label": "attack" if is_attack else "benign",
                "method": r["method"],
            }
        return

    # Remaining sets (cve, payloads, csic, httpparams) reuse attackset.py.
    data_dir = pathlib.Path(args.data).expanduser()
    if args.fetch and name != "cve":
        subprocess.run([sys.executable, "-I", str(EVAL_DIR / "attackset.py"), "fetch", str(data_dir)], check=True)

    set_jsonl = work_dir / f"set-{name}.jsonl"
    if name == "cve":
        cmd = [sys.executable, "-I", str(EVAL_DIR / "attackset.py"), "build", "cve", str(set_jsonl)]
    elif name == "payloads":
        cmd = [
            sys.executable, "-I", str(EVAL_DIR / "attackset.py"),
            "build", "payloads", str(data_dir), str(set_jsonl),
            "--per-class", str(args.per_class), "--seed", str(args.seed),
        ]
    elif name == "csic":
        # --csic-sample 0 means ALL 36,000 normal + 25,065 anomalous requests.
        sample = args.csic_sample if args.csic_sample > 0 else 100_000
        cmd = [
            sys.executable, "-I", str(EVAL_DIR / "attackset.py"),
            "build", "csic", str(data_dir), str(set_jsonl),
            "--sample", str(sample), "--seed", str(args.seed),
        ]
    elif name == "httpparams":
        cmd = [sys.executable, "-I", str(EVAL_DIR / "attackset.py"), "build", "httpparams", str(data_dir), str(set_jsonl)]
    else:
        sys.exit(f"unknown dataset: {name}")
    subprocess.run(cmd, check=True)

    for line in set_jsonl.read_text().splitlines():
        r = json.loads(line)
        body_b = r.get("body", "").encode("latin-1", "replace")
        raw = format_raw_request(r["method"], r["path"], r.get("headers", []), body_b)
        yield r["id"], raw, {
            "id": r["id"],
            "set": r["set"],
            "class": r["class"],
            "position": r.get("position", "-"),
            "label": r["label"],
            "method": r["method"],
        }


def run_replay_stream(
    replay_bin: pathlib.Path,
    conf_path: pathlib.Path,
    item_iter,
    threads: int,
    verdict_path: pathlib.Path,
    sname: str,
    prof: str,
    compact_threshold: int = 100_000,
) -> dict:
    """Stream `(id, raw_bytes, meta)` into `threads` persistent `replay_raw --stream` workers."""
    has_gnu_time = pathlib.Path("/usr/bin/time").exists()
    n_workers = max(1, threads)
    workers = []
    rss_files = []

    t0 = time.monotonic()
    for _ in range(n_workers):
        if has_gnu_time:
            tf = tempfile.NamedTemporaryFile(mode="r", prefix="wafi-rss-", delete=False)
            rss_file = tf.name
            tf.close()
            rss_files.append(rss_file)
            cmd = ["/usr/bin/time", "-f", "%M", "-o", rss_file, str(replay_bin), str(conf_path), "--stream"]
        else:
            cmd = [str(replay_bin), str(conf_path), "--stream"]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=1 << 20)
        workers.append(proc)

    # Round-robin batches to workers while reading verdicts asynchronously to avoid pipe deadlock.
    meta_by_worker: list[dict[str, tuple[dict, bytes]]] = [{} for _ in range(n_workers)]
    meta_locks = [threading.Lock() for _ in range(n_workers)]
    inflight_sems = [threading.Semaphore(512) for _ in range(n_workers)]
    write_lock = threading.Lock()

    stats = {
        "n_total": 0,
        "atk_n": 0,
        "atk_blk": 0,
        "ben_n": 0,
        "ben_blk": 0,
        "ben_non_method_blk": 0,
    }
    by_class: dict[str, dict[str, int]] = collections.defaultdict(
        lambda: {"atk_n": 0, "atk_blk": 0, "ben_n": 0, "ben_blk": 0}
    )
    cve_seen: dict[str, bool] = {}

    vf = verdict_path.open("w")

    def reader(wi: int) -> None:
        proc = workers[wi]
        assert proc.stdout is not None
        local_lines = []
        for raw_ln in proc.stdout:
            ln = raw_ln.decode("utf-8", "replace").rstrip("\r\n")
            cols = ln.split("\t")
            if len(cols) < 4:
                continue
            blocked = cols[0] == "1"
            rules = [r for r in cols[2].split(",") if r]
            rid = cols[3]
            with meta_locks[wi]:
                entry = meta_by_worker[wi].pop(rid, None)
            inflight_sems[wi].release()
            if entry is None:
                continue
            m, raw_req = entry
            cls = m["class"]
            is_err = (m["label"] == "attack" and not blocked) or (m["label"] == "benign" and blocked)
            with write_lock:
                stats["n_total"] += 1
                if m["label"] == "attack":
                    stats["atk_n"] += 1
                    by_class[cls]["atk_n"] += 1
                    if blocked:
                        stats["atk_blk"] += 1
                        by_class[cls]["atk_blk"] += 1
                    if "cve_id" in m:
                        cid = m["cve_id"]
                        cve_seen[cid] = cve_seen.get(cid, False) or blocked
                else:
                    stats["ben_n"] += 1
                    by_class[cls]["ben_n"] += 1
                    if blocked:
                        stats["ben_blk"] += 1
                        by_class[cls]["ben_blk"] += 1
                        if not (sname == "mix" and m.get("method") in ("PUT", "DELETE") and rules == ["911100"]):
                            stats["ben_non_method_blk"] += 1
                include_full = is_err or stats["n_total"] <= compact_threshold
                rec = {
                    "id": rid,
                    "set": sname,
                    "profile": prof,
                    "class": cls,
                    "position": m["position"],
                    "label": m["label"],
                    "blocked": blocked,
                    "rules": rules,
                }
                if "cve_id" in m:
                    rec["cve_id"] = m["cve_id"]
                if include_full:
                    method, path, headers, body = parse_raw_http(raw_req)
                    rec["method"] = method
                    rec["path"] = path
                    rec["headers"] = headers
                    rec["body"] = body if len(body) <= 8192 else body[:8192]
                    rec["body_truncated"] = len(body) > 8192
                local_lines.append(json.dumps(rec, ensure_ascii=False) + "\n")
                if len(local_lines) >= 512:
                    vf.writelines(local_lines)
                    local_lines.clear()
        if local_lines:
            with write_lock:
                vf.writelines(local_lines)

    rthreads = [threading.Thread(target=reader, args=(i,), daemon=True) for i in range(n_workers)]
    for t in rthreads:
        t.start()

    try:
        wi = 0
        for rid, raw_req, m in item_iter:
            inflight_sems[wi].acquire()
            id_b = rid.encode("utf-8", "replace")
            with meta_locks[wi]:
                meta_by_worker[wi][rid] = (m, raw_req)
            stdin = workers[wi].stdin
            assert stdin is not None
            stdin.write(struct.pack("<I", len(id_b)))
            stdin.write(id_b)
            stdin.write(struct.pack("<I", len(raw_req)))
            stdin.write(raw_req)
            if len(meta_by_worker[wi]) % 128 == 0:
                stdin.flush()
            wi = (wi + 1) % n_workers
    finally:
        for p in workers:
            if p.stdin:
                p.stdin.close()
        for t in rthreads:
            t.join()
        for p in workers:
            rc = p.wait()
            if rc != 0:
                vf.close()
                raise RuntimeError(f"replay_raw worker exited with code {rc}")
        vf.close()

    wall_s = time.monotonic() - t0
    peak_rss_kib = 0
    for rf in rss_files:
        try:
            txt = pathlib.Path(rf).read_text().strip()
            if txt:
                v = int(txt.splitlines()[-1])
                if v > peak_rss_kib:
                    peak_rss_kib = v
        finally:
            pathlib.Path(rf).unlink(missing_ok=True)
    if peak_rss_kib == 0:
        peak_rss_kib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss

    n_total = stats["n_total"]
    atk_n = stats["atk_n"]
    atk_blk = stats["atk_blk"]
    ben_n = stats["ben_n"]
    ben_blk = stats["ben_blk"]
    row = {
        "kind": "semantic_ab",
        "set": sname,
        "profile": prof,
        "requests": n_total,
        "attack_total": atk_n,
        "attack_blocked": atk_blk,
        "recall_pct": round(100.0 * atk_blk / atk_n, 2) if atk_n else None,
        "benign_total": ben_n,
        "benign_blocked": ben_blk,
        "benign_blocked_excl_method": stats["ben_non_method_blk"],
        "fp_pct": round(100.0 * ben_blk / ben_n, 4) if ben_n else None,
        "wall_s": round(wall_s, 3),
        "req_per_s": round(n_total / wall_s, 1) if wall_s > 0 else 0.0,
        "peak_rss_kib": peak_rss_kib,
        "by_class": dict(by_class),
    }
    if cve_seen:
        cve_blk = sum(1 for v in cve_seen.values() if v)
        row["cve_total"] = len(cve_seen)
        row["cve_blocked"] = cve_blk
        row["cve_recall_pct"] = round(100.0 * cve_blk / len(cve_seen), 2)
    return row


def cmd_ab(args) -> None:
    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    sets = [s.strip() for s in args.sets.split(",") if s.strip()]
    for p in profiles:
        if p not in SUPPORTED_PROFILES:
            sys.exit(f"unknown profile {p!r}; choose from {', '.join(SUPPORTED_PROFILES)}")
    for s in sets:
        sem = semeval_slice(s)
        if sem is None and s not in SUPPORTED_SETS:
            sys.exit(f"unknown set {s!r}; choose from {', '.join(SUPPORTED_SETS)}, semeval-<split>-<slice>")
        if sem and sem[0] == "holdout":
            if not args.holdout:
                sys.exit(f"{s}: the Holdout gives a release's final numbers only; pass --holdout '<reason>'")
            uses = pathlib.Path(args.semeval_dir).expanduser() / "holdout" / "USES.log"
            stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            with uses.open("a") as f:
                f.write(f"{stamp}\tsemantic_ab {s}\t{os.environ.get('USER', '?')}\t{args.holdout}\n")

    replay_bin = ensure_replay_bin(pathlib.Path(args.replay_bin))
    out_dir = pathlib.Path(args.out).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)
    conf_dir = out_dir / "conf"
    verdict_dir = out_dir / "verdicts"
    conf_dir.mkdir(exist_ok=True)
    verdict_dir.mkdir(exist_ok=True)

    base_conf = write_base_conf(conf_dir)
    crs_dir = pathlib.Path(args.crs_dir).expanduser()
    profile_confs = {p: build_profile_conf(p, conf_dir, base_conf, crs_dir) for p in profiles}

    summary_rows = []
    with tempfile.TemporaryDirectory(prefix="wafi-semantic-ab-") as tmp:
        work_dir = pathlib.Path(tmp)
        for sname in sets:
            # Cache smaller datasets in memory so multi-profile runs only parse once;
            # stream multi-hundred-thousand-row corpora directly from disk/zip/sqlite.
            stream_from_disk = sname in ("openappsec-legit", "wamm", "modsec30d") or semeval_slice(sname)
            cached_items = None
            if not stream_from_disk:
                print(f"[{sname}] loading dataset...", file=sys.stderr)
                cached_items = list(iter_dataset(sname, args, work_dir))
            for prof in profiles:
                print(f"[{sname}] running profile `{prof}`...", file=sys.stderr)
                it = iter(cached_items) if cached_items is not None else iter_dataset(sname, args, work_dir)
                vpath = verdict_dir / f"{prof}-{sname}.jsonl"
                row = run_replay_stream(
                    replay_bin, profile_confs[prof], it, args.threads, vpath, sname, prof
                )
                summary_rows.append(row)

    summary_path = out_dir / "summary.jsonl"
    with summary_path.open("w") as sf:
        for row in summary_rows:
            sf.write(json.dumps(row) + "\n")

    md = render_markdown(summary_rows, profiles, sets)
    (out_dir / "report.md").write_text(md)
    print(md)
    print(f"\nArtifacts written to: {out_dir}", file=sys.stderr)


def render_markdown(rows: list[dict], profiles: list[str], sets: list[str]) -> str:
    idx = {(r["set"], r["profile"]): r for r in rows}
    base_prof = profiles[0]
    lines = [
        "# wafi-semantic A/B Evaluation Report",
        "",
        "| Dataset | Profile | Requests | Attack Recall | Δ Recall | Benign FP | Δ FP | Wall (s) | Req/s | Peak RSS (MiB) |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for s in sets:
        base = idx.get((s, base_prof))
        for p in profiles:
            r = idx.get((s, p))
            if not r:
                continue
            rec_s = f"{r['attack_blocked']}/{r['attack_total']} ({r['recall_pct']:.2f}%)" if r["attack_total"] else "-"
            if "cve_total" in r:
                rec_s += f" [CVE: {r['cve_blocked']}/{r['cve_total']} ({r['cve_recall_pct']:.2f}%)]"
            fp_s = f"{r['benign_blocked']}/{r['benign_total']} ({r['fp_pct']:.3f}%)" if r["benign_total"] else "-"
            if p == base_prof or not base:
                drec = "-"
                dfp = "-"
            else:
                drec = (
                    f"{r['recall_pct'] - base['recall_pct']:+.2f}pp"
                    if r["recall_pct"] is not None and base["recall_pct"] is not None
                    else "-"
                )
                dfp = (
                    f"{r['fp_pct'] - base['fp_pct']:+.2f}pp"
                    if r["fp_pct"] is not None and base["fp_pct"] is not None
                    else "-"
                )
            rss_mib = r["peak_rss_kib"] / 1024.0
            lines.append(
                f"| {s} | `{p}` | {r['requests']} | {rec_s} | {drec} | {fp_s} | {dfp} | "
                f"{r['wall_s']:.2f} | {r['req_per_s']:.0f} | {rss_mib:.1f} |"
            )
    return "\n".join(lines) + "\n"


def load_verdicts(path: pathlib.Path) -> dict[str, dict]:
    out = {}
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        out[r["id"]] = r
    return out


def cmd_diff(args) -> None:
    base = load_verdicts(pathlib.Path(args.baseline))
    cand = load_verdicts(pathlib.Path(args.candidate))
    common = [k for k in cand if k in base]

    new_catch = []
    new_miss = []
    fixed_fp = []
    new_fp = []
    for k in common:
        b, c = base[k], cand[k]
        b_set, c_set = set(b.get("rules", [])), set(c.get("rules", []))
        if b["label"] == "attack":
            if not b["blocked"] and c["blocked"]:
                new_catch.append((c, sorted(c_set - b_set)))
            elif b["blocked"] and not c["blocked"]:
                new_miss.append((c, sorted(b_set - c_set)))
        else:
            if b["blocked"] and not c["blocked"]:
                fixed_fp.append((b, sorted(b_set - c_set)))
            elif not b["blocked"] and c["blocked"]:
                new_fp.append((c, sorted(c_set - b_set)))

    def summarize_bucket(title: str, items: list[tuple[dict, list[str]]]) -> None:
        by_cls = collections.Counter(x["class"] for x, _ in items)
        by_rule = collections.Counter(r for _, dr in items for r in dr)
        print(f"{title}: {len(items)}")
        if by_cls:
            print(f"  by class: {dict(by_cls.most_common(12))}")
        if by_rule:
            print(f"  delta rules: {dict(by_rule.most_common(8))}")

    print(f"Comparing {len(common)} requests: baseline={args.baseline} -> candidate={args.candidate}")
    summarize_bucket("Newly caught attacks (FN -> TP)", new_catch)
    summarize_bucket("Newly missed attacks (TP -> FN)", new_miss)
    summarize_bucket("Fixed false positives (FP -> TN)", fixed_fp)
    summarize_bucket("New false positives   (TN -> FP)", new_fp)


def yaml_quote(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def render_ftw_v2(records: list[dict], name: str, description: str) -> str:
    lines = [
        "---",
        "meta:",
        "  author: wafi-semantic-ab",
        f"  description: {yaml_quote(description)}",
        "  enabled: true",
        f"  name: {yaml_quote(name)}",
        "tests:",
    ]
    for i, r in enumerate(records, start=1):
        title = f"{name}-{i}-{r['id']}".replace(" ", "_")
        expected_status = 403 if r["label"] == "attack" else 200
        desc_text = f"{title} ({r['label']}, class={r['class']})"
        lines.append(f"  - test_id: {i}")
        lines.append(f"    desc: {yaml_quote(desc_text)}")
        lines.append("    stages:")
        lines.append("      - input:")
        lines.append("          dest_addr: 127.0.0.1")
        lines.append("          port: 80")
        lines.append(f"          method: {yaml_quote(r['method'])}")
        lines.append(f"          uri: {yaml_quote(r['path'])}")
        lines.append('          version: "HTTP/1.1"')
        lines.append("          headers:")
        has_host = False
        for k, v in r.get("headers", []):
            if k.lower() in ("content-length", "connection"):
                continue
            if k.lower() == "host":
                has_host = True
            lines.append(f"            {yaml_quote(k)}: {yaml_quote(v)}")
        if not has_host:
            lines.append('            "Host": "localhost"')
        body = r.get("body", "")
        if body:
            # Go-FTW v2 treats `data` as a Go template; literal `{{` requires `encoded_data`.
            if "{{" in body or "\x00" in body or any(ord(ch) > 127 for ch in body):
                b64 = base64.b64encode(body.encode("latin-1", "replace")).decode("ascii")
                lines.append(f"          encoded_data: {yaml_quote(b64)}")
            else:
                lines.append(f"          data: {yaml_quote(body)}")
        lines.append("        output:")
        lines.append(f"          status: {expected_status}")
    return "\n".join(lines) + "\n"


def render_rust_snippet(records: list[dict]) -> str:
    lines = ["// Generated by scripts/bench/eval/semantic_ab.py export-ftw --format rust"]
    for r in records:
        sample = r["path"] if not r.get("body") else f"{r['path']} | body={r['body'][:120]}"
        lit = json.dumps(sample)
        lines.append(f"// id={r['id']} label={r['label']} class={r['class']} rules={r.get('rules', [])}")
        lines.append(f"let _sample = {lit};")
    return "\n".join(lines) + "\n"


def cmd_export_ftw(args) -> None:
    cand = load_verdicts(pathlib.Path(args.verdicts))
    base = load_verdicts(pathlib.Path(args.baseline)) if args.baseline else None

    selected = []
    for k, r in cand.items():
        b = base.get(k) if base else None
        flt = args.filter
        if flt == "fn" and not (r["label"] == "attack" and not r["blocked"]):
            continue
        elif flt == "fp" and not (r["label"] == "benign" and r["blocked"]):
            continue
        elif flt == "tp" and not (r["label"] == "attack" and r["blocked"]):
            continue
        elif flt == "tn" and not (r["label"] == "benign" and not r["blocked"]):
            continue
        elif flt == "delta-catch":
            if not b or not (r["label"] == "attack" and not b["blocked"] and r["blocked"]):
                continue
        elif flt == "delta-fp":
            if not b or not (r["label"] == "benign" and not b["blocked"] and r["blocked"]):
                continue
        if args.cls and r["class"] != args.cls:
            continue
        if args.contains:
            needle = args.contains.lower()
            hay = (
                r["path"]
                + "\n"
                + r.get("body", "")
                + "\n"
                + "\n".join(f"{hk}: {hv}" for hk, hv in r.get("headers", []))
            ).lower()
            if needle not in hay:
                continue
        selected.append(r)
        if args.limit and len(selected) >= args.limit:
            break

    if args.format == "ftw":
        out_text = render_ftw_v2(
            selected,
            name=args.name,
            description=f"Exported from {pathlib.Path(args.verdicts).name} (filter={args.filter}, count={len(selected)})",
        )
    else:
        out_text = render_rust_snippet(selected)

    if args.out:
        out_p = pathlib.Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(out_text)
        print(f"Exported {len(selected)} test case(s) to {out_p}", file=sys.stderr)
    else:
        sys.stdout.write(out_text)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ab = sub.add_parser("ab", help="Run local in-process A/B comparison across profiles and datasets")
    p_ab.add_argument("--profiles", default="crs,semantic,crs+semantic",
                      help=f"Comma-separated profiles ({', '.join(SUPPORTED_PROFILES)})")
    p_ab.add_argument("--sets", default="mix,cve,payloads,csic,httpparams",
                      help=f"Comma-separated datasets ({', '.join(SUPPORTED_SETS)})")
    p_ab.add_argument("--out", default=str(pathlib.Path.home() / "wafi-work/reports/semantic-ab/latest"))
    p_ab.add_argument("--data", default=str(pathlib.Path.home() / "wafi-work/testdata/attackset"))
    p_ab.add_argument("--blazehttp-dir", default=str(pathlib.Path.home() / "wafi-work/testdata/blazehttp"))
    p_ab.add_argument("--openappsec-zip", default=str(pathlib.Path.home() / "wafi-work/testdata/openappsec/malicious.zip"))
    p_ab.add_argument("--openappsec-legit-zip", default=str(pathlib.Path.home() / "wafi-work/testdata/openappsec/legitimate.zip"))
    p_ab.add_argument("--openappsec-legit-sample", type=int, default=0,
                      help="Max requests from openappsec-legit (0 = all ~1.04M)")
    p_ab.add_argument("--wamm-db", default=str(pathlib.Path.home() / "wafi-work/testdata/wamm/DS_Augmented_v2.db"))
    p_ab.add_argument("--wamm-sample", type=int, default=0,
                      help="Max requests per WAMM split (0 = all 704,665)")
    p_ab.add_argument("--modsec30d-zip", default=str(pathlib.Path.home() / "wafi-work/testdata/modsec30d/owasp.zip"))
    p_ab.add_argument("--modsec30d-sample", type=int, default=0,
                      help="Max requests from modsec30d (0 = all 142,705)")
    p_ab.add_argument("--waftester-dir", default=str(pathlib.Path.home() / "wafi-work/testdata/waftester/repo/payloads"))
    p_ab.add_argument("--nuclei-dir", default=str(pathlib.Path.home() / "wafi-work/testdata/nuclei-cves/repo/http/cves"))
    p_ab.add_argument("--cleaned-dir", default="",
                      help="Directory of unified cleaned `.jsonl.zst` datasets (e.g. /data/wafi-datasets/cleaned)")
    p_ab.add_argument("--buckets", default="",
                      help="Optional comma-separated bucket filter for --cleaned-dir (e.g. benign,injection_attack,proto_evasion)")
    p_ab.add_argument("--dedup", action="store_true",
                      help="Skip rows marked is_exact_dup=true when reading from --cleaned-dir")
    p_ab.add_argument("--semeval-dir", default=str(pathlib.Path.home() / "wafi-work/datasets/wafi-datasets/semantic-eval"),
                      help="semantic-eval slices for the semeval-<split>-<slice> sets")
    p_ab.add_argument("--holdout", default="",
                      help="Allow semeval-holdout-* sets: the reason, logged in holdout/USES.log")
    p_ab.add_argument("--crs-dir", default=str(DEFAULT_CRS_DIR))
    p_ab.add_argument("--replay-bin", default=str(DEFAULT_REPLAY))
    p_ab.add_argument("--threads", type=int, default=os.cpu_count() or 4)
    p_ab.add_argument("--mix-count", type=int, default=2000)
    p_ab.add_argument("--attack-share", type=float, default=0.02,
                      help="Attack ratio in mix dataset (e.g. 0.02 default or 0.10 stress)")
    p_ab.add_argument("--csic-sample", type=int, default=3000,
                      help="Samples per CSIC split (0 = all 36,000 normal + 25,065 anomalous)")
    p_ab.add_argument("--per-class", type=int, default=300)
    p_ab.add_argument("--seed", type=int, default=7)
    p_ab.add_argument("--fetch", action="store_true", help="Fetch missing pinned dataset files via attackset.py")
    p_ab.set_defaults(func=cmd_ab)

    p_diff = sub.add_parser("diff", help="Diff two per-request verdict JSONL files")
    p_diff.add_argument("baseline")
    p_diff.add_argument("candidate")
    p_diff.set_defaults(func=cmd_diff)

    p_exp = sub.add_parser("export-ftw", help="Export filtered verdicts or A/B deltas as FTW v2 YAML or Rust")
    p_exp.add_argument("verdicts", help="Candidate verdict JSONL file")
    p_exp.add_argument("--baseline", help="Optional baseline verdict JSONL (required for delta-catch / delta-fp)")
    p_exp.add_argument("--filter", default="fn",
                       choices=("fn", "fp", "tp", "tn", "delta-catch", "delta-fp", "all"))
    p_exp.add_argument("--class", dest="cls", help="Only export a specific attack/request class")
    p_exp.add_argument("--contains", help="Case-insensitive substring match against URI, headers, or body")
    p_exp.add_argument("--limit", type=int, default=50)
    p_exp.add_argument("--name", default="semantic-replay")
    p_exp.add_argument("--format", default="ftw", choices=("ftw", "rust"))
    p_exp.add_argument("--out", help="Output file path (stdout if omitted)")
    p_exp.set_defaults(func=cmd_export_ftw)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
