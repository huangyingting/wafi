#!/usr/bin/env python3
"""Deterministic, engine-agnostic WAF dataset cleaner & unified exporter.

Reads the 5 recent (2024-2026) raw corpora from ~/wafi-work/testdata/ and
writes unified, ML-training-ready and WAF-replay-ready `.jsonl.zst` datasets
plus quarantine audit logs and a manifest into `/data/wafi-datasets/cleaned/`.

Unified JSONL record schema (v2):
    {
      "id":              "<source>:<orig_id>",
      "source":          "wamm" | "modsec30d" | "nuclei-cves" | "waftester" | "openappsec-legit",
      "label":           "benign" | "attack",
      "bucket":          "benign" | "injection_attack" | "proto_evasion" | "proto_policy" | "app_logic",
      "attack_class":    normalized class (sqli, xss, cmdi, lfi, ssti, ssrf, xxe, ...),
      "orig_class":      verbatim original class / CWE / CVE / site,
      "group_id":        leakage-free split & multi-step aggregation key,
      "method":          HTTP method,
      "uri":             request target,
      "http_version":    "HTTP/1.1" | "HTTP/1.0" | ...,
      "headers":         [[name, value], ...],
      "body":            UTF-8 string (or "" when body_b64 is set for binary payloads),
      "body_b64":        base64 string for binary/non-UTF-8 bodies, else null,
      "body_len":        exact byte length of body,
      "raw_sha256":      SHA-256 hex of canonical raw HTTP wire bytes,
      "is_exact_dup":    true if raw_sha256 already appeared in same (source, bucket),
      "has_anon_hash":   true if URI/headers/body contain anonymization hash tokens ([a-z]_[0-9a-f]{8,}),
      "is_large_binary": true if body_len > 65536 or (body_b64 is not None and body_len > 4096),
      "clean_notes":     list of non-destructive normalizations applied
    }
"""

from __future__ import annotations

import argparse
import base64
import collections
import concurrent.futures
import hashlib
import io
import itertools
import json
import os
import pathlib
import random
import re
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import zipfile
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

try:
    import yaml
except ImportError:
    yaml = None

SCHEMA_VERSION = 2
ALL_SOURCES = ("waftester", "nuclei-cves", "modsec30d", "wamm", "openappsec-legit")

VALID_METHOD_RE = re.compile(r"^[A-Z!#$%&'*+\-.^_`|~]{2,20}$")
HTTP_VER_RE = re.compile(r"^HTTP/\d(?:\.\d)?$")
BODY_METHODS = frozenset(("POST", "PUT", "PATCH"))
ANON_HASH_TOKEN_RE = re.compile(r"\b[a-z]_[0-9a-f]{8,}\b")
LARGE_BODY_THRESHOLD = 65536
LARGE_BIN_THRESHOLD = 4096

# ---------------------------------------------------------------------------
# Shared HTTP normalization & record construction
# ---------------------------------------------------------------------------


def record_to_raw_http(rec: dict) -> bytes:
    """Deterministically reconstruct exact HTTP wire bytes from a unified record."""
    if rec.get("body_b64") is not None:
        body_b = base64.b64decode(rec["body_b64"])
    else:
        body_b = (rec.get("body") or "").encode("utf-8")
    head_lines = [f"{rec['method']} {rec['uri']} {rec.get('http_version') or 'HTTP/1.1'}"]
    for k, v in rec.get("headers") or ():
        head_lines.append(f"{k}: {v}")
    head_b = ("\r\n".join(head_lines) + "\r\n\r\n").encode("latin-1", "replace")
    return head_b + body_b


def normalize_http_bytes(
    raw: bytes,
    *,
    default_host: str = "target.example.com",
    strip_mismatched_ce: bool = False,
    strip_excel_body_quote: bool = False,
    fix_uri_spaces: bool = False,
) -> Tuple[Optional[dict], Optional[str]]:
    """Parse & normalize raw HTTP wire bytes into structured fields.

    Returns `(parsed_dict, error_reason)`. Never mutates attack payloads;
    only fixes wire framing (CRLF separator, missing Host, mismatched
    Content-Length, and optionally mismatched Content-Encoding on decoded bodies).
    """
    notes: List[str] = []
    if not raw or not raw.strip():
        return None, "empty_request"

    # Split headers and body while preserving raw body bytes losslessly.
    idx_crlf = raw.find(b"\r\n\r\n")
    idx_lf = raw.find(b"\n\n")
    if idx_crlf != -1 and (idx_lf == -1 or idx_crlf <= idx_lf):
        head_b = raw[:idx_crlf]
        body_b = raw[idx_crlf + 4 :]
    elif idx_lf != -1:
        head_b = raw[:idx_lf]
        body_b = raw[idx_lf + 2 :]
    else:
        head_b = raw.rstrip(b"\r\n")
        body_b = b""
        notes.append("add_crlf_sep")

    if strip_excel_body_quote and len(body_b) >= 2 and body_b[0:1] == b"'" and body_b[1:2] in (b"-", b"=", b"+", b"@"):
        # Upstream CSV/Excel formula-injection escape prepended `'` before `-`/`=`/`+`/`@` in benign bodies.
        body_b = body_b[1:]
        notes.append("strip_excel_quote")

    head_lines = head_b.replace(b"\r\n", b"\n").split(b"\n")
    # Drop leading blank lines if any.
    while head_lines and not head_lines[0].strip():
        head_lines.pop(0)
    if not head_lines:
        return None, "empty_request_line"

    req_line = head_lines[0].decode("latin-1", "replace").strip()
    parts = req_line.split(" ")
    if len(parts) < 2:
        return None, "malformed_http"
    method = parts[0]
    if not VALID_METHOD_RE.match(method):
        return None, "malformed_http"
    if len(parts) >= 3 and HTTP_VER_RE.match(parts[-1]):
        http_ver = parts[-1]
        uri = " ".join(parts[1:-1])
    else:
        # Must at least look like a URI path or absolute URL; reject pandas 'nan nan nan' or garbage.
        uri = " ".join(parts[1:])
        if not (uri.startswith("/") or uri.startswith("http://") or uri.startswith("https://") or uri == "*"):
            return None, "malformed_http"
        http_ver = "HTTP/1.1"
        notes.append("add_http_ver")
    if fix_uri_spaces and (" " in uri):
        uri_clean = uri.strip()
        if " " in uri_clean:
            uri_clean = uri_clean.replace(" ", "%20")
        if uri_clean != uri:
            uri = uri_clean
            notes.append("fix_uri_space")
    if not uri:
        return None, "malformed_http"

    headers: List[List[str]] = []
    has_host = False
    cl_indices: List[int] = []
    ce_indices: List[int] = []
    for ln_b in head_lines[1:]:
        ln = ln_b.decode("latin-1", "replace")
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k = k.strip()
        v = v.strip()
        if not k:
            continue
        kl = k.lower()
        if kl == "host":
            has_host = True
        elif kl == "content-length":
            cl_indices.append(len(headers))
        elif kl == "content-encoding":
            ce_indices.append(len(headers))
        headers.append([k, v])

    if not has_host:
        headers.insert(0, ["Host", default_host])
        cl_indices = [i + 1 for i in cl_indices]
        ce_indices = [i + 1 for i in ce_indices]
        notes.append("add_host")

    body_len = len(body_b)
    if cl_indices:
        # Recalculate Content-Length when single CL mismatches actual body length.
        # Preserve multi-CL smuggling tests untouched.
        if len(cl_indices) == 1:
            ci = cl_indices[0]
            try:
                old_cl = int(headers[ci][1])
            except ValueError:
                old_cl = -1
            if old_cl != body_len:
                headers[ci][1] = str(body_len)
                notes.append("recalc_cl")
    elif body_len > 0 and not any(k.lower() == "transfer-encoding" for k, _ in headers):
        headers.append(["Content-Length", str(body_len)])
        notes.append("add_cl")

    if strip_mismatched_ce and ce_indices and body_len > 0:
        # Chrome HAR captures often retain Content-Encoding: gzip/br on already-decompressed text data.
        # If body does not start with gzip magic (1f 8b) and is valid printable UTF-8, strip CE.
        is_gzip_magic = body_b[:2] == b"\x1f\x8b"
        if not is_gzip_magic:
            try:
                body_b.decode("utf-8")
                headers = [h for idx, h in enumerate(headers) if idx not in ce_indices]
                notes.append("strip_mismatched_ce")
            except UnicodeDecodeError:
                pass

    # Encode body cleanly: UTF-8 string if valid & NUL-free, else lossless base64.
    body_str = ""
    body_b64: Optional[str] = None
    if body_len > 0:
        if b"\x00" not in body_b:
            try:
                body_str = body_b.decode("utf-8")
            except UnicodeDecodeError:
                body_b64 = base64.b64encode(body_b).decode("ascii")
        else:
            body_b64 = base64.b64encode(body_b).decode("ascii")

    has_anon = bool(
        ANON_HASH_TOKEN_RE.search(uri)
        or (body_str and ANON_HASH_TOKEN_RE.search(body_str[:4096]))
        or any(ANON_HASH_TOKEN_RE.search(v) for _, v in headers)
    )
    is_large_bin = (body_len > LARGE_BODY_THRESHOLD) or (
        body_b64 is not None and body_len > LARGE_BIN_THRESHOLD
    )

    parsed = {
        "method": method,
        "uri": uri,
        "http_version": http_ver,
        "headers": headers,
        "body": body_str,
        "body_b64": body_b64,
        "body_len": body_len,
        "has_anon_hash": has_anon,
        "is_large_binary": is_large_bin,
        "clean_notes": notes,
    }
    canon_raw = record_to_raw_http(parsed)
    parsed["raw_sha256"] = hashlib.sha256(canon_raw).hexdigest()
    return parsed, None


class ZstdJsonlWriter:
    """Streams compact JSONL directly into `/usr/bin/zstd` for fast, low-disk storage."""

    def __init__(self, path: pathlib.Path, level: int = 3):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen(
            ["zstd", "-q", f"-{level}", "-f", "-T2", "-o", str(path)],
            stdin=subprocess.PIPE,
            bufsize=1 << 20,
        )
        assert self.proc.stdin is not None
        self._buf: List[bytes] = []
        self._buf_bytes = 0
        self.count = 0

    def write(self, obj: dict) -> None:
        line = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        self._buf.append(line)
        self._buf_bytes += len(line)
        self.count += 1
        if self._buf_bytes >= (1 << 19):
            self.flush()

    def write_raw_line(self, line: bytes) -> None:
        self._buf.append(line)
        self._buf_bytes += len(line)
        self.count += 1
        if self._buf_bytes >= (1 << 19):
            self.flush()

    def flush(self) -> None:
        if self._buf and self.proc.stdin is not None:
            self.proc.stdin.write(b"".join(self._buf))
            self._buf.clear()
            self._buf_bytes = 0

    def close(self) -> None:
        self.flush()
        if self.proc.stdin is not None:
            self.proc.stdin.close()
        rc = self.proc.wait()
        if rc != 0:
            raise RuntimeError(f"zstd exited with {rc} for {self.path}")


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# 1. WAMM (CyShield 2026) cleaner
# ---------------------------------------------------------------------------

WAMM_CLASS_MAP = {
    "000 - Normal": ("benign", "benign", "benign"),
    "66 - SQL Injection": ("attack", "injection_attack", "sqli"),
    "88 - OS Command Injection": ("attack", "injection_attack", "cmdi"),
    "126 - Path Traversal": ("attack", "injection_attack", "lfi"),
    "79 - Cross-Site Scripting": ("attack", "injection_attack", "xss"),
    "918 - SSRF": ("attack", "injection_attack", "ssrf"),
    "248 - Command Injection": ("attack", "injection_attack", "cmdi"),
    "1336 - SSTI": ("attack", "injection_attack", "ssti"),
    "94 - Code Injection": ("attack", "injection_attack", "code_injection"),
}

# High-precision unmistakable attack patterns wrongly labeled as 000 - Normal in WAMM.
# Returns `(bucket, attack_class)` so verified attacks are relabeled transparently with
# `orig_class="000 - Normal"` and `clean_notes` containing `"relabeled_from_normal"`.
WAMM_MISLABEL_RULES: List[Tuple[re.Pattern, str, str]] = [
    (
        re.compile(
            r"(?:"
            r"(?:\.\./|\.\.\\|%2e%2e(?:%2f|%5c|/|\\)|%252e%252e|%c0%2e|%c1%9c|\.\.%2f|\.\.%5c){2,}"
            r"|(?:/|\\|%2f|%5c)(?:etc(?:/|%2f)(?:passwd|shadow|hosts)|windows(?:/|\\|%2f|%5c)win\.ini|boot\.ini|proc(?:/|%2f)self(?:/|%2f)environ)"
            r")",
            re.I,
        ),
        "injection_attack",
        "lfi",
    ),
    (re.compile(r"/%00/", re.I), "proto_evasion", "null_byte"),
    (re.compile(r"(?:<script\b|javascript:\s*alert\s*\()", re.I), "injection_attack", "xss"),
    (re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I), "injection_attack", "sqli"),
    (re.compile(r"<\?php\b", re.I), "injection_attack", "php"),
    (re.compile(r"<!entity\b", re.I), "injection_attack", "xxe"),
]


def _wamm_classify_mislabeled_normal(scan_text: str) -> Optional[Tuple[str, str]]:
    for rx, bkt, acls in WAMM_MISLABEL_RULES:
        if rx.search(scan_text):
            return bkt, acls
    return None

# Any real attack syntax/indicator anywhere in the FULL raw request (double URL-decoded).
# Only drops genuinely payload-free rows (0% risk of losing URL-encoded SQLi/LFI/CMDi/XSS/SSRF).
WAMM_ANY_ATTACK_SIGNAL_RE = re.compile(
    r"(?:"
    r"['\"`<>$\\|;()\{\}]|&&"
    r"|\.\./|\.\.\\|/etc/|win\.ini|boot\.ini|cmd\.exe|/bin/|\.svn/|\.git/|\.env\b|\.htaccess|\.htpasswd|wp-config"
    r"|<!--#|<!entity|<!doctype|<\?php|\x00|%00"
    r"|oastify\.com|burpcollaborator|interact\.sh|interactsh|dnslog|ceye\.io|oast\."
    r"|169\.254\.169\.254|127\.0\.0\.1|localhost|file://|gopher://|dict://|ldap://"
    r"|union\s+(?:all\s+)?select|select\s+.{0,40}\bfrom\b|sleep\s*\(|\bsleep\s+\d+|waitfor\s+delay|pg_sleep|benchmark\s*\("
    r"|\b(?:and|or)\s+\d+\s*[=<>!]+\s*\d+"
    r"|alert\s*\(|prompt\s*\(|confirm\s*\(|document\.location|document\.cookie|onerror\s*=|onload\s*="
    r"|nslookup|ping\s+-[nc]|whoami|uname\s+-a|wget\s+http|curl\s+http"
    r"|--\s|/\*|\*/|@@version"
    r")",
    re.I,
)

# Strip benign standard header boilerplate before scanning for attack signals so quotes inside
# normal Sec-CH-UA: "Chromium";v="137", "Not/A)Brand";v="24" or Accept: */* don't fool the probe check.
STD_CHROME_UA_QUOTES_RE = re.compile(
    r'^sec-ch-ua(?:-[a-z-]+)?:\s*.*$',
    re.I | re.M,
)
STD_ACCEPT_STAR_RE = re.compile(r"^accept:\s*\*\/\*.*$", re.I | re.M)
STD_IF_NONE_MATCH_RE = re.compile(r"^(?:if-none-match|etag):\s*.*$", re.I | re.M)
# Burp Pro alphanumeric reflection canary appended to Firefox/Chrome/Safari version or param.
BURP_ALNUM_CANARY_RE = re.compile(
    r"(?:Firefox|Chrome|Safari|Gecko|Edge)/[\d.]+[a-z][a-z0-9]{7,13}\b",
    re.I,
)


def _wamm_has_real_attack_signal(parsed: dict) -> bool:
    """Inspect double-URL-decoded URI, body, and all headers (excluding benign Sec-CH-UA/UA boilerplate)."""
    parts = [parsed["uri"]]
    if parsed["body"]:
        parts.append(parsed["body"])
    elif parsed["body_b64"]:
        return True  # binary body in attack class -> keep
    for k, v in parsed["headers"]:
        kl = k.lower()
        if kl.startswith("sec-ch-ua") or kl in ("accept", "if-none-match", "etag", "priority"):
            v_check = re.sub(r'"(?:Chromium|Google Chrome|Microsoft Edge|Not[^"]{0,12}Brand|Windows|Linux|macOS|Android|\?0|\?1|[\d.]+)"', "", v)
            if v_check != v:
                parts.append(v_check)
                continue
        if kl == "user-agent":
            # Strip standard Mozilla/5.0 (...) parenthesized OS token so normal parens don't mask a probe,
            # while preserving any injected payload in User-Agent.
            v_check = re.sub(r"^Mozilla/5\.0 \([A-Za-z0-9;._ /:-]{5,80}\)", "", v)
            parts.append(v_check)
            continue
        parts.append(f"{k}: {v}")
    joined = "\n".join(parts)
    dec1 = urllib.parse.unquote_plus(joined)
    dec2 = urllib.parse.unquote_plus(dec1)
    return bool(WAMM_ANY_ATTACK_SIGNAL_RE.search(joined) or WAMM_ANY_ATTACK_SIGNAL_RE.search(dec2))


def clean_wamm(db_path: pathlib.Path, out: ZstdJsonlWriter, quar: ZstdJsonlWriter) -> dict:
    stats = _new_stats()
    seen_sha: Dict[str, set] = collections.defaultdict(set)
    conn = sqlite3.connect(str(db_path))
    try:
        for rowid, col1, col2 in conn.execute("SELECT rowid, col1, col2 FROM combined_data"):
            stats["raw_total"] += 1
            raw_s = col1 if isinstance(col1, str) else ""
            orig_cls = str(col2 or "unknown")
            label, bucket, atk_cls = WAMM_CLASS_MAP.get(orig_cls, ("attack", "injection_attack", "other"))
            rec_id = f"wamm:{rowid}"

            parsed, err = normalize_http_bytes(
                raw_s.encode("latin-1", "replace"),
                strip_excel_body_quote=(label == "benign"),
            )
            if err or parsed is None:
                _quarantine(quar, stats, rec_id, "wamm", orig_cls, err or "malformed_http", raw_s[:500])
                continue

            if label == "benign":
                # Relabel unmistakable attack payloads wrongly labeled as Normal in WAMM,
                # preserving `orig_class="000 - Normal"` and recording `"relabeled_from_normal"`.
                scan_text = parsed["uri"] + "\n" + parsed["body"] + "\n" + "\n".join(
                    f"{k}: {v}" for k, v in parsed["headers"]
                    if k.lower() in ("user-agent", "referer", "cookie", "x-forwarded-for", "x-original-url", "x-rewrite-url")
                )
                relabel = _wamm_classify_mislabeled_normal(scan_text)
                if relabel is not None:
                    label = "attack"
                    bucket, atk_cls = relabel
                    parsed["clean_notes"].append("relabeled_from_normal")
            else:
                # Check for harmless scanner reflection probes with ZERO attack syntax anywhere.
                if not _wamm_has_real_attack_signal(parsed):
                    reason = (
                        "benign_burp_canary"
                        if BURP_ALNUM_CANARY_RE.search(raw_s)
                        else "benign_scanner_probe_no_payload"
                    )
                    _quarantine(quar, stats, rec_id, "wamm", orig_cls, reason, raw_s[:500])
                    continue

            path_no_q = parsed["uri"].split("?", 1)[0][:120]
            group_id = f"wamm:{parsed['method']}:{path_no_q}"
            _emit(out, stats, seen_sha, rec_id, "wamm", label, bucket, atk_cls, orig_cls, group_id, parsed)
    finally:
        conn.close()
    return stats


# ---------------------------------------------------------------------------
# 2. modsec30d (Zenodo 17178461, Aug 2025) cleaner
# ---------------------------------------------------------------------------

MODSEC_SEC_RE = re.compile(rb"^--([0-9a-fA-F]+)-([A-Z])--\r?$", re.M)
MODSEC_ID_RE = re.compile(rb'\[id "(\d+)"\]')
MODSEC_VAR_RE = re.compile(r'(?:at|against)\s+"?([A-Z0-9_]+)(?::[^"\s.]+)?"?')

# High-value protocol evasion / exploit 920xxx rules -> bucket="proto_evasion"
PROTO_EVASION_RULES = frozenset((
    "920100",  # Invalid HTTP request line / CONNECT
    "920120",  # Attempted multipart/form-data bypass
    "920121",  # Attempted multipart/form-data bypass
    "920160",  # Content-Length not numeric
    "920170",  # GET or HEAD with body (eval-stdin.php RCE)
    "920171",  # GET/HEAD with body
    "920180",  # POST missing Content-Length / smuggling
    "920190",  # Range header abuse
    "920200",  # Range header DoS
    "920220",  # URL encoding abuse
    "920230",  # Multiple URL encoding detected
    "920240",  # URL encoding abuse
    "920250",  # UTF8 encoding abuse
    "920260",  # Unicode full/half width abuse
    "920270",  # Invalid character / null byte (CVE-2023-23333 CMDi)
    "920271", "920272", "920273", "920274",
    "920280",  # Request missing Host / smuggling
    "920470",  # Illegal Content-Type header (elFinder multipart bypass)
))

MODSEC_BODY_VARS = frozenset((
    "ARGS", "ARGS_NAMES", "ARGS_POST", "ARGS_POST_NAMES",
    "FILES", "FILES_NAMES", "FILES_COMBINED_SIZE",
    "MULTIPART_PART_HEADERS", "MULTIPART_STRICT_ERROR",
    "REQUEST_BODY", "XML", "JSON",
))
MODSEC_NONBODY_VARS = frozenset((
    "REQUEST_HEADERS", "REQUEST_HEADERS_NAMES", "REQUEST_URI",
    "REQUEST_URI_RAW", "REQUEST_FILENAME", "REQUEST_LINE",
    "REQUEST_COOKIES", "REQUEST_COOKIES_NAMES", "QUERY_STRING",
    "ARGS_GET", "ARGS_GET_NAMES", "REQUEST_METHOD",
))

CRS_PREFIX_MAP = [
    ("942", "injection_attack", "sqli"),
    ("941", "injection_attack", "xss"),
    ("932", "injection_attack", "cmdi"),
    ("930", "injection_attack", "lfi"),
    ("931", "injection_attack", "rfi"),
    ("933", "injection_attack", "php"),
    ("934", "injection_attack", "nodejs"),
    ("944", "injection_attack", "java"),
    ("921", "proto_evasion", "http_smuggling"),
    ("913", "injection_attack", "scanner"),
]

ANON_COOKIE_RE = re.compile(rb"(?i)^cookie:.*\bc_[0-9a-f]{10,}", re.M)

# High-precision real attacks short-circuited by custom Phase-2 deny rule id:444444
# before CRS rules could execute (e.g. POST .../eval-stdin.php with <?=base64_decode(...)?>).
MODSEC_444444_RESCUE_RULES: List[Tuple[re.Pattern, str]] = [
    (re.compile(rb"(?i)(?:<\?(?:php|=)|eval-stdin\.php|base64_decode\s*\()"), "php"),
    (re.compile(rb"(?i)(?:\.\./|\.\.\\|%2e%2e|/etc/(?:passwd|shadow)|win\.ini|boot\.ini|wp-config\.php|\.env\b|\.git/config)"), "lfi"),
    (re.compile(rb"(?i)(?:union\s+(?:all\s+)?select)"), "sqli"),
    (re.compile(rb"(?i)(?:<script\b)"), "xss"),
    (re.compile(rb"(?i)(?:\$\{jndi:|/bin/(?:ba)?sh|cmd\.exe|system\s*\(|passthru\s*\(|shell_exec\s*\()"), "cmdi"),
]


def _modsec_rescue_444444(sb: bytes, sc: bytes) -> Optional[str]:
    first = sb.split(b"\n", 1)[0]
    parts = first.split(b" ")
    uri = parts[1] if len(parts) >= 2 else first
    for rx, acls in MODSEC_444444_RESCUE_RULES:
        if rx.search(uri) or (sc and rx.search(sc)):
            return acls
    return None


def clean_modsec30d(zpath: pathlib.Path, out: ZstdJsonlWriter, quar: ZstdJsonlWriter) -> dict:
    stats = _new_stats()
    seen_sha: Dict[str, set] = collections.defaultdict(set)
    idx = 0

    with zipfile.ZipFile(zpath) as zf:
        for zi in sorted(zf.infolist(), key=lambda x: x.filename):
            if not zi.filename.endswith(".log"):
                continue
            day = pathlib.Path(zi.filename).parent.name
            blob = zf.read(zi.filename)
            matches = list(MODSEC_SEC_RE.finditer(blob))

            cur_tx = None
            sec_b = b""
            sec_c = b""
            sec_h = b""

            def handle_tx(txid: str, sb: bytes, sc: bytes, sh: bytes) -> None:
                nonlocal idx
                if not sb:
                    return
                idx += 1
                stats["raw_total"] += 1
                rec_id = f"modsec30d:{day}:{txid}:{idx}"
                ids = [m.decode("ascii", "ignore") for m in MODSEC_ID_RE.findall(sh)]
                non_summary = [r for r in ids if not r.startswith(("949", "980"))]

                # Rule 1: Drop custom non-CRS bot rule id:444444 (BLEXBot/DotBot/robots.txt),
                # EXCEPT rescue real exploits short-circuited by rule 444444 before CRS ran.
                rescued_444_cls: Optional[str] = None
                if non_summary and all(r == "444444" for r in non_summary):
                    rescued_444_cls = _modsec_rescue_444444(sb, sc)
                    if rescued_444_cls is None:
                        _quarantine(quar, stats, rec_id, "modsec30d", "custom_444444", "custom_bot_rule", sb[:300].decode("latin-1", "replace"))
                        return
                if not non_summary:
                    _quarantine(quar, stats, rec_id, "modsec30d", "no_rule", "no_detection_rule", sb[:300].decode("latin-1", "replace"))
                    return

                # Extract matched target variables from section H (excluding summary lines).
                h_text = sh.decode("latin-1", "replace")
                matched_vars = set()
                for ln in h_text.splitlines():
                    if 'id "949' in ln or 'id "980' in ln or 'id "444444"' in ln:
                        continue
                    if 'id "' in ln:
                        for vm in MODSEC_VAR_RE.finditer(ln):
                            matched_vars.add(vm.group(1))

                # Rule 2: Drop POST/PUT/PATCH missing C-section body when match was on body vars.
                first_tok = sb.split(b" ", 1)[0].upper()
                cl_m = re.search(rb"(?i)^content-length:\s*(\d+)", sb, re.M)
                orig_cl = int(cl_m.group(1)) if cl_m else 0
                if first_tok in (b"POST", b"PUT", b"PATCH") and orig_cl > 0 and not sc:
                    has_body_var = bool(matched_vars & MODSEC_BODY_VARS)
                    has_nonbody_var = bool(matched_vars & MODSEC_NONBODY_VARS)
                    if has_body_var and not has_nonbody_var:
                        _quarantine(
                            quar, stats, rec_id, "modsec30d",
                            ",".join(sorted(set(non_summary))[:3]),
                            "missing_body_payload",
                            sb[:300].decode("latin-1", "replace"),
                        )
                        return

                # Rule 3: Drop transactions whose ONLY match was on anonymized c_<hex> Cookie values.
                if (
                    matched_vars
                    and matched_vars.issubset({"REQUEST_COOKIES", "REQUEST_COOKIES_NAMES"})
                    and ANON_COOKIE_RE.search(sb)
                ):
                    _quarantine(
                        quar, stats, rec_id, "modsec30d",
                        ",".join(sorted(set(non_summary))[:3]),
                        "anon_wiped_cookie",
                        sb[:300].decode("latin-1", "replace"),
                    )
                    return

                # Classify bucket & canonical attack_class.
                bucket = None
                atk_cls = None
                if rescued_444_cls is not None:
                    bucket, atk_cls = "injection_attack", rescued_444_cls
                else:
                    for pref, bkt, acls in CRS_PREFIX_MAP:
                        if any(r.startswith(pref) for r in non_summary):
                            bucket, atk_cls = bkt, acls
                            break
                if bucket is None:
                    if any(r in PROTO_EVASION_RULES for r in non_summary):
                        bucket, atk_cls = "proto_evasion", "proto_evasion"
                    elif any(r.startswith(("920", "911", "200")) for r in non_summary):
                        bucket, atk_cls = "proto_policy", "proto_policy"
                    else:
                        bucket, atk_cls = "injection_attack", "other"

                raw = sb.rstrip(b"\r\n") + b"\r\n\r\n" + sc
                parsed, err = normalize_http_bytes(raw)
                if err or parsed is None:
                    _quarantine(quar, stats, rec_id, "modsec30d", atk_cls, err or "malformed_http", sb[:300].decode("latin-1", "replace"))
                    return
                if rescued_444_cls is not None:
                    parsed["clean_notes"].append("rescued_from_444444")

                orig_cls = ",".join(sorted(set(non_summary))[:4])
                path_no_q = parsed["uri"].split("?", 1)[0][:120]
                group_id = f"modsec30d:{parsed['method']}:{path_no_q}"
                _emit(out, stats, seen_sha, rec_id, "modsec30d", "attack", bucket, atk_cls, orig_cls, group_id, parsed)

            for mi, m in enumerate(matches):
                txid = m.group(1).decode("ascii", "ignore")
                part = m.group(2).decode("ascii", "ignore")
                start = m.end() + (1 if blob[m.end() : m.end() + 1] == b"\n" else 0)
                end = matches[mi + 1].start() if mi + 1 < len(matches) else len(blob)
                if cur_tx is not None and txid != cur_tx:
                    handle_tx(cur_tx, sec_b, sec_c, sec_h)
                    sec_b = sec_c = sec_h = b""
                cur_tx = txid
                if part == "B":
                    sec_b = blob[start:end]
                elif part == "C":
                    sec_c = blob[start:end].rstrip(b"\r\n")
                elif part == "H":
                    sec_h = blob[start:end]
            if cur_tx is not None:
                handle_tx(cur_tx, sec_b, sec_c, sec_h)
    return stats


# ---------------------------------------------------------------------------
# 3. Nuclei 2024-2026 CVEs cleaner & 5-step whitelist DSL renderer
# ---------------------------------------------------------------------------

NUCLEI_INJ_TAGS = frozenset((
    "sqli", "xss", "rce", "lfi", "rfi", "ssti", "ssrf", "xxe", "cmdi",
    "command-injection", "code-injection", "injection", "traversal",
    "path-traversal", "nosqli", "ldap", "ognl", "jndi", "deserialization",
    "crlf", "fileupload", "file-upload",
))

NUCLEI_CLASS_NORM = {
    "sqli": "sqli",
    "xss": "xss",
    "ssti": "ssti",
    "xxe": "xxe",
    "cmdi": "cmdi",
    "command-injection": "cmdi",
    "rce": "rce",
    "lfi": "lfi",
    "rfi": "rfi",
    "traversal": "lfi",
    "path-traversal": "lfi",
    "ssrf": "ssrf",
    "nosqli": "nosqli",
    "ldap": "ldap",
    "ognl": "code_injection",
    "jndi": "jndi",
    "code-injection": "code_injection",
    "deserialization": "deserialization",
    "crlf": "crlf",
    "fileupload": "file_upload",
    "file-upload": "file_upload",
    "injection": "injection",
}

NUCLEI_BUILTINS = {
    "Hostname": "target.example.com",
    "hostname": "target.example.com",
    "Host": "target.example.com",
    "host": "target.example.com",
    "Port": "80",
    "port": "80",
    "Scheme": "http",
    "scheme": "http",
    "BaseURL": "http://target.example.com",
    "baseurl": "http://target.example.com",
    "RootURL": "http://target.example.com",
    "rooturl": "http://target.example.com",
    "Path": "",
    "interactsh-url": "oast.example.invalid",
    "randstr": "a1b2c3d4",
    "randstr_1": "b2c3d4e5",
    "randstr_2": "c3d4e5f6",
    "randstr_3": "d4e5f6a7",
    "randstr_4": "e5f6a7b8",
    "randstr_5": "f6a7b8c9",
    "username": "admin",
    "password": "Password123!",
}

NUCLEI_DSL_FUNCS = frozenset((
    "url_encode", "urlencode", "url_decode", "urldecode",
    "base64", "base64_decode", "hex_encode", "hex_decode",
    "rand_base", "randbase", "rand_base_string",
    "rand_text_alpha", "rand_text_alphanumeric", "rand_text_numeric",
    "rand_int", "to_lower", "to_upper", "to_number", "replace",
    "md5", "sha1", "sha256", "concat", "substr", "unix_time", "date_time",
    "len", "padding", "generate_jwt", "generate_java_gadget", "zip",
    "trim", "trim_prefix", "trim_suffix", "repeat", "hmac", "wait_for",
))

NUCLEI_BROKEN_HOST_RE = re.compile(r"\{\{(?:Hostname|hostname|Host|host)\}(?!\})")
NUCLEI_FLOW_SET_RE = re.compile(r"""\bset\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]""")

NUCLEI_EXPR_RE = re.compile(r"\{\{([^{}]+)\}\}")

# Binary marker for lossless byte payloads returned by base64_decode / hex_decode.
BIN_SENTINEL_RE = re.compile(r"__WAFI_BIN_B64:([A-Za-z0-9+/=]+)__")


def _split_dsl_args(s: str) -> List[str]:
    """Split comma-separated Nuclei DSL arguments respecting quotes & nested parens."""
    args: List[str] = []
    cur: List[str] = []
    depth = 0
    quote: Optional[str] = None
    esc = False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\" and quote is not None:
            cur.append(ch)
            esc = True
            continue
        if quote is not None:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def _split_plus_concat(s: str) -> List[str]:
    """Split top-level `a + b` expressions respecting quotes and parens."""
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    quote: Optional[str] = None
    esc = False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\" and quote is not None:
            cur.append(ch)
            esc = True
            continue
        if quote is not None:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "+" and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _strip_outer_parens(expr: str) -> str:
    """Strip balanced outer parentheses like `(hmac('sha1', a, b))`."""
    while len(expr) >= 2 and expr[0] == "(" and expr[-1] == ")":
        depth = 0
        quote: Optional[str] = None
        balanced = True
        for i, ch in enumerate(expr):
            if quote is not None:
                if ch == quote:
                    quote = None
                continue
            if ch in ("'", '"'):
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(expr) - 1:
                    balanced = False
                    break
        if balanced and depth == 0:
            expr = expr[1:-1].strip()
        else:
            break
    return expr


def _eval_nuclei_dsl(expr: str, env: Dict[str, str], rng: random.Random) -> Optional[str]:
    """Evaluate a whitelisted Nuclei DSL expression; return None if not DSL (preserve SSTI)."""
    expr = _strip_outer_parens(expr.strip())
    if not expr:
        return None
    # Direct known variable lookup
    if expr in env:
        return env[expr]

    # String literal
    if len(expr) >= 2 and expr[0] == expr[-1] and expr[0] in ("'", '"'):
        inner = expr[1:-1]
        return inner.replace("\\'", "'").replace('\\"', '"').replace("\\n", "\n").replace("\\r", "\r")

    # Integer literal
    if re.fullmatch(r"-?\d+", expr):
        return expr

    # Top-level '+' concatenation (only if at least one operand is a known var/DSL call, NOT pure SSTI like 7*7)
    plus_parts = _split_plus_concat(expr)
    if len(plus_parts) > 1:
        evaluated = [_eval_nuclei_dsl(p, env, rng) for p in plus_parts]
        if all(x is not None for x in evaluated):
            return "".join(evaluated)  # type: ignore[arg-type]
        return None

    # Arithmetic `to_number(a)*to_number(b)` inside variables (only when both sides use to_number)
    if "*" in expr and "to_number(" in expr:
        m_mul = re.fullmatch(r"to_number\(([^)]+)\)\s*\*\s*to_number\(([^)]+)\)", expr)
        if m_mul:
            a = _eval_nuclei_dsl(m_mul.group(1), env, rng)
            b = _eval_nuclei_dsl(m_mul.group(2), env, rng)
            if a is not None and b is not None:
                try:
                    return str(int(a) * int(b))
                except ValueError:
                    pass

    # Whitelisted Nuclei DSL function call: func(arg1, arg2, ...)
    fm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$", expr, re.S)
    if not fm:
        return None
    fname = fm.group(1)
    if fname not in NUCLEI_DSL_FUNCS:
        return None
    raw_args = _split_dsl_args(fm.group(2))
    args: List[str] = []
    for a in raw_args:
        a_clean = re.sub(r"^(?:%20)+|(?:%20)+$", "", a).strip()
        ev = _eval_nuclei_dsl(a_clean, env, rng)
        if ev is None:
            # Unknown runtime/extracted arg inside a known DSL call -> safe deterministic fallback.
            ev = "val1234"
        args.append(ev)

    def _to_bytes(val: str) -> bytes:
        bm = BIN_SENTINEL_RE.fullmatch(val)
        if bm:
            return base64.b64decode(bm.group(1))
        return val.encode("utf-8", "replace")

    def _from_bytes(b: bytes) -> str:
        if b"\x00" not in b:
            try:
                s = b.decode("utf-8")
                if all(ord(c) >= 9 for c in s):
                    return s
            except UnicodeDecodeError:
                pass
        return f"__WAFI_BIN_B64:{base64.b64encode(b).decode('ascii')}__"

    if fname in ("url_encode", "urlencode") and args:
        return urllib.parse.quote(_to_bytes(args[0]), safe="")
    if fname in ("url_decode", "urldecode") and args:
        return urllib.parse.unquote(args[0])
    if fname == "base64" and args:
        return base64.b64encode(_to_bytes(args[0])).decode("ascii")
    if fname == "base64_decode" and args:
        try:
            padded = args[0] + "=" * ((4 - len(args[0]) % 4) % 4)
            return _from_bytes(base64.b64decode(padded))
        except Exception:
            return args[0]
    if fname == "hex_encode" and args:
        return _to_bytes(args[0]).hex()
    if fname == "hex_decode" and args:
        try:
            cleaned = re.sub(r"\s+", "", args[0])
            return _from_bytes(bytes.fromhex(cleaned))
        except Exception:
            return args[0]
    if fname in ("rand_text_alpha", "rand_text_alphanumeric", "rand_text_numeric", "rand_base", "randbase", "rand_base_string"):
        n = 8
        if args:
            try:
                n = max(1, min(64, int(args[0])))
            except ValueError:
                n = 8
        if fname == "rand_text_alpha":
            alphabet = "abcdefghijklmnopqrstuvwxyz"
        elif fname == "rand_text_numeric":
            alphabet = "0123456789"
        else:
            alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        if len(args) >= 2 and args[1]:
            alphabet = args[1]
        return "".join(rng.choice(alphabet) for _ in range(n))
    if fname == "rand_int":
        lo, hi = 10000, 99999
        try:
            if len(args) >= 2:
                lo, hi = int(args[0]), int(args[1])
            elif len(args) == 1:
                hi = int(args[0])
        except ValueError:
            pass
        if lo > hi:
            lo, hi = hi, lo
        return str(rng.randint(lo, hi))
    if fname == "to_lower" and args:
        return args[0].lower()
    if fname == "to_upper" and args:
        return args[0].upper()
    if fname == "to_number" and args:
        m_num = re.search(r"-?\d+", args[0])
        return m_num.group(0) if m_num else "0"
    if fname == "replace" and len(args) >= 3:
        return args[0].replace(args[1], args[2])
    if fname == "md5" and args:
        return hashlib.md5(_to_bytes(args[0])).hexdigest()
    if fname == "sha1" and args:
        return hashlib.sha1(_to_bytes(args[0])).hexdigest()
    if fname == "sha256" and args:
        return hashlib.sha256(_to_bytes(args[0])).hexdigest()
    if fname == "zip" and len(args) >= 2:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf_mem:
            for zi in range(0, len(args) - 1, 2):
                zf_mem.writestr(args[zi], _to_bytes(args[zi + 1]))
        return _from_bytes(buf.getvalue())
    if fname == "generate_java_gadget":
        target = args[1] if len(args) >= 2 else "http://oast.example.invalid"
        enc = (args[2] if len(args) >= 3 else "base64").lower()
        # Java serialization stream magic (AC ED 00 05) + java.net.URL DNS gadget payload bytes.
        raw_gadget = b"\xac\xed\x00\x05sr\x00\x11java.util.HashMap\x05\x07\xda\xc1\xc3\x16`\xd1\x03\x00\x02F\x00\nloadFactorI\x00\tthresholdxp?@\x00\x00\x00\x00\x00\x0cw\x08\x00\x00\x00\x10\x00\x00\x00\x01sr\x00\x0cjava.net.URLt\x00" + target.encode("utf-8", "replace") + b"xp"
        if enc == "raw":
            return _from_bytes(raw_gadget)
        return base64.b64encode(raw_gadget).decode("ascii")
    if fname == "concat":
        return "".join(args)
    if fname == "substr" and len(args) >= 2:
        s0 = args[0]
        try:
            st = int(args[1])
            ln = int(args[2]) if len(args) >= 3 else len(s0)
            return s0[st : st + ln]
        except ValueError:
            return s0
    if fname == "unix_time":
        return "1735689600"
    if fname == "date_time":
        return "2026-01-01"
    if fname == "len" and args:
        return str(len(_to_bytes(args[0])))
    if fname == "padding" and len(args) >= 3:
        try:
            return args[0].ljust(int(args[2]), args[1][:1] or "a")[: int(args[2])]
        except ValueError:
            return args[0]
    if fname == "repeat" and len(args) >= 2:
        try:
            return args[0] * max(0, min(64, int(args[1])))
        except ValueError:
            return args[0]
    if fname == "trim" and args:
        return args[0].strip(args[1] if len(args) >= 2 else None)
    if fname == "trim_prefix" and len(args) >= 2:
        return args[0].removeprefix(args[1])
    if fname == "trim_suffix" and len(args) >= 2:
        return args[0].removesuffix(args[1])
    if fname == "generate_jwt":
        return "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.sig1234"
    if fname == "hmac" and len(args) >= 3:
        return hashlib.sha256((args[1] + args[2]).encode("utf-8", "replace")).hexdigest()
    if fname == "wait_for":
        return ""
    return None


def _render_nuclei_text(text: str, env: Dict[str, str], rng: random.Random) -> Tuple[str, bool]:
    """Render whitelisted Nuclei {{...}} expressions while keeping real SSTI untouched."""
    changed = False

    def repl(m: re.Match) -> str:
        nonlocal changed
        inner = m.group(1).strip()
        val = _eval_nuclei_dsl(inner, env, rng)
        if val is not None:
            changed = True
            return val
        return m.group(0)

    # Up to 3 passes to resolve nested variable expansions (e.g. oast -> curl {{interactsh-url}}/?).
    cur = text
    for _ in range(3):
        nxt = NUCLEI_EXPR_RE.sub(repl, cur)
        if nxt == cur:
            break
        cur = nxt
    return cur, changed


def _materialize_bin_sentinels(s: str) -> bytes:
    """Turn a rendered string (possibly containing binary sentinels) into exact bytes."""
    if "__WAFI_BIN_B64:" not in s:
        return s.encode("utf-8", "replace")
    out = bytearray()
    pos = 0
    for m in BIN_SENTINEL_RE.finditer(s):
        out.extend(s[pos : m.start()].encode("utf-8", "replace"))
        out.extend(base64.b64decode(m.group(1)))
        pos = m.end()
    out.extend(s[pos:].encode("utf-8", "replace"))
    return bytes(out)


def _expand_nuclei_payloads(payloads: dict, attack_mode: str, max_combos: int = 6) -> List[Dict[str, str]]:
    """Expand http[].payloads lists into variable binding dicts (capped to avoid explosion)."""
    keys: List[str] = []
    lists: List[List[str]] = []
    for k, v in payloads.items():
        if isinstance(v, list):
            vals = ["" if x is None else str(x) for x in v if x is not None or len(v) == 1]
            if vals:
                keys.append(str(k))
                lists.append(vals[:max_combos])
        elif isinstance(v, (str, int, float)):
            # File wordlist reference (e.g. helpers/wordlists/...) -> skip external file paths.
            sv = str(v)
            if not sv.endswith(".txt"):
                keys.append(str(k))
                lists.append([sv])
    if not keys:
        return [{}]
    combos: List[Dict[str, str]] = []
    if attack_mode == "clusterbomb":
        for tup in itertools.islice(itertools.product(*lists), max_combos):
            combos.append(dict(zip(keys, tup)))
    else:
        # pitchfork / batteringram (default): zip longest with cycling first value.
        n = min(max_combos, max(len(lst) for lst in lists))
        for i in range(n):
            combos.append({k: lst[i % len(lst)] for k, lst in zip(keys, lists)})
    return combos or [{}]


NUCLEI_PREFLIGHT_SAFE_RE = re.compile(
    r"^/(?:wp-login\.php|login|signin|auth|admin/?|index\.php|csrf|token|session|api/auth)?$",
    re.I,
)


def _nuclei_step_looks_preflight(parsed: dict) -> bool:
    """Identify pure pre-flight GET/HEAD CSRF/login setup steps in multi-step CVEs."""
    if parsed["method"] not in ("GET", "HEAD"):
        return False
    if parsed["body_len"] > 0:
        return False
    if "?" in parsed["uri"]:
        return False
    if _wamm_has_real_attack_signal(parsed):
        return False
    return True


def _default_nuclei_var_value(name: str) -> str:
    nl = name.lower()
    if "email" in nl:
        return "user@example.com"
    if nl in ("sep",):
        return "?"
    if nl in ("sp", "path", "regpath", "pagepath", "wizpath", "apipath", "mempath", "found_page_path"):
        return "/search"
    if nl in ("updir",):
        return "2026/01"
    if nl in ("pid", "fid", "id", "jobid", "file_id", "stamp"):
        return "1"
    return f"tok_{hashlib.md5(name.encode()).hexdigest()[:8]}"


def clean_nuclei_cves(nc_root: pathlib.Path, out: ZstdJsonlWriter, quar: ZstdJsonlWriter) -> dict:
    if yaml is None:
        sys.exit("PyYAML is required for nuclei-cves cleaning")
    stats = _new_stats()
    seen_sha: Dict[str, set] = collections.defaultdict(set)
    idx = 0

    for p in sorted(nc_root.rglob("*.yaml")):
        try:
            doc = yaml.safe_load(p.read_text(errors="replace"))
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

        orig_cls = matched_tags[0]
        for pref in (
            "sqli", "xss", "ssti", "xxe", "cmdi", "command-injection",
            "lfi", "traversal", "path-traversal", "rfi", "rce", "ssrf",
            "nosqli", "ldap", "ognl", "jndi", "code-injection",
            "deserialization", "crlf", "fileupload", "file-upload", "injection",
        ):
            if pref in tags:
                orig_cls = pref
                break
        atk_cls = NUCLEI_CLASS_NORM.get(orig_cls, "injection")

        # Deterministic per-CVE RNG so rendering is 100% reproducible.
        rng = random.Random(int(hashlib.sha256(cve_id.encode()).hexdigest()[:12], 16))
        env: Dict[str, str] = dict(NUCLEI_BUILTINS)

        # Collect extractor & flow `set("var", ...)` dynamic variable names -> deterministic benign defaults.
        flow_s = doc.get("flow")
        if isinstance(flow_s, str):
            for fname_v in NUCLEI_FLOW_SET_RE.findall(flow_s):
                if fname_v not in env:
                    env[fname_v] = _default_nuclei_var_value(fname_v)
        for block in doc.get("http") or []:
            if not isinstance(block, dict):
                continue
            for ext in block.get("extractors") or []:
                if isinstance(ext, dict) and ext.get("name"):
                    ename = str(ext["name"])
                    if ename not in env:
                        env[ename] = _default_nuclei_var_value(ename)

        # Step 2: Evaluate top-level `variables:` in declaration order.
        raw_vars = doc.get("variables")
        if isinstance(raw_vars, dict):
            for vk, vv in raw_vars.items():
                vks = str(vk)
                vvs = "" if vv is None else str(vv)
                if vvs.strip() == f"{{{{{vks}}}}}":
                    # Self-referential CLI input variable (e.g. token: '{{token}}', email: '{{email}}')
                    env[vks] = _default_nuclei_var_value(vks)
                    continue
                rendered_v, _ = _render_nuclei_text(vvs, env, rng)
                env[vks] = rendered_v

        # Render all HTTP blocks + expand payloads.
        candidates: List[Tuple[dict, bytes, bool]] = []
        for block in doc.get("http") or []:
            if not isinstance(block, dict):
                continue
            attack_mode = str(block.get("attack") or "pitchfork").lower()
            payload_combos = (
                _expand_nuclei_payloads(block["payloads"], attack_mode)
                if isinstance(block.get("payloads"), dict)
                else [{}]
            )
            for pcombo in payload_combos:
                step_env = dict(env)
                for pk, pv in pcombo.items():
                    rv, _ = _render_nuclei_text(pv, step_env, rng)
                    step_env[pk] = rv

                if block.get("raw"):
                    for rtxt in block["raw"]:
                        if not isinstance(rtxt, str):
                            continue
                        # Strip Nuclei raw-request directives like `@timeout: 20s` or `@Host: ...`
                        r_lines = rtxt.replace("\r\n", "\n").lstrip("\n").split("\n")
                        while r_lines and re.match(r"^@[A-Za-z0-9_-]+\s*:", r_lines[0].strip()):
                            r_lines.pop(0)
                        rtxt_clean = NUCLEI_BROKEN_HOST_RE.sub("target.example.com", "\n".join(r_lines))
                        rendered, dsl_used = _render_nuclei_text(rtxt_clean, step_env, rng)
                        raw_b = _materialize_bin_sentinels(rendered).lstrip(b"\r\n")
                        parsed, err = normalize_http_bytes(raw_b, fix_uri_spaces=True)
                        if parsed is not None:
                            if dsl_used:
                                parsed["clean_notes"].append("nuclei_dsl_rendered")
                            candidates.append((parsed, raw_b, True))
                        else:
                            idx += 1
                            stats["raw_total"] += 1
                            _quarantine(quar, stats, f"nuclei-cves:{cve_id}:s{idx}", "nuclei-cves", cve_id, err or "malformed_http", raw_b[:300].decode("latin-1", "replace"))
                elif block.get("path"):
                    method = str(block.get("method") or "GET").upper()
                    hdrs = [("Host", "target.example.com")]
                    dsl_used = False
                    if isinstance(block.get("headers"), dict):
                        for hk, hv in block["headers"].items():
                            rhv, ch = _render_nuclei_text(str(hv), step_env, rng)
                            dsl_used = dsl_used or ch
                            hdrs.append((str(hk), rhv))
                    body_raw_s, ch = _render_nuclei_text(str(block.get("body") or ""), step_env, rng)
                    dsl_used = dsl_used or ch
                    body_b = _materialize_bin_sentinels(body_raw_s)
                    for ptxt in block["path"]:
                        if not isinstance(ptxt, str):
                            continue
                        # Path templates typically start with {{BaseURL}}/foo -> strip BaseURL prefix cleanly.
                        p_norm = re.sub(r"^\{\{(?:BaseURL|RootURL)\}\}", "", ptxt.strip(), flags=re.I)
                        ruri, ch2 = _render_nuclei_text(p_norm, step_env, rng)
                        dsl_used = dsl_used or ch2
                        if not ruri.startswith("/"):
                            ruri = "/" + ruri
                        ruri = ruri.replace(" ", "%20")
                        head_b = (
                            f"{method} {ruri} HTTP/1.1\r\n"
                            + "".join(f"{k}: {v}\r\n" for k, v in hdrs)
                            + "\r\n"
                        ).encode("latin-1", "replace")
                        raw_b = head_b + body_b
                        parsed, err = normalize_http_bytes(raw_b)
                        if parsed is not None:
                            if dsl_used:
                                parsed["clean_notes"].append("nuclei_dsl_rendered")
                            candidates.append((parsed, raw_b, False))

        # Step 5: In multi-step CVEs, quarantine pure pre-flight GET setup steps ONLY if
        # at least one non-preflight attack step remains for the same CVE.
        has_attack_step = any(not _nuclei_step_looks_preflight(c[0]) for c in candidates)
        for si, (parsed, raw_b, _) in enumerate(candidates):
            idx += 1
            stats["raw_total"] += 1
            rec_id = f"nuclei-cves:{cve_id}:s{si}:{idx}"
            if len(candidates) > 1 and has_attack_step and _nuclei_step_looks_preflight(parsed):
                _quarantine(quar, stats, rec_id, "nuclei-cves", cve_id, "preflight_step", raw_b[:300].decode("latin-1", "replace"))
                continue
            _emit(out, stats, seen_sha, rec_id, "nuclei-cves", "attack", "injection_attack", atk_cls, f"{cve_id}:{orig_cls}", cve_id, parsed)

    return stats


# ---------------------------------------------------------------------------
# 4. waftester (2026 MIT) cleaner & bucketer
# ---------------------------------------------------------------------------

WAFTESTER_APP_LOGIC = frozenset((
    "auth", "cache", "logic", "rate-limit", "open-redirect", "media", "ai",
))
WAFTESTER_PROTO_EVASION = frozenset((
    "protocol", "request-smuggling",
))
WAFTESTER_CLASS_NORM = {
    "sqli-basic": "sqli",
    "sqli-advanced": "sqli",
    "sqli-evasion": "sqli",
    "xss": "xss",
    "xss-advanced": "xss",
    "xss-evasion": "xss",
    "ssti": "ssti",
    "ssti-advanced": "ssti",
    "ssrf": "ssrf",
    "ssrf-advanced": "ssrf",
    "traversal": "lfi",
    "lfi-advanced": "lfi",
    "rce-advanced": "cmdi",
    "xxe-payloads": "xxe",
    "nosql-injection": "nosqli",
    "ldap-injection": "ldap",
    "crlf-injection": "crlf",
    "deserialization": "deserialization",
    "prototype-pollution": "prototype_pollution",
    "request-smuggling": "http_smuggling",
    "protocol": "proto_evasion",
    "graphql": "graphql",
    "waf-bypass": "waf_bypass",
    "waf-bypass-chains": "waf_bypass",
    "waf-validation": "waf_validation",
    "polyglot": "polyglot",
    "injection": "injection",
    "fuzz": "fuzz",
    "services": "services",
}

HTTP_METHODS_PREFIX = ("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "TRACE ", "CONNECT ")


def _format_waftester_raw(item: dict) -> bytes:
    payload = str(item.get("payload", ""))
    method = str(item.get("method") or "GET").upper()
    extra_headers = item.get("headers") or {}
    body_field = item.get("body")

    if any(payload.startswith(m) for m in HTTP_METHODS_PREFIX):
        norm = payload.replace("\r\n", "\n")
        if "\n" not in norm:
            first = norm if " HTTP/" in norm else f"{norm} HTTP/1.1"
            hdrs = [("Host", "target.example.com")]
            if isinstance(extra_headers, dict):
                hdrs.extend(extra_headers.items())
            body_b = str(body_field).encode("utf-8", "replace") if body_field else b""
            head = first + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
            return head.encode("utf-8", "replace") + body_b
        head, body_s = norm.split("\n\n", 1) if "\n\n" in norm else (norm, "")
        lines = head.split("\n")
        if " HTTP/" not in lines[0]:
            lines[0] = f"{lines[0]} HTTP/1.1"
        if not any(ln.lower().startswith("host:") for ln in lines[1:]):
            lines.insert(1, "Host: target.example.com")
        return ("\r\n".join(lines) + "\r\n\r\n" + body_s).encode("utf-8", "replace")

    hdrs = [("Host", "target.example.com")]
    if isinstance(extra_headers, dict):
        hdrs.extend(extra_headers.items())

    if payload.startswith("/"):
        body_b = str(body_field).encode("utf-8", "replace") if body_field else b""
        if body_b and not any(k.lower() == "content-type" for k, _ in hdrs):
            ct = "application/json" if body_b.lstrip().startswith(b"{") else "application/x-www-form-urlencoded"
            hdrs.append(("Content-Type", ct))
        head = f"{method} {payload} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
        return head.encode("utf-8", "replace") + body_b

    stripped = payload.lstrip()
    if stripped.startswith("{") and stripped.endswith("}"):
        hdrs.append(("Content-Type", "application/json"))
        body_b = payload.encode("utf-8", "replace")
        head = "POST /api/submit HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
        return head.encode("utf-8", "replace") + body_b
    if stripped.startswith("<?xml") or stripped.startswith("<!DOCTYPE"):
        hdrs.append(("Content-Type", "application/xml"))
        body_b = payload.encode("utf-8", "replace")
        head = "POST /api/xml HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
        return head.encode("utf-8", "replace") + body_b

    if method == "POST":
        hdrs.append(("Content-Type", "application/x-www-form-urlencoded"))
        body_b = ("q=" + urllib.parse.quote_plus(payload)).encode("ascii")
        head = "POST /submit HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
        return head.encode("utf-8", "replace") + body_b

    if "%20" in payload or "%3" in payload or "%2" in payload:
        q = payload.replace(" ", "%20").replace("\r", "%0d").replace("\n", "%0a")
    else:
        q = urllib.parse.quote(payload, safe="/:?=&'\"<>()[]{}$;|,-_.~")
    head = f"{method} /search?q={q} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
    return head.encode("utf-8", "replace")


def clean_waftester(wt_root: pathlib.Path, out: ZstdJsonlWriter, quar: ZstdJsonlWriter) -> dict:
    stats = _new_stats()
    seen_sha: Dict[str, set] = collections.defaultdict(set)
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
        if cls in WAFTESTER_APP_LOGIC:
            bucket = "app_logic"
            atk_cls = cls.replace("-", "_")
        elif cls in WAFTESTER_PROTO_EVASION:
            bucket = "proto_evasion"
            atk_cls = WAFTESTER_CLASS_NORM.get(cls, "proto_evasion")
        else:
            bucket = "injection_attack"
            atk_cls = WAFTESTER_CLASS_NORM.get(cls, cls.replace("-", "_"))

        for item in data:
            if not isinstance(item, dict) or item.get("expected_block") is not True or "payload" not in item:
                continue
            idx += 1
            stats["raw_total"] += 1
            rec_id = f"waftester:{item.get('id', idx)}:{idx}"
            raw_b = _format_waftester_raw(item)
            parsed, err = normalize_http_bytes(raw_b)
            if err or parsed is None:
                _quarantine(quar, stats, rec_id, "waftester", rel, err or "malformed_http", raw_b[:300].decode("latin-1", "replace"))
                continue
            _emit(out, stats, seen_sha, rec_id, "waftester", "attack", bucket, atk_cls, rel, f"waftester:{cls}", parsed)
    return stats


# ---------------------------------------------------------------------------
# 5. openappsec-legit (1.04M real 2024 Chrome requests) — parallel cleaner
# ---------------------------------------------------------------------------


def _process_openappsec_member(task: Tuple[str, str]) -> Tuple[str, List[dict], List[dict]]:
    zpath_s, member = task
    site = pathlib.Path(member).stem
    kept: List[dict] = []
    dropped: List[dict] = []
    with zipfile.ZipFile(zpath_s) as zf:
        data = json.loads(zf.read(member).decode("utf-8", "replace"))
    items = data if isinstance(data, list) else data.get("requests", [])
    for li, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        method = str(item.get("method") or "GET").upper()
        url = str(item.get("url") or item.get("uri") or "/")
        hdrs = item.get("headers") or {}
        body_s = item.get("body") or item.get("data") or ""
        body_b = body_s.encode("latin-1", "replace") if isinstance(body_s, str) else b""
        hdr_items = hdrs.items() if isinstance(hdrs, dict) else hdrs
        head_s = f"{method} {url} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdr_items) + "\r\n"
        raw_b = head_s.encode("latin-1", "replace") + body_b
        rec_id = f"openappsec-legit:{site}:{li}"
        parsed, err = normalize_http_bytes(raw_b, strip_mismatched_ce=True)
        if err or parsed is None:
            dropped.append({
                "id": rec_id, "source": "openappsec-legit", "orig_class": site,
                "drop_reason": err or "malformed_http", "preview": raw_b[:300].decode("latin-1", "replace"),
            })
            continue
        parsed["id"] = rec_id
        parsed["source"] = "openappsec-legit"
        parsed["label"] = "benign"
        parsed["bucket"] = "benign"
        parsed["attack_class"] = "benign"
        parsed["orig_class"] = site
        parsed["group_id"] = f"site:{site}"
        kept.append(parsed)
    return site, kept, dropped


def clean_openappsec_legit(
    zpath: pathlib.Path, out: ZstdJsonlWriter, quar: ZstdJsonlWriter, workers: int
) -> dict:
    stats = _new_stats()
    seen_sha: set = set()
    with zipfile.ZipFile(zpath) as zf:
        members = sorted(zi.filename for zi in zf.infolist() if not zi.is_dir() and zi.filename.endswith(".json"))

    tasks = [(str(zpath), m) for m in members]
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as ex:
        for _site, kept, dropped in ex.map(_process_openappsec_member, tasks, chunksize=4):
            for d in dropped:
                stats["raw_total"] += 1
                stats["dropped_total"] += 1
                stats["dropped_by_reason"][d["drop_reason"]] += 1
                quar.write(d)
            for rec in kept:
                stats["raw_total"] += 1
                sha = rec["raw_sha256"]
                is_dup = sha in seen_sha
                if not is_dup:
                    seen_sha.add(sha)
                rec["is_exact_dup"] = is_dup
                stats["kept_total"] += 1
                if not is_dup:
                    stats["kept_unique"] += 1
                if rec.get("has_anon_hash"):
                    stats["has_anon_hash"] += 1
                if rec.get("is_large_binary"):
                    stats["is_large_binary"] += 1
                stats["kept_by_bucket"]["benign"] += 1
                stats["kept_by_class"]["benign"] += 1
                for n in rec["clean_notes"]:
                    stats["clean_notes"][n] += 1
                out.write(rec)
    return stats


# ---------------------------------------------------------------------------
# Helpers & CLI
# ---------------------------------------------------------------------------


def _new_stats() -> dict:
    return {
        "raw_total": 0,
        "kept_total": 0,
        "kept_unique": 0,
        "dropped_total": 0,
        "has_anon_hash": 0,
        "is_large_binary": 0,
        "kept_by_bucket": collections.Counter(),
        "kept_by_class": collections.Counter(),
        "dropped_by_reason": collections.Counter(),
        "clean_notes": collections.Counter(),
    }


def _quarantine(
    quar: ZstdJsonlWriter,
    stats: dict,
    rec_id: str,
    source: str,
    orig_class: str,
    reason: str,
    preview: str,
) -> None:
    stats["dropped_total"] += 1
    stats["dropped_by_reason"][reason] += 1
    quar.write({
        "id": rec_id,
        "source": source,
        "orig_class": orig_class,
        "drop_reason": reason,
        "preview": preview,
    })


def _emit(
    out: ZstdJsonlWriter,
    stats: dict,
    seen_sha: Dict[str, set],
    rec_id: str,
    source: str,
    label: str,
    bucket: str,
    attack_class: str,
    orig_class: str,
    group_id: str,
    parsed: dict,
) -> None:
    sha = parsed["raw_sha256"]
    bset = seen_sha[bucket]
    is_dup = sha in bset
    if not is_dup:
        bset.add(sha)

    rec = {
        "id": rec_id,
        "source": source,
        "label": label,
        "bucket": bucket,
        "attack_class": attack_class,
        "orig_class": orig_class,
        "group_id": group_id,
        "method": parsed["method"],
        "uri": parsed["uri"],
        "http_version": parsed["http_version"],
        "headers": parsed["headers"],
        "body": parsed["body"],
        "body_b64": parsed["body_b64"],
        "body_len": parsed["body_len"],
        "raw_sha256": sha,
        "is_exact_dup": is_dup,
        "has_anon_hash": parsed["has_anon_hash"],
        "is_large_binary": parsed["is_large_binary"],
        "clean_notes": parsed["clean_notes"],
    }
    stats["kept_total"] += 1
    if not is_dup:
        stats["kept_unique"] += 1
    if parsed["has_anon_hash"]:
        stats["has_anon_hash"] += 1
    if parsed["is_large_binary"]:
        stats["is_large_binary"] += 1
    stats["kept_by_bucket"][bucket] += 1
    stats["kept_by_class"][attack_class] += 1
    for n in parsed["clean_notes"]:
        stats["clean_notes"][n] += 1
    out.write(rec)


def _write_readme(out_dir: pathlib.Path, manifest: dict) -> None:
    lines = [
        "# WaFi Cleaned Unified HTTP Datasets (v2)",
        "",
        "Generated reproducibly by `scripts/bench/eval/clean_datasets.py`.",
        "Format: zstd-compressed JSON Lines (`.jsonl.zst`), one canonical HTTP record per line.",
        "",
        "## Schema (v2)",
        "",
        "| Field | Type | Description |",
        "| --- | --- | --- |",
        "| `id` | string | Globally unique stable ID (`<source>:<orig_id>`) |",
        "| `source` | string | Dataset source (`wamm`, `modsec30d`, `nuclei-cves`, `waftester`, `openappsec-legit`) |",
        "| `label` | string | Canonical binary label: `benign` or `attack` |",
        "| `bucket` | string | `benign`, `injection_attack`, `proto_evasion`, `proto_policy`, or `app_logic` |",
        "| `attack_class` | string | Normalized attack taxonomy (`sqli`, `xss`, `cmdi`, `lfi`, `ssti`, `ssrf`, `xxe`, ...) |",
        "| `orig_class` | string | Verbatim original class / CWE / CVE / website stem |",
        "| `group_id` | string | Leakage-free split & aggregation key (CVE ID, website, or normalized route) |",
        "| `method`, `uri`, `http_version` | string | Parsed HTTP request line |",
        "| `headers` | `[[k, v], ...]` | Ordered header pairs (normalized `Host`, recalculated `Content-Length`) |",
        "| `body`, `body_b64`, `body_len` | str / str? / int | UTF-8 body, or lossless `body_b64` for binary/NUL payloads |",
        "| `raw_sha256` | string | SHA-256 hex of canonical raw HTTP wire bytes |",
        "| `is_exact_dup` | bool | True if `raw_sha256` already appeared earlier in the same `(source, bucket)` |",
        "| `has_anon_hash` | bool | True if URI/headers/body contain anonymization hash tokens (`[a-z]_[0-9a-f]{8,}`) |",
        "| `is_large_binary` | bool | True if `body_len > 65536` or (`body_b64` is set and `body_len > 4096`) |",
        "| `clean_notes` | `[string]` | Non-destructive wire normalizations applied |",
        "",
        "## ML Training Best Practices (Preventing Shortcut Leakage)",
        "",
        "1. **Deduplicate & Group-Split**: filter `not rec['is_exact_dup']` and split train/val/test by `group_id`.",
        "2. **Mask or Randomize `Host` & `User-Agent`**: `waftester`/`nuclei-cves` use `target.example.com` + empty UA, while `wamm` has strong per-Host/per-UA label correlation (e.g. `studio.youtube.com` and Firefox 70/139 vs older Chrome UAs).",
        "3. **Handle Anonymization Tokens**: `modsec30d` has `has_anon_hash=true` (~27% of rows); replace `\\b[a-z]_[0-9a-f]{8,}\\b` with a generic placeholder during training so the model does not memorize hash tokens as an attack indicator.",
        "4. **Filter Oversized Binary Uploads**: skip `rec['is_large_binary']` during text-model training (keeps 100% lossless bytes on disk for WAF replay).",
        "5. **Rebalance Classes**: unique attacks are skewed toward SQLi/LFI/CMDi; sample by `(attack_class, source)` so XSS/SSRF/SSTI/XXE/RCE are properly represented.",
        "",
        "## Usage",
        "",
        "```python",
        "import json, subprocess",
        "p = subprocess.Popen(['zstd', '-dc', '/data/wafi-datasets/cleaned/wamm.jsonl.zst'], stdout=subprocess.PIPE)",
        "for line in p.stdout:",
        "    rec = json.loads(line)",
        "    if not rec['is_exact_dup']:",
        "        ...  # deduplicated ML training or WAF replay",
        "```",
        "",
        "## Summary",
        "",
        "| Source | Raw | Kept | Unique | Dropped | Size (MB) |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for src, info in manifest["datasets"].items():
        st = info["stats"]
        lines.append(
            f"| `{src}` | {st['raw_total']:,} | {st['kept_total']:,} | {st['kept_unique']:,} "
            f"| {st['dropped_total']:,} | {info['size_bytes'] / (1024 * 1024):.1f} |"
        )
    (out_dir / "README.md").write_text("\n".join(lines) + "\n")


def main() -> None:
    ap = argparse.ArgumentParser(description="Clean & export unified WAF datasets (.jsonl.zst)")
    ap.add_argument("--out-dir", default="/data/wafi-datasets/cleaned", help="Output directory on /data")
    ap.add_argument("--raw-dir", default=str(pathlib.Path.home() / "wafi-work/testdata"), help="Raw testdata root")
    ap.add_argument("--sources", default=",".join(ALL_SOURCES), help="Comma-separated sources to clean")
    ap.add_argument("--workers", type=int, default=min(8, os.cpu_count() or 4), help="Parallel workers for openappsec-legit")
    ap.add_argument("--zstd-level", type=int, default=3, help="zstd compression level (default 3)")
    args = ap.parse_args()

    out_dir = pathlib.Path(args.out_dir)
    quar_dir = out_dir / "quarantine"
    out_dir.mkdir(parents=True, exist_ok=True)
    quar_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = pathlib.Path(args.raw_dir).expanduser()

    sources = [s.strip() for s in args.sources.split(",") if s.strip()]
    manifest_path = out_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {
        "schema_version": SCHEMA_VERSION,
        "format": "jsonl.zst",
        "datasets": {},
    }
    manifest["schema_version"] = SCHEMA_VERSION

    for src in sources:
        t0 = time.monotonic()
        out_path = out_dir / f"{src}.jsonl.zst"
        quar_path = quar_dir / f"{src}.dropped.jsonl.zst"
        out_w = ZstdJsonlWriter(out_path, level=args.zstd_level)
        quar_w = ZstdJsonlWriter(quar_path, level=args.zstd_level)

        print(f"[clean] starting {src} -> {out_path}", flush=True)
        try:
            if src == "wamm":
                st = clean_wamm(raw_dir / "wamm/DS_Augmented_v2.db", out_w, quar_w)
            elif src == "modsec30d":
                st = clean_modsec30d(raw_dir / "modsec30d/owasp.zip", out_w, quar_w)
            elif src == "nuclei-cves":
                st = clean_nuclei_cves(raw_dir / "nuclei-cves/repo/http/cves", out_w, quar_w)
            elif src == "waftester":
                st = clean_waftester(raw_dir / "waftester/repo/payloads", out_w, quar_w)
            elif src == "openappsec-legit":
                st = clean_openappsec_legit(raw_dir / "openappsec/legitimate.zip", out_w, quar_w, args.workers)
            else:
                sys.exit(f"unknown source: {src}")
        finally:
            out_w.close()
            quar_w.close()

        elapsed = time.monotonic() - t0
        st_json = {
            "raw_total": st["raw_total"],
            "kept_total": st["kept_total"],
            "kept_unique": st["kept_unique"],
            "dropped_total": st["dropped_total"],
            "has_anon_hash": st["has_anon_hash"],
            "is_large_binary": st["is_large_binary"],
            "kept_by_bucket": dict(st["kept_by_bucket"].most_common()),
            "kept_by_class": dict(st["kept_by_class"].most_common()),
            "dropped_by_reason": dict(st["dropped_by_reason"].most_common()),
            "clean_notes": dict(st["clean_notes"].most_common()),
        }
        manifest["datasets"][src] = {
            "file": out_path.name,
            "quarantine_file": f"quarantine/{quar_path.name}",
            "size_bytes": out_path.stat().st_size,
            "sha256": sha256_file(out_path),
            "elapsed_sec": round(elapsed, 2),
            "stats": st_json,
        }
        print(
            f"[clean] {src}: raw={st['raw_total']:,} kept={st['kept_total']:,} "
            f"(unique={st['kept_unique']:,}) dropped={st['dropped_total']:,} "
            f"size={out_path.stat().st_size / (1024*1024):.1f} MiB ({elapsed:.1f}s)",
            flush=True,
        )
        if st_json["dropped_by_reason"]:
            print(f"        dropped_by_reason: {st_json['dropped_by_reason']}", flush=True)
        print(f"        kept_by_bucket:    {st_json['kept_by_bucket']}", flush=True)

    manifest["generated_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    _write_readme(out_dir, manifest)
    print(f"[clean] manifest written to {manifest_path}", flush=True)


if __name__ == "__main__":
    main()
