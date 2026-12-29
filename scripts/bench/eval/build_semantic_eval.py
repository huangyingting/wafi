#!/usr/bin/env python3
"""Deterministic semantic-analysis evaluation dataset builder.

Reads the 5 unified Schema v2 cleaned corpora from `/data/wafi-datasets/cleaned/`
(exact-unique records only: `is_exact_dup == false`, 1,340,249 records) and
builds a strictly leakage-free, scope-stratified evaluation suite for
`wafi-semantic` under `/data/wafi-datasets/semantic-eval/`:

    /data/wafi-datasets/semantic-eval/
    ├── manifest.json                      # Counts, split-disjointness proofs, SHA-256
    ├── README.md                          # Schema & split policy documentation
    ├── dev/
    │   ├── attacks_in_scope.jsonl.zst     # Mapped to the 9 wafi-semantic languages
    │   ├── attacks_out_of_scope.jsonl.zst # Rule/protocol/app-logic (hybrid E2E only)
    │   ├── benign_hard.jsonl.zst          # Hard-negative benign requests w/ syntax triggers
    │   └── benign_full.jsonl.zst          # All Dev exact-unique benign requests
    └── holdout/                           # Locked blind evaluation (0 group/hash overlap)
        ├── attacks_in_scope.jsonl.zst
        ├── attacks_out_of_scope.jsonl.zst
        ├── benign_hard.jsonl.zst
        └── benign_full.jsonl.zst

Value-level slices (`value_slices/`) are generated from these exact files by the
Rust evaluator (`cargo run --release -p wafi-modsec --example semantic_eval -- --dump-values`)
so the HTTP parser (`wafi-inspect::model::RequestData`) is 100% identical to production.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
from typing import Dict, List, Optional, Set, Tuple

EVAL_SCHEMA_VERSION = 1
SPLIT_SALT = "wafi-semantic-eval-v1"
ALL_SOURCES = ("waftester", "nuclei-cves", "modsec30d", "wamm", "openappsec-legit")
ALL_SEMANTIC_LANGS = (
    "sql",
    "lookup",
    "path",
    "xss",
    "shell",
    "template",
    "nosql",
    "ssrf",
    "xml",
)

FLAGS = re.I | re.ASCII

# ---------------------------------------------------------------------------
# Engine-independent syntactic classifiers (non-backtracking, ASCII)
# ---------------------------------------------------------------------------

LOOKUP_SIGNAL_RE = re.compile(
    r"\$\{\s*(?:jndi|env|sys|lower|upper|java|ctx|base64)\s*:|\bT\s*\(\s*java\.lang\.|\#_memberAccess\b",
    FLAGS,
)

# Strong syntactic construct signals across all 9 semantic languages.
# Used ONLY to tag `construct_grade` ("strong_construct" vs "minimal_probe")
# so single-quote Burp fuzzing probes and zero-payload mislabeled rows can be
# reported separately from complete attack constructs without dropping anything.
STRONG_CONSTRUCT_RES: Tuple[re.Pattern, ...] = (
    # SQLi: keywords, functions, clauses, time-based, error-based, MSSQL OAST
    re.compile(
        r"\b(?:union\s+(?:all\s+)?select|insert\s+into|delete\s+from|drop\s+(?:table|database)"
        r"|waitfor\s+delay|pg_sleep|dbms_pipe|benchmark\s*\(|sleep\s*\(|extractvalue\s*\("
        r"|updatexml\s*\(|order\s+by\s+\d+|group\s+by\s+\d+|having\s+\d+|declare\s+@|xp_dirtree"
        r"|exec\s*\(|execute\s+immediate|cast\s*\(|convert\s*\(|information_schema|sys\.sql_logins"
        r"|sqlite_master|load_file\s*\(|into\s+(?:out|dump)file|chr\s*\(\d+|char\s*\(\d+|ascii\s*\(|substring\s*\()\b",
        FLAGS,
    ),
    re.compile(r"\bselect\b[^\n]{1,60}\bfrom\b", FLAGS),
    # SQLi: boolean tautologies (2-, 3-, and 4-quote Burp variants, numeric comparisons)
    re.compile(
        r"(?:['\"`]\s*(?:or|and)\s+['\"`\d\(]|(?:\b(?:or|and)\s+\d{1,8}\s*(?:=|!=|<>|<|>)\s*\d{1,8})"
        r"|(?:\b(?:or|and)\s+true\b)|(?:['\"]\s*\|\|\s*['\"])|(?:['\"]\s*\+\s*['\"]))",
        FLAGS,
    ),
    # SQLi: SQL comments / stacked statements
    re.compile(
        r"(?:['\"`\d]--(?:\s|$|-)|--\s|/\*[^*\n]{0,64}\*/|;\s*(?:select|drop|declare|waitfor|exec|shutdown|insert|update|delete)\b)",
        FLAGS,
    ),
    # XSS: HTML tags, HTML-entity encoded tags, JS URIs, event handlers
    re.compile(
        r"(?:<\s*(?:script|svg|img|iframe|object|embed|body|details|marquee|video|audio|math|style|input|form|a|link|meta|base|template)\b"
        r"|&#(?:0*60|x0*3c);|javascript\s*:|vbscript\s*:|data\s*:\s*text/html"
        r"|\bon(?:error|load|click|mouseover|focus|autofocus|toggle|animationstart|pointerenter|beforetoggle|cut|copy|paste)\s*=)",
        FLAGS,
    ),
    # Path Traversal / LFI: dot-dot sequences, overlong UTF-8, wrappers, sensitive system files
    re.compile(
        r"(?:\.\./|\.\.\\|%2e%2e|%252e|\.\.%2f|\.\.%5c|\.\.%c0%af|\.\.%25c0%25af|%2e\./|\.%2e/"
        r"|/etc/passwd|/etc/shadow|/etc/hosts|/proc/self|/proc/version"
        r"|boot\.ini|win\.ini|c:\\windows|c:/windows|web-inf/web\.xml"
        r"|/\.env\b|/\.git/config|/\.htpasswd|/wp-config\.php|php://|file://|expect://|phar://|zip://|jar://)",
        FLAGS,
    ),
    # Shell / CMDi / RCE
    re.compile(
        r"(?:(?:;|\|\||&&|\||`|\$\()\s*(?:cat|id|whoami|uname|ls|dir|pwd|echo|printf|curl|wget|nc|ncat|bash|sh|zsh|cmd|powershell|pwsh|nslookup|dig|ping|sleep|perl|python|python3|php|ruby|awk|sed|touch|chmod|chown|netstat|env|set|type|ver)\b"
        r"|\b(?:nslookup|whoami|ifconfig|ipconfig|net\s+user|uname\s+-a|/bin/sh|/bin/bash|cmd\.exe|powershell\.exe)\b"
        r"|\bping\s+-[nc]\s+\d+|\bsleep\s+\d+|\$\{IFS\}|\$IFS\b)",
        FLAGS,
    ),
    # Template / SSTI / Apache SSI / Velocity / Lookup / EL / SpEL / OGNL
    re.compile(
        r"(?:\{\{[^}\n]{1,512}\}\}|\{%[^%\n]{1,256}%\}|\$\{[^}\n]{2,256}\}|\#\{[^}\n]{2,256}\}"
        r"|\%\{[^}\n]{2,256}\}|<%[^%\n]{1,256}%>|<!--\s*#(?:set|echo|exec|include|config|printenv)\b"
        r"|#set\s*\(|java\.lang\.Runtime|\bT\s*\(\s*java\.lang\.|\#_memberAccess\b|__class__|__mro__|__subclasses__|__globals__)",
        FLAGS,
    ),
    # XML / XXE
    re.compile(r"(?:<!DOCTYPE\b|<!ENTITY\b|xi:include|<\?xml-stylesheet\b)", FLAGS),
    # SSRF / OAST / Cloud metadata (AWS/GCP/Azure/Alibaba/IPv6) / Internal schemes
    re.compile(
        r"(?:169\.254\.169\.254|100\.100\.100\.200|100\.65\.190\.0|fd00:ec2::254"
        r"|metadata\.google\.internal|metadata\.azure|/latest/meta-data|computeMetadata"
        r"|oastify\.com|burpcollaborator|oast\.|interact\.sh|dnslog\.cn|ceye\.io"
        r"|https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|0x7f|2130706433|10\.\d|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)"
        r"|(?:gopher|dict|ldap|ldaps|ftp|tftp|sftp|netdoc)://)",
        FLAGS,
    ),
    # NoSQLi operators & JS breakout
    re.compile(
        r"(?:(?:\"|'|\[)\$(?:ne|gt|gte|lt|lte|regex|options|where|in|nin|or|and|not|nor|exists|expr|function|elemMatch|jsonSchema|accumulator)\b"
        r"|\bdb\.\w+\.\w+\s*\(|;\s*return\s+true\b)",
        FLAGS,
    ),
)

# Hard-benign trigger patterns: benign requests containing characters or tokens
# that exercise at least one of wafi-semantic's ByteProfile prefilters.
HARD_BENIGN_RES: Tuple[re.Pattern, ...] = (
    re.compile(r"(?:<\s*[a-z/!]|-->)", FLAGS),
    re.compile(r"(?:\.\./|\.\.\\|%2e%2e)", FLAGS),
    re.compile(r"(?:\{\{|\$\{|\#\{|\%\{|<%)", FLAGS),
    re.compile(r"(?:['\"`]\s*(?:or|and|select|union|from|where)\b|\b(?:select|union|order\s+by|group\s+by)\b)", FLAGS),
    re.compile(r"(?:https?://|javascript:|file://)", FLAGS),
    re.compile(r"(?:\$(?:ne|gt|lt|in|or|where|regex)\b|\$\(|\|\||&&|`)", FLAGS),
    re.compile(r"(?:'[^'\n]{1,32}')", FLAGS),
)

# Path skeleton normalization (consistent with EDA script)
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", FLAGS)
ANON_HASH_RE = re.compile(r"\b[a-z]_[0-9a-f]{8,}\b", FLAGS)
HEX_SEG_RE = re.compile(r"\b[0-9a-f]{12,}\b", FLAGS)
NUM_SEG_RE = re.compile(r"\b\d+\b", re.ASCII)
QUOTED_LIT_RE = re.compile(r"'[^'\n]{0,40}'|\"[^\"\n]{0,40}\"", re.ASCII)

# Inspectable headers for construct/hard-benign checks
INSPECT_HEADERS = frozenset(
    (
        "cookie",
        "referer",
        "user-agent",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-original-url",
        "x-rewrite-url",
        "x-api-version",
        "origin",
        "authorization",
    )
)

# ModSecurity 30d chronological cutoff:
# 27-Jul-2025..16-Aug-2025 (21 days) = exactly 80.0% -> dev
# 17-Aug-2025..25-Aug-2025 (9 days)  = exactly 20.0% -> holdout
MODSEC30D_HOLDOUT_START = datetime.date(2025, 8, 17)


# ---------------------------------------------------------------------------
# Explicit, exhaustive scope & expected-language mapping
# ---------------------------------------------------------------------------


def classify_record(rec: dict, raw_blob: str, dec_blob: str) -> Tuple[str, List[str], str]:
    """Return `(eval_scope, expected_langs, eval_label_trust)`.

    Raises ValueError on any unmapped `(source, attack_class)` so nothing
    silently falls through.
    """
    src = rec["source"]
    ac = rec["attack_class"]
    oc = rec.get("orig_class") or ""

    if rec["label"] == "benign" or ac == "benign":
        return "benign", [], "strict"

    has_lookup = bool(LOOKUP_SIGNAL_RE.search(raw_blob) or LOOKUP_SIGNAL_RE.search(dec_blob))

    if src == "openappsec-legit":
        return "benign", [], "strict"

    if src == "wamm":
        if ac == "sqli":
            return "in_scope", ["sql"], "strict"
        if ac == "lfi":
            return "in_scope", ["path"], "strict"
        if ac == "xss":
            return "in_scope", ["xss"], "strict"
        if ac == "ssrf":
            return "in_scope", ["ssrf"], "strict"
        if ac == "ssti":
            return "in_scope", ["template"], "strict"
        if ac == "cmdi":
            # WAMM 248 - Command Injection has ~56.9% SQLi cross-labeling
            return "in_scope", ["shell"], "noisy_wamm"
        if ac == "code_injection":
            # WAMM 94 - Code Injection has ~42.7% SQLi cross-labeling
            return "in_scope", ["shell", "template", "lookup"], "noisy_wamm"
        if ac == "null_byte":
            return "out_of_scope", [], "strict"
        raise ValueError(f"Unmapped wamm class: {ac!r}")

    if src == "modsec30d":
        if ac == "lfi":
            return "in_scope", ["path"], "strict"
        if ac == "sqli":
            return "in_scope", ["sql"], "strict"
        if ac == "xss":
            return "in_scope", ["xss"], "strict"
        if ac == "cmdi":
            if has_lookup:
                return "in_scope", ["lookup"], "strict"
            return "in_scope", ["shell"], "strict"
        if ac == "rfi":
            return "in_scope", ["ssrf"], "strict"
        if ac in (
            "proto_policy",
            "proto_evasion",
            "http_smuggling",
            "scanner",
            "php",
            "java",
            "nodejs",
            "other",
        ):
            return "out_of_scope", [], "strict"
        raise ValueError(f"Unmapped modsec30d class: {ac!r}")

    if src == "nuclei-cves":
        if ac == "sqli":
            return "in_scope", ["sql"], "strict"
        if ac == "lfi":
            return "in_scope", ["path"], "strict"
        if ac == "xss":
            return "in_scope", ["xss"], "strict"
        if ac == "cmdi":
            return "in_scope", ["shell"], "strict"
        if ac == "ssti":
            return "in_scope", ["template"], "strict"
        if ac == "ssrf":
            return "in_scope", ["ssrf"], "strict"
        if ac == "xxe":
            return "in_scope", ["xml"], "strict"
        if ac in ("rce", "injection", "code_injection"):
            if has_lookup:
                return "in_scope", ["lookup", "shell", "template"], "multi"
            return "in_scope", ["shell", "lookup", "template"], "multi"
        if ac in ("file_upload", "crlf", "ldap", "deserialization"):
            return "out_of_scope", [], "strict"
        raise ValueError(f"Unmapped nuclei-cves class: {ac!r}")

    if src == "waftester":
        if ac == "sqli":
            return "in_scope", ["sql"], "strict"
        if ac == "xss":
            return "in_scope", ["xss"], "strict"
        if ac == "lfi":
            return "in_scope", ["path"], "strict"
        if ac == "cmdi":
            return "in_scope", ["shell"], "strict"
        if ac == "ssti":
            return "in_scope", ["template"], "strict"
        if ac == "nosqli":
            return "in_scope", ["nosql"], "strict"
        if ac == "ssrf":
            return "in_scope", ["ssrf"], "strict"
        if ac == "xxe":
            return "in_scope", ["xml"], "strict"
        if ac == "injection":
            if oc == "community/injection/sqli.json":
                return "in_scope", ["sql"], "strict"
            if oc == "community/injection/xxe.json":
                return "in_scope", ["xml"], "strict"
            if oc == "community/injection/oscmd.json":
                return "in_scope", ["shell"], "strict"
            if oc == "community/injection/nosqli.json":
                return "in_scope", ["nosql"], "strict"
            if oc == "community/injection/ssti.json":
                return "in_scope", ["template"], "strict"
            if oc == "community/injection/rce-polyglots.json":
                return "in_scope", list(ALL_SEMANTIC_LANGS), "multi"
            if oc in (
                "community/injection/crlf.json",
                "community/injection/ldap.json",
                "community/injection/xpath.json",
                "community/injection/upload-attacks.json",
            ):
                return "out_of_scope", [], "strict"
            raise ValueError(f"Unmapped waftester injection orig_class: {oc!r}")
        if ac == "waf_bypass":
            if oc == "community/waf-bypass/sqlmap-tamper.json":
                return "in_scope", ["sql"], "strict"
            if oc in (
                "community/waf-bypass/protocol-attacks.json",
                "community/waf-bypass/hpp-bypass.json",
            ):
                return "out_of_scope", [], "strict"
            return "in_scope", list(ALL_SEMANTIC_LANGS), "multi"
        if ac == "waf_validation":
            if has_lookup:
                return "in_scope", ["lookup"], "strict"
            return "in_scope", list(ALL_SEMANTIC_LANGS), "multi"
        if ac == "polyglot":
            return "in_scope", list(ALL_SEMANTIC_LANGS), "multi"
        if ac == "fuzz":
            if oc in ("community/fuzz/obfuscation.json", "community/fuzz/waf-bypass.json"):
                return "in_scope", list(ALL_SEMANTIC_LANGS), "multi"
            return "out_of_scope", [], "strict"
        if ac in (
            "auth",
            "cache",
            "crlf",
            "deserialization",
            "graphql",
            "http_smuggling",
            "ldap",
            "logic",
            "open_redirect",
            "proto_evasion",
            "prototype_pollution",
            "rate_limit",
            "services",
            "ai",
            "media",
        ):
            return "out_of_scope", [], "strict"
        raise ValueError(f"Unmapped waftester class: {ac!r} ({oc!r})")

    raise ValueError(f"Unknown source: {src!r}")


# ---------------------------------------------------------------------------
# Skeleton, payload-dedup, and leakage-free split keys
# ---------------------------------------------------------------------------


def uri_path_skeleton(uri: str) -> str:
    path = uri.split("?", 1)[0]
    path = UUID_RE.sub("<U>", path)
    path = ANON_HASH_RE.sub("<A>", path)
    path = HEX_SEG_RE.sub("<H>", path)
    path = NUM_SEG_RE.sub("<N>", path)
    return path[:160]


def payload_skeleton(rec: dict) -> str:
    """Normalize literals/numbers in URI+body to cluster near-duplicate templates."""
    uri = rec["uri"]
    body = (rec.get("body") or "")[:512]
    s = uri + "|" + body
    s = UUID_RE.sub("<U>", s)
    s = ANON_HASH_RE.sub("<A>", s)
    s = HEX_SEG_RE.sub("<H>", s)
    s = QUOTED_LIT_RE.sub("'<S>'", s)
    s = NUM_SEG_RE.sub("<N>", s)
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


def get_host(headers: List[List[str]]) -> str:
    for k, v in headers:
        if k.lower() == "host":
            return v.strip().lower()[:80]
    return ""


def hash_u64(key: str) -> int:
    return int.from_bytes(
        hashlib.sha256(f"{SPLIT_SALT}:{key}".encode("utf-8")).digest()[:8],
        "big",
    )


def parse_modsec30d_date(rec_id: str) -> datetime.date:
    # id format: modsec30d:03-Aug-2025:...
    parts = rec_id.split(":")
    if len(parts) < 2:
        raise ValueError(f"Cannot parse date from modsec30d id: {rec_id!r}")
    return datetime.datetime.strptime(parts[1], "%d-%b-%Y").date()


def build_inspect_blobs(rec: dict) -> Tuple[str, str, str, str]:
    """Return `(short_raw, short_dec, cookie_raw, cookie_dec)` for fast two-stage matching.

    Scanning short fields (URI + short headers + body) before huge 16KB Cookies
    matches ~80% of attacks immediately while preserving full Cookie coverage.
    """
    short_parts = [rec["uri"]]
    cookie_parts: List[str] = []
    for k, v in rec.get("headers") or ():
        kl = k.lower()
        if kl == "cookie":
            cookie_parts.append(v)
        elif kl in INSPECT_HEADERS:
            short_parts.append(v[:8192])
    body = rec.get("body") or ""
    if body:
        short_parts.append(body[:65536])
    short_raw = "\n".join(short_parts)
    short_dec = (
        urllib.parse.unquote_plus(short_raw)
        if ("%" in short_raw or "+" in rec["uri"])
        else short_raw
    )
    cookie_raw = "\n".join(cookie_parts)
    cookie_dec = urllib.parse.unquote_plus(cookie_raw) if "%" in cookie_raw else cookie_raw
    return short_raw, short_dec, cookie_raw, cookie_dec


def _matches_any_strong(raw: str, dec: str) -> bool:
    for rx in STRONG_CONSTRUCT_RES:
        if rx.search(raw):
            return True
        if dec is not raw and rx.search(dec):
            return True
    return False


def is_strong_construct(
    source: str, short_raw: str, short_dec: str, cookie_raw: str, cookie_dec: str
) -> bool:
    # waftester is a curated synthetic benchmark: every in-scope test case is a
    # deliberate attack construct (including obfuscated/Base64/overlong UTF-8 cases).
    if source == "waftester":
        return True
    if _matches_any_strong(short_raw, short_dec):
        return True
    if cookie_raw and _matches_any_strong(cookie_raw, cookie_dec):
        return True
    return False


_HARD_FAST_RE = re.compile(
    r"(?:['<`]|%27|%3c|%2e%2e|%7b|%24|\.\.[/\\]|\{\{|\$\{|\#\{|\%\{|<%|https?://|javascript:|file://|\$\(|\|\||&&|\$(?:ne|gt|lt|in|or|where|regex)\b|\b(?:select|union|order\s+by|group\s+by)\b)",
    FLAGS,
)


def is_hard_benign(rec: dict) -> bool:
    """True if a benign request has syntactic triggers that exercise semantic lexers.

    Only inspects URI query/path, non-trivial body, and inspectable headers
    excluding boilerplate `Referer: https://...` and `Origin: https://...` alone
    so `https://` in a standard Referer header does not mark every page view as hard.
    """
    uri = rec["uri"]
    body = (rec.get("body") or "")[:32768]
    parts = [uri]
    if body:
        parts.append(body)
    for k, v in rec.get("headers") or ():
        kl = k.lower()
        if kl == "cookie":
            parts.append(v)
        elif kl in ("x-forwarded-for", "x-original-url", "x-rewrite-url"):
            parts.append(v[:4096])
    blob = "\n".join(parts)
    if not _HARD_FAST_RE.search(blob):
        return False
    dec = urllib.parse.unquote_plus(blob) if "%" in blob else blob
    for rx in HARD_BENIGN_RES:
        if rx.search(blob) or (dec is not blob and rx.search(dec)):
            return True
    return False


# ---------------------------------------------------------------------------
# Per-source deterministic processing
# ---------------------------------------------------------------------------


def iter_cleaned_unique(src_path: pathlib.Path):
    proc = subprocess.Popen(
        ["zstd", "-dc", str(src_path)],
        stdout=subprocess.PIPE,
        bufsize=1024 * 1024,
    )
    assert proc.stdout is not None
    try:
        for line in proc.stdout:
            if b'"is_exact_dup":true' in line:
                # Double-check via json only if somehow needed; clean_datasets uses compact JSON.
                continue
            rec = json.loads(line)
            if rec.get("is_exact_dup"):
                continue
            yield rec
    finally:
        proc.stdout.close()
        rc = proc.wait()
        if rc != 0:
            raise RuntimeError(f"zstd -dc failed on {src_path} with rc={rc}")


def assign_stratified_groups(
    group_to_stratum: Dict[str, str], holdout_ratio: float = 0.20
) -> Dict[str, str]:
    """Deterministically assign ~20% of groups per stratum to holdout (0 overlap)."""
    by_stratum: Dict[str, List[str]] = collections.defaultdict(list)
    for grp, strat in group_to_stratum.items():
        by_stratum[strat].append(grp)

    assignment: Dict[str, str] = {}
    step = int(round(1.0 / holdout_ratio))  # 5
    for strat, groups in sorted(by_stratum.items()):
        groups.sort(key=hash_u64)
        for idx, grp in enumerate(groups):
            # Take idx % 5 == 0 for holdout, except if a stratum has only 1 group keep in dev
            if len(groups) == 1:
                assignment[grp] = "dev"
            elif idx % step == 0:
                assignment[grp] = "holdout"
            else:
                assignment[grp] = "dev"
    return assignment


class ZstdShardWriter:
    """Streams JSONL lines directly into a zstd-compressed shard (zero uncompressed temp I/O)."""

    def __init__(self, path: pathlib.Path):
        self.path = path
        self.proc: Optional[subprocess.Popen] = None
        self.records = 0

    def write(self, data: bytes) -> None:
        if self.proc is None:
            self.proc = subprocess.Popen(
                ["zstd", "-1", "-f", "-q", "-o", str(self.path)],
                stdin=subprocess.PIPE,
                bufsize=1024 * 1024,
            )
        assert self.proc.stdin is not None
        self.proc.stdin.write(data)
        self.records += 1

    def close(self) -> None:
        if self.proc is not None:
            assert self.proc.stdin is not None
            self.proc.stdin.close()
            rc = self.proc.wait()
            if rc != 0:
                raise RuntimeError(f"zstd shard writer failed on {self.path} (rc={rc})")
            self.proc = None


def process_source(
    source: str, cleaned_dir: pathlib.Path, tmp_dir: pathlib.Path
) -> dict:
    """Process one dataset into per-source compressed `.jsonl.zst` shards + rich stats."""
    t0 = time.time()
    src_path = cleaned_dir / f"{source}.jsonl.zst"

    # For nuclei-cves, waftester, and openappsec-legit we want stratified/balanced
    # group assignment across small classes or sites.
    group_split_map: Optional[Dict[str, str]] = None

    if source in ("waftester", "nuclei-cves"):
        grp_stratum: Dict[str, str] = {}
        for rec in iter_cleaned_unique(src_path):
            if source == "nuclei-cves":
                grp = f"cve:{rec['group_id']}"
                grp_stratum.setdefault(grp, rec["attack_class"])
            else:
                # Key strictly by payload_skeleton (not orig_class) so identical payloads
                # appearing across different waftester suite files never split across dev/holdout.
                oc = rec.get("orig_class") or rec["attack_class"]
                grp = f"wt:{payload_skeleton(rec)}"
                grp_stratum.setdefault(grp, oc)
        group_split_map = assign_stratified_groups(grp_stratum, holdout_ratio=0.20)
    elif source == "openappsec-legit":
        site_counts: collections.Counter = collections.Counter()
        proc = subprocess.Popen(
            ["zstd", "-dc", str(src_path)],
            stdout=subprocess.PIPE,
            bufsize=1024 * 1024,
        )
        assert proc.stdout is not None
        gid_re = re.compile(rb'"group_id":"([^"]+)"')
        for line in proc.stdout:
            if b'"is_exact_dup":true' in line:
                continue
            m = gid_re.search(line)
            if m:
                site_counts[m.group(1).decode("utf-8")] += 1
        proc.stdout.close()
        proc.wait()
        sites_sorted = sorted(site_counts.keys(), key=lambda s: (-site_counts[s], s))
        group_split_map = {}
        for band_start in range(0, len(sites_sorted), 5):
            band = sites_sorted[band_start : band_start + 5]
            band_h = sorted(band, key=lambda s: hash_u64(f"site:{s}"))
            for i, s in enumerate(band_h):
                group_split_map[f"site:{s}"] = (
                    "holdout" if (len(band_h) >= 2 and i == 0) else "dev"
                )

    slice_names = (
        ("dev", "attacks_in_scope"),
        ("dev", "attacks_out_of_scope"),
        ("dev", "benign_hard"),
        ("dev", "benign_full"),
        ("holdout", "attacks_in_scope"),
        ("holdout", "attacks_out_of_scope"),
        ("holdout", "benign_hard"),
        ("holdout", "benign_full"),
    )
    out_files = {
        (sp, sl): ZstdShardWriter(tmp_dir / f"{source}.{sp}.{sl}.jsonl.zst")
        for sp, sl in slice_names
    }

    counts = collections.Counter()
    by_split_lang = collections.Counter()
    by_split_grade = collections.Counter()
    by_split_trust = collections.Counter()
    by_split_anon = collections.Counter()
    payload_seen: Set[str] = set()
    dev_groups: Set[str] = set()
    holdout_groups: Set[str] = set()
    dev_hashes: Set[str] = set()
    holdout_hashes: Set[str] = set()

    try:
        for rec in iter_cleaned_unique(src_path):
            # 1. Determine split_group and eval_split
            if source == "openappsec-legit":
                split_group = f"site:{rec['group_id']}"
                assert group_split_map is not None
                eval_split = group_split_map[split_group]
            elif source == "modsec30d":
                dt = parse_modsec30d_date(rec["id"])
                split_group = f"date:{dt.isoformat()}"
                eval_split = "holdout" if dt >= MODSEC30D_HOLDOUT_START else "dev"
            elif source == "nuclei-cves":
                split_group = f"cve:{rec['group_id']}"
                assert group_split_map is not None
                eval_split = group_split_map[split_group]
            elif source == "waftester":
                split_group = f"wt:{payload_skeleton(rec)}"
                assert group_split_map is not None
                eval_split = group_split_map[split_group]
            elif source == "wamm":
                host = get_host(rec.get("headers") or [])
                skel = uri_path_skeleton(rec["uri"])
                split_group = f"wamm:{host}:{rec['method']}:{skel}"
                eval_split = "holdout" if (hash_u64(split_group) % 5 == 0) else "dev"
            else:
                raise ValueError(f"Unknown source: {source}")

            if eval_split == "dev":
                dev_groups.add(split_group)
                dev_hashes.add(rec["raw_sha256"])
            else:
                holdout_groups.add(split_group)
                holdout_hashes.add(rec["raw_sha256"])

            # 2. Classify scope, expected languages, construct grade, hard-benign
            if rec["label"] == "benign":
                eval_scope = "benign"
                expected_langs: List[str] = []
                eval_label_trust = "strict"
                construct_grade = "n/a"
                hard_b = is_hard_benign(rec)
                is_p_uniq = True
            else:
                short_raw, short_dec, cookie_raw, cookie_dec = build_inspect_blobs(rec)
                # Only modsec30d/waftester ever inspect LOOKUP_SIGNAL_RE in classify_record
                if source in ("modsec30d", "waftester") and cookie_raw:
                    c_raw = short_raw + "\n" + cookie_raw
                    c_dec = short_dec + "\n" + cookie_dec
                else:
                    c_raw, c_dec = short_raw, short_dec
                eval_scope, expected_langs, eval_label_trust = classify_record(
                    rec, c_raw, c_dec
                )
                hard_b = False
                if eval_scope == "in_scope":
                    strong = is_strong_construct(
                        source, short_raw, short_dec, cookie_raw, cookie_dec
                    )
                    construct_grade = "strong_construct" if strong else "minimal_probe"
                    pkey = f"{source}:{eval_split}:{rec['attack_class']}:{payload_skeleton(rec)}"
                    is_p_uniq = pkey not in payload_seen
                    if is_p_uniq:
                        payload_seen.add(pkey)
                else:
                    construct_grade = "n/a"
                    is_p_uniq = True

            # 3. Attach non-destructive evaluation fields
            out_rec = dict(rec)
            out_rec["eval_split"] = eval_split
            out_rec["eval_scope"] = eval_scope
            out_rec["expected_langs"] = expected_langs
            out_rec["eval_label_trust"] = eval_label_trust
            out_rec["construct_grade"] = construct_grade
            out_rec["is_payload_unique"] = is_p_uniq
            out_rec["split_group"] = split_group

            line_b = (
                json.dumps(out_rec, ensure_ascii=False, separators=(",", ":")) + "\n"
            ).encode("utf-8")

            if eval_scope == "benign":
                out_files[(eval_split, "benign_full")].write(line_b)
                counts[f"{eval_split}.benign_full"] += 1
                if hard_b:
                    out_files[(eval_split, "benign_hard")].write(line_b)
                    counts[f"{eval_split}.benign_hard"] += 1
            elif eval_scope == "in_scope":
                out_files[(eval_split, "attacks_in_scope")].write(line_b)
                counts[f"{eval_split}.attacks_in_scope"] += 1
                if is_p_uniq:
                    counts[f"{eval_split}.attacks_in_scope_payload_unique"] += 1
                by_split_grade[f"{eval_split}.{construct_grade}"] += 1
                by_split_trust[f"{eval_split}.{eval_label_trust}"] += 1
                if rec.get("has_anon_hash"):
                    by_split_anon[f"{eval_split}.has_anon_hash"] += 1
                if eval_label_trust == "strict" and len(expected_langs) == 1:
                    by_split_lang[f"{eval_split}.{expected_langs[0]}"] += 1
                else:
                    by_split_lang[f"{eval_split}.multi_or_noisy"] += 1
            else:
                out_files[(eval_split, "attacks_out_of_scope")].write(line_b)
                counts[f"{eval_split}.attacks_out_of_scope"] += 1
    finally:
        for f in out_files.values():
            f.close()

    group_overlap = len(dev_groups & holdout_groups)
    hash_overlap = len(dev_hashes & holdout_hashes)
    if group_overlap != 0:
        raise AssertionError(
            f"LEAKAGE DETECTED in {source}: {group_overlap} split_groups in both dev & holdout!"
        )
    if hash_overlap != 0:
        raise AssertionError(
            f"EXACT HASH OVERLAP in {source}: {hash_overlap} raw_sha256 in both dev & holdout!"
        )

    return {
        "source": source,
        "elapsed_sec": round(time.time() - t0, 2),
        "dev_groups": len(dev_groups),
        "holdout_groups": len(holdout_groups),
        "group_overlap": group_overlap,
        "hash_overlap": hash_overlap,
        "counts": dict(sorted(counts.items())),
        "shard_records": {
            f"{sp}/{sl}": out_files[(sp, sl)].records for sp, sl in slice_names
        },
        "by_split_lang_strict": dict(sorted(by_split_lang.items())),
        "by_split_grade": dict(sorted(by_split_grade.items())),
        "by_split_trust": dict(sorted(by_split_trust.items())),
        "by_split_anon": dict(sorted(by_split_anon.items())),
    }


def merge_compressed_shards(
    tmp_dir: pathlib.Path,
    out_dir: pathlib.Path,
    split: str,
    slice_name: str,
    source_stats: Dict[str, dict],
) -> dict:
    """Concatenate valid per-source `.jsonl.zst` frames (RFC 8878) in deterministic order."""
    dest = out_dir / split / f"{slice_name}.jsonl.zst"
    dest.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    total_lines = 0
    wrote_any = False
    with open(dest, "wb") as out_f:
        for src in ALL_SOURCES:
            shard = tmp_dir / f"{src}.{split}.{slice_name}.jsonl.zst"
            n_rec = source_stats[src]["shard_records"][f"{split}/{slice_name}"]
            if n_rec == 0 or not shard.exists():
                continue
            total_lines += n_rec
            wrote_any = True
            with open(shard, "rb") as in_f:
                while True:
                    chunk = in_f.read(4 * 1024 * 1024)
                    if not chunk:
                        break
                    out_f.write(chunk)
                    h.update(chunk)
    if not wrote_any:
        # Write a valid empty zstd frame
        subprocess.run(
            ["zstd", "-q", "-f", "-o", str(dest)],
            input=b"",
            check=True,
        )
        h = hashlib.sha256(dest.read_bytes())

    # Integrity check: verify every concatenated zstd frame decompresses cleanly
    subprocess.run(["zstd", "-t", "-q", str(dest)], check=True)
    return {
        "file": f"{split}/{slice_name}.jsonl.zst",
        "records": total_lines,
        "size_bytes": dest.stat().st_size,
        "sha256": h.hexdigest(),
    }


def write_readme(out_dir: pathlib.Path, manifest: dict) -> None:
    lines = [
        "# WaFi Semantic-Analysis Evaluation Suite (`/data/wafi-datasets/semantic-eval/`)",
        "",
        "Generated deterministically by `scripts/bench/eval/build_semantic_eval.py` from",
        "exact-unique records (`is_exact_dup == false`, 1,340,249 records) of",
        "`/data/wafi-datasets/cleaned/` (Schema v2).",
        "",
        "## Split Policy (Zero Leakage Guaranteed)",
        "",
        "| Source | Grouping Unit | Split Rule |",
        "| --- | --- | --- |",
        "| `openappsec-legit` | Website (`site:<group_id>`, 692 sites) | Stratified 80/20 by site (~554 Dev sites, ~138 completely unseen Holdout sites) |",
        "| `modsec30d` | Calendar day (`date:YYYY-MM-DD`) | Chronological: `<= 2025-08-16` (21d, 80.0%) Dev, `>= 2025-08-17` (9d, 20.0%) Holdout |",
        "| `nuclei-cves` | CVE ID (`cve:<group_id>`, 1,195 CVEs) | Stratified 80/20 per `attack_class` (zero CVE split across Dev/Holdout) |",
        "| `waftester` | Payload skeleton (`wt:<skel>`) | Stratified 80/20 per suite file (zero cross-file payload-template overlap) |",
        "| `wamm` | Endpoint skeleton (`wamm:<host>:<method>:<path_skel>`) | Deterministic hash 80/20 across BOTH benign & attack (zero endpoint overlap) |",
        "",
        "## Slices",
        "",
        "| File | Records | Size (MB) |",
        "| --- | ---: | ---: |",
    ]
    for info in manifest["files"].values():
        lines.append(
            f"| `{info['file']}` | {info['records']:,} | {info['size_bytes'] / (1024*1024):.2f} |"
        )
    lines.extend(
        [
            "",
            "## Added Evaluation Metadata Fields (Schema v2 preserved intact)",
            "",
            "- `eval_split`: `\"dev\"` | `\"holdout\"` (never inspect Holdout samples while tuning grammars!)",
            "- `eval_scope`: `\"in_scope\"` (the 9 `wafi-semantic` languages) | `\"out_of_scope\"` (CRS/protocol/logic) | `\"benign\"`",
            "- `expected_langs`: list of target `wafi-semantic` `Language` names (`sql`, `lookup`, `path`, `xss`, `shell`, `template`, `nosql`, `ssrf`, `xml`)",
            "- `eval_label_trust`: `\"strict\"` (clean single-language label) | `\"multi\"` (polyglot/bypass/multi-lang RCE) | `\"noisy_wamm\"` (known WAMM cross-labeled classes `cmdi`/`code_injection`)",
            "- `construct_grade`: `\"strong_construct\"` (complete syntactic attack) | `\"minimal_probe\"` (single-quote/error-probe/zero-payload) | `\"n/a\"`",
            "- `is_payload_unique`: `true` for the first occurrence of `(source, eval_split, attack_class, payload_skeleton)`",
            "- `split_group`: exact leakage-free grouping key",
            "",
            "## Value-Level Slices",
            "",
            "`value_slices/` is generated by `cargo run --release -p wafi-modsec --example semantic_eval -- --dump-values`",
            "using the exact production `wafi-inspect::model::RequestData` HTTP parser (zero parser differential).",
            "",
        ]
    )
    (out_dir / "README.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--cleaned-dir",
        type=pathlib.Path,
        default=pathlib.Path("/data/wafi-datasets/cleaned"),
    )
    ap.add_argument(
        "--out-dir",
        type=pathlib.Path,
        default=pathlib.Path("/data/wafi-datasets/semantic-eval"),
    )
    ap.add_argument("--workers", type=int, default=5)
    ap.add_argument(
        "--attacks-only",
        action="store_true",
        help="Rebuild only attack slices (waftester/nuclei-cves/modsec30d/wamm), reusing verified benign slices from manifest.json",
    )
    args = ap.parse_args()

    t0 = time.time()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    cleaned_manifest = json.loads((args.cleaned_dir / "manifest.json").read_text())

    if args.attacks_only:
        prev_manifest = json.loads((args.out_dir / "manifest.json").read_text())
        run_sources = ("waftester", "nuclei-cves", "modsec30d", "wamm")
        slice_specs = [
            (sp, sl)
            for sp in ("dev", "holdout")
            for sl in ("attacks_in_scope", "attacks_out_of_scope")
        ]
    else:
        prev_manifest = None
        run_sources = ALL_SOURCES
        slice_specs = [
            (sp, sl)
            for sp in ("dev", "holdout")
            for sl in (
                "attacks_in_scope",
                "attacks_out_of_scope",
                "benign_hard",
                "benign_full",
            )
        ]

    with tempfile.TemporaryDirectory(prefix=".tmp-", dir=str(args.out_dir)) as td:
        tmp_dir = pathlib.Path(td)
        print(f"[build_semantic_eval] Processing {len(run_sources)} sources in parallel...", flush=True)
        source_stats: Dict[str, dict] = {}
        if prev_manifest is not None:
            source_stats["openappsec-legit"] = prev_manifest["sources"]["openappsec-legit"]
        with concurrent.futures.ProcessPoolExecutor(max_workers=args.workers) as ex:
            futs = {
                ex.submit(process_source, src, args.cleaned_dir, tmp_dir): src
                for src in run_sources
            }
            for fut in concurrent.futures.as_completed(futs):
                src = futs[fut]
                st = fut.result()
                source_stats[src] = st
                print(
                    f"  done {src:16s} in {st['elapsed_sec']:5.1f}s | "
                    f"dev_groups={st['dev_groups']:,} holdout_groups={st['holdout_groups']:,} "
                    f"overlap=0 | counts={st['counts']}",
                    flush=True,
                )

        print("[build_semantic_eval] Concatenating & verifying zstd frames...", flush=True)
        files_meta: Dict[str, dict] = (
            dict(prev_manifest["files"]) if prev_manifest is not None else {}
        )
        for sp, sl in slice_specs:
            key = f"{sp}/{sl}"
            files_meta[key] = merge_compressed_shards(
                tmp_dir, args.out_dir, sp, sl, source_stats
            )
            print(
                f"  wrote {files_meta[key]['file']:38s} "
                f"records={files_meta[key]['records']:>9,} "
                f"size={files_meta[key]['size_bytes']/(1024*1024):6.2f} MB",
                flush=True,
            )

    # Global accounting check: exact_unique input == dev+holdout (in_scope + out_of_scope + benign_full)
    expected_unique = sum(
        cleaned_manifest["datasets"][s]["stats"]["kept_unique"] for s in ALL_SOURCES
    )
    actual_written = sum(
        files_meta[f"{sp}/{sl}"]["records"]
        for sp in ("dev", "holdout")
        for sl in ("attacks_in_scope", "attacks_out_of_scope", "benign_full")
    )
    if actual_written != expected_unique:
        raise AssertionError(
            f"Record accounting mismatch! expected_unique={expected_unique:,}, actual_written={actual_written:,}"
        )

    manifest = {
        "eval_schema_version": EVAL_SCHEMA_VERSION,
        "split_salt": SPLIT_SALT,
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "elapsed_sec": round(time.time() - t0, 2),
        "source_cleaned_manifest_sha256": hashlib.sha256(
            (args.cleaned_dir / "manifest.json").read_bytes()
        ).hexdigest(),
        "total_exact_unique_records": actual_written,
        "files": dict(sorted(files_meta.items())),
        "sources": {s: source_stats[s] for s in ALL_SOURCES},
    }
    (args.out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    write_readme(args.out_dir, manifest)

    print(
        f"[build_semantic_eval] SUCCESS in {manifest['elapsed_sec']}s! "
        f"Verified {actual_written:,}/{expected_unique:,} exact-unique records, 0 leakage.",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
