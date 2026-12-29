#!/usr/bin/env python3
"""Sync and audit HTTP CVE PoC templates (2020+) from upstream nuclei-templates + CISA KEV.

Updates (or creates) a blobless sparse clone of projectdiscovery/nuclei-templates
for `http/cves/<since>..<until>`, downloads the official CISA KEV catalog, classifies
every template for WAF usability, and emits Schema v2 JSONL corpora ready for
`wafi-modsec --example semantic_eval` and `crs_vs_semantic`.

Usage:
  python3 scripts/bench/eval/sync_cves.py \\
      --since 2020 \\
      --repo /data/wafi-work/testdata/nuclei-cves/repo \\
      --kev /data/wafi-work/testdata/nuclei-cves/cisa_kev.json \\
      --out /data/wafi-datasets/cves-2020-2026
"""

from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import json
import pathlib
import random
import re
import subprocess
import sys
import urllib.request
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

# Import the existing Nuclei DSL renderer and HTTP normalizer from clean_datasets.py.
SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import clean_datasets as cd  # noqa: E402

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
NUCLEI_REPO_URL = "https://github.com/projectdiscovery/nuclei-templates.git"

# Extended v2.5 WAF-in-scope injection tags (covering all 13 wafi-semantic languages).
WAF_INJECTION_TAGS: Set[str] = set(cd.NUCLEI_INJ_TAGS) | {
    "xpath",
    "xpath-injection",
    "spel",
    "el-injection",
    "log4j",
    "log4shell",
    "prototype-pollution",
    "arbitrary-file-read",
    "file-read",
    "file-inclusion",
    "local-file-inclusion",
    "remote-file-inclusion",
    "os-command-injection",
    "eval-injection",
    "php-injection",
    "template-injection",
    "sql-injection",
    "nosql",
    "nosql-injection",
    "xml-injection",
    "ldap-injection",
    "pickle",
    "java-deserialization",
    "php-deserialization",
}

TAG_PRECEDENCE = (
    "sqli",
    "sql-injection",
    "xss",
    "ssti",
    "template-injection",
    "xxe",
    "xml-injection",
    "xpath",
    "xpath-injection",
    "cmdi",
    "command-injection",
    "os-command-injection",
    "lfi",
    "local-file-inclusion",
    "traversal",
    "path-traversal",
    "arbitrary-file-read",
    "file-read",
    "file-inclusion",
    "rfi",
    "remote-file-inclusion",
    "ssrf",
    "nosqli",
    "nosql",
    "nosql-injection",
    "ldap",
    "ldap-injection",
    "jndi",
    "log4j",
    "log4shell",
    "ognl",
    "spel",
    "el-injection",
    "deserialization",
    "java-deserialization",
    "php-deserialization",
    "pickle",
    "prototype-pollution",
    "code-injection",
    "eval-injection",
    "php-injection",
    "rce",
    "fileupload",
    "file-upload",
    "crlf",
    "injection",
)

CLASS_NORM: Dict[str, str] = {
    **cd.NUCLEI_CLASS_NORM,
    "sql-injection": "sqli",
    "template-injection": "ssti",
    "xml-injection": "xxe",
    "xpath": "xpath",
    "xpath-injection": "xpath",
    "os-command-injection": "cmdi",
    "local-file-inclusion": "lfi",
    "arbitrary-file-read": "lfi",
    "file-read": "lfi",
    "file-inclusion": "lfi",
    "remote-file-inclusion": "rfi",
    "nosql": "nosqli",
    "nosql-injection": "nosqli",
    "ldap-injection": "ldap",
    "log4j": "jndi",
    "log4shell": "jndi",
    "spel": "jndi",
    "el-injection": "jndi",
    "java-deserialization": "deserialization",
    "php-deserialization": "deserialization",
    "pickle": "deserialization",
    "prototype-pollution": "deserialization",
    "eval-injection": "code_injection",
    "php-injection": "code_injection",
}

# Expected v2.5 wafi-semantic language(s) per normalized class.
CLASS_TO_LANGS: Dict[str, Tuple[List[str], str]] = {
    "sqli": (["sql"], "strict"),
    "xss": (["xss"], "strict"),
    "lfi": (["path"], "strict"),
    "rfi": (["path", "ssrf"], "multi"),
    "cmdi": (["shell"], "strict"),
    "ssti": (["template"], "strict"),
    "ssrf": (["ssrf"], "strict"),
    "xxe": (["xml"], "strict"),
    "xpath": (["xpath"], "strict"),
    "nosqli": (["nosql"], "strict"),
    "ldap": (["ldap"], "strict"),
    "jndi": (["lookup"], "strict"),
    "deserialization": (["deser"], "strict"),
    "code_injection": (["code", "shell", "lookup", "template"], "multi"),
    "rce": (["shell", "code", "lookup", "template", "deser"], "multi"),
    "injection": (["sql", "shell", "code", "lookup", "template", "xss", "path", "ssrf", "xml", "nosql", "deser", "ldap", "xpath"], "multi"),
    "file_upload": (["code", "path", "shell"], "multi"),
    "crlf": (["xss", "ssrf"], "multi"),
}

# Tags indicating non-injection vulnerability classes (outside payload WAF scope).
NON_WAF_AUTH_LOGIC_TAGS = frozenset((
    "auth-bypass", "unauth", "exposure", "disclosure", "info-leak",
    "default-login", "idor", "bac", "broken-access-control", "priv-esc",
    "account-takeover", "ato", "session", "jwt", "oauth", "bypass",
    "info", "panel", "login", "credentials", "config", "backup",
    "sensitive-data", "leak", "token", "api-key",
))
NON_WAF_OTHER_TAGS = frozenset((
    "redirect", "open-redirect", "csrf", "dos", "ddos", "redos",
    "misconfig", "cors", "clickjacking", "spoofing", "cache-poisoning",
    "smuggling", "host-header-injection", "takeover", "bruteforce",
))
PASSIVE_VERSION_TAGS = frozenset(("passive", "detect", "tech", "version", "fingerprint"))

# Heuristic check for genuine attack payload syntax in a rendered HTTP request
# (distinguishes active exploit PoCs from passive version-fingerprinting templates
# that happen to carry an `rce`/`sqli` tag from the CVE description).
ACTIVE_PAYLOAD_RE = re.compile(
    r"(?:"
    r"\.\.[\\/]|%2e%2e|%252e|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|web\.config|/proc/self"
    r"|<\s*script|onerror\s*=|onload\s*=|onfocus\s*=|onmouseover\s*=|javascript:|<\s*svg|<\s*img|<\s*iframe|alert\s*\(|prompt\s*\(|confirm\s*\("
    r"|\bunion\b.{0,40}\bselect\b|\bwaitfor\b.{0,20}\bdelay\b|\bsleep\s*\(|\bpg_sleep\s*\(|\bdbms_pipe\b|\bbenchmark\s*\(|\bextractvalue\s*\(|\bupdatexml\s*\(|'\s*(?:or|and)\s+['\d(]"
    r"|\$\{jndi:|\$\{[^\s{}]{2,}|#\{[^\s{}]{2,}|\{\{.{1,80}\}\}|<%[=@]?|@java\.lang\.|getRuntime\s*\("
    r"|<!ENTITY\b|<!DOCTYPE\b.{0,80}(?:SYSTEM|PUBLIC|ENTITY)"
    r"|169\.254\.169\.254|127\.0\.0\.1|localhost|metadata\.google\.internal|oast\.pro|oast\.live|interact\.sh|file://|gopher://|dict://|ldap://|ldaps://|rmi://|php://|expect://|jar://"
    r"|<\?php|\b(?:system|exec|passthru|shell_exec|popen|proc_open|eval|assert|base64_decode|phpinfo|Runtime\.getRuntime|ProcessBuilder|__import__|os\.system|subprocess|child_process)\s*\("
    r"|(?:;|\|\||&&|\||`|\$\()\s*(?:id|whoami|uname|cat|curl|wget|ping|nslookup|dig|sleep|echo|printf|sh|bash|cmd|powershell|certutil|python|perl|ruby|nc|ncat|busybox|expr)\b"
    r"|O:\d+:\"[^\"]+\":\d+:\{|rO0AB|aced0005|__proto__|constructor\.prototype|\"@type\"|!!(?:java|javax|python|ruby)|ysoserial|java\.lang\.ProcessBuilder"
    r"|\$(?:ne|gt|gte|lt|lte|regex|where|exists|in|nin|elemMatch)\b"
    r"|\)\s*\(\s*[|&!]\s*\("
    r"|%0d%0a|\r\n(?:Set-Cookie|Location|X-Injected):"
    r"|filename=\"[^\"]*\.(?:php\d?|phtml|jsp|jspx|asp|aspx|cfm|sh|py|pl|cgi)\""
    r")",
    re.IGNORECASE | re.DOTALL,
)

UNRESOLVED_VAR_RE = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_-]{0,40})\}\}")


def sync_upstream(repo: pathlib.Path, kev_path: pathlib.Path, since: int, until: int) -> None:
    years = [f"http/cves/{y}" for y in range(since, until + 1)]
    if not (repo / ".git").exists():
        repo.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                "git", "clone", "--filter=blob:none", "--no-checkout",
                "--depth=1", NUCLEI_REPO_URL, str(repo),
            ],
            check=True,
        )
        subprocess.run(["git", "-C", str(repo), "sparse-checkout", "init", "--cone"], check=True)
    subprocess.run(["git", "-C", str(repo), "sparse-checkout", "set", *years], check=True)
    subprocess.run(["git", "-C", str(repo), "fetch", "--depth=1", "origin", "main"], check=True)
    subprocess.run(["git", "-C", str(repo), "reset", "--hard", "origin/main"], check=True)

    kev_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        req = urllib.request.Request(CISA_KEV_URL, headers={"User-Agent": "WaFi-CVE-Sync/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            kev_path.write_bytes(resp.read())
    except Exception as exc:
        print(f"[warn] CISA KEV download failed ({exc}); using cached file if present", file=sys.stderr)


def load_kev(kev_path: pathlib.Path) -> Dict[str, dict]:
    if not kev_path.exists():
        return {}
    data = json.loads(kev_path.read_text(encoding="utf-8"))
    out: Dict[str, dict] = {}
    for v in data.get("vulnerabilities", []):
        cid = str(v.get("cveID", "")).upper()
        if cid:
            out[cid] = v
    return out


def render_template_requests(
    doc: dict, cve_id: str, oast_domain: str
) -> Tuple[List[Tuple[dict, bytes, bool]], int, bool, bool]:
    """Render all HTTP requests in a Nuclei template.

    Returns (candidates, malformed_count, uses_oast, has_unresolved_var).
    """
    rng = random.Random(int(hashlib.sha256(cve_id.encode()).hexdigest()[:12], 16))
    env: Dict[str, str] = dict(cd.NUCLEI_BUILTINS)
    env["interactsh-url"] = oast_domain

    raw_yaml_str = json.dumps(doc.get("http") or "", default=str)
    uses_oast = "interactsh-url" in raw_yaml_str

    flow_s = doc.get("flow")
    if isinstance(flow_s, str):
        for fname_v in cd.NUCLEI_FLOW_SET_RE.findall(flow_s):
            if fname_v not in env:
                env[fname_v] = cd._default_nuclei_var_value(fname_v)
    for block in doc.get("http") or []:
        if not isinstance(block, dict):
            continue
        for ext in block.get("extractors") or []:
            if isinstance(ext, dict) and ext.get("name"):
                ename = str(ext["name"])
                if ename not in env:
                    env[ename] = cd._default_nuclei_var_value(ename)

    raw_vars = doc.get("variables")
    if isinstance(raw_vars, dict):
        for vk, vv in raw_vars.items():
            vks = str(vk)
            vvs = "" if vv is None else str(vv)
            if vvs.strip() == f"{{{{{vks}}}}}":
                env[vks] = cd._default_nuclei_var_value(vks)
                continue
            rendered_v, _ = cd._render_nuclei_text(vvs, env, rng)
            env[vks] = rendered_v

    candidates: List[Tuple[dict, bytes, bool]] = []
    malformed = 0
    unresolved_any = False

    for block in doc.get("http") or []:
        if not isinstance(block, dict):
            continue
        attack_mode = str(block.get("attack") or "pitchfork").lower()
        payload_combos = (
            cd._expand_nuclei_payloads(block["payloads"], attack_mode)
            if isinstance(block.get("payloads"), dict)
            else [{}]
        )
        for pcombo in payload_combos:
            step_env = dict(env)
            for pk, pv in pcombo.items():
                rv, _ = cd._render_nuclei_text(pv, step_env, rng)
                step_env[pk] = rv

            if block.get("raw"):
                for rtxt in block["raw"]:
                    if not isinstance(rtxt, str):
                        continue
                    r_lines = rtxt.replace("\r\n", "\n").lstrip("\n").split("\n")
                    while r_lines and re.match(r"^@[A-Za-z0-9_-]+\s*:", r_lines[0].strip()):
                        r_lines.pop(0)
                    rtxt_clean = cd.NUCLEI_BROKEN_HOST_RE.sub(
                        "target.example.com", "\n".join(r_lines)
                    )
                    rendered, dsl_used = cd._render_nuclei_text(rtxt_clean, step_env, rng)
                    if UNRESOLVED_VAR_RE.search(rendered):
                        unresolved_any = True
                    raw_b = cd._materialize_bin_sentinels(rendered).lstrip(b"\r\n")
                    parsed, _err = cd.normalize_http_bytes(raw_b, fix_uri_spaces=True)
                    if parsed is not None:
                        if dsl_used:
                            parsed["clean_notes"].append("nuclei_dsl_rendered")
                        candidates.append((parsed, raw_b, True))
                    else:
                        malformed += 1
            elif block.get("path"):
                method = str(block.get("method") or "GET").upper()
                hdrs = [("Host", "target.example.com")]
                dsl_used = False
                if isinstance(block.get("headers"), dict):
                    for hk, hv in block["headers"].items():
                        rhv, ch = cd._render_nuclei_text(str(hv), step_env, rng)
                        dsl_used = dsl_used or ch
                        hdrs.append((str(hk), rhv))
                body_raw_s, ch = cd._render_nuclei_text(str(block.get("body") or ""), step_env, rng)
                dsl_used = dsl_used or ch
                body_b = cd._materialize_bin_sentinels(body_raw_s)
                for ptxt in block["path"]:
                    if not isinstance(ptxt, str):
                        continue
                    p_norm = re.sub(
                        r"^\{\{(?:BaseURL|RootURL)\}\}", "", ptxt.strip(), flags=re.I
                    )
                    ruri, ch2 = cd._render_nuclei_text(p_norm, step_env, rng)
                    dsl_used = dsl_used or ch2
                    if UNRESOLVED_VAR_RE.search(ruri) or UNRESOLVED_VAR_RE.search(body_raw_s):
                        unresolved_any = True
                    if not ruri.startswith("/"):
                        ruri = "/" + ruri
                    ruri = ruri.replace(" ", "%20")
                    head_b = (
                        f"{method} {ruri} HTTP/1.1\r\n"
                        + "".join(f"{k}: {v}\r\n" for k, v in hdrs)
                        + "\r\n"
                    ).encode("latin-1", "replace")
                    raw_b = head_b + body_b
                    parsed, _err = cd.normalize_http_bytes(raw_b)
                    if parsed is not None:
                        if dsl_used:
                            parsed["clean_notes"].append("nuclei_dsl_rendered")
                        candidates.append((parsed, raw_b, False))
                    else:
                        malformed += 1

    return candidates, malformed, uses_oast, unresolved_any


def request_has_active_payload(parsed: dict) -> bool:
    """Return True if the HTTP request carries concrete injection/exploit payload syntax."""
    parts = [parsed["uri"], parsed.get("body") or ""]
    for k, v in parsed.get("headers") or []:
        if k.lower() not in ("host", "content-length", "connection", "accept-encoding"):
            parts.append(v)
    blob = "\n".join(parts)
    if ACTIVE_PAYLOAD_RE.search(blob):
        return True
    if cd._wamm_has_real_attack_signal(parsed):
        return True
    return False


# Passive WordPress/app version-probe paths that are NOT real API exploit requests.
PASSIVE_API_PATH_RE = re.compile(
    r"(?:^/$|/readme\.txt$|/changelog\.txt$|/license\.txt$|/robots\.txt$|/favicon\.ico$|\.(?:css|js|png|jpg|jpeg|gif|svg|ico|woff2?)(?:\?|$))",
    re.IGNORECASE,
)


def classify_api_security_cve(tags: Set[str], name: str) -> Optional[str]:
    """Return an Issue #149 / #169 API-security category when a CVE template
    represents an IDOR/BOLA, Auth-Bypass/BAC, or Shadow/Sensitive Exposure
    vulnerability (complementing payload-injection CVEs)."""
    nl = name.lower()
    if "idor" in tags or "bola" in tags or "idor" in nl or "insecure direct object" in nl:
        return "idor_bola"
    if (
        "auth-bypass" in tags
        or "unauth" in tags
        or "broken-access-control" in tags
        or "bac" in tags
        or "authentication bypass" in nl
        or "missing authorization" in nl
        or "improper access control" in nl
        or "privilege escalation" in nl
    ):
        return "auth_bypass_bac"
    if (
        "exposure" in tags
        or "disclosure" in tags
        or "info-leak" in tags
        or "sensitive-data" in tags
        or "config" in tags
        or "backup" in tags
    ):
        return "shadow_exposure"
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Sync & audit 2020+ HTTP CVEs for WAF evaluation.")
    ap.add_argument("--since", type=int, default=2020, help="First CVE year (default: 2020)")
    ap.add_argument("--until", type=int, default=2026, help="Last CVE year (default: 2026)")
    ap.add_argument(
        "--repo",
        type=pathlib.Path,
        default=pathlib.Path("/data/wafi-work/testdata/nuclei-cves/repo"),
    )
    ap.add_argument(
        "--kev",
        type=pathlib.Path,
        default=pathlib.Path("/data/wafi-work/testdata/nuclei-cves/cisa_kev.json"),
    )
    ap.add_argument(
        "--out",
        type=pathlib.Path,
        default=pathlib.Path("/data/wafi-datasets/cves-2020-2026"),
    )
    ap.add_argument("--no-fetch", action="store_true", help="Skip git pull & CISA KEV download")
    ap.add_argument(
        "--oast-domain",
        default="a1b2c3d4.oast.pro",
        help="Domain substituted for {{interactsh-url}} (default: a1b2c3d4.oast.pro)",
    )
    args = ap.parse_args()

    if not args.no_fetch:
        sync_upstream(args.repo, args.kev, args.since, args.until)

    kev = load_kev(args.kev)
    args.out.mkdir(parents=True, exist_ok=True)

    # Counters
    by_year: Dict[int, Dict[str, int]] = {
        y: collections.Counter() for y in range(args.since, args.until + 1)
    }
    by_class_usable = collections.Counter()
    by_class_kev = collections.Counter()
    exclusion_reasons = collections.Counter()
    usable_cve_meta: List[dict] = []
    kev_usable_ids: Set[str] = set()
    kev_excluded_ids: List[Tuple[str, str, str]] = []

    out_all = cd.ZstdJsonlWriter(args.out / "cves_usable_in_scope.jsonl.zst")
    out_kev = cd.ZstdJsonlWriter(args.out / "cves_usable_kev.jsonl.zst")
    out_recent = cd.ZstdJsonlWriter(args.out / "cves_usable_2025_2026.jsonl.zst")
    out_api = cd.ZstdJsonlWriter(args.out / "cves_api_security.jsonl.zst")
    seen_sha_all: Dict[str, set] = collections.defaultdict(set)
    seen_sha_kev: Dict[str, set] = collections.defaultdict(set)
    seen_sha_recent: Dict[str, set] = collections.defaultdict(set)
    seen_sha_api: Dict[str, set] = collections.defaultdict(set)
    emitted_all = 0
    emitted_kev = 0
    emitted_recent = 0
    emitted_api = 0
    api_cves_by_cat = collections.Counter()
    api_kev_by_cat = collections.Counter()

    for year in range(args.since, args.until + 1):
        ydir = args.repo / "http" / "cves" / str(year)
        if not ydir.exists():
            continue
        for p in sorted(ydir.rglob("*.yaml")):
            by_year[year]["total_templates"] += 1
            try:
                doc = yaml.safe_load(p.read_text(errors="replace"))
            except Exception:
                by_year[year]["excl_yaml_error"] += 1
                exclusion_reasons["yaml_parse_error"] += 1
                continue
            if not isinstance(doc, dict):
                by_year[year]["excl_yaml_error"] += 1
                exclusion_reasons["yaml_not_dict"] += 1
                continue

            cve_id = str(doc.get("id") or p.stem).upper()
            info = doc.get("info") or {}
            severity = str(info.get("severity") or "unknown").lower()
            name = str(info.get("name") or "")
            tags_raw = info.get("tags", "")
            tags = {
                t.strip().lower()
                for t in (tags_raw.split(",") if isinstance(tags_raw, str) else (tags_raw or []))
                if t and str(t).strip()
            }
            is_kev = cve_id in kev or ("kev" in tags)
            if is_kev:
                by_year[year]["total_kev"] += 1

            # Check whether this template actually has HTTP request blocks.
            http_blocks = doc.get("http")
            if not isinstance(http_blocks, list) or not http_blocks:
                by_year[year]["excl_no_http"] += 1
                exclusion_reasons["no_http_block"] += 1
                if is_kev:
                    kev_excluded_ids.append((cve_id, "no_http_block", name))
                continue

            # Also export Issue #149 / #169 API Security CVEs (IDOR/BOLA,
            # Auth-Bypass/BAC, Shadow/Sensitive Exposure) when the template
            # carries concrete non-passive HTTP requests.
            api_cat = classify_api_security_cve(tags, name)
            if api_cat is not None:
                api_cands, _, api_oast, _ = render_template_requests(
                    doc, cve_id, args.oast_domain
                )
                api_steps = [
                    c
                    for c in api_cands
                    if not PASSIVE_API_PATH_RE.search(c[0]["uri"].split("?", 1)[0])
                ]
                if api_steps:
                    api_cves_by_cat[api_cat] += 1
                    if is_kev:
                        api_kev_by_cat[api_cat] += 1
                    for si, (parsed, _raw_b, _is_raw) in enumerate(api_steps):
                        sha = parsed["raw_sha256"]
                        if sha in seen_sha_api[cve_id]:
                            continue
                        seen_sha_api[cve_id].add(sha)
                        out_api.write(
                            {
                                "id": f"nuclei-api:{cve_id}:s{si}",
                                "source": "nuclei-cves-api",
                                "label": "attack",
                                "bucket": "api_security",
                                "api_category": api_cat,
                                "group_id": cve_id,
                                "cve_year": year,
                                "severity": severity,
                                "is_kev": is_kev,
                                "uses_oast": api_oast,
                                "name": name,
                                "method": parsed["method"],
                                "uri": parsed["uri"],
                                "http_version": parsed["http_version"],
                                "headers": parsed["headers"],
                                "body": parsed["body"],
                                "body_b64": parsed["body_b64"],
                                "body_len": parsed["body_len"],
                                "raw_sha256": sha,
                            }
                        )
                        emitted_api += 1

            # Check passive/version-only tags.
            matched_inj = tags & WAF_INJECTION_TAGS
            if not matched_inj:
                if tags & PASSIVE_VERSION_TAGS:
                    reason = "passive_version_fingerprint"
                elif tags & NON_WAF_AUTH_LOGIC_TAGS:
                    reason = "auth_logic_or_info_disclosure"
                elif tags & NON_WAF_OTHER_TAGS:
                    reason = "redirect_csrf_dos_or_misconfig"
                else:
                    reason = "non_injection_other"
                by_year[year][f"excl_{reason}"] += 1
                exclusion_reasons[reason] += 1
                if is_kev:
                    kev_excluded_ids.append((cve_id, reason, name))
                continue

            # Determine primary normalized class.
            orig_cls = sorted(matched_inj)[0]
            for pref in TAG_PRECEDENCE:
                if pref in tags:
                    orig_cls = pref
                    break
            atk_cls = CLASS_NORM.get(orig_cls, "injection")

            # Render HTTP requests.
            candidates, malformed, uses_oast, unresolved_var = render_template_requests(
                doc, cve_id, args.oast_domain
            )
            if not candidates:
                by_year[year]["excl_malformed_http"] += 1
                exclusion_reasons["malformed_http_or_empty"] += 1
                if is_kev:
                    kev_excluded_ids.append((cve_id, "malformed_http_or_empty", name))
                continue

            # Drop pure pre-flight setup steps when an active attack step exists.
            has_non_preflight = any(not cd._nuclei_step_looks_preflight(c[0]) for c in candidates)
            active_steps = [
                c
                for c in candidates
                if not (len(candidates) > 1 and has_non_preflight and cd._nuclei_step_looks_preflight(c[0]))
            ]

            # Crucial quality gate: distinguish REAL exploit PoCs from passive version-check
            # templates that were tagged `rce`/`sqli` just because the CVE is an RCE/SQLi!
            payload_steps = [c for c in active_steps if request_has_active_payload(c[0])]
            if not payload_steps:
                # Special check: some templates have a pure passive GET /version or GET /
                # with tag `rce`/`sqli` (no payload at all).
                by_year[year]["excl_passive_no_payload"] += 1
                exclusion_reasons["tagged_injection_but_no_payload_in_http"] += 1
                if is_kev:
                    kev_excluded_ids.append((cve_id, "tagged_injection_but_no_payload_in_http", name))
                continue

            # Classify usability tier:
            # - A1 (clean_ready): core semantic attack class, self-contained, no unresolved vars, no OAST
            # - A2 (usable_oast_or_multistep): requires OAST domain, multi-step flow, file-upload, crlf, or minor unresolved var
            is_core_class = atk_cls not in ("file_upload", "crlf")
            is_multistep = len(candidates) > 1
            if is_core_class and not uses_oast and not unresolved_var and not is_multistep:
                tier_bucket = "usable_clean_single_step"
            else:
                tier_bucket = "usable_oast_multistep_or_upload"

            by_year[year]["usable_cves"] += 1
            by_year[year][tier_bucket] += 1
            by_class_usable[atk_cls] += 1
            if is_kev:
                by_year[year]["usable_kev"] += 1
                by_class_kev[atk_cls] += 1
                kev_usable_ids.add(cve_id)

            exp_langs, trust = CLASS_TO_LANGS.get(atk_cls, (["shell"], "multi"))
            usable_cve_meta.append(
                {
                    "cve_id": cve_id,
                    "year": year,
                    "severity": severity,
                    "attack_class": atk_cls,
                    "expected_langs": exp_langs,
                    "bucket": tier_bucket,
                    "is_kev": is_kev,
                    "uses_oast": uses_oast,
                    "is_multistep": is_multistep,
                    "steps_emitted": len(payload_steps),
                    "name": name,
                }
            )

            # Emit Schema v2 records for semantic_eval / crs_vs_semantic.
            for si, (parsed, _raw_b, _is_raw) in enumerate(payload_steps):
                sha = parsed["raw_sha256"]
                rec = {
                    "id": f"nuclei-sync:{cve_id}:s{si}",
                    "source": "nuclei-cves",
                    "label": "attack",
                    "bucket": "injection_attack",
                    "attack_class": atk_cls,
                    "orig_class": f"{cve_id}:{orig_cls}",
                    "group_id": cve_id,
                    "eval_split": "holdout" if year >= 2025 else "dev",
                    "expected_langs": exp_langs,
                    "eval_label_trust": trust,
                    "construct_grade": "strong",
                    "is_payload_unique": True,
                    "has_anon_hash": False,
                    "method": parsed["method"],
                    "uri": parsed["uri"],
                    "http_version": parsed["http_version"],
                    "headers": parsed["headers"],
                    "body": parsed["body"],
                    "body_b64": parsed["body_b64"],
                    "body_len": parsed["body_len"],
                    "raw_sha256": sha,
                    "cve_year": year,
                    "is_kev": is_kev,
                    "uses_oast": uses_oast,
                }
                if sha not in seen_sha_all[cve_id]:
                    seen_sha_all[cve_id].add(sha)
                    out_all.write(rec)
                    emitted_all += 1
                if is_kev and sha not in seen_sha_kev[cve_id]:
                    seen_sha_kev[cve_id].add(sha)
                    out_kev.write(rec)
                    emitted_kev += 1
                if year >= 2025 and sha not in seen_sha_recent[cve_id]:
                    seen_sha_recent[cve_id].add(sha)
                    out_recent.write(rec)
                    emitted_recent += 1

    out_all.close()
    out_kev.close()
    out_recent.close()
    out_api.close()

    head_sha = subprocess.check_output(
        ["git", "-C", str(args.repo), "rev-parse", "--short", "HEAD"], text=True
    ).strip()

    total_templates = sum(c["total_templates"] for c in by_year.values())
    total_usable = sum(c["usable_cves"] for c in by_year.values())
    total_clean = sum(c["usable_clean_single_step"] for c in by_year.values())
    total_oast_ms = sum(c["usable_oast_multistep_or_upload"] for c in by_year.values())
    total_kev_all = sum(c["total_kev"] for c in by_year.values())
    total_kev_usable = sum(c["usable_kev"] for c in by_year.values())

    report = {
        "synced_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "nuclei_templates_head": head_sha,
        "years": [args.since, args.until],
        "totals": {
            "templates": total_templates,
            "usable_cves": total_usable,
            "usable_pct": round(100.0 * total_usable / max(1, total_templates), 2),
            "usable_clean_single_step": total_clean,
            "usable_oast_multistep_or_upload": total_oast_ms,
            "usable_http_requests": emitted_all,
            "usable_2025_2026_requests": emitted_recent,
            "kev_in_templates": total_kev_all,
            "kev_usable_cves": total_kev_usable,
            "kev_usable_requests": emitted_kev,
            "api_security_cves": sum(api_cves_by_cat.values()),
            "api_security_requests": emitted_api,
            "api_security_kev_cves": sum(api_kev_by_cat.values()),
        },
        "by_year": {str(y): dict(by_year[y]) for y in sorted(by_year)},
        "by_class_usable": dict(by_class_usable.most_common()),
        "by_class_kev": dict(by_class_kev.most_common()),
        "api_security_by_category": dict(api_cves_by_cat.most_common()),
        "api_security_kev_by_category": dict(api_kev_by_cat.most_common()),
        "exclusion_reasons": dict(exclusion_reasons.most_common()),
        "usable_cves": usable_cve_meta,
        "kev_excluded_sample": kev_excluded_ids[:50],
    }
    (args.out / "cves_audit_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # Print crisp human-readable summary to stdout.
    print(f"=== Nuclei HTTP CVEs Audit ({args.since}–{args.until}, HEAD {head_sha}) ===")
    print(
        f"Total templates : {total_templates:,}\n"
        f"Usable WAF CVEs : {total_usable:,} ({report['totals']['usable_pct']:.1f}%) "
        f"-> {emitted_all:,} HTTP requests\n"
        f"  - A1 clean single-step : {total_clean:,}\n"
        f"  - A2 OAST/multistep/up : {total_oast_ms:,}\n"
        f"CISA KEV matched: {total_kev_usable:,} usable / {total_kev_all:,} in nuclei "
        f"({emitted_kev:,} HTTP requests)\n"
    )
    print("Per-year breakdown:")
    print(f"{'Year':>6} {'Total':>7} {'Usable':>7} {'Rate':>6} {'Clean':>7} {'OAST/MS':>8} {'NoPayl':>7} {'Auth/Info':>10} {'KEV_Use':>8}")
    for y in sorted(by_year):
        c = by_year[y]
        tot = c["total_templates"]
        use = c["usable_cves"]
        pct = 100.0 * use / max(1, tot)
        print(
            f"{y:>6} {tot:>7} {use:>7} {pct:5.1f}% "
            f"{c['usable_clean_single_step']:>7} {c['usable_oast_multistep_or_upload']:>8} "
            f"{c['excl_passive_no_payload']:>7} {c['excl_auth_logic_or_info_disclosure']:>10} "
            f"{c['usable_kev']:>8}"
        )
    print("\nUsable CVEs by attack class:")
    for cls, cnt in by_class_usable.most_common():
        kcnt = by_class_kev.get(cls, 0)
        print(f"  {cls:18s}: {cnt:4d} CVEs (KEV: {kcnt:3d})")
    print("\nAPI Security CVEs exported for Issue #149/#169 (`cves_api_security.jsonl.zst`):")
    print(f"  Total API CVEs : {sum(api_cves_by_cat.values()):,} ({emitted_api:,} HTTP requests, KEV: {sum(api_kev_by_cat.values()):,})")
    for cat, cnt in api_cves_by_cat.most_common():
        print(f"    {cat:22s}: {cnt:4d} CVEs (KEV: {api_kev_by_cat.get(cat, 0):3d})")
    print("\nExclusion reasons (not usable as WAF payload tests):")
    for reason, cnt in exclusion_reasons.most_common():
        print(f"  {reason:42s}: {cnt:4d}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
