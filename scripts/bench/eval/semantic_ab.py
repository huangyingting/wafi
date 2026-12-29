#!/usr/bin/env python3
"""In-process A/B evaluation and regression-test exporter for wafi-semantic.

Complements the three-VM Azure rig (`semantic.sh`, `datasets.sh`, `verdicts.sh`)
with a fast local feedback loop (no VM required) covering:

  ab          Compare WAF profiles (`crs`, `semantic`, `semantic-decode`,
              `crs+semantic`, `libinjection`) across `mix` (production mixed
              traffic with configurable --attack-share, e.g. 0.10), `cve`,
              `payloads`, `csic` (--csic-sample 0 = all 61,065 requests),
              `httpparams`, `blazehttp`, and optional held-out `openappsec`.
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
import resource
import shutil
import subprocess
import sys
import tempfile
import time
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
SUPPORTED_SETS = ("mix", "cve", "payloads", "csic", "httpparams", "blazehttp", "openappsec")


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


def prepare_dataset(
    name: str, args, work_dir: pathlib.Path
) -> tuple[list[pathlib.Path], dict[str, dict]]:
    """Return (list of raw .req file paths, metadata keyed by path string)."""
    req_dir = work_dir / "reqs" / name
    meta: dict[str, dict] = {}
    files: list[pathlib.Path] = []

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
            files.append(p)
            meta[str(p)] = {
                "id": f"blazehttp-{p.stem}",
                "set": "blazehttp",
                "class": "blazehttp",
                "position": "-",
                "label": label,
                "raw_path": str(p),
            }
        return files, meta

    if name == "openappsec":
        zpath = pathlib.Path(args.openappsec_zip).expanduser()
        if not zpath.exists():
            sys.exit(f"openappsec zip not found at {zpath}; pass --openappsec-zip")
        req_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(zpath) as zf:
            idx = 0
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
                    p = req_dir / f"{idx:06d}.req"
                    p.write_bytes(raw)
                    files.append(p)
                    meta[str(p)] = {
                        "id": f"openappsec-{cls}-{idx}",
                        "set": "openappsec",
                        "class": cls,
                        "position": "-",
                        "label": "attack",
                        "raw_path": str(p),
                    }
                    idx += 1
        return files, meta

    req_dir.mkdir(parents=True, exist_ok=True)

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
            p = req_dir / f"{i:06d}.req"
            p.write_bytes(raw)
            is_attack = r["kind"] == "attack"
            files.append(p)
            meta[str(p)] = {
                "id": f"mix-{i:06d}",
                "set": "mix",
                "class": r.get("cls", r["kind"]),
                "position": r.get("where", r["kind"]),
                "label": "attack" if is_attack else "benign",
                "method": r["method"],
                "raw_path": str(p),
            }
        return files, meta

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

    for i, line in enumerate(set_jsonl.read_text().splitlines()):
        r = json.loads(line)
        body_b = r.get("body", "").encode("latin-1", "replace")
        raw = format_raw_request(r["method"], r["path"], r.get("headers", []), body_b)
        p = req_dir / f"{i:06d}.req"
        p.write_bytes(raw)
        files.append(p)
        meta[str(p)] = {
            "id": r["id"],
            "set": r["set"],
            "class": r["class"],
            "position": r.get("position", "-"),
            "label": r["label"],
            "method": r["method"],
            "raw_path": str(p),
        }
    return files, meta


def run_replay_parallel(
    replay_bin: pathlib.Path,
    conf_path: pathlib.Path,
    files: list[pathlib.Path],
    threads: int,
) -> tuple[dict[str, tuple[bool, list[str]]], float, int]:
    """Replay `files` across `threads` worker batches; return (verdicts, wall_s, peak_rss_kib)."""
    if not files:
        return {}, 0.0, 0
    chunk_size = max(1, min(1500, (len(files) + threads * 2 - 1) // (threads * 2)))
    chunks = [files[i : i + chunk_size] for i in range(0, len(files), chunk_size)]

    has_gnu_time = pathlib.Path("/usr/bin/time").exists()

    def run_chunk(batch: list[pathlib.Path]) -> tuple[list[str], int]:
        if has_gnu_time:
            with tempfile.NamedTemporaryFile(mode="r", prefix="wafi-rss-", delete=False) as tf:
                rss_file = tf.name
            try:
                proc = subprocess.run(
                    ["/usr/bin/time", "-f", "%M", "-o", rss_file, str(replay_bin), str(conf_path), *(str(p) for p in batch)],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                rss_txt = pathlib.Path(rss_file).read_text().strip()
                rss_kib = int(rss_txt.splitlines()[-1]) if rss_txt else 0
            finally:
                pathlib.Path(rss_file).unlink(missing_ok=True)
            return proc.stdout.splitlines(), rss_kib
        proc = subprocess.run(
            [str(replay_bin), str(conf_path), *(str(p) for p in batch)],
            check=True,
            capture_output=True,
            text=True,
        )
        return proc.stdout.splitlines(), 0

    t0 = time.monotonic()
    verdicts: dict[str, tuple[bool, list[str]]] = {}
    peak_rss_kib = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        for lines, rss_kib in ex.map(run_chunk, chunks):
            if rss_kib > peak_rss_kib:
                peak_rss_kib = rss_kib
            for ln in lines:
                cols = ln.split("\t")
                if len(cols) < 4:
                    continue
                blocked = cols[0] == "1"
                rules = [r for r in cols[2].split(",") if r]
                verdicts[cols[3]] = (blocked, rules)
    wall_s = time.monotonic() - t0
    if peak_rss_kib == 0:
        peak_rss_kib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return verdicts, wall_s, peak_rss_kib


def cmd_ab(args) -> None:
    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    sets = [s.strip() for s in args.sets.split(",") if s.strip()]
    for p in profiles:
        if p not in SUPPORTED_PROFILES:
            sys.exit(f"unknown profile {p!r}; choose from {', '.join(SUPPORTED_PROFILES)}")
    for s in sets:
        if s not in SUPPORTED_SETS:
            sys.exit(f"unknown set {s!r}; choose from {', '.join(SUPPORTED_SETS)}")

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
            print(f"[{sname}] preparing dataset...", file=sys.stderr)
            files, meta = prepare_dataset(sname, args, work_dir)
            for prof in profiles:
                verdicts, wall_s, peak_rss_kib = run_replay_parallel(
                    replay_bin, profile_confs[prof], files, args.threads
                )
                atk_n = atk_blk = ben_n = ben_blk = 0
                ben_non_method_blk = 0
                by_class: dict[str, dict[str, int]] = collections.defaultdict(
                    lambda: {"atk_n": 0, "atk_blk": 0, "ben_n": 0, "ben_blk": 0}
                )
                vpath = verdict_dir / f"{prof}-{sname}.jsonl"
                with vpath.open("w") as vf:
                    for fp in files:
                        key = str(fp)
                        m = meta[key]
                        blocked, rules = verdicts.get(key, (False, []))
                        cls = m["class"]
                        if m["label"] == "attack":
                            atk_n += 1
                            by_class[cls]["atk_n"] += 1
                            if blocked:
                                atk_blk += 1
                                by_class[cls]["atk_blk"] += 1
                        else:
                            ben_n += 1
                            by_class[cls]["ben_n"] += 1
                            if blocked:
                                ben_blk += 1
                                by_class[cls]["ben_blk"] += 1
                                # Track CRS default PUT/DELETE method-policy refusals separately for mix.
                                if not (sname == "mix" and m.get("method") in ("PUT", "DELETE") and rules == ["911100"]):
                                    ben_non_method_blk += 1
                        method, path, headers, body = parse_raw_http(fp.read_bytes())
                        rec = {
                            "id": m["id"],
                            "set": sname,
                            "profile": prof,
                            "class": cls,
                            "position": m["position"],
                            "label": m["label"],
                            "blocked": blocked,
                            "rules": rules,
                            "method": method,
                            "path": path,
                            "headers": headers,
                            "body": body if len(body) <= 8192 else body[:8192],
                            "body_truncated": len(body) > 8192,
                        }
                        vf.write(json.dumps(rec, ensure_ascii=False) + "\n")

                n_total = len(files)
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
                    "benign_blocked_excl_method": ben_non_method_blk,
                    "fp_pct": round(100.0 * ben_blk / ben_n, 3) if ben_n else None,
                    "wall_s": round(wall_s, 3),
                    "req_per_s": round(n_total / wall_s, 1) if wall_s > 0 else 0.0,
                    "peak_rss_kib": peak_rss_kib,
                    "by_class": dict(by_class),
                }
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
            fp_s = f"{r['benign_blocked']}/{r['benign_total']} ({r['fp_pct']:.2f}%)" if r["benign_total"] else "-"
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
