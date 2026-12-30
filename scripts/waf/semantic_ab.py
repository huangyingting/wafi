#!/usr/bin/env python3
"""In-process A/B evaluation and regression-test exporter for wafi-semantic.

Complements the three-VM Azure rig (`semantic-ab.sh`, `datasets.sh`, `verdicts.sh`)
with a fast local feedback loop (no VM required) covering:

  ab          Compare WAF profiles (`crs`, `semantic`, `semantic-decode`,
              `crs+semantic`, `libinjection`) across `mix` (production mixed
              traffic with configurable --attack-share, e.g. 0.10), `cve`,
              `payloads`, `csic` (--csic-sample 0 = all 61,065 requests),
              `httpparams`, `blazehttp`, and the wafi-datasets slices
              `ds-<split>-<slice>` ($WAFI_DATASETS_DIR/02_splits/<split>/
              <slice>.jsonl.zst, e.g. `ds-val-attacks_in_scope`;
              locked_holdout only with --holdout, under docs/benchmarks/evaluation.md's
              rule).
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
import json
import os
import pathlib
import resource
import struct
import subprocess
import sys
import tempfile
import threading
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
EVAL_LIB = REPO_ROOT / "scripts/eval/lib"
SEMANTIC_RULES = REPO_ROOT / "crates/wafi-core/waf/semantic.conf"
CRS_SEMANTIC = REPO_ROOT / "crates/wafi-core/waf/crs-semantic.conf"
HOLDOUT_USES = REPO_ROOT / "docs/benchmarks/locked-holdout-uses.log"
DEFAULT_CRS_DIR = REPO_ROOT / "crates/wafi-modsec/test-rules/crs"
DEFAULT_UNICODE_MAP = REPO_ROOT / "crates/wafi-modsec/tests/data/unicode.mapping"
DEFAULT_REPLAY = REPO_ROOT / "target/release/examples/replay_raw"

MP_HEAD = (
    '------WebKitFormBoundaryMix7a\r\nContent-Disposition: form-data; name="file"; '
    'filename="photo.jpg"\r\nContent-Type: image/jpeg\r\n\r\n'
)
MP_TAIL = "\r\n------WebKitFormBoundaryMix7a--\r\n"

SUPPORTED_PROFILES = ("crs", "semantic", "semantic-decode", "crs+semantic", "libinjection")
DS_SPLITS = ("train", "val", "locked_holdout", "eval_temporal", "api_security")
DS_SLICES = ("attacks_in_scope", "attacks_out_of_scope", "benign_hard", "benign_full",
             "benign_hard_api", "benign_hard_cookies", "benign_hard_prose",
             "cves_api_security", "cves_api_security_temporal")
SUPPORTED_SETS = (
    "mix",
    "cve",
    "payloads",
    "csic",
    "httpparams",
    "blazehttp",
)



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
        if not setup.exists():
            setup = crs_dir / "crs-setup.conf.example"
        rules_glob = crs_dir / "rules" / "*.conf"
        if not setup.exists():
            sys.exit(f"CRS setup not found at {setup}; pass --crs-dir")
        lines.append(f"Include {setup}")
        if profile == "crs":
            lines.append(f"Include {rules_glob}")
        else:
            # As the gateway does: how the two decide together before the
            # CRS rules, the semantic rules before CRS's REQUEST-949.
            lines.append(f"Include {CRS_SEMANTIC}")
            rules = sorted(rules_glob.parent.glob("*.conf"))
            before = [f for f in rules if f.name < "REQUEST-949"]
            lines += [f"Include {f}" for f in before]
            lines.append(f"Include {SEMANTIC_RULES}")
            lines += [f"Include {f}" for f in rules[len(before):]]
    if profile == "semantic":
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
    elif profile not in ("crs", "crs+semantic"):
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


def iter_ds_jsonl_zst(zst_path: pathlib.Path, sname: str):
    """Stream `(req_id, raw_bytes, meta)` from a wafi-datasets split (Canonical HTTP v3)."""
    proc = subprocess.Popen(
        ["zstd", "-dc", str(zst_path)],
        stdout=subprocess.PIPE,
        bufsize=1 << 20,
    )
    assert proc.stdout is not None
    try:
        for line in proc.stdout:
            rec = json.loads(line)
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
            if rec.get("cve_id"):
                meta["cve_id"] = rec["cve_id"]
            yield rec["id"], raw, meta
    finally:
        proc.stdout.close()
        proc.wait()


def ds_slice(name: str) -> tuple[str, str] | None:
    """`ds-<split>-<slice>` -> (split, slice), else None."""
    if not name.startswith("ds-"):
        return None
    split, _, slc = name[len("ds-"):].partition("-")
    if split in DS_SPLITS and slc in DS_SLICES:
        return split, slc
    return None


def datasets_dir(args) -> pathlib.Path:
    if not args.datasets_dir:
        sys.exit("ds-* sets need WAFI_DATASETS_DIR or --datasets-dir (wafi-datasets' artifacts directory)")
    return pathlib.Path(args.datasets_dir).expanduser()


def iter_dataset(name: str, args, work_dir: pathlib.Path):
    """Yield `(req_id, raw_bytes, meta_dict)` tuples without creating temp `.req` files."""
    ds = ds_slice(name)
    if ds:
        path = datasets_dir(args) / "02_splits" / ds[0] / f"{ds[1]}.jsonl.zst"
        if not path.exists():
            sys.exit(f"{path} not found (wafi-ds pull-hf --what splits)")
        yield from iter_ds_jsonl_zst(path, name)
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

    if name == "mix":
        mix_dir = work_dir / "mix"
        subprocess.run(
            [
                sys.executable,
                "-I",
                str(EVAL_LIB / "mix.py"),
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
        subprocess.run([sys.executable, "-I", str(EVAL_LIB / "attackset.py"), "fetch", str(data_dir)], check=True)

    set_jsonl = work_dir / f"set-{name}.jsonl"
    if name == "cve":
        cmd = [sys.executable, "-I", str(EVAL_LIB / "attackset.py"), "build", "cve", str(set_jsonl)]
    elif name == "payloads":
        cmd = [
            sys.executable, "-I", str(EVAL_LIB / "attackset.py"),
            "build", "payloads", str(data_dir), str(set_jsonl),
            "--per-class", str(args.per_class), "--seed", str(args.seed),
        ]
    elif name == "csic":
        # --csic-sample 0 means ALL 36,000 normal + 25,065 anomalous requests.
        sample = args.csic_sample if args.csic_sample > 0 else 100_000
        cmd = [
            sys.executable, "-I", str(EVAL_LIB / "attackset.py"),
            "build", "csic", str(data_dir), str(set_jsonl),
            "--sample", str(sample), "--seed", str(args.seed),
        ]
    elif name == "httpparams":
        cmd = [sys.executable, "-I", str(EVAL_LIB / "attackset.py"), "build", "httpparams", str(data_dir), str(set_jsonl)]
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
        ds = ds_slice(s)
        if ds is None and s not in SUPPORTED_SETS:
            sys.exit(f"unknown set {s!r}; choose from {', '.join(SUPPORTED_SETS)}, ds-<split>-<slice>")
        # api_security/cves_api_security mixes eval_temporal records with
        # locked_holdout ones (944 of 1,625 in v2.1): it counts as holdout.
        if ds and (ds[0] == "locked_holdout" or ds == ("api_security", "cves_api_security")):
            if not args.holdout:
                sys.exit(f"{s}: locked_holdout gives a release's final numbers only; pass --holdout '<reason>'")
            stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            with HOLDOUT_USES.open("a") as f:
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
            # stream the wafi-datasets slices directly from disk.
            stream_from_disk = ds_slice(sname) is not None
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
    lines = ["// Generated by scripts/waf/semantic_ab.py export-ftw --format rust"]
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
    p_ab.add_argument("--datasets-dir", default=os.environ.get("WAFI_DATASETS_DIR", ""),
                      help="wafi-datasets' artifacts directory for the ds-<split>-<slice> sets "
                           "(default $WAFI_DATASETS_DIR)")
    p_ab.add_argument("--holdout", default="",
                      help="Allow ds-locked_holdout-* sets: the reason, logged in docs/benchmarks/locked-holdout-uses.log")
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
