#!/usr/bin/env bash
# The external suites (wafi-datasets "Track A": BlazeHTTP, HttpParamsDataset,
# the CVE proofs of concept) through a given wafi-gateway binary, replayed and
# scored by wafi-datasets' own harness (`wafi-ds benchmark replay`, its
# wafi-crs+semantic engine: CRS 4.32.0 at PL1 with the semantic rules,
# blocking). Once with the harness's sample sizes (comparable with its
# leaderboard), once with every request. Runs on one machine: gateway,
# backend and sender on localhost. Needs python3-yaml, zstd, git, curl.
# The CVE suite's requests are scripts/eval/lib/attackset.py's (`build cve`).
#
#   [DS_REV=commit] [SUITES="wafi_cve_pocs ..."] wafids.sh <wafi-gateway> <out dir>
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
GW=$(realpath "${1:?usage: wafids.sh <wafi-gateway> <out dir>}")
OUT=$(realpath -m "${2:?usage: wafids.sh <wafi-gateway> <out dir>}")
DS_REV=${DS_REV:-9f922e5168119d645ea07a1200991b6c1446556b}
work=$(mktemp -d)
mkdir -p "$work/driver" "$work/raw" "$work/data" "$OUT"
git clone -q https://github.com/huangyingting/wafi-datasets "$work/ds"
git -C "$work/ds" checkout -q "$DS_REV"
python3 -I "$HERE/../lib/attackset.py" build cve "$work/cve.jsonl"
cat > "$work/driver/run.py" <<'PY'
import json, os, pathlib, subprocess, sys
ds, raw, data, out, gw, cve = (pathlib.Path(a) for a in sys.argv[1:7])
sys.path.insert(0, str(ds / "src"))
from wafi_datasets.core.registry import load_registry
from wafi_datasets.generators import get_generator
from wafi_datasets.pipeline.fetch import run_fetch
from wafi_datasets.pipeline.replay import DummyBackendServer, replay_suite, verify_engine_fairness

cfg = load_registry(repo_root=ds, raw_root_override=raw, data_root_override=data)
for r in run_fetch(cfg, sources=["blazehttp", "attackset_httpparams", "attackset_csic2010"]):
    print("fetch", json.dumps(r)[:300], flush=True)
dest = data / "05_benchmarks" / "wafi_cve_pocs.jsonl.zst"
dest.parent.mkdir(parents=True, exist_ok=True)
generator = get_generator("wafi_cve_pocs")
generator.spec_path = cve
print("cve set", json.dumps(generator.write_canonical(dest))[:300], flush=True)

env = dict(os.environ, WAFI_GATEWAY_BIN=str(gw))
runner = ds / "benchmarks" / "engines" / "wafi_waf.sh"
engine = "wafi-crs+semantic"
version = os.environ.get("GW_VERSION", gw.parent.parent.name)
with DummyBackendServer(host="127.0.0.1", port=18080):
    for full in (False, True):
        name = "full" if full else "sample"
        for suite in os.environ.get("SUITES", "wafi_cve_pocs httpparams blazehttp").split():
            if full and suite == "wafi_cve_pocs":
                continue
            work = ds.parent / "gateway"
            subprocess.run(["bash", str(runner), "start", engine, str(work)], check=True, env=env)
            try:
                gate = verify_engine_fairness("127.0.0.1", 18081, wait_ready_sec=60, rewrite_host="bench.test")
                if not gate["passed"]:
                    sys.exit(f"fairness gate failed: {json.dumps(gate)}")
                res = replay_suite(cfg, engine=engine, suite_name=suite, port=18081, full=full,
                                   engine_version=version,
                                   verdicts_out=out / f"{suite}__{name}.verdicts.jsonl.zst")
            finally:
                subprocess.run(["bash", str(runner), "stop", engine, str(work)], env=env)
                log = (work / "wafi.log").read_text(errors="replace")
                print("gateway log: panics", log.count("panicked"), "lines", log.count("\n"), flush=True)
            (out / f"{suite}__{name}.json").write_text(json.dumps(res, indent=1) + "\n")
            a, b = res["attacks"], res["benign"]
            print(f"RESULT {suite} {name} n={res['sampled_records']}/{res['total_available_records']} "
                  f"attacks={a['total']} tpr403={a['waf_tpr_pct']} verbatim={a['verbatim_tpr_pct']} "
                  f"benign={b['total']} fpr403={b['waf_fpr_pct']} verbatim={b['verbatim_fpr_pct']} "
                  f"conn_errors={res['conn_errors']} baseline={res['baseline_fingerprint']}", flush=True)
PY
python3 -I "$work/driver/run.py" "$work/ds" "$work/raw" "$work/data" "$OUT" "$GW" "$work/cve.jsonl"
