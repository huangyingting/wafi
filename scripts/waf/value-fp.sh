#!/usr/bin/env bash
# False-positive rates per benign source on a wafi-datasets value-level
# release (scripts/waf/value_fp.py, docs/benchmarks/evaluation.md, "Benign
# values per source"), on the gateway's default WAF. Downloads the release's
# val values (never another split) at a pinned revision and SHA-256, and a
# pinned pyarrow wheel to read them; run it on a build machine:
#
#   scripts/dev/machine run --class build --results value-fp -- \
#     scripts/waf/value-fp.sh value-fp
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT=${1:?usage: value-fp.sh <out dir>}
# wafi-datasets v3.4 (tag v3.4-r2): versions/v3.4/val-00000.parquet.
REV=4e17adedbd23883f468c4ada9f41cd4a4904d444
SHA=b13f35f0e0e0604ba181062d56a6fb8c2aa8b3577befe309e7d20c601407e4c2
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

py=$(python3 -I -c 'import sys; print(f"cp{sys.version_info[0]}{sys.version_info[1]}")')
case $py-$(uname -m) in
  cp312-x86_64) wheel=13/95/aec81f781c75cd10554dc17a25849c720d54feafb6f7847690478dcf5ef8/pyarrow-22.0.0-cp312-cp312-manylinux_2_28_x86_64.whl
    wsha=c6c791b09c57ed76a18b03f2631753a4960eefbbca80f846da8baefc6491fcfe ;;
  cp313-x86_64) wheel=1b/8b/5362443737a5307a7b67c1017c42cd104213189b4970bf607e05faf9c525/pyarrow-22.0.0-cp313-cp313-manylinux_2_28_x86_64.whl
    wsha=e0a15757fccb38c410947df156f9749ae4a3c89b2393741a50521f39a8cf202a ;;
  *) echo "no pyarrow wheel pinned for $py on $(uname -m)" >&2; exit 2 ;;
esac
curl -fsSL --retry 3 -o "$TMP/pyarrow.whl" "https://files.pythonhosted.org/packages/$wheel"
curl -fsSL --retry 3 -o "$TMP/val.parquet" \
  "https://huggingface.co/datasets/huangyingting/wafi-datasets/resolve/$REV/versions/v3.4/val-00000.parquet"
printf '%s  %s\n%s  %s\n' "$wsha" "$TMP/pyarrow.whl" "$SHA" "$TMP/val.parquet" | sha256sum -c - >/dev/null
python3 -I -m zipfile -e "$TMP/pyarrow.whl" "$TMP/site" >/dev/null

(cd "$REPO" && cargo build -q --release -p wafi-core --example waf_verdicts)
BIN=${CARGO_TARGET_DIR:-$REPO/target}/release/examples/waf_verdicts
mkdir -p "$OUT"
# The requests are kept beside the verdicts, to read a refused one.
# -I ignores PYTHONPATH: the wheel is added to the path by hand.
python3 -I -c 'import sys; sys.path[:0] = [sys.argv[1], sys.argv[2]]; import value_fp
value_fp.requests(sys.argv[3], sys.argv[4])' "$TMP/site" "$HERE" "$TMP/val.parquet" "$OUT/requests.jsonl"
"$BIN" --crs "$REPO/third_party/coreruleset" --threads "$(nproc)" --eval "$OUT/requests.jsonl" >"$OUT/verdicts.jsonl"
python3 -I "$HERE/value_fp.py" report "$OUT/verdicts.jsonl" | tee "$OUT/report.md"
