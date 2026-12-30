#!/usr/bin/env bash
# The WAF detection regression check (docs/benchmarks/evaluation.md, "The
# detection regression check"): the gateway's default rule set (the CRS
# with the semantic rules, assembled and tuned as a reverse-proxy site with
# the default security policy gets them) over wafi-datasets' validation
# slices and the zero-shot CVE slices, in process, compared with
# scripts/waf/baseline.json.
#
#   WAFI_DATASETS_DIR=<artifacts> scripts/waf/regression.sh
#       [--update] [--bin PATH] [--out DIR] [--threads N] [--crs DIR]
#
#   WAFI_DATASETS_DIR  wafi-datasets' artifacts directory, holding
#              02_splits/<split>/<slice>.jsonl.zst and 02_splits/manifest.json
#              (`wafi-ds pull-hf --what splits`); its
#              manifests/latest.lock.json, if there, names the snapshot
#   --update   rewrite the baseline with this run's numbers (an intended
#              change in detection, or a new snapshot); commit it
#   --bin      a built waf_verdicts example (e.g. fetched from the build
#              VM); default: build it with cargo
#   --out      where the per-request lines and metrics.json go; default
#              ~/wafi-work/reports/waf-regression/<date>-<commit>
#   --crs      the CRS directory; default third_party/coreruleset
#
# Exit status: 0 within tolerance (or --update), 1 a regression, 2 the data
# differ from the baseline's, or an error. Never commit the data or the
# per-request lines.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
DS=${WAFI_DATASETS_DIR:?set WAFI_DATASETS_DIR to the wafi-datasets artifacts directory}
UPDATE='' BIN='' OUT='' THREADS=$(nproc) CRS=$REPO/third_party/coreruleset
while [ $# -gt 0 ]; do
  case $1 in
    --update) UPDATE=--update; shift ;;
    --bin) BIN=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --threads) THREADS=$2; shift 2 ;;
    --crs) CRS=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
# COMMIT may be given for a copy of the tree without .git (the build VM's).
if [ -z "${COMMIT:-}" ]; then
  COMMIT=$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)
  if [ -n "$(git -C "$REPO" status --porcelain --untracked-files=no 2>/dev/null | head -1)" ]; then
    COMMIT="$COMMIT-dirty"
  fi
fi
OUT=${OUT:-$HOME/wafi-work/reports/waf-regression/$(date -u +%Y%m%d-%H%M)-$COMMIT}
SP=$DS/02_splits
# The slices regression.py measures (its SLICES), as <split>/<slice>.
SLICES=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import regression
print(" ".join(f"{a}/{b}" for a, b, _ in regression.SLICES))' "$HERE") || exit 2

# 1. The slices, checked against the splits' manifest and (unless
# --update) the data the baseline was measured on.
BASELINE=$HERE/baseline.json
[ -n "$UPDATE" ] && BASELINE=none
python3 -I - "$SP" "$BASELINE" $SLICES <<'EOF' || exit 2
import hashlib, json, pathlib, sys
sp = pathlib.Path(sys.argv[1])
man = json.loads((sp / "manifest.json").read_text())
base = pathlib.Path(sys.argv[2])
base = json.loads(base.read_text())["dataset"] if base.is_file() else None  # "none": --update
for name in sys.argv[3:]:
    f = man["files"].get(name)
    if f is None:
        sys.exit(f"{name}: not in manifest.json")
    if base and base["slices"].get(name, {}).get("sha256") != f["sha256"]:
        sys.exit(f"{name} differs from the baseline's data (snapshot {base.get('snapshot')}): "
                 "rates on other data are not comparable; measure a new baseline with --update")
    h = hashlib.sha256()
    with open(sp / f["file"], "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != f["sha256"]:
        sys.exit(f"{f['file']}: sha256 differs from manifest.json")
EOF

# 2. The measurement.
if [ -z "$BIN" ]; then
  (cd "$REPO" && cargo build -q --release -p wafi-core --example waf_verdicts) || exit 2
  BIN=${CARGO_TARGET_DIR:-$REPO/target}/release/examples/waf_verdicts
fi
mkdir -p "$OUT"
start=$(date +%s)
for s in $SLICES; do
  "$BIN" --crs "$CRS" --threads "$THREADS" --eval "$SP/$s.jsonl.zst" > "$OUT/${s/\//__}.jsonl" ||
    { echo "waf_verdicts failed on $s" >&2; exit 2; }
done
echo "measured in $(($(date +%s) - start)) s: $OUT" >&2

# 3. The rates, against the baseline.
python3 -I "$HERE/regression.py" check "$OUT" --manifest "$SP/manifest.json" \
  --lock "$DS/manifests/latest.lock.json" --commit "$COMMIT" \
  --crs-version "$(sed -n '1s/^OWASP CRS \(v[^:]*\):.*/\1/p' "$CRS/VERSION" 2>/dev/null)" $UPDATE
