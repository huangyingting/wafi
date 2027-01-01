#!/usr/bin/env bash
# The WAF detection regression check (docs/benchmarks/evaluation.md, "The
# detection regression check"): the gateway's default rule set (the CRS
# with the semantic rules, assembled and tuned as a reverse-proxy site with
# the default security policy gets them) over wafi-datasets' validation
# slices and the zero-shot CVE slices, in process, compared with
# scripts/waf/baseline.json.
#
# It never reads a locked_holdout record (the dataset's holdout rule): only
# val, eval_temporal and api_security slices, and of the API security CVEs
# cves_api_security_temporal (cves_api_security holds 944 records the
# dataset assigns to locked_holdout). regression.py refuses any measured
# line whose eval_split is locked_holdout.
#
#   [WAFI_DATASETS_DIR=<artifacts>] scripts/waf/regression.sh [--fetch]
#       [--revision REV] [--update] [--bin PATH] [--out DIR] [--threads N]
#       [--crs DIR] [--totals SPLIT]
#
#   WAFI_DATASETS_DIR  wafi-datasets' artifacts directory, holding
#              02_splits/<split>/<slice>.jsonl.zst and 02_splits/manifest.json
#              (`wafi-ds pull-hf --what splits`, or --fetch); its
#              manifests/latest.lock.json, if there, names the snapshot.
#              With --fetch, default ~/.cache/wafi-datasets/<revision>
#   --fetch    download the slices this check reads (about 300 MB) from the
#              public Hugging Face dataset huangyingting/wafi-datasets at
#              the revision the baseline was measured on (baseline.json's
#              dataset.hf_revision), into WAFI_DATASETS_DIR; files already
#              there with the right SHA-256 are kept. Every file is then
#              checked against the splits' manifest and the baseline
#   --revision the dataset revision (a commit of the Hugging Face dataset
#              repository) to fetch instead, with --update: adopting a new
#              snapshot
#   --update   rewrite the baseline with this run's numbers (an intended
#              change in detection, or a new snapshot); commit it
#   --bin      a built waf_verdicts example (e.g. fetched from the build
#              VM); default: build it with cargo
#   --out      where the per-request lines and metrics.json go; default
#              ~/wafi-work/reports/waf-regression/<date>-<commit>
#   --crs      the CRS directory; default third_party/coreruleset
#   --totals   instead of the check: one split's detection and
#              false-positive rates (its attacks_in_scope, benign_hard and
#              benign_full slices, at the baseline's revision), printed as
#              a Markdown table of counts and rates. Nothing is compared,
#              the per-request lines are deleted (no request is kept), and
#              --out defaults to a temporary directory. For a release's
#              numbers on locked_holdout (docs/benchmarks/evaluation.md,
#              "Holdout rule"; .github/workflows/release.yml runs it once
#              per release); that split needs a clean, committed tree
#
# Exit status: 0 within tolerance (or --update, or --totals), 1 a
# regression, 2 the data differ from the baseline's, or an error. Never
# commit the data or the per-request lines.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
UPDATE='' BIN='' OUT='' THREADS=$(nproc) CRS=$REPO/third_party/coreruleset FETCH='' REV='' TOTALS=''
HF=https://huggingface.co/datasets/huangyingting/wafi-datasets/resolve
while [ $# -gt 0 ]; do
  case $1 in
    --fetch) FETCH=1; shift ;;
    --revision) REV=$2; shift 2 ;;
    --update) UPDATE=--update; shift ;;
    --bin) BIN=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --threads) THREADS=$2; shift 2 ;;
    --crs) CRS=$2; shift 2 ;;
    --totals) TOTALS=$2; shift 2 ;;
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
if [ -n "$TOTALS" ]; then
  [[ $TOTALS =~ ^[a-z_]+$ ]] || { echo "--totals: not a split name: $TOTALS" >&2; exit 2; }
  [ -z "$UPDATE" ] || { echo "--totals compares nothing: no --update" >&2; exit 2; }
  if [ "$TOTALS" = locked_holdout ] && [[ $COMMIT == *-dirty || $COMMIT == unknown ]]; then
    echo "locked_holdout numbers must name a commit: commit first (tree: $COMMIT)" >&2
    exit 2
  fi
  # Totals only: the per-request lines go to a directory of their own,
  # removed at the end.
  [ -n "$OUT" ] || { OUT=$(mktemp -d); trap 'rm -rf "$OUT"' EXIT; }
  SLICES=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import regression
print(" ".join(f"{sys.argv[2]}/{s}" for s, _ in regression.TOTAL_SLICES))' "$HERE" "$TOTALS") || exit 2
else
  # The slices regression.py measures (its SLICES), as <split>/<slice>.
  SLICES=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import regression
print(" ".join(f"{a}/{b}" for a, b, _ in regression.SLICES))' "$HERE") || exit 2
fi
OUT=${OUT:-$HOME/wafi-work/reports/waf-regression/$(date -u +%Y%m%d-%H%M)-$COMMIT}

# 0. The data: fetched at the baseline's revision (or --revision), or
# where WAFI_DATASETS_DIR says.
DS=''
if [ -n "$FETCH" ]; then
  if [ -z "$REV" ]; then
    REV=$(python3 -I -c 'import json, sys
print(json.load(open(sys.argv[1]))["dataset"].get("hf_revision") or "")' "$HERE/baseline.json") || exit 2
    [ -n "$REV" ] || { echo "baseline.json names no hf_revision: give --revision" >&2; exit 2; }
  fi
  [[ $REV =~ ^[0-9a-f]{40}$ ]] || { echo "--revision must be a full commit id" >&2; exit 2; }
  DS=${WAFI_DATASETS_DIR:-$HOME/.cache/wafi-datasets/$REV}
  get() { # <path in the dataset repository> <local path>
    mkdir -p "$(dirname "$2")"
    if ! curl -fsSL --retry 3 -o "$2.part" "$HF/$REV/$1"; then
      echo "could not fetch $1 at revision $REV" >&2
      exit 2
    fi
    mv "$2.part" "$2"
  }
  get splits/manifest.json "$DS/02_splits/manifest.json"
  get manifests/latest.lock.json "$DS/manifests/latest.lock.json"
  # The slices whose file is missing or differs from the manifest.
  # shellcheck disable=SC2086 # one slice a word
  stale=$(python3 -I - "$DS/02_splits" $SLICES <<'PY'
import hashlib, json, pathlib, sys
sp = pathlib.Path(sys.argv[1])
man = json.loads((sp / "manifest.json").read_text())
for name in sys.argv[2:]:
    f = man["files"].get(name)
    if f is None:
        sys.exit(f"{name}: not in manifest.json")
    path = sp / f["file"]
    if path.is_file():
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() == f["sha256"]:
            continue
    print(f["file"])
PY
) || exit 2
  for f in $stale; do get "splits/$f" "$DS/02_splits/$f"; done
  echo "data: $DS (revision $REV)" >&2
fi
DS=${DS:-${WAFI_DATASETS_DIR:?set WAFI_DATASETS_DIR to the wafi-datasets artifacts directory, or use --fetch}}
SP=$DS/02_splits

# 1. The slices, checked against the splits' manifest and (unless
# --update or --totals) the data the baseline was measured on.
BASELINE=$HERE/baseline.json
[ -n "$UPDATE$TOTALS" ] && BASELINE=none
# shellcheck disable=SC2086 # one slice a word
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
# waf_verdicts stops on locked_holdout data unless told this is a release's
# totals.
HOLDOUT=()
if [ "$TOTALS" = locked_holdout ]; then HOLDOUT=(--holdout); fi
start=$(date +%s)
for s in $SLICES; do
  "$BIN" --crs "$CRS" --threads "$THREADS" "${HOLDOUT[@]}" --eval "$SP/$s.jsonl.zst" > "$OUT/${s/\//__}.jsonl" ||
    { echo "waf_verdicts failed on $s" >&2; exit 2; }
done
echo "measured in $(($(date +%s) - start)) s: $OUT" >&2

# 3. The rates: one split's totals, or against the baseline.
CRS_VERSION=$(sed -n '1s/^OWASP CRS \(v[^:]*\):.*/\1/p' "$CRS/VERSION" 2>/dev/null || true)
if [ -n "$TOTALS" ]; then
  SNAPSHOT=$(python3 -I -c 'import json, sys
print(json.load(open(sys.argv[1])).get("snapshot_id") or "")' "$DS/manifests/latest.lock.json" 2>/dev/null || true)
  status=0
  python3 -I "$HERE/regression.py" totals "$OUT" --splits "$SP" --split "$TOTALS" --commit "$COMMIT" \
    ${REV:+--revision "$REV"} ${SNAPSHOT:+--snapshot "$SNAPSHOT"} ${CRS_VERSION:+--crs-version "$CRS_VERSION"} ||
    status=$?
  rm -f "$OUT"/*.jsonl
  exit $status
fi
python3 -I "$HERE/regression.py" check "$OUT" --manifest "$SP/manifest.json" \
  --lock "$DS/manifests/latest.lock.json" --commit "$COMMIT" ${REV:+--revision "$REV"} \
  --crs-version "$CRS_VERSION" $UPDATE
