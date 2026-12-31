#!/usr/bin/env bash
# The semantic engine's evaluation in one command (docs/waf/semantic-engine.md,
# docs/benchmarks/evaluation.md "Semantic engine evaluation", #160, #165) on the
# wafi-datasets splits: checks the slices against the splits' manifest, runs
# semantic_eval on each slice (with detect_request and, on attacks, the
# mutation set) and the shipped rule file (through wafi-modsec:
# semantic_ab.py) on the same slices, and prints the report every release
# quotes (semantic_report.py). The rule file through the gateway, A/B
# against CRS, is semantic-ab.sh.
#
#   WAFI_DATASETS_DIR=<artifacts> scripts/waf/semantic-eval.sh
#       [--splits val[,eval_temporal,train]] [--out DIR] [--threads N]
#       [--slices attacks_in_scope,benign_hard[,benign_full]]
#       [--holdout "<reason>"] [--no-decode] [--no-rules]
#
#   WAFI_DATASETS_DIR  wafi-datasets' artifacts directory, holding
#              02_splits/<split>/<slice>.jsonl.zst and 02_splits/manifest.json
#              (`wafi-ds pull-hf --what splits`); required
#   --splits   default val, the baseline (and threshold calibration);
#              eval_temporal holds unseen CVEs; train is for model training
#              and diagnosing misses only, never a baseline
#   --out      where the JSON reports and report.md go;
#              default ~/wafi-work/reports/semantic-eval/<date>-<commit>
#   --holdout  also run locked_holdout. Only for a release's final numbers,
#              from a clean tree; every use is appended to
#              docs/benchmarks/locked-holdout-uses.log (the rule: docs/benchmarks/evaluation.md).
#
# Never commit the data or the reports' samples.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
DS=${WAFI_DATASETS_DIR:?set WAFI_DATASETS_DIR to the wafi-datasets artifacts directory}
OUT='' THREADS=$(nproc) SPLITS=val SLICES=attacks_in_scope,benign_hard HOLDOUT=''
DECODE=--decode RULES=1
while [ $# -gt 0 ]; do
  case $1 in
    --splits) SPLITS=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --threads) THREADS=$2; shift 2 ;;
    --slices) SLICES=$2; shift 2 ;;
    --holdout) HOLDOUT=$2; shift 2 ;;
    --no-decode) DECODE=--no-decode; shift ;;
    --no-rules) RULES=0; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
for split in ${SPLITS//,/ }; do
  case $split in
    train | val | eval_temporal) ;;
    locked_holdout) echo "locked_holdout runs only with --holdout" >&2; exit 2 ;;
    *) echo "unknown split: $split" >&2; exit 2 ;;
  esac
done
# COMMIT may be given for a copy of the tree without .git (the build VM's).
if [ -z "${COMMIT:-}" ]; then
  COMMIT=$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)
  DIRTY=$(git -C "$REPO" status --porcelain --untracked-files=no 2>/dev/null | head -1)
  if [ -n "$DIRTY" ]; then COMMIT="$COMMIT-dirty"; fi
fi
DIRTY=${DIRTY:-}
OUT=${OUT:-$HOME/wafi-work/reports/semantic-eval/$(date -u +%Y%m%d-%H%M)-$COMMIT}
SP=$DS/02_splits
SPLITS=${SPLITS//,/ }
if [ -n "$HOLDOUT" ]; then
  if [ -n "$DIRTY" ]; then
    echo "--holdout needs a clean tree: locked_holdout numbers must name a commit" >&2
    exit 1
  fi
  SPLITS="$SPLITS locked_holdout"
fi

# 1. The slices, checked against the splits' manifest.
python3 -I - "$SP" "$SLICES" $SPLITS <<'EOF'
import hashlib, json, pathlib, sys
sp = pathlib.Path(sys.argv[1]); slices = sys.argv[2].split(","); splits = sys.argv[3:]
man = json.loads((sp / "manifest.json").read_text())
for split in splits:
    for slc in slices:
        f = man["files"].get(f"{split}/{slc}")
        if f is None:
            sys.exit(f"{split}/{slc}: not in manifest.json")
        h = hashlib.sha256()
        with open(sp / f["file"], "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() != f["sha256"]:
            sys.exit(f"{f['file']}: sha256 differs from manifest.json")
print("slices match manifest.json", file=sys.stderr)
EOF

# 2. The evaluator, and replay_raw for the rule file.
(cd "$REPO" && cargo build -q --release -p wafi-modsec --example semantic_eval --example replay_raw)
BIN=${CARGO_TARGET_DIR:-$REPO/target}/release/examples/semantic_eval

# 3. Each slice.
mkdir -p "$OUT"
for split in $SPLITS; do
  if [ "$split" = locked_holdout ]; then
    printf '%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$COMMIT" "$(whoami)@$(hostname)" "$HOLDOUT" \
      >> "$REPO/docs/benchmarks/locked-holdout-uses.log"
  fi
  for slice in ${SLICES//,/ }; do
    extra=(--detect-request)
    case $slice in attacks*) extra+=(--mutations) ;; esac
    # Nobody looks at locked_holdout records: aggregate counts only
    # (semantic_eval stops on them without --holdout, which keeps no sample).
    if [ "$split" = locked_holdout ]; then extra+=(--holdout); fi
    echo "== $split/$slice" >&2
    "$BIN" --eval "$SP/$split/$slice.jsonl.zst" $DECODE --threads "$THREADS" \
      "${extra[@]}" --json-out "$OUT/${split}_$slice.json" > "$OUT/${split}_$slice.txt"
  done
done

# 4. The shipped rule file on the same slices (a request counts when it is
# refused). semantic_ab.py logs its own locked_holdout use.
if [ "$RULES" = 1 ]; then
  sets=
  for split in $SPLITS; do
    for slice in ${SLICES//,/ }; do sets+=${sets:+,}ds-$split-$slice; done
  done
  echo "== rule file: $sets" >&2
  python3 -I "$HERE/semantic_ab.py" ab --profiles semantic --sets "$sets" \
    --datasets-dir "$DS" ${HOLDOUT:+--holdout "$HOLDOUT"} --threads "$THREADS" \
    --replay-bin "$(dirname "$BIN")/replay_raw" --out "$OUT/rules" > "$OUT/rules.txt"
  rm -f "$OUT"/rules/verdicts/*-ds-locked_holdout-*   # counts only (the locked_holdout rule)
fi

# 5. The report.
python3 -I "$HERE/semantic_report.py" "$OUT" --manifest "$SP/manifest.json" --commit "$COMMIT" \
  | tee "$OUT/report.md"
echo "reports: $OUT" >&2
