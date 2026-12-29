#!/usr/bin/env bash
# The semantic engine's evaluation in one command (docs/waf-semantic-engine.md,
# docs/evaluation.md "Semantic engine evaluation", #160, #165): builds the
# evaluation slices if they are missing, checks them against their manifest,
# runs semantic_eval on each slice (with detect_request and, on attacks, the
# mutation set) and the shipped rule file (semantic-rules.conf, through
# wafi-modsec: semantic_ab.py) on the same slices, and prints the report
# every release quotes (semantic_report.py).
#
#   scripts/bench/eval/semantic-eval.sh [--data DIR] [--out DIR] [--threads N]
#       [--slices attacks_in_scope,benign_hard[,benign_full]]
#       [--holdout "<reason>"] [--no-decode] [--no-rules]
#
#   --data     holds cleaned/ (the input) and semantic-eval/ (the slices);
#              default ~/wafi-work/datasets/wafi-datasets
#   --out      where the JSON reports and report.md go;
#              default ~/wafi-work/reports/semantic-eval/<date>-<commit>
#   --holdout  also run the Holdout split. Only for a release's final
#              numbers, from a clean tree; every use is appended to
#              semantic-eval/holdout/USES.log (the rule: docs/evaluation.md).
#
# Dev only by default. Never commit the data or the reports' samples.
set -euo pipefail
EVAL=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$EVAL/../../.." && pwd)
DATA=$HOME/wafi-work/datasets/wafi-datasets
OUT='' THREADS=$(nproc) SLICES=attacks_in_scope,benign_hard HOLDOUT='' DECODE=--decode RULES=1
while [ $# -gt 0 ]; do
  case $1 in
    --data) DATA=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --threads) THREADS=$2; shift 2 ;;
    --slices) SLICES=$2; shift 2 ;;
    --holdout) HOLDOUT=$2; shift 2 ;;
    --no-decode) DECODE=--no-decode; shift ;;
    --no-rules) RULES=0; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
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
SE=$DATA/semantic-eval
SPLITS=dev
if [ -n "$HOLDOUT" ]; then
  if [ -n "$DIRTY" ]; then
    echo "--holdout needs a clean tree: Holdout numbers must name a commit" >&2
    exit 1
  fi
  SPLITS="dev holdout"
fi

# 1. The slices, built from cleaned/ when absent, and checked.
if [ ! -f "$SE/manifest.json" ]; then
  echo "building the evaluation slices from $DATA/cleaned" >&2
  python3 -I "$EVAL/build_semantic_eval.py" --cleaned-dir "$DATA/cleaned" --out-dir "$SE"
fi
python3 -I - "$SE" "$SLICES" $SPLITS <<'EOF'
import hashlib, json, pathlib, sys
se = pathlib.Path(sys.argv[1]); slices = sys.argv[2].split(","); splits = sys.argv[3:]
man = json.loads((se / "manifest.json").read_text())
for key, f in sorted(man["files"].items()):
    split, _, slc = key.partition("/")
    if split not in splits or slc not in slices:
        continue
    h = hashlib.sha256()
    with open(se / f["file"], "rb") as fh:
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
  if [ "$split" = holdout ]; then
    printf '%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$COMMIT" "$(whoami)@$(hostname)" "$HOLDOUT" \
      >> "$SE/holdout/USES.log"
  fi
  for slice in ${SLICES//,/ }; do
    extra=(--detect-request)
    case $slice in attacks*) extra+=(--mutations) ;; esac
    # Nobody looks at Holdout records: aggregate counts only.
    if [ "$split" = holdout ]; then extra+=(--no-samples); fi
    echo "== $split/$slice" >&2
    "$BIN" --eval "$SE/$split/$slice.jsonl.zst" $DECODE --threads "$THREADS" \
      "${extra[@]}" --json-out "$OUT/${split}_$slice.json" > "$OUT/${split}_$slice.txt"
  done
done

# 4. The shipped rule file on the same slices (a request counts when it is
# refused). semantic_ab.py logs its own Holdout use.
if [ "$RULES" = 1 ]; then
  sets=
  for split in $SPLITS; do
    for slice in ${SLICES//,/ }; do sets+=${sets:+,}semeval-$split-$slice; done
  done
  echo "== rule file: $sets" >&2
  python3 -I "$EVAL/semantic_ab.py" ab --profiles semantic --sets "$sets" \
    --semeval-dir "$SE" ${HOLDOUT:+--holdout "$HOLDOUT"} --threads "$THREADS" \
    --replay-bin "$(dirname "$BIN")/replay_raw" --out "$OUT/rules" > "$OUT/rules.txt"
  rm -f "$OUT"/rules/verdicts/*-semeval-holdout-*   # counts only (the Holdout rule)
fi

# 5. The report.
python3 -I "$EVAL/semantic_report.py" "$OUT" --manifest "$SE/manifest.json" --commit "$COMMIT" \
  | tee "$OUT/report.md"
echo "reports: $OUT" >&2
