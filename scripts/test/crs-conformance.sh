#!/usr/bin/env bash
# Run the OWASP CRS regression corpus through wafi-modsec.
#
#   scripts/test/crs-conformance.sh            # the pinned release (v4.32.0): exact pass-count gate
#   scripts/test/crs-conformance.sh v4.33.0    # any tag/commit: report passes and failing cases
#
# The CRS checkout is kept in crates/wafi-modsec/test-rules/crs (git-ignored).
# PROFILE: the cargo build profile (default release; the gate's is gate).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PINNED=8721d76                     # v4.32.0, which MIN_PASSING in tests/crs_conformance.rs refers to
REF=${1:-$PINNED}
PROFILE=${PROFILE:-release}
DIR="$ROOT/crates/wafi-modsec/test-rules/crs"

if [ ! -d "$DIR/.git" ]; then
  git clone --quiet https://github.com/coreruleset/coreruleset.git "$DIR"
fi
git -C "$DIR" fetch --quiet --tags origin
git -C "$DIR" -c advice.detachedHead=false checkout --quiet "$REF"
cp "$DIR/crs-setup.conf.example" "$DIR/crs-setup.conf"

report=""
if [ "$(git -C "$DIR" rev-parse --short=7 HEAD)" != "$PINNED" ]; then
  report=1
  echo "CRS $REF is not the pinned commit $PINNED: reporting only (no exact-count gate)."
fi
cd "$ROOT"
CRS_DIR="$DIR" CRS_CONFORMANCE_REPORT="$report" \
  CRS_CONFORMANCE_LIST="$report" \
  cargo test --profile "$PROFILE" -p wafi-modsec --test crs_conformance -- --nocapture --test-threads=1
# Chains that share transformation steps, on the corpus's values
# (engine/values.rs; skipped by `cargo test` without the checkout).
CRS_DIR="$DIR" cargo test --profile "$PROFILE" -p wafi-modsec --lib \
  chains_sharing_steps_transform_the_crs_corpus_as_each_alone
