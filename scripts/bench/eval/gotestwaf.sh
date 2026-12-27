#!/usr/bin/env bash
# E2 (docs/evaluation.md): GoTestWAF (Wallarm), the open WAF scoring tool,
# against each WAF engine at its benchmark configuration (CRS 4.32 at
# paranoia level 1; ACC=1 for the strict variants, *-acc: PL4, threshold 1).
# Its attack sets (OWASP, OWASP API and community payloads, each sent in
# several encodings and placements) and its true-negative set (ordinary
# texts). Judged by status: 403 is blocked, 200 or 404 passed.
#
#   [RIG=7] [OUT=dir] gotestwaf.sh [engine...]   (default: every WAF engine)
#
# Output: $OUT/gotestwaf/<engine>.json (GoTestWAF's full report) and one line
# per engine in $OUT/gotestwaf.jsonl: the score, the true-positive and
# true-negative rates, and each test set's blocked share.
# GoTestWAF v0.5.11 is built from source (Go needed) into
# ~/wafi-work/tools/gotestwaf.
set -uo pipefail
source "$(dirname "$0")/env.sh"
VERSION=0.5.11
TOOLS=$HOME/wafi-work/tools/gotestwaf
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${WAF_ENGINES[@]}")
[ "${ACC:-}" = 1 ] && ENGINES=("${ENGINES[@]/-waf/-acc}")
if [ ! -x "$TOOLS/gotestwaf" ]; then
  mkdir -p "$TOOLS"
  curl -fsSL "https://github.com/wallarm/gotestwaf/archive/refs/tags/v$VERSION.tar.gz" | tar -xz -C "$TOOLS"
  (cd "$TOOLS/gotestwaf-$VERSION" && CGO_ENABLED=0 go build -o "$TOOLS/gotestwaf" ./cmd/gotestwaf)
fi
rig_up
ssh -n "$CLIENT" 'rm -rf gtw && mkdir -p gtw/out'
scp -q "$TOOLS/gotestwaf" "$CLIENT:gtw/"
scp -q -r "$TOOLS/gotestwaf-$VERSION/testcases" "$TOOLS/gotestwaf-$VERSION/config.yaml" "$CLIENT:gtw/"
mkdir -p "$OUT/gotestwaf"
for engine in "${ENGINES[@]}"; do
  use_proxy "$engine"
  # (No send delays: the rig is ours. A random delay of 0 makes it panic.)
  ssh -n "$CLIENT" "cd gtw && ./gotestwaf --url https://$TARGET/ --blockStatusCodes 403 --passStatusCodes 200,404 \
    --reportFormat json --reportPath out --reportName $engine --noEmailReport --skipWAFIdentification \
    --sendDelay 0 --randomDelay 1 --workers 16 --wafName $engine > out/$engine.log 2>&1"
  scp -q "$CLIENT:gtw/out/$engine.json" "$OUT/gotestwaf/"
  jq -c --arg e "$engine" '{kind: "gotestwaf", engine: $e, score,
      tp_score: .summary.true_positive_tests.score, tn_score: .summary.true_negative_tests.score,
      tp: .summary.true_positive_tests.summary, tn: .summary.true_negative_tests.summary,
      api_sec_blocked: (.summary.true_positive_tests.api_sec.blocked_tests),
      sets: [.summary.true_positive_tests.test_sets | to_entries[] | .key as $set | .value | to_entries[]
             | {set: $set, case: .key, blocked: .value.blocked, sent: .value.sent}]}' \
    "$OUT/gotestwaf/$engine.json" | tee -a "$OUT/gotestwaf.jsonl" | jq -c '{engine, score, tp_score, tn_score}'
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
