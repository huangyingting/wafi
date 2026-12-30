#!/usr/bin/env bash
# E2 (docs/benchmarks/evaluation.md): GoTestWAF (Wallarm), the open WAF scoring tool,
# against each WAF engine at its benchmark configuration (CRS 4.32 at
# paranoia level 1; ACC=1 for the strict variants, *-acc: PL4, threshold 1).
# Its attack sets (OWASP, OWASP API and community payloads, each sent in
# several encodings and placements) and its true-negative set (ordinary
# texts). Judged by status: 403 is blocked, 200 or 404 passed.
#
#   RIG=n [OUT=dir] gotestwaf.sh [engine...]   (default: every WAF engine)
#
# Output: $OUT/gotestwaf/<engine>.json (GoTestWAF's full report) and one line
# per engine in $OUT/gotestwaf.jsonl: the score, the true-positive and
# true-negative rates, and each test set's blocked share.
# GoTestWAF v0.5.11 is built from source (Go needed) into
# ~/wafi-work/tools/gotestwaf. GTW_CASES=n keeps the first n test cases
# (YAML files) of each test set, true-negative set included (all by default).
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
VERSION=0.5.11
COMMIT=5daeba073823a57e79ba922beef0c2d92a8dd776
SHA256=09de65b11232f56b5dc6b570ba912b89d81ae5fd95511ba049b87f0a85c35265
TOOLS=$HOME/wafi-work/tools/gotestwaf
SRC=$TOOLS/gotestwaf-$COMMIT
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${WAF_ENGINES[@]}")
[ "${ACC:-}" = 1 ] && ENGINES=("${ENGINES[@]/-waf/-acc}")
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
if [ ! -x "$TOOLS/gotestwaf" ] || [ ! -d "$SRC" ]; then
  mkdir -p "$TOOLS"
  (
    set -e
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    curl -fsSL -o "$tmp/src.tar.gz" "https://github.com/wallarm/gotestwaf/archive/$COMMIT.tar.gz"
    printf '%s  %s\n' "$SHA256" "$tmp/src.tar.gz" | sha256sum -c - > /dev/null
    tar -xz -f "$tmp/src.tar.gz" -C "$TOOLS"
    cd "$SRC"
    CGO_ENABLED=0 go build -o "$TOOLS/gotestwaf" ./cmd/gotestwaf
  ) || exit 1
fi
rig_up
ssh -n "$CLIENT" 'rm -rf gtw && mkdir -p gtw/out'
scp -q "$TOOLS/gotestwaf" "$CLIENT:gtw/"
scp -q -r "$SRC/testcases" "$SRC/config.yaml" "$CLIENT:gtw/"
if [ -n "${GTW_CASES:-}" ]; then
  validate_uint "$GTW_CASES" GTW_CASES
  printf -v cmd 'cd gtw/testcases && for d in */; do ls -1 "$d" | sort | tail -n +%q | sed "s|^|$d|" | xargs -r rm -f --; done' "$((GTW_CASES + 1))"
  ssh -n "$CLIENT" "$cmd"
fi
mkdir -p "$OUT/gotestwaf"
for engine in "${ENGINES[@]}"; do
  use_proxy "$engine"
  # (No send delays: the rig is ours. A random delay of 0 makes it panic.
  # --skipWAFBlockCheck: GoTestWAF otherwise refuses to run when the engine
  # passes its one pre-check attack, as open-appsec does; it changes nothing
  # for an engine that blocks it.)
  printf -v gtw_cmd 'cd gtw && ./gotestwaf --url %q --blockStatusCodes 403 --passStatusCodes 200,404 --reportFormat json --reportPath out --reportName %q --noEmailReport --skipWAFIdentification --skipWAFBlockCheck --sendDelay 0 --randomDelay 1 --workers 16 --wafName %q > %q 2>&1' \
    "https://$TARGET/" "$engine" "$engine" "out/$engine.log"
  ssh -n "$CLIENT" "$gtw_cmd"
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
