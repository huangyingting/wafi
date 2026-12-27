#!/usr/bin/env bash
# C4 (docs/evaluation.md): the TLS configuration each proxy presents, with
# testssl.sh v3.2.5: protocols and ciphers offered, known vulnerabilities,
# and its overall rating. The proxies share one certificate (self-signed,
# ECDSA P-256), so certificate trust findings are the same everywhere and
# left out of the counts; so is testssl's rating, which a self-signed
# certificate caps at T for every engine.
#
#   [RIG=7] [OUT=dir] tls.sh [engine...]   (default: every plain engine)
#
# Output: $OUT/tls/<engine>.json (testssl's findings) and one line per engine
# in $OUT/tls.jsonl: the rating, protocols offered, and findings per severity
# (certificate trust apart).
set -uo pipefail
source "$(dirname "$0")/env.sh"
VERSION=3.2.5
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${PLAIN_ENGINES[@]}")
rig_up
ssh -n "$CLIENT" "[ -x testssl.sh-$VERSION/testssl.sh ] || { curl -fsSL https://github.com/testssl/testssl.sh/archive/refs/tags/v$VERSION.tar.gz | tar -xz; }
"
mkdir -p "$OUT/tls"
for engine in "${ENGINES[@]}"; do
  use_proxy "$engine"
  ssh -n "$CLIENT" "rm -f tls-$engine.json; testssl.sh-$VERSION/testssl.sh --quiet --warnings off --color 0 \
    --sneaky --jsonfile tls-$engine.json $TARGET:443 > /dev/null 2>&1; true"
  scp -q "$CLIENT:tls-$engine.json" "$OUT/tls/$engine.json" 2> /dev/null || continue
  jq -c --arg e "$engine" '
    def cert: (.id | test("^(cert|chain_of_trust|intermediate|DNS_CAArecord|OCSP|trust|overall_grade|final_score|grade_cap)"; "i"));
    {kind: "tls", engine: $e,
     rating: ([.[] | select(.id == "overall_grade") | .finding][0] // null),
     protocols: [.[] | select((.id | test("^(SSLv2|SSLv3|TLS1|TLS1_1|TLS1_2|TLS1_3)$")) and (.finding | test("^offered"))) | .id],
     critical: ([.[] | select(.severity == "CRITICAL" and (cert | not))] | length),
     high: ([.[] | select(.severity == "HIGH" and (cert | not))] | length),
     medium: ([.[] | select(.severity == "MEDIUM" and (cert | not))] | length),
     low: ([.[] | select(.severity == "LOW" and (cert | not))] | length),
     findings: [.[] | select((.severity == "CRITICAL" or .severity == "HIGH" or .severity == "MEDIUM") and (cert | not)) | "\(.id): \(.finding)"]}' \
    "$OUT/tls/$engine.json" | tee -a "$OUT/tls.jsonl" | jq -c '{engine, rating, protocols, critical, high, medium, low}'
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
