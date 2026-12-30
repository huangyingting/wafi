#!/usr/bin/env bash
# C4 (docs/benchmarks/evaluation.md): the TLS configuration each proxy presents, with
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
source "$(dirname "$0")/../lib/env.sh"
VERSION=3.2.5
COMMIT=4f17be931a9d60f3f987975aea8221f1a8eaf7aa
SHA256=e1daa4b9136825d32e77a70cfc08faf95852a1862732e52b7bc1f6dd6d6f6c30
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${PLAIN_ENGINES[@]}")
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
rig_up
printf -v install_cmd 'set -e; [ -x testssl.sh-%q/testssl.sh ] && exit 0; tmp=$(mktemp -d ./testssl.XXXXXX); trap '\''rm -rf "$tmp"'\'' EXIT; curl -fsSL %q -o "$tmp/testssl.tar.gz"; printf "%%s  %%s\\n" %q "$tmp/testssl.tar.gz" | sha256sum -c - > /dev/null; tar -xzf "$tmp/testssl.tar.gz" -C "$tmp"; mv "$tmp/testssl.sh-%q" "testssl.sh-%q"' \
  "$COMMIT" "https://github.com/testssl/testssl.sh/archive/${COMMIT}.tar.gz" "$SHA256" "$COMMIT" "$COMMIT"
ssh -n "$CLIENT" "$install_cmd" || { echo "failed to install testssl.sh" >&2; exit 1; }
mkdir -p "$OUT/tls"
for engine in "${ENGINES[@]}"; do
  use_proxy "$engine"
  printf -v scan_cmd 'rm -f %q; testssl.sh-%q/testssl.sh --quiet --warnings off --color 0 --sneaky --jsonfile %q %q > /dev/null 2>&1; true' \
    "tls-$engine.json" "$COMMIT" "tls-$engine.json" "$TARGET:443"
  ssh -n "$CLIENT" "$scan_cmd"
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
