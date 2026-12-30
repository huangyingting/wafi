#!/usr/bin/env bash
# WAF detection accuracy (README.md): the OWASP CRS regression corpus's
# request tests (the response ones need response inspection, off in every WAF
# here) replayed over HTTPS through each WAF proxy's accuracy variant
# (proxy.sh's *-acc: blocking, paranoia level 4, the corpus's own settings,
# anomaly threshold 1), judged by status with go-ftw in cloud mode: a test
# expecting a rule to match passes on a 403, one expecting it not to on a
# 200, 404 or 405. go-ftw 2.7.0's cloud mode skips that check when a test
# has no explicit status (so everything passed) and stops at a refused
# connection; go-ftw-cloud.patch fixes both and prints each stage's status
# (FTWSTAT lines), which accuracy.py tabulates.
#
#   RIG=<n> accuracy.sh <out dir> <corpus dir> [engine...]
#
# corpus dir: coreruleset's tests/regression/tests at the CRS version the
# proxies run. Engines: wafi nginx envoy caddy (the default: all). The
# patched go-ftw is built with Go unless FTW names a binary.
#
# VARIANT=waf runs the proxies' ordinary WAF instead (paranoia level 1, the
# default anomaly threshold of 5): what an operator deploys, where a benign
# test that is blocked is a false positive and an attack test that passes is
# one paranoia level 1 does not catch.
#
# CORPUS_FILES=n replays n of the corpus's test files, spread over its rule
# files (a copy in <out dir>/corpus); SMOKE=1 sets it to 6, to prove the
# script works, not to measure.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1 CORPUS=$2; shift 2
RIG=${RIG:-2}
VARIANT=${VARIANT:-acc}
[[ "$RIG" =~ ^[0-9]+$ ]] || { echo "invalid RIG: $RIG" >&2; exit 2; }
[[ "$VARIANT" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "invalid VARIANT: $VARIANT" >&2; exit 2; }
PROXY=azureuser@10.0.0.${RIG}0 CLIENT=azureuser@10.0.0.${RIG}1 TARGET=10.0.0.${RIG}0
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=(wafi nginx envoy caddy)
for engine in "${ENGINES[@]}"; do
  [[ "$engine" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "invalid engine: $engine" >&2; exit 2; }
done
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
[ "${SMOKE:-}" = 1 ] && : "${CORPUS_FILES:=6}"
if [ -n "${CORPUS_FILES:-}" ]; then
  [[ "$CORPUS_FILES" =~ ^[1-9][0-9]*$ ]] || { echo "invalid CORPUS_FILES: $CORPUS_FILES" >&2; exit 2; }
  rm -rf "$OUT/corpus" && mkdir -p "$OUT/corpus"
  (cd "$CORPUS" && find . -name '*.yaml' | sort > "$OUT/corpus.all")
  awk -v n="$CORPUS_FILES" -v t="$(wc -l < "$OUT/corpus.all")" 'int((FNR - 1) * n / t) != int(FNR * n / t)' "$OUT/corpus.all" \
    | (cd "$CORPUS" && tar -cf - -T -) | tar -xf - -C "$OUT/corpus"
  rm -f "$OUT/corpus.all"
  CORPUS=$OUT/corpus
fi

if [ -z "${FTW:-}" ]; then
  FTW=$OUT/ftw-cloud
  if [ ! -x "$FTW" ]; then
    src=$(mktemp -d)
    trap 'rm -rf "$src"' EXIT
    curl -fsSL https://github.com/coreruleset/go-ftw/archive/refs/tags/v2.7.0.tar.gz | tar -xz -C "$src"
    (cd "$src/go-ftw-2.7.0" && patch -s -p1 < "$HERE/go-ftw-cloud.patch" && CGO_ENABLED=0 go build -o "$FTW" .)
    rm -rf "$src"
  fi
fi

tar -C "$CORPUS" -czf - . | ssh "$CLIENT" 'rm -rf ftw && mkdir -p ftw/tests && tar -xzf - -C ftw/tests'
scp -q "$FTW" "$CLIENT:ftw/ftw-cloud"
printf -- '---\nmode: cloud\ntestoverride:\n  input:\n    dest_addr: %s\n    port: 443\n    protocol: https\n' "$TARGET" \
  | ssh "$CLIENT" 'cat > ftw/cloud.yaml'

for engine in "${ENGINES[@]}"; do
  ssh -n "$PROXY" "$(printf 'sudo bench-proxy %q < /dev/null' "$engine-$VARIANT")" | tail -1
  start=$(date +%s)
  ssh -n "$CLIENT" "cd ftw && ./ftw-cloud run --cloud --config cloud.yaml -d tests -e '^9[5-8]' -o json \
    --skip-tls-verification --read-timeout 5s" > "$OUT/$engine.json" 2> "$OUT/$engine.stat" || true
  echo "$engine: $(( $(date +%s) - start )) s"
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
python3 -I "$HERE/accuracy.py" "$CORPUS" "$OUT" "${ENGINES[@]}" | tee "$OUT/summary.txt"
