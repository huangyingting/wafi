#!/usr/bin/env bash
# C1 (docs/benchmarks/evaluation.md): HTTP/2 conformance with h2spec v2.6.0 (RFC 7540/9113
# and HPACK, RFC 7541; generic and strict cases) against each proxy over TLS.
# Built from source with a current Go: the release binary's old Go offers
# only TLS 1.2, and the proxies here accept TLS 1.3 alone.
#
#   [RIG=7] [OUT=dir] h2spec.sh [engine...]   (default: every plain engine)
#
# Output: $OUT/h2spec/<engine>.xml (JUnit) and .txt, and one line per engine
# in $OUT/h2spec.jsonl: cases passed, failed and skipped, and the failed
# cases' names.
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
VERSION=2.6.0
COMMIT=70ac2294010887f48b18e2d64f5cccd48421fad1
SHA256=791b995048c7e2a2895ed2c019eb9abe46015c3a7a6107cb9ea3f5e5f311da39
TOOLS=$HOME/wafi-work/tools/h2spec
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${PLAIN_ENGINES[@]}")
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
if [ ! -x "$TOOLS/h2spec-tls13" ]; then
  mkdir -p "$TOOLS"
  (
    set -e
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    curl -fsSL -o "$tmp/src.tar.gz" "https://github.com/summerwind/h2spec/archive/$COMMIT.tar.gz"
    printf '%s  %s\n' "$SHA256" "$tmp/src.tar.gz" | sha256sum -c - > /dev/null
    tar -xz -f "$tmp/src.tar.gz" -C "$TOOLS"
    cd "$TOOLS/h2spec-$COMMIT"
    GOFLAGS=-mod=mod CGO_ENABLED=0 go build -o "$TOOLS/h2spec-tls13" ./cmd/h2spec
  ) || exit 1
fi
rig_up
ssh -n "$CLIENT" 'mkdir -p h2spec'
scp -q "$TOOLS/h2spec-tls13" "$CLIENT:h2spec/h2spec"
mkdir -p "$OUT/h2spec"
for engine in "${ENGINES[@]}"; do
  use_proxy "$engine"
  printf -v h2_cmd 'cd h2spec && ./h2spec -t -k -S -h %q -p 443 -o 3 -j %q > %q 2>&1; true' \
    "$TARGET" "$engine.xml" "$engine.txt"
  ssh -n "$CLIENT" "$h2_cmd"
  scp -q "$CLIENT:h2spec/$engine.xml" "$CLIENT:h2spec/$engine.txt" "$OUT/h2spec/"
  python3 -I - "$OUT/h2spec/$engine.xml" "$engine" <<'PY' | tee -a "$OUT/h2spec.jsonl" | cut -c1-200
import json, re, sys, xml.etree.ElementTree as ET
# (Failure messages can carry control bytes an XML parser refuses.)
text = re.sub(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]", b"?", open(sys.argv[1], "rb").read())
root = ET.fromstring(text)
passed = failed = skipped = 0
failures = []
for tc in root.iter("testcase"):
    if tc.find("failure") is not None or tc.find("error") is not None:
        failed += 1
        failures.append((tc.get("package") or tc.get("classname") or "") + " " + (tc.get("name") or ""))
    elif tc.find("skipped") is not None:
        skipped += 1
    else:
        passed += 1
print(json.dumps({"kind": "h2spec", "engine": sys.argv[2], "passed": passed, "failed": failed,
                  "skipped": skipped, "total": passed + failed + skipped, "failures": failures}))
PY
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
