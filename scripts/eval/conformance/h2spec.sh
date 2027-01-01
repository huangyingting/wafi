#!/usr/bin/env bash
# C1 (docs/benchmarks/evaluation.md): HTTP/2 conformance with h2spec v2.6.0 (RFC 7540/9113
# and HPACK, RFC 7541; generic and strict cases) against each proxy over TLS.
# Built from source with a current Go: the release binary's old Go offers
# only TLS 1.2, and the proxies here accept TLS 1.3 alone.
#
#   [OUT=dir] h2spec.sh [engine...]   (default: every plain engine)
#
# Output: $OUT/h2spec/<engine>.xml (JUnit) and .txt, and one line per engine
# in $OUT/h2spec.jsonl: cases passed, failed and skipped, and the failed
# cases' names.
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${PLAIN_ENGINES[@]}")
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
need_tool h2spec/h2spec
rig_ready
ssh -n "$CLIENT" 'mkdir -p h2spec'
scp -q "$EVAL_TOOLS/h2spec/h2spec" "$CLIENT:h2spec/h2spec"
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
