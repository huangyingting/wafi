#!/usr/bin/env bash
# E13 (docs/benchmarks/evaluation.md): nemesida-waf/waf-bypass (MIT), pinned by commit
# and SHA-256, run from the client machine against each WAF: its payload
# sets (SQLi, XSS, RCE, LFI, RFI, SSTI, SSRF, SSI, NoSQLi, LDAP, open
# redirect, API, GraphQL, multipart, UWA, CM, Misc) in every zone each
# payload names (URL, arguments, body, cookie, User-Agent, Referer, a
# header), with its encodings, and its false-positive set (FP). Blocked
# means 403. Its requirements are installed in a virtual environment on the
# client (versions in $OUT/wafbypass/pip-freeze.txt).
# JSON lines in $OUT/wafbypass.jsonl (wafbypass.py summarize); the tool's
# report per engine in $OUT/wafbypass/<engine>.json, and what got through or
# was wrongly blocked, with its payload, in <engine>-detail.jsonl. WAFBYPASS_EXCLUDE: payload
# directories left out (the tool's --exclude-dir, e.g. "XSS,RCE"; none).
#
#   [OUT=dir] wafbypass.sh <engine>...
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
for engine in "$@"; do validate_name "$engine" engine; done
need_tool wafbypass/main.py
mkdir -p "$OUT/wafbypass"
f=$OUT/wafbypass/src.tar.gz
tar -C "$EVAL_TOOLS/wafbypass/" -czf "$f" .
rig_ready
[[ " $* " == *"-rec "* ]] && { make_rec_variants || exit 1; }
[[ " $* " == *" wafi-default "* ]] && { make_default_variant || exit 1; }
ssh -n "$CLIENT" 'rm -rf ~/eval/wafbypass && mkdir -p ~/eval/wafbypass/src'
scp -q "$f" "${CLIENT}:eval/wafbypass/src.tar.gz"
scp -q "$EVAL/waf/wafbypass.py" "${CLIENT}:eval/wafbypass/summary.py"
ssh -n "$CLIENT" 'set -e; cd ~/eval/wafbypass && tar xzf src.tar.gz -C src --no-same-owner
  python3 -c "import ensurepip" 2> /dev/null || { sudo apt-get update -qq; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv > /dev/null; }
  [ -x venv/bin/pip ] || { rm -rf venv; python3 -m venv venv; }
  venv/bin/pip install -q -r src/requirements.txt
  venv/bin/pip freeze' > "$OUT/wafbypass/pip-freeze.txt" || { echo "client setup failed" >&2; exit 1; }
for engine in "$@"; do
  use_proxy "$engine"
  printf -v cmd 'cd ~/eval/wafbypass/src && ../venv/bin/python main.py --host=%q --header=%q --block-code=403 --threads=8 --timeout=10 --json-format --no-progress%s > ../out.json' \
    "https://$TARGET" "Host: bench.test" "${WAFBYPASS_EXCLUDE:+ --exclude-dir=$(printf %q "$WAFBYPASS_EXCLUDE")}"
  ssh -n "$CLIENT" "$cmd" || echo "waf-bypass failed: $engine" >&2
  scp -q "${CLIENT}:eval/wafbypass/out.json" "$OUT/wafbypass/$engine.json"
  ssh -n "$CLIENT" "cd ~/eval/wafbypass && python3 -I summary.py detail out.json src $engine" > "$OUT/wafbypass/$engine-detail.jsonl" \
    || echo "waf-bypass detail failed: $engine" >&2
  python3 -I "$EVAL/waf/wafbypass.py" summarize "$OUT/wafbypass/$engine.json" "$engine" >> "$OUT/wafbypass.jsonl"
  jq -s -c --arg e "$engine" 'map(select(.engine == $e)) | {engine: $e, passed: (map(.passed) | add), bypassed: (map(.bypassed) | add), falsed: (map(.falsed) | add), failed: (map(.failed) | add)}' "$OUT/wafbypass.jsonl"
done
