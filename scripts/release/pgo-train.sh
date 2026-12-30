#!/bin/bash
# The training run of a PGO build (scripts/release/pgo.sh), with instrumented
# binaries; each process writes its counts to <profile dir> on exit.
#   pgo-train.sh <wafi-gateway> <profile dir> <work dir>
#
# The gateway binary itself, with the shipped WAF configuration (CRS, PL1,
# blocking) and scripts/perf/profile/security.toml, proxying to a local upstream
# (pgo-corpus.py, nginx-like answers), once without TLS and once with it:
# - every request of the CRS regression corpus
#   (crates/wafi-modsec/test-rules/crs, fetched by scripts/test/crs-conformance.sh),
#   twice, a new connection each (with TLS: a full handshake each);
# - 4,000 keep-alive GETs over HTTP/1.1, and over HTTP/2 with TLS;
# - JSON, form and multipart bodies, and a large answer, over each;
# - a clean shutdown (SIGTERM): serve and drain paths count too.
# With PGO_STATUS_DIR set, the first corpus pass records each answer's
# status line there: run with two finished builds and compare the files to
# check that optimisation changed no verdict.
# Training is general on purpose: the profile must not favour one benchmark
# (AGENTS.md, "Generality"). Only the binary trains it: an example such as
# alloc_per_request is built with dev-dependency features (and so other
# crate hashes), so its counts would not apply to the binary's functions.
set -euo pipefail
GW=$1 PROF=$2 WORK=$3
REPO=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$PROF" "$WORK/logs" "$WORK/state"
export LLVM_PROFILE_FILE="$PROF/%p-%m.profraw"
CORPUS=$REPO/crates/wafi-modsec/test-rules/crs/tests/regression/tests
[ -d "$CORPUS" ] || CORPUS=$REPO/third_party/coreruleset/tests/regression/tests
[ -d "$CORPUS" ] || { echo "no CRS regression corpus (scripts/test/crs-conformance.sh fetches it)" >&2; exit 1; }

[ -f "$WORK/cert.pem" ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$WORK/key.pem" -out "$WORK/cert.pem" -days 30 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost 2>/dev/null
(umask 077; head -c 32 /dev/urandom | base64 > "$WORK/admin.token")
[ -f "$WORK/keys.json" ] || (umask 077; "$GW" keys --file "$WORK/keys.json" create --name pgo > /dev/null)

UP=39180
python3 -I "$REPO/scripts/release/pgo-corpus.py" upstream $UP &
UPID=$!
GPID=
trap 'kill $UPID $GPID 2>/dev/null || true' EXIT

# conf <listen> <admin port> <tls 0|1>
# The profiling policy, the WAF blocking (the policy's mode).
{ cat "$REPO/scripts/perf/profile/security.toml"; printf '\n[defaults]\nwaf = { mode = "block" }\n'; } >"$WORK/security.toml"
conf() {
  cat <<CONF
listen = "127.0.0.1:$1"
admin_listen = "127.0.0.1:$2"
admin_token_file = "$WORK/admin.token"
keys_file = "$WORK/keys.json"
request_log = "$WORK/logs/requests-$1.jsonl"
max_body_bytes = 16777216
[edge]
requests_per_minute_per_ip = 1000000000
max_connections = 1000000
max_connections_per_ip = 1000000
[waf]
crs = "$REPO/third_party/coreruleset"
[security]
policy_file = "$WORK/security.toml"
audit_log = "$WORK/logs/security-$1.jsonl"
state_dir = "$WORK/state"
[[sites]]
name = "default"
kind = "proxy"
upstreams = ["http://127.0.0.1:$UP"]
CONF
  [ "$3" = 1 ] && printf '[tls]\nmode = "files"\ncert_file = "%s"\nkey_file = "%s"\n' "$WORK/cert.pem" "$WORK/key.pem"
  return 0
}

# serve <port> <tls 0|1>: starts the gateway, waits until it answers
serve() {
  conf "$1" $(($1 + 1)) "$2" > "$WORK/gw-$1.toml"
  "$GW" serve --config "$WORK/gw-$1.toml" > "$WORK/logs/gw-$1.log" 2>&1 &
  GPID=$!
  local scheme=http; [ "$2" = 1 ] && scheme=https
  for _ in $(seq 300); do
    curl -ks -o /dev/null "$scheme://localhost:$1/" && return 0
    kill -0 $GPID 2>/dev/null || { cat "$WORK/logs/gw-$1.log" >&2; exit 1; }
    sleep 0.2
  done
  echo "gateway on $1 did not come up" >&2; exit 1
}

stop() { kill -TERM $GPID; wait $GPID || true; GPID=; }

# Bodies the WAF parses: a large JSON document, a form, a multipart upload.
python3 -I - "$WORK" <<'PY'
import json, sys
w = sys.argv[1]
doc = {"items": [{"id": i, "name": f"item {i}", "tags": ["a", "b", "c"], "price": i * 1.5,
                  "note": "lorem ipsum dolor sit amet " * 3} for i in range(400)]}
open(f"{w}/big.json", "w").write(json.dumps(doc))
open(f"{w}/form.txt", "w").write("&".join(f"field{i}=value+{i}+text" for i in range(200)))
PY

for tls in 0 1; do
  port=$((39190 + tls * 10))
  serve $port $tls
  scheme=http; [ $tls = 1 ] && scheme=https
  python3 -I "$REPO/scripts/release/pgo-corpus.py" send "$CORPUS" 127.0.0.1 $port $tls 8 \
    ${PGO_STATUS_DIR:+"$PGO_STATUS_DIR/corpus-tls$tls.txt"}
  python3 -I "$REPO/scripts/release/pgo-corpus.py" send "$CORPUS" 127.0.0.1 $port $tls 8 > /dev/null
  # keep-alive traffic: GETs, bodies, a large answer; HTTP/2 over TLS
  urls=$WORK/urls-$port.txt
  for i in $(seq 1 2000); do
    echo "url = \"$scheme://localhost:$port/api/v1/items/$i?page=$((i % 7))&sort=name&q=item+$i\""
    echo "url = \"$scheme://localhost:$port/static/app-$i.js\""
  done > "$urls"
  for v in --http1.1 $([ $tls = 1 ] && echo --http2); do
    curl -ks $v -K "$urls" -H 'Accept: application/json' -H "Cookie: session=abc$RANDOM; theme=dark" > /dev/null
    # (--next resets per-transfer options: each group sets its own)
    for i in $(seq 1 100); do
      for req in "api/v1/items|data-binary = \"@$WORK/big.json\"|header = \"Content-Type: application/json\"" \
        "login|data-binary = \"@$WORK/form.txt\"" \
        "upload|form = \"file=@$WORK/big.json;type=application/json\"|form = \"name=report\"" \
        "big/page.html|header = \"Accept-Encoding: gzip, br\""; do
        IFS='|' read -r path opt1 opt2 <<< "$req"
        printf 'url = "%s://localhost:%s/%s"\ninsecure\n%s\n%s\n%s\nnext\n' \
          $scheme $port "$path" "${v#--}" "$opt1" "${opt2:-}"
      done
    done | sed '$d' > "$WORK/bodies.txt"
    curl -ks $v -K "$WORK/bodies.txt" > /dev/null
  done
  stop
done
echo "pgo: training done"
