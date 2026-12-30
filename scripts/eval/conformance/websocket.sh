#!/usr/bin/env bash
# C5 (docs/benchmarks/evaluation.md): WebSocket conformance through each proxy with
# Autobahn|Testsuite (crossbario/autobahn-testsuite, fuzzingclient mode) on
# the client, over TLS (wss://), to a conforming echo server on the backend
# (gorilla/websocket's own Autobahn server, :9001, its /f echo; built by
# this script). The proxies pass frames through once the upgrade is done, so
# a failure is the proxy's; WaFi is measured twice: as a plain proxy
# (wafi-ws) and with every message inspected (wafi-wsi: the WAF on and
# `websocket` inspection in the site's policy (the site named bench, host bench.test,
# which the client connects to), limits raised out of the way:
# 16 MiB messages, binary allowed; permessage-deflate is agreed with the
# client and its messages inflated for inspection). wafi-wsid is wafi-wsil
# with the WAF in detect mode: every message still inflated and judged, the
# verdicts only logged, so that what is left is the protocol's; the
# compression cases, 12.* and 13.*, run there (in block mode CRS refuses
# the JSON and HTML files they send as text, and each case waits out
# Autobahn's timeout).
# wafi-wsib is wafi-wsil with `binary = "limits"`: binary messages that are
# not UTF-8 keep the limits but skip the WAF rules (docs/gateway.md); it
# runs the binary compression cases (12.2, 12.3, 12.5) in block mode.
# Binary messages are judged by default (binary = "waf"): in block mode
# (wafi-wsi, wafi-wsil, were 12.* run there) CRS may refuse some of those
# binary cases, reading a bitmap or a PDF as text (NUL bytes, 920270), and
# wafi-wsid logs them. That is expected, not a protocol failure; wafi-wsib
# runs them under "limits" (12.3, German text, valid UTF-8, is judged under
# either setting).
#
#   RIG=n [OUT=dir] websocket.sh [engine...]
#     (default: wafi-ws wafi-wsi wafi-wsil wafi-wsid wafi-wsib nginx-ws haproxy-ws envoy-ws caddy-ws)
#
# The cases: all but the long 9.3-9.8 performance cases (fragmented and
# chunked 1-16 MiB messages; 9.1 and 9.2, single messages up to 16 MiB,
# stay). Results: $OUT/websocket/<engine>/ (Autobahn's report, index.json)
# and one line per engine in $OUT/websocket.jsonl: cases by behavior (OK,
# NON-STRICT, INFORMATIONAL, UNIMPLEMENTED, FAILED) and the failed cases.
# AUTOBAHN_IMAGE (crossbario/autobahn-testsuite:25.10.1), GORILLA (v1.5.3),
# AUTOBAHN_CASES: the cases to run, a JSON list of Autobahn's case patterns
# (["*"]; the exclusions above still apply).
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
ENGINES=("$@")
[ ${#ENGINES[@]} -eq 0 ] && ENGINES=(wafi-ws wafi-wsi wafi-wsil wafi-wsid wafi-wsib nginx-ws haproxy-ws envoy-ws caddy-ws)
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
IMAGE=${AUTOBAHN_IMAGE:-crossbario/autobahn-testsuite:25.10.1}
[[ "$IMAGE" =~ ^[a-z0-9./_-]+:[A-Za-z0-9._-]+$ ]] || { echo "invalid image: $IMAGE" >&2; exit 2; }
GORILLA=${GORILLA:-v1.5.3}
CASES=${AUTOBAHN_CASES:-["*"]}
jq -e 'type == "array" and all(type == "string")' <<< "$CASES" > /dev/null 2>&1 || { echo "invalid AUTOBAHN_CASES: $CASES" >&2; exit 2; }
GORILLA_SHA256=707f217e9a46c516c289b71c45a4e51b11b5e0fcec54c1fbfecde47b8a001799
TOOLS=$HOME/wafi-work/tools/wsecho
if [ ! -x "$TOOLS/wsecho-$GORILLA" ]; then
  mkdir -p "$TOOLS"
  (
    set -e
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    curl -fsSL -o "$tmp/g.tgz" "https://github.com/gorilla/websocket/archive/refs/tags/$GORILLA.tar.gz"
    printf '%s  %s\n' "$GORILLA_SHA256" "$tmp/g.tgz" | sha256sum -c - > /dev/null
    tar -xz -f "$tmp/g.tgz" -C "$tmp"
    cd "$tmp"/websocket-*/
    CGO_ENABLED=0 go build -o "$TOOLS/wsecho-$GORILLA" ./examples/autobahn
  ) || exit 1
fi
rig_up

# The echo server on the backend (a transient unit, stopped at the end).
scp -q "$TOOLS/wsecho-$GORILLA" "$BACKEND:wsecho"
ssh -n "$BACKEND" 'sudo systemctl stop bench-wsecho 2> /dev/null; sudo systemd-run --quiet --unit=bench-wsecho --collect -p LimitNOFILE=1000000 "$HOME/wsecho" -addr :9001'
trap 'ssh -n "$BACKEND" "sudo systemctl stop bench-wsecho" 2> /dev/null; ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null 2>&1' EXIT

# The -ws variants: each engine's plain configuration with the echo server
# as its upstream and what it needs to pass an upgrade on.
# The WAF blocking (the policy's mode, #175), and the site's messages inspected.
POLICY='[defaults]
waf = { mode = "block" }
[sites.bench]
websocket = { max_message_bytes = 16777216, max_messages_per_minute = 100000000, allow_binary = true }'
POLICY_BIN=${POLICY/allow_binary = true/allow_binary = true, binary = \"limits\"}
POLICY_DETECT=${POLICY/mode = \"block\"/mode = \"detect\"}
ssh "$PROXY" "sudo bash -s" <<EOF
set -e
cd /etc/bench
sed 's|:8080"|:9001"|' wafi.toml > wafi-ws.toml
printf '%s\n' '$POLICY' > ws-policy.toml
sed -e 's|:8080"|:9001"|' -e 's|^name = "default"$|name = "bench"\nhosts = ["bench.test"]|' \
    -e 's|/etc/bench/security-block.toml|/etc/bench/ws-policy.toml|' wafi-waf.toml > wafi-wsi.toml
grep -q ws-policy.toml wafi-wsi.toml
wafi-gateway check --config wafi-ws.toml > /dev/null
wafi-gateway check --config wafi-wsi.toml > /dev/null
# wafi-wsil: the same with the WAF's body limits (which a message is held
# to: 128 KiB without files, 12.5 MiB in all in the rig's rules) raised to
# 32 MiB, to tell the WAF's refusals from protocol failures: the limits as
# its [waf] before_crs, after the gateway's own engine settings.
printf 'SecRequestBodyLimit 33554432\nSecRequestBodyNoFilesLimit 33554432\n' > wsl.conf
sed 's|^before_crs = .*|before_crs = ["/etc/bench/wsl.conf"]|' wafi-wsi.toml > wafi-wsil.toml
grep -q /etc/bench/wsl.conf wafi-wsil.toml
wafi-gateway check --config wafi-wsil.toml > /dev/null
printf '%s\n' '$POLICY_DETECT' > ws-policy-detect.toml
grep -q 'mode = "detect"' ws-policy-detect.toml
sed 's|/etc/bench/ws-policy.toml|/etc/bench/ws-policy-detect.toml|' wafi-wsil.toml > wafi-wsid.toml
grep -q ws-policy-detect wafi-wsid.toml
wafi-gateway check --config wafi-wsid.toml > /dev/null
printf '%s\n' '$POLICY_BIN' > ws-policy-bin.toml
grep -q 'binary = "limits"' ws-policy-bin.toml
sed 's|/etc/bench/ws-policy.toml|/etc/bench/ws-policy-bin.toml|' wafi-wsil.toml > wafi-wsib.toml
grep -q ws-policy-bin wafi-wsib.toml
wafi-gateway check --config wafi-wsib.toml > /dev/null
sed -e 's|:8080;|:9001;|' \
    -e 's|proxy_set_header Connection "";|proxy_set_header Upgrade \$http_upgrade; proxy_set_header Connection "upgrade"; proxy_read_timeout 600s; proxy_send_timeout 600s;|' \
    nginx.conf > nginx-ws.conf
nginx -t -c /etc/bench/nginx-ws.conf 2> /dev/null
sed 's|:8080 maxconn|:9001 maxconn|' haproxy.cfg > haproxy-ws.cfg
haproxy -c -f /etc/bench/haproxy-ws.cfg > /dev/null
mkdir -p ext
printf '#!/bin/sh\nexec haproxy -D -f /etc/bench/haproxy-ws.cfg\n' > ext/haproxy-ws.start
chmod +x ext/haproxy-ws.start
sed -e 's|port_value: 8080|port_value: 9001|' \
    -e 's|^\(          codec_type: AUTO\)$|\1\n          upgrade_configs: [{ upgrade_type: websocket }]|' envoy.yaml > envoy-ws.yaml
grep -q upgrade_type envoy-ws.yaml
sed 's|:8080$|:9001|' Caddyfile > Caddyfile-ws
grep -q 9001 Caddyfile-ws
EOF
[ $? -eq 0 ] || { echo "could not make the -ws variants" >&2; exit 1; }

# The client: Docker and the image.
ssh -n "$CLIENT" "command -v docker > /dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io > /dev/null; sudo docker pull -q $IMAGE > /dev/null"
mkdir -p "$OUT/websocket"
for engine in "${ENGINES[@]}"; do
  use_proxy "$engine"
  sleep 2
  # With the WAF blocking (wafi-wsi, wafi-wsil), the compression cases'
  # text payloads (a JSON and an HTML file) are judged attacks (CRS 932370
  # and XSS rules: false positives) and each such case
  # waits out Autobahn's timeout (60-480 s, about 2 h a variant): they are
  # left to wafi-wsid, which runs them with every message still inflated
  # and judged, in detect mode.
  extra='[]'
  case $engine in
    wafi-wsi | wafi-wsil) extra='["12.*", "13.*"]' ;;
    # The binary cases only: 12.1, 12.4 and 13.* send text (JSON, HTML).
    wafi-wsib) extra='["12.1.*", "12.4.*", "13.*"]' ;;
  esac
  spec=$(jq -n --arg url "wss://bench.test:443/f" --arg agent "$engine" --argjson extra "$extra" --argjson cases "$CASES" \
    '{outdir: "/ab/reports", servers: [{agent: $agent, url: $url}], cases: $cases,
      "exclude-cases": (["9.3.*", "9.4.*", "9.5.*", "9.6.*", "9.7.*", "9.8.*"] + $extra), "exclude-agent-cases": {}}')
  printf -v run_cmd 'rm -rf ab && mkdir -p ab && printf %%s %q > ab/spec.json && sudo docker run --rm --net=host --add-host bench.test:%q -v "$PWD/ab:/ab" %q wstest -m fuzzingclient -s /ab/spec.json > ab/run.log 2>&1; sudo chown -R "$USER" ab' \
    "$spec" "$TARGET" "$IMAGE"
  ssh -n "$CLIENT" "$run_cmd"
  rm -rf "$OUT/websocket/$engine"
  scp -q -r "$CLIENT:ab" "$OUT/websocket/$engine"
  python3 -I - "$OUT/websocket/$engine/reports/index.json" "$engine" <<'PY' | tee -a "$OUT/websocket.jsonl" | cut -c1-240
import collections, json, sys
try:
    index = json.load(open(sys.argv[1]))
except (OSError, ValueError):
    print(json.dumps({"kind": "websocket", "engine": sys.argv[2], "error": "no report"}))
    sys.exit()
cases = next(iter(index.values()), {})
counts = collections.Counter()
failed = []
for case, r in cases.items():
    b = r.get("behavior", "?")
    # A case whose closing handshake failed counts as failed too.
    if b in ("OK", "NON-STRICT", "INFORMATIONAL") and r.get("behaviorClose") == "FAILED":
        b = "FAILED"
    counts[b] += 1
    if b == "FAILED":
        failed.append(case)
key = lambda c: [int(x) if x.isdigit() else x for x in c.split(".")]
print(json.dumps({"kind": "websocket", "engine": sys.argv[2], "cases": len(cases),
                  "ok": counts["OK"], "non_strict": counts["NON-STRICT"],
                  "informational": counts["INFORMATIONAL"], "unimplemented": counts["UNIMPLEMENTED"],
                  "failed": counts["FAILED"], "failed_cases": sorted(failed, key=key)}))
PY
done
