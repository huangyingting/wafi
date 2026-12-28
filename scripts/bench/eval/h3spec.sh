#!/usr/bin/env bash
# C6 (docs/evaluation.md): QUIC and HTTP/3 error handling with h3spec
# (github.com/kazu-yamamoto/h3spec, release binary, SHA-256 pinned): how a
# server answers malformed or forbidden QUIC packets, frames and HTTP/3
# streams (RFC 9000, 9001, 9114, 9204), against the engines that serve
# HTTP/3: wafi-h3 (`http3 = true`), caddy (HTTP/3 on by default),
# haproxy-h3 (Ubuntu's HAProxy 2.8 with USE_QUIC_OPENSSL_COMPAT:
# `limited-quic`) and envoy-h3 (a QUIC listener beside the TCP one).
# Ubuntu's nginx 1.24 is built without HTTP/3, so it is not measured.
#
#   [RIG=7] [OUT=dir] h3spec.sh [engine...]
#     (default: wafi-h3 caddy haproxy-h3 envoy-h3)
#
# Output: $OUT/h3spec/<engine>.txt and one line per engine in
# $OUT/h3spec.jsonl: examples, failures and the failed cases.
set -uo pipefail
source "$(dirname "$0")/env.sh"
VERSION=v0.1.15
SHA256=c3c5f497153f4ba81f82023791ba7f9a4bc46d4141211e614196f141c5996830
TOOLS=$HOME/wafi-work/tools/h3spec
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=(wafi-h3 caddy haproxy-h3 envoy-h3)
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
if [ ! -x "$TOOLS/h3spec-$VERSION" ]; then
  mkdir -p "$TOOLS"
  curl -fsSL -o "$TOOLS/h3spec-$VERSION.part" \
    "https://github.com/kazu-yamamoto/h3spec/releases/download/$VERSION/h3spec-linux-x86_64"
  printf '%s  %s\n' "$SHA256" "$TOOLS/h3spec-$VERSION.part" | sha256sum -c - > /dev/null || exit 1
  chmod +x "$TOOLS/h3spec-$VERSION.part" && mv "$TOOLS/h3spec-$VERSION.part" "$TOOLS/h3spec-$VERSION"
fi
rig_up
trap 'ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null 2>&1' EXIT

# The -h3 variants.
ssh "$PROXY" "sudo bash -s" <<'EOF'
set -e
cd /etc/bench
sed 's|^\[tls\]$|http3 = true\n[tls]|' wafi.toml > wafi-h3.toml
wafi-gateway check --config wafi-h3.toml > /dev/null
awk '/^global$/ { print; print "  limited-quic"; next }
     /^  bind :443 / { print; print "  bind quic4@:443 ssl crt /etc/bench/both.pem alpn h3 ssl-min-ver TLSv1.3"; print "  http-response set-header alt-svc \"h3=\\\":443\\\";ma=60\""; next }
     { print }' haproxy.cfg > haproxy-h3.cfg
haproxy -c -f /etc/bench/haproxy-h3.cfg > /dev/null
mkdir -p ext
printf '#!/bin/sh\nexec haproxy -D -f /etc/bench/haproxy-h3.cfg\n' > ext/haproxy-h3.start
chmod +x ext/haproxy-h3.start
up=$(sed -n 's|.*socket_address: { address: \([0-9.]*\), port_value: \([0-9]*\) }.*|\1:\2|p' envoy.yaml | tail -1)
cat > /tmp/envoy-h3-listener.yaml <<YAML
  - address: { socket_address: { protocol: UDP, address: 0.0.0.0, port_value: 443 } }
    udp_listener_config: { quic_options: {}, downstream_socket_config: { prefer_gro: true } }
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.quic
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.quic.v3.QuicDownstreamTransport
          downstream_tls_context:
            common_tls_context:
              tls_certificates:
              - certificate_chain: { filename: /etc/bench/cert.pem }
                private_key: { filename: /etc/bench/key.pem }
      filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: h3
          codec_type: HTTP3
          http3_protocol_options: {}
          route_config:
            virtual_hosts:
            - name: all
              domains: ["*"]
              routes: [{ match: { prefix: "/" }, route: { cluster: up } }]
          http_filters:
          - name: envoy.filters.http.router
            typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }
YAML
awk '/^  clusters:$/ { while ((getline line < "/tmp/envoy-h3-listener.yaml") > 0) print line } { print }' envoy.yaml > envoy-h3.yaml
envoy --mode validate -c /etc/bench/envoy-h3.yaml > /dev/null
EOF
[ $? -eq 0 ] || { echo "could not make the -h3 variants" >&2; exit 1; }

# By name (bench.test, the certificate's), as a browser would: Envoy's QUIC
# refuses an IP address as the server name.
printf -v hosts_cmd 'mkdir -p h3spec; grep -q " bench.test$" /etc/hosts && sudo sed -i "/ bench.test$/d" /etc/hosts; echo %q | sudo tee -a /etc/hosts > /dev/null' "$TARGET bench.test"
ssh -n "$CLIENT" "$hosts_cmd"
scp -q "$TOOLS/h3spec-$VERSION" "$CLIENT:h3spec/h3spec"
mkdir -p "$OUT/h3spec"
for engine in "${ENGINES[@]}"; do
  use_proxy "$engine"
  sleep 2
  printf -v cmd 'cd h3spec && timeout 600 ./h3spec -n -t 3000 bench.test 443 > %q 2>&1; true' "$engine.txt"
  ssh -n "$CLIENT" "$cmd"
  scp -q "$CLIENT:h3spec/$engine.txt" "$OUT/h3spec/"
  python3 -I - "$OUT/h3spec/$engine.txt" "$engine" <<'PY' | tee -a "$OUT/h3spec.jsonl" | cut -c1-240
import json, re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
m = re.search(r"(\d+) examples?, (\d+) failures?", text)
# hspec marks a failed example "<name> FAILED [n]" (or with a cross).
failed = [l.strip() for l in text.splitlines() if re.search(r"FAILED \[\d+\]|✘", l)]
print(json.dumps({"kind": "h3spec", "engine": sys.argv[2],
                  "examples": int(m.group(1)) if m else None, "failed": int(m.group(2)) if m else None,
                  "failures": failed}))
PY
done
