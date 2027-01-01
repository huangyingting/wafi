#!/usr/bin/env bash
# The script inventory (`client_scripts`, #79) with a real browser (headless
# Chrome): a page behind the gateway loads a third-party script, runs an
# inline one and connects elsewhere; Chrome's reports must reach the gateway
# and the admin API must list all three.
#
#   cargo build -p wafi-gateway && scripts/test/csp-smoke.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
GW="${GW:-$ROOT/target/debug/wafi-gateway}"
CHROME="${CHROME:-google-chrome}"
W=$(mktemp -d)
PIDS=()
cleanup() {
  kill "${PIDS[@]}" 2>/dev/null || true
  wait 2>/dev/null || true
  # Chrome's children may still be writing their profile for a moment.
  for _ in $(seq 20); do
    rm -rf "$W" 2>/dev/null && return
    sleep 0.5
  done
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; tail -20 "$W/gateway.log" >&2; exit 1; }

TOKEN=csp-smoke-token-0123456789
echo "$TOKEN" > "$W/admin.token"
echo '{"keys":[]}' > "$W/keys.json"
cat > "$W/sites.py" <<'PY'
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = (b'<!doctype html><title>checkout</title>'
        b'<script src="http://127.0.0.1:18623/third.js?v=2"></script>'
        b'<script>window.inlineMarker = 1;</script><p>pay</p>')
THIRD = b'fetch("http://127.0.0.1:18623/collect?card=4111").catch(() => {});'


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        kind, body = "text/plain", b"ok"
        if self.server.server_port == 18622:
            kind, body = "text/html; charset=utf-8", PAGE
        elif self.path.startswith("/third.js"):
            kind, body = "text/javascript", THIRD
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


servers = [ThreadingHTTPServer(("127.0.0.1", p), Handler) for p in (18622, 18623)]
threading.Thread(target=servers[1].serve_forever, daemon=True).start()
servers[0].serve_forever()
PY
cat > "$W/policy.toml" <<CONF
[sites.shop]
client_scripts = { mode = "detect", pages = ["/checkout"] }
CONF
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" -keyout "$W/key.pem" -out "$W/cert.pem" 2>/dev/null
python3 -I "$W/sites.py" &
PIDS+=($!)

inventory() {
  curl -sf -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$1/admin/v1/security/client_scripts?site=shop"
}

# One browser visit to a gateway, over plain HTTP (the browser reports with
# report-uri) or HTTPS (the Reporting API).
visit() { # scheme public-port admin-port
  local scheme=$1 port=$2 admin=$3 tls=""
  [ "$scheme" = https ] && tls="[tls]
mode = \"files\"
cert_file = \"$W/cert.pem\"
key_file = \"$W/key.pem\""
  cat > "$W/gateway-$scheme.toml" <<CONF
listen = "127.0.0.1:$port"
admin_listen = "127.0.0.1:$admin"
admin_token_file = "$W/admin.token"
keys_file = "$W/keys.json"
$tls
[security]
policy_file = "$W/policy.toml"
state_dir = "$W/state-$scheme"
[[sites]]
name = "shop"
hosts = ["localhost"]
kind = "proxy"
upstreams = ["http://127.0.0.1:18622"]
CONF
  "$GW" serve --config "$W/gateway-$scheme.toml" > "$W/gateway.log" 2>&1 &
  PIDS+=($!)
  for _ in $(seq 50); do curl -sf -o /dev/null -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$admin/admin/v1/whoami" && break; sleep 0.2; done
  curl -sfk -D "$W/head" -o /dev/null "$scheme://localhost:$port/checkout" || fail "$scheme: no page"
  grep -qi "content-security-policy-report-only: script-src 'none'" "$W/head" || fail "$scheme: no report-only policy"

  "$CHROME" --headless=new --disable-gpu --no-sandbox --user-data-dir="$W/chrome-$scheme" \
    --no-first-run --short-reporting-delay --ignore-certificate-errors --remote-debugging-port=0 \
    "$scheme://localhost:$port/checkout" > "$W/chrome.log" 2>&1 &
  local chrome=$!
  PIDS+=("$chrome")
  local got=""
  for _ in $(seq 120); do
    got=$(inventory "$admin") || got=""
    if grep -qF '"value":"http://127.0.0.1:18623/third.js"' <<<"$got" &&
      grep -qF '"value":"window.inlineMarker = 1;"' <<<"$got" &&
      grep -qF '"value":"http://127.0.0.1:18623/collect"' <<<"$got"; then
      break
    fi
    got=""
    sleep 0.5
  done
  kill "$chrome" 2>/dev/null || true
  [ -n "$got" ] || {
    inventory "$admin" >&2 || true
    echo >&2
    tail -20 "$W/chrome.log" >&2
    fail "$scheme: Chrome's reports did not make the inventory"
  }
  grep -q 'card=4111' <<<"$got" && fail "$scheme: a query string is in the inventory"
  echo "ok: $scheme: script, inline script and connection reported by Chrome"
}
visit http 18620 18621
visit https 18624 18625
echo "PASS"
