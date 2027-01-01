#!/usr/bin/env bash
# Certificate automation against Pebble (Let's Encrypt's test CA), with every
# challenge really validated: pebble-challtestsrv answers DNS (all names
# resolve to 127.0.0.1) and takes the dns-01 TXT records.
#
#   tls-alpn-01, http-01, dns-01 with a wildcard, on-demand (allow list, ask
#   service, refusal), the certificate cache across a restart, a certificate
#   profile, renewal when the CA's renewal information says so (RFC 9773),
#   and external account binding.
#
#   cargo build --release -p wafi-gateway && scripts/test/acme-pebble-check.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN="${GW:-$ROOT/target/release/wafi-gateway}"
WORK=$(mktemp -d /tmp/wafi-pebble.XXXXXX)
PEBBLE=ghcr.io/letsencrypt/pebble:latest
CHALLTEST=ghcr.io/letsencrypt/pebble-challtestsrv:latest
GW_PID=""
ASK_PID=""

cleanup() {
  [ -n "$GW_PID" ] && kill "$GW_PID" 2>/dev/null || true
  [ -n "$ASK_PID" ] && kill "$ASK_PID" 2>/dev/null || true
  docker rm -f wafi-pebble wafi-challtestsrv >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; tail -30 "$WORK"/gateway-*.log >&2 2>/dev/null || true; exit 1; }

cid=$(docker create "$PEBBLE")
docker cp "$cid:/test/certs/pebble.minica.pem" "$WORK/pebble-ca.pem" >/dev/null
docker rm "$cid" >/dev/null
docker run -d --name wafi-challtestsrv --network host "$CHALLTEST" \
  -defaultIPv4 127.0.0.1 -defaultIPv6 "" -http01 "" -https01 "" -tlsalpn01 "" -doh "" >/dev/null
docker run -d --name wafi-pebble --network host -e PEBBLE_VA_NOSLEEP=1 "$PEBBLE" \
  -config /test/config/pebble-config.json -strict=false -dnsserver 127.0.0.1:8053 >/dev/null
until curl -sk https://localhost:14000/dir >/dev/null; do sleep 0.5; done

echo "admin-token" > "$WORK/admin.token"
echo '{"keys":[]}' > "$WORK/keys.json"
# dns-01 through a command: TXT records into challtestsrv.
cat > "$WORK/dns-hook.sh" <<'EOF'
#!/bin/sh
case "$1" in
  present) curl -sf -X POST -d "{\"host\":\"$2.\",\"value\":\"$3\"}" http://127.0.0.1:8055/set-txt ;;
  cleanup) curl -sf -X POST -d "{\"host\":\"$2.\"}" http://127.0.0.1:8055/clear-txt ;;
esac
EOF
chmod +x "$WORK/dns-hook.sh"

# gateway <name> <listen> <tls settings> <rest>
gateway() {
  local name=$1 listen=$2 tls=$3 rest=$4
  cat > "$WORK/$name.toml" <<EOF
listen = "$listen"
admin_listen = "127.0.0.1:19111"
admin_token_file = "$WORK/admin.token"
keys_file = "$WORK/keys.json"
$rest

[tls]
mode = "acme"
cache_dir = "$WORK/acme-$name"
directory_url = "https://localhost:14000/dir"
directory_ca_file = "$WORK/pebble-ca.pem"
$tls
EOF
  "$BIN" check --config "$WORK/$name.toml" >/dev/null || fail "$name: configuration refused"
  "$BIN" serve --config "$WORK/$name.toml" >>"$WORK/gateway-$name.log" 2>&1 &
  GW_PID=$!
}

stop() { kill "$GW_PID" 2>/dev/null; wait "$GW_PID" 2>/dev/null || true; GW_PID=""; }

san() { # port SNI -> subjectAltName of the certificate served
  echo | timeout 15 openssl s_client -connect "127.0.0.1:$1" -servername "$2" 2>/dev/null \
    | openssl x509 -noout -ext subjectAltName 2>/dev/null | tail -1 | tr -d ' ' \
    | tr ',' '\n' | sort | paste -sd, - || true
}

wait_for() { # port SNI expected-SAN
  for _ in $(seq 1 60); do
    [ "$(san "$1" "$2")" = "$3" ] && return 0
    sleep 1
  done
  fail "$2 never got a certificate for $3 (got '$(san "$1" "$2")')"
}

# --- tls-alpn-01 (on the HTTPS port; Pebble validates on 5001)
gateway alpn 127.0.0.1:5001 'challenge = "tls-alpn-01"' '
[[sites]]
name = "alpn"
hosts = ["alpn.wafi.test"]
kind = "llm"'
wait_for 5001 alpn.wafi.test "DNS:alpn.wafi.test"
stop
echo "ok: tls-alpn-01"

# Restart: the cached certificate serves at once, nothing is reissued.
gateway alpn 127.0.0.1:5001 'challenge = "tls-alpn-01"' '
[[sites]]
name = "alpn"
hosts = ["alpn.wafi.test"]
kind = "llm"'
wait_for 5001 alpn.wafi.test "DNS:alpn.wafi.test"
[ "$(grep -c 'certificate issued' "$WORK/gateway-alpn.log")" = 1 ] || fail "the cached certificate was reissued"
stop
echo "ok: certificate cache"

# --- http-01 (port 80's listener; Pebble validates on 5002)
gateway http 127.0.0.1:18443 'challenge = "http-01"' '
http_redirect_listen = "127.0.0.1:5002"
[[sites]]
name = "http"
hosts = ["http.wafi.test"]
kind = "llm"'
wait_for 18443 http.wafi.test "DNS:http.wafi.test"
stop
echo "ok: http-01"

# --- dns-01 with a wildcard
gateway dns 127.0.0.1:18444 "challenge = \"dns-01\"
domains = [\"wild.wafi.test\", \"*.wild.wafi.test\"]
dns = { provider = \"exec\", command = [\"$WORK/dns-hook.sh\"] }
dns_resolvers = [\"127.0.0.1:8053\"]
dns_propagation_timeout_secs = 30" ''
wait_for 18444 anything.wild.wafi.test "DNS:*.wild.wafi.test,DNS:wild.wafi.test"
stop
echo "ok: dns-01 with a wildcard"
# The CA may list the names in another order: still the same certificate.
gateway dns 127.0.0.1:18444 "challenge = \"dns-01\"
domains = [\"wild.wafi.test\", \"*.wild.wafi.test\"]
dns = { provider = \"exec\", command = [\"$WORK/dns-hook.sh\"] }" ''
wait_for 18444 wild.wafi.test "DNS:*.wild.wafi.test,DNS:wild.wafi.test"
sleep 2
[ "$(grep -c 'certificate issued' "$WORK/gateway-dns.log")" = 1 ] || fail "the cached wildcard certificate was reissued"
stop
echo "ok: wildcard certificate cache"

# --- on demand: an allow list, an ask service, and a refusal
python3 - <<'EOF' &
import http.server, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        domain = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("domain", [""])[0]
        self.send_response(200 if domain == "approved.wafi.test" else 403); self.end_headers()
http.server.HTTPServer(("127.0.0.1", 18099), H).serve_forever()
EOF
ASK_PID=$!
gateway ondemand 127.0.0.1:5001 'challenge = "tls-alpn-01"
on_demand = { allow = ["*.customers.wafi.test"], ask = "http://127.0.0.1:18099/check" }' '
[[sites]]
name = "default"
kind = "llm"'
sleep 1
wait_for 5001 shop1.customers.wafi.test "DNS:shop1.customers.wafi.test"
wait_for 5001 approved.wafi.test "DNS:approved.wafi.test"
got=$(san 5001 evil.wafi.test)
[ -z "$got" ] || fail "evil.wafi.test got a certificate: $got"
grep -q "evil.wafi.test is not allowed on demand" "$WORK/gateway-ondemand.log" || fail "no refusal logged for evil.wafi.test"
stop
echo "ok: on-demand certificates (allow list, ask service, refusal)"

# pebble <config file in the container> [a file to put there]
pebble() {
  docker rm -f wafi-pebble >/dev/null
  docker create --name wafi-pebble --network host -e PEBBLE_VA_NOSLEEP=1 "$PEBBLE" \
    -config "$1" -strict=false -dnsserver 127.0.0.1:8053 >/dev/null
  [ -z "${2:-}" ] || docker cp "$2" "wafi-pebble:$1" >/dev/null
  docker start wafi-pebble >/dev/null
  until curl -sk https://localhost:14000/dir >/dev/null; do sleep 0.5; done
}

# --- a profile, and renewal when the CA says so. Certificates of the "tiny"
# profile live 300 s: a renewal asked for at once comes 30 s after issue.
cid=$(docker create "$PEBBLE")
docker cp "$cid:/test/config/pebble-config.json" "$WORK/pebble-config.json" >/dev/null
docker rm "$cid" >/dev/null
python3 -I - "$WORK/pebble-config.json" <<'EOF'
import json, sys
config = json.load(open(sys.argv[1]))
config["pebble"]["profiles"]["tiny"] = {"description": "300 s", "validityPeriod": 300}
json.dump(config, open(sys.argv[1], "w"))
EOF
pebble /test/config/wafi.json "$WORK/pebble-config.json"
ari_site='
[[sites]]
name = "ari"
hosts = ["ari.wafi.test"]
kind = "llm"'
gateway ari 127.0.0.1:5001 'profile = "tiny"' "$ari_site"
wait_for 5001 ari.wafi.test "DNS:ari.wafi.test"
stop
python3 -I - "$WORK/acme-ari/certs/ari.wafi.test.pem" > "$WORK/renew.json" <<'EOF'
import json, re, sys
leaf = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n", open(sys.argv[1]).read(), re.S)
window = {"suggestedWindow": {"start": "2000-01-01T00:00:00Z", "end": "2000-01-02T00:00:00Z"}}
print(json.dumps({"certificate": leaf.group(0), "ariResponse": json.dumps(window)}))
EOF
curl -skf -X POST --data-binary @"$WORK/renew.json" https://localhost:15000/set-renewal-info/ >/dev/null \
  || fail "Pebble refused the renewal information"
gateway ari 127.0.0.1:5001 'profile = "tiny"' "$ari_site"
renewed=
for _ in $(seq 1 150); do
  [ "$(grep -c 'certificate issued' "$WORK/gateway-ari.log")" = 2 ] && renewed=1 && break
  sleep 1
done
[ -n "$renewed" ] || fail "the certificate the CA wants replaced was not renewed"
stop
echo "ok: certificate profile and renewal information"

# --- external account binding (the MAC key of Pebble's own test config)
pebble /test/config/pebble-config-external-account-bindings.json
printf '%s\n' 'zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W' > "$WORK/eab.key"
eab_site='
[[sites]]
name = "eab"
hosts = ["eab.wafi.test"]
kind = "llm"'
gateway eab 127.0.0.1:5001 "eab = { kid = \"kid-1\", hmac_key_file = \"$WORK/eab.key\" }" "$eab_site"
wait_for 5001 eab.wafi.test "DNS:eab.wafi.test"
stop
echo "ok: external account binding"
echo "PASS"
