#!/usr/bin/env bash
# The shipped units' sandboxes under real systemd: without the plugin drop-in
# a plugin fails to load (and the error says what to install); with it the
# gateway serves through the plugin; the CRS updater installs a release under
# its own settings.
#
# Uses the system manager (passwordless sudo), else the user manager, which
# cannot apply the mount and capability settings.
#
#   cargo build --release -p wafi-gateway && scripts/test/systemd-units.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
GW="${GW:-$ROOT/target/release/wafi-gateway}"
UNITS="$ROOT/deploy/gateway/systemd"

if [ ! -d /run/systemd/system ]; then
  [ -z "${GITHUB_ACTIONS:-}" ] || { echo "FAIL: no systemd on the runner" >&2; exit 1; }
  echo "SKIPPED: no systemd here (a build machine's container); GitHub's e2e job runs this"
  exit 0
fi

# Settings about the packaged install (users, paths, process supervision),
# replaced or left out here.
skip='Type|NotifyAccess|User|Group|ExecStart|ExecReload|RuntimeDirectory|RuntimeDirectoryPreserve'
skip+='|TimeoutStartSec|TimeoutStopSec|Environment|Restart|RestartSec|ReadWritePaths|ProtectHome'
skip+='|PrivateTmp|UMask|LimitNOFILE'
if [ "${SYSTEMD_USER:-}" != 1 ] && sudo -n true 2>/dev/null; then
  run=(sudo systemd-run) ctl=(sudo systemctl) identity=(-p "User=$(id -un)")
else
  run=(systemd-run --user) ctl=(systemctl --user) identity=()
  skip+='|ProtectSystem|ProtectKernelTunables|ProtectKernelModules|ProtectKernelLogs|ProtectControlGroups'
  skip+='|ProtectClock|ProtectHostname|ProtectProc|PrivateDevices|CapabilityBoundingSet|AmbientCapabilities'
  echo "user manager: mount and capability settings not applied"
fi

W=$(mktemp -d)
UNIT="wafi-sandbox-test-$$"
UPSTREAM=""
cleanup() {
  "${ctl[@]}" stop "$UNIT" >/dev/null 2>&1 || true
  [ -z "$UPSTREAM" ] || kill "$UPSTREAM" 2>/dev/null || true
  rm -rf "$W"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; tail -20 "$W"/*.log >&2 2>/dev/null || true; exit 1; }

# The [Service] settings of a unit and its drop-ins, as -p arguments.
props() {
  local line
  while IFS= read -r line; do printf -- '-p\n%s\n' "$line"; done < <(
    awk '/^\[/ { service = ($0 == "[Service]") } service && /^[A-Za-z]+=/' "$@" |
      grep -Ev "^($skip)=")
}
# sandboxed <log> <unit files...> -- <systemd-run options...> -- <command...>
sandboxed() {
  local log=$1 files=() options=() p=()
  shift
  while [ "$1" != -- ]; do files+=("$1"); shift; done
  shift
  while [ "$1" != -- ]; do options+=("$1"); shift; done
  shift
  mapfile -t p < <(props "${files[@]}")
  "${run[@]}" --quiet --collect "${options[@]}" "${p[@]}" "${identity[@]}" -p "ReadWritePaths=$W" \
    -p "StandardOutput=append:$W/$log" -p "StandardError=append:$W/$log" "$@"
}
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

plugin="$ROOT/crates/wafi-wasm/tests/plugin"
cargo build --quiet --release --target wasm32-wasip1 \
  --manifest-path "$plugin/Cargo.toml" --target-dir "$plugin/target"
cp "$plugin/target/wasm32-wasip1/release/wafi_test_plugin.wasm" "$W/plugin.wasm"

mkdir "$W/site"
echo upstream-ok > "$W/site/ok.txt"
up=$(port) listen=$(port) admin=$(port)
python3 -m http.server --bind 127.0.0.1 --directory "$W/site" "$up" >"$W/upstream.log" 2>&1 &
UPSTREAM=$!
echo "sandbox-test-token-0123456789abcdef" > "$W/admin.token"
echo '{"keys":[]}' > "$W/keys.json"
cat > "$W/gateway.toml" <<CONF
listen = "127.0.0.1:$listen"
admin_listen = "127.0.0.1:$admin"
admin_token_file = "$W/admin.token"
keys_file = "$W/keys.json"
[security]
state_dir = "$W/state"
[[plugins]]
name = "test"
file = "$W/plugin.wasm"
configuration = "deny=/blocked"
[[sites]]
name = "app"
hosts = ["app.test"]
kind = "proxy"
upstreams = ["http://127.0.0.1:$up"]
plugins = ["test"]
CONF

gateway="$UNITS/wafi-gateway.service"
if sandboxed check.log "$gateway" -- --wait -- "$GW" check --config "$W/gateway.toml"; then
  fail "a plugin loaded under the unit without the drop-in (is the drop-in still needed?)"
fi
grep -q "wafi-plugins.conf" "$W/check.log" || fail "the load error does not name the drop-in"
echo "ok: without the drop-in, refused with the hint"

sandboxed gateway.log "$gateway" "$UNITS/wafi-plugins.conf" -- --unit="$UNIT" -p Type=exec -- \
  "$GW" serve --config "$W/gateway.toml"
for _ in $(seq 100); do
  curl -sf -o /dev/null -H 'Host: app.test' "http://127.0.0.1:$listen/ok.txt" && break
  sleep 0.1
done
body=$(curl -sf -H 'Host: app.test' "http://127.0.0.1:$listen/ok.txt") || fail "not serving"
[ "$body" = upstream-ok ] || fail "unexpected body $body"
status=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: app.test' "http://127.0.0.1:$listen/blocked")
[ "$status" = 403 ] || fail "the plugin did not refuse /blocked ($status)"
"${ctl[@]}" stop "$UNIT"
echo "ok: with the drop-in, serving through the plugin"

tar -C "$ROOT/third_party" -czf "$W/crs.tar.gz" coreruleset
mkdir "$W/share"
sandboxed update.log "$UNITS/wafi-crs-update.service" -- --wait -- "$GW" waf update-crs \
  --config "$W/gateway.toml" --dir "$W/share/coreruleset" --file "$W/crs.tar.gz" --no-reload ||
  fail "the CRS updater failed under its unit's settings"
[ -f "$W/share/coreruleset/crs-setup.conf.example" ] || fail "no CRS installed"
echo "ok: CRS installed under the updater's sandbox"
