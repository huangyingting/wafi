#!/usr/bin/env bash
# Install or upgrade the WaFi Gateway on a Linux host with systemd.
# Run from the unpacked release directory:  sudo ./install.sh
#
# First install: creates the wafi user, directories, an admin token, an
# empty key file and /etc/wafi/gateway.toml from the example, then stops so
# you can edit the configuration. Upgrades: replace the binary and WAF rules,
# validate the existing configuration, restart.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root (sudo $0)" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
CONFIG=/etc/wafi/gateway.toml
# Before anything changes: the package is for one architecture (x86_64 or
# aarch64, in its name).
"$HERE/bin/wafi-gateway" version >/dev/null 2>&1 || {
  echo "$HERE/bin/wafi-gateway does not run on this $(uname -m) host: use the package for linux-$(uname -m)" >&2
  exit 1
}

id wafi >/dev/null 2>&1 || useradd --system --home-dir /var/lib/wafi --shell /usr/sbin/nologin wafi
install -d -m 0755 /etc/wafi /etc/wafi/waf
# The CRS: wafi-crs-update (running as wafi) switches versions here; the
# gateway's own sandbox keeps /usr read-only.
install -d -m 0755 -o wafi -g wafi /usr/share/wafi
install -d -m 0750 -o root -g wafi /etc/wafi/secrets
install -d -m 0750 -o wafi -g wafi /var/lib/wafi /var/lib/wafi/gateway /var/lib/wafi/gateway/security /var/log/wafi
install -d -m 0755 -o wafi -g wafi /var/lib/wafi/models

# Binary: atomic replacement, so a running process keeps its old inode.
for bin in wafi-gateway wafi-edge; do
  [ -f "$HERE/bin/$bin" ] || continue
  install -m 0755 "$HERE/bin/$bin" "/usr/local/bin/$bin.new"
  mv -f "/usr/local/bin/$bin.new" "/usr/local/bin/$bin"
done

# OWASP CRS: versioned directories, /usr/share/wafi/coreruleset a symlink to
# the one in use (as `wafi-gateway waf update-crs` maintains it). A newer
# CRS installed by update-crs is kept.
crs=/usr/share/wafi/coreruleset
bundled=$(sed -n "s/.*ver:'OWASP_CRS\/\([0-9.]*\)'.*/\1/p" "$HERE/coreruleset/rules/REQUEST-901-INITIALIZATION.conf" | head -1)
current=$(/usr/local/bin/wafi-gateway waf version --dir "$crs" 2>/dev/null || true)
if [ -z "$current" ] || { [ "$current" != "$bundled" ] && [ "$(printf '%s\n%s\n' "$current" "$bundled" | sort -V | head -1)" = "$current" ]; }; then
  # Copied outside the directory wafi owns, so root writes only where wafi
  # cannot put a link in the way.
  staging=$(mktemp -d /usr/share/.wafi-crs.XXXXXX)
  cp -r "$HERE/coreruleset/." "$staging"
  chmod -R a+rX "$staging"
  chmod 0755 "$staging"
  rm -rf "$crs-$bundled"
  mv -T "$staging" "$crs-$bundled"
  [ -d "$crs" ] && [ ! -L "$crs" ] && rm -rf "$crs"
  ln -sfn "coreruleset-$bundled" "$crs.tmp" && mv -Tf "$crs.tmp" "$crs"
  echo "OWASP CRS $bundled installed"
else
  echo "keeping OWASP CRS $current"
fi
# Owned by wafi, upgrades from a root-run updater included (links are not
# followed).
chown -R -h wafi:wafi /usr/share/wafi

if [ ! -s /etc/wafi/secrets/gateway-admin.token ]; then
  umask 077
  head -c 32 /dev/urandom | base64 | tr -d '/+=' > /etc/wafi/secrets/gateway-admin.token
  chown root:wafi /etc/wafi/secrets/gateway-admin.token
  chmod 0640 /etc/wafi/secrets/gateway-admin.token
fi
[ -s /var/lib/wafi/gateway/keys.json ] || install -m 0640 -o wafi -g wafi /dev/stdin /var/lib/wafi/gateway/keys.json <<< '{"keys":[]}'

install -d -m 0755 /etc/systemd/system /etc/logrotate.d
install -m 0644 "$HERE/systemd/wafi-gateway.service" /etc/systemd/system/wafi-gateway.service
# Weekly CRS updates: systemctl enable --now wafi-crs-update.timer
install -m 0644 "$HERE/systemd/wafi-crs-update.service" "$HERE/systemd/wafi-crs-update.timer" /etc/systemd/system/
# Kernel packet filter (optional): set [xdp] in the configuration, then
# systemctl enable --now wafi-xdp
install -m 0644 "$HERE/systemd/wafi-xdp.service" /etc/systemd/system/
install -m 0644 "$HERE/logrotate/wafi" /etc/logrotate.d/wafi
install -d -m 0755 /etc/systemd/system/logrotate.timer.d
install -m 0644 "$HERE/logrotate/hourly.conf" /etc/systemd/system/logrotate.timer.d/wafi-hourly.conf
systemctl daemon-reload

FIRST=0
if [ ! -f "$CONFIG" ]; then
  install -m 0640 -o root -g wafi "$HERE/gateway.example.toml" "$CONFIG"
  FIRST=1
fi
[ -f /etc/wafi/security.toml ] || install -m 0640 -o root -g wafi "$HERE/security.example.toml" /etc/wafi/security.toml

if [ "$FIRST" = 1 ]; then
  cat <<EOF

Installed wafi-gateway $(/usr/local/bin/wafi-gateway version | awk '{print $2}').
Next steps:
  1. Edit $CONFIG (sites, TLS contact, upstreams) and /etc/wafi/security.toml.
  2. Validate:  wafi-gateway check --config $CONFIG
     With [[plugins]]: then run this script again, before starting (it installs
     wafi-gateway.service.d/wafi-plugins.conf, without which they cannot load).
  3. Start:     systemctl enable --now wafi-gateway
  4. API keys:  runuser -u wafi -- wafi-gateway keys create --name <client>
  5. Optional:  systemctl enable --now wafi-crs-update.timer   (weekly CRS updates)
     Optional:  kernel packet filter (bans, block lists, SYN floods): set [xdp]
                in $CONFIG, then systemctl enable --now wafi-xdp
  6. Optional:  prompt-injection classifier (~740 MB):
                runuser -u wafi -- wafi-gateway guard fetch-model --dir /var/lib/wafi/models/prompt-injection
                then enable [defaults.llm.injection_model] in /etc/wafi/security.toml
EOF
  exit 0
fi

echo "validating $CONFIG"
if ! checked=$(runuser -u wafi -- /usr/local/bin/wafi-gateway check --config "$CONFIG"); then
  echo "$checked"
  exit 1
fi
echo "$checked"
# Plugins are compiled to native code: the drop-in lifting the unit's
# MemoryDenyWriteExecute is installed while there are any. The running
# process keeps its sandbox through a reload, so a change needs a restart.
dropin=/etc/systemd/system/wafi-gateway.service.d/wafi-plugins.conf
restart=0
if grep -q '^plugin ' <<< "$checked"; then
  if ! cmp -s "$HERE/systemd/wafi-plugins.conf" "$dropin"; then
    install -d -m 0755 "$(dirname "$dropin")"
    install -m 0644 "$HERE/systemd/wafi-plugins.conf" "$dropin"
    restart=1
  fi
elif [ -f "$dropin" ]; then
  rm -f "$dropin"
  restart=1
fi
[ "$restart" = 0 ] || systemctl daemon-reload
if [ "$restart" = 1 ] && systemctl is-active --quiet wafi-gateway; then
  systemctl restart wafi-gateway
  echo "wafi-gateway restarted (its sandbox changed for plugins)"
elif systemctl is-active --quiet wafi-gateway && [ -d /run/wafi-gateway ]; then
  # The running gateway hands over to the new binary without dropping a
  # connection.
  systemctl reload wafi-gateway && echo "wafi-gateway reloaded (no connection dropped)"
elif systemctl is-active --quiet wafi-gateway; then
  # Started by an older unit, which cannot hand over: restart once.
  systemctl restart wafi-gateway
  echo "wafi-gateway restarted"
else
  echo "wafi-gateway is not running; start it with: systemctl enable --now wafi-gateway"
fi
