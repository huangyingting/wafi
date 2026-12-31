#!/bin/bash
# What the gate and the daily run need on the build VM beyond the stable
# toolchain (docs/development/build-and-rigs.md), installed on the OS disk,
# which survives deallocation. Idempotent and quick when everything is
# there: build-vm-up.sh runs it when it creates the VM, gates.sh and
# daily.sh before every run (serialised by a lock), so a VM recreated or
# provisioned by an older version of this script catches up on its own.
#
#   apt     build tools, valgrind (callgrind instruction counts), Redis (the
#           shared-state tests), libpcre2 and libfuzzy (the regex and ssdeep
#           reference programs), Docker (Pebble for the ACME test)
#   nightly the nightly toolchain and cargo-fuzz (fuzzing, the daily run)
#   Node.js the challenge solver test and V8 as the regex oracle
#   Go      the Coraza engine profiles (scripts/test/testdata/mirror.sh)
#   Chrome  the console smoke test (headless)
#   tls     the kernel TLS module (the kTLS tests), loaded at boot
#
# Runs as the build user (azureuser) with sudo; the last line names the
# versions.
set -euo pipefail
# shellcheck disable=SC1090,SC1091
source ~/.cargo/env
NODE=v24.24.0 NODE_SHA=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
GO=go1.26.12 GO_SHA=625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f
apt_install() { sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null; }
DL=$(mktemp -d)
trap 'rm -rf "$DL"' EXIT

pkgs=(build-essential clang cmake pkg-config git jq rsync valgrind curl unzip xz-utils
  redis-server redis-tools libpcre2-dev libfuzzy-dev docker.io)
missing=()
for p in "${pkgs[@]}"; do dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p"); done
if [ ${#missing[@]} -gt 0 ]; then
  echo "provision: apt ${missing[*]}"
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
  apt_install "${missing[@]}"
  # The tests start Redis servers of their own; the packaged one stays off.
  sudo systemctl disable --now redis-server >/dev/null 2>&1 || true
fi
id -nG | grep -qw docker || getent group docker | grep -qw "$USER" || sudo usermod -aG docker "$USER"

if [ "$(/opt/node/bin/node --version 2>/dev/null)" != "$NODE" ]; then
  echo "provision: Node.js $NODE"
  curl -sSfL -o "$DL/node.tar.xz" "https://nodejs.org/dist/$NODE/node-$NODE-linux-x64.tar.xz"
  echo "$NODE_SHA  $DL/node.tar.xz" | sha256sum -c --quiet
  sudo rm -rf /opt/node && sudo mkdir -p /opt/node
  sudo tar xJf "$DL/node.tar.xz" -C /opt/node --strip-components=1 --no-same-owner
  sudo ln -sf /opt/node/bin/node /usr/local/bin/node
fi

if [ "$(/usr/local/go/bin/go version 2>/dev/null | awk '{print $3}')" != "$GO" ]; then
  echo "provision: Go $GO"
  curl -sSfL -o "$DL/go.tgz" "https://dl.google.com/go/$GO.linux-amd64.tar.gz"
  echo "$GO_SHA  $DL/go.tgz" | sha256sum -c --quiet
  sudo rm -rf /usr/local/go && sudo tar xzf "$DL/go.tgz" -C /usr/local --no-same-owner
  sudo ln -sf /usr/local/go/bin/go /usr/local/bin/go
fi

if ! command -v google-chrome >/dev/null; then
  echo "provision: Chrome"
  curl -sSfL -o "$DL/chrome.deb" https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$DL/chrome.deb" >/dev/null
fi

if ! grep -qx tls /etc/modules-load.d/wafi.conf 2>/dev/null; then
  echo tls | sudo tee /etc/modules-load.d/wafi.conf >/dev/null
fi
lsmod | grep -qw '^tls' || sudo modprobe tls

rustup toolchain list | grep -q '^nightly' || rustup toolchain install nightly --profile minimal >/dev/null
command -v cargo-fuzz >/dev/null || cargo install cargo-fuzz --locked -q
echo "valgrind $(valgrind --version | sed 's/valgrind-//'), $(rustc +nightly --version | cut -d' ' -f2-)," \
  "$(cargo fuzz --version), node $(node --version), $(go version | cut -d' ' -f3)"
