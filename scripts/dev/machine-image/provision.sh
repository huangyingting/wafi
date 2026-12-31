#!/usr/bin/env bash
# Provisions the temporary VM a machine image is captured from
# (docs/development/machines.md, "Images"): run as root on that VM by
# build.sh, from a copy of the repository at <tree>.
#
#   provision.sh <build|rig> <tree> "<image> <version> <commit>"
#
# Every image: the job user `wafi` (passwordless sudo, like the old build
# VMs: the gate's XDP and Redis steps need it; jobs are trusted, they come
# from people with the machines' Azure roles), the open-file limit, zstd,
# the supervisor (wafi-machine-supervisor.service) and wafi-job.
#
# build (also quiet and fuzz machines): what scripts/test/gate.sh, the
# daily run and fuzzing need: build tools, clang, valgrind, Redis,
# libpcre2 and libfuzzy (the regex and ssdeep reference programs), Docker
# (Pebble for the ACME test), Node.js (V8 as the regex oracle, the
# challenge solver test), Go (the Coraza profiles), Chrome (the console
# smoke test), the kernel TLS module; Rust stable (clippy, rustfmt,
# llvm-tools, wasm32-wasip1), nightly, cargo-fuzz, cargo-llvm-cov,
# cargo-nextest, cargo-deny; the test data of scripts/test/testdata/fetch.sh
# with the guard model, and the PCRE2 and ssdeep references, in
# /opt/wafi/testdata.
#
# rig: what the benchmark rig's roles need (scripts/perf/proxies/): every
# proxy (nginx with ModSecurity, HAProxy, Envoy with coraza-proxy-wasm,
# Caddy with coraza-caddy), the load generators (wrk, wrk2, h2load), the
# backend's slow upstream; the role is applied at boot from the VM's
# wafi-role tag (rig-role.sh).
set -euo pipefail
CLASS=$1 TREE=$2 IDENTITY=${3:-}
HERE=$TREE/scripts/dev/machine-image
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
case $(uname -m) in
  x86_64) ARCH=x64 GOARCH=amd64 ;;
  aarch64) ARCH=arm64 GOARCH=arm64 ;;
  *) echo "provision.sh: unsupported $(uname -m)" >&2; exit 1 ;;
esac
NODE=v24.24.0 GO=go1.26.12
declare -A NODE_SHA=([x64]=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
  [arm64]=1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31)
declare -A GO_SHA=([amd64]=625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f
  [arm64]=f9d17b1a3568a74cf5ff519f43de64dd6b90460fb0fc875324b3df8aba991428)
DL=$(mktemp -d)
chmod 755 "$DL" # the job user runs downloads from here
trap 'rm -rf "$DL"' EXIT
step() { echo "== $(date -u +%T) $*"; }
apt_install() { apt-get install -y -qq "$@" >/dev/null; }
as_wafi() { # (from its home: the caller's directory may be closed to it)
  (cd /home/wafi && runuser -u wafi -- env HOME=/home/wafi \
    PATH=/home/wafi/.cargo/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin "$@")
}

step "packages: update"
apt-get update -qq
apt-get -y -qq -o Dpkg::Options::=--force-confold upgrade >/dev/null
apt_install curl jq rsync zstd git unzip xz-utils python3 sysstat ca-certificates

step "job user wafi"
id wafi >/dev/null 2>&1 || useradd -m -s /bin/bash -u 1500 wafi
echo 'wafi ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/90-wafi
chmod 0440 /etc/sudoers.d/90-wafi
cat >/etc/security/limits.d/90-wafi.conf <<'LIM'
* soft nofile 1048576
* hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
LIM
install -d -o wafi -g wafi /work /work/src /work/target

step "supervisor"
install -d /opt/wafi-machine
install -m 0644 "$TREE/scripts/dev/machine-supervisor/supervisor.py" "$TREE/scripts/dev/machine-supervisor/blob.py" \
  /opt/wafi-machine/
install -m 0755 "$TREE/scripts/dev/machine-supervisor/wafi-job" /usr/local/bin/wafi-job
install -m 0644 "$TREE/scripts/dev/machine-supervisor/wafi-machine-supervisor.service" /etc/systemd/system/
systemctl enable wafi-machine-supervisor.service
# What this image is (the supervisor puts it in the machine record).
echo "$IDENTITY" >/opt/wafi-machine/image

install_node() {
  [ "$(/opt/node/bin/node --version 2>/dev/null)" = "$NODE" ] && return
  step "Node.js $NODE"
  curl -sSfL -o "$DL/node.tar.xz" "https://nodejs.org/dist/$NODE/node-$NODE-linux-$ARCH.tar.xz"
  echo "${NODE_SHA[$ARCH]}  $DL/node.tar.xz" | sha256sum -c --quiet
  rm -rf /opt/node && mkdir -p /opt/node
  tar xJf "$DL/node.tar.xz" -C /opt/node --strip-components=1 --no-same-owner
  ln -sf /opt/node/bin/node /usr/local/bin/node
  ln -sf /opt/node/bin/npm /usr/local/bin/npm
}

install_go() {
  [ "$(/usr/local/go/bin/go version 2>/dev/null | awk '{print $3}')" = "$GO" ] && return
  step "Go $GO"
  curl -sSfL -o "$DL/go.tgz" "https://dl.google.com/go/$GO.linux-$GOARCH.tar.gz"
  echo "${GO_SHA[$GOARCH]}  $DL/go.tgz" | sha256sum -c --quiet
  rm -rf /usr/local/go && tar xzf "$DL/go.tgz" -C /usr/local --no-same-owner
  ln -sf /usr/local/go/bin/go /usr/local/bin/go
}

provision_build() {
  step "packages: build"
  apt_install build-essential clang lld cmake pkg-config valgrind redis-server redis-tools libpcre2-dev \
    libfuzzy-dev libssl-dev docker.io
  # The tests start Redis servers of their own; the packaged one stays off.
  systemctl disable --now redis-server >/dev/null 2>&1 || true
  usermod -aG docker wafi
  install_node
  install_go
  if [ $ARCH = x64 ] && ! command -v google-chrome >/dev/null; then
    step "Chrome"
    curl -sSfL -o "$DL/chrome.deb" https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb
    apt_install "$DL/chrome.deb"
  fi
  # The kernel TLS module (the kTLS tests), loaded at boot.
  echo tls >/etc/modules-load.d/wafi.conf

  step "Rust"
  if [ ! -x /home/wafi/.cargo/bin/rustup ]; then
    curl -sSf https://sh.rustup.rs -o "$DL/rustup.sh"
    as_wafi sh "$DL/rustup.sh" -y -q --profile minimal --no-modify-path >/dev/null
  fi
  as_wafi rustup component add clippy rustfmt llvm-tools >/dev/null
  as_wafi rustup target add wasm32-wasip1 >/dev/null
  as_wafi rustup toolchain install nightly --profile minimal >/dev/null
  # PATH for interactive logins (the jobs get theirs from the supervisor).
  # shellcheck disable=SC2016 # expanded at login
  echo 'export PATH=$HOME/.cargo/bin:/usr/local/go/bin:$PATH' >/etc/profile.d/wafi-path.sh
  step "cargo tools"
  for tool in cargo-fuzz cargo-llvm-cov cargo-nextest cargo-deny@0.22.0; do
    as_wafi cargo install --locked -q "$tool"
  done
  as_wafi rm -rf /home/wafi/.cargo/registry /home/wafi/.cargo/git

  step "test data"
  install -d -o wafi -g wafi /opt/wafi /opt/wafi/testdata
  # A copy of the tree the job user can read (fetch.sh reads its pins and
  # the guard model's from it).
  rm -rf /opt/wafi/src && cp -r "$TREE" /opt/wafi/src && chown -R wafi:wafi /opt/wafi/src
  local t=/opt/wafi/src/scripts/test/testdata
  as_wafi env WAFI_TEST_DATA=/opt/wafi/testdata "$t/fetch.sh" >/dev/null
  as_wafi env WAFI_TEST_DATA=/opt/wafi/testdata "$t/fetch.sh" guard_model >/dev/null
  as_wafi env WAFI_TEST_DATA=/opt/wafi/testdata "$t/pcre-ref.sh" >/dev/null
  as_wafi env WAFI_TEST_DATA=/opt/wafi/testdata "$t/ssdeep-ref.sh" >/dev/null
  rm -rf /opt/wafi/src
  du -sh /opt/wafi/testdata
  echo "valgrind $(valgrind --version | sed 's/valgrind-//'), $(as_wafi rustc --version | cut -d' ' -f2-)," \
    "$(as_wafi rustc +nightly --version | cut -d' ' -f2-), $(as_wafi cargo fuzz --version)," \
    "node $(node --version), $(go version | cut -d' ' -f3)"
}

provision_rig() {
  local P=$TREE/scripts/perf/proxies
  step "packages: rig"
  apt_install nginx libnginx-mod-http-modsecurity haproxy wrk nghttp2-client build-essential libssl-dev \
    zlib1g-dev openssl linux-tools-common "linux-tools-$(uname -r)" || \
    apt_install nginx libnginx-mod-http-modsecurity haproxy wrk nghttp2-client build-essential libssl-dev zlib1g-dev
  # Started by the role (backend) or by bench-proxy (proxy), not at boot.
  systemctl disable --now nginx haproxy >/dev/null 2>&1 || true
  install_go
  if ! command -v wrk2 >/dev/null; then
    step "wrk2"
    git clone -q https://github.com/giltene/wrk2 "$DL/wrk2"
    make -C "$DL/wrk2" -j"$(nproc)" >/dev/null 2>&1
    install -m 0755 "$DL/wrk2/wrk" /usr/local/bin/wrk2
  fi
  step "Envoy, coraza-proxy-wasm"
  mkdir -p /opt/bench
  local url
  url=$(curl -fsSL https://api.github.com/repos/envoyproxy/envoy/releases/latest |
    jq -r '.assets[] | select(.name | test("^envoy-[0-9.]+-linux-x86_64$")) | .browser_download_url')
  curl -fsSL -o /usr/local/bin/envoy "$url" && chmod +x /usr/local/bin/envoy
  url=$(curl -fsSL https://api.github.com/repos/corazawaf/coraza-proxy-wasm/releases/latest |
    jq -r '.assets[] | select(.name | test("zip$")) | .browser_download_url' | head -1)
  curl -fsSL -o "$DL/cpw.zip" "$url" && unzip -o -q "$DL/cpw.zip" -d "$DL/cpw"
  find "$DL/cpw" -name '*.wasm' -exec cp {} /opt/bench/coraza-proxy-wasm.wasm \;
  step "Caddy with coraza-caddy"
  (
    export HOME=/root GOPATH=/root/go GOCACHE=/root/.cache/go PATH=/usr/local/go/bin:$PATH
    go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
    cd "$DL" && /root/go/bin/xcaddy build --with github.com/corazawaf/coraza-caddy/v2 --output /usr/local/bin/caddy >/dev/null 2>&1
    rm -rf /root/go /root/.cache/go
  )
  step "the backend's slow upstream"
  (
    mkdir -p "$DL/slow" && cp "$P/slow.go" "$DL/slow/" && cd "$DL/slow" &&
      HOME=/root GOCACHE=$DL/gocache /usr/local/go/bin/go build -o /usr/local/bin/slow slow.go
  )
  step "rig roles"
  install -d /opt/wafi-machine/rig
  install -m 0755 "$P"/{common.sh,backend.sh,client.sh,proxy.sh} /opt/wafi-machine/rig/
  install -m 0644 "$P/slow.go" /opt/wafi-machine/rig/
  install -m 0755 "$HERE/rig-role.sh" /opt/wafi-machine/rig-role.sh
  install -m 0644 "$HERE/wafi-rig-role.service" /etc/systemd/system/
  systemctl enable wafi-rig-role.service
  echo "$(nginx -v 2>&1), $(haproxy -v | head -1), $(envoy --version 2>&1 | grep -m1 version), $(caddy version | head -1)," \
    "coraza-proxy-wasm $(stat -c %s /opt/bench/coraza-proxy-wasm.wasm) bytes, wrk2 $(command -v wrk2), slow $(command -v slow)"
}

case $CLASS in
  build) provision_build ;;
  rig) provision_rig ;;
  *) echo "provision.sh: unknown image $CLASS" >&2; exit 2 ;;
esac

step "clean up"
apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*
{ journalctl --rotate && journalctl --vacuum-time=1s; } >/dev/null 2>&1 || true
step "done"
