#!/usr/bin/env bash
# The tools WaFi's builds, tests, fuzzing and benchmarks need, at pinned
# versions: the one list behind the machines' container image
# (docker/build/Dockerfile) and GitHub CI's setup steps
# (.github/workflows/ci.yml, nightly.yml), so that a job on a machine and
# the same job on GitHub use the same tools without CI pulling the image
# (docs/development/machines.md, "How to add a tool").
#
#   scripts/dev/install-tools.sh TOOL...     install these (all: every one)
#   scripts/dev/install-tools.sh --versions  print what is installed (exit 1
#                                            when a tool is missing)
#
# Tools:
#   rust      Rust stable (RUST below; clippy, rustfmt, the wasm32-wasip1
#             target), the default toolchain
#   nightly   Rust nightly of a fixed date (NIGHTLY; fuzzing), minimal, as
#             the toolchain named nightly
#   nextest   cargo-nextest
#   fuzz      cargo-fuzz, built (needs rust: see install_fuzz)
#   deny      cargo-deny
#   llvm-cov  cargo-llvm-cov and the llvm-tools component (needs rust)
#   node      Node.js (V8 as the regex oracle, the challenge solver test)
#   go        Go (the Coraza profiles, the benchmarks' Go helpers)
#   chrome    Chrome for Testing, x86-64 only (the console smoke test),
#             as /usr/local/bin/google-chrome
#   docker    the Docker CLI (Pebble for the ACME test; the daemon is the
#             host's)
#   base      ca-certificates curl git jq python3 zstd xz-utils unzip rsync
#             openssl sudo iproute2 procps kmod openssh-client (a rig job
#             drives the proxy and backend over ssh and scp)
#   build     build-essential pkg-config cmake libssl-dev
#   clang     clang and lld (the XDP program, the C references)
#   valgrind  valgrind (callgrind instruction counts)
#   redis     redis-server, redis-tools (the tests start their own servers;
#             the packaged service is stopped)
#   pcre2     libpcre2-dev (the regex reference program)
#   fuzzy     libfuzzy-dev (the ssdeep reference program)
#   modsec    libmodsecurity's build dependencies (the WAF engine
#             comparison builds it: scripts/perf/waf-engine/run.sh)
#
# Everything downloaded is pinned by version and checked against its
# SHA-256 below; the apt packages are Ubuntu 24.04's (the series pins
# them; the image's weekly rebuild takes the security updates). A tool
# already at its version is skipped, so a second run is quick. Runs as
# root or as a user with sudo (GitHub's runners). Rust goes to RUSTUP_HOME
# and CARGO_HOME (default ~/.rustup, ~/.cargo), the cargo tools to
# $CARGO_HOME/bin, Node.js to /opt/node, Go to /usr/local/go, Chrome to
# /opt/chrome, with links in /usr/local/bin.
set -euo pipefail

RUST=1.101.0
NIGHTLY=nightly-2026-12-30
RUSTUP=1.29.4
NEXTEST=0.9.155
FUZZ=0.13.2
DENY=0.22.0
LLVM_COV=0.9.4
NODE=v24.24.0
GO=go1.26.12
CHROME=159.0.8154.112
DOCKER=29.10.2

declare -A SHA=(
  [rustup-init-x86_64]=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
  [rustup-init-aarch64]=62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125
  [nextest-x86_64]=57a03a92e0777006803c182d1008645f63970ee1a6ccba205f06ae9971d3ded3
  [nextest-aarch64]=5465383920850ab756b0f60e7fabac597413be404d0dc06eb1019553d8f579e5
  [deny-x86_64]=98c56e6a408bfa5c3c60744b6015aaa6aa08f743fdeb88386d06fca035bb1786
  [deny-aarch64]=4818d44cdcac285776336504fca722493ab634d3377b94a462e98aad3f41484a
  [llvm-cov-x86_64]=d01fe75620737e7319bedcee93cd3a44d312ed0c0702cff6d4ea3e1a1f98b482
  [llvm-cov-aarch64]=ec696360f94e7fca7ab941f4ac234edb5e6172c3132eff7fd6458b240f8d22b9
  [node-x86_64]=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
  [node-aarch64]=1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31
  [go-x86_64]=625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f
  [go-aarch64]=f9d17b1a3568a74cf5ff519f43de64dd6b90460fb0fc875324b3df8aba991428
  [chrome-x86_64]=6b10f4a9d82f26bff4c2ad4884f3ff955245de7cd8c9ec0745eee485fdd2f4eb
  [docker-x86_64]=6813af07af22b513006ef8c5a06ce9de8e19342274fdd300999ebd11ef5501d9
  [docker-aarch64]=99b00c61e432feedd1c723fb95c9d8b639e7d46948d527346764f467611d205f
)

declare -A APT=(
  [base]="ca-certificates curl git jq python3 zstd xz-utils unzip rsync openssl sudo iproute2 procps kmod openssh-client"
  [build]="build-essential pkg-config cmake libssl-dev"
  [clang]="clang lld"
  [valgrind]="valgrind"
  [redis]="redis-server redis-tools"
  [pcre2]="libpcre2-dev"
  [fuzzy]="libfuzzy-dev"
  [modsec]="libxml2-dev libyajl-dev libcurl4-openssl-dev liblmdb-dev libmaxminddb-dev zlib1g-dev"
  # What Chrome links (readelf -d), by its Ubuntu 24.04 package names.
  [chrome]="libglib2.0-0t64 libnspr4 libnss3 libatk1.0-0t64 libatk-bridge2.0-0t64 libatspi2.0-0t64
    libdbus-1-3 libcups2t64 libexpat1 libxcb1 libxkbcommon0 libasound2t64 libgbm1 libx11-6 libxext6
    libcairo2 libpango-1.0-0 libudev1 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 fonts-liberation"
)
ALL=(base build clang valgrind redis pcre2 fuzzy modsec rust nightly nextest fuzz deny llvm-cov node go chrome docker)

ARCH=$(uname -m)
case $ARCH in x86_64 | aarch64) ;; *) echo "install-tools.sh: unsupported $ARCH" >&2; exit 1 ;; esac
SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo
CARGO_BIN=${CARGO_HOME:-$HOME/.cargo}/bin
export PATH=$CARGO_BIN:$PATH
DL=$(mktemp -d)
trap 'rm -rf "$DL"' EXIT
say() { echo "install-tools: $*"; }

# fetch <name> <url>: download to $DL/<name>, checked against SHA[<name>-<arch>].
fetch() {
  curl -sSfL --retry 3 -o "$DL/$1" "$2"
  echo "${SHA[$1-$ARCH]}  $DL/$1" | sha256sum -c --quiet
}
# have <command> <version>: the command is there and says this version.
have() { command -v "$1" >/dev/null && "$1" --version 2>/dev/null | head -1 | grep -qF "$2"; }
# The same for a cargo subcommand (cargo-llvm-cov answers only through cargo).
have_cargo() { command -v cargo >/dev/null && cargo "${1#cargo-}" --version 2>/dev/null | head -1 | grep -qF "$2"; }
# A cargo tool from its release archive: name, binary, version, url.
cargo_tool() {
  have_cargo "$2" "$3" && return
  say "$2 $3"
  fetch "$1" "$4"
  mkdir -p "$DL/$1.x" "$CARGO_BIN"
  tar xzf "$DL/$1" -C "$DL/$1.x"
  install -m 0755 "$(find "$DL/$1.x" -type f -name "$2")" "$CARGO_BIN/$2"
}

install_apt() {
  local missing=() p
  for p in "$@"; do dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p"); done
  [ ${#missing[@]} -gt 0 ] || return 0
  say "apt ${missing[*]}"
  $SUDO apt-get update -qq
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${missing[@]}" >/dev/null
}

install_rust() {
  if ! command -v rustup >/dev/null; then
    say "rustup $RUSTUP"
    # (named rustup-init: rustup acts by the name it is called by)
    fetch rustup-init "https://static.rust-lang.org/rustup/archive/$RUSTUP/$ARCH-unknown-linux-gnu/rustup-init"
    chmod +x "$DL/rustup-init"
    "$DL/rustup-init" -y -q --no-modify-path --profile minimal --default-toolchain none >/dev/null
  fi
  if rustup toolchain list | grep -q "^$RUST-"; then
    rustup -q component add --toolchain "$RUST" clippy rustfmt
    rustup -q target add --toolchain "$RUST" wasm32-wasip1
  else
    say "Rust $RUST"
    rustup -q toolchain install --no-self-update "$RUST" --profile minimal -c clippy,rustfmt -t wasm32-wasip1
  fi
  rustup -q default "$RUST"
  # On GitHub's runners (thrown away after the job) the preinstalled stable
  # goes: Swatinem/rust-cache keys on every installed toolchain, so the key
  # then moves with RUST only, not with the runner image's Rust. CARGO_HOME
  # is exported as dtolnay/rust-toolchain did (the key hashes it too).
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}" >>"$GITHUB_ENV"
    rustup toolchain list | awk '{print $1}' | grep -v -e "^$RUST-" -e '^nightly-' |
      while read -r t; do rustup -q toolchain uninstall "$t"; done || true
  fi
}

# The dated nightly under the name nightly, which the scripts use (cargo
# +nightly fuzz): rustup links no custom toolchain by that name, so the
# directory is renamed. A rustup update would move it; nothing runs one.
install_nightly() {
  local home=${RUSTUP_HOME:-$HOME/.rustup} host=$ARCH-unknown-linux-gnu
  grep -qx "date = \"${NIGHTLY#nightly-}\"" \
    "$home/toolchains/nightly-$host/lib/rustlib/multirust-channel-manifest.toml" 2>/dev/null && return
  say "Rust $NIGHTLY as nightly"
  rustup toolchain uninstall nightly >/dev/null 2>&1 || true
  rustup -q toolchain install --no-self-update "$NIGHTLY" --profile minimal >/dev/null
  mv "$home/toolchains/$NIGHTLY-$host" "$home/toolchains/nightly-$host"
  mv "$home/update-hashes/$NIGHTLY-$host" "$home/update-hashes/nightly-$host"
}

# Built, not the release binary: cargo-fuzz builds for the target it was
# itself built for, and the release binary is musl (the sanitizers need
# glibc). Needs rust (and a C compiler).
install_fuzz() {
  have_cargo cargo-fuzz "$FUZZ" && return
  say "cargo-fuzz $FUZZ (built)"
  cargo install -q --locked --root "$CARGO_BIN/.." cargo-fuzz --version "$FUZZ"
}

install_llvm_cov() {
  rustup component list --installed | grep -q '^llvm-tools' || rustup -q component add llvm-tools >/dev/null
  cargo_tool llvm-cov cargo-llvm-cov "$LLVM_COV" \
    "https://github.com/taiki-e/cargo-llvm-cov/releases/download/v$LLVM_COV/cargo-llvm-cov-$ARCH-unknown-linux-gnu.tar.gz"
}

install_node() {
  [ "$(/opt/node/bin/node --version 2>/dev/null)" = "$NODE" ] && return
  say "Node.js $NODE"
  local a=x64; [ "$ARCH" = aarch64 ] && a=arm64
  fetch node "https://nodejs.org/dist/$NODE/node-$NODE-linux-$a.tar.xz"
  $SUDO rm -rf /opt/node && $SUDO mkdir -p /opt/node
  $SUDO tar xJf "$DL/node" -C /opt/node --strip-components=1 --no-same-owner
  $SUDO ln -sf /opt/node/bin/node /opt/node/bin/npm /opt/node/bin/npx /usr/local/bin/
}

install_go() {
  [ "$(/usr/local/go/bin/go version 2>/dev/null | cut -d' ' -f3)" = "$GO" ] && return
  say "Go $GO"
  local a=amd64; [ "$ARCH" = aarch64 ] && a=arm64
  fetch go "https://dl.google.com/go/$GO.linux-$a.tar.gz"
  $SUDO rm -rf /usr/local/go && $SUDO tar xzf "$DL/go" -C /usr/local --no-same-owner
  $SUDO ln -sf /usr/local/go/bin/go /usr/local/go/bin/gofmt /usr/local/bin/
}

install_chrome() {
  if [ "$ARCH" != x86_64 ]; then say "chrome: none for $ARCH, skipped"; return; fi
  # shellcheck disable=SC2086 # a list of package names
  install_apt ${APT[chrome]}
  have /opt/chrome/chrome "$CHROME" && return
  say "Chrome $CHROME"
  fetch chrome "https://storage.googleapis.com/chrome-for-testing-public/$CHROME/linux64/chrome-linux64.zip"
  unzip -q "$DL/chrome" -d "$DL"
  $SUDO rm -rf /opt/chrome && $SUDO mv "$DL/chrome-linux64" /opt/chrome
  $SUDO ln -sf /opt/chrome/chrome /usr/local/bin/google-chrome
}

install_docker() {
  have docker "$DOCKER" && return
  say "Docker CLI $DOCKER"
  fetch docker "https://download.docker.com/linux/static/stable/$ARCH/docker-$DOCKER.tgz"
  mkdir -p "$DL/docker.x"
  tar xzf "$DL/docker" -C "$DL/docker.x" docker/docker
  $SUDO install -m 0755 "$DL/docker.x/docker/docker" /usr/local/bin/docker
}

# The first line of a command's output, or that it is missing (counted).
MISSING=0
v() { "$@" 2>/dev/null | head -1 || { echo "$1: missing"; MISSING=$((MISSING + 1)); }; }
versions() {
  v rustc --version
  v rustc +nightly --version
  v cargo --version
  v cargo-clippy --version
  v rustfmt --version
  rustup target list --installed 2>/dev/null | tr '\n' ' ' && echo
  v cargo nextest --version
  v cargo fuzz --version
  v cargo llvm-cov --version
  v cargo deny --version
  printf 'node '; v node --version
  v go version
  if [ "$ARCH" = x86_64 ]; then v google-chrome --version; fi
  v docker --version
  v valgrind --version
  v redis-server --version
  v clang --version
  v ld.lld --version
  v pkg-config --modversion --print-errors libpcre2-8
  v sh -c 'test -f /usr/include/yajl/yajl_parse.h && test -f /usr/include/lmdb.h && echo modsec build dependencies'
  v zstd --version
  v jq --version
  v python3 --version
  v git --version
  v sh -c 'command -v ssh >/dev/null && ssh -V 2>&1'
  v curl --version
  [ "$MISSING" = 0 ]
}

[ $# -gt 0 ] || { sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 2; }
if [ "$1" = --versions ]; then versions; exit; fi
tools=()
for t in "$@"; do
  if [ "$t" = all ]; then tools+=("${ALL[@]}"); else tools+=("$t"); fi
done
# The apt packages first, in one apt-get, then the rest in the order given.
pkgs=()
for t in "${tools[@]}"; do
  case " ${ALL[*]} " in *" $t "*) ;; *) echo "install-tools.sh: unknown tool $t" >&2; exit 2 ;; esac
  [ "$t" = chrome ] && continue
  if [ -n "${APT[$t]:-}" ]; then read -ra p <<<"${APT[$t]}" && pkgs+=("${p[@]}"); fi
done
[ ${#pkgs[@]} -eq 0 ] || install_apt "${pkgs[@]}"
for t in "${tools[@]}"; do
  case $t in
    rust) install_rust ;;
    nightly) install_nightly ;;
    nextest)
      cargo_tool nextest cargo-nextest "$NEXTEST" \
        "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-$NEXTEST/cargo-nextest-$NEXTEST-$ARCH-unknown-linux-gnu.tar.gz" ;;
    fuzz) install_fuzz ;;
    deny)
      cargo_tool deny cargo-deny "$DENY" \
        "https://github.com/EmbarkStudios/cargo-deny/releases/download/$DENY/cargo-deny-$DENY-$ARCH-unknown-linux-musl.tar.gz" ;;
    llvm-cov) install_llvm_cov ;;
    node) install_node ;;
    go) install_go ;;
    chrome) install_chrome ;;
    docker) install_docker ;;
    redis)
      # The tests start Redis servers of their own; the packaged one stays off.
      if command -v systemctl >/dev/null && systemctl is-active -q redis-server 2>/dev/null; then
        $SUDO systemctl disable --now redis-server >/dev/null 2>&1 || true
      fi ;;
  esac
done
