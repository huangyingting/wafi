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
#   base      ca-certificates curl git jq python3 python3-yaml zstd xz-utils unzip rsync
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
#   eval      the evaluation's external tools (scripts/eval), in
#             /opt/wafi-eval-tools (needs go): h2spec, h3spec (x86-64),
#             smuggler, gorilla/websocket's Autobahn echo server, GoTestWAF
#             with its test cases, BlazeHTTP's release (x86-64) and source,
#             go-ftw's source (the proxy kit's CRS corpus runner; both with
#             their Go modules, for the kits' patched builds),
#             and the sources of AutoSpear, WAF-A-MoLE and waf-bypass (their
#             Python packages are installed on the rig's client)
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
# The evaluation's tools (eval).
EVAL_TOOLS=${WAFI_EVAL_TOOLS:-/opt/wafi-eval-tools}
H2SPEC=70ac2294010887f48b18e2d64f5cccd48421fad1    # 2.6.0
H3SPEC=v0.1.15
SMUGGLER=2be871e6151ce85167a277fab21c74c851d8b20b
GORILLA=v1.5.3
GOTESTWAF=5daeba073823a57e79ba922beef0c2d92a8dd776 # 0.5.11
BLAZEHTTP=0.3.0
GOFTW=2.7.0
AUTOSPEAR=97e7163f8568440bdeb9ce58e918ea6fa7d0bc54
WAFAMOLE=4a2cb9438f874ec0d09acaa04402174cc6334880
WAFBYPASS=887f2f9d4667bc72c89a1384e1445925a10413c4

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
  # The evaluation's tools: sources (any architecture) and x86-64 binaries.
  [h2spec-any]=791b995048c7e2a2895ed2c019eb9abe46015c3a7a6107cb9ea3f5e5f311da39
  [h3spec-x86_64]=c3c5f497153f4ba81f82023791ba7f9a4bc46d4141211e614196f141c5996830
  [smuggler-any]=b90437bb161a1ab4a1ed3decdc7d803a844d7bfdf4684801afeb0d5cd7d7a059
  [gorilla-any]=707f217e9a46c516c289b71c45a4e51b11b5e0fcec54c1fbfecde47b8a001799
  [gotestwaf-any]=09de65b11232f56b5dc6b570ba912b89d81ae5fd95511ba049b87f0a85c35265
  [blazehttp-x86_64]=b4bda6cbb452140f5f4343f37439304ea7619d0976592cf7997084d8bd412ece
  [blazehttp-src-any]=9f3ad0abb7cd9bc8d9e3857b3b08fe16cf875478f3093f8238b06fed60c51acb
  [goftw-any]=956320478c13b37d770374f7c44c2be47a2059c1a26cd4f6f26af1162bde9832
  [autospear-any]=eee0998bc69ed05824393b2e57909f847eac229b5f42571d92de482dadcafcb6
  [wafamole-any]=362cea80e20566c90162a9a8499f6b28eaa869730cdeb4b2d0da22ee17bfed17
  [wafbypass-any]=bf77c6d68c2761dc0746011c0f10bac39bbbc835b144052881a857d675605e56
)

declare -A APT=(
  [base]="ca-certificates curl git jq python3 python3-yaml zstd xz-utils unzip rsync openssl sudo iproute2 procps kmod openssh-client"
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
ALL=(base build clang valgrind redis pcre2 fuzzy modsec rust nightly nextest fuzz deny llvm-cov node go eval chrome docker)

ARCH=$(uname -m)
case $ARCH in x86_64 | aarch64) ;; *) echo "install-tools.sh: unsupported $ARCH" >&2; exit 1 ;; esac
SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo
CARGO_BIN=${CARGO_HOME:-$HOME/.cargo}/bin
export PATH=$CARGO_BIN:$PATH
DL=$(mktemp -d)
trap 'rm -rf "$DL"' EXIT
say() { echo "install-tools: $*"; }

# fetch <name> <url>: download to $DL/<name>, checked against
# SHA[<name>-<arch>], or SHA[<name>-any] for a source archive.
fetch() {
  curl -sSfL --retry 3 --connect-timeout 20 --speed-limit 1024 --speed-time 60 -o "$DL/$1" "$2"
  echo "${SHA[$1-$ARCH]:-${SHA[$1-any]}}  $DL/$1" | sha256sum -c --quiet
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
  $SUDO apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=60 update -qq
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=60 install -y -qq --no-install-recommends "${missing[@]}" >/dev/null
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

# The evaluation's tools, built from their pinned sources with Go, in
# EVAL_TOOLS (one directory per tool and version, so a new pin installs
# beside the old). The scripts copy them to the rig's hosts.
install_eval() {
  local d=$EVAL_TOOLS go=/usr/local/go/bin/go
  [ -x "$go" ] || go=go
  # The Go module proxy drops HTTP/2 streams now and then (INTERNAL_ERROR):
  # HTTP/1.1, and three tries.
  export GODEBUG=http2client=0
  retry() { local i; for i in 1 2 3; do "$@" && return; sleep 5; done; return 1; }
  $SUDO mkdir -p "$d" && $SUDO chown "$(id -u):$(id -g)" "$d"
  if [ ! -x "$d/h2spec-$H2SPEC/h2spec" ]; then
    say "h2spec ${H2SPEC:0:12}"
    fetch h2spec "https://github.com/summerwind/h2spec/archive/$H2SPEC.tar.gz"
    tar xzf "$DL/h2spec" -C "$DL"
    (cd "$DL/h2spec-$H2SPEC" && GOFLAGS=-mod=mod CGO_ENABLED=0 retry "$go" build -o "$d/h2spec-$H2SPEC/h2spec" ./cmd/h2spec)
  fi
  if [ "$ARCH" = x86_64 ] && [ ! -x "$d/h3spec-$H3SPEC/h3spec" ]; then
    say "h3spec $H3SPEC"
    fetch h3spec "https://github.com/kazu-yamamoto/h3spec/releases/download/$H3SPEC/h3spec-linux-x86_64"
    install -D -m 0755 "$DL/h3spec" "$d/h3spec-$H3SPEC/h3spec"
  fi
  if [ ! -f "$d/smuggler-$SMUGGLER/smuggler.py" ]; then
    say "smuggler ${SMUGGLER:0:12}"
    fetch smuggler "https://github.com/defparam/smuggler/archive/$SMUGGLER.tar.gz"
    tar xzf "$DL/smuggler" -C "$d"
  fi
  if [ ! -x "$d/wsecho-$GORILLA/wsecho" ]; then
    say "the Autobahn echo server of gorilla/websocket $GORILLA"
    fetch gorilla "https://github.com/gorilla/websocket/archive/refs/tags/$GORILLA.tar.gz"
    tar xzf "$DL/gorilla" -C "$DL"
    (cd "$DL"/websocket-*/ && CGO_ENABLED=0 retry "$go" build -o "$d/wsecho-$GORILLA/wsecho" ./examples/autobahn)
  fi
  if [ ! -x "$d/gotestwaf-$GOTESTWAF/gotestwaf" ]; then
    say "GoTestWAF ${GOTESTWAF:0:12}"
    fetch gotestwaf "https://github.com/wallarm/gotestwaf/archive/$GOTESTWAF.tar.gz"
    tar xzf "$DL/gotestwaf" -C "$d"
    (cd "$d/gotestwaf-$GOTESTWAF" && CGO_ENABLED=0 retry "$go" build -o gotestwaf ./cmd/gotestwaf)
  fi
  if [ ! -f "$d/blazehttp-$BLAZEHTTP/.done" ]; then
    say "BlazeHTTP $BLAZEHTTP"
    rm -rf "$d/blazehttp-$BLAZEHTTP"
    fetch blazehttp-src "https://github.com/chaitin/blazehttp/archive/refs/tags/v$BLAZEHTTP.tar.gz"
    mkdir -p "$d/blazehttp-$BLAZEHTTP/src"
    tar xzf "$DL/blazehttp-src" -C "$d/blazehttp-$BLAZEHTTP/src" --strip-components=1
    # The modules its build needs (GOMODCACHE=$d/go-mod), so that the
    # evaluation's patched build (scripts/eval/waf/blazehttp.sh) needs no
    # network.
    (cd "$d/blazehttp-$BLAZEHTTP/src" && GOMODCACHE="$d/go-mod" retry "$go" mod download)
    if [ "$ARCH" = x86_64 ]; then
      fetch blazehttp "https://github.com/chaitin/blazehttp/releases/download/v$BLAZEHTTP/blazehttp_${BLAZEHTTP}_linux_amd64.zip"
      unzip -q -o "$DL/blazehttp" -d "$d/blazehttp-$BLAZEHTTP/release"
    fi
    touch "$d/blazehttp-$BLAZEHTTP/.done"
  fi
  if [ ! -f "$d/goftw-$GOFTW/.done" ]; then
    say "go-ftw $GOFTW (source and modules)"
    rm -rf "$d/goftw-$GOFTW"
    fetch goftw "https://github.com/coreruleset/go-ftw/archive/refs/tags/v$GOFTW.tar.gz"
    mkdir -p "$d/goftw-$GOFTW/src"
    tar xzf "$DL/goftw" -C "$d/goftw-$GOFTW/src" --strip-components=1
    (cd "$d/goftw-$GOFTW/src" && GOMODCACHE="$d/go-mod" retry "$go" mod download)
    touch "$d/goftw-$GOFTW/.done"
  fi
  # Sources only: name, commit, GitHub repository.
  local src name commit repo
  for src in "autospear $AUTOSPEAR u21h2/AutoSpear" "wafamole $WAFAMOLE AvalZ/WAF-A-MoLE" \
    "wafbypass $WAFBYPASS nemesida-waf/waf-bypass"; do
    read -r name commit repo <<<"$src"
    [ -d "$d/$name-$commit" ] && continue
    say "$name ${commit:0:12} (source)"
    fetch "$name" "https://codeload.github.com/$repo/tar.gz/$commit"
    mkdir -p "$d/$name-$commit.part"
    tar xzf "$DL/$name" -C "$d/$name-$commit.part" --strip-components=1 --no-same-owner
    mv "$d/$name-$commit.part" "$d/$name-$commit"
  done
  # The pinned version of each, by a name without it (what the scripts use).
  local t
  for t in "h2spec-$H2SPEC" "h3spec-$H3SPEC" "smuggler-$SMUGGLER" "wsecho-$GORILLA" "gotestwaf-$GOTESTWAF" "blazehttp-$BLAZEHTTP" "goftw-$GOFTW" \
    "autospear-$AUTOSPEAR" "wafamole-$WAFAMOLE" "wafbypass-$WAFBYPASS"; do
    [ -e "$d/$t" ] && ln -sfn "$t" "$d/${t%%-*}"
  done
  chmod -R a+rX "$d"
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
  v sh -c "ls -d $EVAL_TOOLS/h2spec-$H2SPEC $EVAL_TOOLS/gotestwaf-$GOTESTWAF >/dev/null && echo eval tools"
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
    eval) install_eval ;;
    chrome) install_chrome ;;
    docker) install_docker ;;
    redis)
      # The tests start Redis servers of their own; the packaged one stays off.
      if command -v systemctl >/dev/null && systemctl is-active -q redis-server 2>/dev/null; then
        $SUDO systemctl disable --now redis-server >/dev/null 2>&1 || true
      fi ;;
  esac
done
