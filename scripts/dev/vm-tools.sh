#!/bin/bash
# The tools the daily run needs on the build VM beyond the build packages
# (docs/development/build-and-rigs.md), installed only when missing, so it
# is cheap to run every time: valgrind (callgrind instruction counts), the
# nightly toolchain and cargo-fuzz (fuzzing), Node.js 24 (V8, the oracle
# of tools/compare's ECMA-262 pattern test). Runs ON the VM as azureuser:
#   ssh <vm> bash -s < scripts/dev/vm-tools.sh
# (scripts/dev/build-vm-up.sh and scripts/dev/daily.sh do).
set -euo pipefail
source ~/.cargo/env
if ! command -v valgrind >/dev/null; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq valgrind >/dev/null
fi
rustup toolchain list | grep -q '^nightly' || rustup toolchain install nightly --profile minimal >/dev/null
command -v cargo-fuzz >/dev/null || cargo install cargo-fuzz --locked -q
# Node.js from nodejs.org (Ubuntu 24.04's is 18, too old for RegExp
# modifiers and duplicate group names), checked against its SHASUMS256.
major=$( (node --version 2>/dev/null || true) | sed -E 's/^v([0-9]+).*/\1/')
if [ "${major:-0}" -lt 24 ]; then
  base=https://nodejs.org/dist/latest-v24.x
  tmp=$(mktemp -d)
  curl -sSf "$base/SHASUMS256.txt" -o "$tmp/SHASUMS256.txt"
  file=$(awk '$2 ~ /-linux-x64\.tar\.xz$/ {print $2}' "$tmp/SHASUMS256.txt")
  curl -sSf "$base/$file" -o "$tmp/$file"
  (cd "$tmp" && grep " $file\$" SHASUMS256.txt | sha256sum -c --quiet -)
  sudo tar -xJf "$tmp/$file" -C /usr/local --strip-components=1 \
    --exclude CHANGELOG.md --exclude README.md --exclude LICENSE
  rm -rf "$tmp"
fi
echo "valgrind $(valgrind --version | sed 's/valgrind-//'), $(rustc +nightly --version | cut -d' ' -f2-), $(cargo fuzz --version), node $(node --version)"
