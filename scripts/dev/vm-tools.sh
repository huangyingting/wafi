#!/bin/bash
# The tools only the daily run needs on the build VM, installed when
# missing, so it is cheap to run every time: valgrind (callgrind
# instruction counts), the nightly toolchain and cargo-fuzz (fuzzing).
# Everything else (Node.js for tools/compare's V8 oracle, Redis, ...) is
# scripts/dev/build-vm-provision.sh's. Runs ON the VM as azureuser:
#   ssh <vm> bash -s < scripts/dev/vm-tools.sh
# (scripts/dev/build-vm-up.sh and scripts/dev/daily.sh do).
set -euo pipefail
source ~/.cargo/env
if ! command -v valgrind >/dev/null; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq valgrind >/dev/null
fi
rustup toolchain list | grep -q '^nightly' || rustup toolchain install nightly --profile minimal >/dev/null
command -v cargo-fuzz >/dev/null || cargo install cargo-fuzz --locked -q
echo "valgrind $(valgrind --version | sed 's/valgrind-//'), $(rustc +nightly --version | cut -d' ' -f2-)," \
  "$(cargo fuzz --version), node $( (node --version 2>/dev/null || echo missing) | head -1)"
