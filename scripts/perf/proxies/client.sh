#!/usr/bin/env bash
# The load generator: wrk (keep-alive and new-connection runs), wrk2 (fixed
# rate, for latency), h2load (HTTP/2).
set -euo pipefail
bash "$(dirname "$0")/common.sh"
apt-get install -y -qq wrk nghttp2-client build-essential libssl-dev zlib1g-dev git > /dev/null
if ! command -v wrk2 > /dev/null; then
  wrk2_dir=$(mktemp -d)
  trap 'rm -rf "$wrk2_dir"' EXIT
  git clone -q https://github.com/giltene/wrk2 "$wrk2_dir/wrk2"
  make -C "$wrk2_dir/wrk2" -j"$(nproc)" > /dev/null 2>&1
  install -m 0755 "$wrk2_dir/wrk2/wrk" /usr/local/bin/wrk2
fi
# wrk prints its version and exits 1.
{ wrk --version 2>&1 || true; } | head -1; h2load --version | head -1; ls -la /usr/local/bin/wrk2
