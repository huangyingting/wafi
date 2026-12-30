#!/usr/bin/env bash
# cargo-deny over WaFi's dependencies (deny.toml; docs/development/releases.md,
# "Dependency policy"):
#
#   scripts/test/deny.sh [check]...   (default: advisories bans licenses sources)
#
# The workspace gets the checks asked for; the workspaces of the test tools
# (tools/compare, fuzz, crates/wafi-http/fuzz), whose crates are never
# shipped, only advisories and sources. CI runs it on every push
# (.github/workflows/ci.yml, job deny), the nightly run with `advisories`
# so that a new advisory shows the next morning. Needs cargo-deny
# (`cargo install cargo-deny --locked`). Exits 0 when every check passed.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT" || exit 1
[ $# -gt 0 ] || set -- advisories bans licenses sources
# An ignored advisory that one workspace does not have is not a finding.
deny() { cargo deny --color never --locked --config "$ROOT/deny.toml" "$@"; }
status=0
echo "== workspace: $*"
deny check -A advisory-not-detected "$@" || status=1
tools=()
for c in "$@"; do
  case $c in advisories | sources) tools+=("$c") ;; esac
done
if [ ${#tools[@]} -gt 0 ]; then
  for ws in tools/compare fuzz crates/wafi-http/fuzz; do
    echo "== $ws: ${tools[*]}"
    deny --manifest-path "$ws/Cargo.toml" check -A advisory-not-detected "${tools[@]}" || status=1
  done
fi
exit $status
