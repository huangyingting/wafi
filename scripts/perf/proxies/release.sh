#!/usr/bin/env bash
# The proxy comparison (all.sh) with a published release's wafi-gateway
# instead of this tree's build, as a rig job:
#   scripts/dev/machine run --class rig --priority measure --results proxies \
#     -- scripts/perf/proxies/release.sh proxies v0.2.0 [step...]
# The package is checked against the release's SHA256SUMS (verify its
# attestation beforehand: gh attestation verify <package> --repo <repo>).
#
#   release.sh <out dir> <release tag> [all.sh step...]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
OUT=${1:?usage: release.sh <out dir> <release tag> [step...]}
TAG=${2:?usage: release.sh <out dir> <release tag> [step...]}
shift 2
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "invalid tag: $TAG" >&2; exit 2; }

url=$(git -C "$REPO" remote get-url origin)
url=${url%.git}
pkg=wafi-gateway-${TAG#v}-linux-$(uname -m).tar.gz
work=$(mktemp -d)
curl -sSfL --retry 3 -o "$work/SHA256SUMS" "$url/releases/download/$TAG/SHA256SUMS"
curl -sSfL --retry 3 -o "$work/$pkg" "$url/releases/download/$TAG/$pkg"
(cd "$work" && grep -F "  $pkg" SHA256SUMS | sha256sum -c --quiet)
mkdir "$work/x" && tar -xzf "$work/$pkg" -C "$work/x"
export WAFI_BIN=$work/x/${pkg%.tar.gz}/bin/wafi-gateway
mkdir -p "$OUT"
sha256sum "$work/$pkg" | sed "s|$work/||" > "$OUT/release.txt"
"$WAFI_BIN" version | head -1 | tee -a "$OUT/release.txt"
exec "$HERE/all.sh" "$OUT" "$@"
