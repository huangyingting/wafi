#!/usr/bin/env bash
# Build a portable wafi-gateway release: fully static (musl) binaries
# (wafi-gateway, and wafi-edge: the same core without the LLM API) plus WAF
# rules, systemd unit, installer and example configuration.
#
#   scripts/release/package-gateway.sh        ->  dist/wafi-gateway-<version>-linux-<arch>.tar.gz
#       and its software bill of materials, dist/wafi-gateway-<version>-linux-<arch>.cdx.json
#       (CycloneDX, scripts/release/sbom.py, which also checks it against Cargo.lock)
#       for this machine's architecture (x86_64 or aarch64: built natively,
#       so that PGO trains on the architecture it is for)
#       wafi-gateway built with profile-guided optimisation (scripts/release/pgo.sh;
#       8-27% less CPU a request, docs/performance/tuning.md §27, owner's rule:
#       measured gains only); needs the CRS regression corpus
#       (scripts/test/crs-conformance.sh fetches it)
#   PGO=0 scripts/release/package-gateway.sh  ->  without it (a quicker build, not a release)
# The package also holds LICENSE, NOTICE and THIRD-PARTY-LICENSES (the
# crates linked into the binaries and their licence texts,
# scripts/release/third-party-licenses.py). .github/workflows/release.yml
# runs this script for a release.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# PACKAGE_VERSION names another version in the package's name (nightly's
# dev-latest: <version>-dev.<date>.<commit>).
VERSION=${PACKAGE_VERSION:-$(grep -m1 '^version' "$ROOT/Cargo.toml" | cut -d'"' -f2)}
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|aarch64) ;;
  *) echo "no release package for $ARCH (x86_64 and aarch64)" >&2; exit 1 ;;
esac
NAME="wafi-gateway-$VERSION-linux-$ARCH"
STAGE="$ROOT/dist/$NAME"
TARGET="$ROOT/target/musl"

# The build image, pinned by digest in scripts/release/Dockerfile.
IMAGE=$(sed -n 's/^FROM //p' "$ROOT/scripts/release/Dockerfile" | head -1)
[ -n "$IMAGE" ] || { echo "no FROM line in scripts/release/Dockerfile" >&2; exit 1; }

PGO="${PGO:-1}"
case "$PGO" in
  0|1) ;;
  *) echo "PGO must be 0 or 1, got: $PGO" >&2; exit 1 ;;
esac

mkdir -p "$TARGET"
# Before the build: the container writes to the cargo registry as root.
LICENSES=$(mktemp)
trap 'rm -f "$LICENSES"' EXIT
python3 -I "$ROOT/scripts/release/third-party-licenses.py" --target "$ARCH-unknown-linux-musl" --out "$LICENSES"
docker run --rm \
  -v "$ROOT":/src:ro -v "$TARGET":/target -v "$HOME/.cargo/registry":/usr/local/cargo/registry \
  -w /src -e CARGO_TARGET_DIR=/target -e PGO="$PGO" \
  -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" "$IMAGE" \
  sh -c 'apk add --no-cache musl-dev cmake make perl g++ clang >/dev/null \
         && { rustc -V; apk list --installed musl-dev | sed "s/^musl-dev-/musl-/; s/ .*//"; } > /target/toolchain.txt \
         && cargo build --release --locked -p wafi-gateway -p wafi-edge \
         && if [ "$PGO" = 1 ]; then apk add --no-cache bash python3 py3-yaml curl openssl >/dev/null \
              && scripts/release/pgo.sh /target/release/wafi-gateway /target/pgo; fi \
         && chown -R "$HOST_UID:$HOST_GID" /target /usr/local/cargo/registry'

for bin in wafi-gateway wafi-edge; do
  file "$TARGET/release/$bin" | grep -q "static" || { echo "$bin is not static" >&2; exit 1; }
  # On x86-64, memcpy, memmove, memset, memcmp and bcmp resolve to
  # wafi-mem's, not musl's (docs/performance/tuning.md §28): the binary
  # compares the addresses itself (it is stripped: no symbols for nm). On
  # aarch64 musl's are kept: measured, ours gained nothing (§28).
  if [ "$ARCH" = x86_64 ] && [ "$("$TARGET/release/$bin" mem-check)" != "mem: wafi-mem" ]; then
    echo "$bin: memcpy and co. are not wafi-mem's" >&2
    exit 1
  fi
done

rm -rf "$STAGE"
mkdir -p "$STAGE"/{bin,systemd,logrotate}
install -m 0755 "$TARGET/release/wafi-gateway" "$TARGET/release/wafi-edge" "$STAGE/bin/"
cp -r "$ROOT/third_party/coreruleset" "$STAGE/coreruleset"
cp "$ROOT"/deploy/gateway/systemd/{wafi-gateway.service,wafi-crs-update.service,wafi-crs-update.timer,wafi-xdp.service,wafi-plugins.conf} "$STAGE/systemd/"
cp "$ROOT/deploy/gateway/logrotate-wafi" "$STAGE/logrotate/wafi"
cp "$ROOT/deploy/gateway/logrotate-hourly.conf" "$STAGE/logrotate/hourly.conf"
cp "$ROOT"/deploy/standalone/{gateway.example.toml,security.example.toml} "$STAGE/"
install -m 0755 "$ROOT/deploy/standalone/install.sh" "$STAGE/install.sh"
cp "$ROOT/docs/gateway.md" "$STAGE/README.md"
cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$STAGE/"
install -m 0644 "$LICENSES" "$STAGE/THIRD-PARTY-LICENSES"

tar -C "$ROOT/dist" -czf "$ROOT/dist/$NAME.tar.gz" "$NAME"
# What is in the package, with the build container's Rust and musl.
python3 -I "$ROOT/scripts/release/sbom.py" package --target "$ARCH-unknown-linux-musl" \
  --version "$VERSION" --toolchain "$TARGET/toolchain.txt" --out "$ROOT/dist/$NAME.cdx.json"
python3 -I "$ROOT/scripts/release/sbom.py" check "$ROOT/dist/$NAME.cdx.json" --target "$ARCH-unknown-linux-musl"
(cd "$ROOT/dist" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
rm -rf "$STAGE"
echo "built dist/$NAME.tar.gz"
cat "$ROOT/dist/$NAME.tar.gz.sha256"
