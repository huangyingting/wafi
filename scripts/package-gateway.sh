#!/usr/bin/env bash
# Build a portable wafi-gateway release: fully static (musl) binaries
# (wafi-gateway, and wafi-edge: the same core without the LLM API) plus WAF
# rules, systemd unit, installer and example configuration.
#
#   scripts/package-gateway.sh        ->  dist/wafi-gateway-<version>-linux-x86_64.tar.gz
#       wafi-gateway built with profile-guided optimisation (scripts/build/pgo.sh;
#       8-27% less CPU a request, docs/performance-tuning.md §27, owner's rule:
#       measured gains only); needs the CRS regression corpus
#       (scripts/crs-conformance.sh fetches it)
#   PGO=0 scripts/package-gateway.sh  ->  without it (a quicker build, not a release)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=$(grep -m1 '^version' "$ROOT/Cargo.toml" | cut -d'"' -f2)
NAME="wafi-gateway-$VERSION-linux-x86_64"
STAGE="$ROOT/dist/$NAME"
TARGET="$ROOT/target/musl"

PGO="${PGO:-1}"
case "$PGO" in
  0|1) ;;
  *) echo "PGO must be 0 or 1, got: $PGO" >&2; exit 1 ;;
esac

mkdir -p "$TARGET"
docker run --rm \
  -v "$ROOT":/src:ro -v "$TARGET":/target -v "$HOME/.cargo/registry":/usr/local/cargo/registry \
  -w /src -e CARGO_TARGET_DIR=/target -e PGO="$PGO" \
  -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" rust:1-alpine \
  sh -c 'apk add --no-cache musl-dev cmake make perl g++ clang >/dev/null \
         && cargo build --release --locked -p wafi-gateway -p wafi-edge \
         && if [ "$PGO" = 1 ]; then apk add --no-cache bash python3 py3-yaml curl openssl >/dev/null \
              && scripts/build/pgo.sh /target/release/wafi-gateway /target/pgo; fi \
         && chown -R "$HOST_UID:$HOST_GID" /target'

for bin in wafi-gateway wafi-edge; do
  file "$TARGET/release/$bin" | grep -q "static" || { echo "$bin is not static" >&2; exit 1; }
  # memcpy, memmove, memset, memcmp and bcmp from wafi-mem, not musl's
  # (docs/performance-tuning.md §28); the binaries are stripped, so by
  # wafi_mem::export::MARK rather than by symbol.
  grep -qa 'wafi-mem: memcpy memmove memset memcmp bcmp (musl)' "$TARGET/release/$bin" ||
    { echo "$bin does not carry wafi-mem's string functions" >&2; exit 1; }
done

rm -rf "$STAGE"
mkdir -p "$STAGE"/{bin,waf,systemd,logrotate}
install -m 0755 "$TARGET/release/wafi-gateway" "$TARGET/release/wafi-edge" "$STAGE/bin/"
cp "$ROOT"/deploy/gateway/waf/*.conf "$STAGE/waf/"
cp -r "$ROOT/third_party/coreruleset" "$STAGE/coreruleset"
cp "$ROOT"/deploy/gateway/systemd/{wafi-gateway.service,wafi-crs-update.service,wafi-crs-update.timer,wafi-xdp.service} "$STAGE/systemd/"
cp "$ROOT/deploy/gateway/logrotate-wafi" "$STAGE/logrotate/wafi"
cp "$ROOT/deploy/gateway/logrotate-hourly.conf" "$STAGE/logrotate/hourly.conf"
cp "$ROOT"/deploy/standalone/{gateway.example.toml,security.example.toml} "$STAGE/"
install -m 0755 "$ROOT/deploy/standalone/install.sh" "$STAGE/install.sh"
cp "$ROOT/docs/gateway.md" "$STAGE/README.md"

tar -C "$ROOT/dist" -czf "$ROOT/dist/$NAME.tar.gz" "$NAME"
(cd "$ROOT/dist" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
rm -rf "$STAGE"
echo "built dist/$NAME.tar.gz"
cat "$ROOT/dist/$NAME.tar.gz.sha256"
