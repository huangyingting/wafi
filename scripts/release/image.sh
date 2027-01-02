#!/usr/bin/env bash
# The gateway's container image (docker/gateway/Dockerfile) from release
# packages (docs/development/releases.md):
#
#   scripts/release/image.sh context <dist dir> <context dir>
#       unpack each wafi-gateway-*-linux-{x86_64,aarch64}.tar.gz found into
#       <context>/{amd64,arm64}/
#   scripts/release/image.sh smoke <context dir>
#       build the image for this machine's architecture, then check a
#       configuration with it and serve a site through the WAF
#   scripts/release/image.sh sbom <local image> <package SBOM> <image name> <out>
#       the software bill of materials of the image built by smoke: the
#       package's SBOM and the base image's Debian packages (sbom.py image)
#   scripts/release/image.sh push <context dir> <version> <revision> <image>
#       build for both architectures and push <image>:<version> and
#       <image>:latest (docker login done); prints the index's digest
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DOCKERFILE=$ROOT/docker/gateway/Dockerfile

usage() { echo "usage: $0 context <dist> <context> | smoke <context> | sbom <local image> <package SBOM> <image name> <out> | push <context> <version> <revision> <image>" >&2; exit 2; }

context() {
  local dist=$1 ctx=$2 pair arch platform files
  rm -rf "$ctx"
  mkdir -p "$ctx/empty"
  for pair in x86_64:amd64 aarch64:arm64; do
    arch=${pair%:*} platform=${pair#*:}
    files=("$dist"/wafi-gateway-*-linux-"$arch".tar.gz)
    [ -f "${files[0]}" ] || continue
    [ ${#files[@]} = 1 ] || { echo "several $arch packages in $dist" >&2; exit 1; }
    mkdir "$ctx/$platform"
    tar -xzf "${files[0]}" -C "$ctx/$platform" --strip-components=1
  done
  ls "$ctx"/*/bin/wafi-gateway >/dev/null
}

smoke() {
  local ctx=$1 tag=wafi-gateway:smoke name=wafi-image-smoke-$$ w code
  docker build -q -f "$DOCKERFILE" -t "$tag" "$ctx" >/dev/null
  docker run --rm "$tag" version
  w=$(mktemp -d)
  trap 'docker rm -f "'"$name"'" >/dev/null 2>&1 || true; rm -rf "'"$w"'"' EXIT
  mkdir "$w/site"
  echo smoke-ok > "$w/site/ok.txt"
  echo image-smoke-token-0123456789abcdef > "$w/admin.token"
  echo '{"keys":[]}' > "$w/keys.json"
  printf '[defaults]\nwaf = { mode = "block" }\n' > "$w/security.toml"
  cat > "$w/gateway.toml" <<'EOF'
listen = "0.0.0.0:8080"
admin_listen = "127.0.0.1:9101"
admin_token_file = "/etc/wafi/admin.token"
keys_file = "/etc/wafi/keys.json"
[waf]
crs = "/usr/share/wafi/coreruleset"
[security]
policy_file = "/etc/wafi/security.toml"
state_dir = "/var/lib/wafi/security"
[[sites]]
name = "smoke"
kind = "static"
root = "/etc/wafi/site"
EOF
  chmod -R a+rX "$w"
  docker run --rm -v "$w":/etc/wafi:ro "$tag" check --config /etc/wafi/gateway.toml
  docker run -d --name "$name" -p 127.0.0.1:18480:8080 -v "$w":/etc/wafi:ro "$tag" >/dev/null
  for _ in $(seq 100); do
    curl -sf -o /dev/null http://127.0.0.1:18480/ok.txt && break
    sleep 0.2
  done
  [ "$(curl -s http://127.0.0.1:18480/ok.txt)" = smoke-ok ] ||
    { docker logs "$name" >&2; echo "image smoke: the site is not served" >&2; exit 1; }
  code=$(curl -s -o /dev/null -w '%{http_code}' 'http://127.0.0.1:18480/ok.txt?q=%3Cscript%3Ealert(1)%3C/script%3E')
  [ "$code" = 403 ] ||
    { docker logs "$name" >&2; echo "image smoke: an XSS probe answered $code, not 403" >&2; exit 1; }
  echo "image smoke: ok"
}

sbom() {
  local tag=$1 package=$2 name=$3 out=$4 w id
  w=$(mktemp -d)
  # Never started: the argument only satisfies an image without a command.
  id=$(docker create "$tag" sbom)
  trap 'docker rm -f "'"$id"'" >/dev/null 2>&1 || true; rm -rf "'"$w"'"' EXIT
  mkdir -p "$w/var/lib/dpkg" "$w/usr/lib"
  docker cp "$id:/var/lib/dpkg/status.d" "$w/var/lib/dpkg/status.d"
  docker cp "$id:/usr/lib/os-release" "$w/usr/lib/os-release"
  python3 -I "$ROOT/scripts/release/sbom.py" image --package "$package" --rootfs "$w" --name "$name" --out "$out"
}

push() {
  local ctx=$1 version=$2 revision=$3 image=$4 meta
  if [ ! -f "$ctx/amd64/bin/wafi-gateway" ] || [ ! -f "$ctx/arm64/bin/wafi-gateway" ]; then
    echo "both architectures' packages are needed" >&2
    exit 1
  fi
  meta=$(mktemp)
  docker buildx create --name wafi-release --driver docker-container --use >/dev/null
  docker buildx build --platform linux/amd64,linux/arm64 -f "$DOCKERFILE" \
    --build-arg VERSION="$version" --build-arg REVISION="$revision" \
    -t "$image:$version" -t "$image:latest" --metadata-file "$meta" --push "$ctx" >&2
  jq -r '."containerimage.digest"' "$meta"
}

case "${1:-}" in
  context) [ $# = 3 ] || usage; context "$2" "$3" ;;
  smoke) [ $# = 2 ] || usage; smoke "$2" ;;
  sbom) [ $# = 5 ] || usage; sbom "$2" "$3" "$4" "$5" ;;
  push) [ $# = 5 ] || usage; push "$2" "$3" "$4" "$5" ;;
  *) usage ;;
esac
