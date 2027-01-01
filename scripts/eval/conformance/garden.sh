#!/usr/bin/env bash
# C7 (docs/benchmarks/evaluation.md): differential fuzzing of how proxies forward
# HTTP/1.1, with the HTTP Garden (github.com/narfindustries/http-garden,
# arXiv 2405.17737; pinned commit, SHA-256 checked) on the rig's backend
# (GARDEN_HOST; its containerd moved to /mnt, as Docker's image store keeps
# the layers there, and these images fill the 30 GB OS disk):
# its Docker images of origin servers and proxies ("transducers"), plus
# wafi-gateway, Envoy (its release image; the Garden's own builds Envoy from
# source with Bazel, for hours) and Caddy (not a Garden target) as
# transducers, each in front of the Garden's echo server (garden/*Dockerfile).
# garden/garden_fuzz.py mutates well-formed request streams with the
# Garden's own mutations and counts, per proxy, the streams it forwarded
# that the origin servers disagree about (or all reject), though they agreed
# about the input; then it sends every finding again, one at a time, and
# counts those that reproduce. An origin that does not build is left out.
#
#   [OUT=dir] garden.sh <wafi-gateway binary>
#
# ORIGINS (the Garden's, below), TRANSDUCERS (wafi haproxy nginx_proxy envoy
# caddy), SEEDS ("1 2 3 4", fuzzed side by side), ITERATIONS (1200 each) and
# MAX_SECS (2400, a cap on the fuzzing). (The checkout goes to
# ~/http-garden: the Garden's tools expect the compose project, and so its
# network, to be named after it.) Output: $OUT/garden/findings.jsonl (every
# finding and the confirmed ones) and the summary lines in $OUT/garden.jsonl.
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
BIN=${1:-}
[ -f "$BIN" ] || { echo "usage: garden.sh <wafi-gateway binary>" >&2; exit 2; }
COMMIT=b417e806c1b15e8ea0b9312f81a91fbdcbc7a83e
SHA256=ff56917cee54c0585f9494009150eb00bd6e9715579d500fab23f6f1b73098b4
ORIGINS=${ORIGINS:-gunicorn waitress aiohttp uvicorn nginx hyper go_stdlib apache_httpd apache_tomcat cpp_httplib fasthttp h2o libevent lighttpd mongoose netty puma tornado twisted undertow webrick}
TRANSDUCERS=${TRANSDUCERS:-wafi haproxy nginx_proxy envoy caddy}
ITERATIONS=${ITERATIONS:-1200} SEEDS=${SEEDS:-1 2 3 4} MAX_SECS=${MAX_SECS:-2400}
validate_uint "$ITERATIONS" ITERATIONS
validate_uint "$MAX_SECS" MAX_SECS
for n in $SEEDS; do validate_uint "$n" SEEDS; done
for n in $ORIGINS $TRANSDUCERS; do validate_name "$n" target; done
rig_ready
H=${GARDEN_HOST:-$BACKEND}
mkdir -p "$OUT/garden"
ssh -n "$H" "set -e
  command -v docker > /dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io > /dev/null
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker-compose-v2 python3-venv > /dev/null 2>&1 || true
  if mountpoint -q /mnt && ! grep -qs '^root = \"/mnt/containerd\"' /etc/containerd/config.toml; then
    sudo systemctl stop docker.socket docker containerd
    sudo mkdir -p /mnt/containerd /mnt/docker /etc/containerd /etc/docker
    printf 'version = 2\\nroot = \"/mnt/containerd\"\\n' | sudo tee /etc/containerd/config.toml > /dev/null
    printf '{\"data-root\": \"/mnt/docker\"}\\n' | sudo tee /etc/docker/daemon.json > /dev/null
    sudo systemctl start containerd docker
  fi
  df -h / /mnt >&2
  test -x gardenvenv/bin/python || python3 -m venv gardenvenv
  gardenvenv/bin/pip -q install docker pyyaml tqdm > /dev/null
  # (sudo: an earlier run's fuzzer, run as root, and the containers, which
  # mount tools/, leave root-owned bytecode there.)
  sudo rm -rf http-garden && mkdir http-garden && cd http-garden
  curl -fsSL -o g.tgz https://github.com/narfindustries/http-garden/archive/$COMMIT.tar.gz
  echo '$SHA256  g.tgz' | sha256sum -c - > /dev/null
  tar -xz --strip-components=1 -f g.tgz && rm g.tgz
  mkdir -p images/wafi images/caddy" || { echo "the Garden could not be set up on its host" >&2; exit 1; }
G=$EVAL/conformance/garden
scp -q "$G/Dockerfile" "$G/start.sh" "$G/wafi.toml" "$H:http-garden/images/wafi/"
scp -q "$G/envoy.Dockerfile" "$H:http-garden/images/envoy/Dockerfile.release"
scp -q "$G/caddy.Dockerfile" "$H:http-garden/images/caddy/Dockerfile"
scp -q "$G/Caddyfile" "$H:http-garden/images/caddy/"
scp -q "$BIN" "$H:http-garden/images/wafi/wafi-gateway"
# Executable whatever the copy's mode (a binary fetched into a mktemp file is
# 0600, and the image's start then failed with "Permission denied").
ssh -n "$H" 'chmod 0755 http-garden/images/wafi/wafi-gateway http-garden/images/wafi/start.sh'
scp -q "$G/garden_fuzz.py" "$H:http-garden/"
# wafi and caddy as transducers of the Garden's compose file; its envoy
# built from the release image.
ssh -n "$H" "cd http-garden && ../gardenvenv/bin/python -I -c '
import yaml
d = yaml.safe_load(open(\"docker-compose.yml\"))
t = lambda name: {\"build\": {\"context\": \"./images/\" + name}, \"volumes\": [\"./tools:/tools\"], \"x-props\": {\"role\": \"transducer\"}}
d[\"services\"][\"wafi\"] = t(\"wafi\")
d[\"services\"][\"caddy\"] = t(\"caddy\")
d[\"services\"][\"envoy\"][\"build\"] = {\"context\": \"./images/envoy\", \"dockerfile\": \"Dockerfile.release\"}
yaml.safe_dump(d, open(\"docker-compose.yml\", \"w\"), sort_keys=False)
'"
# Build (the soil image first) six at a time, each on its own so that one
# that fails only leaves itself out, and start what built.
printf -v up_cmd 'cd http-garden && sudo docker pull -q debian:trixie-slim > /dev/null && sudo docker build -q ./images/http-garden-soil -t http-garden-soil > /dev/null || exit 1
  : > build-failed; printf "%%s\n" %s | xargs -P 6 -I{} sh -c "timeout 1200 sudo docker compose build -q {} > build-{}.log 2>&1 || echo {} >> build-failed"
  up=; for s in %s; do grep -qx "$s" build-failed || up="$up $s"; done
  sudo docker compose up -d $up > up.log 2>&1; echo "$?"' "$ORIGINS $TRANSDUCERS" "$ORIGINS $TRANSDUCERS"
rc=$(ssh -n "$H" "$up_cmd" | tail -1)
failed=$(ssh -n "$H" 'cat http-garden/build-failed 2>/dev/null' | paste -sd' ')
[ -z "$failed" ] || { echo "did not build: $failed" >&2
  for n in $failed; do validate_name "$n" target; ssh -n "$H" "tail -n 15 http-garden/build-$n.log" >&2; done; }
[ "$rc" = 0 ] || { echo "garden start failed ($rc)" >&2; ssh -n "$H" 'tail -n 30 http-garden/up.log' >&2; exit 1; }
jq -nc --arg f "$failed" '{kind: "garden-build", failed: ($f | split(" "))}' >> "$OUT/garden.jsonl"
sleep 15
printf -v fuzz_cmd 'cd http-garden && for s in %s; do sudo ../gardenvenv/bin/python -I garden_fuzz.py "$PWD" fuzz %q "$s" %q %s > fuzz-$s.jsonl 2> fuzz-$s.err & done; wait
  sudo ../gardenvenv/bin/python -I garden_fuzz.py "$PWD" confirm fuzz-*.jsonl > confirm.jsonl 2> confirm.err
  cat fuzz-*.jsonl confirm.jsonl' "$SEEDS" "$ITERATIONS" "$MAX_SECS" "$TRANSDUCERS"
ssh -n "$H" "$fuzz_cmd" > "$OUT/garden/findings.jsonl"
grep -E '"kind": "garden(-origins|-confirm-total)?"' "$OUT/garden/findings.jsonl" | tee -a "$OUT/garden.jsonl"
ssh -n "$H" 'cd http-garden && tail -n 3 fuzz-*.err confirm.err; sudo docker compose down > /dev/null 2>&1'
