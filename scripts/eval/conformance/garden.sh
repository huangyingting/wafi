#!/usr/bin/env bash
# C7 (docs/benchmarks/evaluation.md): differential fuzzing of how proxies forward
# HTTP/1.1, with the HTTP Garden (github.com/narfindustries/http-garden,
# arXiv 2405.17737; pinned commit, SHA-256 checked) on the rig's client:
# its Docker images of origin servers and proxies ("transducers"), plus
# wafi-gateway as one more transducer (garden/Dockerfile: the binary in
# front of the Garden's echo server). garden/garden_fuzz.py mutates
# well-formed request streams with the Garden's own mutations and counts,
# per proxy, the streams it forwarded that the origin servers disagree
# about (or all reject), though they agreed about the input.
#
#   RIG=n [OUT=dir] garden.sh <wafi-gateway binary>
#
# ORIGINS (gunicorn waitress aiohttp uvicorn nginx hyper go_stdlib),
# TRANSDUCERS (wafi haproxy nginx_proxy; the Garden's Envoy is built from
# source with Bazel, hours, and Caddy is not among its targets),
# ITERATIONS (800; about 25 minutes), SEED (1). (The checkout goes to
# ~/http-garden: the Garden's tools expect the compose project, and so its
# network, to be named after it.) Output: $OUT/garden/findings.jsonl and one
# summary line per transducer in $OUT/garden.jsonl.
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
BIN=${1:-}
[ -f "$BIN" ] || { echo "usage: garden.sh <wafi-gateway binary>" >&2; exit 2; }
COMMIT=b417e806c1b15e8ea0b9312f81a91fbdcbc7a83e
SHA256=ff56917cee54c0585f9494009150eb00bd6e9715579d500fab23f6f1b73098b4
ORIGINS=${ORIGINS:-gunicorn waitress aiohttp uvicorn nginx hyper go_stdlib}
TRANSDUCERS=${TRANSDUCERS:-wafi haproxy nginx_proxy}
ITERATIONS=${ITERATIONS:-800} SEED=${SEED:-1}
validate_uint "$ITERATIONS" ITERATIONS
validate_uint "$SEED" SEED
for n in $ORIGINS $TRANSDUCERS; do validate_name "$n" target; done
rig_up
mkdir -p "$OUT/garden"
ssh -n "$CLIENT" "set -e
  command -v docker > /dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io > /dev/null
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker-compose-v2 python3-venv > /dev/null 2>&1 || true
  test -x gardenvenv/bin/python || python3 -m venv gardenvenv
  gardenvenv/bin/pip -q install docker pyyaml tqdm > /dev/null
  # (sudo: an earlier run's fuzzer, run as root, and the containers, which
  # mount tools/, leave root-owned bytecode there.)
  sudo rm -rf http-garden && mkdir http-garden && cd http-garden
  curl -fsSL -o g.tgz https://github.com/narfindustries/http-garden/archive/$COMMIT.tar.gz
  echo '$SHA256  g.tgz' | sha256sum -c - > /dev/null
  tar -xz --strip-components=1 -f g.tgz && rm g.tgz
  mkdir -p images/wafi" || { echo "the Garden could not be set up on the client" >&2; exit 1; }
scp -q "$EVAL/conformance/garden/Dockerfile" "$EVAL/conformance/garden/start.sh" "$EVAL/conformance/garden/wafi.toml" "$CLIENT:http-garden/images/wafi/"
scp -q "$BIN" "$CLIENT:http-garden/images/wafi/wafi-gateway"
# Executable whatever the copy's mode (a binary fetched into a mktemp file is
# 0600, and the image's start then failed with "Permission denied").
ssh -n "$CLIENT" 'chmod 0755 http-garden/images/wafi/wafi-gateway http-garden/images/wafi/start.sh'
scp -q "$EVAL/conformance/garden/garden_fuzz.py" "$CLIENT:http-garden/"
# wafi as a transducer of the Garden's compose file.
ssh -n "$CLIENT" "cd http-garden && ../gardenvenv/bin/python -I -c '
import yaml
d = yaml.safe_load(open(\"docker-compose.yml\"))
d[\"services\"][\"wafi\"] = {\"build\": {\"context\": \"./images/wafi\"}, \"volumes\": [\"./tools:/tools\"], \"x-props\": {\"role\": \"transducer\"}}
yaml.safe_dump(d, open(\"docker-compose.yml\", \"w\"), sort_keys=False)
'"
# Build (the soil image first) and start the chosen targets.
printf -v up_cmd 'cd http-garden && sudo docker pull -q debian:trixie-slim > /dev/null && sudo docker build -q ./images/http-garden-soil -t http-garden-soil > /dev/null && sudo docker compose build -q %s > build.log 2>&1 && sudo docker compose up -d %s > up.log 2>&1; echo $?' \
  "$ORIGINS $TRANSDUCERS" "$ORIGINS $TRANSDUCERS"
rc=$(ssh -n "$CLIENT" "$up_cmd")
[ "$rc" = 0 ] || { echo "garden build/start failed ($rc)" >&2; ssh -n "$CLIENT" 'tail -n 30 http-garden/build.log http-garden/up.log' >&2; exit 1; }
sleep 10
printf -v fuzz_cmd 'cd http-garden && sudo ../gardenvenv/bin/python -I garden_fuzz.py "$PWD" %q %q %s 2> fuzz.err' "$ITERATIONS" "$SEED" "$TRANSDUCERS"
ssh -n "$CLIENT" "$fuzz_cmd" > "$OUT/garden/findings.jsonl"
grep '"kind": "garden"' "$OUT/garden/findings.jsonl" | tee -a "$OUT/garden.jsonl"
ssh -n "$CLIENT" 'tail -n 5 http-garden/fuzz.err; cd http-garden && sudo docker compose down > /dev/null 2>&1'
