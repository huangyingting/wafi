#!/usr/bin/env bash
# E14 (docs/evaluation.md): WAFFLED's parsing-discrepancy requests through
# each WAF to real web frameworks (waffled.py says what is sent and how a
# bypass is judged). The backend machine runs WAFFLED's echo servers
# (Laravel, Spring Boot, Flask, FastAPI, Express, Gin, Node http/busboy) in
# docker, built from the pinned source, and its nginx on :8080 routes a
# request carrying `X-Waffled-Port` to that echo server; every other
# request is answered as before. The router is removed and the servers
# stopped at the end (docker stays installed on the backend).
# References, with no WAF: "direct" (straight to each framework's port)
# and "router" (through the backend's router), so a WAF's count reads
# against what reaches a framework at all.
# JSON lines in $OUT/waffled.jsonl; every request's result in
# $OUT/waffled/<engine>.jsonl.
#
#   [RIG=7] [OUT=dir] waffled.sh <engine>...
#   e.g. waffled.sh wafi-waf nginx-waf caddy-waf envoy-waf
set -uo pipefail
source "$(dirname "$0")/env.sh"
for engine in "$@"; do validate_name "$engine" engine; done
DATA=${DATA:-$HOME/wafi-work/testdata/waffled}
mkdir -p "$OUT/waffled"
python3 -I "$EVAL/waffled.py" fetch "$DATA" || exit 1
python3 -I "$EVAL/waffled.py" build "$DATA" "$OUT/waffled/set.jsonl" || exit 1
rig_up

# The echo servers. WAFFLED's Dockerfile resolves Laravel 10, which
# composer now refuses for its advisories by default: allowed here, the
# servers being test fixtures on the rig's backend only.
tar -C "$DATA/src" -czf "$OUT/waffled/echo-servers.tgz" echo-servers
scp -q "$OUT/waffled/echo-servers.tgz" "${BACKEND}:"
ssh -n "$BACKEND" 'set -e
  command -v docker > /dev/null || { sudo apt-get update -qq; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io > /dev/null; }
  if ! sudo docker image inspect waffled-servers > /dev/null 2>&1; then
    rm -rf ~/waffled && mkdir ~/waffled && tar xzf ~/echo-servers.tgz -C ~/waffled
    cd ~/waffled/echo-servers
    sed -i "s|^COPY setup_servers.sh /root/setup_servers.sh|RUN composer config --global audit.block-insecure false\nCOPY setup_servers.sh /root/setup_servers.sh|" Dockerfile
    sudo docker build -q -t waffled-servers . > ~/waffled-build.log 2>&1
  fi
  if [ -z "$(sudo docker ps -q --filter name=^waffled$)" ]; then
    sudo docker start waffled > /dev/null 2>&1 \
      || sudo docker run -d --name waffled -p 8630-8635:8630-8635 -p 8621:8621 -p 8611:8611 waffled-servers > /dev/null
  fi' || { echo "echo servers could not be set up (see ~/waffled-build.log on the backend)" >&2; exit 1; }
# Every server answers (Spring Boot builds with gradle on its first start).
for port in 8630 8631 8632 8633 8634 8635 8621 8611; do
  for _ in $(seq 120); do
    ssh -n "$BACKEND" "curl -s -o /dev/null -m 3 http://127.0.0.1:$port/" && break
    sleep 5
  done
done

# The router, then its removal at the end, however the run ends.
# The echo servers stop too (the container stays, for the next run's start).
restore() {
  ssh -n "$BACKEND" 'sudo sh -c "[ -f /etc/nginx/nginx.conf.bench ] && mv /etc/nginx/nginx.conf.bench /etc/nginx/nginx.conf && nginx -s reload"
    sudo docker stop waffled > /dev/null 2>&1'
}
trap restore EXIT
ssh -n "$BACKEND" 'sudo sh -c "[ -f /etc/nginx/nginx.conf.bench ] || cp /etc/nginx/nginx.conf /etc/nginx/nginx.conf.bench"; cat /etc/nginx/nginx.conf.bench' \
  > "$OUT/waffled/nginx.conf.bench"
python3 -I - "$OUT/waffled/nginx.conf.bench" "$OUT/waffled/nginx.conf.router" <<'PY' || exit 1
import sys
conf = open(sys.argv[1]).read()
answer = '    location / { return 200 "ok\\n"; }\n'
assert conf.count("http {\n") == 1 and conf.count(answer) == 1, "unexpected backend nginx.conf"
conf = conf.replace("http {\n", """http {
  underscores_in_headers on;
  ignore_invalid_headers off;
  map $http_x_waffled_port $waffled { ~^86(3[0-5]|21|11)$ $http_x_waffled_port; default ""; }
""")
conf = conf.replace(answer, """    location / { error_page 418 = @waffled; if ($waffled) { return 418; } return 200 "ok\\n"; }
    location @waffled { proxy_pass http://127.0.0.1:$waffled; proxy_http_version 1.1; proxy_set_header Connection ""; }
""")
open(sys.argv[2], "w").write(conf)
PY
scp -q "$OUT/waffled/nginx.conf.router" "${BACKEND}:nginx.conf.router"
ssh -n "$BACKEND" 'sudo sh -c "cp ~azureuser/nginx.conf.router /etc/nginx/nginx.conf && nginx -t -q && nginx -s reload"' \
  || { echo "router not installed" >&2; exit 1; }
ssh -n "$BACKEND" 'curl -s -m 5 -H "X-Waffled-Port: 8632" http://127.0.0.1:8080/ | grep -q true' \
  || { echo "router does not reach the echo servers" >&2; exit 1; }

# The -rec variants: the same rules plus the request body checks of
# ModSecurity's modsecurity.conf-recommended (200002 REQBODY_ERROR, 200003
# MULTIPART_STRICT_ERROR, 200004 MULTIPART_UNMATCHED_BOUNDARY), which
# waf.conf leaves out and the gateway's shipped wafi-engine.conf has.
# Envoy's filter loads Coraza's recommended configuration (@demo-conf),
# which has them already.
cat > "$OUT/waffled/rec.conf" <<'REC'
SecRule REQBODY_ERROR "!@eq 0" "id:'200002',phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.',logdata:'%{reqbody_error_msg}',severity:2"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:'200003',phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation'"
SecRule MULTIPART_UNMATCHED_BOUNDARY "@eq 1" "id:'200004',phase:2,t:none,log,deny,msg:'Multipart parser detected a possible unmatched boundary.'"
REC
cat > "$OUT/waffled/mkrec.sh" <<'MK'
set -e
awk 'NR == FNR { rec = rec $0 "\n"; next } { print } /id:.200001./ { printf "%s", rec }' \
  waffled-rec.conf /etc/bench/waf.conf > /etc/bench/waf-rec.conf
sed 's,/etc/bench/waf.conf,/etc/bench/waf-rec.conf,' /etc/bench/wafi-waf.toml > /etc/bench/wafi-rec.toml
sed 's,/etc/bench/waf.conf,/etc/bench/waf-rec.conf,' /etc/bench/nginx-waf.conf > /etc/bench/nginx-rec.conf
sed 's,/etc/bench/waf.conf,/etc/bench/waf-rec.conf,' /etc/bench/Caddyfile-waf > /etc/bench/Caddyfile-rec
grep -c "id:'20000[234]'" /etc/bench/waf-rec.conf
MK
scp -q "$OUT/waffled/rec.conf" "${PROXY}:waffled-rec.conf"
scp -q "$OUT/waffled/mkrec.sh" "${PROXY}:waffled-mkrec.sh"
[ "$(ssh -n "$PROXY" 'sudo sh waffled-mkrec.sh')" = 3 ] || { echo "could not make the -rec variants" >&2; exit 1; }
ENGINES=("$@")
for engine in "$@"; do
  case $engine in wafi-waf|nginx-waf|caddy-waf) ENGINES+=("${engine%-waf}-rec") ;; esac
done

ssh -n "$CLIENT" 'mkdir -p ~/eval/waffled'
scp -q "$EVAL/waffled.py" "${CLIENT}:eval/"
scp -q "$OUT/waffled/set.jsonl" "${CLIENT}:eval/waffled/"
run() { # name, then waffled.py send's target and flags
  local name=$1; shift
  local cmd
  printf -v cmd 'python3 -I eval/waffled.py send eval/waffled/set.jsonl %q eval/waffled/out.jsonl' "$1"; shift
  for flag in "$@"; do cmd+=" $(printf %q "$flag")"; done
  ssh -n "$CLIENT" "$cmd" || echo "send failed: $name" >&2
  scp -q "${CLIENT}:eval/waffled/out.jsonl" "$OUT/waffled/$name.jsonl"
  python3 -I "$EVAL/waffled.py" summarize "$OUT/waffled/set.jsonl" "$OUT/waffled/$name.jsonl" "$name" \
    | tee -a "$OUT/waffled.jsonl"
}
run direct "$BACKEND_IP:0" --direct
run router "$BACKEND_IP:8080"
for engine in "${ENGINES[@]}"; do
  use_proxy "$engine"
  run "$engine" "$TARGET:443" --tls
done
