#!/usr/bin/env bash
# WAFs that do not run the OWASP CRS, as bench-proxy engines on a rig's
# proxy, for the evaluation's efficacy scenarios (docs/benchmarks/evaluation.md):
#   openappsec-waf  open-appsec (Check Point; Apache-2.0), machine-learning
#                   detection, on its NGINX attachment, with the vendor's
#                   own prevent policy (config/linux/v1beta2/prevent: web
#                   attacks blocked from "high" confidence) and its free
#                   basic model (the advanced one needs an account);
#   safeline-waf    SafeLine Community Edition (Chaitin; free, GPL-3.0
#                   sources), semantic analysis, one site at the default
#                   protection mode (balanced).
# Both come from the vendors' container images, pinned below and pulled at
# install time (nothing is vendored here). Each terminates TLS with the
# rig's certificate on :443 and proxies to the same backend, with the same
# Host and body limits, as every other engine. bench-proxy starts and stops
# them through /etc/bench/ext/<name>.start|.stop, and stops their containers
# whenever another engine runs, so they take no CPU from it (the docker
# daemon stays). A start waits until the engine serves and blocks an
# obvious attack: open-appsec's NGINX attachment fails open until its agent
# has loaded the policy. open-appsec starts from a fresh state every time
# (below).
#
#   RIG=n comparators.sh install       (also reinstalls bench-proxy from proxy.sh)
#   RIG=n comparators.sh remove        (containers, images and files; docker stays)
set -euo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
RIG=${RIG:?set RIG to a rig you hold (scripts/dev/rig-lease.sh acquire <owner>)}
PROXY=azureuser@10.0.0.${RIG}0
OPENAPPSEC_VERSION=1.1.38
OPENAPPSEC_AGENT=ghcr.io/openappsec/agent@sha256:e8f2ef2b33a6d96ad22a3289bceb44e5364d25691e82a8d881f682c3f015433a
OPENAPPSEC_NGINX=ghcr.io/openappsec/nginx-attachment@sha256:91db83b58cc6e8bccdbb639577144a538e7a741cf559dc5faff0163a6f0fac46
OPENAPPSEC_POLICY_SHA=48d3b512b8ae996ffb9dbdefdf59d57bfbe4407d3dcbeb8c14def0e709c95fd0
SAFELINE_VERSION=9.4.7

case "${1:-}" in
  install|remove) ;;
  *) echo "usage: comparators.sh install|remove" >&2; exit 2 ;;
esac

if [ "$1" = remove ]; then
  ssh -n "$PROXY" 'sudo sh -c "
    for d in /opt/bench/openappsec /opt/bench/safeline; do
      [ -f \$d/docker-compose.yaml ] && (cd \$d && docker compose down --rmi all -v) || true
    done
    rm -rf /opt/bench/openappsec /opt/bench/safeline /etc/bench/ext/openappsec-waf.* /etc/bench/ext/safeline-*
    rm -f /root/sl-admin /root/sl-install.log /root/sl-manager.py"'
  exit 0
fi

# The vendor's prevent policy, pinned, with logs kept local (no account).
policy=$(curl -fsSL "https://raw.githubusercontent.com/openappsec/openappsec/$OPENAPPSEC_VERSION/config/linux/v1beta2/prevent/local_policy.yaml")
got=$(printf '%s\n' "$policy" | sha256sum | cut -d' ' -f1)
[ "$got" = "$OPENAPPSEC_POLICY_SHA" ] || { echo "open-appsec policy: sha256 $got, expected $OPENAPPSEC_POLICY_SHA" >&2; exit 1; }
policy=$(printf '%s\n' "$policy" | sed 's/^\( *\)cloud: true/\1cloud: false/')

# bench-proxy, as proxy.sh installs it (with the ext hooks).
sed -n "/^cat > \/usr\/local\/bin\/bench-proxy <<'CTL'$/,/^CTL$/p" "$DIR/proxy.sh" | sed '1d;$d' > "$DIR/.bench-proxy.tmp"
trap 'rm -f "$DIR/.bench-proxy.tmp"' EXIT
scp -q "$DIR/.bench-proxy.tmp" "${PROXY}:bench-proxy"
printf '%s\n' "$policy" | ssh "$PROXY" 'cat > local_policy.yaml'

ssh "$PROXY" "sudo OPENAPPSEC_AGENT=$OPENAPPSEC_AGENT OPENAPPSEC_NGINX=$OPENAPPSEC_NGINX SAFELINE_VERSION=$SAFELINE_VERSION bash -s" <<'REMOTE'
set -euo pipefail
install -m 755 ~azureuser/bench-proxy /usr/local/bin/bench-proxy && rm ~azureuser/bench-proxy
command -v docker > /dev/null || { apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker.io docker-compose-v2; }
docker compose version > /dev/null
backend=$(sed -n 's/.*upstream backend { server \([0-9.]*:[0-9]*\);.*/\1/p' /etc/bench/nginx-waf.conf)
[ -n "$backend" ] || { echo "no backend in /etc/bench/nginx-waf.conf" >&2; exit 1; }
mkdir -p /etc/bench/ext

# Shared readiness check: serves /1k, and blocks a plain SQL injection, five
# times running (SafeLine blocked once at start-up, then passed everything
# until its management service had pushed the policy).
cat > /etc/bench/ext/ready <<'EOF'
#!/usr/bin/env bash
run=0
for _ in $(seq 600); do
  ok=$(curl -sk -o /dev/null -w '%{http_code}' --resolve bench.test:443:127.0.0.1 https://bench.test/1k || true)
  blk=$(curl -sk -o /dev/null -w '%{http_code}' --resolve bench.test:443:127.0.0.1 \
    "https://bench.test/search?id=1%27%20union%20select%20password%20from%20users--%20" || true)
  if [ "$ok" = 200 ] && [ "$blk" = 403 ]; then run=$((run + 1)); else run=0; fi
  [ "$run" -ge 5 ] && exit 0
  sleep 0.5
done
echo "not ready: /1k $ok, attack $blk" >&2; exit 1
EOF
chmod +x /etc/bench/ext/ready

# open-appsec: the vendor's compose (deployment/docker-compose/nginx) cut to
# the agent and the NGINX attachment, which uses the host's network.
d=/opt/bench/openappsec
mkdir -p $d/conf $d/data $d/logs $d/localconfig $d/nginx
install -m 644 ~azureuser/local_policy.yaml $d/localconfig/local_policy.yaml && rm ~azureuser/local_policy.yaml
cat > $d/docker-compose.yaml <<EOF
services:
  appsec-agent:
    image: $OPENAPPSEC_AGENT
    container_name: appsec-agent
    environment:
      - user_email=bench@bench.test
      - autoPolicyLoad=true
      - registered_server=NGINX
    ipc: host
    volumes:
      - $d/conf:/etc/cp/conf
      - $d/data:/etc/cp/data
      - $d/logs:/var/log/nano_agent
      - $d/localconfig:/ext/appsec
      - shm-volume:/dev/shm/check-point
    command: /cp-nano-agent
  appsec-nginx:
    image: $OPENAPPSEC_NGINX
    container_name: appsec-nginx
    ipc: host
    network_mode: host
    volumes:
      - $d/nginx:/etc/nginx/conf.d
      - /etc/bench/cert.pem:/etc/bench/cert.pem:ro
      - /etc/bench/key.pem:/etc/bench/key.pem:ro
      - shm-volume:/dev/shm/check-point
volumes:
  shm-volume:
    driver: local
    driver_opts:
      type: tmpfs
      device: tmpfs
EOF
cat > $d/nginx/default.conf <<EOF
upstream backend { server $backend; keepalive 1024; }
server {
  listen 443 ssl reuseport backlog=65535;
  http2 on;
  ssl_certificate /etc/bench/cert.pem;
  ssl_certificate_key /etc/bench/key.pem;
  ssl_protocols TLSv1.3;
  keepalive_requests 1000000;
  client_max_body_size 16m;
  access_log off;
  location / {
    proxy_pass http://backend;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host \$host;
    proxy_set_header X-Forwarded-For \$remote_addr;
  }
}
EOF
(cd $d && docker compose pull -q)
# Every start is a fresh deployment: open-appsec learns from the traffic it
# sees (prevent-learn), and a replayed attack set taught it to pass 340 of
# 4,508 payloads it had blocked the run before.
cat > /etc/bench/ext/openappsec-waf.start <<EOF
#!/usr/bin/env bash
set -e
cd $d && docker compose down -v -t 5
rm -rf $d/conf $d/data $d/logs && mkdir -p $d/conf $d/data $d/logs
docker compose up -d
[ -z "\${CPUSET:-}" ] || docker update -q --cpuset-cpus "\$CPUSET" appsec-agent appsec-nginx > /dev/null
/etc/bench/ext/ready
EOF
cat > /etc/bench/ext/openappsec-waf.stop <<EOF
#!/usr/bin/env bash
[ -n "\$(docker ps -q -f name=^appsec-)" ] || exit 0
cd $d && docker compose stop -t 5
EOF
chmod +x /etc/bench/ext/openappsec-waf.*
docker image inspect --format '{{index .RepoDigests 0}}' "$OPENAPPSEC_AGENT" "$OPENAPPSEC_NGINX"
/etc/bench/ext/openappsec-waf.stop

# SafeLine CE, with the vendor's installer (it needs a terminal: given one
# with script(1)), at SAFELINE_VERSION. The installer prints the admin
# password; it stays on the proxy (/root, mode 600).
sl=/opt/bench/safeline
if [ ! -f $sl/docker-compose.yaml ]; then
  curl -4fsSL -o /root/sl-manager.py https://waf-ce.chaitin.cn/release/latest/manager.py
  sha256sum /root/sl-manager.py
  rm -f /root/sl-in && mkfifo /root/sl-in
  script -qfec "python3 /root/sl-manager.py --en --version $SAFELINE_VERSION" /root/sl-install.log < /root/sl-in > /dev/null &
  pid=$!
  exec 3> /root/sl-in
  sleep 3; echo 1 >&3; sleep 5; echo $sl >&3
  wait $pid; exec 3>&-; rm -f /root/sl-in
  sed 's/\x1b\[[0-9;]*m//g' /root/sl-install.log | grep -a 'Initial password' | tail -1 | sed 's/.*：//' | tr -d '\r ' > /root/sl-admin
  chmod 600 /root/sl-admin /root/sl-install.log
  [ -s /root/sl-admin ] || { echo "SafeLine install failed: /root/sl-install.log" >&2; exit 1; }
fi
sha256sum $sl/docker-compose.yaml
(cd $sl && docker compose start > /dev/null 2>&1)
# The management API (v9): the password goes AES-CBC encrypted with the
# server's key (/open/system/key) and a random IV, as its web UI sends it.
cat > /etc/bench/ext/safeline-api <<'EOF'
#!/usr/bin/env bash
# safeline-api <method> <path> [json]: one call to SafeLine's management API.
set -euo pipefail
m=https://127.0.0.1:9443/api
for _ in $(seq 60); do curl -skf $m/open/system/key > /dev/null && break; sleep 2; done
key=$(curl -sk $m/open/system/key | jq -r .data)
iv=$(openssl rand -hex 8)
ct=$(printf %s "$(cat /root/sl-admin)" | openssl enc -aes-$(( ${#key} * 8 ))-cbc \
  -K "$(printf %s "$key" | xxd -p | tr -d '\n')" -iv "$(printf %s "$iv" | xxd -p | tr -d '\n')" | xxd -p | tr -d '\n')
pw=$( (printf %s "$iv"; printf %s "$ct" | xxd -r -p) | base64 -w0)
csrf=$(curl -sk $m/open/auth/csrf | jq -r .data.csrf_token)
jwt=$(curl -sk -X POST $m/open/auth/login -H 'Content-Type: application/json' \
  -d "$(jq -n --arg p "$pw" --arg c "$csrf" '{username: "admin", password: $p, csrf_token: $c}')" | jq -r .data.jwt)
[ "$jwt" != null ] || { echo "SafeLine login failed" >&2; exit 1; }
curl -sk -X "$1" -H "Authorization: Bearer $jwt" -H 'Content-Type: application/json' "$m/$2" ${3:+-d "$3"}
EOF
chmod 700 /etc/bench/ext/safeline-api
# One site: every host name on :443 with the rig's certificate, to the
# backend; the protection mode left at its default.
if [ "$(/etc/bench/ext/safeline-api GET 'open/site?page=1&page_size=10' | jq .data.total)" = 0 ]; then
  cert=$(/etc/bench/ext/safeline-api POST open/cert \
    "$(jq -n --rawfile c /etc/bench/cert.pem --rawfile k /etc/bench/key.pem '{type: 2, manual: {crt: $c, key: $k}}')" | jq .data)
  /etc/bench/ext/safeline-api POST open/site "$(jq -n --argjson cert "$cert" --arg up "http://$backend" \
    '{server_names: ["*"], ports: ["443_ssl"], upstreams: [$up], cert_id: $cert, comment: "bench", type: 0,
      load_balance: {balance_type: 1}}')" | jq -c .
fi
cat > /etc/bench/ext/safeline-waf.start <<EOF
#!/usr/bin/env bash
set -e
cd $sl && docker compose start
for _ in \$(seq 120); do
  docker ps --format '{{.Names}} {{.Status}}' | grep -q '^safeline-mgt .*(healthy)' && break
  sleep 1
done
[ -z "\${CPUSET:-}" ] || docker update -q --cpuset-cpus "\$CPUSET" \$(docker ps -q -f name=^safeline-) > /dev/null
/etc/bench/ext/ready
EOF
cat > /etc/bench/ext/safeline-waf.stop <<EOF
#!/usr/bin/env bash
[ -n "\$(docker ps -q -f name=^safeline-)" ] || exit 0
cd $sl && docker compose stop -t 5
EOF
chmod +x /etc/bench/ext/safeline-waf.*
/etc/bench/ext/safeline-waf.stop
REMOTE
echo "installed on $PROXY: openappsec-waf safeline-waf"
