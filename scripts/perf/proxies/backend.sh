#!/usr/bin/env bash
# The upstream: nginx on :8080 serving fixed bodies (/1k, /16k, /1m, /16m),
# /slow (answered after ?ms=, 1000 by default, by slow.go behind it), /flaky
# (503 for ?pct= of requests) and /count (requests /flaky saw), and a
# small 200 for any other path and method (the WAF requests and uploads,
# their bodies read and dropped), fast enough not to be what is measured.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
bash "$HERE/common.sh"
apt-get install -y -qq nginx > /dev/null
mkdir -p /var/www/bench
head -c 1024 /dev/zero | tr '\0' 'a' > /var/www/bench/1k
head -c 16384 /dev/zero | tr '\0' 'b' > /var/www/bench/16k
head -c 1048576 /dev/urandom > /var/www/bench/1m
head -c 16777216 /dev/urandom > /var/www/bench/16m

# The slow endpoint (Go: thousands of sleeping requests are cheap there).
if [ ! -x /usr/local/go/bin/go ]; then
  go=$(curl -fsSL 'https://go.dev/dl/?mode=json' | jq -r '.[0].version')
  curl -fsSL "https://go.dev/dl/$go.linux-amd64.tar.gz" | tar -xz -C /usr/local
fi
slow_dir=$(mktemp -d)
trap 'rm -rf "$slow_dir"' EXIT
# Built beside it and renamed over it: go build refuses to overwrite a file
# that is not a Go binary (rig 2's was found damaged, all zeros, after a
# Spot deallocation), and a rename also replaces a binary that is running.
(cd "$slow_dir" && cp "$HERE/slow.go" . && HOME=/root GOCACHE=/root/.cache/go /usr/local/go/bin/go build -o slow slow.go \
  && cp slow /usr/local/bin/slow.new && mv -f /usr/local/bin/slow.new /usr/local/bin/slow)
# A persistent unit, so it comes back when a stopped rig starts (up.sh start).
cat > /etc/systemd/system/bench-slow.service <<'UNIT'
[Unit]
Description=proxy comparison rig: slow upstream (/slow, /upload)
After=network.target
[Service]
ExecStart=/usr/local/bin/slow
LimitNOFILE=1000000
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now bench-slow > /dev/null 2>&1
systemctl restart bench-slow
cat > /etc/nginx/nginx.conf <<'CONF'
user www-data;
worker_processes auto;
worker_rlimit_nofile 1000000;
events { worker_connections 65536; multi_accept on; }
http {
  access_log off;
  keepalive_requests 1000000;
  keepalive_timeout 300;
  sendfile on;
  client_max_body_size 64m;
  upstream slow { server 127.0.0.1:8081; keepalive 4096; }
  server {
    listen 8080 reuseport backlog=65535;
    root /var/www/bench;
    location = /1k { add_header Cache-Control "no-store"; }
    location = /16k { add_header Cache-Control "no-store"; }
    location = /1m { add_header Cache-Control "no-store"; }
    location = /16m { add_header Cache-Control "no-store"; }
    # /slow, /upload (which answers only once it has the whole body), /flaky
    # and /count are slow.go's.
    location ~ ^/(slow|upload|flaky|count)$ {
      client_body_buffer_size 2m;
      proxy_pass http://slow;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
    }
    location / { return 200 "ok\n"; }
  }
}
CONF
systemctl restart nginx
sleep 1
curl -sf http://127.0.0.1:8080/1k | wc -c
curl -sf -w " %{time_total}s\n" "http://127.0.0.1:8080/slow?ms=200"
