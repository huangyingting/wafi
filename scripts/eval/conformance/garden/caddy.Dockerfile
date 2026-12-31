# A caddy transducer for the HTTP Garden: Caddy's release image as a plain
# reverse proxy in front of the Garden's echo server.
FROM caddy:2.10.2@sha256:c3d7ee5d2b11f9dc54f947f68a734c84e9c9666c92c88a7f30b9cba5da182adb AS caddy
FROM debian:trixie-slim
RUN apt-get -y update && apt-get -y install --no-install-recommends python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=caddy /usr/bin/caddy /usr/local/bin/caddy
COPY Caddyfile /app/Caddyfile
CMD ["sh", "-c", "python3 /tools/echo_server.py 127.0.0.1 56062 & exec caddy run --config /app/Caddyfile --adapter caddyfile"]
