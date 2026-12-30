# The HTTP Garden's wafi transducer (garden.sh): wafi-gateway as a plain
# reverse proxy in front of the Garden's echo server, which answers with the
# bytes the proxy forwarded.
FROM debian:trixie-slim
RUN apt-get -y update && apt-get -y install --no-install-recommends python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY wafi-gateway /usr/local/bin/wafi-gateway
COPY wafi.toml /app/wafi.toml
COPY start.sh /app/start.sh
RUN head -c 32 /dev/urandom | base64 > /app/admin.token && chmod 0600 /app/admin.token
WORKDIR /app
CMD ["/app/start.sh"]
