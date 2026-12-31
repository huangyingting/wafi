# The HTTP Garden's envoy transducer from Envoy's release image (the
# Garden's own builds Envoy from source with Bazel, for hours), with the
# Garden's envoy.yaml in front of its echo server.
FROM envoyproxy/envoy:v1.37.0@sha256:d9b4a70739d92b3e28cd407f106b0e90d55df453d7d87773efd22b4429777fe8 AS envoy
FROM debian:trixie-slim
RUN apt-get -y update && apt-get -y install --no-install-recommends python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=envoy /usr/local/bin/envoy /usr/local/bin/envoy
COPY envoy.yaml /app/envoy.yaml
RUN sed -i -e 's/BACKEND_HOST_PLACEHOLDER/127.0.0.1/g' -e 's/BACKEND_PORT_PLACEHOLDER/56062/g' /app/envoy.yaml
CMD ["sh", "-c", "python3 /tools/echo_server.py 127.0.0.1 56062 & exec envoy -c /app/envoy.yaml --concurrency 1"]
