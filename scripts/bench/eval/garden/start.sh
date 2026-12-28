#!/bin/sh
# The Garden's echo server (its tools are mounted at /tools) on 56062, then
# the gateway on :80 in front of it.
python3 /tools/echo_server.py 127.0.0.1 56062 &
exec wafi-gateway serve --config /app/wafi.toml
