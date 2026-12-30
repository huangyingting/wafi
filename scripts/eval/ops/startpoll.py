#!/usr/bin/env python3
"""Start-up time for ops.sh (O3), run on the proxy machine: tries a TLS
connection and GET /1k on 127.0.0.1:443 every --every seconds (0.005) for up
to --for seconds (60), and prints the wall-clock time (epoch seconds) of the
first 200. ops.sh subtracts the moment bench-proxy started the engine
(/run/bench-proxy.started).

  startpoll.py [--every 0.005] [--for 60]
"""

import argparse
import socket
import ssl
import sys
import time

p = argparse.ArgumentParser()
p.add_argument("--every", type=float, default=0.005)
p.add_argument("--for", dest="limit", type=float, default=60)
args = p.parse_args()
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
request = b"GET /1k HTTP/1.1\r\nHost: bench.test\r\nConnection: close\r\n\r\n"
end = time.monotonic() + args.limit
while time.monotonic() < end:
    try:
        with socket.create_connection(("127.0.0.1", 443), timeout=1) as raw:
            with ctx.wrap_socket(raw, server_hostname="bench.test") as s:
                s.sendall(request)
                if s.recv(64).startswith(b"HTTP/1.1 200"):
                    print(f"{time.time():.6f}")
                    sys.exit(0)
    except OSError:
        pass
    time.sleep(args.every)
sys.exit(1)
