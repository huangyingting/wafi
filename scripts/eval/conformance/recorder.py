#!/usr/bin/env python3
"""The recording backend for smuggle.py (docs/benchmarks/evaluation.md, C2/C3): an
HTTP/1.1 server that answers every request it parses with 200 and logs, as
JSON lines, each one as it arrived: connection, sequence, request line,
headers, body length and framing, and the raw head bytes. A smuggled request
shows up as a request line of its own.

  recorder.py <port> <log file>

Framing as RFC 9112 says: a Transfer-Encoding ending in chunked wins over
Content-Length; otherwise Content-Length; otherwise no body.
"""

import asyncio
import base64
import itertools
import json
import os
import sys
import time

conn_ids = itertools.count(1)


async def handle(reader, writer, log):
    conn = next(conn_ids)
    seq = 0
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            seq += 1
            lines = head[:-4].split(b"\r\n")
            headers = []
            for raw in lines[1:]:
                name, _, value = raw.partition(b":")
                headers.append((name.decode("latin-1"), value.strip().decode("latin-1")))
            te = ",".join(v for n, v in headers if n.strip().lower() == "transfer-encoding").lower()
            cl = [v for n, v in headers if n.strip().lower() == "content-length"]
            body = b""
            framing = "none"
            if te.replace(" ", "").endswith("chunked"):
                framing = "chunked"
                while True:
                    size_line = await reader.readuntil(b"\r\n")
                    size = int(size_line.split(b";")[0].strip() or b"0", 16)
                    if size == 0:
                        await reader.readuntil(b"\r\n")
                        break
                    body += await reader.readexactly(size)
                    await reader.readexactly(2)
            elif cl:
                framing = "content-length"
                body = await reader.readexactly(int(cl[0].strip()))
            entry = {"t": time.time(), "conn": conn, "seq": seq, "line": lines[0].decode("latin-1"),
                     "headers": headers, "framing": framing, "body_len": len(body),
                     "head_b64": base64.b64encode(head).decode()}
            log.write(json.dumps(entry) + "\n")
            log.flush()
            reply = b"rec %d/%d" % (conn, seq)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s" % (len(reply), reply))
            await writer.drain()
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, ValueError):
        pass
    finally:
        writer.close()


async def main():
    port, path = int(sys.argv[1]), sys.argv[2]
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as log:
        server = await asyncio.start_server(lambda r, w: handle(r, w, log), "0.0.0.0", port, limit=1 << 20)
        async with server:
            await server.serve_forever()


asyncio.run(main())
