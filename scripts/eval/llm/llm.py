#!/usr/bin/env python3
"""L1 (docs/benchmarks/evaluation.md): streamed chat completions, many at once, over
HTTP/1.1 (TLS optional): per stream the time to the first token and the gaps
between tokens.

  llm.py <host> <port> <tls 0|1> <streams> <seconds> [api key]   (prints JSON)

Each of <streams> concurrent clients opens a connection and asks for one
streamed completion (`"stream": true`, 64 tokens) after another until
<seconds> pass. WAFI_LLM_UNIQUE=1 makes every prompt different (so a
prompt classifier's cache cannot answer for it). Reported: completions finished and failed (and
the failures by cause), and the p50, p99 and max of the time to first token and of the gaps between
tokens (ms).
"""

import asyncio
import json
import os
import ssl
import sys
import time

MODEL = "chat"


def build_body(model, content="Write a short note about shipping times."):
    return json.dumps({"model": model, "stream": True, "max_tokens": 64,
                       "messages": [{"role": "user", "content": content}]}).encode()


BODY = build_body(MODEL)
MODEL_NAME = MODEL
UNIQUE = os.environ.get("WAFI_LLM_UNIQUE") == "1"
SENT = 0


def next_body():
    """The request body: the same each time, or a prompt of its own."""
    global SENT
    if not UNIQUE:
        return BODY
    SENT += 1
    return build_body(MODEL_NAME,
                      f"Write a short note about shipping times for order {os.getpid()}-{SENT}.")


class Completion(asyncio.Protocol):
    """One streamed completion, read as a protocol rather than a stream
    reader: one callback a read, its lines split at once, one clock reading
    for every event in it. Awaiting a line at a time cost the client more
    CPU than the gateway at 4,000 streams (issue #121)."""

    def __init__(self, ttfts, gaps):
        self.ttfts, self.gaps = ttfts, gaps
        self.done = asyncio.get_running_loop().create_future()
        self.carry = b""
        self.status = None
        self.start = None
        self.last = None
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def data_received(self, data):
        now = time.perf_counter()
        lines = (self.carry + data).split(b"\n")
        self.carry = lines.pop()
        for line in lines:
            if self.status is None:
                status = line.split()
                self.status = status[1] if len(status) >= 2 else b""
                if self.status != b"200":
                    self.finish("status:" + self.status.decode("ascii", "replace")[:3])
                    return
            elif line.startswith(b"data: "):
                if line.startswith(b"data: [DONE]"):
                    self.finish(True if self.last is not None else "no_tokens")
                    return
                if self.last is None:
                    self.ttfts.append(now - self.start)
                else:
                    self.gaps.append(now - self.last)
                self.last = now

    def connection_lost(self, exc):
        # Closed before [DONE]: a cut stream (or none at all) is a failure.
        self.finish(exc if exc else "closed" if self.status is None else "cut")

    def finish(self, result):
        if not self.done.done():
            if isinstance(result, Exception):
                self.done.set_exception(result)
            else:
                self.done.set_result(result)
        self.transport.close()


async def one(host, port, ctx, key, ttfts, gaps):
    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_connection(lambda: Completion(ttfts, gaps), host, port, ssl=ctx,
                                                    server_hostname="bench.test" if ctx else None)
    auth = f"Authorization: Bearer {key}\r\n" if key else ""
    body = next_body()
    proto.start = time.perf_counter()
    transport.write((f"POST /v1/chat/completions HTTP/1.1\r\nHost: bench.test\r\nContent-Type: application/json\r\n"
                     f"{auth}Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body)
    try:
        return await proto.done
    finally:
        transport.close()


async def worker(host, port, ctx, key, end, stats, ttfts, gaps):
    while time.perf_counter() < end:
        try:
            ok = await asyncio.wait_for(one(host, port, ctx, key, ttfts, gaps), 30)
        except (OSError, asyncio.TimeoutError, ssl.SSLError, asyncio.IncompleteReadError) as e:
            ok = type(e).__name__ + (f":{e.errno}" if isinstance(e, OSError) and e.errno else "")
        if ok is not True:
            stats["errors"][ok] = stats["errors"].get(ok, 0) + 1
        stats["done" if ok is True else "failed"] += 1


def pct(xs, p):
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(len(xs) * p))] * 1000, 2)


async def main():
    host, port, use_tls, streams, secs = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "1", int(sys.argv[4]), float(sys.argv[5])
    key = os.environ.get("WAFI_LLM_KEY") or (sys.argv[6] if len(sys.argv) > 6 and sys.argv[6] != "-" else None)
    if key is not None and ("\r" in key or "\n" in key):
        raise ValueError("invalid API key")
    global BODY, MODEL_NAME
    if len(sys.argv) > 7:
        MODEL_NAME = sys.argv[7]
        BODY = build_body(MODEL_NAME)
    ctx = None
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    stats = {"done": 0, "failed": 0, "errors": {}}
    ttfts, gaps = [], []
    end = time.perf_counter() + secs
    await asyncio.gather(*(worker(host, port, ctx, key, end, stats, ttfts, gaps) for _ in range(streams)))
    print(json.dumps({"streams": streams, "seconds": secs, "completions": stats["done"], "failed": stats["failed"],
                      "ttft_p50_ms": pct(ttfts, 0.5), "ttft_p99_ms": pct(ttfts, 0.99), "ttft_max_ms": pct(ttfts, 1.0),
                      "gap_p50_ms": pct(gaps, 0.5), "gap_p99_ms": pct(gaps, 0.99), "gap_max_ms": pct(gaps, 1.0),
                      "errors": stats["errors"]}))


asyncio.run(main())
