#!/usr/bin/env python3
"""L1 (docs/evaluation.md): streamed chat completions, many at once, over
HTTP/1.1 (TLS optional): per stream the time to the first token and the gaps
between tokens.

  llm.py <host> <port> <tls 0|1> <streams> <seconds> [api key]   (prints JSON)

Each of <streams> concurrent clients opens a connection and asks for one
streamed completion (`"stream": true`, 64 tokens) after another until
<seconds> pass. WAFI_LLM_UNIQUE=1 makes every prompt different (so a
prompt classifier's cache cannot answer for it). Reported: completions finished and failed, and the p50, p99
and max of the time to first token and of the gaps between tokens (ms).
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


async def one(host, port, ctx, key, ttfts, gaps):
    reader, writer = await asyncio.open_connection(host, port, ssl=ctx, server_hostname="bench.test" if ctx else None)
    auth = f"Authorization: Bearer {key}\r\n" if key else ""
    body = next_body()
    writer.write((f"POST /v1/chat/completions HTTP/1.1\r\nHost: bench.test\r\nContent-Type: application/json\r\n"
                  f"{auth}Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body)
    await writer.drain()
    start = time.perf_counter()
    status = (await reader.readline()).split()
    if len(status) < 2 or status[1] != b"200":
        writer.close()
        return False
    last = None
    while True:
        line = await reader.readline()
        if not line:
            break
        if line.startswith(b"data: "):
            if line.startswith(b"data: [DONE]"):
                break
            now = time.perf_counter()
            if last is None:
                ttfts.append(now - start)
            else:
                gaps.append(now - last)
            last = now
    writer.close()
    return last is not None


async def worker(host, port, ctx, key, end, stats, ttfts, gaps):
    while time.perf_counter() < end:
        try:
            ok = await asyncio.wait_for(one(host, port, ctx, key, ttfts, gaps), 30)
        except (OSError, asyncio.TimeoutError, ssl.SSLError, asyncio.IncompleteReadError):
            ok = False
        stats["done" if ok else "failed"] += 1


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
    stats = {"done": 0, "failed": 0}
    ttfts, gaps = [], []
    end = time.perf_counter() + secs
    await asyncio.gather(*(worker(host, port, ctx, key, end, stats, ttfts, gaps) for _ in range(streams)))
    print(json.dumps({"streams": streams, "seconds": secs, "completions": stats["done"], "failed": stats["failed"],
                      "ttft_p50_ms": pct(ttfts, 0.5), "ttft_p99_ms": pct(ttfts, 0.99), "ttft_max_ms": pct(ttfts, 1.0),
                      "gap_p50_ms": pct(gaps, 0.5), "gap_p99_ms": pct(gaps, 0.99), "gap_max_ms": pct(gaps, 1.0)}))


asyncio.run(main())
