#!/usr/bin/env python3
"""A fixed-rate HTTPS prober with a per-second timeline, for scenarios that
change something mid-run (backend.sh, ruleupdate.sh): requests at --rate a
second over --conns keep-alive connections (a connection that fails is
opened again), each request's start, status and latency recorded.

  probe.py --target 10.0.0.70 --path /1k --rate 500 --secs 40 [--conns 64]
           [--header 'X-Eval-Probe: on']

Latency counts from when a request was due, not from when a connection got
round to sending it (as wrk2 does: a stalled server shows as the requests
waiting behind the stall, not as fast requests afterwards).

Prints one JSON line a second ({"t": second, "sent", "ok", "err", "p99_ms"};
ok is a 2xx/3xx, a 4xx counts apart in "status") and a final summary line
({"summary": true, ...}). Status 0 is a request that got no answer (a reset,
a timeout of --timeout seconds, a refused connection).
"""

import argparse
import asyncio
import collections
import json
import ssl
import time


async def one(reader, writer, request, timeout):
    writer.write(request)
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
    status = int(head.split(b" ", 2)[1])
    length, chunked, close = 0, False, False
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        k, v = k.strip().lower(), v.strip().lower()
        if k == b"content-length":
            length = int(v)
        elif k == b"transfer-encoding" and b"chunked" in v:
            chunked = True
        elif k == b"connection" and v == b"close":
            close = True
    if chunked:
        while True:
            size = int((await asyncio.wait_for(reader.readline(), timeout)).split(b";")[0], 16)
            await asyncio.wait_for(reader.readexactly(size + 2), timeout)
            if size == 0:
                break
    elif length:
        await asyncio.wait_for(reader.readexactly(length), timeout)
    return status, close


async def worker(args, queue, results, ctx, request, t0):
    conn = None
    while True:
        due = await queue.get()
        if due is None:
            break
        start = t0 + due
        status = 0
        try:
            if conn is None:
                conn = await asyncio.wait_for(
                    asyncio.open_connection(args.target, 443, ssl=ctx, server_hostname="bench.test"), args.timeout)
            status, close = await one(conn[0], conn[1], request, args.timeout)
            if close:
                conn[1].close()
                conn = None
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError, IndexError, ssl.SSLError):
            if conn:
                conn[1].close()
            conn = None
        results.append((due, status, (time.monotonic() - start) * 1000))


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("--target", required=True)
    p.add_argument("--path", default="/1k")
    p.add_argument("--rate", type=int, default=500)
    p.add_argument("--secs", type=int, default=40)
    p.add_argument("--conns", type=int, default=64)
    p.add_argument("--timeout", type=float, default=10)
    p.add_argument("--header", action="append", default=[])
    args = p.parse_args()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    extra = "".join(f"{h}\r\n" for h in args.header)
    request = f"GET {args.path} HTTP/1.1\r\nHost: bench.test\r\n{extra}\r\n".encode()
    queue, results = asyncio.Queue(), []
    t0 = time.monotonic()
    workers = [asyncio.create_task(worker(args, queue, results, ctx, request, t0)) for _ in range(args.conns)]
    total = args.rate * args.secs
    for i in range(total):
        due = t0 + i / args.rate
        delay = due - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)
        await queue.put(due - t0)
    for _ in workers:
        await queue.put(None)
    await asyncio.gather(*workers)

    per = collections.defaultdict(list)
    for due, status, ms in results:
        per[int(due)].append((status, ms))
    lat_all = []
    for t in range(args.secs):
        rows = per.get(t, [])
        lat = sorted(ms for _, ms in rows)
        lat_all += lat
        ok = sum(1 for s, _ in rows if 200 <= s < 400)
        statuses = collections.Counter(s for s, _ in rows)
        print(json.dumps({"t": t, "sent": len(rows), "ok": ok, "err": len(rows) - ok,
                          "p99_ms": round(lat[int(len(lat) * 0.99)], 1) if lat else None,
                          "status": {str(k): v for k, v in statuses.items()}}))
    lat_all.sort()
    statuses = collections.Counter(s for _, s, _ in results)
    print(json.dumps({"summary": True, "sent": len(results),
                      "ok": sum(1 for _, s, _ in results if 200 <= s < 400),
                      "p50_ms": round(lat_all[len(lat_all) // 2], 1) if lat_all else None,
                      "p99_ms": round(lat_all[int(len(lat_all) * 0.99)], 1) if lat_all else None,
                      "max_ms": round(lat_all[-1], 1) if lat_all else None,
                      "status": {str(k): v for k, v in statuses.items()}}))


asyncio.run(main())
