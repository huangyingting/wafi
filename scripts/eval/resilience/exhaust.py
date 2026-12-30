#!/usr/bin/env python3
"""R4 (docs/benchmarks/evaluation.md): request bodies made to cost a WAF CPU, one file
each plus a wrk script that sends it, written into a directory on the
client:

  exhaust.py <dir>

  many-args      a urlencoded form of 10,000 short arguments (about 115 KiB)
  deep-json      a JSON document nested 5,000 arrays deep
  many-parts     a multipart body of 1,500 small parts (about 105 KiB:
                 under the WAF's 128 KiB limit for bodies without files)
  gzip-bomb      a form body of 64 MiB, gzip-compressed (Content-Encoding:
                 gzip) to about 64 KiB
  long-arg       one 120 KiB argument of punctuation that SQL and XSS rules
                 read character by character
  many-cookies   200 cookies of 200 bytes (about 40 KiB of headers)

Each <name>.lua sets wrk's method, headers and body from <name>.body.
"""

import gzip
import os
import sys

out = sys.argv[1]
DONE = r'''
done = function(summary, latency, requests)
  local e = summary.errors
  io.write(string.format('{"requests":%d,"seconds":%.3f,"errors":%d,"non2xx":%d,"p99_us":%d}\n',
    summary.requests, summary.duration / 1e6, e.connect + e.read + e.write + e.timeout, e.status,
    latency:percentile(99)))
end
'''
os.makedirs(out, exist_ok=True)


def lua(s):
    """A Lua string literal for s (UTF-8 bytes; anything not plain ASCII as \\ddd)."""
    out_chars = ['"']
    for b in s.encode("utf-8") if isinstance(s, str) else s:
        c = chr(b)
        if c in '"\\':
            out_chars.append("\\" + c)
        elif 32 <= b < 127:
            out_chars.append(c)
        else:
            out_chars.append("\\%03d" % b)
    out_chars.append('"')
    return "".join(out_chars)


def write(name, content_type, body, extra=None):
    body_path = os.path.join(out, name + ".body")
    with open(body_path, "wb") as f:
        f.write(body)
    hdrs = {"Content-Type": content_type} if content_type else {}
    hdrs.update(extra or {})
    lines = ['wrk.method = "POST"' if body else 'wrk.method = "GET"']
    for k, v in hdrs.items():
        lines.append(f"wrk.headers[{lua(k)}] = {lua(v)}")
    if body:
        lines.append(f'local f = assert(io.open({lua(body_path)}, "rb"))')
        lines.append("wrk.body = f:read('*a')")
        lines.append("f:close()")
    with open(os.path.join(out, name + ".lua"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n" + DONE)


write("many-args", "application/x-www-form-urlencoded",
      "&".join(f"a{i}=v{i}" for i in range(10000)).encode())
write("deep-json", "application/json", b"[" * 5000 + b"1" + b"]" * 5000)
B = "----ExhaustBoundary"
write("many-parts", f"multipart/form-data; boundary={B}",
      "".join(f'--{B}\r\nContent-Disposition: form-data; name="p{i}"\r\n\r\nv\r\n' for i in range(1500)).encode()
      + f"--{B}--\r\n".encode())
write("gzip-bomb", "application/x-www-form-urlencoded",
      gzip.compress(b"a=" + b"b" * (64 << 20), compresslevel=9, mtime=0), {"Content-Encoding": "gzip"})
write("long-arg", "application/x-www-form-urlencoded",
      b"q=" + (b"%28%27%22%3C%2F*-%7C%26" * 5500)[:120 * 1024])
write("many-cookies", None, b"",
      {"Cookie": "; ".join(f"c{i}=" + "x" * 200 for i in range(200))})
print(" ".join(sorted(n[:-4] for n in os.listdir(out) if n.endswith(".lua"))))
