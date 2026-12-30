"""Training traffic for a PGO build (scripts/release/pgo.sh): every request of
the OWASP CRS regression corpus, sent as raw HTTP/1.1 to a gateway, one
connection per request, over plain TCP or TLS; and a small upstream that
answers whatever the gateway forwards.

  pgo-corpus.py send <corpus dir> <host> <port> <tls 0|1> [threads] [status file]
  pgo-corpus.py upstream <port>

What matters for training is that the gateway's request parsing, WAF phases
and proxying run on varied, often hostile, input; with a status file, the
status line of each answer is written there in corpus order, to compare the
verdicts of two builds (an optimised build must not change one).
"""

import base64
import concurrent.futures
import http.server
import pathlib
import socket
import socketserver
import ssl
import sys

import yaml


def stages(corpus):
    for path in sorted(pathlib.Path(corpus).rglob("*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text())
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        for test in doc.get("tests") or []:
            for stage in test.get("stages") or []:
                inp = (stage or {}).get("input")
                if isinstance(inp, dict):
                    yield inp


def raw(inp):
    if inp.get("encoded_request"):
        return base64.b64decode(inp["encoded_request"])
    data = inp.get("data") or ""
    if isinstance(data, list):
        data = "\r\n".join(str(d) for d in data)
    data = str(data).encode("utf-8", "surrogateescape")
    headers = {str(k): str(v) for k, v in (inp.get("headers") or {}).items()}
    if inp.get("autocomplete_headers", True):
        names = {k.lower() for k in headers}
        if data and "content-length" not in names and "transfer-encoding" not in names:
            headers["Content-Length"] = str(len(data))
        headers.setdefault("Connection", "close")
        if "host" not in names:
            headers["Host"] = "localhost"
    line = f"{inp.get('method') or 'GET'} {inp.get('uri') or '/'} {inp.get('version') or 'HTTP/1.1'}\r\n"
    head = line + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
    return head.encode("utf-8", "surrogateescape") + data


def send(req, host, port, ctx):
    head = b""
    try:
        with socket.create_connection((host, port), timeout=2) as s:
            if ctx:
                s = ctx.wrap_socket(s, server_hostname="localhost")
            s.sendall(req)
            while chunk := s.recv(65536):
                head = head or chunk
        return head.split(b"\r\n", 1)[0].decode("latin-1") or "(no answer)"
    except TimeoutError:
        return (head.split(b"\r\n", 1)[0].decode("latin-1") if head else "") or "(timeout)"
    except (OSError, ssl.SSLError) as e:
        return f"({type(e).__name__})"


def main_send(corpus, host, port, tls, threads=8, status=None):
    ctx = None
    if tls == "1":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    reqs = [raw(inp) for inp in stages(corpus)]
    with concurrent.futures.ThreadPoolExecutor(int(threads)) as pool:
        got = list(pool.map(lambda r: send(r, host, int(port), ctx), reqs))
    ok = sum(1 for g in got if g.startswith("HTTP/"))
    print(f"corpus: {len(reqs)} requests, {ok} answered (tls={tls})")
    if status:
        with open(status, "w") as f:
            f.writelines(g + "\n" for g in got)


class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # One write per answer, sent at once (headers and body in two writes
    # met Nagle and delayed ACKs: 40 ms per keep-alive request).
    wbufsize = 1 << 16
    disable_nagle_algorithm = True
    body = b"<html><body>" + b"x" * 600 + b"</body></html>\n"

    def answer(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        body = self.body * (64 if self.path.startswith("/big") else 1)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("ETag", '"5f1a-6c"')
        self.send_header("Last-Modified", "Mon, 28 Dec 2026 10:00:00 GMT")
        if self.headers.get("Transfer-Encoding"):
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = answer

    def log_message(self, *args):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    if sys.argv[1] == "send":
        main_send(*sys.argv[2:])
    else:
        Server(("127.0.0.1", int(sys.argv[2])), Upstream).serve_forever()
