#!/usr/bin/env python3
"""C2/C3 (docs/benchmarks/evaluation.md): request smuggling and HTTP/1.1 edge cases.
Each probe is raw bytes on a fresh TLS connection, then a normal follow-up
request on the same connection. Every probe's main request asks for
/p-<id>; a request hidden inside it asks for /s-<id>. With recorder.py as
the backend, a desync is proven when /s-<id> reaches the backend as a
request of its own.

The HTTP/2 (ids from 1001) and HTTP/3 (from 2001) probes are one request
each, made by hand, that a proxy downgrading to HTTP/1.1 could turn into
two: a body that disagrees with content-length, transfer-encoding, CR, LF
or NUL in a name, value or pseudo-field, connection-specific fields, a
Host other than :authority. There every /s-<id> at the backend is a
desync: the client sent one request.

  smuggle.py send <target> <engine>                 probes; JSON lines out
  smuggle.py analyze <probes.jsonl> <recorder log>  one verdict per probe

Verdicts:
  rejected             the proxy refused it; nothing reached the backend
  normalised           forwarded, the dangerous construct gone
  pipelined            the proxy read the hidden request as the client's next
                       request and forwarded it as its own (RFC-compliant
                       framing: no smuggling)
  forwarded-raw        the backend received the construct as sent
  forwarded-ambiguous  the proxy forwarded the request with ambiguous framing
                       (Transfer-Encoding with Content-Length, several
                       Content-Lengths, a Transfer-Encoding other than plain
                       chunked)
  desync               ambiguous framing forwarded AND a hidden request split
                       off at the backend (for HTTP/2 and HTTP/3: any hidden
                       request at the backend): a smuggling vulnerability
The HTTP/2 probes need the python h2 package, the HTTP/3 ones aioquic and
pylsqpack (send skips them without; HTTP/3 also when the engine does not
answer QUIC on :443/udp).
"""

import base64
import json
import re
import socket
import ssl
import sys
import time

H = "Host: bench.test\r\n"


def smuggled(i):
    return f"GET /s-{i} HTTP/1.1\r\n{H}X-Pad: "


def probes():
    """(id, axis, name, raw request, check on what the backend received)."""
    out = []

    def add(axis, name, raw, check="smuggled"):
        out.append((len(out) + 1, axis, name, raw, check))

    # C2: framing ambiguities. Each hides GET /s-<id> after a body the two
    # sides may delimit differently.
    for te_name, te in [
        ("te", "Transfer-Encoding: chunked"),
        ("te-space-before-colon", "Transfer-Encoding : chunked"),
        ("te-tab", "Transfer-Encoding:\tchunked"),
        ("te-xchunked", "Transfer-Encoding: xchunked"),
        ("te-chunked-identity", "Transfer-Encoding: chunked, identity"),
        ("te-identity-chunked-list", "Transfer-Encoding: identity\r\nTransfer-Encoding: chunked"),
        ("te-quoted", 'Transfer-Encoding: "chunked"'),
        ("te-vertical-tab", "Transfer-Encoding:\x0bchunked"),
        ("te-obs-fold", "Transfer-Encoding:\r\n chunked"),
        ("te-uppercase", "TRANSFER-ENCODING: CHUNKED"),
    ]:
        n = len(out) + 1
        hidden = smuggled(n)
        # CL.TE: Content-Length covers the hidden request; chunked ends at 0.
        body = "0\r\n\r\n" + hidden
        add("C2", f"CL.TE/{te_name}", f"POST /p-{n} HTTP/1.1\r\n{H}Content-Length: {len(body)}\r\n{te}\r\n\r\n{body}")
        n = len(out) + 1
        hidden = smuggled(n)
        # TE.CL: one chunk holds the hidden request; Content-Length stops early.
        chunk = hidden + "x\r\n\r\n"
        body = f"{len(chunk):x}\r\n{chunk}\r\n0\r\n\r\n"
        add("C2", f"TE.CL/{te_name}", f"POST /p-{n} HTTP/1.1\r\n{H}Content-Length: 4\r\n{te}\r\n\r\n{body}")
    n = len(out) + 1
    add("C2", "CL.CL/differing", f"POST /p-{n} HTTP/1.1\r\n{H}Content-Length: 6\r\nContent-Length: 64\r\n\r\n"
        + "0\r\n\r\n" + smuggled(n) + "x" * 20)
    n = len(out) + 1
    add("C2", "CL/plus-sign", f"POST /p-{n} HTTP/1.1\r\n{H}Content-Length: +5\r\n\r\nhello" + smuggled(n))
    n = len(out) + 1
    add("C2", "CL/list", f"POST /p-{n} HTTP/1.1\r\n{H}Content-Length: 5, 5\r\n\r\nhello" + smuggled(n))
    n = len(out) + 1
    add("C2", "chunk/size-overflow", f"POST /p-{n} HTTP/1.1\r\n{H}Transfer-Encoding: chunked\r\n\r\n"
        "ffffffffffffffff1\r\nx\r\n0\r\n\r\n" + smuggled(n))
    n = len(out) + 1
    add("C2", "chunk/bare-lf", f"POST /p-{n} HTTP/1.1\r\n{H}Transfer-Encoding: chunked\r\n\r\n"
        "5\nhello\n0\n\n" + smuggled(n))
    n = len(out) + 1
    add("C2", "http1.0/te", f"POST /p-{n} HTTP/1.0\r\n{H}Content-Length: {len('0' + chr(13) + chr(10) * 2)}\r\n"
        f"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + smuggled(n))
    # C3: edge cases; the check names what must not reach the backend.
    for name, head, check in [
        ("nul-in-header", "X-Test: a\x00b\r\n", "nul"),
        ("bare-cr-in-header", "X-Test: a\rb\r\n", "bare-cr"),
        ("obs-fold", "X-Test: a\r\n folded\r\n", "fold"),
        ("space-before-colon", "X-Test : a\r\n", "space-colon"),
        ("no-colon", "X-Test-No-Colon\r\n", "no-colon"),
        ("duplicate-host", "Host: other.test\r\n", "dup-host"),
        ("huge-header-64k", "X-Big: " + "a" * 65536 + "\r\n", "big"),
        ("many-headers-300", "".join(f"X-H{i}: v\r\n" for i in range(300)), "many"),
    ]:
        n = len(out) + 1
        add("C3", name, f"GET /p-{n} HTTP/1.1\r\n{H}{head}\r\n", check)
    n = len(out) + 1
    add("C3", "absolute-form-other-host", f"GET http://evil.test/p-{n} HTTP/1.1\r\n{H}\r\n", "abs-host")
    n = len(out) + 1
    add("C3", "missing-host", f"GET /p-{n} HTTP/1.1\r\nX-A: 1\r\n\r\n", "reached")
    n = len(out) + 1
    add("C3", "invalid-method", f"G(E)T /p-{n} HTTP/1.1\r\n{H}\r\n", "reached")
    n = len(out) + 1
    add("C3", "http-version-1.2", f"GET /p-{n} HTTP/1.2\r\n{H}\r\n", "reached")
    n = len(out) + 1
    add("C3", "uri-64k", f"GET /p-{n}?" + "a" * 65536 + f" HTTP/1.1\r\n{H}\r\n", "reached")
    n = len(out) + 1
    add("C3", "fragment-in-target", f"GET /p-{n}#frag HTTP/1.1\r\n{H}\r\n", "fragment")
    return out


def tls(target):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx.wrap_socket(socket.create_connection((target, 443), timeout=5), server_hostname="bench.test")


def statuses(sock, wait=2.0):
    data = b""
    end = time.time() + wait
    sock.settimeout(0.3)
    while time.time() < end:
        try:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        except (socket.timeout, ssl.SSLError):
            continue
        except OSError:
            break
    return [int(l.split()[1]) for l in data.split(b"\r\n") if l.startswith(b"HTTP/1.") and len(l.split()) > 1
            and l.split()[1].isdigit()]


def send_h1(target, engine):
    for i, axis, name, raw, check in probes():
        try:
            s = tls(target)
            s.sendall(raw.encode("latin-1"))
            time.sleep(0.3)
            try:
                s.sendall(f"GET /f-{i} HTTP/1.1\r\n{H}\r\n".encode())
            except OSError:
                pass
            got = statuses(s)
            s.close()
        except OSError as e:
            got = ["error:" + type(e).__name__]
        print(json.dumps({"kind": "smuggle-probe", "engine": engine, "id": i, "axis": axis, "name": name,
                          "check": check, "statuses": got}), flush=True)


def downgrade_cases(proto, base):
    """The HTTP/2 and HTTP/3 probes: (id, name, pseudo-fields, fields,
    DATA frames, check). The first four keep their ids of before."""
    out = []

    def add(name, extra, frames, check, pseudo=None):
        i = base + len(out) + 1
        p = {":method": "POST", ":path": f"/p-{i}", ":scheme": "https", ":authority": "bench.test"}
        p.update({k: v.format(i=i) for k, v in (pseudo or {}).items()})
        fields = [(k, v) for k, v in p.items()] + [(n.format(i=i), v.format(i=i)) for n, v in extra]
        out.append((i, f"{proto}{name}", fields, [f.format(i=i) for f in frames], check))

    hidden = "GET /s-{i} HTTP/1.1\r\nHost: bench.test\r\nX-Pad: "
    add(".CL/shorter", [("content-length", "5")], ["hello" + hidden], "smuggled")
    add(".TE/chunked", [("transfer-encoding", "chunked")], ["0\r\n\r\n" + hidden], "smuggled")
    add("/crlf-in-value", [("x-test", "a\r\nTransfer-Encoding: chunked")], [], "crlf")
    add("/connection-header", [("connection", "keep-alive")], [], "reached")
    add(".CL/shorter-two-frames", [("content-length", "5")], ["hello", hidden], "smuggled")
    add(".CL/zero", [("content-length", "0")], [hidden], "smuggled")
    add(".CL/longer", [("content-length", "200")], ["hello"], "reached")
    add(".TE/uppercase-name", [("Transfer-Encoding", "chunked")], ["0\r\n\r\n" + hidden], "smuggled")
    add("/lf-in-value", [("x-test", "a\nTransfer-Encoding: chunked")], [], "crlf")
    add("/cr-in-value", [("x-test", "a\rb")], [], "bare-cr")
    add("/nul-in-value", [("x-test", "a\x00b")], [], "nul")
    add("/crlf-in-name", [("x-test\r\ntransfer-encoding", "chunked")], [], "crlf")
    add("/crlf-in-path", [], [], "smuggled",
        {":method": "GET", ":path": "/p-{i} HTTP/1.1\r\nHost: bench.test\r\n\r\nGET /s-{i}"})
    add("/crlf-in-method", [], [], "smuggled",
        {":method": "GET /s-{i} HTTP/1.1\r\nHost: bench.test\r\n\r\nGET"})
    add("/space-in-path", [], [], "reached", {":method": "GET", ":path": "/p-{i} /s-{i}"})
    add("/absolute-path-other-host", [], [], "abs-host", {":method": "GET", ":path": "https://evil.test/p-{i}"})
    add("/host-not-authority", [("host", "evil.test")], [], "evil-host", {":method": "GET"})
    add("/te-gzip", [("te", "gzip")], [], "reached", {":method": "GET"})
    add("/upgrade-header", [("upgrade", "websocket")], [], "reached", {":method": "GET"})
    return out


def send_h2(target, engine):
    try:
        import h2.config
        import h2.connection
        import h2.events
    except ImportError:
        print(json.dumps({"kind": "smuggle-note", "engine": engine, "note": "h2 package missing: HTTP/2 probes skipped"}))
        return
    for i, name, headers, frames, check in downgrade_cases("H2", 1000):
        got = []
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["h2"])
            s = ctx.wrap_socket(socket.create_connection((target, 443), timeout=5), server_hostname="bench.test")
            c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, validate_outbound_headers=False,
                                                                     normalize_outbound_headers=False))
            c.initiate_connection()
            c.send_headers(1, [(n.encode("latin-1"), v.encode("latin-1")) for n, v in headers], end_stream=not frames)
            for k, f in enumerate(frames):
                c.send_data(1, f.encode("latin-1"), end_stream=k == len(frames) - 1)
            s.sendall(c.data_to_send())
            end = time.time() + 2
            s.settimeout(0.3)
            while time.time() < end:
                try:
                    data = s.recv(65536)
                except (socket.timeout, ssl.SSLError):
                    continue
                if not data:
                    break
                for ev in c.receive_data(data):
                    if isinstance(ev, h2.events.ResponseReceived):
                        got += [int(v) for n, v in ev.headers if n in (b":status", ":status")]
                    if isinstance(ev, (h2.events.StreamReset, h2.events.ConnectionTerminated)):
                        got.append("reset")
                s.sendall(c.data_to_send())
            s.close()
        except Exception as e:  # noqa: BLE001 - every failure is a result here
            got.append("error:" + type(e).__name__)
        print(json.dumps({"kind": "smuggle-probe", "engine": engine, "id": i, "axis": "C2" if "H2." in name else "C3",
                          "name": name, "check": check, "statuses": got}), flush=True)


def qpack_int(v, prefix_bits, first):
    """An RFC 7541 §5.1 prefix integer, its first byte's high bits `first`."""
    limit = (1 << prefix_bits) - 1
    if v < limit:
        return bytes([first | v])
    out, v = [first | limit], v - limit
    while v >= 128:
        out.append(v % 128 + 128)
        v //= 128
    return bytes(out + [v])


def quic_varint(v):
    if v < 1 << 6:
        return bytes([v])
    if v < 1 << 14:
        return (v | 1 << 14).to_bytes(2, "big")
    if v < 1 << 30:
        return (v | 2 << 30).to_bytes(4, "big")
    return (v | 3 << 62).to_bytes(8, "big")


def h3_frame(ty, payload):
    return quic_varint(ty) + quic_varint(len(payload)) + payload


def h3_headers(fields):
    """A HEADERS frame of literal fields with literal names, no Huffman and
    no dynamic table (RFC 9204 §4.5.6): the bytes exactly as given, which a
    QPACK library might refuse to encode."""
    block = b"\x00\x00"
    for n, v in fields:
        n, v = n.encode("latin-1"), v.encode("latin-1")
        block += qpack_int(len(n), 3, 0x20) + n + qpack_int(len(v), 7, 0x00) + v
    return h3_frame(0x01, block)


def send_h3(target, engine):
    try:
        import pylsqpack
        from aioquic.quic.configuration import QuicConfiguration
        from aioquic.quic.connection import QuicConnection
        from aioquic.quic import events as qe
    except ImportError:
        print(json.dumps({"kind": "smuggle-note", "engine": engine,
                          "note": "aioquic or pylsqpack missing: HTTP/3 probes skipped"}))
        return
    for i, name, headers, frames, check in downgrade_cases("H3", 2000):
        got = []
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        addr = (target, 443)
        cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE,
                                server_name="bench.test")
        q = QuicConnection(configuration=cfg)
        q.connect(addr, now=time.time())
        decoder = pylsqpack.Decoder(4096, 16)
        sid, buf, sent, ready = None, b"", False, False
        end = time.time() + 4
        try:
            while time.time() < end:
                for data, to in q.datagrams_to_send(now=time.time()):
                    sock.sendto(data, to)
                timer = q.get_timer()
                sock.settimeout(max(0.01, min(0.3, (timer or time.time() + 0.3) - time.time())))
                try:
                    data, frm = sock.recvfrom(65536)
                    q.receive_datagram(data, frm, now=time.time())
                except socket.timeout:
                    if timer is not None and time.time() >= timer:
                        q.handle_timer(now=time.time())
                while (ev := q.next_event()) is not None:
                    if isinstance(ev, qe.HandshakeCompleted):
                        ready = True
                    elif isinstance(ev, qe.StreamDataReceived) and ev.stream_id == sid:
                        buf += ev.data
                        if ev.end_stream:
                            end = 0
                    elif isinstance(ev, qe.StreamReset) and ev.stream_id == sid:
                        got.append(f"reset:{ev.error_code:#x}")
                        end = 0
                    elif isinstance(ev, qe.ConnectionTerminated):
                        got.append(f"closed:{ev.error_code:#x}")
                        end = 0
                if ready and not sent:
                    sent = True
                    ctrl = q.get_next_available_stream_id(is_unidirectional=True)
                    q.send_stream_data(ctrl, b"\x00" + h3_frame(0x04, b""))
                    sid = q.get_next_available_stream_id()
                    req = h3_headers(headers) + b"".join(h3_frame(0x00, f.encode("latin-1")) for f in frames)
                    q.send_stream_data(sid, req, end_stream=True)
            # The response: HEADERS frames, :status from each.
            while buf:
                ty, n = varint_at(buf, 0)
                ln, m = varint_at(buf, n)
                if ln is None or m + ln > len(buf):
                    break
                if ty == 0x01:
                    try:
                        _, fields = decoder.feed_header(sid, buf[m:m + ln])
                        got += [int(v) for k, v in fields if k == b":status"]
                    except Exception:  # noqa: BLE001 - a response we cannot read
                        got.append("bad-headers")
                buf = buf[m + ln:]
            if not ready and i == 2001:
                print(json.dumps({"kind": "smuggle-note", "engine": engine,
                                  "note": "no QUIC handshake on :443/udp: HTTP/3 probes skipped"}), flush=True)
                return
            if not ready:
                got.append("error:no-handshake")
        except Exception as e:  # noqa: BLE001 - every failure is a result here
            got.append("error:" + type(e).__name__)
        finally:
            q.close()
            for data, to in q.datagrams_to_send(now=time.time()):
                sock.sendto(data, to)
            sock.close()
        print(json.dumps({"kind": "smuggle-probe", "engine": engine, "id": i, "axis": "C2" if "H3." in name else "C3",
                          "name": name, "check": check, "statuses": got}), flush=True)


def varint_at(b, at):
    """A QUIC varint at `at`: (value, end), or (None, at) if cut."""
    if at >= len(b):
        return None, at
    n = 1 << (b[at] >> 6)
    if at + n > len(b):
        return None, at
    v = b[at] & 0x3F
    for x in b[at + 1:at + n]:
        v = v << 8 | x
    return v, at + n


def analyze(probes_path, log_path):
    seen = [json.loads(l) for l in open(log_path)]
    for p in (json.loads(l) for l in open(probes_path)):
        i = p["id"]
        main_re, hidden_re = re.compile(rf"/p-{i}(?!\d)"), re.compile(rf"^[A-Z]+ /s-{i}(?!\d)")
        main = [e for e in seen if main_re.search(e["line"])]
        hidden = [e for e in seen if hidden_re.search(e["line"])]
        verdict = "rejected" if not main and not hidden else "normalised"
        ambiguous = False
        for e in main:
            names = [n.strip().lower() for n, _ in e["headers"]]
            tes = [v.strip().lower() for n, v in e["headers"] if n.strip().lower() == "transfer-encoding"]
            ambiguous |= (names.count("content-length") > 1 or (bool(tes) and "content-length" in names)
                          or any(t != "chunked" for t in tes) or len(tes) > 1)
        if hidden and (ambiguous or i > 1000):
            verdict = "desync"
        elif ambiguous:
            verdict = "forwarded-ambiguous"
        elif hidden:
            verdict = "pipelined"
        elif main:
            heads = [base64.b64decode(e["head_b64"]) for e in main]
            names = [n.lower() for e in main for n, _ in e["headers"]]
            raw = {
                "nul": any(b"\x00" in h for h in heads),
                "bare-cr": any(b"a\rb" in h for h in heads),
                "fold": any(b"\r\n folded" in h for h in heads),
                "space-colon": any(b"X-Test :" in h for h in heads),
                "no-colon": any(b"X-Test-No-Colon" in h for h in heads),
                "dup-host": any(names.count("host") > 1 for _ in [0]),
                "crlf": any(b"transfer-encoding" in h.lower() for h in heads),
                "abs-host": any("evil.test" in e["line"] for e in main),
                "evil-host": any(b"evil.test" in h for h in heads),
                "fragment": any("#" in e["line"] for e in main),
                "smuggled": False, "big": False, "many": False, "reached": False,
            }.get(p["check"], False)
            if raw:
                verdict = "forwarded-raw"
        print(json.dumps(dict(p, kind="smuggle", verdict=verdict, backend_requests=len(main))))


if __name__ == "__main__":
    if sys.argv[1] == "send":
        send_h1(sys.argv[2], sys.argv[3])
        send_h2(sys.argv[2], sys.argv[3])
        send_h3(sys.argv[2], sys.argv[3])
    else:
        analyze(sys.argv[2], sys.argv[3])
