"""C7 (docs/benchmarks/evaluation.md): HTTP Garden differential fuzzing of the proxies.

Run inside an HTTP Garden checkout whose containers are up (garden.sh):
  python3 garden_fuzz.py <garden dir> <iterations> <seed> <transducer>...

Each iteration mutates one of a few well-formed seed streams with the
Garden's own mutations (tools/mutations.py), sends it through every
transducer (a proxy in front of the Garden's echo server, which returns the
bytes the proxy forwarded), and gives each forwarded stream to every origin
server. A proxy is at fault when the origins disagree about what it
forwarded (HTTP Garden: such a stream can desynchronise a back end) while
they agreed about the input, or when it forwarded a stream they all reject
as invalid. One JSON line an iteration and transducer with a finding:
input, forwarded stream, how the origins split. A summary line a
transducer at the end.
"""
import base64
import json
import random
import sys

garden = sys.argv[1]
sys.path.insert(0, garden + "/tools")
from fanout import fanout  # noqa: E402
from grid import generate_clusters  # noqa: E402
from mutations import mutate  # noqa: E402
from targets import ORIGIN_DICT, TRANSDUCER_DICT  # noqa: E402

iterations = int(sys.argv[2])
random.seed(int(sys.argv[3]))
transducers = [TRANSDUCER_DICT[n] for n in sys.argv[4:]]
origins = list(ORIGIN_DICT.values())

SEEDS = [
    [b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"],
    [b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello"],
    [b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"],
    [b"GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n"],
    [b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nX: y\r\n\r\nabcGET / HTTP/1.1\r\nHost: a\r\n\r\n"],
]


def clusters_of(stream):
    pts = fanout(stream, origins)
    return generate_clusters(pts, origins), pts


def names(clusters):
    return [[s.name for s in group] for group in clusters]


def b64(stream):
    return [base64.b64encode(x).decode() for x in stream]


summary = {t.name: {"tried": 0, "forwarded": 0, "refused": 0, "split": 0, "invalid_forwarded": 0} for t in transducers}
for i in range(iterations):
    stream = mutate([bytes(x) for x in random.choice(SEEDS)])
    for _ in range(random.randint(0, 3)):
        stream = mutate(stream)
    try:
        base_clusters, _ = clusters_of(stream)
    except Exception:  # an origin down or confused: skip the input
        continue
    if len(base_clusters) != 1:
        continue  # the origins disagree already: not a proxy's doing
    for t in transducers:
        s = summary[t.name]
        s["tried"] += 1
        try:
            forwarded = t.unparsed_roundtrip(stream)
        except Exception:
            s["refused"] += 1
            continue
        # The echo server's bodies are what was forwarded; a piece that is a
        # response is the proxy's own error.
        forwarded = [f for f in forwarded if f and not f.startswith(b"HTTP/")]
        if not forwarded:
            s["refused"] += 1
            continue
        s["forwarded"] += 1
        try:
            clusters, pts = clusters_of(forwarded)
        except Exception:
            continue
        invalid = all(any(getattr(r, "is_valid", lambda: True)() is False for r in pt) or not pt for pt in pts)
        if len(clusters) > 1 or invalid:
            s["split" if len(clusters) > 1 else "invalid_forwarded"] += 1
            print(json.dumps({"kind": "garden-finding", "iteration": i, "transducer": t.name,
                              "split": names(clusters), "invalid": invalid,
                              "input_b64": b64(stream), "forwarded_b64": b64(forwarded)}), flush=True)
for name, s in summary.items():
    print(json.dumps({"kind": "garden", "transducer": name, "iterations": iterations, **s}), flush=True)
