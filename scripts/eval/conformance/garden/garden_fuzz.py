"""C7 (docs/benchmarks/evaluation.md): HTTP Garden differential fuzzing of the proxies.

Run inside an HTTP Garden checkout whose containers are up (garden.sh):
  python3 garden_fuzz.py <garden dir> fuzz <iterations> <seed> <max seconds> <transducer>...
  python3 garden_fuzz.py <garden dir> confirm <findings.jsonl>...

Each iteration mutates one of a few well-formed seed streams with the
Garden's own mutations (tools/mutations.py), sends it through every
transducer (a proxy in front of the Garden's echo server, which returns the
bytes the proxy forwarded), and gives each forwarded stream to the origin
servers. A proxy is at fault when origins that agreed about the input
disagree about what it forwarded (HTTP Garden: such a stream can
desynchronise a back end), or when it forwarded a stream they all reject.
The origins that must agree are every running one ("strict"); when they do
not, a group of at least three quarters of them, if there is one
("group"): each origin added to the Garden would otherwise leave fewer
inputs to judge. `fuzz` prints one line per finding and a summary per
transducer. Fuzzers run side by side, so `confirm` sends every finding
again, one at a time, and counts only those that reproduce.
"""
import base64
import json
import math
import random
import sys
import time

garden = sys.argv[1]
sys.path.insert(0, garden + "/tools")
from fanout import fanout  # noqa: E402
from grid import generate_clusters  # noqa: E402
from mutations import mutate  # noqa: E402
from targets import ORIGIN_DICT, TRANSDUCER_DICT  # noqa: E402

origins = list(ORIGIN_DICT.values())
NEED = max(2, math.ceil(0.75 * len(origins)))

SEEDS = [
    [b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"],
    [b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello"],
    [b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"],
    [b"GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n"],
    [b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nX: y\r\n\r\nabcGET / HTTP/1.1\r\nHost: a\r\n\r\n"],
]


def clusters_of(stream, group):
    pts = fanout(stream, group)
    return generate_clusters(pts, group), pts


def b64(stream):
    return [base64.b64encode(x).decode() for x in stream]


def unb64(stream):
    return [base64.b64decode(x) for x in stream]


def agreeing(stream):
    """The origins that agree about `stream` (all of them, or a group of at
    least NEED), and whether all did; None when there is no such group."""
    clusters, _ = clusters_of(stream, origins)
    if len(clusters) == 1:
        return origins, True
    largest = max(clusters, key=len)
    if len(largest) >= NEED:
        return list(largest), False
    return None, False


def judge(t, stream, group):
    """What the transducer did with `stream`: ("refused",), or ("forwarded",
    forwarded, clusters, all rejected)."""
    try:
        forwarded = t.unparsed_roundtrip(stream)
    except Exception:
        return ("refused",)
    # The echo server's bodies are what was forwarded; a piece that is a
    # response is the proxy's own error.
    forwarded = [f for f in forwarded if f and not f.startswith(b"HTTP/")]
    if not forwarded:
        return ("refused",)
    try:
        clusters, pts = clusters_of(forwarded, group)
    except Exception:
        return ("forwarded", forwarded, None, False)
    invalid = all(any(getattr(r, "is_valid", lambda: True)() is False for r in pt) or not pt for pt in pts)
    return ("forwarded", forwarded, clusters, invalid)


def fuzz(iterations, seed, max_secs, names):
    random.seed(seed)
    transducers = [TRANSDUCER_DICT[n] for n in names if n in TRANSDUCER_DICT]
    for n in names:
        if n not in TRANSDUCER_DICT:
            print(f"transducer {n} is not running", file=sys.stderr)
    print(json.dumps({"kind": "garden-origins", "seed": seed, "origins": [o.name for o in origins], "need": NEED}), flush=True)
    keys = ("tried", "forwarded", "refused", "split", "invalid_forwarded")
    summary = {t.name: {k + s: 0 for s in ("", "_group") for k in keys} for t in transducers}
    start, done = time.time(), 0
    for i in range(iterations):
        if time.time() - start > max_secs:
            break
        done = i + 1
        stream = mutate([bytes(x) for x in random.choice(SEEDS)])
        for _ in range(random.randint(0, 3)):
            stream = mutate(stream)
        try:
            group, strict = agreeing(stream)
        except Exception:  # an origin down or confused: skip the input
            continue
        if group is None:
            continue  # the origins disagree already: not a proxy's doing
        suffix = "" if strict else "_group"
        for t in transducers:
            s = summary[t.name]
            s["tried" + suffix] += 1
            verdict = judge(t, stream, group)
            if verdict[0] == "refused":
                s["refused" + suffix] += 1
                continue
            _, forwarded, clusters, invalid = verdict
            s["forwarded" + suffix] += 1
            if clusters is None or not (len(clusters) > 1 or invalid):
                continue
            s[("split" if len(clusters) > 1 else "invalid_forwarded") + suffix] += 1
            print(json.dumps({"kind": "garden-finding", "seed": seed, "iteration": i, "transducer": t.name,
                              "strict": strict, "group": [o.name for o in group],
                              "split": [[o.name for o in c] for c in clusters], "invalid": invalid,
                              "input_b64": b64(stream), "forwarded_b64": b64(forwarded)}), flush=True)
    for name, s in summary.items():
        print(json.dumps({"kind": "garden", "transducer": name, "seed": seed, "iterations": done, **s}), flush=True)


def confirm(paths):
    """Each finding again, one at a time, with its group of origins."""
    found = {}
    for path in paths:
        for line in open(path):
            try:
                r = json.loads(line)
            except ValueError:  # cut short (a fuzzer that died)
                continue
            if r.get("kind") == "garden-finding":
                found.setdefault((r["transducer"], tuple(r["input_b64"])), r)
    totals = {}
    for r in found.values():
        t, group = TRANSDUCER_DICT[r["transducer"]], [ORIGIN_DICT[n] for n in r["group"]]
        s = totals.setdefault(t.name, {"findings": 0, "confirmed_split": 0, "confirmed_invalid": 0,
                                       "confirmed_split_group": 0, "confirmed_invalid_group": 0})
        s["findings"] += 1
        stream = unb64(r["input_b64"])
        try:
            if len(clusters_of(stream, group)[0]) != 1:
                continue
        except Exception:
            continue
        verdict = judge(t, stream, group)
        if verdict[0] != "forwarded" or verdict[2] is None:
            continue
        _, forwarded, clusters, invalid = verdict
        if not (len(clusters) > 1 or invalid):
            continue
        kind = ("confirmed_split" if len(clusters) > 1 else "confirmed_invalid") + ("" if r["strict"] else "_group")
        s[kind] += 1
        print(json.dumps({**r, "kind": "garden-confirmed", "split": [[o.name for o in c] for c in clusters],
                          "invalid": invalid, "forwarded_b64": b64(forwarded)}), flush=True)
    for name, s in totals.items():
        print(json.dumps({"kind": "garden-confirm-total", "transducer": name, **s}), flush=True)


if sys.argv[2] == "fuzz":
    fuzz(int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6:])
elif sys.argv[2] == "confirm":
    confirm(sys.argv[3:])
else:
    sys.exit(__doc__)
