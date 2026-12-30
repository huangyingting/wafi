#!/usr/bin/env python3
"""The production mix's verdicts (docs/benchmarks/evaluation.md, P2 and E3): every
request of mix.jsonl sent once, in order, over keep-alive HTTPS to one proxy;
the status each got, and a summary: legitimate requests refused (by kind;
with a WAF these are false positives) and attacks let through (by class and
by where the payload was).

  mixcheck.py <mix.jsonl> <target address> <engine label>   (prints JSON)

Run on the rig's client. A connection the proxy closes is opened again; the
request it was sending is counted as "closed".
"""

import collections
import http.client
import json
import ssl
import sys

MP_HEAD = ('------WebKitFormBoundaryMix7a\r\nContent-Disposition: form-data; name="file"; '
           'filename="photo.jpg"\r\nContent-Type: image/jpeg\r\n\r\n')
MP_TAIL = "\r\n------WebKitFormBoundaryMix7a--\r\n"


def main():
    path, target, engine = sys.argv[1:4]
    reqs = [json.loads(l) for l in open(path)]
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = None
    results = []
    for r in reqs:
        body = r.get("body")
        if "upload" in r:
            body = MP_HEAD + "u" * r["upload"] + MP_TAIL
        data = body.encode() if body is not None else None
        headers = dict(r["headers"], Host="bench.test")
        status = "closed"
        for _ in range(2):
            try:
                if conn is None:
                    conn = http.client.HTTPSConnection(target, 443, context=ctx, timeout=30)
                conn.request(r["method"], r["path"], body=data, headers=headers)
                resp = conn.getresponse()
                resp.read()
                status = resp.status
                if resp.getheader("connection", "").lower() == "close":
                    conn.close()
                    conn = None
                break
            except (OSError, http.client.HTTPException):
                if conn:
                    conn.close()
                conn = None
        results.append(status)
    legit = collections.Counter()
    legit_bad = collections.Counter()
    attacks = collections.Counter()
    attacks_passed = collections.Counter()
    statuses = collections.Counter()
    for r, s in zip(reqs, results):
        statuses[str(s)] += 1
        if r["kind"] == "attack":
            attacks[r["cls"]] += 1
            if s != 403:
                attacks_passed[f"{r['cls']}/{r['where']}"] += 1
        else:
            legit[r["kind"]] += 1
            if s == "closed" or (isinstance(s, int) and s >= 400):
                # PUT and DELETE apart: CRS's default method policy refuses them.
                legit_bad[f"{r['kind']}/{r['method']}:{s}"] += 1
    print(json.dumps({
        "kind": "mixcheck", "engine": engine, "requests": len(reqs),
        "statuses": dict(statuses),
        "legit": sum(legit.values()), "legit_refused": sum(legit_bad.values()),
        "legit_refused_excl_method_policy": sum(n for k, n in legit_bad.items()
                                                if "/PUT:" not in k and "/DELETE:" not in k),
        "legit_refused_by_kind": dict(legit_bad),
        "attacks": sum(attacks.values()), "attacks_blocked": sum(attacks.values()) - sum(attacks_passed.values()),
        "attacks_passed": dict(attacks_passed),
        "per_request": results,
    }))


main()
