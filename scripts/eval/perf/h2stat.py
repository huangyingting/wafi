#!/usr/bin/env python3
"""Summarises one h2load run for h2mix.sh: its summary output and its
per-request log (--log-file: start µs, status, µs to the end of the
response), as one JSON line.

  h2stat.py <h2load output> <log file> <seconds>
"""

import json
import re
import sys

out, log, secs = sys.argv[1], sys.argv[2], float(sys.argv[3])
text = open(out, errors="replace").read()
m = re.search(r"requests: (\d+) total, (\d+) started, (\d+) done, (\d+) succeeded, (\d+) failed, (\d+) errored, (\d+) timeout", text)
done, failed = (int(m.group(3)), int(m.group(5)) + int(m.group(6)) + int(m.group(7))) if m else (0, 0)
durations, bad = [], 0
for line in open(log, errors="replace"):
    parts = line.split("\t")
    if len(parts) < 3:
        continue
    status, us = int(parts[1]), int(parts[2])
    durations.append(us)
    if status == 0 or status >= 500:
        bad += 1
durations.sort()


def pct(p):
    return durations[min(len(durations) - 1, int(len(durations) * p))] if durations else 0


print(json.dumps({"requests": done, "errors": bad + failed, "rps": int(done / secs) if secs else 0,
                  "p50_us": pct(0.5), "p99_us": pct(0.99), "p999_us": pct(0.999)}))
