#!/usr/bin/env python3
"""The table of ab.sh: medians of each build's runs of each workload, the
change from A to B, and each build's spread (max - min over the median)."""
import json
import statistics
import sys


def load(path):
    runs = {}
    with open(path) as lines:
        for line in lines:
            r = json.loads(line)
            runs.setdefault((r["kind"], r["what"], r["n"]), []).append(r)
    return runs


def median(runs, field):
    return statistics.median(r[field] for r in runs)


def spread(runs, field):
    values = [r[field] for r in runs]
    return (max(values) - min(values)) / statistics.median(values) * 100


a, b = load(sys.argv[1]), load(sys.argv[2])
print("| workload | A req/s | B req/s | change | A CPU µs | B CPU µs | change | spread A / B | errors | non-2xx A / B |")
print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
for key, ra in a.items():
    rb = b[key]
    rps_a, rps_b = median(ra, "rps"), median(rb, "rps")
    cpu_a, cpu_b = median(ra, "cpu_us_per_req"), median(rb, "cpu_us_per_req")
    errors = sum(r["errors"] for r in ra + rb)
    refused = lambda runs: sum(r["non2xx"] for r in runs) / max(1, sum(r["requests"] for r in runs))
    print(
        f"| {key[0]} {key[1]} {key[2]} | {rps_a:,.0f} | {rps_b:,.0f} | {(rps_b / rps_a - 1) * 100:+.1f}% "
        f"| {cpu_a:.1f} | {cpu_b:.1f} | {(cpu_b / cpu_a - 1) * 100:+.1f}% "
        f"| {spread(ra, 'rps'):.1f}% / {spread(rb, 'rps'):.1f}% | {errors} "
        f"| {refused(ra):.0%} / {refused(rb):.0%} |"
    )
