#!/usr/bin/env python3
"""Per-request costs of one thread from two callgrind runs (--dump-instr=yes,
--cache-sim=yes, --branch-sim=yes, --separate-threads=yes) that differ only in
the number of requests: totals, top functions by event, and lock-prefixed
instructions executed (from objdump of the binary). scripts/perf/profile/cg-sim.sh
makes the runs; docs/performance/tuning.md §26 reads them.

  cg_costs.py <binary> <small.out> <large.out> <requests difference> [top]

Under alloc_per_request, its counting allocator adds two locked adds per
allocation (inlined at the call sites): subtract twice its allocations.
"""
import collections
import re
import subprocess
import sys


def parse(path):
    """Self costs per (function, instruction address), and the event names."""
    events = None
    names = {}  # compressed name ids, per kind
    fn = None
    by_addr = collections.defaultdict(lambda: None)
    fn_first = {}
    last_addr = 0
    skip_next = False
    costs = collections.defaultdict(list)  # fn -> list of (addr, [costs])

    def name(kind, text):
        m = re.match(r"\((\d+)\)(?: (.*))?", text)
        if not m:
            return text
        key = (kind, m.group(1))
        if m.group(2) is not None:
            names[key] = m.group(2)
        return names.get(key, text)

    def position(tok, last):
        if tok == "*":
            return last
        if tok.startswith("+"):
            return last + int(tok[1:], 0)
        if tok.startswith("-"):
            return last - int(tok[1:], 0)
        return int(tok, 0)

    with open(path, errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("events:"):
                events = line.split()[1:]
                continue
            c = line[0]
            if c.isdigit() or c in "+-*" or line.startswith("0x"):
                parts = line.split()
                addr = position(parts[0], last_addr)
                last_addr = addr
                if skip_next:
                    skip_next = False
                    continue
                vals = [int(x) for x in parts[2:]]
                costs[fn].append((addr, vals))
                continue
            key, _, value = line.partition("=")
            if key in ("fn", "cfn"):
                v = name("fn", value)
                if key == "fn":
                    fn = v
            elif key in ("fl", "fi", "fe", "cfi", "cfl"):
                name("fl", value)
            elif key in ("ob", "cob"):
                name("ob", value)
            elif key == "calls":
                skip_next = True
    return events, costs


def per_fn(costs, n_events):
    out = {}
    for fn, rows in costs.items():
        tot = [0] * n_events
        for _, vals in rows:
            for i, v in enumerate(vals):
                tot[i] += v
        out[fn] = tot
    return out


def per_addr(costs):
    out = collections.Counter()
    owner = {}
    for fn, rows in costs.items():
        for addr, vals in rows:
            if vals:
                out[addr] += vals[0]
                owner[addr] = fn
    return out, owner


def lock_addrs(binary):
    """File addresses of instructions that lock the bus: a lock prefix, or
    xchg with a memory operand (implicitly locked)."""
    dump = subprocess.run(["objdump", "-d", "--no-show-raw-insn", binary],
                          capture_output=True, text=True, check=True).stdout
    addrs = set()
    for line in dump.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+(.*)", line)
        if not m:
            continue
        ins = m.group(2)
        if ins.startswith("lock ") or (ins.startswith("xchg") and "(" in ins):
            addrs.add(int(m.group(1), 16))
    return addrs


def symbols(binary):
    out = subprocess.run(["nm", "-C", "--defined-only", binary], capture_output=True, text=True).stdout
    syms = {}
    for line in out.splitlines():
        p = line.split(" ", 2)
        if len(p) == 3 and p[1] in "tTwW":
            syms.setdefault(p[2], int(p[0], 16))
    return syms


def main():
    binary, small, large, reqs = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
    top = int(sys.argv[5]) if len(sys.argv) > 5 else 15
    ev, c1 = parse(small)
    ev2, c2 = parse(large)
    assert ev == ev2, (ev, ev2)
    n = len(ev)
    f1, f2 = per_fn(c1, n), per_fn(c2, n)
    diff = {}
    for fn in set(f1) | set(f2):
        a = f1.get(fn, [0] * n)
        b = f2.get(fn, [0] * n)
        diff[fn] = [(y - x) / reqs for x, y in zip(a, b)]
    tot = [sum(v[i] for v in diff.values()) for i in range(n)]
    idx = {e: i for i, e in enumerate(ev)}
    T = dict(zip(ev, tot))

    def g(k):
        return T.get(k, 0.0)

    print("per request (this thread):")
    print(f"  instructions          {g('Ir'):>12,.0f}")
    if "Dr" in T:
        d1 = g("D1mr") + g("D1mw")
        ll = g("DLmr") + g("DLmw")
        print(f"  data reads / writes   {g('Dr'):>12,.0f} / {g('Dw'):,.0f}")
        print(f"  L1D misses            {d1:>12,.0f}  ({1000 * d1 / g('Ir'):.1f} per 1k instructions)")
        print(f"  LL (=L2) data misses  {ll:>12,.0f}  ({1000 * ll / g('Ir'):.2f} per 1k instructions)")
        print(f"  L1I misses            {g('I1mr'):>12,.0f}  ({1000 * g('I1mr') / g('Ir'):.1f} per 1k instructions)")
        print(f"  LL instruction misses {g('ILmr'):>12,.0f}")
    if "Bc" in T:
        print(f"  cond. branches        {g('Bc'):>12,.0f}  mispredicted {g('Bcm'):,.0f} ({100 * g('Bcm') / max(g('Bc'), 1):.2f}%)")
        print(f"  indirect branches     {g('Bi'):>12,.0f}  mispredicted {g('Bim'):,.0f} ({100 * g('Bim') / max(g('Bi'), 1):.2f}%)")

    def table(title, key):
        rows = sorted(diff.items(), key=lambda kv: -key(kv[1]))[:top]
        print(f"\ntop functions by {title} (per request):")
        for fn, v in rows:
            k = key(v)
            if k <= 0:
                break
            print(f"  {k:>10,.1f}  Ir {v[idx['Ir']]:>9,.0f}  {fn[:110]}")

    table("instructions", lambda v: v[idx["Ir"]])
    if "DLmr" in idx:
        table("L2 data misses", lambda v: v[idx["DLmr"]] + v[idx["DLmw"]])
        table("L1D misses", lambda v: v[idx["D1mr"]] + v[idx["D1mw"]])
        table("L1I misses", lambda v: v[idx["I1mr"]])
    if "Bcm" in idx:
        table("mispredicted branches", lambda v: v[idx["Bcm"]] + v[idx["Bim"]])

    # Lock-prefixed instructions: runtime addresses to file addresses by the
    # offset that maps most functions' lowest executed address to their symbol.
    a1, _ = per_addr(c1)
    a2, owner = per_addr(c2)
    syms = symbols(binary)
    offsets = collections.Counter()
    lowest = {}
    for addr, fn in owner.items():
        lowest[fn] = min(lowest.get(fn, addr), addr)
    for fn, lo in lowest.items():
        if fn in syms:
            offsets[lo - syms[fn]] += 1
    if not offsets:
        print("\nno symbol matched: lock counts skipped")
        return
    off, votes = offsets.most_common(1)[0]
    if "CG_OFFSET" in __import__("os").environ:
        off = int(__import__("os").environ["CG_OFFSET"], 0)
    locks = lock_addrs(binary)
    per = collections.Counter()
    total = 0.0
    for addr in set(a1) | set(a2):
        if addr - off in locks:
            d = (a2.get(addr, 0) - a1.get(addr, 0)) / reqs
            if d:
                per[owner.get(addr, "?")] += d
                total += d
    print(f"\nlock-prefixed instructions per request: {total:,.1f} (address offset {off:#x}, {votes} functions agree)")
    for fn, k in per.most_common(top):
        print(f"  {k:>8,.1f}  {fn[:110]}")


main()
