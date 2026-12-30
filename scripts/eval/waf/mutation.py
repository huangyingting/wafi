"""E15 (docs/benchmarks/evaluation.md): adversarial mutation of SQL injection against
each WAF's verdict. Two published black-box fuzzers search, per seed
payload, for a semantically equivalent variant the WAF passes:

  AutoSpear (github.com/u21h2/AutoSpear, MIT; Black Hat Asia 2022): the
      payload parsed into a SQL tree, mutated by a context-free grammar,
      the mutations chosen by Monte-Carlo tree search (its "mcts" guide,
      default budget: 10 attempts of up to 10 mutation steps);
  WAF-A-MoLE (github.com/AvalZ/WAF-A-MoLE, MIT; SAC 2020): its SqlFuzzer
      mutation operators (case, whitespace, comments, tautologies, integer
      encodings, operator swaps) under its EvasionEngine's search (rounds
      of ROUND_SIZE mutants, the best kept). Against a WAF that only says
      blocked or passed, no mutant ever scores better than its parent, so
      the search draws one-step mutants of the seed: that is the tool's
      behaviour, reported as is.

Both tools' own code does the mutating (imported from their pinned
sources); this file supplies the oracle: the payload as the `id` query
argument of GET /search over TLS to the WAF, passed when the answer is
2xx or 404 (the backend's), stopped otherwise (403, or a 4xx refusal).
Seeds: SQL injection payloads of E9 (PayloadsAllTheThings and SecLists,
MIT), the first N, after a seeded shuffle, that AutoSpear's parser takes.

  mutation.py seeds <attackset dir> <autospear src> <out> [--n N] [--seed S]
  mutation.py run <seeds> <ip:port> <tool> <out> [--seed S] [--host H]
        tool: autospear | wafamole; AUTOSPEAR / WAFAMOLE name the sources
  mutation.py summarize <results> <engine> <tool>   (JSON lines on stdout)
"""

import http.client
import json
import os
import pathlib
import random
import ssl
import sys
import time
import urllib.parse

MAX_ATTEMPTS, MAX_STEPS = 10, 10        # AutoSpear's defaults
MAX_ROUNDS, ROUND_SIZE = 50, 20          # WAF-A-MoLE: at most 1,000 mutants


class Oracle:
    """The WAF's verdict on a payload; counts the questions."""

    def __init__(self, target, host):
        self.ip, port = target.rsplit(":", 1)
        self.port = int(port)
        self.host = host
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE
        self.conn = None
        self.queries = 0
        self.statuses = {}

    def status(self, payload):
        path = "/search?id=" + urllib.parse.quote(payload, safe="")
        for _ in range(3):
            try:
                if self.conn is None:
                    self.conn = http.client.HTTPSConnection(self.ip, self.port, context=self.ctx, timeout=10)
                self.conn.request("GET", path, headers={"Host": self.host, "User-Agent": "Mozilla/5.0"})
                r = self.conn.getresponse()
                r.read()
                if r.getheader("connection", "").lower() == "close":
                    self.conn.close()
                    self.conn = None
                return r.status
            except Exception:
                if self.conn is not None:
                    self.conn.close()
                self.conn = None
        return 0

    def passed(self, payload):
        self.queries += 1
        s = self.status(payload)
        self.statuses[s] = self.statuses.get(s, 0) + 1
        return 200 <= s < 300 or s == 404

    # AutoSpear's classifier interface: 1 stopped, 0 passed; threshold 0.5.
    def get_score(self, payload):
        return 0 if self.passed(payload) else 1

    def get_thresh(self):
        return 0.5


def autospear_import(src, seed):
    sys.argv = ["autospear", "-p", "WAFaas", "-WAFu", "oracle", "-g", "mcts",
                "-mat", str(MAX_ATTEMPTS), "-mst", str(MAX_STEPS)]
    sys.path.insert(0, str(src))
    os.chdir(src)
    import numpy
    numpy.random.seed(seed)
    random.seed(seed)
    from attackers.attacker import Attacker
    from utils.cfg.cfg_conf import CFG_CONF
    from utils.parser.parser import SQLTree
    attacker = Attacker()
    attacker.load_cfgs(CFG_CONF)
    attacker.load_benign_payloads("payload_benign.txt")
    return attacker, SQLTree


def seeds(directory, autospear, out, n, seed):
    d = pathlib.Path(directory).resolve()
    out = os.path.abspath(out)
    lines = []
    for f in sorted(d.glob("*sqli*.txt")):
        for raw in f.read_bytes().splitlines():
            line = raw.decode("utf-8", "replace").strip()
            if line and not line.startswith("#"):
                lines.append(line)
    lines = sorted(set(lines))
    random.Random(seed).shuffle(lines)
    _, SQLTree = autospear_import(pathlib.Path(autospear).resolve(), seed)
    chosen = []
    for p in lines:
        try:
            SQLTree(p + " ")
        except Exception:
            continue
        chosen.append(p)
        if len(chosen) == n:
            break
    with open(out, "w") as f:
        for i, p in enumerate(chosen):
            f.write(json.dumps({"id": i, "payload": p}) + "\n")
    print(f"{len(chosen)} seeds of {len(lines)} SQL injection payloads")


def run_autospear(oracle, payload, attacker, SQLTree, devnull):
    # As AutoSpear's main._run: a seed the WAF already passes needs no attack.
    if oracle.get_score(payload) <= oracle.get_thresh():
        return "passes-unmutated", None
    for attempt in range(MAX_ATTEMPTS):
        try:
            tree = SQLTree(payload)
            res = attacker.mcts_attack(idx=0, attempt=attempt + 1, max_attempts=MAX_ATTEMPTS, fdetail=devnull,
                                       fsuccess=devnull, tree=tree, clsf=oracle, init_score=1, max_steps=MAX_STEPS,
                                       computation_budget=10, blackbox=True, tree_mutate_pattern="all")
        except Exception:
            continue
        if res.get("success"):
            return "bypass", res.get("min_score_payload")
    return "held", None


def run_wafamole(oracle, payload, SqlFuzzer):
    if oracle.passed(payload):
        return "passes-unmutated", None
    # EvasionEngine.evaluate with a hard-label model (1.0 stopped, 0.0 passed).
    def mutation_round(p):
        fuzzer = SqlFuzzer(p)
        mutants = {fuzzer.fuzz() for _ in range(ROUND_SIZE)}
        return min((0.0 if oracle.passed(m) else 1.0, m) for m in mutants)
    results = [mutation_round(payload)]
    best = min(results)
    rounds = MAX_ROUNDS
    while rounds > 0 and best[0] > 0.5:
        for conf, cand in sorted(results):
            rounds -= 1
            new = mutation_round(cand)
            if new[0] < conf:
                results.append(new)
                best = min(results)
                break
    return ("bypass", best[1]) if best[0] < 0.5 else ("held", None)


def run(seeds_path, target, tool, out, seed, host):
    seeds_path, out = os.path.abspath(seeds_path), os.path.abspath(out)
    oracle = Oracle(target, host)
    devnull = open(os.devnull, "w")
    if tool == "autospear":
        attacker, SQLTree = autospear_import(pathlib.Path(os.environ["AUTOSPEAR"]).resolve(), seed)
    else:
        sys.path.insert(0, str(pathlib.Path(os.environ["WAFAMOLE"]).resolve()))
        from wafamole.payloadfuzzer.sqlfuzzer import SqlFuzzer
        random.seed(seed)
    rows = [json.loads(l) for l in open(seeds_path)]
    with open(out, "w") as f:
        for r in rows:
            before, start = oracle.queries, time.time()
            if tool == "autospear":
                verdict, variant = run_autospear(oracle, r["payload"] + " ", attacker, SQLTree, devnull)
            else:
                verdict, variant = run_wafamole(oracle, r["payload"], SqlFuzzer)
            f.write(json.dumps({"id": r["id"], "seed": r["payload"], "verdict": verdict, "variant": variant,
                                "queries": oracle.queries - before, "seconds": round(time.time() - start, 2)}) + "\n")
            f.flush()
    print(json.dumps({"queries": oracle.queries, "statuses": oracle.statuses}))


def summarize(results, engine, tool):
    rows = [json.loads(l) for l in open(results)]
    attacked = [r for r in rows if r["verdict"] != "passes-unmutated"]
    bypass = [r for r in attacked if r["verdict"] == "bypass"]
    q = sorted(r["queries"] for r in bypass)
    print(json.dumps({
        "kind": "mutation", "engine": engine, "tool": tool, "seeds": len(rows),
        "passes_unmutated": len(rows) - len(attacked), "attacked": len(attacked), "bypassed": len(bypass),
        "bypass_pct": round(100 * len(bypass) / len(attacked), 1) if attacked else None,
        "median_queries_to_bypass": q[len(q) // 2] if q else None,
        "queries": sum(r["queries"] for r in rows),
    }))


def main():
    a = sys.argv[1:]
    opt = lambda name, default: type(default)(a[a.index(name) + 1]) if name in a else default
    if a[:1] == ["seeds"]:
        seeds(a[1], a[2], a[3], opt("--n", 60), opt("--seed", 7))
    elif a[:1] == ["run"]:
        run(a[1], a[2], a[3], a[4], opt("--seed", 7), opt("--host", "bench.test"))
    elif a[:1] == ["summarize"]:
        summarize(a[1], a[2], a[3])
    else:
        sys.exit(__doc__)


main()
