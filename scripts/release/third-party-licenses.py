#!/usr/bin/env python3
"""THIRD-PARTY-LICENSES for a release package: every crate from crates.io
linked into wafi-gateway and wafi-edge, with its licence and the licence
and notice files it ships.

  third-party-licenses.py [--target TRIPLE] [--out FILE]

The crates are the normal (not build or dev) dependencies of the two
binaries for the target (default x86_64-unknown-linux-musl, the release's),
from `cargo metadata --locked`. Each crate's LICENSE*, LICENCE*, COPYING*,
NOTICE*, COPYRIGHT* and UNLICENSE* files are reproduced; identical texts
once. The licences of the code WaFi ported or ships outside Cargo (the
CRS, zentinel-modsec, libinjection, Unicode data) are in NOTICE.
scripts/release/package-gateway.sh calls it. Stdlib only.
"""

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
ROOTS = ("wafi-gateway", "wafi-edge")
FILES = re.compile(r"^(licen[cs]e|copying|notice|copyright|unlicense)", re.I)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="x86_64-unknown-linux-musl")
    ap.add_argument("--out", default="-")
    args = ap.parse_args()
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", args.target,
         "--manifest-path", str(REPO / "Cargo.toml")],
        check=True, capture_output=True, text=True).stdout)
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    members = set(meta["workspace_members"])
    todo = [i for i, p in packages.items() if p["name"] in ROOTS and i in members]
    if len(todo) != len(ROOTS):
        sys.exit(f"not all of {ROOTS} are in the workspace")
    seen = set()
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        for d in nodes[i]["deps"]:
            if any(k["kind"] is None for k in d["dep_kinds"]):
                todo.append(d["pkg"])
    crates = sorted((packages[i] for i in seen if i not in members),
                    key=lambda p: (p["name"], p["version"]))

    texts = {}  # sha256 -> (text, [crate@version file, ...])
    rows = []
    missing = []
    for p in crates:
        root = pathlib.Path(p["manifest_path"]).parent
        files = sorted(f for f in root.iterdir() if f.is_file() and FILES.match(f.name))
        if p.get("license_file"):
            lf = (root / p["license_file"]).resolve()
            if lf.is_file() and lf not in files:
                files.append(lf)
        refs = []
        for f in files:
            text = f.read_text(errors="replace").strip() + "\n"
            h = hashlib.sha256(text.encode()).hexdigest()[:12]
            texts.setdefault(h, (text, []))[1].append(f"{p['name']} {p['version']} ({f.name})")
            refs.append(f"[{h}]")
        if not refs:
            missing.append(p)
        rows.append([p["name"], p["version"], p.get("license") or "(see licence file)", refs])
    # A crate without licence files: the texts of a crate under the same
    # licence expression (the wasmtime family ships them in one crate).
    by_licence = {}
    for row in rows:
        if row[3]:
            by_licence.setdefault(row[2], row)
    for row in rows:
        if not row[3]:
            other = by_licence.get(row[2])
            row[3] = ([*other[3], f"(the texts of {other[0]}; none in this crate)"] if other
                      else ["none in the crate: the licence's standard text applies"])
    for row in rows:
        row[3] = ", ".join(row[3])

    out = []
    out.append("Third-party crates in WaFi's binaries (wafi-gateway, wafi-edge)")
    out.append("=" * 64)
    out.append("")
    out.append(f"The {len(crates)} crates from crates.io that are linked into the binaries for")
    out.append(f"{args.target}, each under its own licence (for a choice of licences,")
    out.append("\"A OR B\", the crate may be used under either). Below the list, the licence")
    out.append("and notice files the crates ship, each text once, with the crates that ship")
    out.append("it. The code and data WaFi ported or ships outside Cargo are in NOTICE.")
    out.append("")
    w = max(len(f"{n} {v}") for n, v, _, _ in rows)
    for n, v, lic, refs in rows:
        out.append(f"{f'{n} {v}':<{w}}  {lic}  {refs}")
    out.append("")
    for h, (text, who) in texts.items():
        out.append("-" * 76)
        out.append(f"[{h}] {'; '.join(who)}")
        out.append("-" * 76)
        out.append(text)
    data = "\n".join(out)
    if args.out == "-":
        sys.stdout.write(data)
    else:
        pathlib.Path(args.out).write_text(data)
    print(f"third-party-licenses: {len(crates)} crates, {len(texts)} distinct texts, "
          f"{len(missing)} without a licence file of their own"
          + (f" ({', '.join(p['name'] for p in missing)})" if missing else ""), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
