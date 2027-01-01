#!/usr/bin/env python3
"""The descriptive files of the test-data mirror (scripts/test/testdata/mirror.sh).

Reads the staged mirror, the suites table, fetch.sh's record of what came
from where (WAFI_TESTDATA_LOG) and the upstream tree, and writes:

- <dir>/UPSTREAM.md for every mirrored directory: source, pins, licence;
- manifest.json: per suite, the upstream sources, the archive and every
  file with its SHA-256 and size;
- README.md: the dataset card, from the template with the suites table.

Usage: mirror_card.py STAGE UPSTREAM TABLE LOG TEMPLATE GENERATOR
"""

import hashlib
import json
import os
import sys


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def entry(path):
    return {"sha256": sha256(path), "bytes": os.path.getsize(path)}


def tree(root, skip=()):
    """Regular files and symlinks under root, by relative path (sorted)."""
    files, links = {}, {}
    for top, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names + [d for d in dirs if os.path.islink(os.path.join(top, d))]):
            path = os.path.join(top, name)
            rel = os.path.relpath(path, root)
            if rel in skip:
                continue
            if os.path.islink(path):
                links[rel] = os.readlink(path)
            elif os.path.isfile(path):
                files[rel] = entry(path)
    return files, links


def main():
    stage, upstream, table, log, template, generator = sys.argv[1:7]
    suites = []
    with open(table) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            d, mode, licence, added, title, home, note = line.split("|")
            suites.append(dict(dir=d, mode=mode, licence=licence, added=added.split(),
                               title=title, home=home, note=note))
    sources = {}
    with open(log) as f:
        for line in f:
            name, kind, source, sum_, kept = line.rstrip("\n").split("\t")
            sources.setdefault(name, []).append(
                dict(kind=kind, source=source, sha256=sum_, kept=kept))

    manifest = {
        "repository": "huangyingting/wafi-testdata",
        "generator": generator,
        "note": "Each directory holds a suite exactly as scripts/test/testdata/fetch.sh "
                "--source upstream extracts it; archives/<dir>.tar.gz packs the same tree "
                "(with symbolic links and empty directories, which the browsable copy cannot "
                "hold). UPSTREAM.md and the licence files listed under 'added' are the "
                "mirror's own.",
        "suites": {},
    }
    rows = []
    for s in suites:
        d = s["dir"]
        src = sources.get(d, [])
        pin_file = os.path.join(upstream, d, ".pin")
        pin = open(pin_file).read().strip() if os.path.exists(pin_file) else None
        m = dict(title=s["title"], home=s["home"], licence=s["licence"], note=s["note"],
                 mirrored=s["mode"] if s["mode"] != "no" else False, upstream=src)
        if pin:
            m["pin"] = pin
        if s["mode"] != "no":
            added = set(s["added"][0::3]) | {"UPSTREAM.md"}
            write_upstream(os.path.join(stage, d, "UPSTREAM.md"), s, src, pin)
            if s["mode"] == "files":
                files, links = tree(os.path.join(stage, d))
            else:
                files, links = tree(os.path.join(upstream, d), skip={".pin"})
                arc = os.path.join(stage, "archives", d + ".tar.gz")
                m["archive"] = dict(path="archives/%s.tar.gz" % d, **entry(arc))
            m["files"] = {p: e for p, e in files.items() if p not in added}
            if links:
                m["symlinks"] = links
            m["added"] = {p: entry(os.path.join(stage, d, p)) for p in sorted(added)}
        manifest["suites"][d] = m
        rows.append(row(s, src, pin))

    with open(os.path.join(stage, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
        f.write("\n")
    card = open(template).read()
    head = ("| Directory | Suite | Upstream pin | Licence | In the mirror |\n"
            "| --- | --- | --- | --- | --- |\n")
    card = card.replace("{{SUITES}}", head + "\n".join(rows))
    card = card.replace("{{GENERATOR}}", generator)
    with open(os.path.join(stage, "README.md"), "w") as f:
        f.write(card)


def short_pin(src, pin):
    pins = []
    for e in src:
        if e["kind"] == "github":
            repo, commit = e["source"].split("@")
            pins.append("`%s@%s`" % (repo, commit[:12]))
        elif e["kind"] in ("file", "origin", "zip"):
            pins.append("URL + SHA-256")
    out = []
    for p in pins:
        if p not in out:
            out.append(p)
    return ", ".join(out) or pin or "-"


def row(s, src, pin):
    mode = {"archive": "yes (archive and files)", "files": "yes (files)",
            "no": "**no**, fetched from its origin: " + s["note"]}[s["mode"]]
    title = "[%s](%s)" % (s["title"], s["home"]) if s["home"] else s["title"]
    return "| `%s` | %s | %s | %s | %s |" % (s["dir"], title, short_pin(src, pin),
                                            s["licence"], mode)


def write_upstream(path, s, src, pin):
    lines = ["# %s" % s["dir"], "",
             "%s, mirrored unchanged from its upstream for WaFi's conformance tests "
             "(https://github.com/huangyingting/wafi, `scripts/test/testdata/`)." % s["title"],
             ""]
    if s["home"]:
        lines += ["Upstream: %s" % s["home"], ""]
    lines += ["Licence: %s." % s["licence"]]
    if s["note"]:
        lines += ["", s["note"]]
    lines += ["", "## Sources", "",
              "| Kind | Source | SHA-256 of the download | Kept |", "| --- | --- | --- | --- |"]
    for e in src:
        source = e["source"]
        if e["kind"] == "github":
            repo, commit = source.split("@")
            source = "%s at commit `%s` (https://codeload.github.com/%s/tar.gz/%s)" % (
                repo, commit, repo, commit)
        kind = {"origin": "file, not mirrored (fetched from its origin)"}.get(e["kind"], e["kind"])
        lines.append("| %s | %s | `%s` | `%s` |" % (kind, source, e["sha256"], e["kept"]))
    if pin:
        lines += ["", "fetch.sh's stamp for this directory: `%s`." % pin]
    if s["mode"] == "archive":
        lines += ["", "`../archives/%s.tar.gz` holds this directory exactly as fetch.sh "
                  "extracts it, symbolic links and empty directories included; fetch.sh "
                  "downloads that archive and checks its SHA-256. manifest.json lists "
                  "every file's SHA-256." % s["dir"]]
    else:
        lines += ["", "fetch.sh downloads each file from here and checks it against the "
                  "upstream SHA-256 above."]
    added = s["added"][0::3]
    if added:
        lines += ["", "Added by the mirror (not part of the extracted suite): %s, the "
                  "upstream licence text, from %s." % (
                      ", ".join("`%s`" % a for a in added),
                      ", ".join(s["added"][1::3]))]
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
