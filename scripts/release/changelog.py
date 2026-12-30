#!/usr/bin/env python3
"""CHANGELOG.md for releases (docs/development/releases.md).

  changelog.py draft VERSION [--since TAG] [--to REF] [--date YYYY-MM-DD]
      print a draft section for VERSION: the commit subjects since the last
      release tag (the highest vX.Y.Z, or --since) up to REF (default HEAD),
      grouped by crate or area
  changelog.py insert VERSION [--since TAG] [--to REF] [--date YYYY-MM-DD]
      write that draft into CHANGELOG.md, above the newest release; a
      section VERSION already there is kept as it is
  changelog.py section VERSION
      print the body of VERSION's section (the release notes); exit 1 when
      CHANGELOG.md has none

Commit subjects in this repository start with what they change: a crate
("wafi-core: ..."), a file or script ("gate.sh: ...", "decisions.md: ..."),
or an area ("API protection: ..."). The draft groups them by crate where
the prefix names one or a file inside one, by kind of file otherwise
(documents, scripts, CI, fuzzing, differential tests), and by the prefix
itself for the rest. A person then edits the draft in the release pull
request: what changed for someone running WaFi, related lines merged,
internal ones dropped.

Stdlib and git only.
"""

import argparse
import collections
import datetime
import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
CHANGELOG = REPO / "CHANGELOG.md"
SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
# The order of the groups that are not crates, after the crates.
KINDS = ["Dependencies", "CI", "Scripts", "Differential tests", "Fuzzing", "Deployment",
         "Documents"]


def git(*args):
    return subprocess.run(["git", "-C", str(REPO), *args], check=True, capture_output=True,
                          text=True).stdout


def last_tag(ref):
    """The highest release tag vX.Y.Z whose commit is not ref itself."""
    tags = [t for t in git("tag", "--list", "v*").split() if SEMVER.match(t[1:])]
    tags.sort(key=lambda t: tuple(int(x) for x in t[1:].split(".")), reverse=True)
    return tags[0] if tags else None


class Areas:
    """Maps a subject's prefix to a group: a crate, a kind of file, or the
    prefix itself."""

    def __init__(self):
        self.files = git("ls-files").splitlines()
        self.crates = {p.name for p in (REPO / "crates").iterdir() if (p / "Cargo.toml").is_file()}

    def of_path(self, path):
        parts = path.split("/")
        if parts[0] == "crates" and len(parts) > 1 and parts[1] in self.crates:
            if len(parts) > 2 and parts[2] == "fuzz":
                return "Fuzzing"
            return parts[1]
        if parts[0] == ".github":
            return "CI"
        if parts[0] == "tools":
            return "Differential tests"
        if parts[0] == "fuzz":
            return "Fuzzing"
        if parts[0] == "deploy":
            return "Deployment"
        if parts[0] == "docs" or path.endswith(".md"):
            return "Documents"
        if parts[0] == "scripts":
            return "Scripts"
        if parts[0] in ("Cargo.toml", "Cargo.lock", "deny.toml"):
            return "Dependencies"
        return None

    def group(self, prefix):
        prefix = prefix.strip()
        # Older subjects: "kind(scope)" ("feat(wafi-core)", "docs(fleet, ha)").
        m = re.fullmatch(r"([A-Za-z]+)\((.+)\)", prefix)
        if m:
            kind, scope = m.group(1).lower(), re.split(r"[\s,]+", m.group(2).strip())[0]
            if kind in ("doc", "docs") or scope.lower() in ("deps", "docs"):
                return "Documents" if kind in ("doc", "docs") or scope.lower() == "docs" else "Dependencies"
            word = scope
        else:
            word = re.split(r"[\s,]+", prefix)[0]
        low = word.lower().rstrip("/")
        if low in ("deps", "dependencies"):
            return "Dependencies"
        if low in ("doc", "docs", "documents", "readme"):
            return "Documents"
        if low in ("ci", "nightly", "workflows") or low.endswith((".yml", ".yaml")):
            return "CI"
        for crate in (low, f"wafi-{low}"):
            if crate in self.crates:
                return crate
        # A path or a file name: where that file is (or was).
        if "/" in low or "." in low:
            hits = [f for f in self.files if f == low or f.startswith(low + "/")
                    or f.endswith("/" + low)]
            groups = {self.of_path(f) for f in hits} - {None}
            if len(groups) == 1:
                return groups.pop()
            gone = self.of_path(low) or {".md": "Documents", ".sh": "Scripts",
                                         ".py": "Scripts"}.get(pathlib.PurePath(low).suffix)
            if gone:
                return gone
        # A module or test name without its extension ("l4_protocols").
        if re.fullmatch(r"[a-z0-9_]+", low):
            hits = [f for f in self.files if re.search(rf"/{re.escape(low)}(\.[a-z]+)?$", f)]
            groups = {self.of_path(f) for f in hits} - {None}
            if len(groups) == 1:
                return groups.pop()
        return prefix


def draft(version, since=None, to="HEAD", date=None):
    since = since or last_tag(to)
    span = f"{since}..{to}" if since else to
    lines = git("log", "--no-merges", "--format=%h %s", span).splitlines()
    areas = Areas()
    groups = collections.defaultdict(list)
    for line in lines:
        sha, subject = line.split(" ", 1)
        m = re.match(r"^([^:]{1,60}):\s+(.*)$", subject)
        if m:
            group = areas.group(m.group(1))
            # The prefix says no more than the heading: leave it out.
            text = m.group(2) if group == m.group(1).strip() else subject
        else:
            group, text = "Other", subject
        # "Tests" and "tests": one group, named as first seen.
        group = next((g for g in groups if g.lower() == group.lower()), group)
        groups[group].append(f"- {text} ({sha})")
    crates = sorted(g for g in groups if g in areas.crates)
    kinds = [k for k in KINDS if k in groups]
    rest = sorted((g for g in groups if g not in crates and g not in kinds and g != "Other"),
                  key=str.lower)
    order = crates + rest + kinds + (["Other"] if "Other" in groups else [])
    date = date or datetime.date.today().isoformat()
    out = [f"## [{version}] - {date}", ""]
    out.append(f"<!-- Drafted by scripts/release/changelog.py from {len(lines)} commits "
               f"({span}). Edit before merging: what changed for someone running WaFi, "
               "related lines merged, internal ones dropped; then remove this comment. -->")
    out.append("")
    for g in order:
        out += [f"### {g}", ""] + groups[g] + [""]
    return "\n".join(out)


def sections(text):
    """(version, start, end) of each `## [X.Y.Z]` section, in order."""
    heads = [(m.group(1), m.start()) for m in re.finditer(r"^## \[([^\]]+)\]", text, re.M)]
    return [(v, s, heads[i + 1][1] if i + 1 < len(heads) else len(text))
            for i, (v, s) in enumerate(heads)]


def section(version):
    text = CHANGELOG.read_text()
    for v, start, end in sections(text):
        if v == version:
            body = text[start:end].split("\n", 1)[1]
            return body.strip("\n") + "\n"
    return None


def insert(version, since=None, to="HEAD", date=None):
    text = CHANGELOG.read_text()
    found = sections(text)
    if any(v == version for v, _, _ in found):
        print(f"CHANGELOG.md already has a section for {version}: kept", file=sys.stderr)
        return 0
    new = draft(version, since, to, date)
    at = found[0][1] if found else len(text)
    text = text[:at] + new.rstrip("\n") + "\n\n" + text[at:]
    CHANGELOG.write_text(text)
    print(f"CHANGELOG.md: drafted the section for {version}", file=sys.stderr)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("draft", "insert"):
        p = sub.add_parser(name)
        p.add_argument("version")
        p.add_argument("--since")
        p.add_argument("--to", default="HEAD")
        p.add_argument("--date")
    p = sub.add_parser("section")
    p.add_argument("version")
    args = ap.parse_args()
    if not SEMVER.match(args.version):
        sys.exit(f"not a version X.Y.Z: {args.version}")
    if args.cmd == "draft":
        print(draft(args.version, args.since, args.to, args.date), end="")
        return 0
    if args.cmd == "insert":
        return insert(args.version, args.since, args.to, args.date)
    body = section(args.version)
    if body is None:
        print(f"CHANGELOG.md has no section for {args.version}", file=sys.stderr)
        return 1
    print(body, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
