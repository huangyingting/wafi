#!/usr/bin/env python3
"""A release requires a green nightly run on the released code
(docs/development/releases.md, "The nightly run a release needs").

  nightly.py VERSION [--head BRANCH]

Passes when a successful run of nightly.yml was on a commit whose files are
those of HEAD, documentation and version numbers aside: a release commit
(the version and the CHANGELOG section) needs no run of its own, any other
change does. A run with a shorter fuzzing time than the schedule's does not
count.

A security hotfix is cut from a release tag, so no run covers it: its
CHANGELOG section may carry the line "Nightly override: <reason>", which is
accepted for a patch release whose head is a hotfix/* branch, and stays in
the release notes.

Exit 0 when the release may go on, 1 when not (reasons on standard error).
Needs git (full history) and gh (GH_TOKEN with actions: read).
scripts/release/check.sh calls it. Stdlib only.
"""

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import changelog  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[2]
# The schedule's fuzzing time per target (.github/workflows/nightly.yml).
FULL_SECONDS = 600
# Lock files of the test-tool workspaces: nothing in them is shipped.
TOOL_LOCKS = {"tools/compare/Cargo.lock", "fuzz/Cargo.lock", "crates/wafi-http/fuzz/Cargo.lock"}
MANIFEST = re.compile(r"^(Cargo\.toml|crates/[^/]+/Cargo\.toml)$")


def git(root, *args, check=True):
    return subprocess.run(["git", "-C", str(root), *args], check=check, capture_output=True, text=True)


def not_shipped(path):
    """Documentation and the like: a change here needs no new nightly run."""
    return (path.endswith(".md") or path.startswith(("docs/", ".github/ISSUE_TEMPLATE/"))
            or path in ("LICENSE", "NOTICE") or path in TOOL_LOCKS)


def without_versions(path, text):
    """A manifest or Cargo.lock with the versions of WaFi's own crates removed."""
    data = tomllib.loads(text)
    if path == "Cargo.lock":
        # A package without a source is a path crate: ours.
        ours = {p["name"] for p in data.get("package", []) if "source" not in p}
        for p in data.get("package", []):
            if p["name"] in ours:
                p.pop("version", None)
            p["dependencies"] = [d.split(" ")[0] if d.split(" ")[0] in ours else d
                                 for d in p.get("dependencies", [])]
        return data
    for table in (data.get("package"), data.get("workspace", {}).get("package")):
        if table and isinstance(table.get("version"), str):
            del table["version"]
    return data


def changed_code(root, commit, head="HEAD"):
    """The shipped files that differ between commit and head, versions aside."""
    names = git(root, "diff", "--name-only", "--no-renames", "-z", commit, head).stdout.split("\0")
    changed = []
    for path in filter(None, names):
        if not_shipped(path):
            continue
        if path == "Cargo.lock" or MANIFEST.match(path):
            old = git(root, "show", f"{commit}:{path}", check=False)
            new = git(root, "show", f"{head}:{path}", check=False)
            if (old.returncode == 0 and new.returncode == 0
                    and without_versions(path, old.stdout) == without_versions(path, new.stdout)):
                continue
        changed.append(path)
    return changed


def full_run(run):
    """Whether the run fuzzed as long as the schedule does (nightly.yml's run-name)."""
    m = re.search(r"(\d+) s a target", run.get("display_title") or "")
    return m is None or int(m.group(1)) >= FULL_SECONDS


def covering_run(root, runs):
    """(the run that covers HEAD, None), or (None, (closest run, what differs))."""
    closest = None
    for run in runs:
        sha = run["head_sha"]
        if not full_run(run) or git(root, "cat-file", "-e", f"{sha}^{{commit}}", check=False).returncode:
            continue
        changed = changed_code(root, sha)
        if not changed:
            return run, None
        if closest is None or len(changed) < len(closest[1]):
            closest = (run, changed)
    return None, closest


def override_reason(root, version):
    """The reason of the "Nightly override:" line in the version's CHANGELOG section."""
    changelog.CHANGELOG = pathlib.Path(root) / "CHANGELOG.md"
    body = changelog.section(version) or ""
    body = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    m = re.search(r"^Nightly override:[ \t]*(\S.*)$", body, re.M)
    return m.group(1).strip() if m else None


def check(root, version, head_branch, runs, say):
    """0 when the release of `version` from `head_branch` may go on."""
    run, closest = covering_run(root, runs)
    if run:
        say(f"release check: nightly run {run['html_url']} covers this code "
            f"(it ran on {run['head_sha'][:8]})")
        return 0
    reason = override_reason(root, version)
    if reason is not None:
        patch = version.split(".")[-1] != "0"
        if patch and (head_branch is None or head_branch.startswith("hotfix/")):
            warn = "::warning::" if os.environ.get("GITHUB_ACTIONS") else ""
            say(f"{warn}release check: no green nightly covers this code; overridden: {reason}")
            return 0
        say("release check: \"Nightly override:\" is only for a security hotfix: "
            "a patch release from a hotfix/* branch")
    if closest:
        run, changed = closest
        more = f" and {len(changed) - 10} more" if len(changed) > 10 else ""
        say(f"release check: no green nightly run on this code. The closest ran on "
            f"{run['head_sha'][:8]} ({run['html_url']}); since then changed: "
            f"{', '.join(changed[:10])}{more}")
    else:
        say("release check: no green nightly run on this code")
    say("release check: run it and wait for it: gh workflow run nightly.yml --ref "
        f"{head_branch or 'dev'} (a security hotfix: docs/development/releases.md)")
    return 1


def green_runs(repo):
    """The successful nightly runs, newest first."""
    out = subprocess.run(
        ["gh", "api", f"repos/{repo}/actions/workflows/nightly.yml/runs?status=success&per_page=100"],
        check=True, capture_output=True, text=True).stdout
    return json.loads(out)["workflow_runs"]


def repository(root):
    if os.environ.get("GITHUB_REPOSITORY"):
        return os.environ["GITHUB_REPOSITORY"]
    url = git(root, "remote", "get-url", "origin").stdout.strip()
    m = re.search(r"github\.com[:/]([^/]+/[^/]+?)(\.git)?$", url)
    if not m:
        sys.exit(f"release check: origin is not a GitHub repository: {url}")
    return m.group(1)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("version")
    ap.add_argument("--head", help="the release pull request's head branch")
    args = ap.parse_args()

    def say(line):
        print(line, file=sys.stderr)

    try:
        runs = green_runs(repository(REPO))
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError) as e:
        say(f"release check: cannot list the nightly runs: {getattr(e, 'stderr', None) or e}")
        runs = []
    return check(REPO, args.version, args.head, runs, say)


if __name__ == "__main__":
    sys.exit(main())
