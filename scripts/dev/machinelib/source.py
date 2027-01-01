"""The job's source, for a machine that fetches it: a commit GitHub has
(the base) and an archive of everything the worktree adds to it.

The archive (`jobs/<id>/source.tar.gz`, tar and gzip from the standard
library) holds:

| Member | What |
| --- | --- |
| `patch.diff` | `git diff --binary <base>`: committed-but-unpushed and uncommitted changes to tracked files, deletions, renames and modes |
| `files/<path>` | every untracked file git does not ignore (`git ls-files --others --exclude-standard`) |

The base is `git merge-base HEAD origin/dev`. The machine checks it out,
applies the patch and unpacks the files (docs/development/machines.md,
"Jobs").
"""
from __future__ import annotations

import hashlib
import io
import os
import subprocess
import tarfile
from dataclasses import dataclass

# A source archive larger than this is refused: something that size is a
# build output or data set that belongs in .gitignore or the image.
MAX_BYTES = 256 << 20
REPO_URL = "https://github.com/huangyingting/wafi.git"


class SourceError(Exception):
    pass


@dataclass
class Source:
    base: str
    archive: bytes
    sha256: str
    # For the user: what the archive carries.
    patch_bytes: int
    files: int
    head: str

    def spec(self, job_id: str) -> dict:
        return {"repo": REPO_URL, "base": self.base, "archive": f"jobs/{job_id}/source.tar.gz",
                "sha256": self.sha256}


def git(tree: str, *args: str, binary: bool = False):
    p = subprocess.run(["git", "-C", tree, *args], capture_output=True)
    if p.returncode != 0:
        raise SourceError(f"git {' '.join(args)}: {p.stderr.decode(errors='replace').strip()}")
    return p.stdout if binary else p.stdout.decode().strip()


def find_base(tree: str, fetch: bool = True) -> str:
    """`git merge-base HEAD origin/dev`: dev is never rewritten, so every
    commit of origin/dev is on GitHub for the machine to fetch. origin/dev
    is fetched first; a job is refused when it cannot be."""
    if fetch:
        try:
            p = subprocess.run(["git", "-C", tree, "fetch", "--quiet", "origin", "dev"], capture_output=True,
                               text=True, timeout=120)
            err = p.stderr.strip() if p.returncode else ""
        except subprocess.TimeoutExpired:
            err = "no answer in 120 s"
        if err:
            raise SourceError(f"origin/dev is unreachable (git fetch origin dev: {err}); the machine needs a base "
                              "commit that GitHub has")
    p = subprocess.run(["git", "-C", tree, "merge-base", "HEAD", "refs/remotes/origin/dev"], capture_output=True,
                       text=True)
    if p.returncode != 0:
        raise SourceError("HEAD has no merge base with origin/dev "
                          f"({p.stderr.strip() or 'no common history'}); branch from dev")
    return p.stdout.strip()


def pack(tree: str, max_bytes: int = MAX_BYTES) -> Source:
    base = find_base(tree)
    head = git(tree, "rev-parse", "HEAD")
    patch = git(tree, "diff", "--binary", "--no-color", "--no-ext-diff", base, binary=True)
    untracked = [p for p in git(tree, "ls-files", "-z", "--others", "--exclude-standard",
                                binary=True).decode().split("\0") if p]
    buf = io.BytesIO()
    total = len(patch)
    big = []
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=6) as tar:
        info = tarfile.TarInfo("patch.diff")
        info.size = len(patch)
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(patch))
        for path in untracked:
            full = os.path.join(tree, path)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            size = os.path.getsize(full)
            total += size
            big.append((size, path))
            tar.add(full, arcname=f"files/{path}", recursive=False)
    data = buf.getvalue()
    if len(data) > max_bytes or total > 4 * max_bytes:
        largest = ", ".join(f"{p} ({s >> 20} MiB)" for s, p in sorted(big, reverse=True)[:5])
        raise SourceError(f"the source archive is {len(data) >> 20} MiB (at most {max_bytes >> 20} MiB); "
                          f"largest untracked files: {largest or 'none'}; ignore or remove them, or commit "
                          "and push what the job needs")
    return Source(base=base, archive=data, sha256=hashlib.sha256(data).hexdigest(), patch_bytes=len(patch),
                  files=len(untracked), head=head)


def apply(archive: bytes, checkout: str) -> None:
    """What the machine does after checking the base out (also the test of
    the format): apply the patch, unpack the files."""
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        patch = tar.extractfile("patch.diff").read()
        if patch:
            p = subprocess.run(["git", "-C", checkout, "apply", "--binary", "--whitespace=nowarn", "-"],
                               input=patch, capture_output=True)
            if p.returncode != 0:
                raise SourceError(f"git apply: {p.stderr.decode(errors='replace').strip()}")
        members = [m for m in tar.getmembers() if m.name.startswith("files/")]
        for m in members:
            m.name = m.name[len("files/"):]
        tar.extractall(checkout, members=members, filter="data")
