#!/usr/bin/env bash
# Prepare a release on dev (docs/development/releases.md): set the version
# and draft its CHANGELOG section, in one commit.
#
#   scripts/release/prepare.sh X.Y.Z [--no-commit]
#
# 1. Checks: X.Y.Z is a version, no tag vX.Y.Z exists (here or on origin),
#    and it is above the latest release tag.
# 2. Sets [workspace.package] version in Cargo.toml, and the version of any
#    crate under crates/ that still sets its own, to X.Y.Z; updates
#    Cargo.lock and the lock files of the test-tool workspaces
#    (tools/compare, fuzz, crates/wafi-http/fuzz), which list WaFi's crates
#    with their version.
# 3. Drafts CHANGELOG.md's section for X.Y.Z from the commits since the
#    last release (scripts/release/changelog.py insert); a section already
#    there is kept.
# 4. Commits "Release X.Y.Z: the version and the CHANGELOG draft" (unless
#    --no-commit).
# .github/workflows/prepare-release.yml runs it on dev, pushes and opens
# the pull request to main; a person can run it the same way.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
VERSION=${1:?usage: prepare.sh X.Y.Z [--no-commit]}
COMMIT=1
[ "${2:-}" = --no-commit ] && COMMIT=''
[[ $VERSION =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
  { echo "not a version X.Y.Z: $VERSION" >&2; exit 1; }

# 1. The tag is free and the version moves forward.
if git rev-parse -q --verify "refs/tags/v$VERSION" >/dev/null ||
  { git remote get-url origin >/dev/null 2>&1 && git ls-remote --exit-code --tags origin "refs/tags/v$VERSION" >/dev/null 2>&1; }; then
  echo "tag v$VERSION exists: that version is released" >&2
  exit 1
fi
LAST=$(git tag --list 'v[0-9]*.[0-9]*.[0-9]*' | sed 's/^v//' | sort -V | tail -1)
if [ -n "$LAST" ] && [ "$(printf '%s\n%s\n' "$LAST" "$VERSION" | sort -V | tail -1)" != "$VERSION" ]; then
  echo "$VERSION is not above the latest release, $LAST" >&2
  exit 1
fi

# 2. The version: the workspace's, and any crate's own.
python3 -I - "$ROOT" "$VERSION" <<'EOF'
import pathlib, re, sys
root, version = pathlib.Path(sys.argv[1]), sys.argv[2]

def set_version(path, table):
    text = path.read_text()
    # The `version = "..."` line of the table, before the next table.
    m = re.search(rf"^\[{re.escape(table)}\]\n(?:(?!\[).*\n)*?version = \"([^\"]*)\"\n", text, re.M)
    if not m:
        return False
    start, end = m.span(1)
    path.write_text(text[:start] + version + text[end:])
    print(f"{path.relative_to(root)}: {m.group(1)} -> {version}", file=sys.stderr)
    return True

if not set_version(root / "Cargo.toml", "workspace.package"):
    sys.exit("Cargo.toml: no [workspace.package] version")
for manifest in sorted((root / "crates").glob("*/Cargo.toml")):
    set_version(manifest, "package")
EOF
# The lock files: WaFi's crates at the new version, nothing else updated
# (cargo rewrites a path crate's version in the lock file when it reads
# the workspace).
for ws in . tools/compare fuzz crates/wafi-http/fuzz; do
  cargo metadata --format-version 1 --manifest-path "$ws/Cargo.toml" >/dev/null
done

# 3. The CHANGELOG draft.
python3 -I scripts/release/changelog.py insert "$VERSION"

# 4. One commit.
git add Cargo.toml Cargo.lock crates/*/Cargo.toml tools/compare/Cargo.lock fuzz/Cargo.lock \
  crates/wafi-http/fuzz/Cargo.lock CHANGELOG.md
git status --short
if [ -n "$COMMIT" ]; then
  git commit -q -m "Release $VERSION: the version and the CHANGELOG draft"
  git log --oneline -1
fi
