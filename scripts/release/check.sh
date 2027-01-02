#!/usr/bin/env bash
# The checks a release must pass before it is merged into main and built
# (docs/development/releases.md):
#
#   scripts/release/check.sh [--head BRANCH]
#
#   - BRANCH (a pull request's head) is dev or hotfix/<name>;
#   - the version, [workspace.package] version in Cargo.toml, is X.Y.Z,
#     no crate under crates/ sets another, and Cargo.lock agrees;
#   - no tag vX.Y.Z exists (here or on origin), and X.Y.Z is above the
#     latest release tag;
#   - CHANGELOG.md has a section "## [X.Y.Z]";
#   - a successful nightly run covers the code: it ran on these files,
#     documentation and version numbers aside (scripts/release/nightly.py,
#     which also says how a security hotfix overrides it; needs gh).
# Prints X.Y.Z on standard output when every check passed (exit 0); each
# failed check on standard error (exit 1). .github/workflows/release-pr.yml
# runs it on every pull request to main, release.yml before it builds.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT" || exit 1
HEAD=''
[ "${1:-}" = --head ] && HEAD=${2:?--head needs a branch}
failed=0
fail() { echo "release check: $*" >&2; failed=1; }

if [ -n "$HEAD" ]; then
  case $HEAD in
    dev | hotfix/?*) ;;
    *) fail "a release comes from dev or a hotfix/* branch, not $HEAD" ;;
  esac
fi

VERSION=$(python3 -I -c 'import sys, tomllib
print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["version"])' Cargo.toml) ||
  { echo "release check: no [workspace.package] version in Cargo.toml" >&2; exit 1; }
[[ $VERSION =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
  fail "the version $VERSION is not X.Y.Z"
for manifest in crates/*/Cargo.toml; do
  own=$(python3 -I -c 'import sys, tomllib
v = tomllib.load(open(sys.argv[1], "rb"))["package"].get("version")
print(v if isinstance(v, str) else "")' "$manifest")
  [ -z "$own" ] || [ "$own" = "$VERSION" ] || fail "$manifest sets version $own, not $VERSION"
done
cargo metadata --locked --format-version 1 >/dev/null 2>&1 ||
  fail "Cargo.lock does not match the manifests (cargo metadata --locked); scripts/release/prepare.sh updates it"

if git rev-parse -q --verify "refs/tags/v$VERSION" >/dev/null ||
  git ls-remote --exit-code --tags origin "refs/tags/v$VERSION" >/dev/null 2>&1; then
  fail "tag v$VERSION exists: $VERSION is released; set a new version (scripts/release/prepare.sh)"
fi
LAST=$( (git tag --list 'v*'; git ls-remote --tags origin 'v*' 2>/dev/null | sed 's|.*refs/tags/||') |
  grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sed 's/^v//' | sort -uV | tail -1)
if [ -n "$LAST" ] && [ "$LAST" != "$VERSION" ] &&
  [ "$(printf '%s\n%s\n' "$LAST" "$VERSION" | sort -V | tail -1)" != "$VERSION" ]; then
  fail "$VERSION is below the latest release, $LAST"
fi

python3 -I scripts/release/changelog.py section "$VERSION" >/dev/null ||
  fail "CHANGELOG.md has no section \"## [$VERSION]\""

python3 -I scripts/release/nightly.py "$VERSION" ${HEAD:+--head "$HEAD"} || failed=1

[ $failed = 0 ] || exit 1
echo "$VERSION"
