#!/usr/bin/env bash
# Layer 0, before a commit (docs/development/testing.md): format check,
# clippy and the tests (Cargo.toml's gate profile; with cargo-nextest when
# it is installed) of the crates this branch changes against its base, on
# this machine or on a build machine, and the unit tests of
# scripts/dev/machine when it or infra/machines.toml changed.
#
#   scripts/test/quick.sh [--machine] [--dependants] [--base <ref>]
#
#   --machine     clippy and the tests in one job on a build machine
#                 (scripts/dev/machine run --class build)
#   --dependants  also the crates that depend on the changed ones
#   --base        what "changed" is measured against (default
#                 origin/dev): committed and uncommitted changes
#                 since the merge base, and untracked files
#
# A change to the workspace's Cargo.toml or Cargo.lock tests the whole
# workspace. Tests that need external data skip here (no WAFI_TEST_STRICT);
# the gate (scripts/test/gate.sh) runs them all.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
MACHINE='' DEPENDANTS='' BASE=origin/dev
while [ $# -gt 0 ]; do
  case $1 in
    --machine) MACHINE=1 ;;
    --dependants) DEPENDANTS=1 ;;
    --base) BASE=$2; shift ;;
    *) sed -n '2,19p' "$0" >&2; exit 2 ;;
  esac
  shift
done

files=$( {
  git diff --name-only "$(git merge-base HEAD "$BASE")"
  git ls-files --others --exclude-standard
} | sort -u)
packages=()
if grep -qxE 'Cargo\.(toml|lock)' <<<"$files"; then
  packages=(--workspace)
else
  # shellcheck disable=SC2013 # crate directories: one word each
  for dir in $(grep -oE '^crates/[^/]+' <<<"$files" | sort -u); do
    [ -f "$dir/Cargo.toml" ] || continue
    packages+=(-p "$(sed -nE 's/^name = "(.*)"/\1/p' "$dir/Cargo.toml" | head -1)")
  done
  if [ -n "$DEPENDANTS" ] && [ ${#packages[@]} -gt 0 ]; then
    # The reverse closure of path dependencies among the workspace's crates.
    mapfile -t packages < <(cargo metadata --no-deps --format-version 1 | python3 -c '
import json, sys
meta = json.load(sys.stdin)
names = {p["name"] for p in meta["packages"]}
users = {}
for p in meta["packages"]:
    for d in p["dependencies"]:
        if d["name"] in names:
            users.setdefault(d["name"], set()).add(p["name"])
todo = [a for a in sys.argv[1:] if a != "-p"]
seen = set(todo)
while todo:
    for u in users.get(todo.pop(), ()):
        if u not in seen:
            seen.add(u); todo.append(u)
for n in sorted(seen):
    print("-p"); print(n)
' "${packages[@]}")
  fi
fi

echo "== fmt"
cargo fmt --all --check
scripts/test/check-ids.sh
if grep -qE '^(scripts/dev/machine|infra/machines)' <<<"$files"; then
  echo "== machine scheduler unit tests"
  python3 -m unittest discover -s scripts/dev/machinelib/tests -t scripts/dev
  python3 -m unittest discover -s scripts/dev/machine-supervisor
fi
if [ ${#packages[@]} -eq 0 ]; then
  echo "== no crate changed against $BASE"
  exit 0
fi
echo "== crates: ${packages[*]}"
# The doctests (nextest does not run them), of the crates with a library.
doc=()
for ((i = 0; i < ${#packages[@]}; i++)); do
  case ${packages[i]} in
    -p) i=$((i + 1)); [ -f "crates/${packages[i]}/src/lib.rs" ] && doc+=(-p "${packages[i]}") ;;
    *) doc+=("${packages[i]}") ;;
  esac
done
if [ -n "$MACHINE" ]; then
  # The same steps in one job (its image has cargo-nextest).
  printf -v p '%q ' "${packages[@]}"
  d=true
  [ ${#doc[@]} -eq 0 ] || { printf -v d '%q ' "${doc[@]}"; d="cargo test --profile gate --doc $d"; }
  # A job always names the test data's paths, so tests that find none there
  # fail instead of skipping: fetch the suites, and the guard model for the
  # crates that load it.
  data=()
  [[ " ${packages[*]} " =~ \ (--workspace|wafi-(classifier|llm|gateway))\  ]] && data=(--testdata guard_model)
  exec "$ROOT/scripts/dev/machine" run --class build "${data[@]}" -- bash -c \
    "set -e; scripts/test/testdata/fetch.sh >/dev/null; cargo clippy $p--all-targets -- -D warnings -D clippy::undocumented_unsafe_blocks; cargo nextest run --cargo-profile gate $p; $d"
fi
echo "== clippy"
cargo clippy "${packages[@]}" --all-targets -- -D warnings -D clippy::undocumented_unsafe_blocks
echo "== test"
if cargo nextest --version >/dev/null 2>&1; then
  cargo nextest run --cargo-profile gate "${packages[@]}"
  [ ${#doc[@]} -eq 0 ] || cargo test --profile gate --doc "${doc[@]}"
else
  cargo test --profile gate "${packages[@]}"
fi
echo "== quick: passed"
