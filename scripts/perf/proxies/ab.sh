#!/usr/bin/env bash
# This tree's gateway against an earlier release on one rig, as a rig job:
#   scripts/dev/machine run --class rig --priority measure --results ab \
#     -- scripts/perf/proxies/ab.sh ab v0.1.0
# Both are built on the rig's client with profile-guided optimisation
# (scripts/release/pgo.sh, each tree its own training run), then take turns
# (A B, B A, ...) through run.sh's plain and WAF workloads, so that drift
# falls on both alike.
#
#   ab.sh <out dir> <release tag>
# ROUNDS (4) turns each; SECS (20) and WARMUP (5) as run.sh. Writes
# <out dir>/{a,b}.jsonl (a: the release) and report.md.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
OUT=${1:?usage: ab.sh <out dir> <release tag>} TAG=${2:?usage: ab.sh <out dir> <release tag>}
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "invalid tag: $TAG" >&2; exit 2; }
source "$HERE/hosts.sh"
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d)
export SECS=${SECS:-20} WARMUP=${WARMUP:-5}

# The CRS corpus the training runs replay, where pgo-train.sh looks.
corpus() { # source tree
  local d=$1/crates/wafi-modsec/test-rules/crs
  [ -d "$d/tests/regression/tests" ] && return
  git clone -q https://github.com/coreruleset/coreruleset.git "$d"
  git -C "$d" -c advice.detachedHead=false checkout -q 8721d76
}
git clone -q --depth 1 --branch "$TAG" "$(git -C "$REPO" remote get-url origin)" "$WORK/release"
for tree in "$WORK/release:a" "$REPO:b"; do
  src=${tree%:*} v=${tree#*:}
  corpus "$src"
  (cd "$src" && scripts/release/pgo.sh "$WORK/wafi-$v" "$WORK/pgo-$v")
  echo "$v: $(git -C "$src" log -1 --format='%h %s')" | tee -a "$OUT/builds.txt"
done

"$HERE/setup.sh" "$WORK/wafi-b" > "$OUT/setup.log" 2>&1 || { tail -20 "$OUT/setup.log"; exit 1; }
scp -q -- "$WORK/wafi-a" "$PROXY:bench/wafi-a"
scp -q -- "$WORK/wafi-b" "$PROXY:bench/wafi-b"
use() { ssh -n "$PROXY" "sudo install -m 0755 bench/wafi-$1 /usr/local/bin/wafi-gateway"; }
# Both builds serve both configurations before anything is measured.
for v in a b; do
  use "$v"
  for p in wafi wafi-waf; do
    ssh -n "$PROXY" "sudo bench-proxy $p < /dev/null" | tail -1 | grep -q " up$" ||
      { echo "build $v does not serve $p" >&2; ssh -n "$PROXY" "tail -20 /var/log/bench-$p.log"; exit 1; }
  done
done
"$HERE/run.sh" "$OUT/calib.jsonl" calib
for r in $(seq "${ROUNDS:-4}"); do
  order="a b"; [ $((r % 2)) = 0 ] && order="b a"
  for v in $order; do
    use "$v"
    "$HERE/run.sh" "$OUT/$v.jsonl" plain wafi
    "$HERE/run.sh" "$OUT/$v.jsonl" waf wafi-waf
  done
done
python3 -I "$HERE/ab_report.py" "$OUT/a.jsonl" "$OUT/b.jsonl" | tee "$OUT/report.md"
