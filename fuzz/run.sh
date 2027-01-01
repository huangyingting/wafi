#!/usr/bin/env bash
# Run every fuzz target for a bounded time each, from its seeds
# (fuzz/seeds/<target>, kept in the repository) and the corpus it grows
# (fuzz/corpus/<target>, not kept), with the words of dict/<target>.dict
# where there is one. A crash, a hang (-timeout) or running
# out of memory (-rss_limit_mb) stops that target and fails the run; its
# input is in fuzz/artifacts/<target>/.
#
#   fuzz/run.sh <seconds per target> [target...]
#
# e.g. fuzz/run.sh 60 (every target, a minute each), fuzz/run.sh 600 yaml.
# FUZZ_DIR names another cargo-fuzz workspace to run instead of this one
# (FUZZ_DIR=crates/wafi-http/fuzz: the HTTP/1.1 and HTTP/2 codecs); its
# seeds, corpora, artifacts and logs are kept there.
# The codec targets run a second time at WAFI_SIMD=portable (the vector
# kernels and the plain code). Needs cargo-fuzz and a nightly toolchain.
# JOBS (default 1) runs that many fuzzing processes per target, AT_ONCE
# (default 1) that many targets at the same time (on a VM: JOBS × AT_ONCE
# cores). Each target runs in logs/<target>/, where the processes of
# JOBS > 1 write their fuzz-<n>.log, and its output goes to run.log.
# A corpus only grows, so before fuzzing, a target's corpus larger than
# CORPUS_MAX_MB (default 64) is minimised: libFuzzer's -merge=1 (what
# `cargo fuzz cmin` runs) keeps only the inputs that reach code the others
# do not. CMIN=always minimises every corpus, CMIN=never none.
set -uo pipefail
cd "${FUZZ_DIR:-$(dirname "$0")}" || exit 1
SECONDS_EACH=${1:?usage: fuzz/run.sh <seconds per target> [target...]}
shift
TARGETS=("$@")
if [ ${#TARGETS[@]} -eq 0 ]; then
  mapfile -t TARGETS < <(cargo +nightly fuzz list)
fi
JOBS=${JOBS:-1}

# Optimized, with debug assertions and overflow checks, under
# AddressSanitizer (cargo-fuzz's defaults). Built once, then run as they
# are (`cargo fuzz run` would build again whenever a source changed).
cargo +nightly fuzz build || exit 1
BIN=${CARGO_TARGET_DIR:-$PWD/target}/$(rustc +nightly -vV | sed -n 's/^host: //p')/release

# The seeds of a target: its own, or those of the target it compares.
seeds() {
  echo "seeds/${1#diff_}"
}

# More processes per target, each logging to fuzz-<n>.log.
parallel=()
if [ "$JOBS" -gt 1 ]; then
  parallel=(-jobs="$JOBS" -workers="$JOBS")
fi

# Failures, one file per failed run (runs may be in the background).
FAILED=$(mktemp -d)
trap 'rm -rf "$FAILED"' EXIT

run() { # target [env...]
  local t=$1
  shift
  local name=$t${1:+-${1#*=}}
  mkdir -p "corpus/$t" "artifacts/$t" "logs/$name"
  local seed_dirs=()
  [ -d "$(seeds "$t")" ] && seed_dirs=("$PWD/$(seeds "$t")")
  local dict=()
  [ -f "dict/$t.dict" ] && dict=(-dict="$PWD/dict/$t.dict")
  (cd "logs/$name" && env "$@" "$BIN/$t" "$OLDPWD/corpus/$t" "${seed_dirs[@]}" "${dict[@]}" \
    -max_total_time="$SECONDS_EACH" -timeout=10 -rss_limit_mb=4096 \
    -max_len=65536 "${parallel[@]}" -print_final_stats=1 \
    -artifact_prefix="$OLDPWD/artifacts/$t/" >run.log 2>&1)
  local status=$?
  printf '== %s (%s s) %s\n%s\n' "$t" "$SECONDS_EACH" "$*" "$(tail -n 25 "logs/$name/run.log")"
  [ $status -eq 0 ] || echo "$t $*" >"$FAILED/$name"
}

AT_ONCE=${AT_ONCE:-1}
CMIN=${CMIN:-auto}
CORPUS_MAX_MB=${CORPUS_MAX_MB:-64}

# Minimise a target's corpus (see above) into a new directory that then
# replaces it; when the merge fails the corpus stays as it was.
minimise() { # target
  local t=$1 c=corpus/$1 mb files
  [ -d "$c" ] || return 0
  mb=$(du -sm "$c" | cut -f1)
  [ "$CMIN" = always ] || [ "$mb" -gt "$CORPUS_MAX_MB" ] || return 0
  files=$(find "$c" -type f | wc -l)
  rm -rf "$c.cmin"
  mkdir -p "$c.cmin" "logs/$t"
  if (cd "logs/$t" && "$BIN/$t" -merge=1 -timeout=10 -rss_limit_mb=4096 -max_len=65536 \
    "$OLDPWD/$c.cmin" "$OLDPWD/$c" >cmin.log 2>&1); then
    rm -rf "$c" && mv "$c.cmin" "$c"
    echo "== $t: corpus minimised, $files files ($mb MB) -> $(find "$c" -type f | wc -l) files ($(du -sm "$c" | cut -f1) MB)"
  else
    rm -rf "$c.cmin"
    echo "== $t: corpus minimising failed, kept as it was (logs/$t/cmin.log)"
  fi
}

if [ "$CMIN" != never ]; then
  for t in "${TARGETS[@]}"; do
    while [ "$(jobs -rp | wc -l)" -ge "$AT_ONCE" ]; do
      wait -n
    done
    minimise "$t" &
  done
  wait
fi

runs=()
for t in "${TARGETS[@]}"; do
  runs+=("$t")
  case $t in
    codecs | diff_codecs) runs+=("$t WAFI_SIMD=portable") ;;
  esac
done
for r in "${runs[@]}"; do
  while [ "$(jobs -rp | wc -l)" -ge "$AT_ONCE" ]; do
    wait -n
  done
  # shellcheck disable=SC2086 # a target and its environment
  run $r &
done
wait

if [ -n "$(ls -A "$FAILED")" ]; then
  echo "failed: $(cat "$FAILED"/* | paste -sd ',') (inputs in fuzz/artifacts/)"
  exit 1
fi
echo "all ${#TARGETS[@]} targets ran $SECONDS_EACH s each without a failure"
