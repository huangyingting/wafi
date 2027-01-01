#!/bin/bash
# The daily run (docs/development/testing.md, "Layer 2"): the slow checks
# no gate runs, by hand on a fuzz machine; the nightly workflow
# (.github/workflows/nightly.yml) runs the same parts on GitHub every night.
#
#   scripts/dev/machine run --class fuzz --priority batch --testdata jsts,crs_tests,zstd,guard_model \
#     --persist fuzz-corpus=fuzz/corpus --persist fuzz-corpus-http=crates/wafi-http/fuzz/corpus \
#     --results daily -- scripts/dev/daily.sh daily [part...]
#   scripts/dev/machine fetch <job id>        # the results, in ~/wafi-work/machines/<job id>/
#
#   daily.sh <out dir> [part...]   (from the tree's root; parts, default all four:)
#   fuzz       every target of fuzz/ and crates/wafi-http/fuzz for
#              DAILY_FUZZ_SECONDS (1800) each, all at once at nice 19, from the
#              corpora in the tree's fuzz/corpus and crates/wafi-http/fuzz/corpus
#              (the job's --persist restores them, and saves them after a run
#              that succeeded), copied to <out>/corpus/ after the run too; each
#              input that failed is run again alone and saved under <out>/fuzz/.
#              On Sundays (UTC) every corpus is minimised first, on other days
#              one past CORPUS_MAX_MB (64); DAILY_FUZZ_CMIN=always|auto|never
#              overrides (fuzz/run.sh's CMIN)
#   compare    tools/compare's differential tests (cargo test --profile
#              compare: optimised, with overflow checks and debug assertions)
#              with the test data, DAILY_COMPARE_SCALE (20) times the inputs and
#              the date as seed (COMPARE_SEED=YYYYMMDD reruns a failure)
#   callgrind  scripts/perf/micro/callgrind-check.sh: instructions per
#              iteration against tools/compare/benches/callgrind-baseline.tsv
#   waf        scripts/waf/regression.sh (detection rates against
#              scripts/waf/baseline.json, on wafi-datasets' slices kept under
#              DAILY_PERSIST, default <target dir>/daily-persist), when the
#              tree has it
# The fuzzers run in the background while the other parts run one after
# another. Each part writes one line, "<part>: <verdict> - <detail>", to
# <out>/status.txt; verdicts: ok, REGRESSION, ERROR (could not run),
# "not available". Exit 1 when any part is REGRESSION or ERROR. Full output
# goes to <out>/logs/. Build directories are daily-* in CARGO_TARGET_DIR
# (default target/), apart from the tree's own build.
set -uo pipefail
OUT=${1:?usage: daily.sh <out dir> [part...]}
shift
PARTS=("$@")
[ ${#PARTS[@]} -gt 0 ] || PARTS=(fuzz compare callgrind waf)
ROOT=${CARGO_TARGET_DIR:-$PWD/target}
TESTDATA=${WAFI_TEST_DATA:-$HOME/wafi-work/testdata}
PERSIST=${DAILY_PERSIST:-$ROOT/daily-persist}
FUZZ_SECONDS=${DAILY_FUZZ_SECONDS:-1800}
# Corpora only grow: weekly, each is cut to the inputs that add coverage.
FUZZ_CMIN=${DAILY_FUZZ_CMIN:-$([ "$(date -u +%u)" = 7 ] && echo always || echo auto)}
SCALE=${DAILY_COMPARE_SCALE:-20}
SEED=${DAILY_COMPARE_SEED:-$(date -u +%Y%m%d)}
export CARGO_TERM_COLOR=never
[ ! -f ~/.cargo/env ] || source ~/.cargo/env
ulimit -n 1048576 2>/dev/null
rm -rf "$OUT"
mkdir -p "$OUT/logs"

status() { # part, verdict, detail
  printf '%-10s %s%s\n' "$1:" "$2" "${3:+ - $3}" >"$OUT/status.$1"
}

# --- fuzz ---------------------------------------------------------------
# The two cargo-fuzz workspaces: directory and short name.
FUZZ_WS=("fuzz fuzz" "crates/wafi-http/fuzz wafi-http")

fuzz() {
  local ws name pids=()
  for w in "${FUZZ_WS[@]}"; do
    read -r ws name <<<"$w"
    # The corpus is the tree's corpus/ (a job's --persist keeps it across
    # machines). Artifacts and logs are this run's only.
    mkdir -p "$ws/corpus"
    rm -rf "${ws:?}/artifacts" "$ws/logs"
    # Every target at once (run.sh's AT_ONCE), one process each, at the
    # lowest priority.
    (FUZZ_DIR=$ws CARGO_TARGET_DIR=$ROOT/daily-fuzz-$name JOBS=1 CMIN=$FUZZ_CMIN \
      AT_ONCE=${DAILY_FUZZ_AT_ONCE:-1000} nice -n 19 fuzz/run.sh "$FUZZ_SECONDS" \
      >"$OUT/logs/fuzz-$name.log" 2>&1
     echo $? >"$OUT/logs/fuzz-$name.exit") &
    pids+=($!)
  done
  wait "${pids[@]}"

  local failing=() flaky=() errors=() runs=0 execs=0 minimised=0
  for w in "${FUZZ_WS[@]}"; do
    read -r ws name <<<"$w"
    local bin=$ROOT/daily-fuzz-$name/$(rustc +nightly -vV | sed -n 's/^host: //p')/release
    runs=$((runs + $(grep -c '^== .* s) ' "$OUT/logs/fuzz-$name.log")))
    minimised=$((minimised + $(grep -c '^== .*: corpus minimised' "$OUT/logs/fuzz-$name.log")))
    execs=$((execs + $(cat "$ws"/logs/*/run.log 2>/dev/null |
      awk '/^stat::number_of_executed_units:/ {s += $NF} END {print s + 0}')))
    mkdir -p "$OUT/logs/fuzz/$name"
    cp -a "$ws"/logs/. "$OUT/logs/fuzz/$name/" 2>/dev/null
    local found=0 f t kind
    while IFS= read -r f; do
      found=1
      t=$(basename "$(dirname "$f")")
      kind=$(basename "$f" | sed -E 's/-[0-9a-f]+$//')
      mkdir -p "$OUT/fuzz/$name/$t"
      cp "$f" "$OUT/fuzz/$name/$t/"
      # Again, alone: a hang under load may be the load's. The codec
      # targets also run at WAFI_SIMD=portable, so try both.
      local again=no simd
      for simd in "" portable; do
        [ -z "$simd" ] || case $t in codecs | diff_codecs) ;; *) continue ;; esac
        if ! env ${simd:+WAFI_SIMD=$simd} timeout 120 "$bin/$t" "$f" -timeout=10 -rss_limit_mb=4096 \
          >>"$OUT/fuzz/$name/$t/$(basename "$f").txt" 2>&1; then
          again=yes
        fi
      done
      local line="$name/$t $(basename "$f") (fails again alone: $again)"
      echo "$line; reproduce: cd $ws && cargo +nightly fuzz run $t <report>/fuzz/$name/$t/$(basename "$f")" \
        >>"$OUT/fuzz/inputs.txt"
      if [ "$again" = yes ] || [ "$kind" = crash ] || [ "$kind" = oom ] || [ "$kind" = leak ]; then
        failing+=("$line")
      elif [ "$kind" != slow-unit ]; then
        flaky+=("$line")
      fi
    done < <(find "$ws/artifacts" -type f 2>/dev/null | sort)
    if [ "$(cat "$OUT/logs/fuzz-$name.exit")" != 0 ] && [ $found = 0 ]; then
      errors+=("$name: fuzz/run.sh failed without a failing input (see logs/fuzz-$name.log)")
    fi
  done
  local corpus
  corpus=$(du -sch fuzz/corpus crates/wafi-http/fuzz/corpus | tail -1 | cut -f1)
  # The corpora in the results too (--persist saves them only after a job
  # that succeeded).
  mkdir -p "$OUT/corpus"
  for w in "${FUZZ_WS[@]}"; do read -r ws name <<<"$w"; cp -a "$ws/corpus" "$OUT/corpus/$name"; done
  local detail="$runs runs x $FUZZ_SECONDS s, $execs inputs executed, corpora $corpus ($minimised minimised, CMIN=$FUZZ_CMIN)"
  if [ ${#errors[@]} -gt 0 ]; then
    status fuzz ERROR "$(printf '%s; ' "${errors[@]}")$detail"
  elif [ ${#failing[@]} -gt 0 ]; then
    status fuzz REGRESSION "${#failing[@]} failing input(s): $(printf '%s; ' "${failing[@]}")saved in fuzz/ (fuzz/inputs.txt); $detail"
  elif [ ${#flaky[@]} -gt 0 ]; then
    status fuzz ok "$detail; ${#flaky[@]} hang(s) under load that pass alone (fuzz/inputs.txt)"
  else
    status fuzz ok "$detail, no failing input"
  fi
}

# --- compare ------------------------------------------------------------
compare() {
  # Strict: data a test needs and does not find fails it instead of
  # skipping it (the gate's WAFI_TEST_STRICT and paths).
  local env=("CARGO_TARGET_DIR=$ROOT/daily-compare" "COMPARE_SCALE=$SCALE" "COMPARE_SEED=$SEED"
    WAFI_TEST_STRICT=1)
  local missing=() var dir db f mmdb=${WAFI_TEST_MMDB:-$PERSIST/mmdb}
  # DB-IP's free country and ASN databases (CC BY 4.0), this month's (last
  # month's until it appears), as the nightly workflow fetches them.
  mkdir -p "$mmdb"
  local month this
  this=$(date -u +%Y-%m)
  for db in country asn; do
    f=$mmdb/dbip-$db.mmdb
    for month in "$this" "$(date -u -d "$this-01 -1 day" +%Y-%m)"; do
      [ -s "$f" ] && break
      curl -sSfL --retry 3 "https://download.db-ip.com/free/dbip-$db-lite-$month.mmdb.gz" \
        | gunzip > "$f.part" && mv "$f.part" "$f"
    done
  done
  for v in "WAFI_TEST_DATA $TESTDATA" \
    "WAFI_TEST_JSON_SCHEMA $TESTDATA/json-schema-test-suite/validation" \
    "WAFI_TEST_YAML_CORPUS $TESTDATA/crs-tests" \
    "WAFI_TEST_MMDB $mmdb" \
    "WAFI_TEST_GUARD_MODEL $TESTDATA/guard-model"; do
    read -r var dir <<<"$v"
    env+=("$var=$dir")
    [ -d "$dir" ] || missing+=("$var")
  done
  (cd tools/compare && env "${env[@]}" nice -n 10 cargo test --profile compare --no-fail-fast -- --nocapture) \
    >"$OUT/logs/compare.log" 2>&1
  local code=$? passed failed skipped
  passed=$(awk '/^test result:/ {s += $4} END {print s + 0}' "$OUT/logs/compare.log")
  failed=$(awk '/^test result:/ {s += $6} END {print s + 0}' "$OUT/logs/compare.log")
  skipped=$(grep -c 'skipping' "$OUT/logs/compare.log")
  local detail="$passed passed, $failed failed, $skipped skipped (COMPARE_SCALE=$SCALE COMPARE_SEED=$SEED)"
  [ ${#missing[@]} -eq 0 ] || detail+="; no data for ${missing[*]}"
  if [ $code = 0 ]; then
    status compare ok "$detail"
  elif [ "$failed" -gt 0 ]; then
    status compare REGRESSION "$detail: $(sed -n -E 's/^test ([a-z0-9_:]+) \.\.\. FAILED$/\1/p' "$OUT/logs/compare.log" | sort -u | paste -sd' ')"
  else
    status compare ERROR "exit $code, no test failed (build?): see logs/compare.log"
  fi
}

# --- callgrind ----------------------------------------------------------
callgrind() {
  # The YAML benchmark reads the CRS regression tests from the tree
  # (crates/wafi-modsec/test-rules/crs, git-ignored); the test data has
  # the same release's.
  local crs=crates/wafi-modsec/test-rules/crs
  if [ ! -e "$crs/tests" ] && [ -d "$TESTDATA/crs-tests/tests" ]; then
    mkdir -p "$crs" && ln -s "$TESTDATA/crs-tests/tests" "$crs/tests"
  fi
  CARGO_TARGET_DIR=$ROOT/daily-compare nice -n 10 scripts/perf/micro/callgrind-check.sh \
    >"$OUT/logs/callgrind.log" 2>&1
  local code=$? total regressions unmeasured faster missing
  total=$(grep -cE ' (ok|REGRESSION|NOT MEASURED|faster \(update the baseline\)) \(ours ' "$OUT/logs/callgrind.log")
  regressions=$(sed -n -E 's/ +REGRESSION \(ours .*//p' "$OUT/logs/callgrind.log" | paste -sd',')
  unmeasured=$(sed -n -E 's/ +NOT MEASURED \(ours .*//p' "$OUT/logs/callgrind.log" | paste -sd',')
  faster=$(grep -c ' faster (update the baseline)' "$OUT/logs/callgrind.log")
  missing=$(grep -c '^no baseline for' "$OUT/logs/callgrind.log")
  local detail="$total benchmarks, tolerance ${TOLERANCE:-0.15}"
  [ "$faster" = 0 ] || detail+="; $faster faster than the baseline (callgrind-check.sh --update)"
  [ "$missing" = 0 ] || detail+="; $missing without a baseline"
  if [ $code = 0 ]; then
    status callgrind ok "$detail"
  elif [ -n "$regressions" ] || [ -n "$unmeasured" ] || [ "$missing" != 0 ]; then
    status callgrind REGRESSION "${regressions:+more instructions: $regressions; }${unmeasured:+not measured (data?): $unmeasured; }$detail"
  else
    status callgrind ERROR "exit $code (build?): see logs/callgrind.log"
  fi
}

# --- waf ----------------------------------------------------------------
waf() {
  if [ ! -x scripts/waf/regression.sh ]; then
    status waf "not available" "scripts/waf/regression.sh is not in this tree"
    return
  fi
  # --fetch fills (or checks) the dataset slices the baseline names, kept
  # under PERSIST; COMMIT names the tree.
  CARGO_TARGET_DIR=$ROOT/daily WAFI_DATASETS_DIR=$PERSIST/wafi-datasets-v2 \
    COMMIT=${DAILY_COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo unknown)} nice -n 10 scripts/waf/regression.sh --fetch --out "$OUT/waf" \
    >"$OUT/logs/waf.log" 2>&1
  local code=$? last
  last=$(grep -v '^[[:space:]]*$' "$OUT/logs/waf.log" | tail -1)
  case $code in
    0) status waf ok "$last" ;;
    1) status waf REGRESSION "$last" ;;
    *) status waf ERROR "exit $code: $last" ;;
  esac
}

fuzz_pid=
for p in "${PARTS[@]}"; do
  case $p in
    fuzz) fuzz & fuzz_pid=$! ;;
    compare | callgrind | waf) "$p" ;;
    *) status "$p" ERROR "unknown part" ;;
  esac
done
[ -z "$fuzz_pid" ] || wait "$fuzz_pid"

code=0
for p in "${PARTS[@]}"; do
  [ -f "$OUT/status.$p" ] || status "$p" ERROR "wrote no status"
  grep -qE '^[a-z]+: +(REGRESSION|ERROR)' "$OUT/status.$p" && code=1
  cat "$OUT/status.$p"
  rm -f "$OUT/status.$p"
done | tee "$OUT/status.txt"
grep -qE '^[a-z]+: +(REGRESSION|ERROR)' "$OUT/status.txt" && exit 1
exit 0
