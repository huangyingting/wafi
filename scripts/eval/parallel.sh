#!/usr/bin/env bash
# The evaluation on several rigs at once (docs/benchmarks/evaluation.md): the scenarios
# on one shared queue that every rig takes from, then one scorecard over all
# of them. Run on the development machine: each scenario is a rig job
# (scripts/dev/machine run --class rig) of this worktree.
#
#   [NRIGS=2] [OUT=dir] [DURATIONS_FROM=run] parallel.sh [scenario...]
#   DRY=1 [NRIGS=6 | RIGS="n ..."] [DRY_ACTUAL=run] parallel.sh [scenario...]
#
# Fairness: a scenario runs every engine on ONE rig (rigs on the same VM
# size differ by up to about 20%), so its rows compare like with like; only
# whole scenarios are spread over rigs. Each rig first gets one calibration
# run (nginx, HTTP/1.1, 1 KiB, the same everywhere), recorded so the
# scorecard can show the rigs' spread.
#
# Steps:
#   1. NRIGS workers (2 by default: the rig class's maximum in
#      infra/machines.toml), worker n with the label eval-rig<n>-<run>, so
#      that its jobs land on the same rig, kept up between them (--no-down;
#      it deletes itself a few minutes after the last). A rig's first job
#      sets it up (scripts/eval/lib/env.sh's rig_ready: this tree's build)
#      and runs the calibration.
#   2. The scenarios (all of all.sh's but the soak, by default) go on one
#      queue, longest first by DURATIONS (minutes, below). Each worker takes
#      the next scenario whenever its rig finishes one (one job: all.sh
#      <scenario>), so a scenario that runs long holds up only its own rig
#      (2026-12-29: scenarios dealt out once as fixed groups left two rigs
#      idle for half an hour while a third had five queued behind a 2-hour
#      WebSocket run). A worker whose job could not run (no machine, the
#      rig lost) puts the scenario back and takes no more; one with two
#      failed scenarios in a row takes no more.
#   3. Each job's results are fetched (scripts/dev/machine fetch) into
#      $OUT/rig<n>, then merged into $OUT, with groups.json (scenario ->
#      rig it ran on), durations.jsonl (each scenario's rig, start, end and
#      minutes), calib.jsonl and status.jsonl, and report.py writes
#      $OUT/scorecard.md.
# DURATIONS_FROM=<run dir or durations.jsonl> takes the queue's order from
# the minutes an earlier run recorded. DRY=1 runs no job: it prints the
# queue's schedule on NRIGS (or RIGS) rigs against the old fixed groups,
# with the scenarios taking DRY_ACTUAL's minutes (a run dir or
# durations.jsonl; DURATIONS by default), and the lower bound.
# PLAIN and WAF are passed to all.sh.
# SMOKE=1 (all.sh's smoke mode): every scenario, those asked for by name
# included, for seconds; one rig unless NRIGS says otherwise, a 3-second
# calibration, $OUT parallel-smoke-<time>; a rig keeps taking scenarios
# after failed ones.
set -uo pipefail
EVAL=$(cd "$(dirname "$0")" && pwd)
MACHINE=$(cd "$EVAL/../dev" && pwd)/machine
SCENARIOS=("$@")
[ ${#SCENARIOS[@]} -eq 0 ] && SCENARIOS=(slo h2mix scale hol conns resume verdicts blazehttp gotestwaf tuned
  paranoia evasion datasets waffled wafbypass mutation h2spec tls smuggle exhaust backend ops ruleupdate llm websocket h3spec smuggler slowhttp)
[ "$#" -eq 0 ] && [ "${SMOKE:-}" = 1 ] && SCENARIOS+=(soak classifier guardsets garden comparators)
for s in "${SCENARIOS[@]}"; do [[ "$s" =~ ^[a-z0-9]+$ ]] || { echo "invalid scenario: $s" >&2; exit 2; }; done
[ "${SMOKE:-}" = 1 ] && { export SMOKE; : "${NRIGS:=1}"; }

# Minutes each scenario took on one rig, every engine (the run of
# 2026-12-29; garden and guardsets 2026-12-28; soak and classifier
# estimated). Only their order matters to the queue: an estimate that is off
# delays nothing but the rig that runs it. The comparators go last (0): they
# leave the docker daemon on the proxy.
declare -A DURATIONS=([slo]=31 [h2mix]=28 [scale]=10 [hol]=6 [conns]=10 [resume]=7 [verdicts]=1
  [blazehttp]=37 [gotestwaf]=1 [paranoia]=4 [evasion]=5 [h2spec]=3 [tls]=4 [smuggle]=4
  [exhaust]=27 [backend]=12 [ops]=10 [ruleupdate]=1 [llm]=3 [tuned]=7 [datasets]=50 [waffled]=2 [wafbypass]=9 [mutation]=17
  [websocket]=112 [h3spec]=3 [smuggler]=3 [slowhttp]=65 [garden]=45 [guardsets]=40 [soak]=120 [classifier]=10 [comparators]=0)
# Minutes recorded by an earlier run (durations.jsonl), by scenario.
minutes_from() { # run dir or file -> "scenario minutes" lines
  local f=$1
  [ -d "$f" ] && f=$f/durations.jsonl
  [ -f "$f" ] || { echo "no durations at $1" >&2; exit 2; }
  jq -r 'select(.minutes != null and (.scenario | test("^[a-z0-9]+$"))) | "\(.scenario) \(.minutes | ceil)"' "$f"
}
if [ -n "${DURATIONS_FROM:-}" ]; then
  while read -r s m; do DURATIONS[$s]=$m; done < <(minutes_from "$DURATIONS_FROM")
fi
# The queue: longest first.
mapfile -t QUEUED < <(for s in "${SCENARIOS[@]}"; do echo "${DURATIONS[$s]:-10} $s"; done | sort -k1,1rn -s | cut -d' ' -f2)

if [ -n "${DRY:-}" ]; then
  if [ -n "${RIGS:-}" ]; then read -r -a RIGS <<< "$RIGS"; else mapfile -t RIGS < <(seq "${NRIGS:-6}"); fi
  declare -A ACTUAL
  for s in "${SCENARIOS[@]}"; do ACTUAL[$s]=${DURATIONS[$s]:-10}; done
  if [ -n "${DRY_ACTUAL:-}" ]; then
    while read -r s m; do [ -n "${ACTUAL[$s]:-}" ] && ACTUAL[$s]=$m; done < <(minutes_from "$DRY_ACTUAL")
  fi
  total=0 longest=0
  for s in "${SCENARIOS[@]}"; do total=$((total + ACTUAL[$s])); [ "${ACTUAL[$s]}" -gt "$longest" ] && longest=${ACTUAL[$s]}; done
  bound=$(( (total + ${#RIGS[@]} - 1) / ${#RIGS[@]} )); [ "$longest" -gt "$bound" ] && bound=$longest
  echo "${#SCENARIOS[@]} scenarios, $total rig-minutes on ${#RIGS[@]} rigs; lower bound $bound min (the longest $longest, the even share $(( (total + ${#RIGS[@]} - 1) / ${#RIGS[@]} )))"
  # The queue: the rig free first takes the next scenario.
  declare -A FREE PLAN LOAD GROUP
  for r in "${RIGS[@]}"; do FREE[$r]=0 PLAN[$r]='' LOAD[$r]=0 GROUP[$r]=''; done
  for s in "${QUEUED[@]}"; do
    best=
    for r in "${RIGS[@]}"; do if [ -z "$best" ] || [ "${FREE[$r]}" -lt "${FREE[$best]}" ]; then best=$r; fi; done
    PLAN[$best]="${PLAN[$best]} $s(${FREE[$best]}-$((FREE[$best] + ACTUAL[$s])))"
    FREE[$best]=$((FREE[$best] + ACTUAL[$s]))
  done
  end=0
  for r in "${RIGS[@]}"; do [ "${FREE[$r]}" -gt "$end" ] && end=${FREE[$r]}; done
  echo "queue: done after $end min ($(( (100 * end + bound / 2) / bound - 100 ))% over the bound)"
  for r in "${RIGS[@]}"; do echo "  rig $r ends at ${FREE[$r]}:${PLAN[$r]}"; done
  # The fixed groups parallel.sh used before: dealt once by DURATIONS.
  for s in "${QUEUED[@]}"; do
    best=
    for r in "${RIGS[@]}"; do if [ -z "$best" ] || [ "${LOAD[$r]}" -lt "${LOAD[$best]}" ]; then best=$r; fi; done
    LOAD[$best]=$((LOAD[$best] + ${DURATIONS[$s]:-10})) GROUP[$best]="${GROUP[$best]} $s" FREE[$best]=0
  done
  for r in "${RIGS[@]}"; do FREE[$r]=0; for s in ${GROUP[$r]}; do FREE[$r]=$((FREE[$r] + ACTUAL[$s])); done; done
  end=0
  for r in "${RIGS[@]}"; do [ "${FREE[$r]}" -gt "$end" ] && end=${FREE[$r]}; done
  echo "fixed groups (before): done after $end min ($(( (100 * end + bound / 2) / bound - 100 ))% over the bound)"
  for r in "${RIGS[@]}"; do echo "  rig $r ends at ${FREE[$r]}:${GROUP[$r]}"; done
  exit 0
fi

RUN_NAME=parallel-$(date -u +%Y%m%d-%H%M); [ "${SMOKE:-}" = 1 ] && RUN_NAME=parallel-smoke-$(date -u +%Y%m%d-%H%M)
OUT=${OUT:-$HOME/wafi-work/reports/eval/$RUN_NAME}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
NRIGS=${NRIGS:-2}
[[ "$NRIGS" =~ ^[1-9][0-9]*$ ]] || { echo "invalid NRIGS: $NRIGS" >&2; exit 2; }
WORKERS=()
# The workers first, then the jobs they wait on: however this run ends, no
# scenario goes on running on a rig.
stop_all() {
  [ ${#WORKERS[@]} -eq 0 ] || kill "${WORKERS[@]}" 2> /dev/null
  for f in "$OUT"/.job-*; do [ -f "$f" ] && "$MACHINE" cancel "$(cat "$f")" > /dev/null 2>&1; rm -f "$f"; done
}
trap stop_all EXIT
trap 'exit 130' INT TERM
JOB_ENV=()
for v in SMOKE PLAIN WAF; do [ -n "${!v:-}" ] && JOB_ENV+=(--env "$v=${!v}"); done

# The queue: each worker takes the next scenario when its rig finishes one.
QUEUE=$OUT/.queue
printf '%s\n' "${QUEUED[@]}" > "$QUEUE"
echo "queue (longest first): ${QUEUED[*]}"
# One line off the queue's head (none when it is empty), or one put back.
next_scenario() {
  local s
  { flock -x 9; s=$(head -n 1 "$QUEUE"); [ -z "$s" ] || sed -i 1d "$QUEUE"; } 9> "$QUEUE.lock"
  [ -n "$s" ] && echo "$s"
}
put_back() {
  { flock -x 9; { echo "$1"; cat "$QUEUE"; } > "$QUEUE.new" && mv "$QUEUE.new" "$QUEUE"; } 9> "$QUEUE.lock"
}
# One scenario as a job on worker n's rig; its results merged into
# $OUT/rig<n>. Exit 3: the job did not run (no machine, the rig lost).
job() { # n, scenario, all.sh's extra environment...
  local n=$1 s=$2 id code dest; shift 2
  id=$("$MACHINE" submit --class rig --priority measure --label "eval-rig$n-${RUN_NAME#parallel-}" --no-down \
    --results eval-results --env OUT=eval-results/out --env RIG_NAME="$n" "${JOB_ENV[@]}" "$@" \
    -- scripts/eval/all.sh "$s") || return 3
  echo "$id" > "$OUT/.job-$n"
  "$MACHINE" logs -f "$id" >> "$OUT/rig$n.log" 2>&1
  code=$?
  rm -f "$OUT/.job-$n"
  dest=$OUT/.fetch-$n
  rm -rf "$dest"
  "$MACHINE" fetch --dest "$dest" "$id" > /dev/null 2>&1
  mkdir -p "$OUT/rig$n"
  if [ -d "$dest/eval-results/out" ]; then
    for f in "$dest"/eval-results/out/*; do
      case $f in
        *.jsonl) cat "$f" >> "$OUT/rig$n/$(basename "$f")" ;;
        *) cp -r "$f" "$OUT/rig$n/" ;;
      esac
    done
  elif [ "$code" -ne 0 ]; then
    rm -rf "$dest"; return 3
  fi
  rm -rf "$dest"
  return 0
}
run_rig() { # n: scenarios off the queue until it is empty
  local n=$1 s t0 t1 code st fails=0 first=1 extra
  while s=$(next_scenario); do
    echo "rig $n: $s $(date -u +%T)"
    t0=$(date +%s)
    extra=(); [ -n "$first" ] && extra=(--env CALIB=1)
    job "$n" "$s" "${extra[@]}"
    code=$?
    t1=$(date +%s)
    if [ "$code" = 3 ]; then
      put_back "$s"
      echo "rig $n: the job for $s did not run; put back, the worker takes no more $(date -u +%T)"
      return 1
    fi
    first=
    st=$(jq -r --arg s "$s" 'select(.scenario == $s) | .status' "$OUT/rig$n/status.jsonl" 2> /dev/null | tail -1)
    jq -cn --arg s "$s" --argjson rig "$n" --argjson t0 "$t0" --argjson t1 "$t1" --arg st "${st:-failed}" \
      '{scenario: $s, rig: $rig, start: ($t0 | todate), end: ($t1 | todate), minutes: ((($t1 - $t0) / 6 | round) / 10),
        status: $st}' >> "$OUT/durations.jsonl"
    echo "rig $n: $s ${st:-failed} after $(( (t1 - t0 + 30) / 60 )) min"
    if [ "${st:-failed}" = failed ]; then
      fails=$((fails + 1))
      # (Not in the smoke mode: there failures are what is looked for.)
      [ "$fails" -lt 2 ] || [ "${SMOKE:-}" = 1 ] || { echo "rig $n: two scenarios failed in a row, it takes no more"; return 1; }
    else
      fails=0
    fi
  done
}

echo "== running on $NRIGS rigs $(date -u +%T)"
for n in $(seq "$NRIGS"); do
  run_rig "$n" &
  WORKERS+=($!)
done
wait "${WORKERS[@]}"
WORKERS=()
echo "== queue done $(date -u +%T)"
: > "$OUT/calib.jsonl"
for n in $(seq "$NRIGS"); do
  d=$OUT/rig$n
  [ -d "$d" ] || continue
  for f in "$d"/*; do
    b=$(basename "$f")
    case $b in
      # The calibration's rig is the worker's number, as in durations.jsonl.
      calib.jsonl) jq -c --argjson rig "$n" '.rig = $rig' "$f" >> "$OUT/calib.jsonl" ;;
      # Scenarios on different rigs may write one file (tuned's rows go to
      # blazehttp.jsonl and gotestwaf.jsonl too): rows are appended.
      *.jsonl) cat "$f" >> "$OUT/$b" ;;
      scorecard.md|prices.json) ;;
      wafi-version.txt) cp "$f" "$OUT/wafi-version-rig$n.txt" ;;
      *) cp -r "$f" "$OUT/" ;;
    esac
  done
done
cat "$OUT/calib.jsonl"
# Scenarios no rig took (every worker stopped taking): failed, not run.
while read -r s; do
  [ -n "$s" ] && jq -cn --arg s "$s" '{scenario: $s, exit: null, results_added: 0, status: "failed", log: "not run: no rig took it"}' \
    | tee -a "$OUT/status.jsonl"
done < "$QUEUE"
rm -f "$QUEUE" "$QUEUE.lock"
# The rig each scenario ran on (its last attempt).
jq -s 'map({(.scenario): .rig}) | add // {}' "$OUT/durations.jsonl" > "$OUT/groups.json" 2> /dev/null || echo '{}' > "$OUT/groups.json"
echo "minutes this run (DURATIONS_FROM=$OUT for the next run's order):"
jq -rs 'map("[\(.scenario)]=\(.minutes | ceil)") | join(" ")' "$OUT/durations.jsonl" 2> /dev/null
{
  [ "${SMOKE:-}" = 1 ] && printf '> **Smoke run (SMOKE=1):** every scenario for seconds, to prove the scripts work. These numbers are not measurements.\n\n'
  python3 -I "$EVAL/lib/report.py" "$OUT"
} > "$OUT/scorecard.md"
echo "scorecard: $OUT/scorecard.md"
! grep -q '"status":"failed"' "$OUT/status.jsonl" 2>/dev/null
