#!/usr/bin/env bash
# The evaluation on several rigs at once (docs/benchmarks/evaluation.md): the scenarios
# on one shared queue that every rig takes from, then one scorecard over all
# of them.
#
#   [NRIGS=6 | RIGS="n ..."] [OUT=dir] [DURATIONS_FROM=run] parallel.sh <wafi-gateway binary> [scenario...]
#   DRY=1 [NRIGS=6 | RIGS="n ..."] [DRY_ACTUAL=run] parallel.sh - [scenario...]
#
# Fairness: a scenario runs every engine on ONE rig (rigs on the same VM
# size differ by up to about 20%), so its rows compare like with like; only
# whole scenarios are spread over rigs. Each rig first gets one calibration
# run (nginx, HTTP/1.1, 1 KiB, the same everywhere), recorded so the
# scorecard can show the rigs' spread.
#
# Rigs are a shared pool: NRIGS of them (6) are leased with LEASE
# (scripts/dev/rig-lease.sh; owner LEASE_OWNER), renewed while the run
# lasts and released at the end, however it ends. RIGS="n ..." uses those
# rigs as they are instead (the caller holds them).
#
# Steps:
#   1. Every rig is started (up.sh start) and made ready: setup.sh
#      installs the binary and the current scripts (proxy, backend, client),
#      then the backend's slow upstream, a free :443 and the binary's hash
#      are checked. A rig that cannot be made ready is left out.
#   2. The scenarios (all of all.sh's but the soak, by default) go on one
#      queue, longest first by DURATIONS (minutes, below). Each rig takes the
#      next scenario whenever it finishes one (all.sh <scenario> into
#      $OUT/rig<n>), so a scenario that runs long holds up only its own rig
#      (2026-12-29: scenarios dealt out once as fixed groups left two rigs
#      idle for half an hour while a third had five queued behind a 2-hour
#      WebSocket run). A rig that is unreachable before a scenario puts it
#      back and takes no more; one with two failed scenarios in a row takes
#      no more.
#   3. Every rig's files are merged into $OUT (each scenario's from the rig
#      it ran on), with groups.json (scenario -> rig it ran on),
#      durations.jsonl (each scenario's rig, start, end and minutes),
#      calib.jsonl and status.jsonl, and report.py writes $OUT/scorecard.md.
# DURATIONS_FROM=<run dir or durations.jsonl> takes the queue's order from
# the minutes an earlier run recorded. DRY=1 touches no rig: it prints the
# queue's schedule on NRIGS (or RIGS) rigs against the old fixed groups,
# with the scenarios taking DRY_ACTUAL's minutes (a run dir or
# durations.jsonl; DURATIONS by default), and the lower bound.
# STOP=1 deallocates every rig at the end (leased rigs are otherwise left to
# the pool, which deallocates idle ones). PLAIN and WAF are passed to all.sh.
# SMOKE=1 (all.sh's smoke mode): every scenario, those asked for by name
# included, for seconds; one rig unless NRIGS or RIGS say otherwise, a
# 3-second calibration, $OUT parallel-smoke-<time>; a rig keeps taking
# scenarios after failed ones.
set -uo pipefail
EVAL=$(cd "$(dirname "$0")" && pwd)
PROXIES_DIR=$(cd "$EVAL/../perf/proxies" && pwd)
BIN=${1:?usage: parallel.sh <wafi-gateway binary> [scenario...]}; shift
[ -n "${DRY:-}" ] || [ -x "$BIN" ] || { echo "not an executable: $BIN" >&2; exit 2; }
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
  [websocket]=112 [h3spec]=3 [smuggler]=3 [slowhttp]=19 [garden]=45 [guardsets]=40 [soak]=120 [classifier]=10 [comparators]=0)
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
LEASE=${LEASE:-$(cd "$EVAL/../dev" && pwd)/rig-lease.sh} LEASE_OWNER=${LEASE_OWNER:-eval-parallel-$$}
LEASED=() JOBS=() WORKERS=()
# Waits for this step's jobs only (a bare wait would wait for the renewer).
wait_jobs() { [ ${#JOBS[@]} -eq 0 ] || wait "${JOBS[@]}"; JOBS=(); }
release_all() {
  # The rigs' queue runners first (so none takes another scenario), then the
  # process group of the scenario each one runs (step 2), if any still run.
  [ ${#WORKERS[@]} -eq 0 ] || kill "${WORKERS[@]}" 2> /dev/null
  for f in "$OUT"/.pgid-*; do [ -f "$f" ] && kill -- "-$(cat "$f")" 2> /dev/null; rm -f "$f"; done
  [ -n "${RENEWER:-}" ] && kill "$RENEWER" 2> /dev/null
  for r in "${LEASED[@]}"; do "$LEASE" release "$r" "$LEASE_OWNER"; done
}
trap release_all EXIT
trap 'exit 130' INT TERM
if [ -n "${RIGS:-}" ]; then
  read -r -a RIGS <<< "$RIGS"
else
  [ -x "$LEASE" ] || { echo "no lease tool at $LEASE; set RIGS" >&2; exit 2; }
  for _ in $(seq "${NRIGS:-6}"); do r=$("$LEASE" acquire "$LEASE_OWNER" 60) || break; LEASED+=("$r"); done
  [ ${#LEASED[@]} -gt 0 ] || { echo "no rig free" >&2; exit 1; }
  RIGS=("${LEASED[@]}")
  echo "leased rigs ${RIGS[*]} as $LEASE_OWNER"
  # Leases last an hour; renew them every 20 minutes while the run lasts.
  ( while sleep 1200; do for r in "${LEASED[@]}"; do "$LEASE" renew "$r" "$LEASE_OWNER" 60 2> /dev/null; done; done ) &
  RENEWER=$!
fi
for r in "${RIGS[@]}"; do [[ "$r" =~ ^[0-9]+$ ]] || { echo "invalid rig: $r" >&2; exit 2; }; done

# 1. Rigs ready.
SHA=$(sha256sum "$BIN" | cut -c1-64)
ready_rig() { # rig -> 0 when ready (log in $OUT/ready-rig<n>.log)
  local r=$1 p=azureuser@10.0.0.${1}0 b=azureuser@10.0.0.${1}2
  RIG=$r "$PROXIES_DIR/up.sh" start || return 1
  for h in "$p" "azureuser@10.0.0.${r}1" "$b"; do
    local ok=
    for _ in $(seq 30); do ssh -n -o ConnectTimeout=5 -o BatchMode=yes "$h" true 2>/dev/null && { ok=1; break; }; sleep 5; done
    [ -n "$ok" ] || { echo "rig $r: $h unreachable"; return 1; }
  done
  # Nobody else measuring there: a second load, or an engine switched under
  # a scenario, spoils both (2026-12-28: a killed run's orphaned scenarios
  # drove five rigs for two hours under the next run).
  local busy
  busy=$(ssh -n "azureuser@10.0.0.${r}1" "pgrep -a -x 'wrk|wrk2|h2load|gotestwaf' ; pgrep -a -f 'eval/[a-z0-9_]+\.py|blazehttp'" 2>/dev/null)
  [ -z "$busy" ] || { echo "rig $r: the client is busy: $busy"; return 1; }
  RIG=$r "$PROXIES_DIR/setup.sh" "$BIN" || return 1
  [ "$(ssh -n "$b" 'curl -s "http://127.0.0.1:8080/slow?ms=1"')" = ok ] || { echo "rig $r: slow upstream down"; return 1; }
  ssh -n "$p" 'sudo bench-proxy stop < /dev/null > /dev/null'
  [ -z "$(ssh -n "$p" "sudo ss -Hltn 'sport = :443'")" ] || { echo "rig $r: :443 still taken"; return 1; }
  [ "$(ssh -n "$p" 'sha256sum /usr/local/bin/wafi-gateway' | cut -c1-64)" = "$SHA" ] || { echo "rig $r: wrong binary"; return 1; }
}
echo "== readying rigs ${RIGS[*]} $(date -u +%T)"
for r in "${RIGS[@]}"; do ( ready_rig "$r" > "$OUT/ready-rig$r.log" 2>&1; echo $? > "$OUT/.ready-$r" ) & JOBS+=($!); done
wait_jobs
UP=()
for r in "${RIGS[@]}"; do
  if [ "$(cat "$OUT/.ready-$r" 2>/dev/null)" = 0 ]; then UP+=("$r"); else echo "rig $r left out: $(tail -1 "$OUT/ready-rig$r.log")"
    for l in "${!LEASED[@]}"; do [ "${LEASED[$l]}" = "$r" ] && { "$LEASE" release "$r" "$LEASE_OWNER"; unset 'LEASED[l]'; }; done; fi
  rm -f "$OUT/.ready-$r"
done
[ ${#UP[@]} -gt 0 ] || { echo "no rig ready" >&2; exit 1; }
echo "ready: ${UP[*]}"

# Calibration: the same nginx run on every rig.
for r in "${UP[@]}"; do
  (
    p=azureuser@10.0.0.${r}0 c=azureuser@10.0.0.${r}1
    scp -q "$PROXIES_DIR/load.sh" "${c}:bench/"
    ssh -n "$p" 'sudo bench-proxy nginx < /dev/null > /dev/null'
    ssh -n "$c" "TARGET=10.0.0.${r}0 SECS=$([ "${SMOKE:-}" = 1 ] && echo 3 || echo 20) bench/load.sh calib h1 /1k 256" \
      | jq -c --argjson rig "$r" --arg cpu "$(ssh -n "$p" "lscpu | sed -n 's/^Model name: *//p'")" \
        '{kind: "calib", rig: $rig, cpu: $cpu, rps, p99_us}'
    ssh -n "$p" 'sudo bench-proxy stop < /dev/null > /dev/null'
  ) > "$OUT/.calib-$r" &
  JOBS+=($!)
done
wait_jobs
cat "$OUT"/.calib-* > "$OUT/calib.jsonl"; rm -f "$OUT"/.calib-*
cat "$OUT/calib.jsonl"

# 2. The queue: each rig takes the next scenario when it finishes one.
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
run_rig() { # rig: scenarios off the queue until it is empty
  local r=$1 s t0 t1 code st fails=0
  while s=$(next_scenario); do
    if ! ssh -n -o ConnectTimeout=5 -o BatchMode=yes "azureuser@10.0.0.${r}0" true 2> /dev/null; then
      put_back "$s"
      echo "rig $r unreachable: $s put back, the rig takes no more $(date -u +%T)"
      return 1
    fi
    echo "rig $r: $s $(date -u +%T)"
    t0=$(date +%s)
    # Each scenario in a process group of its own (setsid), recorded, so
    # that however this run ends the scenario ends with it: killing all.sh
    # alone left its scenario scripts running.
    # shellcheck disable=SC2097,SC2098 # RIG and OUT are for all.sh; the pgid file is this run's
    RIG=$r OUT="$OUT/rig$r" bash -c 'echo $$ > "$1"; shift; exec setsid "$@"' _ "$OUT/.pgid-$r" "$EVAL/all.sh" "$s" \
      >> "$OUT/rig$r.log" 2>&1
    code=$?
    rm -f "$OUT/.pgid-$r"
    t1=$(date +%s)
    st=$(jq -r --arg s "$s" 'select(.scenario == $s) | .status' "$OUT/rig$r/status.jsonl" 2> /dev/null | tail -1)
    jq -cn --arg s "$s" --argjson rig "$r" --argjson t0 "$t0" --argjson t1 "$t1" --argjson code "$code" --arg st "${st:-failed}" \
      '{scenario: $s, rig: $rig, start: ($t0 | todate), end: ($t1 | todate), minutes: ((($t1 - $t0) / 6 | round) / 10),
        exit: $code, status: $st}' >> "$OUT/durations.jsonl"
    echo "rig $r: $s ${st:-failed} after $(( (t1 - t0 + 30) / 60 )) min"
    if [ "${st:-failed}" = failed ]; then
      fails=$((fails + 1))
      # (Not in the smoke mode: there failures are what is looked for.)
      [ "$fails" -lt 2 ] || [ "${SMOKE:-}" = 1 ] || { echo "rig $r: two scenarios failed in a row, it takes no more"; return 1; }
    else
      fails=0
    fi
  done
}

echo "== running $(date -u +%T)"
for r in "${UP[@]}"; do
  run_rig "$r" &
  WORKERS+=($!)
done
wait "${WORKERS[@]}"
WORKERS=()
echo "== queue done $(date -u +%T)"
for r in "${UP[@]}"; do
  d=$OUT/rig$r
  [ -d "$d" ] || continue
  for f in "$d"/*; do
    n=$(basename "$f")
    case $n in
      # Scenarios on different rigs may write one file (tuned's rows go to
      # blazehttp.jsonl and gotestwaf.jsonl too): rows are appended.
      *.jsonl) cat "$f" >> "$OUT/$n" ;;
      scorecard.md|prices.json) ;;
      wafi-version.txt) cp "$f" "$OUT/wafi-version-rig$r.txt" ;;
      *) cp -r "$f" "$OUT/" ;;
    esac
  done
done
# Scenarios no rig took (every rig stopped taking): failed, not run.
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
if [ "${STOP:-}" = 1 ]; then
  for r in "${UP[@]}"; do RIG=$r "$PROXIES_DIR/up.sh" stop > /dev/null & JOBS+=($!); done
  wait_jobs
  echo "rigs ${UP[*]} deallocated"
fi
! grep -q '"status":"failed"' "$OUT/status.jsonl" 2>/dev/null
