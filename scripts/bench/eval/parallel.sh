#!/usr/bin/env bash
# The evaluation on several rigs at once (docs/evaluation.md): the scenarios
# in groups, one group a rig, every group at the same time, then one
# scorecard over all of them.
#
#   [NRIGS=6 | RIGS="n ..."] [OUT=dir] parallel.sh <wafi-gateway binary> [scenario...]
#
# Fairness: a scenario runs every engine on ONE rig (rigs on the same VM
# size differ by up to about 20%), so its rows compare like with like; only
# whole scenarios are spread over rigs. Each rig first gets one calibration
# run (nginx, HTTP/1.1, 1 KiB, the same everywhere), recorded so the
# scorecard can show the rigs' spread.
#
# Rigs are a shared pool: NRIGS of them (6) are leased with LEASE
# (scripts/ci/rig-lease.sh; owner LEASE_OWNER), renewed while the run
# lasts and released at the end, however it ends. RIGS="n ..." uses those
# rigs as they are instead (the caller holds them).
#
# Steps:
#   1. Every rig is started (up.sh start) and made ready: setup.sh
#      installs the binary and the current scripts (proxy, backend, client),
#      then the backend's slow upstream, a free :443 and the binary's hash
#      are checked. A rig that cannot be made ready is left out.
#   2. The scenarios (all of all.sh's but the soak, by default) are dealt
#      out longest first, each to the rig with the least work so far, from
#      the durations seen in earlier runs (DURATIONS below, minutes).
#   3. Each rig runs its group with all.sh into $OUT/rig<n>; then every
#      group's files are merged into $OUT (each scenario's from its own rig),
#      with groups.json (scenario -> rig), calib.jsonl and status.jsonl, and
#      report.py writes $OUT/scorecard.md.
# STOP=1 deallocates every rig at the end (leased rigs are otherwise left to
# the pool, which deallocates idle ones). PLAIN and WAF are passed to all.sh.
set -uo pipefail
EVAL=$(cd "$(dirname "$0")" && pwd)
PROXIES_DIR=$(cd "$EVAL/../proxies" && pwd)
BIN=${1:?usage: parallel.sh <wafi-gateway binary> [scenario...]}; shift
[ -x "$BIN" ] || { echo "not an executable: $BIN" >&2; exit 2; }
SCENARIOS=("$@")
[ ${#SCENARIOS[@]} -eq 0 ] && SCENARIOS=(slo h2mix scale hol conns resume verdicts blazehttp gotestwaf tuned
  paranoia evasion datasets waffled wafbypass mutation h2spec tls smuggle exhaust backend ops ruleupdate llm websocket h3spec smuggler slowhttp)
OUT=${OUT:-$HOME/wafi-work/reports/eval/parallel-$(date -u +%Y%m%d-%H%M)}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
LEASE=${LEASE:-$(cd "$EVAL/../../ci" && pwd)/rig-lease.sh} LEASE_OWNER=${LEASE_OWNER:-eval-parallel-$$}
LEASED=() JOBS=()
# Waits for this step's jobs only (a bare wait would wait for the renewer).
wait_jobs() { [ ${#JOBS[@]} -eq 0 ] || wait "${JOBS[@]}"; JOBS=(); }
release_all() {
  # The rig groups' process groups (step 3), if any still run.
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

# Minutes each scenario took on one rig, every engine (runs of 2026-12-27/28).
declare -A DURATIONS=([slo]=32 [h2mix]=40 [scale]=10 [hol]=6 [conns]=22 [resume]=8 [verdicts]=6
  [blazehttp]=45 [gotestwaf]=15 [paranoia]=12 [evasion]=12 [h2spec]=3 [tls]=5 [smuggle]=3
  [exhaust]=27 [backend]=13 [ops]=10 [ruleupdate]=3 [llm]=4 [tuned]=30 [datasets]=25 [waffled]=10 [wafbypass]=15 [mutation]=25
  [websocket]=80 [h3spec]=6 [smuggler]=25 [slowhttp]=25 [garden]=45 [guardsets]=40)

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
    ssh -n "$c" "TARGET=10.0.0.${r}0 SECS=20 bench/load.sh calib h1 /1k 256" \
      | jq -c --argjson rig "$r" --arg cpu "$(ssh -n "$p" "lscpu | sed -n 's/^Model name: *//p'")" \
        '{kind: "calib", rig: $rig, cpu: $cpu, rps, p99_us}'
    ssh -n "$p" 'sudo bench-proxy stop < /dev/null > /dev/null'
  ) > "$OUT/.calib-$r" &
  JOBS+=($!)
done
wait_jobs
cat "$OUT"/.calib-* > "$OUT/calib.jsonl"; rm -f "$OUT"/.calib-*
cat "$OUT/calib.jsonl"

# 2. Groups: longest scenario first, to the least loaded rig.
declare -A LOAD GROUP
for r in "${UP[@]}"; do LOAD[$r]=0 GROUP[$r]=; done
while read -r _ s; do
  best=
  for r in "${UP[@]}"; do
    if [ -z "$best" ] || [ "${LOAD[$r]}" -lt "${LOAD[$best]}" ]; then best=$r; fi
  done
  LOAD[$best]=$(( ${LOAD[$best]} + ${DURATIONS[$s]:-10} ))
  GROUP[$best]="${GROUP[$best]} $s"
done < <(for s in "${SCENARIOS[@]}"; do echo "${DURATIONS[$s]:-10} $s"; done | sort -rn)
for r in "${UP[@]}"; do echo "rig $r (about ${LOAD[$r]} min):${GROUP[$r]}"; done

# 3. Every group at once, then the merge and one scorecard.
echo "== running $(date -u +%T)"
for r in "${UP[@]}"; do
  [ -n "${GROUP[$r]}" ] || continue
  # shellcheck disable=SC2086
  # Each group in a process group of its own (setsid), recorded, so that
  # however this run ends its scenarios end with it: killing all.sh alone
  # left its scenario scripts running.
  ( RIG=$r OUT="$OUT/rig$r" bash -c 'echo $$ > "$1"; shift; exec setsid "$@"' _ "$OUT/.pgid-$r" "$EVAL/all.sh" ${GROUP[$r]} \
      > "$OUT/rig$r.log" 2>&1; echo "rig $r done (exit $?) $(date -u +%T)" ) &
  JOBS+=($!)
done
wait_jobs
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
named=()
for r in "${UP[@]}"; do for s in ${GROUP[$r]}; do named+=(--argjson "$s" "$r"); done; done
jq -n '$ARGS.named' "${named[@]}" > "$OUT/groups.json"
python3 -I "$EVAL/report.py" "$OUT" > "$OUT/scorecard.md"
echo "scorecard: $OUT/scorecard.md"
if [ "${STOP:-}" = 1 ]; then
  for r in "${UP[@]}"; do RIG=$r "$PROXIES_DIR/up.sh" stop > /dev/null & JOBS+=($!); done
  wait_jobs
  echo "rigs ${UP[*]} deallocated"
fi
! grep -q '"status":"failed"' "$OUT/status.jsonl" 2>/dev/null
