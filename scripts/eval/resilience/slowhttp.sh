#!/usr/bin/env bash
# R6 (docs/benchmarks/evaluation.md): slowhttptest's four attacks against each proxy,
# legitimate traffic beside each (load.sh probe: GET /1k at RATE requests/s,
# a new connection each), the proxy machine sampled, as exhaust.sh does:
#   slow-headers  -H: CONNS connections sending headers a line every 10 s
#                 (slowloris)
#   slow-body     -B: CONNS connections announcing an 8 KiB body and sending
#                 it a few bytes every 10 s (R-U-Dead-Yet)
#   range         -R: 1,000 connections asking /16k with 2,000 overlapping
#                 byte ranges each (the "Apache Killer", CVE-2011-3192)
#   slow-read     -X: CONNS connections reading /16k a few bytes at a time
# slowhttptest's own last sample says how many attack connections were still
# open (pending/connected) or closed by the proxy at the end, and its
# per-second samples when half and 99% of them had been closed (null: not
# within the window). slowhttptest ends a test early once no connection is
# left, so a run that ended before the window (ended_s) had all of them
# closed a second later at the latest, whatever its last sample still
# counts. One JSON line per run in $OUT/slowhttp.jsonl, the per-second CSV
# in $OUT/slowhttp/. The window has to pass every engine's
# header, body and send deadlines for their closing behaviour to show: 150 s
# by default (WaFi 10 s headers, 30 s body, 60 s send; nginx 60 s).
#
#   [OUT=dir] slowhttp.sh [engine...]   (default: every plain engine)
#
# ATTACKS (all four), CONNS (8000), RATE (100), SECS (150).
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
RATE=${RATE:-100} SECS=${SECS:-150} CONNS=${CONNS:-8000}
validate_uint "$RATE" RATE
validate_uint "$SECS" SECS
validate_uint "$CONNS" CONNS
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${PLAIN_ENGINES[@]}")
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
read -r -a ATTACK_LIST <<< "${ATTACKS:-slow-headers slow-body range slow-read}"
rig_ready
push_client
ssh -n "$CLIENT" 'command -v slowhttptest > /dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq slowhttptest > /dev/null'
CPUS=$(ssh -n "$PROXY" nproc)
LEN=$((SECS + 12))
mkdir -p "$OUT/slowhttp"
for engine in "${ENGINES[@]}"; do
  for attack in "${ATTACK_LIST[@]}"; do
    case $attack in
      slow-headers) args=(-H -c "$CONNS" -r 1000 -i 10 -s 8192 -t GET -u "https://$TARGET/1k") ;;
      slow-body) args=(-B -c "$CONNS" -r 1000 -i 10 -s 8192 -t POST -u "https://$TARGET/submit") ;;
      range) args=(-R -c 1000 -r 500 -a 10 -b 3000 -t GET -u "https://$TARGET/16k") ;;
      slow-read) args=(-X -c "$CONNS" -r 1000 -w 512 -y 1024 -n 5 -z 32 -k 3 -u "https://$TARGET/16k") ;;
      *) echo "unknown attack: $attack" >&2; exit 2 ;;
    esac
    use_proxy "$engine"
    printf -v cmd 'ulimit -n 1000000; d=$(mktemp -d); trap '\''rm -rf -- "$d"'\'' EXIT; slowhttptest %s -l %q -p 3 -g -o "$d/s" > /dev/null 2>&1; cat "$d/s.csv"' \
      "$(printf '%q ' "${args[@]}")" "$LEN"
    sample_start $((SECS + 10)) "$OUT/.samples"
    ssh -n "$CLIENT" "$cmd" > "$OUT/.attack" 2> /dev/null &
    attacker=$!
    sleep 8
    printf -v legit_cmd 'TARGET=%q SECS=%q bench/load.sh legit probe /1k %q' "$TARGET" "$SECS" "$RATE"
    legit=$(ssh -n "$CLIENT" "$legit_cmd")
    wait "$attacker"
    stats=$(sample_stats "$OUT/.samples" 9 $((SECS + 8)))
    # slowhttptest's CSV: seconds, closed, pending, connected, service available.
    cp "$OUT/.attack" "$OUT/slowhttp/$engine-$attack.csv"
    n=$CONNS; [ "$attack" != range ] || n=1000
    a=$(awk -F, -v n="$n" -v secs="$SECS" 'NF >= 5 && $1 ~ /^[0-9]+$/ {
          if (h == "" && $2 >= n / 2) h = $1; if (f == "" && $2 >= n * 0.99) f = $1
          c = $2; p = $3; k = $4; v = $5; s = $1; seen = 1 }
        END { if (f == "" && s < secs - 1) f = s + 1
              if (seen) printf "{\"closed\":%d,\"pending\":%d,\"connected\":%d,\"available\":%d,\"half_closed_s\":%s,\"all_closed_s\":%s,\"ended_s\":%d}",
              c, p, k, v, h == "" ? "null" : h, f == "" ? "null" : f, s }' "$OUT/.attack")
    [ -n "$a" ] || a='{}'
    echo "$legit" | jq -c --argjson s "$stats" --argjson a "$a" --arg e "$engine" --arg at "$attack" \
      '{kind: "slowhttp", engine: $e, attack: $at, legit_rps: .rps, legit_p99_us: .p99_us,
        legit_failed: (.errors + .non2xx), attacker: $a} + $s' \
      | tee -a "$OUT/slowhttp.jsonl" | jq -c '{engine, attack, legit_rps, legit_p99_us, legit_failed, attacker, cpu_pct, rss_peak_kib}'
  done
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
