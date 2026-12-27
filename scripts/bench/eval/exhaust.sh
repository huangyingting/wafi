#!/usr/bin/env bash
# R2/R4 (docs/evaluation.md): what costly requests do to legitimate users.
# For each engine and attack, legitimate traffic (load.sh probe: GET /1k at
# RATE requests/s, a new connection each) runs while the attack does, and the
# proxy machine is sampled. One JSON line per run in $OUT/exhaust.jsonl: the
# legitimate requests' rate, p99 and failures; the attack's own rate; the
# proxy's CPU; and the CPU it spent per attack request (the amplification).
#
#   [RIG=7] [OUT=dir] exhaust.sh <engine>...     e.g. exhaust.sh wafi-waf nginx-waf
#
# Attacks: the exhaust.py bodies (many-args deep-json many-parts gzip-bomb
# long-arg many-cookies; wrk, 64 connections) for WAF engines; slow-read
# (slowhttptest -X: 8,000 connections reading /16k a few bytes at a time) for
# every engine. ATTACKS picks some. RATE: legitimate requests/s (100).
set -uo pipefail
source "$(dirname "$0")/env.sh"
RATE=${RATE:-100} SECS=${SECS:-30}
rig_up
push_client
ssh -n "$CLIENT" "python3 -I eval/exhaust.py \$HOME/eval/exh > /dev/null
  command -v slowhttptest > /dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq slowhttptest > /dev/null"
CPUS=$(ssh -n "$PROXY" nproc)
for engine in "$@"; do
  attacks=${ATTACKS:-}
  if [ -z "$attacks" ]; then
    case $engine in *-waf|*-acc) attacks="many-args deep-json many-parts gzip-bomb long-arg many-cookies slow-read" ;;
      *) attacks="slow-read" ;; esac
  fi
  for attack in $attacks; do
    use_proxy "$engine"
    case $attack in
      slow-read) cmd="slowhttptest -X -c 8000 -r 1000 -w 512 -y 1024 -n 5 -z 32 -k 3 -l $((SECS + 12)) \
                   -u https://$TARGET/16k -p 3 -g -o /tmp/sr > /dev/null 2>&1; tail -1 /tmp/sr.csv" ;;
      *) cmd="wrk -t8 -c64 -d$((SECS + 10))s -H 'Host: bench.test' -s eval/exh/$attack.lua https://$TARGET/submit | tail -1" ;;
    esac
    sample_start $((SECS + 10)) "$OUT/.samples"
    ssh -n "$CLIENT" "ulimit -n 1000000; $cmd" > "$OUT/.attack" 2> /dev/null &
    attacker=$!
    sleep 5
    legit=$(ssh -n "$CLIENT" "TARGET=$TARGET SECS=$SECS bench/load.sh legit probe /1k $RATE")
    wait "$attacker"
    stats=$(sample_stats "$OUT/.samples" 6 $((SECS + 5)))
    a=$(tail -1 "$OUT/.attack")
    [ "$attack" = slow-read ] && a=$(echo "$a" | awk -F, '{ printf "{\"closed\":%d,\"pending\":%d,\"connected\":%d}", $2, $3, $4 }')
    echo "$a" | jq -e . > /dev/null 2>&1 || a='{}'
    echo "$legit" | jq -c --argjson s "$stats" --argjson a "$a" --arg e "$engine" --arg at "$attack" --argjson cpus "$CPUS" \
      '{kind: "exhaust", engine: $e, attack: $at, legit_rps: .rps, legit_p99_us: .p99_us,
        legit_failed: (.errors + .non2xx), attacker: $a,
        attack_rps: (if $a.requests then ($a.requests / $a.seconds | floor) else null end),
        cpu_us_per_attack: (if $a.requests and $a.requests > 0 then ($s.cpu_pct / 100 * $cpus * 1000000 / ($a.requests / $a.seconds)) else null end)}
        + $s' | tee -a "$OUT/exhaust.jsonl" | jq -c '{engine, attack, legit_rps, legit_p99_us, legit_failed, attack_rps, cpu_pct, rss_peak_kib, cpu_us_per_attack}'
  done
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
