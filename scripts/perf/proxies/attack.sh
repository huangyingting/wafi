#!/usr/bin/env bash
# Attack resilience (README.md): each proxy under one attack at a time from
# the client, while legitimate traffic (load.sh probe: 1,000 requests/s, a
# new TCP+TLS connection each) asks for /1k. What counts is whether the
# legitimate requests are still served, and how fast; besides, the attack's
# own counters (h2attack: did the server cut it off?) and the proxy machine's
# CPU and memory over the run. One JSON line a run, appended to <out>.
#
#   RIG=<n> attack.sh <out.jsonl> [proxy...]     (ATTACKS to pick some)
#
# Attacks (ATTACK_SECS, 40 s; the probe runs from second 5 to 5 before the end):
#   none          the probe alone (the baseline)
#   flood         HTTP/1.1 keep-alive at full speed (wrk, 256 connections)
#   tls-flood     a new TLS handshake a request at full speed (512)
#   slowloris     20,000 connections sending headers slowly (slowhttptest)
#   slow-post     20,000 connections sending a body slowly (slowhttptest)
#   rapid-reset continuation hpack ping settings
#                 HTTP/2 abuse (h2attack, 16 connections)
# SMOKE=1: ATTACK_SECS 12 and the attacks none flood slowloris rapid-reset
# (one of each tool), to prove the script works, not to measure.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1; shift
RIG=${RIG:-2}
[[ "$RIG" =~ ^[0-9]+$ ]] || { echo "invalid RIG: $RIG" >&2; exit 2; }
[ "${SMOKE:-}" = 1 ] && : "${ATTACK_SECS:=12}" "${ATTACKS:=none flood slowloris rapid-reset}"
D=${ATTACK_SECS:-40}
[[ "$D" =~ ^[0-9]+$ ]] && [ "$D" -ge 12 ] || { echo "invalid ATTACK_SECS (12 or more): $D" >&2; exit 2; }
PROXY=azureuser@10.0.0.${RIG}0 CLIENT=azureuser@10.0.0.${RIG}1 TARGET=10.0.0.${RIG}0
PROXIES=("$@"); [ ${#PROXIES[@]} -eq 0 ] && PROXIES=(wafi nginx haproxy envoy caddy)
read -r -a ATTACKS <<< "${ATTACKS:-none flood tls-flood slowloris slow-post rapid-reset continuation hpack ping settings}"
for proxy in "${PROXIES[@]}"; do
  [[ "$proxy" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "invalid proxy: $proxy" >&2; exit 2; }
done
for attack in "${ATTACKS[@]}"; do
  [[ "$attack" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "invalid attack: $attack" >&2; exit 2; }
done
H2ATTACK=${H2ATTACK:-$HOME/wafi-work/tools/h2attack}
[ -x "$H2ATTACK" ] || (cd "$HERE/h2attack" && CGO_ENABLED=0 go build -o "$H2ATTACK" .)
CPUS=$(ssh -n "$PROXY" nproc)

ssh -n "$CLIENT" 'command -v slowhttptest > /dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq slowhttptest > /dev/null'
scp -q "$HERE/load.sh" "$H2ATTACK" "$CLIENT:bench/"
scp -q "$HERE/sample.sh" "$PROXY:bench/"

attacker() { # the attack's command line on the client (D seconds)
  local url="https://$TARGET/"
  case $1 in
    none) echo "sleep $D" ;;
    flood) printf "wrk -t8 -c256 -d%ss -H 'Host: bench.test' %q > /dev/null; echo '{}'" "$D" "${url}1k" ;;
    tls-flood) printf "wrk -t8 -c512 -d%ss -H 'Host: bench.test' -H 'Connection: close' %q > /dev/null; echo '{}'" "$D" "${url}1k" ;;
    # (slowhttptest's statistics: the last line of its CSV, "seconds,closed,
    # pending,connected,service available".)
    slowloris) printf 'd=$(mktemp -d); trap '\''rm -rf "$d"'\'' EXIT; slowhttptest -H -c 20000 -r 2000 -i 10 -s 8192 -l %q -u %q -x 24 -p 3 -g -o "$d/sl" > /dev/null 2>&1; tail -1 "$d/sl.csv"' "$D" "$url" ;;
    slow-post) printf 'd=$(mktemp -d); trap '\''rm -rf "$d"'\'' EXIT; slowhttptest -B -c 20000 -r 2000 -i 10 -s 1000000 -l %q -u %q -x 24 -p 3 -g -o "$d/sp" > /dev/null 2>&1; tail -1 "$d/sp.csv"' "$D" "$url" ;;
    *) printf 'bench/h2attack -mode %q -target %q -c 16 -d %qs' "$1" "$TARGET:443" "$D" ;;
  esac
}

WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT

for proxy in "${PROXIES[@]}"; do
  for attack in "${ATTACKS[@]}"; do
    ssh -n "$PROXY" "$(printf 'sudo bench-proxy %q < /dev/null' "$proxy")" | tail -1
    sleep 2
    samples=$(mktemp "$WORK_DIR/samples.XXXXXX") attack_out=$(mktemp "$WORK_DIR/attack.XXXXXX")
    ssh -n "$PROXY" "bench/sample.sh $((D + 2))" > "$samples" &
    ssh -n "$CLIENT" "ulimit -n 1000000; $(attacker "$attack")" > "$attack_out" 2> /dev/null &
    sleep 5
    probe=$(ssh -n "$CLIENT" "$(printf 'TARGET=%q SECS=%q bench/load.sh %q probe /1k 1000' "$TARGET" "$((D - 10))" "$proxy")")
    wait
    stats=$(awk -v to=$((D - 5)) 'NR >= 6 && NR <= to { u += $1; s += $2; q += $3; i += $4; n++ }
      { if ($5 > peak) peak = $5 }
      END { if (!n) n = 1; printf "{\"usr_pct\":%.1f,\"sys_pct\":%.1f,\"soft_pct\":%.1f,\"cpu_pct\":%.1f,\"rss_peak_kib\":%d}",
            u / n, s / n, q / n, 100 - i / n, peak }' "$samples")
    a=$(tail -1 "$attack_out")
    case $attack in
      slowloris|slow-post) a=$(echo "$a" | awk -F, '{ printf "{\"closed\":%d,\"pending\":%d,\"connected\":%d}", $2, $3, $4 }') ;;
    esac
    echo "$a" | jq -e . > /dev/null 2>&1 || a='{}'
    echo "$probe" | jq -c --argjson s "$stats" --argjson a "$a" --arg proxy "$proxy" --arg attack "$attack" \
      --argjson rig "$RIG" --argjson cpus "$CPUS" \
      '{proxy: $proxy, attack: $attack, rig: $rig, cpus: $cpus, legit: ., attacker: $a} + $s' | tee -a "$OUT"
    rm -f "$samples" "$attack_out"
  done
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
