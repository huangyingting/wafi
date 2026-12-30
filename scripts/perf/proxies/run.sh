#!/usr/bin/env bash
# The proxy comparison (README.md): proxies x workloads, from the client,
# with the proxy machine sampled each second over the same run: the CPU
# split (user, system, softirq) and the proxies' resident memory (peak).
# One JSON line a measurement, appended to <out>.
#
#   RIG=<n> run.sh <out.jsonl> <category> [proxy...]
#
# RIG (2 by default) picks the rig: its proxy, client and backend at
# 10.0.0.<RIG>0, <RIG>1, <RIG>2. Every proxy of one comparison runs on one
# rig (rigs are different hosts).
#
# Categories (each lists its workloads below):
#   plain    HTTP/1.1, new TLS connections, HTTP/2 (plain proxies)
#   extreme  1 MiB and 16 MiB downloads, 1 MiB uploads, a slow upstream
#            (1 s) under 10,000 connections
#   waf      the WAF requests (the *-waf proxies)
#   wafbig   1 MiB uploads through the WAF (the *-waf proxies): as a multipart
#            file (inspected), and as a raw body (over the WAF's 128 KiB limit
#            for bodies without files: how fast it is refused)
#   wafsize  form and JSON bodies of 1, 8 and 64 KiB through the WAF
#   latency  wrk2 at fixed rates (RATES: requests/s; plain proxies), for
#            the latency at a given load
#   calib    nginx, HTTP/1.1, 1 KiB: the same on every rig, to compare the
#            rigs themselves
# SECS (30) a measurement after WARMUP (5) s of warm-up.
# SMOKE=1: every workload for seconds (SECS 3, WARMUP 1, RATES "1000 2000"),
# to prove the scripts work, not to measure.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1 CATEGORY=$2; shift 2
RIG=${RIG:-2}
[ "${SMOKE:-}" = 1 ] && : "${SECS:=3}" "${WARMUP:=1}" "${RATES:=1000 2000}"
SECS=${SECS:-30} WARMUP=${WARMUP:-5}
[[ "$RIG" =~ ^[0-9]+$ ]] || { echo "invalid RIG: $RIG" >&2; exit 2; }
[[ "$SECS" =~ ^[0-9]+$ ]] || { echo "invalid SECS: $SECS" >&2; exit 2; }
[[ "$WARMUP" =~ ^[1-9][0-9]*$ ]] || { echo "invalid WARMUP: $WARMUP" >&2; exit 2; }
PROXY=azureuser@10.0.0.${RIG}0 CLIENT=azureuser@10.0.0.${RIG}1 TARGET=10.0.0.${RIG}0
CPUS=$(ssh -n "$PROXY" nproc)
MODEL=$(ssh -n "$PROXY" "lscpu | sed -n 's/^Model name: *//p'")
PROXIES=("$@")
plain_proxies=(wafi nginx haproxy envoy caddy)
waf_proxies=(wafi-waf nginx-waf envoy-waf caddy-waf)

case $CATEGORY in
  plain) specs=("h1 /1k 256" "h1 /16k 256" "tls /1k 128" "h2 /1k 64"); default=("${plain_proxies[@]}") ;;
  extreme) specs=("h1 /1m 64" "h1 /16m 16" "upload 1048576 64" "slow 1000 10000"); default=("${plain_proxies[@]}") ;;
  waf) specs=("waf get 256" "waf form 256" "waf json 256" "waf json_2k 256" "waf multipart 256"
              "waf sqli 256" "waf xss 256"); default=("${waf_proxies[@]}") ;;
  wafbig) specs=("mpupload 1048576 32" "upload 1048576 32"); default=("${waf_proxies[@]}") ;;
  wafsize) specs=("form 1024 256" "form 8192 256" "form 65536 64" "json 1024 256" "json 8192 256" "json 65536 64")
           default=("${waf_proxies[@]}") ;;
  latency) specs=(); for r in ${RATES:-10000 30000 60000}; do
             [[ "$r" =~ ^[0-9]+$ ]] || { echo "invalid rate: $r" >&2; exit 2; }
             specs+=("rate /1k $r")
           done
           default=("${plain_proxies[@]}") ;;
  calib) specs=("h1 /1k 256"); default=(nginx) ;;
  *) echo "unknown category $CATEGORY" >&2; exit 2 ;;
esac
[ ${#PROXIES[@]} -eq 0 ] && PROXIES=("${default[@]}")
for proxy in "${PROXIES[@]}"; do
  [[ "$proxy" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "invalid proxy: $proxy" >&2; exit 2; }
done

# The client's and the proxy machine's scripts.
WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT
FIXTURES_DIR="$WORK_DIR/fixtures"
mkdir -p "$FIXTURES_DIR"
python3 -I "$HERE/fixtures.py" "$FIXTURES_DIR" > /dev/null
ssh -n "$CLIENT" 'mkdir -p ~/bench/fixtures'
scp -q "$HERE/load.sh" "$CLIENT:bench/" && scp -q "$FIXTURES_DIR"/*.lua "$CLIENT:bench/fixtures/"
scp -q "$HERE/sample.sh" "$PROXY:bench/"

rss_now() { ssh -n "$PROXY" "ps -eo rss,comm | awk '/wafi-gateway|nginx|haproxy|envoy|caddy/ { s += \$1 } END { print s + 0 }'"; }

measure() { # proxy, idle rss, kind what n
  local proxy=$1 idle=$2 spec=$3 kind what n samples m sample_cmd load_cmd
  read -r kind what n <<< "$spec"
  samples=$(mktemp "$WORK_DIR/samples.XXXXXX")
  sample_cmd=$(printf 'bench/sample.sh %q' "$((SECS + WARMUP + 2))")
  load_cmd=$(printf 'TARGET=%q SECS=%q WARMUP=%q bench/load.sh %q %q %q %q' "$TARGET" "$SECS" "$WARMUP" "$proxy" "$kind" "$what" "$n")
  ssh -n "$PROXY" "$sample_cmd" > "$samples" &
  m=$(ssh -n "$CLIENT" "$load_cmd")
  wait
  # The steady seconds (after the warm-up, before the end): the CPU split's
  # averages; the memory's peak over the whole run.
  # (A run of a few seconds, as the smoke mode's, has no steady part: all of it.)
  local stats from=$((WARMUP + 3)) to=$((SECS + WARMUP - 1))
  [ "$from" -le "$to" ] || from=1
  stats=$(awk -v from="$from" -v to="$to" '
    NR >= from && NR <= to { u += $1; s += $2; q += $3; i += $4; n++ }
    { if ($5 > peak) peak = $5 }
    END { if (!n) n = 1; printf "{\"usr_pct\":%.1f,\"sys_pct\":%.1f,\"soft_pct\":%.1f,\"cpu_pct\":%.1f,\"rss_peak_kib\":%d}",
          u / n, s / n, q / n, 100 - i / n, peak }' "$samples")
  rm -f "$samples"
  echo "$m" | jq -c --argjson s "$stats" --arg proxy "$proxy" --arg category "$CATEGORY" \
    --argjson cpus "$CPUS" --argjson idle "$idle" --argjson rig "$RIG" --arg cpu_model "$MODEL" \
    '. + $s + {proxy: $proxy, category: $category, rig: $rig, cpu_model: $cpu_model, rss_idle_kib: $idle,
       cpu_us_per_req: (if .rps > 0 then ($s.cpu_pct / 100 * $cpus * 1000000 / .rps) else null end)}' \
    | tee -a "$OUT"
}

for proxy in "${PROXIES[@]}"; do
  ssh -n "$PROXY" "$(printf 'sudo bench-proxy %q < /dev/null' "$proxy")" | tail -1
  sleep 3
  idle=$(rss_now)
  for spec in "${specs[@]}"; do
    measure "$proxy" "$idle" "$spec"
  done
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
