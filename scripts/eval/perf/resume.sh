#!/usr/bin/env bash
# P4 (docs/benchmarks/evaluation.md): connection churn and TLS 1.3 session resumption.
# For each engine and each client count (WORKERS: "64 512"), connhold
# -churn opens connections back to back for SECS (20), one request each
# (Connection: close): with a full handshake every time, then resuming
# sessions (each client keeps its own tickets, as browsers and SDKs do).
# Recorded: connections a second, the share that really resumed (a server
# that keeps sessions in a small cache stops resuming once more clients
# than it holds come back), and the proxy's CPU a connection for both.
# One JSON line per engine and client count in $OUT/resume.jsonl.
#
#   [RIG=7] [OUT=dir] resume.sh <engine>...
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
SECS=${SECS:-20}
read -r -a WORKERS <<< "${WORKERS:-64 512}"
validate_uint "$SECS" SECS
for w in "${WORKERS[@]}"; do validate_uint "$w" WORKERS; done
for engine in "$@"; do validate_name "$engine" engine; done
rig_up
TOOL=${CONNHOLD:-$HOME/wafi-work/tools/connhold}
[ -x "$TOOL" ] || (cd "$EVAL/perf/connhold" && CGO_ENABLED=0 go build -o "$TOOL" .)
scp -q "$TOOL" "${CLIENT}:connhold"
CPUS=$(ssh -n "$PROXY" nproc)

for engine in "$@"; do
  use_proxy "$engine"
  for w in "${WORKERS[@]}"; do
    declare -A got cpu
    for mode in full resume; do
      sample_start $((SECS + 3)) "$OUT/.samples"
      printf -v cmd 'ulimit -n 1000000; ./connhold -target %q -churn %q -workers %q -secs %q' \
        "$TARGET:443" "$mode" "$w" "$SECS"
      got[$mode]=$(ssh -n "$CLIENT" "$cmd")
      stats=$(sample_stats "$OUT/.samples" 3 $((SECS + 1)))
      cpu[$mode]=$(echo "$stats" | jq --argjson r "$(echo "${got[$mode]}" | jq '.conns_per_s // 0')" --argjson c "$CPUS" \
        'if $r > 0 then (.cpu_pct / 100 * $c * 1000000 / $r | round) else null end')
    done
    jq -cn --arg e "$engine" --argjson w "$w" --argjson full "${got[full]:-{\}}" --argjson res "${got[resume]:-{\}}" \
      --argjson cfull "${cpu[full]:-null}" --argjson cres "${cpu[resume]:-null}" \
      '{kind: "resume", engine: $e, clients: $w, full_per_s: $full.conns_per_s, resumed_per_s: $res.conns_per_s,
        resumed_share: $res.resumed_share, cpu_us_full: $cfull, cpu_us_resumed: $cres,
        failed: (($full.failed // 0) + ($res.failed // 0))}' | tee -a "$OUT/resume.jsonl"
    unset got cpu
  done
done
rm -f "$OUT/.samples"
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
