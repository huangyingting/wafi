# Sourced by the evaluation scripts (docs/evaluation.md): the rig, and
# helpers to drive it.
#   RIG       the rig (scripts/bench/proxies/up.sh; 7 by default)
#   OUT       the run directory (results as JSON lines; created)
# Each script starts the rig if it is deallocated (rigs are deallocated when
# idle: ~/wafi-work/ci/rig-idle.sh).
EVAL=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PROXIES_DIR=$(cd "$EVAL/../proxies" && pwd)
RIG=${RIG:-7}
[[ "$RIG" =~ ^[0-9]+$ ]] && [ "$((10#$RIG))" -ge 1 ] && [ "$((10#$RIG))" -le 25 ] \
  || { echo "invalid RIG: $RIG" >&2; exit 2; }
PROXY=azureuser@10.0.0.${RIG}0 CLIENT=azureuser@10.0.0.${RIG}1 BACKEND=azureuser@10.0.0.${RIG}2
TARGET=10.0.0.${RIG}0 BACKEND_IP=10.0.0.${RIG}2
OUT=${OUT:-$HOME/wafi-work/reports/eval/$(date -u +%Y%m%d)}
mkdir -p "$OUT"

validate_name() {
  [[ "${1:-}" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]] || { echo "invalid ${2:-name}: ${1:-}" >&2; exit 2; }
}

validate_uint() {
  [[ "${1:-}" =~ ^[0-9]+$ ]] && [ "$((10#$1))" -gt 0 ] \
    || { echo "invalid ${2:-number}: ${1:-}" >&2; exit 2; }
}

validate_decimal() {
  [[ "${1:-}" =~ ^[0-9]+([.][0-9]+)?$ ]] && awk -v v="$1" 'BEGIN { exit !(v > 0) }' \
    || { echo "invalid ${2:-number}: ${1:-}" >&2; exit 2; }
}

# Start the rig if it does not answer.
rig_up() {
  ssh -n -o ConnectTimeout=5 -o BatchMode=yes "$PROXY" true 2>/dev/null && return
  echo "rig $RIG is not up: starting it" >&2
  RIG=$RIG "$PROXIES_DIR/up.sh" start >&2
  for h in "$PROXY" "$CLIENT" "$BACKEND"; do
    for _ in $(seq 60); do ssh -n -o ConnectTimeout=5 -o BatchMode=yes "$h" true 2>/dev/null && break; sleep 5; done
  done
}

# Switch the proxy machine to one proxy (bench-proxy: wafi, nginx-waf, ...).
use_proxy() {
  validate_name "${1:-}" proxy
  local cmd
  printf -v cmd 'sudo bench-proxy %q < /dev/null' "$1"
  ssh -n "$PROXY" "$cmd" | tail -1
  sleep 2
}

# Copy the evaluation and load scripts to the client.
push_client() {
  ssh -n "$CLIENT" 'mkdir -p ~/bench ~/eval'
  scp -q "$PROXIES_DIR/load.sh" "$CLIENT:bench/"
  scp -q -r "$EVAL"/*.py "$EVAL"/*.lua "$CLIENT:eval/" 2>/dev/null || true
}

# CPU and memory of the proxy machine over a run: start, then collect.
sample_start() {
  validate_uint "${1:-}" "sample duration"
  scp -q "$PROXIES_DIR/sample.sh" "$PROXY:bench/"
  local cmd
  printf -v cmd 'bench/sample.sh %q' "$1"
  ssh -n "$PROXY" "$cmd" > "$2" &
  SAMPLER=$!
}
sample_stats() { # samples file, first and last second to average
  wait "$SAMPLER" 2>/dev/null
  # (Only well-formed lines: five numbers, idle at most 100. A short mpstat
  # line once put the memory column in the idle one.)
  awk -v from="${2:-3}" -v to="${3:-1000000}" '
    NF != 5 || $4 > 100 || $4 < 0 { next }
    NR >= from && NR <= to { u += $1; s += $2; q += $3; i += $4; n++ }
    { if ($5 > peak) peak = $5 }
    END { if (!n) n = 1; printf "{\"usr_pct\":%.1f,\"sys_pct\":%.1f,\"soft_pct\":%.1f,\"cpu_pct\":%.1f,\"rss_peak_kib\":%d}",
          u / n, s / n, q / n, 100 - i / n, peak }' "$1"
}

# The engines with a WAF, and without.
WAF_ENGINES=(wafi-waf nginx-waf envoy-waf caddy-waf)
PLAIN_ENGINES=(wafi nginx haproxy envoy caddy)
