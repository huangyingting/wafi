#!/usr/bin/env bash
# L1 (docs/evaluation.md): streamed LLM completions through wafi-gateway (no
# other engine here has an LLM gateway to compare with). The backend runs
# wafi-mock-llm (an OpenAI-compatible simulator: TTFT_MS to the first token,
# TPS tokens a second); the gateway publishes it as model "chat" from a
# pool (the pool's name is the model asked upstream, so the mock serves
# "mock"). For each number of concurrent streams, llm.py measures straight to
# the mock and through the gateway (TLS, an API key): what the gateway adds
# to the time to first token and to the gaps between tokens, and the proxy
# machine's CPU and memory per stream. One JSON line per run in
# $OUT/llm.jsonl.
#
#   [RIG=7] [OUT=dir] llm.sh <wafi-mock-llm binary>
#
# STREAMS ("100 1000 4000"), SECS (30), TTFT_MS (50), TPS (200).
set -uo pipefail
source "$(dirname "$0")/env.sh"
MOCK=$1
STREAMS=${STREAMS:-100 1000 4000} SECS=${SECS:-30} TTFT_MS=${TTFT_MS:-50} TPS=${TPS:-200}
rig_up
push_client
scp -q "$MOCK" "$BACKEND:wafi-mock-llm"
ssh -n "$BACKEND" "sudo systemctl stop bench-mock-llm 2> /dev/null
  sudo systemd-run --quiet --unit=bench-mock-llm --collect -p LimitNOFILE=1000000 \$HOME/wafi-mock-llm --listen 0.0.0.0:8000 \
    --model mock --ttft-ms $TTFT_MS --tokens-per-second $TPS --default-max-tokens 64 --max-running 1000000"
# The gateway's LLM configuration, and a key for the client.
key=$(ssh -n "$PROXY" "sudo sed -n '1,/^\[\[sites\]\]/p' /etc/bench/wafi.toml | grep -v '^\[\[sites\]\]' | sudo tee /etc/bench/wafi-llm.toml > /dev/null
  printf '[[pools]]\nname = \"mock\"\nbackends = [\"http://$BACKEND_IP:8000\"]\n[[models]]\nname = \"chat\"\ntargets = [{ pool = \"mock\" }]\n' \
    | sudo tee -a /etc/bench/wafi-llm.toml > /dev/null
  sudo wafi-gateway check --config /etc/bench/wafi-llm.toml > /dev/null
  sudo wafi-gateway keys --file /etc/bench/keys.json create --name eval-\$RANDOM --rpm 1000000000 --tpm 1000000000000 \
    --max-concurrency 1000000 2> /dev/null | awk '/^secret:/ { print \$2 }'")
[ -n "$key" ] || { echo "no API key" >&2; exit 1; }
use_proxy wafi-llm
CPUS=$(ssh -n "$PROXY" nproc)
for n in $STREAMS; do
  for path in direct gateway; do
    # The streams spread over client processes (one per 50 streams, up to 16):
    # a single Python process cannot decrypt and parse thousands of TLS
    # streams' events. Combined: sums, the median p50 and the highest p99/max.
    procs=$(( (n + 49) / 50 )); [ "$procs" -gt 16 ] && procs=16
    each=$(( n / procs ))
    if [ "$path" = direct ]; then args="$BACKEND_IP 8000 0 $each $SECS - mock"; else args="$TARGET 443 1 $each $SECS $key"; fi
    sample_start $((SECS + 2)) "$OUT/.samples"
    m=$(ssh -n "$CLIENT" "ulimit -n 1000000; for i in \$(seq $procs); do python3 -I eval/llm.py $args & done; wait" \
      | jq -sc --argjson n "$n" 'def med: sort | .[length / 2 | floor];
          {streams: $n, seconds: .[0].seconds, processes: length,
           completions: (map(.completions) | add), failed: (map(.failed) | add),
           ttft_p50_ms: (map(.ttft_p50_ms // empty) | med), ttft_p99_ms: (map(.ttft_p99_ms // empty) | max),
           ttft_max_ms: (map(.ttft_max_ms // empty) | max), gap_p50_ms: (map(.gap_p50_ms // empty) | med),
           gap_p99_ms: (map(.gap_p99_ms // empty) | max), gap_max_ms: (map(.gap_max_ms // empty) | max)}')
    stats=$(sample_stats "$OUT/.samples" 3 $((SECS + 1)))
    echo "$m" | jq -c --arg p "$path" --argjson s "$stats" --argjson cpus "$CPUS" \
      '. + {kind: "llm", path: $p, engine: "wafi"} + (if $p == "gateway" then $s + {cpu_cores: ($s.cpu_pct / 100 * $cpus)} else {} end)' \
      | tee -a "$OUT/llm.jsonl" | jq -c '{path, streams, completions, failed, ttft_p50_ms, ttft_p99_ms, gap_p99_ms, cpu_pct, rss_peak_kib}'
  done
done
ssh -n "$BACKEND" 'sudo systemctl stop bench-mock-llm'
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
