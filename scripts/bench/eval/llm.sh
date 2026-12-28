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
# LLM_EXTRA: TOML appended to the gateway's configuration (classifier.sh
# turns the prompt classifier on with it); UNIQUE=1 gives every prompt its
# own text (no classifier cache hits); KIND labels the result lines ("llm").
set -uo pipefail
source "$(dirname "$0")/env.sh"
MOCK=${1:-}
[ -n "$MOCK" ] && [ -f "$MOCK" ] || { echo "usage: llm.sh <wafi-mock-llm binary>" >&2; exit 2; }
STREAMS=${STREAMS:-100 1000 4000} SECS=${SECS:-30} TTFT_MS=${TTFT_MS:-50} TPS=${TPS:-200}
validate_uint "$SECS" SECS
validate_uint "$TTFT_MS" TTFT_MS
validate_uint "$TPS" TPS
for n in $STREAMS; do validate_uint "$n" STREAMS; done
UNIQUE=${UNIQUE:-0} KIND=${KIND:-llm} LLM_EXTRA=${LLM_EXTRA:-}
[[ "$UNIQUE" =~ ^[01]$ ]] || { echo "invalid UNIQUE: $UNIQUE" >&2; exit 2; }
validate_name "$KIND" KIND
rig_up
push_client
scp -q "$MOCK" "$BACKEND:wafi-mock-llm"
printf -v mock_cmd 'sudo systemctl stop bench-mock-llm 2> /dev/null; sudo systemd-run --quiet --unit=bench-mock-llm --collect -p LimitNOFILE=1000000 "$HOME/wafi-mock-llm" --listen 0.0.0.0:8000 --model mock --ttft-ms %q --tokens-per-second %q --default-max-tokens 64 --max-running 1000000' \
  "$TTFT_MS" "$TPS"
ssh -n "$BACKEND" "$mock_cmd"
# The gateway's LLM configuration, and a key for the client.
printf -v toml_snippet '[[pools]]\nname = "mock"\nbackends = ["http://%s:8000"]\n[[models]]\nname = "chat"\ntargets = [{ pool = "mock" }]\n%s\n' "$BACKEND_IP" "$LLM_EXTRA"
printf -v llm_cfg_cmd 'sudo sed -n '\''1,/^\[\[sites\]\]/p'\'' /etc/bench/wafi.toml | grep -v '\''^\[\[sites\]\]'\'' | sudo tee /etc/bench/wafi-llm.toml > /dev/null
printf '\''%%s'\'' %q | sudo tee -a /etc/bench/wafi-llm.toml > /dev/null
sudo wafi-gateway check --config /etc/bench/wafi-llm.toml > /dev/null
sudo wafi-gateway keys --file /etc/bench/keys.json create --name "eval-$RANDOM" --rpm 1000000000 --tpm 1000000000000 --max-concurrency 1000000 2> /dev/null | awk '\''/^secret:/ { print $2 }'\''' \
  "$toml_snippet"
key=$(ssh -n "$PROXY" "$llm_cfg_cmd")
[[ "$key" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "invalid API key" >&2; exit 1; }
use_proxy wafi-llm
CPUS=$(ssh -n "$PROXY" nproc)
validate_uint "$CPUS" CPUS
for n in $STREAMS; do
  for path in direct gateway; do
    # The streams spread over client processes (one per 50 streams, up to 16):
    # a single Python process cannot decrypt and parse thousands of TLS
    # streams' events. Combined: sums, the median p50 and the highest p99/max.
    procs=$(( (n + 49) / 50 )); [ "$procs" -gt 16 ] && procs=16
    each=$(( n / procs ))
    sample_start $((SECS + 2)) "$OUT/.samples"
    if [ "$path" = direct ]; then
      printf -v client_cmd 'export WAFI_LLM_UNIQUE=%q; ulimit -n 1000000; for i in $(seq %q); do python3 -I eval/llm.py %q 8000 0 %q %q - mock < /dev/null & done; wait' \
        "$UNIQUE" "$procs" "$BACKEND_IP" "$each" "$SECS"
      raw=$(ssh -n "$CLIENT" "$client_cmd")
    else
      printf -v client_cmd 'IFS= read -r WAFI_LLM_KEY; export WAFI_LLM_KEY WAFI_LLM_UNIQUE=%q; ulimit -n 1000000; for i in $(seq %q); do python3 -I eval/llm.py %q 443 1 %q %q - < /dev/null & done; wait' \
        "$UNIQUE" "$procs" "$TARGET" "$each" "$SECS"
      raw=$(printf '%s\n' "$key" | ssh "$CLIENT" "$client_cmd")
    fi
    m=$(printf '%s\n' "$raw" \
      | jq -sc --argjson n "$n" 'def med: sort | .[length / 2 | floor];
          {streams: $n, seconds: .[0].seconds, processes: length,
           completions: (map(.completions) | add), failed: (map(.failed) | add),
           ttft_p50_ms: (map(.ttft_p50_ms // empty) | med), ttft_p99_ms: (map(.ttft_p99_ms // empty) | max),
           ttft_max_ms: (map(.ttft_max_ms // empty) | max), gap_p50_ms: (map(.gap_p50_ms // empty) | med),
           gap_p99_ms: (map(.gap_p99_ms // empty) | max), gap_max_ms: (map(.gap_max_ms // empty) | max)}')
    stats=$(sample_stats "$OUT/.samples" 3 $((SECS + 1)))
    echo "$m" | jq -c --arg p "$path" --arg kind "$KIND" --argjson s "$stats" --argjson cpus "$CPUS" \
      '. + {kind: $kind, path: $p, engine: "wafi"} + (if $p == "gateway" then $s + {cpu_cores: ($s.cpu_pct / 100 * $cpus)} else {} end)' \
      | tee -a "$OUT/$KIND.jsonl" | jq -c '{path, streams, completions, failed, ttft_p50_ms, ttft_p99_ms, gap_p99_ms, cpu_pct, rss_peak_kib}'
  done
done
ssh -n "$BACKEND" 'sudo systemctl stop bench-mock-llm'
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
