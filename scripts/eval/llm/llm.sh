#!/usr/bin/env bash
# L1 (docs/benchmarks/evaluation.md): streamed LLM completions through wafi-gateway (no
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
#   [OUT=dir] llm.sh <wafi-mock-llm binary>
#
# STREAMS ("100 1000 2000"), SECS (30), TTFT_MS (50), TPS (200).
# The rig's client (16 vCPUs of Python) and mock (8 vCPUs) carry about 1,500
# streams at 200 tokens a second before they saturate themselves (issue #121):
# each direct row says how its completions a stream compare with the first
# direct row's (rig_rate), and rig_saturated when below 0.9, which makes that
# stream count's gateway row a measure of the rig, not the gateway. The mock
# is checked (and restarted) before each run; failures are counted by cause;
# backend_completions is each mock's share of the run's completions.
# MOCKS (2): mock instances, each on its own port.
# LLM_EXTRA: TOML appended to the gateway's configuration (classifier.sh
# turns the prompt classifier on with it); LLM_KEYS: top-level LLM keys put
# before the tables (e.g. "stream_coalesce_ms = 10"); UNIQUE=1 gives every prompt its
# own text (no classifier cache hits); KIND labels the result lines ("llm").
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
MOCK=${1:-}
[ -n "$MOCK" ] && [ -f "$MOCK" ] || { echo "usage: llm.sh <wafi-mock-llm binary>" >&2; exit 2; }
STREAMS=${STREAMS:-100 1000 2000} SECS=${SECS:-30} TTFT_MS=${TTFT_MS:-50} TPS=${TPS:-200}
validate_uint "$SECS" SECS
validate_uint "$TTFT_MS" TTFT_MS
validate_uint "$TPS" TPS
for n in $STREAMS; do validate_uint "$n" STREAMS; done
UNIQUE=${UNIQUE:-0} KIND=${KIND:-llm} LLM_EXTRA=${LLM_EXTRA:-} LLM_KEYS=${LLM_KEYS:-}
[[ "$UNIQUE" =~ ^[01]$ ]] || { echo "invalid UNIQUE: $UNIQUE" >&2; exit 2; }
validate_name "$KIND" KIND
rig_ready
push_client
# MOCKS mock instances (2), on ports 8000, 8001, ...: one wafi-http server
# takes at most 4,096 connections and resets the rest (at 4,000 direct streams
# 227,452 resets). The gateway's pool lists them all; the direct clients
# spread over them. The units are stopped first: a running binary cannot be
# overwritten.
MOCKS=${MOCKS:-2}
validate_uint "$MOCKS" MOCKS
mock_units=$(for i in $(seq 0 $((MOCKS - 1))); do printf 'bench-mock-llm-%d ' "$i"; done)
ssh -n "$BACKEND" "sudo systemctl stop bench-mock-llm $mock_units 2> /dev/null; true"
scp -q "$MOCK" "$BACKEND:wafi-mock-llm" || { echo "could not copy the mock" >&2; exit 1; }
mock_cmd= backends=
for i in $(seq 0 $((MOCKS - 1))); do
  printf -v one 'sudo systemctl is-active --quiet bench-mock-llm-%d || sudo systemd-run --quiet --unit=bench-mock-llm-%d --collect -p LimitNOFILE=1000000 "$HOME/wafi-mock-llm" --listen 0.0.0.0:%d --model mock --ttft-ms %q --tokens-per-second %q --default-max-tokens 64 --max-running 1000000; ' \
    "$i" "$i" $((8000 + i)) "$TTFT_MS" "$TPS"
  mock_cmd+=$one
  backends+="${backends:+, }\"http://$BACKEND_IP:$((8000 + i))\""
done
# Each unit started, then listening (until then the clients were refused).
mock_ready() {
  ssh -n "$BACKEND" "$mock_cmd"
  local cmd
  printf -v cmd 'for i in $(seq 0 %d); do for _ in $(seq 50); do (exec 3<> /dev/tcp/127.0.0.1/$((8000 + i))) 2> /dev/null && break; sleep 0.1; done; done' $((MOCKS - 1))
  ssh -n "$BACKEND" "$cmd"
}
mock_ready
# A mock that died (once, 862,152 direct failures at 4,000 streams) is
# started again before the next run, and said so.
mock_alive() {
  ssh -n "$BACKEND" "for u in $mock_units; do sudo systemctl is-active --quiet \$u || exit 1; done" && return
  echo "a mock LLM was down: restarting it" >&2
  mock_ready
}
# The gateway's LLM configuration, and a key for the client.
printf -v toml_snippet '[[pools]]\nname = "mock"\nbackends = [%s]\n[[models]]\nname = "chat"\ntargets = [{ pool = "mock" }]\n%s\n' "$backends" "$LLM_EXTRA"
# LLM_KEYS go first, before any table.
printf -v llm_cfg_cmd '{ printf '\''%%s\\n'\'' %q; sudo sed -n '\''1,/^\[\[sites\]\]/p'\'' /etc/bench/wafi.toml | grep -v '\''^\[\[sites\]\]'\''; } | sudo tee /etc/bench/wafi-llm.toml > /dev/null
printf '\''%%s'\'' %q | sudo tee -a /etc/bench/wafi-llm.toml > /dev/null
sudo wafi-gateway check --config /etc/bench/wafi-llm.toml > /dev/null || exit 1
sudo wafi-gateway keys --file /etc/bench/keys.json create --name "eval-$RANDOM" --rpm 1000000000 --tpm 1000000000000 --max-concurrency 1000000 2> /dev/null | awk '\''/^secret:/ { print $2 }'\''' \
  "$LLM_KEYS" "$toml_snippet"
key=$(ssh -n "$PROXY" "$llm_cfg_cmd")
[[ "$key" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "invalid API key" >&2; exit 1; }
use_proxy wafi-llm
CPUS=$(ssh -n "$PROXY" nproc)
validate_uint "$CPUS" CPUS
# Completions each mock has served (its /metrics), for the split between them.
mock_completed() {
  ssh -n "$BACKEND" "for i in \$(seq 0 $((MOCKS - 1))); do curl -s http://127.0.0.1:\$((8000 + i))/metrics | awk '/^wafi_mock_completed_total /{print \$2}'; done" \
    | jq -sc .
}
base_rate=
for n in $STREAMS; do
  for path in direct gateway; do
    mock_alive
    # The streams spread over client processes (one per 50 streams, up to 16):
    # a single Python process cannot decrypt and parse thousands of TLS
    # streams' events. Combined: sums, the median p50 and the highest p99/max.
    procs=$(( (n + 49) / 50 )); [ "$procs" -gt 16 ] && procs=16
    each=$(( n / procs ))
    served=$(mock_completed)
    sample_start $((SECS + 2)) "$OUT/.samples"
    if [ "$path" = direct ]; then
      printf -v client_cmd 'export WAFI_LLM_UNIQUE=%q; ulimit -n 1000000; for i in $(seq %q); do python3 -I eval/llm.py %q $((8000 + i %% %q)) 0 %q %q - mock < /dev/null & done; wait' \
        "$UNIQUE" "$procs" "$BACKEND_IP" "$MOCKS" "$each" "$SECS"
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
           gap_p99_ms: (map(.gap_p99_ms // empty) | max), gap_max_ms: (map(.gap_max_ms // empty) | max),
           errors: (map(.errors // {} | to_entries[]) | group_by(.key) | map({key: .[0].key, value: (map(.value) | add)}) | from_entries)}
          | . + {tokens_per_s: (.completions * 64 / .seconds | floor)}')
    # Completions a stream a second, against the first direct row's.
    rate=$(echo "$m" | jq '.completions / .streams / .seconds')
    if [ "$path" = direct ]; then
      [ -n "$base_rate" ] || base_rate=$rate
      m=$(echo "$m" | jq -c --argjson b "$base_rate" '(.completions / .streams / .seconds / $b * 1000 | round / 1000) as $r
        | . + {rig_rate: $r, rig_saturated: ($r < 0.9)}')
    fi
    stats=$(sample_stats "$OUT/.samples" 3 $((SECS + 1)))
    # Each mock's share of the completions of this run.
    m=$(echo "$m" | jq -c --argjson a "${served:-[]}" --argjson b "$(mock_completed)" \
      '. + {backend_completions: [range(0; $b | length) as $i | $b[$i] - ($a[$i] // 0)]}')
    echo "$m" | jq -c --arg p "$path" --arg kind "$KIND" --argjson s "$stats" --argjson cpus "$CPUS" \
      '. + {kind: $kind, path: $p, engine: "wafi"} + (if $p == "gateway" then $s + {cpu_cores: ($s.cpu_pct / 100 * $cpus)} else {} end)
       | if .cpu_cores and .tokens_per_s > 0 then . + {cpu_us_per_token: (.cpu_cores * 1e6 / .tokens_per_s * 10 | round / 10)} else . end' \
      | tee -a "$OUT/$KIND.jsonl" | jq -c '{path, streams, completions, failed, errors, ttft_p50_ms, ttft_p99_ms, gap_p99_ms, cpu_cores, cpu_us_per_token, rig_rate, rss_peak_kib, backend_completions}'
  done
done
ssh -n "$BACKEND" "sudo systemctl stop $mock_units"
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
