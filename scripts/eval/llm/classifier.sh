#!/usr/bin/env bash
# L2 (docs/benchmarks/evaluation.md): the prompt-injection classifier (wafi-classifier running
# protectai/deberta-v3-base-prompt-injection-v2) on the proxy machine.
# 1. Latency by prompt length (32 to 2,048 tokens; p50 and p99) and prompts a
#    second for one core, at f16 (the default), int8 and bf16 (each where the
#    CPU has instructions for it, f16 elsewhere): wafi-classifier's `latency`
#    example, nothing else running.
# 2. Streamed completions through the gateway with the classifier on (block
#    mode, f16, its default 2 threads and 2 batches at once) and off, every
#    prompt different so its cache cannot answer (llm.sh, UNIQUE=1): what
#    scoring adds to the time to first token, and the completions a second
#    it lets through; then the same at int8.
# Results in $OUT/classifier.jsonl (1) and classifier-{off,on,int8}.jsonl (2).
#
#   RIG=n [OUT=dir] classifier.sh <latency example binary> <wafi-mock-llm binary>
#
# Build the example with `cargo build --release -p wafi-classifier --example
# latency`. The model is fetched on the proxy once (`wafi-gateway guard
# fetch-model`, about 740 MB). STREAMS ("10 50 200"), SECS (20), LENGTHS (the
# prompt lengths of the latency stage: "32 128 512 1024 2048").
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
LAT=${1:-} MOCK=${2:-}
[ -f "$LAT" ] && [ -f "$MOCK" ] || { echo "usage: classifier.sh <latency binary> <wafi-mock-llm binary>" >&2; exit 2; }
# STAGES: latency and/or streams (both by default).
STAGES=${STAGES:-latency streams}
MODEL=/var/lib/wafi/models/prompt-injection
LENGTHS=${LENGTHS:-32 128 512 1024 2048}
for n in $LENGTHS; do validate_uint "$n" LENGTHS; done
rig_up
ssh -n "$PROXY" "sudo test -f $MODEL/model.safetensors || sudo wafi-gateway guard fetch-model --dir $MODEL > /dev/null"
if [[ " $STAGES " == *" latency "* ]]; then
  scp -q "$LAT" "$PROXY:latency"
  ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null > /dev/null 2>&1
    for p in f16 int8 bf16; do sudo ./latency $MODEL \$p 4 $LENGTHS; done" \
    | tee -a "$OUT/classifier.jsonl"
fi
[[ " $STAGES " == *" streams "* ]] || exit 0
export STREAMS=${STREAMS:-10 50 200} SECS=${SECS:-20}
UNIQUE=1 KIND=classifier-off "$EVAL/llm/llm.sh" "$MOCK"
# The classifier is part of the security policy ([defaults.llm]), in a
# file of its own that the configuration names.
POLICY=/etc/bench/llm-policy.toml
printf -v policy '[defaults.llm]\ninput = { injection = "block" }\n[defaults.llm.injection_model]\nmodel_dir = "%s"\n' "$MODEL"
printf '%s' "$policy" | ssh "$PROXY" "sudo tee $POLICY > /dev/null"
printf -v on '[security]\npolicy_file = "%s"\n' "$POLICY"
UNIQUE=1 KIND=classifier-on LLM_EXTRA="$on" "$EVAL/llm/llm.sh" "$MOCK"
# The same at int8 (opt-in; it changes some verdicts near the threshold).
printf '%sprecision = "int8"\n' "$policy" | ssh "$PROXY" "sudo tee $POLICY > /dev/null"
UNIQUE=1 KIND=classifier-int8 LLM_EXTRA="$on" "$EVAL/llm/llm.sh" "$MOCK"
