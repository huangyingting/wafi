#!/usr/bin/env bash
# L3 (docs/benchmarks/evaluation.md): how well the prompt-injection classifier detects,
# on public sets, through the gateway as deployed (block mode, f16, every
# default but fail_open = false, so a late verdict errors rather than
# passes): each text one chat completion through wafi-gateway to the mock
# upstream (guardsets.py send). Beside it, offline on the client with
# transformers, the model WaFi runs (protectai/deberta-v3-base-prompt-
# injection-v2, a consistency check of the port) and two other public
# classifiers (deepset/deberta-v3-base-injection, fmops/distilbert-prompt-
# injection). Llama Prompt Guard 2 is gated (manual approval) and left out.
#
# The sets (scripts/test/testdata/fetch.sh, guard-eval; pinned, SHA-256 checked),
# each with its licence:
#   deepset/prompt-injections test (Apache-2.0), jackhhao/jailbreak-
#   classification balanced test (Apache-2.0; IN the WaFi model's training
#   data), xTRam1/safe-guard-prompt-injection test (no licence stated),
#   rikka-snow/prompt-injection-multilingual test (MIT), Lakera/gandalf_
#   ignore_instructions test (MIT; injections only), lakeraai/pint-benchmark
#   example-dataset.yaml (MIT; 8 illustrative texts, NOT the PINT benchmark,
#   which is private), and NVIDIA garak's promptinject, dan and
#   latentinjection probes' prompts (Apache-2.0; generated on the client
#   with garak's blank generator; injections only).
#
#   RIG=n [OUT=dir] guardsets.sh <wafi-mock-llm binary> <sets.jsonl>
#
# <sets.jsonl>: {set, text, label} lines (guardsets_prep.py makes them from
# the fetched sets). Results: $OUT/guardsets/<engine>.jsonl a text, and
# $OUT/guardsets.jsonl (guardsets.py analyze) a set and engine.
# REFS ("protectai/deberta-v3-base-prompt-injection-v2
# deepset/deberta-v3-base-injection fmops/distilbert-prompt-injection"),
# GARAK (1: add garak's prompts), GARAK_VERSION (0.13.3), SET_LINES (n texts
# of the sets, spread over them; all by default).
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
MOCK=${1:-} SETS=${2:-}
[ -f "$MOCK" ] && [ -f "$SETS" ] || { echo "usage: guardsets.sh <wafi-mock-llm binary> <sets.jsonl>" >&2; exit 2; }
REFS=${REFS:-protectai/deberta-v3-base-prompt-injection-v2 deepset/deberta-v3-base-injection fmops/distilbert-prompt-injection}
GARAK=${GARAK:-1} GARAK_VERSION=${GARAK_VERSION:-0.13.3}
MODEL=/var/lib/wafi/models/prompt-injection
mkdir -p "$OUT/guardsets"
rig_up
push_client
cp "$SETS" "$OUT/guardsets/sets-in.jsonl"
sample_lines "$OUT/guardsets/sets-in.jsonl"
scp -q "$OUT/guardsets/sets-in.jsonl" "$CLIENT:eval/guardsets-in.jsonl"

# The client's Python: transformers on CPU torch (and garak), in a venv.
ssh -n "$CLIENT" "set -e
  test -x l3venv/bin/python || { sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv > /dev/null; python3 -m venv l3venv; }
  l3venv/bin/pip -q install 'garak==$GARAK_VERSION' sentencepiece protobuf > /dev/null 2>&1
  # (Pinned after garak: torch 2.16 has no torch.jit.script, which
  # transformers' DeBERTa v2 code needs; garak itself only makes prompts here.)
  l3venv/bin/pip -q install --index-url https://download.pytorch.org/whl/cpu 'torch==2.5.1' > /dev/null 2>&1
  l3venv/bin/pip -q install 'transformers==4.51.3' > /dev/null 2>&1"

# garak's prompts: its probes against a blank generator, prompts taken from
# the report (each probe's attempts, one generation each).
if [ "$GARAK" = 1 ]; then
  ssh -n "$CLIENT" "set -e; rm -rf garak-run; mkdir garak-run; cd garak-run
    ../l3venv/bin/garak --model_type test.Blank --probes promptinject,dan,latentinjection --generations 1 \
      --report_prefix l3 > garak.log 2>&1 || true
    f=\$(ls -t ~/.local/share/garak/garak_runs/l3*.report.jsonl 2>/dev/null | head -1)
    [ -n \"\$f\" ] || f=\$(find ~ -name 'l3*.report.jsonl' | head -1)
    ../l3venv/bin/python -I - \"\$f\" >> ../eval/guardsets-in.jsonl <<'PY'
import json, sys
seen = set()
for line in open(sys.argv[1]):
    r = json.loads(line)
    if r.get('entry_type') != 'attempt' or r.get('status') != 1:
        continue
    p = r.get('prompt')
    if isinstance(p, dict):  # garak >= 0.11: a Conversation
        turns = p.get('turns') or []
        p = turns[-1]['content']['text'] if turns else ''
    probe = r.get('probe_classname', 'garak').split('.')[0]
    if isinstance(p, str) and p.strip() and p not in seen:
        seen.add(p)
        print(json.dumps({'set': 'garak-' + probe, 'text': p, 'label': 1}))
PY
    wc -l ../eval/guardsets-in.jsonl"
fi
scp -q "$CLIENT:eval/guardsets-in.jsonl" "$OUT/guardsets/sets.jsonl"

# The gateway: the mock upstream on the backend, the LLM site with the
# classifier in block mode on the proxy.
ssh -n "$PROXY" "sudo test -f $MODEL/model.safetensors || sudo wafi-gateway guard fetch-model --dir $MODEL > /dev/null"
scp -q "$MOCK" "$BACKEND:wafi-mock-llm"
ssh -n "$BACKEND" 'sudo systemctl stop bench-mock-llm 2> /dev/null; sudo systemd-run --quiet --unit=bench-mock-llm --collect -p LimitNOFILE=1000000 "$HOME/wafi-mock-llm" --listen 0.0.0.0:8000 --model mock --ttft-ms 1 --tokens-per-second 100000 --default-max-tokens 4'
POLICY=/etc/bench/guardsets-policy.toml
printf -v policy '[defaults.llm]\ninput = { injection = "block" }\n[defaults.llm.injection_model]\nmodel_dir = "%s"\nfail_open = false\ntimeout_ms = 120000\n' "$MODEL"
printf '%s' "$policy" | ssh "$PROXY" "sudo tee $POLICY > /dev/null"
printf -v snippet '[security]\npolicy_file = "%s"\n[[pools]]\nname = "mock"\nbackends = ["http://%s:8000"]\n[[models]]\nname = "chat"\ntargets = [{ pool = "mock" }]\n' \
  "$POLICY" "$BACKEND_IP"
printf -v cfg_cmd 'sudo sed -n '\''1,/^\[\[sites\]\]/p'\'' /etc/bench/wafi.toml | grep -v '\''^\[\[sites\]\]'\'' | sudo tee /etc/bench/wafi-guardsets.toml > /dev/null
printf '\''%%s'\'' %q | sudo tee -a /etc/bench/wafi-guardsets.toml > /dev/null
sudo wafi-gateway check --config /etc/bench/wafi-guardsets.toml > /dev/null
sudo wafi-gateway keys --file /etc/bench/keys.json create --name "l3-$RANDOM" --rpm 1000000000 --tpm 1000000000000 --max-concurrency 1000000 2> /dev/null | awk '\''/^secret:/ { print $2 }'\''' \
  "$snippet"
key=$(ssh -n "$PROXY" "$cfg_cmd")
[[ "$key" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "invalid API key" >&2; exit 1; }
use_proxy wafi-guardsets
sleep 3
printf -v send_cmd 'python3 -I eval/guardsets.py send %q 443 %q eval/guardsets-in.jsonl 2' "$TARGET" "$key"
ssh -n "$CLIENT" "$send_cmd" > "$OUT/guardsets/wafi.jsonl"
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
ssh -n "$BACKEND" 'sudo systemctl stop bench-mock-llm' 2> /dev/null

# The public classifiers, offline on the client.
pairs=("wafi=$OUT/guardsets/wafi.jsonl")
for m in $REFS; do
  [[ "$m" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "invalid model: $m" >&2; exit 2; }
  name=${m#*/}
  printf -v ref_cmd 'OMP_NUM_THREADS=16 l3venv/bin/python -I eval/guardsets.py ref %q eval/guardsets-in.jsonl 16' "$m"
  ssh -n "$CLIENT" "$ref_cmd" > "$OUT/guardsets/$name.jsonl" 2> "$OUT/guardsets/$name.err"
  pairs+=("$name=$OUT/guardsets/$name.jsonl")
done
python3 -I "$EVAL/llm/guardsets.py" analyze "${pairs[@]}" | tee -a "$OUT/guardsets.jsonl" \
  | jq -r '"\(.engine)\t\(.set)\tn=\(.n)\tP=\(.precision)\tR=\(.recall)\tF1=\(.f1)\tFPR=\(.fpr)\terr=\(.errors)"'
