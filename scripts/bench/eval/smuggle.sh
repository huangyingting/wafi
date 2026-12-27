#!/usr/bin/env bash
# C2/C3 (docs/evaluation.md): request smuggling and HTTP/1.1 edge cases. On
# the backend, recorder.py takes nginx's place on :8080 for the run (nginx is
# started again at the end) and logs every request it parses; smuggle.py
# sends the probes through each proxy, then joins them with that log. One
# verdict per probe and engine in $OUT/smuggle.jsonl (smuggle.py: rejected,
# normalised, pipelined, forwarded-raw, forwarded-ambiguous, or desync: a
# smuggling vulnerability).
#
#   [RIG=7] [OUT=dir] smuggle.sh [engine...]   (default: every plain engine)
set -uo pipefail
source "$(dirname "$0")/env.sh"
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${PLAIN_ENGINES[@]}")
rig_up
push_client
scp -q "$EVAL/recorder.py" "$BACKEND:"
ssh -n "$CLIENT" 'python3 -c "import h2" 2> /dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-h2' > /dev/null
restore() { ssh -n "$BACKEND" 'sudo systemctl stop bench-recorder 2> /dev/null; sudo systemctl start nginx'; }
trap restore EXIT
ssh -n "$BACKEND" 'sudo systemctl stop nginx'
mkdir -p "$OUT/smuggle"
for engine in "${ENGINES[@]}"; do
  ssh -n "$BACKEND" "sudo systemctl stop bench-recorder 2> /dev/null; sudo rm -f /tmp/rec.jsonl
    sudo systemd-run --quiet --unit=bench-recorder --collect python3 -I \$HOME/recorder.py 8080 /tmp/rec.jsonl; sleep 1"
  use_proxy "$engine"
  ssh -n "$CLIENT" "cd eval && python3 -I smuggle.py send $TARGET $engine" > "$OUT/smuggle/$engine.probes.jsonl"
  sleep 1
  scp -q "$BACKEND:/tmp/rec.jsonl" "$OUT/smuggle/$engine.backend.jsonl" 2> /dev/null || : > "$OUT/smuggle/$engine.backend.jsonl"
  python3 -I "$EVAL/smuggle.py" analyze <(grep '"smuggle-probe"' "$OUT/smuggle/$engine.probes.jsonl") \
    "$OUT/smuggle/$engine.backend.jsonl" | tee -a "$OUT/smuggle.jsonl" \
    | jq -sr 'group_by(.verdict) | map("\(.[0].verdict)=\(length)") | join(" ")' | sed "s/^/$engine: /"
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
