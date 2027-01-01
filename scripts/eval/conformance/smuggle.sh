#!/usr/bin/env bash
# C2/C3 (docs/benchmarks/evaluation.md): request smuggling and HTTP/1.1 edge cases. On
# the backend, recorder.py takes nginx's place on :8080 for the run (nginx is
# started again at the end) and logs every request it parses; smuggle.py
# sends the probes through each proxy, then joins them with that log. One
# verdict per probe and engine in $OUT/smuggle.jsonl (smuggle.py: rejected,
# normalised, pipelined, forwarded-raw, forwarded-ambiguous, or desync: a
# smuggling vulnerability).
#
# The HTTP/2 and HTTP/3 probes (smuggle.py) go to every engine; HTTP/3 is
# answered by caddy and the -h3 variants (env.sh h3_variants: wafi-h3,
# haproxy-h3, envoy-h3), and skipped where QUIC is not.
#
#   [OUT=dir] smuggle.sh [engine...]   (default: every plain engine)
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${PLAIN_ENGINES[@]}")
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
rig_ready
push_client
case " ${ENGINES[*]} " in
  *-h3\ *) h3_variants || { echo "could not make the -h3 variants" >&2; exit 1; } ;;
esac
REC_DIR=$(ssh -n "$BACKEND" 'mktemp -d /tmp/bench-rec.XXXXXXXXXX')
[[ "$REC_DIR" =~ ^/tmp/bench-rec\.[a-zA-Z0-9]+$ ]] || { echo "unexpected backend temp dir: $REC_DIR" >&2; exit 1; }
scp -q "$EVAL/conformance/recorder.py" "$BACKEND:$REC_DIR/recorder.py"
ssh -n "$CLIENT" 'python3 -c "import h2, aioquic, pylsqpack" 2> /dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-h2 python3-aioquic python3-pylsqpack' > /dev/null
restore() {
  local cleanup_cmd
  printf -v cleanup_cmd 'sudo systemctl stop bench-recorder 2> /dev/null || true; rm -rf -- %q; sudo systemctl start nginx' "$REC_DIR"
  ssh -n "$BACKEND" "$cleanup_cmd"
}
trap restore EXIT
ssh -n "$BACKEND" 'sudo systemctl stop nginx'
mkdir -p "$OUT/smuggle"
for engine in "${ENGINES[@]}"; do
  rec_log="$REC_DIR/$engine.jsonl"
  printf -v rec_cmd 'sudo systemctl stop bench-recorder 2> /dev/null || true; rm -f -- %q; sudo systemd-run --quiet --unit=bench-recorder --collect -p User=%q -p Group=%q -- python3 -I %q 8080 %q; sleep 1; systemctl is-active --quiet bench-recorder' \
    "$rec_log" "$RIG_USER" "$RIG_USER" "$REC_DIR/recorder.py" "$rec_log"
  ssh -n "$BACKEND" "$rec_cmd" || { echo "bench-recorder failed to start for $engine" >&2; exit 1; }
  use_proxy "$engine"
  printf -v send_cmd 'cd eval && python3 -I smuggle.py send %q %q' "$TARGET" "$engine"
  ssh -n "$CLIENT" "$send_cmd" > "$OUT/smuggle/$engine.probes.jsonl"
  sleep 1
  scp -q "$BACKEND:$rec_log" "$OUT/smuggle/$engine.backend.jsonl" 2> /dev/null || : > "$OUT/smuggle/$engine.backend.jsonl"
  python3 -I "$EVAL/conformance/smuggle.py" analyze <(grep '"smuggle-probe"' "$OUT/smuggle/$engine.probes.jsonl") \
    "$OUT/smuggle/$engine.backend.jsonl" | tee -a "$OUT/smuggle.jsonl" \
    | jq -sr --arg e "$engine" '"\($e): " + (group_by(.verdict) | map("\(.[0].verdict)=\(length)") | join(" "))'
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
