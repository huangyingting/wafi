#!/usr/bin/env bash
# R5 (docs/benchmarks/evaluation.md): an upstream in trouble. For each engine and each
# case, probe.py on the client sends GET at RATE (500) a second for SECS (40)
# through the proxy, with a timeline a second; the backend misbehaves for
# TROUBLE_SECS (10) from second TROUBLE_AT (10):
#   flap       the backend's nginx stopped, then started again
#   blackhole  the backend's port 8080 dropping packets (iptables DROP: a
#              connection hangs rather than being refused)
#   errors     /flaky?pct=50 for the whole run: half the answers are 503;
#              the backend counts what it received, so a proxy that retries
#              shows more requests there than its clients sent
# Measured: what clients saw during the trouble (failed share, the longest
# wait), how many seconds after the backend was back before 99% succeeded
# again, p99 over the run, and the backend's requests a client request.
# One JSON line per engine and case in $OUT/backend.jsonl.
#
#   RIG=n [OUT=dir] backend.sh <engine>...
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
RATE=${RATE:-500} SECS=${SECS:-40}
validate_uint "$RATE" RATE
validate_uint "$SECS" SECS
TROUBLE_AT=${TROUBLE_AT:-10} TROUBLE_SECS=${TROUBLE_SECS:-10}
validate_uint "$TROUBLE_AT" TROUBLE_AT
validate_uint "$TROUBLE_SECS" TROUBLE_SECS
read -r -a CASES <<< "${CASES:-flap blackhole errors}"
for c in "${CASES[@]}"; do validate_name "$c" case; done
for engine in "$@"; do validate_name "$engine" engine; done
rig_up
push_client

trouble() { # case, start|stop -> a command for the backend
  case "$1:$2" in
    flap:start) echo 'sudo systemctl stop nginx' ;;
    flap:stop) echo 'sudo systemctl start nginx' ;;
    blackhole:start) echo 'sudo iptables -I INPUT -p tcp --dport 8080 -j DROP' ;;
    blackhole:stop) echo 'sudo iptables -D INPUT -p tcp --dport 8080 -j DROP' ;;
    *) echo true ;;
  esac
}

for engine in "$@"; do
  for c in "${CASES[@]}"; do
    use_proxy "$engine"
    path=/1k; [ "$c" = errors ] && path='/flaky?pct=50'
    ssh -n "$BACKEND" 'curl -s http://127.0.0.1:8080/count > /dev/null'
    ( sleep "$TROUBLE_AT"; ssh -n "$BACKEND" "$(trouble "$c" start)"; sleep "$TROUBLE_SECS"; ssh -n "$BACKEND" "$(trouble "$c" stop)" ) &
    breaker=$!
    printf -v cmd 'python3 -I eval/probe.py --target %q --path %q --rate %q --secs %q --timeout 10' \
      "$TARGET" "$path" "$RATE" "$SECS"
    ssh -n "$CLIENT" "$cmd" > "$OUT/.backend-timeline"
    wait "$breaker"
    # In case a run was cut short: the backend back to normal.
    ssh -n "$BACKEND" "$(trouble "$c" stop) 2> /dev/null; sudo systemctl start nginx" > /dev/null 2>&1
    seen=$(ssh -n "$BACKEND" 'curl -s http://127.0.0.1:8080/count')
    python3 -I - "$OUT/.backend-timeline" "$engine" "$c" "${seen:-0}" "$TROUBLE_AT" "$((TROUBLE_AT + TROUBLE_SECS))" <<'PY' | tee -a "$OUT/backend.jsonl"
import json, sys
path, engine, case, seen = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4] or 0)
start, end = int(sys.argv[5]), int(sys.argv[6])
rows = [json.loads(l) for l in open(path) if l.strip()]
secs = [r for r in rows if "t" in r]
summary = next((r for r in rows if r.get("summary")), {})
during = [r for r in secs if start <= r["t"] < end]
after = [r for r in secs if r["t"] >= end]
sent = sum(r["sent"] for r in during) or 1
recovery = next((r["t"] - end for r in after if r["sent"] and r["ok"] >= 0.99 * r["sent"]), None)
out = {"kind": "backend", "engine": engine, "case": case,
       "failed_during_pct": round(100 * sum(r["err"] for r in during) / sent, 1),
       "longest_wait_during_ms": max((r["p99_ms"] or 0) for r in during) if during else None,
       "recovery_s": recovery, "p99_ms": summary.get("p99_ms"), "max_ms": summary.get("max_ms"),
       "sent": summary.get("sent"), "ok": summary.get("ok"), "status": summary.get("status")}
if case == "errors":
    out["backend_per_client_request"] = round(seen / summary["sent"], 2) if summary.get("sent") else None
    out["failed_during_pct"] = round(100 * (summary.get("sent", 0) - summary.get("ok", 0)) / (summary.get("sent") or 1), 1)
print(json.dumps(out))
PY
  done
done
rm -f "$OUT/.backend-timeline"
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
