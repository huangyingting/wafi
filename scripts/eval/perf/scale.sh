#!/usr/bin/env bash
# P6 (docs/benchmarks/evaluation.md): scale-up. Each engine confined to one vCPU, then
# one vCPU on each physical core, then every vCPU (bench-proxy's cpus
# argument: taskset, or CPUAffinity for Envoy's unit), saturated with
# HTTP/1.1 GET /1k over TLS (load.sh h1, 256 connections; "waf get" for the
# *-waf engines). One JSON line per engine and CPU set in $OUT/scale.jsonl:
# requests/s, vCPUs, physical cores, whether hyperthreads share a core (smt),
# and the scaling efficiency over physical cores (rps / (cores x rps on one
# vCPU); for the SMT set, smt_gain: rps over the one-vCPU-a-core set's).
#
# The sets follow the proxy machine's topology. Azure's D4s_v5 is 2
# physical cores of 2 hyperthreads: "2 cores" taken as vCPUs 0-1 were one
# core shared by two threads, which halves a second thread's yield and read
# as poor scaling for every engine alike.
#
#   [RIG=7] [OUT=dir] scale.sh [engine...]   (default: every plain engine)
#
# CPUSETS overrides the sets (e.g. "0 0,2 0-3").
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${PLAIN_ENGINES[@]}")
SECS=${SECS:-30}
validate_uint "$SECS" SECS
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
rig_up
push_client
# One vCPU of each physical core (the first sibling), and every vCPU.
TOPOLOGY=$(ssh -n "$PROXY" 'for c in /sys/devices/system/cpu/cpu[0-9]*; do
  echo "${c##*cpu} $(cat "$c/topology/thread_siblings_list")"; done' | sort -n)
FIRSTS=$(echo "$TOPOLOGY" | awk '{ split($2, a, /[-,]/); if ($1 == a[1]) printf "%s%s", (n++ ? "," : ""), $1 }')
ALL=$(echo "$TOPOLOGY" | awk '{ printf "%s%s", (n++ ? "," : ""), $1 }')
PHYSICAL=$(echo "$FIRSTS" | tr ',' '\n' | wc -l)
if [ -z "${CPUSETS:-}" ]; then
  CPUSETS=${FIRSTS%%,*}
  [ "$PHYSICAL" -gt 1 ] && CPUSETS="$CPUSETS $FIRSTS"
  [ "$ALL" != "$FIRSTS" ] && CPUSETS="$CPUSETS $ALL"
fi
for set in $CPUSETS; do
  [[ "$set" =~ ^[0-9]+([,-][0-9]+)*$ ]] || { echo "invalid CPUSET: $set" >&2; exit 2; }
done
# Physical cores a set covers, from the topology.
cores_of() { echo "$TOPOLOGY" | awk -v set=",$1," '{ split($2, a, /[-,]/); if (index(set, "," $1 ",")) seen[a[1]] = 1 }
  END { n = 0; for (k in seen) n++; print n }'; }
for engine in "${ENGINES[@]}"; do
  one= spread=
  for set in $CPUSETS; do
    printf -v proxy_cmd 'sudo bench-proxy %q %q < /dev/null' "$engine" "$set"
    ssh -n "$PROXY" "$proxy_cmd" | tail -1
    sleep 2
    printf -v cores_cmd 'taskset -c %q nproc' "$set"
    cores=$(ssh -n "$PROXY" "$cores_cmd")
    validate_uint "$cores" cores
    list=$(ssh -n "$PROXY" "taskset -c $(printf %q "$set") sh -c 'grep Cpus_allowed_list /proc/self/status'" | awk '{ print $2 }')
    expanded=$(echo "$list" | tr ',' '\n' | awk -F- '{ if (NF == 2) for (i = $1; i <= $2; i++) printf "%d,", i; else printf "%d,", $1 }')
    physical=$(cores_of "${expanded%,}")
    case $engine in *-waf) spec=(waf get 256) ;; *) spec=(h1 /1k 256) ;; esac
    printf -v load_cmd 'TARGET=%q SECS=%q bench/load.sh scale %q %q %q' \
      "$TARGET" "$SECS" "${spec[0]}" "${spec[1]}" "${spec[2]}"
    m=$(ssh -n "$CLIENT" "$load_cmd")
    # Right after a switch, connections sometimes fail en masse (TCP state the
    # stopped proxy left): measure once more after a pause if over 1% failed.
    if [ "$(echo "$m" | jq '.errors > 0.01 * (.requests + 1)')" = true ]; then
      sleep 10
      m=$(ssh -n "$CLIENT" "$load_cmd")
    fi
    rps=$(echo "$m" | jq .rps)
    [ -z "$one" ] && one=$rps
    smt=false; [ "$cores" -gt "$physical" ] && smt=true
    [ "$smt" = false ] && [ "$physical" -eq "$PHYSICAL" ] && spread=$rps
    echo "$m" | jq -c --arg e "$engine" --argjson cores "$cores" --argjson physical "$physical" \
      --argjson smt "$smt" --argjson one "$one" --argjson spread "${spread:-null}" \
      '{kind: "scale", engine: $e, cores: $cores, physical: $physical, smt: $smt, rps,
        per_core: (.rps / $cores | floor), p99_us}
       + (if $smt then {smt_gain: (if $spread then ((.rps / $spread) * 100 | round / 100) else null end)}
          else {efficiency: ((.rps / ($physical * $one)) * 100 | round / 100)} end)' | tee -a "$OUT/scale.jsonl"
  done
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
