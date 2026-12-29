#!/usr/bin/env bash
# Profiles wafi-gateway on the rig's proxy machine (README.md), one workload
# at a time, while the client keeps it saturated: perf's samples (with call
# stacks) over 20 s, summed by crate and by function, a flame graph, and
# counters (CPU time, context switches, page faults; Azure VMs expose no
# hardware counters) to divide by the requests served. Results in <out dir>/<workload>/.
#
#   [RIG=n] profile.sh <out dir> <wafi-gateway binary with symbols> [workload...]
#
# Workloads: as run.sh's specs, e.g. "h1 /1k 256" "waf json 256" (quoted);
# the default is every one of both categories.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1 BIN=$2; shift 2
# Never profile whatever binary the rig had before (a missing one once was).
[ -f "$BIN" ] || { echo "no binary at $BIN" >&2; exit 2; }
# Rig n (RIG, as up.sh): its proxy and client; the load goes to that proxy
# (load.sh's own default is rig 2's, 10.0.0.20, which once sent a profile's
# load to another run's rig).
RIG=${RIG:-2}
[[ "$RIG" =~ ^[0-9]+$ ]] || { echo "invalid RIG: $RIG" >&2; exit 2; }
PROXY=${PROXY_HOST:-azureuser@10.0.0.${RIG}0} CLIENT=${CLIENT_HOST:-azureuser@10.0.0.${RIG}1}
TARGET=${PROXY#*@}
SPECS=("$@")
[ ${#SPECS[@]} -eq 0 ] && SPECS=("h1 /1k 256" "h1 /16k 256" "tls /1k 128" "h2 /1k 64"
  "waf get 256" "waf form 256" "waf json 256" "waf json_2k 256" "waf multipart 256" "waf sqli 256")
mkdir -p "$OUT"
{ scp -q "$BIN" "$PROXY:wafi-gateway-prof" && scp -q "$HERE/../../profile/by_crate.py" "$PROXY:"; } || { echo "copying the binary failed" >&2; exit 1; }
ssh -n "$PROXY" 'sudo install -m 0755 wafi-gateway-prof /usr/local/bin/wafi-gateway-prof
  [ -d FlameGraph ] || git clone -q --depth 1 https://github.com/brendangregg/FlameGraph
  echo -1 | sudo tee /proc/sys/kernel/perf_event_paranoid > /dev/null
  echo 0 | sudo tee /proc/sys/kernel/kptr_restrict > /dev/null'

for spec in "${SPECS[@]}"; do
  read -r kind what n <<< "$spec"
  [[ "$kind" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "invalid kind: $kind" >&2; exit 2; }
  [[ "$what" =~ ^[a-zA-Z0-9._/?=\&%-]+$ ]] || { echo "invalid workload target: $what" >&2; exit 2; }
  [[ "$n" =~ ^[0-9]+$ ]] || { echo "invalid concurrency: $n" >&2; exit 2; }
  name="$kind-${what//\//}"
  [[ "$name" =~ ^[a-zA-Z0-9_.-]+$ ]] || { echo "invalid workload name: $name" >&2; exit 2; }
  config=wafi; [ "$kind" = waf ] && config=wafi-waf
  echo "== $name"
  # (The previous workload's unit stopped first: systemd-run refuses a unit
  # name in use, and the old process would go on serving.)
  start_cmd=$(printf 'sudo bench-proxy stop < /dev/null > /dev/null 2>&1
    sudo systemctl stop bench-prof 2> /dev/null
    ulimit -n 1000000
    sudo systemd-run --quiet --unit=bench-prof --collect -p LimitNOFILE=1000000 \
      /usr/local/bin/wafi-gateway-prof serve --config %q
    for _ in $(seq 50); do curl -sk -o /dev/null --resolve bench.test:443:127.0.0.1 https://bench.test/1k && break; sleep 0.2; done' "/etc/bench/$config.toml")
  ssh -n "$PROXY" "$start_cmd"
  ssh -n "$CLIENT" "$(printf 'TARGET=%q SECS=32 bench/load.sh prof %q %q %q' "$TARGET" "$kind" "$what" "$n")" > "$OUT/$name.load.json" &
  perf_cmd=$(printf 'sleep 9; pid=$(systemctl show -p MainPID --value bench-prof)
    rm -rf prof && mkdir prof && cd prof
    sudo perf stat -e task-clock,context-switches,cpu-migrations,page-faults -p "$pid" -o stat.txt -- sleep 8
    sudo perf record -F 1999 -g --call-graph dwarf,16384 -p "$pid" -o perf.data -- sleep 8 2> /dev/null
    sudo perf report -i perf.data --no-children --sort sym --stdio 2> /dev/null > by-sym.txt
    python3 ../by_crate.py < by-sym.txt > by-crate.txt
    sudo perf script -i perf.data 2> /dev/null | ../FlameGraph/stackcollapse-perf.pl > folded.txt
    ../FlameGraph/flamegraph.pl --title %q folded.txt > flame.svg
    sudo chown -R "$USER:" .' "$name")
  ssh -n "$PROXY" "$perf_cmd"
  wait
  mkdir -p "$OUT/$name"
  # (One file a copy: scp's SFTP mode expands no braces on the far side.)
  for f in stat.txt by-sym.txt by-crate.txt folded.txt flame.svg; do scp -q "$PROXY:prof/$f" "$OUT/$name/"; done
  head -12 "$OUT/$name/by-crate.txt"
done
ssh -n "$PROXY" 'sudo systemctl stop bench-prof 2> /dev/null; true'
