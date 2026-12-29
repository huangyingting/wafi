#!/bin/bash
# A shared pool of proxy-comparison rigs (scripts/bench/proxies/up.sh; every
# rig carries every engine and wafi-gateway), leased by whoever measures, so
# workers share a few running rigs instead of each keeping one.
#   rig-lease.sh acquire <owner> [minutes]  -> prints the rig number
#                                              (running and free first; starts
#                                              a deallocated one only if none is)
#   rig-lease.sh hold <rig> <owner> [minutes]  -> that rig, created or not
#                                              (up.sh and setup.sh hold the
#                                              rig they build)
#   rig-lease.sh renew <rig> <owner> [minutes]
#   rig-lease.sh release <rig> <owner>
#   rig-lease.sh list
# A lease lasts 60 minutes unless renewed. rig-idle.sh never deallocates a
# leased rig; a released one goes 5 minutes after its release unless leased
# again, and one used without a lease once it has been quiet for 10 minutes.
set -uo pipefail
CI=$(cd "$(dirname "$0")" && pwd)
STATE=${WAFI_CI_STATE:-$HOME/wafi-work/ci} # leases, activity marks, logs (not in the repo)
mkdir -p "$STATE"
L=$STATE/leases
# The rigs that exist (their resource groups: wafi-bench-sea is rig 2,
# wafi-bench-sea<n> rig n), unless RIG_POOL names them.
existing_rigs() {
  az group list --query "[?starts_with(name, 'wafi-bench-sea')].name" -o tsv 2>/dev/null |
    sed -n 's/^wafi-bench-sea$/2/p; s/^wafi-bench-sea\([0-9][0-9]*\)$/\1/p' | sort -n | paste -sd' '
}
POOL=${RIG_POOL:-$(existing_rigs)}
REPO=${REPO:-$(cd "$CI/../.." && pwd)}
mkdir -p "$L"
now() { date +%s; }
leased() { # rig -> 0 when it holds an unexpired lease
  local f=$L/rig$1
  [ -f "$f" ] && [ "$(cut -d' ' -f2 "$f")" -gt "$(now)" ]
}
running() { ssh -n -o ConnectTimeout=3 -o BatchMode=yes "azureuser@10.0.0.${1}0" true 2>/dev/null; }
reachable() { ssh -n -o ConnectTimeout=3 -o BatchMode=yes "azureuser@10.0.0.${1}$2" true 2>/dev/null; }
take() { # rig owner minutes -> 0 when taken
  exec 9> "$L/.lock"; flock 9
  leased "$1" && return 1
  echo "$2 $(( $(now) + $3 * 60 ))" > "$L/rig$1"
  rm -f "$L/rig$1.released"
}
case ${1:-} in
  acquire)
    owner=$2 minutes=${3:-60}
    for r in $POOL; do running "$r" && take "$r" "$owner" "$minutes" && { echo "$r"; exit 0; }; done
    for r in $POOL; do
      if take "$r" "$owner" "$minutes"; then
        RIG=$r "$REPO/scripts/bench/proxies/up.sh" start > /dev/null 2>&1
        # All three machines, not only the proxy (a client still booting
        # failed setup.sh once).
        for _ in $(seq 60); do running "$r" && reachable "$r" 1 && reachable "$r" 2 && break; sleep 5; done
        echo "$r"; exit 0
      fi
    done
    echo "no rig free" >&2; exit 1 ;;
  hold) take "$2" "$3" "${4:-60}" || { echo "rig $2 is leased: $(cat "$L/rig$2")" >&2; exit 1; } ;;
  renew) [ "$(cut -d' ' -f1 "$L/rig$2" 2>/dev/null)" = "$3" ] || { echo "not your lease" >&2; exit 1; }
    echo "$3 $(( $(now) + ${4:-60} * 60 ))" > "$L/rig$2" ;;
  release) [ "$(cut -d' ' -f1 "$L/rig$2" 2>/dev/null)" = "$3" ] && rm -f "$L/rig$2" && now > "$L/rig$2.released" ;;
  list) for r in $POOL; do printf "rig %s: " "$r"; if leased "$r"; then cat "$L/rig$r"; else echo free; fi; done ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac
