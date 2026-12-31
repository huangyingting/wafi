# shellcheck shell=bash disable=SC2034 # sourced: the variables are its callers'
# The rig's three hosts, sourced by every script that drives a rig
# (README.md). The scripts run inside a rig job, on the rig's client:
#   scripts/dev/machine run --class rig -- scripts/perf/proxies/all.sh ...
# The job has the hosts' private addresses in WAFI_RIG_PROXY,
# WAFI_RIG_CLIENT and WAFI_RIG_BACKEND, their admin user (passwordless
# sudo) in WAFI_RIG_USER, and the rig's SSH key in ~/.ssh
# (docs/development/machines.md, "The supervisor"). The client is reached
# over SSH like the others: its tools run on the host, not in the job's
# container.
for v in WAFI_RIG_PROXY WAFI_RIG_CLIENT WAFI_RIG_BACKEND WAFI_RIG_USER; do
  [ -n "${!v:-}" ] || { echo "no $v: run this in a rig job (scripts/dev/machine run --class rig -- ...)" >&2; exit 2; }
done
for v in WAFI_RIG_PROXY WAFI_RIG_CLIENT WAFI_RIG_BACKEND; do
  [[ "${!v}" =~ ^[0-9.]+$ ]] || { echo "invalid $v: ${!v}" >&2; exit 2; }
done
[[ "$WAFI_RIG_USER" =~ ^[a-z_][a-z0-9_-]*$ ]] || { echo "invalid WAFI_RIG_USER: $WAFI_RIG_USER" >&2; exit 2; }
RIG_USER=$WAFI_RIG_USER
PROXY=$RIG_USER@$WAFI_RIG_PROXY CLIENT=$RIG_USER@$WAFI_RIG_CLIENT BACKEND=$RIG_USER@$WAFI_RIG_BACKEND
TARGET=$WAFI_RIG_PROXY BACKEND_IP=$WAFI_RIG_BACKEND
# The rig's name in results (the calibration rows): RIG_NAME, else the
# machine's.
RIG_NAME=${RIG_NAME:-${WAFI_MACHINE:-rig}}
