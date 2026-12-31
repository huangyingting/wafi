#!/usr/bin/env bash
# A rig machine's role, applied at boot (wafi-rig-role.service) from its
# wafi-role tag (infra/machines/vms.py sets it): the kernel limits on
# every role, the upstream on the backend, the load generators checked on
# the client. The proxy's servers are configured by the job (they need the
# wafi-gateway binary under test and the backend's address:
# scripts/perf/proxies/proxy.sh, installed in /opt/wafi-machine/rig/).
set -euo pipefail
role=$(curl -sf -H Metadata:true \
  'http://169.254.169.254/metadata/instance/compute/tagsList?api-version=2021-02-01' |
  jq -r '.[] | select(.name == "wafi-role") | .value')
cd /opt/wafi-machine/rig
echo "rig role: ${role:-none}"
case $role in
  backend) bash ./backend.sh ;;
  client) bash ./client.sh ;;
  proxy) bash ./common.sh ;;
  *) echo "rig-role.sh: no wafi-role tag" >&2; exit 1 ;;
esac
