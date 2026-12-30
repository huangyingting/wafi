# Sourced by the build-VM scripts (docs/development/build-and-rigs.md, "Two
# build VMs"): which build VM a script works on, and where its state lives.
#   BUILD_VM_N   the VM's number (default 1); vm.sh and vm-cargo.sh also
#                take --vm <n>
#     1          build-sea, 10.0.0.5, state in $WAFI_CI_STATE (as before
#                there were two)
#     n > 1      build-sea-<n>, 10.0.0.<4+n>, state in $WAFI_CI_STATE/vm<n>
# BUILD_VM (user@host), BUILD_VM_IP, BUILD_VM_NAME and BUILD_VM_RG override
# the parts one by one. Sets STATE, VM_N, VM_NAME, VM_RG, VM_IP, VM and
# VM_STATE: the VM's own gate slots, activity marks (active/, last-active),
# start lock and idle log, so two VMs neither share slots nor keep each
# other awake.
# shellcheck shell=bash disable=SC2034 # the variables are for the scripts that source this
STATE=${WAFI_CI_STATE:-$HOME/wafi-work/ci} # leases, activity marks, logs (not in the repo)
VM_N=${BUILD_VM_N:-1}
case $VM_N in
  [1-9] | 1[0-5]) ;;
  *) echo "BUILD_VM_N=$VM_N: a build VM number from 1 to 15" >&2; exit 2 ;;
esac
if [ "$VM_N" = 1 ]; then
  VM_NAME=${BUILD_VM_NAME:-build-sea} VM_STATE=$STATE
else
  VM_NAME=${BUILD_VM_NAME:-build-sea-$VM_N} VM_STATE=$STATE/vm$VM_N
fi
VM_RG=${BUILD_VM_RG:-wafi-build-sea}
VM_IP=${BUILD_VM_IP:-10.0.0.$((4 + VM_N))}
VM=${BUILD_VM:-azureuser@$VM_IP}
mkdir -p "$VM_STATE/active"
