#!/bin/bash
# Waits for a verify-vm.sh run's result blob (when run-command returned
# before the script finished) and unpacks it like verify-vm.sh does.
#   fetch-result.sh <vm> <stamp>
set -euo pipefail
VM=$1 STAMP=$2 ACCOUNT=${WAFI_BENCH_STORAGE:?set WAFI_BENCH_STORAGE (the results storage account)}
until az storage blob exists --auth-mode login --account-name "$ACCOUNT" -c results -n "verify/$VM-$STAMP.tgz" --query exists -o tsv 2>/dev/null | grep -q true; do
  sleep 30
done
mkdir -p ~/wafi-work/verify/$VM/$STAMP
az storage blob download --auth-mode login --account-name "$ACCOUNT" -c results -n "verify/$VM-$STAMP.tgz" -f ~/wafi-work/verify/$VM/$STAMP.tgz -o none
tar -xzf ~/wafi-work/verify/$VM/$STAMP.tgz -C ~/wafi-work/verify/$VM/$STAMP
cat ~/wafi-work/verify/$VM/$STAMP/ci/report.txt
