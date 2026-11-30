#!/usr/bin/env bash
# Start the lab VM headless, pinned to VM_CPUS. CPU affinity is inherited
# across exec, so pinning the launcher pins every VirtualBox thread; it
# cannot be changed afterwards because VBoxHeadless is setuid root.
# Keep VM_CPUS and EMULATOR_CPUS (start_emulator.sh) disjoint.
set -euo pipefail

VM_NAME="${VM_NAME:-mobsec-lab}"
CPUS="${VM_CPUS:-0-5}"
VM_DIR="${VM_DIR:-$HOME/VirtualBox VMs/$VM_NAME}"

if VBoxManage showvminfo "$VM_NAME" --machinereadable \
     | grep -q '^VMState="running"'; then
  echo "$VM_NAME is already running; stop it first to change its CPUs" >&2
  exit 1
fi
cd "$VM_DIR"
setsid nohup taskset -c "$CPUS" /usr/lib/virtualbox/VBoxHeadless \
  --startvm "$VM_NAME" >"$VM_DIR/headless.log" 2>&1 < /dev/null &
echo "Started $VM_NAME on CPUs $CPUS"
