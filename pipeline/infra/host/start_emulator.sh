#!/usr/bin/env bash
# Start the MobSF AVD on the host. adb port 5555 listens on host loopback;
# the VM reaches it only through the TLS relay (start_adb_relay.sh, started
# here too) as 10.0.2.2:5565 through VirtualBox NAT.
#
# Do not run a host adb server while scanning: it would claim the emulator's
# adb port before the VM's adb can. This script never starts one.
#
# VirtualBox and KVM cannot share a CPU core: when both run VT-x guests on
# the same core, KVM fails with "entry failed, hardware error 0x0". Start
# the VM with pipeline/infra/host/start_vm.sh (pinned to VM_CPUS) and keep
# the emulator on the remaining cores (EMULATOR_CPUS).
#
# Usage: start_emulator.sh [--window]
set -euo pipefail

BASE="${ANDROID_BASE:-$HOME/Android}"
AVD_NAME="${AVD_NAME:-mobsf-api30}"
LOG="${EMULATOR_LOG:-$BASE/emulator-$AVD_NAME.log}"
CPUS="${EMULATOR_CPUS:-6-11}"
window_flag=(-no-window)
[ "${1:-}" = "--window" ] && window_flag=()

if pgrep -f "[q]emu-system.*-avd $AVD_NAME" >/dev/null; then
  "$(dirname "$0")/start_adb_relay.sh" start
  echo "$AVD_NAME is already running"
  exit 0
fi
# Make sure no host adb server holds the emulator (harmless if none).
"$BASE/Sdk/platform-tools/adb" kill-server >/dev/null 2>&1 || true

# -writable-system is required by MobSF (CA certificate and Frida server).
setsid nohup taskset -c "$CPUS" "$BASE/Sdk/emulator/emulator" -avd "$AVD_NAME" -port 5554 \
  "${window_flag[@]}" -no-audio -no-boot-anim -no-snapshot \
  -writable-system -gpu swiftshader_indirect -accel on \
  >"$LOG" 2>&1 < /dev/null &
"$(dirname "$0")/start_adb_relay.sh" start
echo "Started $AVD_NAME (log: $LOG). Wait for boot from the VM with:"
echo "  ~/provision/connect_emulator.sh"
