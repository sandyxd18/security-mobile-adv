#!/usr/bin/env bash
# Inside the VM: connect adb to the emulator running on the host and wait
# until Android has booted. Prints the wait time. Exits non-zero on timeout.
#
# adb goes through the TLS relay (127.0.0.1:15555, see 45-isolation.sh and
# host/start_adb_relay.sh). After boot the emulator gets an egress block
# (spec S-14): it may not send anything except over loopback. App traffic
# still reaches MobSF's proxy through adb reverse, which is loopback inside
# the device. Set EMULATOR_ISOLATE=0 to skip the block.
#
# --prepare (once per new AVD): disable dm-verity and reboot so MobSF can
# remount /system read-write. Without it MobSF falls back to Frida Gadget
# mode and the TLS/SSL tests are unavailable.
#
# Usage: connect_emulator.sh [--prepare] [timeout-seconds]
set -euo pipefail

. "$HOME/.android-env.sh"
PREPARE=0
if [ "${1:-}" = "--prepare" ]; then PREPARE=1; shift; fi
TIMEOUT="${1:-600}"
SERIAL="${EMULATOR_SERIAL:-127.0.0.1:15555}"
ISOLATE="${EMULATOR_ISOLATE:-1}"

wait_boot() {
  local start booted
  start=$(date +%s)
  # adb wait-for-device can block forever on an "offline" device, so poll
  # with our own deadline instead.
  while true; do
    adb connect "$SERIAL" >/dev/null 2>&1 || true
    booted="$(timeout 10 adb -s "$SERIAL" shell getprop sys.boot_completed \
      2>/dev/null | tr -d '\r' || true)"
    [ "$booted" = "1" ] && break
    if [ $(( $(date +%s) - start )) -gt "$TIMEOUT" ]; then
      echo "emulator $SERIAL not booted after ${TIMEOUT}s" >&2
      adb devices >&2
      exit 1
    fi
    sleep 5
  done
  echo "$SERIAL booted, ready after $(( $(date +%s) - start ))s"
}

as_root() {
  adb -s "$SERIAL" root >/dev/null 2>&1 || true
  sleep 3
  adb connect "$SERIAL" >/dev/null 2>&1 || true
}

isolate() {
  # Rules live in memory, so they are applied again after every boot.
  # No exception for established connections: adb, adb reverse and Frida
  # all use loopback, and a connection the device opened before the block
  # (Google Play services keeps one to port 5228) has to be cut as well.
  # shellcheck disable=SC2016  # $ipt is expanded by the device shell
  adb -s "$SERIAL" shell '
for ipt in iptables ip6tables; do
  $ipt -N mobsec_egress 2>/dev/null
  $ipt -F mobsec_egress
  $ipt -A mobsec_egress -o lo -j RETURN
  $ipt -A mobsec_egress -j REJECT
  $ipt -C OUTPUT -j mobsec_egress 2>/dev/null || $ipt -I OUTPUT 1 -j mobsec_egress
done
echo "emulator egress blocked (loopback only)"'
}

wait_boot
if [ "$PREPARE" = 1 ]; then
  as_root
  adb -s "$SERIAL" shell avbctl disable-verification || true
  adb -s "$SERIAL" disable-verity || true
  adb -s "$SERIAL" reboot
  sleep 20
  wait_boot
  as_root
  adb -s "$SERIAL" remount
  adb -s "$SERIAL" shell \
    'touch /system/.rw_check && rm /system/.rw_check && echo "/system is writable"'
fi
if [ "$ISOLATE" = 1 ]; then
  as_root
  isolate
fi
