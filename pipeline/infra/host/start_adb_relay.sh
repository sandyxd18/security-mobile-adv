#!/usr/bin/env bash
# Host side of the adb TLS relay (spec S-13): accepts TLS 1.3 connections
# from the VM (client certificate from the lab CA required) on host loopback
# 127.0.0.1:5565 and forwards them to the emulator's adb port 127.0.0.1:5555.
# The VM reaches it as 10.0.2.2:5565; its firewall blocks the plain 5555.
#
# The relay certificate is issued by the lab CA inside the VM (25-tls.sh)
# and copied here once over SSH into ~/.config/mobsec-lab/pki (mode 0700).
#
# Usage: start_adb_relay.sh [start|stop|status]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PKI="${MOBSEC_HOST_PKI:-$HOME/.config/mobsec-lab/pki}"
LOG="${ADB_RELAY_LOG:-$HOME/Android/adb-relay.log}"
PIDFILE="$PKI/../adb-relay.pid"
CPUS="${EMULATOR_CPUS:-6-11}"
SSH=(ssh -i "$HOME/.ssh/mobsec-lab" -p "${VM_SSH_PORT:-2222}"
     -o UserKnownHostsFile="$HOME/.ssh/known_hosts_mobsec" -o BatchMode=yes
     -o ConnectTimeout=10 "${VM_USER:-sandy}@127.0.0.1")

fetch_pki() {
  [ -f "$PKI/adb-relay-server.key" ] && return
  install -d -m 0700 "$PKI"
  local f
  for f in ca.crt adb-relay-server.crt adb-relay-server.key; do
    "${SSH[@]}" "sudo cat /etc/mobsec-lab/pki/$f" > "$PKI/$f.tmp"
    chmod 0600 "$PKI/$f.tmp"
    mv "$PKI/$f.tmp" "$PKI/$f"
  done
  echo "copied relay certificate and lab CA to $PKI"
}

running() {
  [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null
}

case "${1:-start}" in
  start)
    if running; then echo "adb relay already running"; exit 0; fi
    fetch_pki
    setsid nohup taskset -c "$CPUS" python3 "$HERE/../tls_relay.py" server \
      --listen 127.0.0.1:5565 --target 127.0.0.1:5555 \
      --cert "$PKI/adb-relay-server.crt" --key "$PKI/adb-relay-server.key" \
      --ca "$PKI/ca.crt" >>"$LOG" 2>&1 < /dev/null &
    echo $! > "$PIDFILE"
    echo "adb relay on 127.0.0.1:5565 -> 127.0.0.1:5555 (log: $LOG)"
    ;;
  stop)
    running && kill "$(cat "$PIDFILE")"
    rm -f "$PIDFILE"
    echo "adb relay stopped"
    ;;
  status)
    if running; then echo "running (pid $(cat "$PIDFILE"))"; else echo "stopped"; exit 1; fi
    ;;
  *)
    echo "usage: $0 start|stop|status" >&2
    exit 2
    ;;
esac
