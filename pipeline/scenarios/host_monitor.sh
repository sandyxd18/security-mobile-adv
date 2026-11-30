#!/usr/bin/env bash
# Host-side monitor for specs S-14 (DAST isolation) and S-15 (resources).
# Every INTERVAL seconds it records CPU and memory of the emulator and the
# VM, and every outbound connection the emulator process holds (the AVD's
# user-mode network makes all app traffic leave through that process).
#
# Usage: host_monitor.sh start|stop|summary [DIR]
set -euo pipefail

DIR="${2:-$HOME/mobsec-scenarios/monitor}"
INTERVAL="${INTERVAL:-5}"
PIDFILE="$DIR/monitor.pid"
mkdir -p "$DIR"

sample() {
  local ts qemu vbox
  ts="$(date -Iseconds)"
  qemu="$(pgrep -f '[q]emu-system.*mobsf-api30' | head -1 || true)"
  vbox="$(pgrep -f '[V]BoxHeadless --startvm mobsec-lab' | head -1 || true)"
  for name in emulator vm; do
    pid="$qemu"; [ "$name" = vm ] && pid="$vbox"
    [ -n "$pid" ] || continue
    # %CPU is relative to one core; RSS in MiB.
    ps -o pcpu=,rss= -p "$pid" \
      | awk -v ts="$ts" -v n="$name" '{printf "%s,%s,%.1f,%.0f\n", ts, n, $1, $2/1024}' \
      >> "$DIR/resources.csv"
  done
  awk -v ts="$ts" '/^MemTotal|^MemAvailable/ {v[$1]=$2}
    END {printf "%s,host,,%.0f\n", ts, (v["MemTotal:"]-v["MemAvailable:"])/1024}' \
    /proc/meminfo >> "$DIR/resources.csv"
  if [ -n "$qemu" ]; then
    ss -Htnp state established 2>/dev/null | grep "pid=$qemu," \
      | awk -v ts="$ts" '{print ts "," $4}' >> "$DIR/connections.csv" || true
  fi
}

case "${1:-}" in
  start)
    [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null \
      && { echo "already running"; exit 0; }
    [ -f "$DIR/resources.csv" ] || echo "time,process,cpu_pct,rss_mib" > "$DIR/resources.csv"
    [ -f "$DIR/connections.csv" ] || echo "time,remote" > "$DIR/connections.csv"
    ( while true; do sample; sleep "$INTERVAL"; done ) >/dev/null 2>&1 &
    echo $! > "$PIDFILE"
    echo "monitor started, writing to $DIR"
    ;;
  stop)
    [ -f "$PIDFILE" ] && kill "$(cat "$PIDFILE")" 2>/dev/null || true
    rm -f "$PIDFILE"
    echo "monitor stopped"
    ;;
  summary)
    echo "== resources (peak / average)"
    awk -F, 'NR>1 && $4!="" {n[$2]++; s[$2]+=$4; if ($4>m[$2]) m[$2]=$4;
             if ($3!="") {c[$2]+=$3; if ($3>cm[$2]) cm[$2]=$3}}
      END {for (p in n) printf "%-9s RAM peak %6.0f MiB avg %6.0f MiB | CPU peak %5.0f%% avg %5.0f%%\n",
             p, m[p], s[p]/n[p], cm[p], c[p]/n[p]}' "$DIR/resources.csv"
    # Loopback peers are adb (the TLS relay) and the emulator console; any
    # other peer is traffic of the guest leaving through user-mode network.
    peers="$(awk -F, 'NR>1 {print $2}' "$DIR/connections.csv" \
      | sed 's/^\[::ffff:\(.*\)\]/\1/')"
    echo "== emulator connections to host loopback (adb relay, console)"
    grep -E '^(127\.|\[::1\])' <<<"$peers" | sed 's/:[0-9]*$/:*/' | sort | uniq -c \
      | sort -rn || true
    echo "== emulator connections leaving the host (target: none)"
    ext="$(grep -vE '^(127\.|\[::1\])' <<<"$peers" | grep . | sort | uniq -c | sort -rn || true)"
    echo "${ext:-none}"
    ;;
  *)
    echo "usage: $0 start|stop|summary [DIR]" >&2
    exit 2
    ;;
esac
