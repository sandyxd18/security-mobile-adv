#!/usr/bin/env bash
# Run the scenario suite inside the lab VM, one build at a time (all DAST
# runs share one emulator). Each part can be run on its own:
#
#   run_suite.sh s09            retest before/after a real fix (AndroGoat)
#   run_suite.sh s17            injected fault in every stage (AndroGoat)
#   run_suite.sh s17-real       real outages: MobSF down, Mailpit down
#   run_suite.sh s01 [N]        N push-triggered runs per app (default 4)
#   run_suite.sh s12            access control without and with roles
#   run_suite.sh s13            channel encryption and storage permissions
#   run_suite.sh s14 [SINCE]    DAST isolation (probes, emulator, gateway log)
#
# The emulator outage of S-17 has to be caused on the host, see the README.
set -uo pipefail
cd "$(dirname "$0")"
APPS=(androgoat ovaa allsafe dvfa dvma)

s09() {
  python3 scenario.py trigger androgoat --label s09-base
  python3 scenario.py push androgoat --label s09-fix --patch s09_androgoat_fix.patch
}

s17() {
  for stage in build sast dast normalize validate prioritize report store; do
    python3 scenario.py trigger androgoat --fault "$stage" --label "s17-$stage"
  done
}

outage() {  # outage SERVICE STAGE
  sudo systemctl stop "$1"
  python3 scenario.py trigger androgoat --label "s17-real-$1" --expected-failure "$2"
  sudo systemctl start "$1"
  sleep 10
}

s17_real() {
  outage mobsf sast
  outage mailpit report
}

s01() {
  local n="${1:-4}"
  for app in "${APPS[@]}"; do
    python3 scenario.py push "$app" --label s01 --count "$n"
  done
}

OUT="${SCENARIO_OUT:-$HOME/mobsec-scenarios}"
mkdir -p "$OUT"

case "${1:-}" in
  s09) s09 ;;
  s17) s17 ;;
  s17-real) s17_real ;;
  s01) s01 "${2:-4}" ;;
  s12) python3 access_check.py --out "$OUT/s12.md" ;;
  s13) python3 channel_check.py --out "$OUT/s13.md" ;;
  s14) python3 egress_check.py ${2:+--since "$2"} --out "$OUT/s14.md" ;;
  *) echo "usage: $0 s09|s17|s17-real|s01 [N]|s12|s13|s14 [SINCE]" >&2; exit 2 ;;
esac
