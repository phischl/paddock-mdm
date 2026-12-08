#!/usr/bin/env bash
# Guard of the directives of paddock-supervisor.service (`make test`; plan M2b amendment 2026-12-08, PDK-1137): the unit
# has no start limit, so a series of restarts cannot leave the device without the agent until reboot, and the restart
# and watchdog settings stay as decided.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
unit="$root/packaging/systemd/paddock-supervisor.service"
failures=0

fail() {
  echo "FAIL $1"
  failures=$((failures + 1))
}

# section_has <section> <line>: whether the line appears verbatim in the section of the unit.
section_has() {
  awk -v want="[$1]" -v line="$2" '
    /^\[/ { in_section = ($0 == want); next }
    in_section && $0 == line { found = 1 }
    END { exit !found }
  ' "$unit"
}

expect() {
  section_has "$1" "$2" || fail "$unit: [$1] lacks the line $2"
}

expect Unit "StartLimitIntervalSec=0"
expect Service "Restart=always"
expect Service "RestartSec=5"
expect Service "WatchdogSec=60"

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed"
  exit 1
fi
echo "ok: paddock-supervisor.service directives"
