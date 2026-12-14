#!/usr/bin/env bash
# Tests of object-store-restart.sh (`make test`, PDK-1107): PASS for a quiet store, a WARN for each sign of an OOM loop,
# and "not checked" when the docker output is missing or unreadable.
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/object-store-restart.sh"
failures=0
# Start times relative to the real clock, so the shipped script needs no clock override.
recent="$(date -u -d '-3 minutes' +%Y-%m-%dT%H:%M:%S).123456789Z"
old="$(date -u -d '-1 day' +%Y-%m-%dT%H:%M:%S).123456789Z"

# expect <name> <inspect> <usage> <pattern>...: every pattern must occur in the output, and the script exits 0.
expect() {
  local name="$1" inspect="$2" usage="$3" out p
  shift 3
  if ! out="$(bash "$script" rustfs "$inspect" "$usage" 2>&1)"; then
    echo "FAIL $name: exit status not 0"
    failures=$((failures + 1))
    return
  fi
  for p in "$@"; do
    if [[ "$out" != *"$p"* ]]; then
      echo "FAIL $name: no \"$p\" in:"
      echo "$out"
      failures=$((failures + 1))
      return
    fi
  done
  echo "ok   $name"
}

pass="PASS  object store: rustfs restarts"
warn="WARN  object store: rustfs restarts"
runbook='"Object store after a large deletion"'
expect "all fine" "false 0 $old" "300MiB / 2GiB" "$pass" "14 % of the memory limit"
expect "an old restart is no loop" "false 3 $old" "300MiB / 2GiB" "$pass"
expect "OOMKilled" "true 0 $old" "300MiB / 2GiB" "$warn" "out-of-memory kill" "$runbook"
expect "restarted recently" "false 2 $recent" "300MiB / 2GiB" "$warn" "restarted 2 time(s)" "$runbook"
expect "recent start without a restart" "false 0 $recent" "300MiB / 2GiB" "$pass"
expect "memory at exactly 90 %" "false 0 $old" "1843.2MiB / 2GiB" "$pass"
expect "memory above 90 %" "false 0 $old" "1900MiB / 2GiB" "$warn" "above 90 %" "$runbook"
expect "all signs at once" "true 5 $recent" "2GiB / 2GiB" "$warn" "out-of-memory kill" "restarted 5" "above 90 %"
expect "not checked: no inspect" "" "300MiB / 2GiB" "$warn" "not checked"
expect "not checked: garbage inspect" "x y z" "300MiB / 2GiB" "$warn" "not checked"
expect "not checked: no usage" "false 0 $old" "" "$warn" "not checked"
expect "not checked: unknown unit" "false 0 $old" "200MB / 2GB" "$warn" "not checked"
expect "not checked: zero limit" "false 0 $old" "1MiB / 0B" "$warn" "not checked"
expect "not checked: unreadable start time with a restart" "false 1 garbage" "300MiB / 2GiB" "$warn" "not checked"
expect "unreadable start time without a restart is no matter" "false 0 garbage" "300MiB / 2GiB" "$pass"

if ((failures > 0)); then
  echo "object-store-restart: $failures failure(s)"
  exit 1
fi
echo "object-store-restart: all cases passed"
