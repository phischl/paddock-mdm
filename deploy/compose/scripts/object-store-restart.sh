#!/usr/bin/env bash
# The ./paddock check --online item "object store: <service> restarts" (PDK-1107, RR-147):
#   object-store-restart.sh <service> "<OOMKilled> <RestartCount> <StartedAt>" "<MemUsage>"
# The second argument is `docker inspect --format '{{.State.OOMKilled}} {{.RestartCount}} {{.State.StartedAt}}'` of the
# RustFS container, the third what `docker stats --no-stream --format '{{.MemUsage}}'` prints, e.g. "200MiB / 2GiB".
# WARN when the last exit was an OOM kill, when the container restarted and started less than an hour ago (the count is
# cumulative since the container was created, so only a recent start tells a loop from an old restart), or when the memory
# use is above 90 % of the limit; the WARN names the runbook section of docs/operations/capacity.md. An empty or
# unparsable listing is a WARN "not checked", never a pass. Always exits 0: the item warns, it does not fail the check.
set -euo pipefail

service="${1:?usage: object-store-restart.sh <service> <inspect> <usage>}"
inspect="${2-}"
usage="${3-}"
item="object store: $service restarts"
runbook='docs/operations/capacity.md, "Object store after a large deletion"'
recent_seconds=3600

# bytes <value with unit>: see valkey-headroom.sh; LC_ALL=C because a decimal comma would read 1.5 as 1.
bytes() {
  LC_ALL=C awk -v v="$1" 'BEGIN {
    if (!match(v, /^[0-9]+(\.[0-9]+)?/)) exit 1
    n = substr(v, 1, RLENGTH); u = substr(v, RLENGTH + 1)
    f["B"] = 1; f["KiB"] = 1024; f["MiB"] = 1024 ^ 2; f["GiB"] = 1024 ^ 3; f["TiB"] = 1024 ^ 4
    if (!(u in f)) exit 1
    printf "%.0f\n", n * f[u]
  }'
}

not_checked() {
  echo "WARN  $item"
  echo "      - not checked: $1"
  exit 0
}

read -r oom restarts started _ <<<"$inspect"
if ! [[ "${oom-}" == true || "${oom-}" == false ]] || ! [[ "${restarts-}" =~ ^[0-9]+$ ]]; then
  not_checked "no state of the $service container (docker inspect failed or it does not run): \"$inspect\""
fi
[[ "$usage" == *" / "* ]] || not_checked "no usage of the $service container (docker stats failed): \"$usage\""
used="$(bytes "${usage%% / *}")" || not_checked "unreadable usage \"$usage\""
limit="$(bytes "${usage##* / }")" || not_checked "unreadable usage \"$usage\""
((limit > 0)) || not_checked "unreadable usage \"$usage\""
percent=$((used * 100 / limit))

# PADDOCK_CHECK_NOW (epoch seconds) exists for the test only.
now="${PADDOCK_CHECK_NOW:-$(date +%s)}"
recent=""
if started_epoch="$(date -d "$started" +%s 2>/dev/null)"; then
  ((now - started_epoch < recent_seconds)) && recent=1
elif ((restarts > 0)); then
  not_checked "unreadable start time \"$started\""
fi

reasons=()
[[ "$oom" == true ]] && reasons+=("the last exit was an out-of-memory kill")
((restarts > 0)) && [[ -n "$recent" ]] && reasons+=("restarted $restarts time(s), the last start is less than an hour ago")
((used * 10 > limit * 9)) && reasons+=("${usage%% / *} of ${usage##* / } in use ($percent %), above 90 %")

if ((${#reasons[@]} == 0)); then
  echo "PASS  $item"
  echo "      - no out-of-memory kill, no recent restart, $percent % of the memory limit in use"
else
  echo "WARN  $item"
  for r in "${reasons[@]}"; do echo "      - $r"; done
  echo "      - a loop of kills after a large deletion is fixed by the runbook ($runbook)"
fi
