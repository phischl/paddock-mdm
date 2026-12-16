#!/usr/bin/env bash
# Tests of wait-healthy.sh (`make test`): on timeout it names the last health check output of every unhealthy service
# (plan M8x decision 29); it reports healthy only after a stability window without restarts (PDK-1385). docker is a
# stub on PATH that plays a scenario: poll n of `compose ps` prints <scenario>/ps.<n> and the inspect of that poll
# <scenario>/inspect.<n>, the highest numbered file once n passes the last one; <scenario>/.times logs each
# poll's time.
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/wait-healthy.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0

mkdir "$work/bin"
cat >"$work/bin/docker" <<'EOF'
#!/usr/bin/env bash
# pick <kind>: the scenario file of the current poll, else the highest numbered one.
pick() {
  local n f
  n="$(cat "$SCENARIO/.poll")"
  while ((n > 0)); do
    f="$SCENARIO/$1.$n"
    if [[ -f "$f" ]]; then cat "$f"; return; fi
    n=$((n - 1))
  done
}
case "$1" in
  compose)
    echo $(($(cat "$SCENARIO/.poll" 2>/dev/null || echo 0) + 1)) >"$SCENARIO/.poll"
    echo "$(cat "$SCENARIO/.poll") ${EPOCHREALTIME/,/.}" >>"$SCENARIO/.times"
    pick ps ;;
  inspect)
    if [[ "$3" == *RestartCount* ]]; then
      pick inspect
    else
      [[ "${*: -1}" == paddock-paddock-api-1 ]] || exit 1
      printf 'readyz: 503 Service Unavailable: not ready: session keys not loaded\nreadyz: 503 Service Unavailable: not ready: session keys not loaded: OpenBao is sealed or unreachable (docs/operations/openbao.md section 2)\n'
    fi ;;
  logs)
    printf '%s: worker boot failed\n%s: ImproperlyConfigured: No base URL is configured token=s3cr3t\n' "${*: -1}" "${*: -1}" ;;
esac
EOF
chmod +x "$work/bin/docker"

# scenario <name> <kind>.<n>=<lines separated by ;> …: writes the scenario's files, prints its directory.
scenario() {
  local dir="$work/$1" spec
  shift
  mkdir "$dir"
  echo 0 >"$dir/.poll"
  for spec in "$@"; do
    tr ';' '\n' <<<"${spec#*=}" >"$dir/${spec%%=*}"
  done
  printf '%s' "$dir"
}

# run <scenario dir> <timeout> [stable]: runs the script, prints its output and "rc=<exit code>".
run() {
  local rc=0 out
  out="$(SCENARIO="$1" PATH="$work/bin:$PATH" PADDOCK_ENV=development WAIT_TIMEOUT="$2" WAIT_STABLE="${3:-1}" \
    WAIT_INTERVAL=0.1 timeout 30 bash "$script" 2>&1)" || rc=$?
  printf '%s\nrc=%s\n' "$out" "$rc"
}

# check <name> <pattern> <output>
check() {
  if grep -qF -- "$2" <<<"$3"; then
    echo "ok   $1"
  else
    echo "FAIL $1: output lacks '$2':"
    printf '%s\n' "$3"
    failures=$((failures + 1))
  fi
}

# check_not <name> <pattern> <output>
check_not() {
  if grep -qF -- "$2" <<<"$3"; then
    echo "FAIL $1: output has '$2':"
    printf '%s\n' "$3"
    failures=$((failures + 1))
  else
    echo "ok   $1"
  fi
}

api=paddock-paddock-api-1
pg=paddock-postgres-1
caddy=paddock-caddy-1
t0=2026-12-15T13:55:00Z
t1=2026-12-15T13:55:32Z

# Timeout: the pending services and the reason of the unhealthy one.
dir="$(scenario timeout \
  "ps.1=paddock-api|$api|running|unhealthy|0;paddock-worker|paddock-paddock-worker-1|running|starting|0;postgres|$pg|running|healthy|0" \
  "inspect.1=/$api|0|$t0;/paddock-paddock-worker-1|0|$t0;/$pg|0|$t0")"
out="$(run "$dir" 0)"
check "timeout: exit 1" "rc=1" "$out"
check "timeout: pending services" "still waiting for: paddock-api (unhealthy) paddock-worker (starting)" "$out"
check "timeout: reason of the unhealthy service" "paddock-api: readyz: 503 Service Unavailable: not ready: session keys not loaded: OpenBao is sealed or unreachable (docs/operations/openbao.md section 2)" "$out"
check_not "timeout: no reason for a service that is not unhealthy" "paddock-worker:" "$out"

# Crash loop: healthy at every poll, but the restart count grows between two polls inside the window.
dir="$(scenario crashloop \
  "ps.1=authentik-server|$api|running|healthy|0;postgres|$pg|running|healthy|0" \
  "inspect.1=/$api|52|$t0;/$pg|0|$t0" \
  "inspect.3=/$api|53|$t1;/$pg|0|$t0")"
out="$(run "$dir" 900)"
check "crash loop: exit 1" "rc=1" "$out"
check "crash loop: the restarted service" "restarted during the 1s stability window: authentik-server (restart count 52 -> 53)" "$out"
check "crash loop: its last log lines" "  $api: ImproperlyConfigured: No base URL is configured" "$out"
check "crash loop: tokens redacted in the log lines" "token=<redacted>" "$out"
check_not "crash loop: not reported healthy" "all services healthy" "$out"
check_not "crash loop: no log lines of a stable service" "$pg: worker boot failed" "$out"

# Crash loop seen as Docker's restarting state inside the window.
dir="$(scenario restarting \
  "ps.1=authentik-server|$api|running|healthy|0" "inspect.1=/$api|7|$t0" \
  "ps.3=authentik-server|$api|restarting||0" "inspect.3=/$api|8|$t1")"
out="$(run "$dir" 900)"
check "restarting state: exit 1" "rc=1" "$out"
check "restarting state: the restarted service" "authentik-server (restart count 7 -> 8)" "$out"

# Crash loop that never stays up for a window: the timeout names the restarts.
dir="$(scenario loop-timeout \
  "ps.1=authentik-server|$api|running|starting|0" "inspect.1=/$api|1|$t0" \
  "ps.2=authentik-server|$api|restarting||0" "inspect.2=/$api|2|$t1" \
  "ps.3=authentik-server|$api|running|starting|0" "inspect.3=/$api|3|$t1")"
out="$(run "$dir" 1)"
check "loop timeout: exit 1" "rc=1" "$out"
check "loop timeout: restart while waiting" "restarted while waiting: authentik-server (restart count 1 -> 3)" "$out"
check "loop timeout: its last log lines" "authentik-server: last 20 log lines:" "$out"

# Slow but stable: starting for a while, then healthy without restarts; a one-shot exited 0 and a service without a
# health check running throughout.
dir="$(scenario slow-stable \
  "ps.1=paddock-api|$api|running|starting|0;caddy|$caddy|running||0;paddock-migrate|paddock-paddock-migrate-1|exited||0" \
  "inspect.1=/$api|0|$t0;/$caddy|0|$t0" \
  "ps.4=paddock-api|$api|running|healthy|0;caddy|$caddy|running||0;paddock-migrate|paddock-paddock-migrate-1|exited||0")"
started="$SECONDS"
out="$(run "$dir" 900 2)"
check "slow but stable: exit 0" "rc=0" "$out"
check "slow but stable: reported healthy after the window" "all services healthy (stable for 2s)" "$out"
polls="$(cat "$dir/.poll")"
if ((polls < 6 || SECONDS - started < 2)); then
  echo "FAIL slow but stable: success after $polls polls and $((SECONDS - started)) s, before the 2 s window from poll 4"
  failures=$((failures + 1))
else
  echo "ok   slow but stable: the window was observed ($polls polls)"
fi

# No health check: running is not enough when the container is started again inside the window (same restart count,
# a manual restart or a recreate).
dir="$(scenario no-healthcheck \
  "ps.1=caddy|$caddy|running||0" "inspect.1=/$caddy|0|$t0" "inspect.3=/$caddy|0|$t1")"
out="$(run "$dir" 900)"
check "no health check, restarted: exit 1" "rc=1" "$out"
check "no health check, restarted: the service" "caddy (started again at $t1)" "$out"

# A window that ends in a non-healthy poll without a restart starts again; the wait succeeds after a full new window.
dir="$(scenario flap \
  "ps.1=paddock-api|$api|running|healthy|0" "inspect.1=/$api|0|$t0" \
  "ps.3=paddock-api|$api|running|unhealthy|0" \
  "ps.4=paddock-api|$api|running|healthy|0")"
out="$(run "$dir" 900 2)"
check "flap without restart: exit 0" "rc=0" "$out"
# Without the reset the window from poll 1 would end less than 2 s after poll 4, the first healthy poll again.
window_ms="$(awk '$1 == 4 { t4 = $2 } END { printf "%d", ($2 - t4) * 1000 }' "$dir/.times")"
if ((window_ms >= 2000)); then
  echo "ok   flap without restart: a new window from poll 4 (${window_ms} ms)"
else
  echo "FAIL flap without restart: success ${window_ms} ms after poll 4, the window did not start again"
  failures=$((failures + 1))
fi

if ((failures > 0)); then
  echo "wait-healthy: $failures failure(s)"
  exit 1
fi
echo "wait-healthy: all cases passed"
