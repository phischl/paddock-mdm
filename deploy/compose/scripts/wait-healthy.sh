#!/usr/bin/env bash
# Waits until every service of the stack is stably healthy (or, for one-shot services, exited with code 0).
# `docker compose up --wait` treats exited one-shot services as failures, hence this script.
#
# Stable means: every service healthy (or running, when it has no health check) on every poll for WAIT_STABLE seconds
# (default 30), and no container restarted in that window (RestartCount and State.StartedAt unchanged). A container
# in a crash loop is healthy for a moment between its restarts, and a single snapshot reported the stack healthy
# during one (PDK-1385). A restart in the window fails the wait at once with the service's last log lines. WAIT_TIMEOUT
# (default 900) bounds the wait for the window to begin; a window that has begun runs to its end, so the wait takes at
# most WAIT_TIMEOUT + WAIT_STABLE seconds.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"

timeout="${WAIT_TIMEOUT:-900}"
stable="${WAIT_STABLE:-30}"
interval="${WAIT_INTERVAL:-3}"
log_lines="${WAIT_LOG_LINES:-20}"
deadline=$((SECONDS + timeout))

# window_start is the time (now_ms) the current stability window began, -1 while none runs; base holds each container's
# "restart count|started at" at that time, first the same at the first poll that saw the container.
window_start=-1
declare -A base=() first=() current=() service_of=()

# show_logs <service> <container>: the container's last log lines, tokens redacted (lib.sh), to stderr.
show_logs() {
  echo "$1: last $log_lines log lines:" >&2
  { docker logs --tail "$log_lines" "$2" 2>&1 || true; } | redact_tokens | sed 's/^/  /' >&2
}

# now_ms: wall-clock milliseconds. SECONDS counts whole seconds and could cut the window short by up to one;
# EPOCHREALTIME's separator follows the locale.
now_ms() {
  local t="${EPOCHREALTIME/[.,]/}"
  printf '%s' "$((t / 1000))"
}

# restart_note <before> <after>: "restart count 3 -> 5" or "started again at <time>".
restart_note() {
  local before_count="${1%%|*}" after_count="${2%%|*}"
  if [[ "$before_count" != "$after_count" ]]; then
    printf 'restart count %s -> %s' "$before_count" "$after_count"
  else
    printf 'started again at %s' "${2#*|}"
  fi
}

while :; do
  pending=()
  failed=()
  unhealthy=()
  containers=()
  seen=0
  while IFS='|' read -r service name state health exit_code; do
    seen=$((seen + 1))
    case "$state" in
      exited)
        [[ "$exit_code" == "0" ]] || failed+=("$service (exit $exit_code)") ;;
      running)
        containers+=("$name")
        service_of["$name"]="$service"
        [[ -z "$health" || "$health" == "healthy" ]] || pending+=("$service ($health)")
        [[ "$health" != "unhealthy" ]] || unhealthy+=("$service|$name") ;;
      restarting)
        containers+=("$name")
        service_of["$name"]="$service"
        pending+=("$service ($state)") ;;
      *)
        pending+=("$service ($state)") ;;
    esac
  done < <(compose "$@" ps -a --format '{{.Service}}|{{.Name}}|{{.State}}|{{.Health}}|{{.ExitCode}}')

  if ((seen == 0)); then
    echo "no services found" >&2
    exit 1
  fi
  if ((${#failed[@]} > 0)); then
    echo "failed: ${failed[*]}" >&2
    exit 1
  fi

  current=()
  if ((${#containers[@]} > 0)); then
    while IFS='|' read -r name restarts started; do
      [[ -n "$name" ]] || continue
      current["${name#/}"]="$restarts|$started"
    done < <(docker inspect --format '{{.Name}}|{{.RestartCount}}|{{.State.StartedAt}}' "${containers[@]}" 2>/dev/null || true)
  fi
  for name in "${containers[@]}"; do
    if [[ -z "${current[$name]+set}" ]]; then
      # Removed between ps and inspect (recreated, or restarting): not stable on this poll.
      pending+=("${service_of[$name]} (not inspectable)")
    elif [[ -z "${first[$name]+set}" ]]; then
      first["$name"]="${current[$name]}"
    fi
  done

  if ((window_start >= 0)); then
    restarted=()
    for name in "${!base[@]}"; do
      if [[ -n "${current[$name]+set}" && "${current[$name]}" != "${base[$name]}" ]]; then
        restarted+=("$name")
      fi
    done
    if ((${#restarted[@]} > 0)); then
      for name in "${restarted[@]}"; do
        echo "restarted during the ${stable}s stability window: ${service_of[$name]} ($(restart_note "${base[$name]}" "${current[$name]}"))" >&2
      done
      for name in "${restarted[@]}"; do show_logs "${service_of[$name]}" "$name"; done
      exit 1
    fi
  fi

  if ((${#pending[@]} == 0)); then
    if ((window_start < 0)); then
      window_start="$(now_ms)"
      base=()
      for name in "${!current[@]}"; do base["$name"]="${current[$name]}"; done
    fi
    if (($(now_ms) - window_start >= stable * 1000)); then
      echo "all services healthy (stable for ${stable}s)"
      exit 0
    fi
  else
    window_start=-1
    if ((SECONDS > deadline)); then
      echo "timeout after ${timeout}s, still waiting for: ${pending[*]}" >&2
      # The last health check output names the reason, e.g. "session keys not loaded: OpenBao is sealed ...".
      for entry in "${unhealthy[@]}"; do
        reason="$(docker inspect --format '{{range .State.Health.Log}}{{.Output}}{{end}}' "${entry#*|}" 2>/dev/null | tail -n 1)"
        echo "${entry%%|*}: ${reason:-no health check output}" >&2
      done
      # A crash loop never completes a window: name the containers that restarted while this script waited.
      for name in "${!first[@]}"; do
        if [[ -n "${current[$name]+set}" && "${current[$name]}" != "${first[$name]}" ]]; then
          echo "restarted while waiting: ${service_of[$name]} ($(restart_note "${first[$name]}" "${current[$name]}"))" >&2
          show_logs "${service_of[$name]}" "$name"
        fi
      done
      exit 1
    fi
  fi
  sleep "$interval"
done
