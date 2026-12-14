#!/usr/bin/env bash
# Tests of caddy-config-sync.sh (`make test`, PDK-1199): a Caddy whose mounted files differ from the host's is
# restarted, one that matches is left alone. docker is a stub on PATH; the "container" is a directory of files.
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/caddy-config-sync.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0

mkdir -p "$work/host" "$work/box"
printf 'new config\n' >"$work/host/Caddyfile"

cat >"$work/docker" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  compose) echo caddy-id ;;
  inspect) echo "$WORK/host/Caddyfile|/etc/caddy/Caddyfile" ;;
  exec) sha256sum <"$WORK/box/Caddyfile" | sed 's/-$/\/etc\/caddy\/Caddyfile/' ;;
  restart) echo "$2" >>"$WORK/restarts" ;;
esac
STUB
chmod +x "$work/docker"

# run <name> <running content> <expect restart: yes|no>
run() {
  printf '%s\n' "$2" >"$work/box/Caddyfile"
  rm -f "$work/restarts"
  PATH="$work:$PATH" WORK="$work" PADDOCK_ENV=development bash "$script" >/dev/null 2>&1
  local restarted=no
  [[ -f "$work/restarts" ]] && restarted=yes
  if [[ "$restarted" == "$3" ]]; then
    echo "ok   $1"
  else
    echo "FAIL $1: restarted=$restarted, want $3"
    failures=$((failures + 1))
  fi
}

run "stale configuration restarts caddy" "old config" yes
run "current configuration leaves caddy running" "new config" no

if ((failures > 0)); then
  echo "caddy-config-sync: $failures failure(s)"
  exit 1
fi
echo "caddy-config-sync: all cases passed"
