#!/usr/bin/env bash
# Restarts a running Caddy whose mounted configuration files differ from the ones on the host (PDK-1199).
# The files are bind-mounted one by one: a checkout or an in-place file replacement gives them a new inode, the running
# container keeps the old one, and `compose up -d` sees an unchanged service definition and leaves it alone. A restart
# makes Docker resolve the mount sources again.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"

id="$(compose --profile '*' ps -q caddy </dev/null)" || exit 0
[[ -n "$id" ]] || exit 0

stale=()
while IFS='|' read -r source destination; do
  [[ -n "$source" && -f "$source" ]] || continue
  want="$(sha256sum <"$source")"
  have="$(docker exec "$id" sha256sum "$destination" 2>/dev/null </dev/null || true)"
  [[ "${have%% *}" == "${want%% *}" ]] || stale+=("$destination")
done < <(docker inspect -f '{{range .Mounts}}{{if eq .Type "bind"}}{{.Source}}|{{.Destination}}{{"\n"}}{{end}}{{end}}' "$id")

if ((${#stale[@]} > 0)); then
  echo "caddy runs on stale configuration (${stale[*]}); restarting it"
  docker restart "$id" >/dev/null
fi
