#!/usr/bin/env bash
# Refuses `./paddock up` and `make up` when a PostgreSQL volume of this project holds a cluster of another major but
# none of the major this directory's pin runs (plan M23, amendment 2026-12-16 b). The official image would otherwise
# initialize an empty cluster in /var/lib/postgresql/<major>/docker beside the existing data, and the platform would
# start empty: after a release that moved POSTGRES_IMAGE, the way there is ./paddock upgrade, and after a rollback the
# previous release's directory. A volume that does not exist yet, or holds no cluster at all, passes (a new
# installation, a restore into a fresh volume).
# Exit 0: nothing to refuse; 1: refused (the reason on stderr).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"

# clusters <volume> <image>: the <major>/docker directories with a PG_VERSION in the volume, one per line.
# shellcheck disable=SC2016 # expanded by the container's shell
clusters() {
  # Pulled explicitly, never by the run: a guard that cannot read the volume must not be skipped.
  docker image inspect "$2" >/dev/null 2>&1 || docker pull "$2" >/dev/null </dev/null || return 1
  docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges -v "$1:/v:ro" --entrypoint sh "$2" \
    -c 'for d in /v/*/docker; do [ -f "$d/PG_VERSION" ] && echo "${d#/v/}"; done; true' </dev/null
}

paddock="postgres-data $PADDOCK_PG_MAJOR $POSTGRES_IMAGE"
audit="audit-postgres-data $PADDOCK_PG_MAJOR $POSTGRES_IMAGE"
authentik="authentik-postgres-data $AUTHENTIK_PG_MAJOR $AUTHENTIK_POSTGRES_IMAGE"
# The volumes of this host's clusters only (a development stack runs all three).
case "$(env_value PADDOCK_HOST)" in
  audit) entries=("$audit") ;;
  controlplane) entries=("$paddock" "$authentik") ;;
  *) entries=("$paddock" "$audit" "$authentik") ;;
esac
refused=0
for entry in "${entries[@]}"; do
  read -r vol major image <<<"$entry"
  vol="${PADDOCK_PROJECT}_$vol"
  docker volume inspect "$vol" >/dev/null 2>&1 || continue
  found="$(clusters "$vol" "$image")" || {
    echo "pg-major-guard: cannot read the volume $vol with $image" >&2
    exit 1
  }
  [[ -n "$found" ]] || continue
  grep -qx "$major/docker" <<<"$found" && continue
  echo "refusing to start: the volume $vol holds a PostgreSQL cluster in $(paste -sd ' ' <<<"$found") but none in $major/docker, the major this directory runs; starting would create an empty database beside it." >&2
  refused=1
done
((refused)) || exit 0

if [[ "$(env_value PADDOCK_ENV)" == development ]]; then
  echo "Development stack: upgrade its volumes in place with make pg-upgrade (BACKUP=1 when it runs with backups); never wipe them." >&2
elif compgen -G "$COMPOSE_DIR/.pg-upgrade.rolled-back-*" >/dev/null; then
  old="$(sed -n 's/^old=//p' "$COMPOSE_DIR/.upgrade-state" 2>/dev/null | tail -n 1)"
  record="$(basename "$(compgen -G "$COMPOSE_DIR/.pg-upgrade.rolled-back-*" | tail -n 1)")"
  echo "This directory was rolled back ($record): the previous release runs on the kept cluster; start it with ${old:-<old dir>}/paddock up, or upgrade again with ./paddock upgrade ${old:-<old dir>}." >&2
else
  echo "This release moves PostgreSQL to $PADDOCK_PG_MAJOR: run ./paddock upgrade <old bundle directory> from this directory (docs/operations/upgrade.md), not ./paddock up." >&2
fi
exit 1
