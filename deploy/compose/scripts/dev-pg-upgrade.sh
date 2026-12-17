#!/usr/bin/env bash
# `make pg-upgrade`: the development stack's PostgreSQL major upgrade in place, with the image paddock-pg-upgrade that
# ./paddock upgrade uses (plan M23 decisions 10 and 12, amendment 2026-12-16 b). A development stack is never wiped
# for a new major (decisions-alpha13 §M32): its OpenBao, Fleet and object stores hold state that is not set up again.
#   dev-pg-upgrade.sh             before `make up`: the clusters of postgres-data and audit-postgres-data that hold the
#                                 previous major and not yet the pinned one are upgraded in copy mode; with backups
#                                 (BACKUP=1) the spool is pushed empty first. The stack is stopped, never taken down:
#                                 no container, network or volume is removed, and Authentik's cluster keeps its pin.
#   dev-pg-upgrade.sh --after-up  after `make up`: vacuumdb in each upgraded cluster and, with backups, stanza-upgrade.
# The old cluster stays in /var/lib/postgresql/<old major>/docker. Development only (require_development).
# Exit 0: done or nothing to do; 1: a step failed (the old clusters are unchanged up to the upgrade itself).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# An explicit image (make pg-upgrade PG_UPGRADE_IMAGE=…) wins over .env, which lib.sh exports over the environment.
explicit_image="${PADDOCK_PG_UPGRADE_IMAGE:-}"
# shellcheck source=lib.sh
. "$here/lib.sh"
# shellcheck source=pg-upgrade.sh
. "$here/pg-upgrade.sh"
require_development

NEW="$PADDOCK_PG_MAJOR"
OLD=$((NEW - 1))
IMAGE="${explicit_image:-${PADDOCK_PG_UPGRADE_IMAGE:-paddock-pg-upgrade:dev}}"
export PADDOCK_PG_UPGRADE_IMAGE="$IMAGE"
# pg-upgrade.sh's helpers read these.
UG_PROJECT="$PADDOCK_PROJECT"
UG_NEW="$COMPOSE_DIR"

die() {
  echo "pg-upgrade: $1" >&2
  exit 1
}

# backups: the stack runs pgBackRest (make up BACKUP=1).
backups() { [[ -n "${BACKUP:-}" ]]; }

# clusters_of <volume>: the <major>/docker directories with a PG_VERSION in the volume, one per line.
# shellcheck disable=SC2016 # expanded by the container's shell
clusters_of() {
  pgu_run "$1" --entrypoint sh "$IMAGE" -c 'for d in /var/lib/postgresql/*/docker; do [ -f "$d/PG_VERSION" ] && echo "${d#/var/lib/postgresql/}"; done; true' </dev/null
}

# modified_of <volume> <major>: the epoch of the control file's last modification, read offline. Unlike the latest checkpoint time it moves at every
# startup and shutdown, so it shows which cluster ran last; the C-locale time has no zone (UTC).
modified_of() {
  local t
  t="$(pgu_run "$1" --entrypoint sh "$IMAGE" -c \
    "LC_ALL=C /usr/lib/postgresql/$2/bin/pg_controldata /var/lib/postgresql/$2/docker" </dev/null |
    sed -n 's/^pg_control last modified: *//p')" || return 1
  [[ -n "$t" ]] && TZ=UTC0 date -d "$t" +%s 2>/dev/null
}

if [[ "${1:-}" == --after-up ]]; then
  while read -r svc vol db; do
    docker volume inspect "${PADDOCK_PROJECT}_$vol" >/dev/null 2>&1 || continue
    echo "+ vacuumdb in $svc ($db)"
    compose exec -T "$svc" vacuumdb -U postgres --all --analyze-in-stages --missing-stats-only </dev/null
  done < <(pgu_clusters lab)
  if backups; then
    # The backup role hands pgBackRest the key soon after up; until then stanza-upgrade exits 3.
    for i in $(seq 1 24); do
      rc=0
      echo "+ pgbackrest stanza-upgrade (stanza paddock)"
      compose run --rm --no-deps -T pgbackrest stanza-upgrade </dev/null || rc=$?
      ((rc == 3)) || break
      echo "waiting for the backup role to hand pgBackRest the key ($i/24)"
      sleep 5
    done
    ((rc == 0)) || die "stanza-upgrade of paddock failed (exit $rc); backups of the Paddock database wait for it"
  fi
  echo "pg-upgrade: the development stack runs PostgreSQL $NEW; the PostgreSQL $OLD clusters stay in $OLD/docker"
  exit 0
elif [[ -n "${1:-}" ]]; then
  echo "usage: dev-pg-upgrade.sh [--after-up]" >&2
  exit 2
fi

todo=()
while read -r svc vol db; do
  v="${PADDOCK_PROJECT}_$vol"
  docker volume inspect "$v" >/dev/null 2>&1 || continue
  found="$(clusters_of "$v")" || die "cannot read the volume $v with $IMAGE"
  if grep -qx "$NEW/docker" <<<"$found" && grep -qx "$OLD/docker" <<<"$found"; then
    # Both is the normal state after an upgrade (the old cluster is kept). It is also what an abandoned new-major run
    # leaves behind after a return to the old major, and then "already upgraded" would start the abandoned cluster
    # (PDK-1417). The live cluster is the one whose control file changed last: after an upgrade that is the new one.
    old_ts="$(modified_of "$v" "$OLD")" || old_ts=""
    new_ts="$(modified_of "$v" "$NEW")" || new_ts=""
    if [[ -n "$old_ts" && -n "$new_ts" ]] && ((new_ts > old_ts)); then
      echo "pg-upgrade: $v already holds PostgreSQL $NEW"
    else
      die "$v holds both $OLD/docker and $NEW/docker and $NEW/docker is not the one that ran last (or the control files cannot be read), so it is not clear which is the live cluster; the stack is pinned to PostgreSQL $NEW. Nothing was changed. Move the abandoned one aside, for example: docker run --rm -v $v:/v --entrypoint mv $IMAGE /v/$NEW /v/$NEW.stale (the stale PostgreSQL $NEW cluster of a return to $OLD) or /v/$OLD /v/$OLD.stale, then run make pg-upgrade again"
    fi
  elif grep -qx "$NEW/docker" <<<"$found"; then
    echo "pg-upgrade: $v already holds PostgreSQL $NEW"
  elif grep -qx "$OLD/docker" <<<"$found"; then
    todo+=("$svc $vol $db")
  elif [[ -n "$found" ]]; then
    die "$v holds $(paste -sd ' ' <<<"$found"), neither PostgreSQL $OLD nor $NEW: one major at a time"
  fi
done < <(pgu_clusters lab)
if ((${#todo[@]} == 0)); then
  echo "pg-upgrade: nothing to upgrade"
  exit 0
fi

lines=()
for entry in "${todo[@]}"; do
  read -r svc vol db <<<"$entry"
  # The official image initializes every cluster with its defaults; only the checksum setting is read (offline, from
  # the control file). pg_upgrade --check refuses a locale or encoding that does not match.
  ver="$(pgu_run "${PADDOCK_PROJECT}_$vol" --entrypoint sh "$IMAGE" -c \
    "LC_ALL=C /usr/lib/postgresql/$OLD/bin/pg_controldata /var/lib/postgresql/$OLD/docker" </dev/null |
    sed -n 's/^Data page checksum version: *//p')" || ver=""
  [[ "$ver" =~ ^[0-9]+$ ]] || die "cannot read the control file of $OLD/docker in ${PADDOCK_PROJECT}_$vol"
  checksums=off
  ((ver == 0)) || checksums=on
  lines+=("cluster=$svc volume=$vol database=$db old=$OLD new=$NEW superuser=postgres locale=en_US.utf8 encoding=UTF8 checksums=$checksums")
done

# The old cluster's system identifier for the backup role (PADDOCK_BACKUP_PRIOR_SYSTEM_IDENTIFIER through lib.sh), read
# while it runs: the identity of the backup set when no local manifest.json carries it (plan M23 amendment 2026-12-16 c,
# decision 25). A stopped stack has nothing to read; its backups left a manifest.json, if any.
if [[ " ${todo[*]} " == *" postgres "* && -n "$(compose ps -q --status running postgres </dev/null 2>/dev/null)" ]]; then
  rm -f "$COMPOSE_DIR/.pg-upgrade.tmp"
  pgu_record_system_identifier "$COMPOSE_DIR/.pg-upgrade.tmp" compose || die "nothing was changed"
  mv -T "$COMPOSE_DIR/.pg-upgrade.tmp" "$COMPOSE_DIR/.pg-upgrade"
fi

# With backups, the old cluster stops first (archiving its last segments) and the running backup role's pgBackRest
# pushes the spool empty: a segment of the old cluster left there would block the new major's archive after
# stanza-upgrade (plan M23 amendment 2026-12-16 b, fix b). The push needs the running backup role's key; a cluster that
# does not run has written nothing since the role last pushed.
if backups && [[ -n "$(compose ps -q --status running postgres </dev/null 2>/dev/null)" ]]; then
  echo "+ compose stop -t $PGU_STOP_S postgres; pgbackrest flush (major $OLD)"
  compose stop -t "$PGU_STOP_S" postgres </dev/null || die "cannot stop postgres; nothing was changed"
  PADDOCK_PG_KEPT_MAJOR="$OLD" compose run --rm --no-deps -T --entrypoint bash -e PADDOCK_PG_KEPT_MAJOR pgbackrest \
    -c "$PGU_KEPT_ENTRY" _ flush </dev/null || {
    compose start postgres </dev/null || true
    die "the spool of stanza paddock could not be pushed (does the backup role run? start the stack as it was, then make pg-upgrade again); nothing was changed"
  }
fi
# Only the PostgreSQL clusters get PGU_STOP_S for their shutdown checkpoint; every other service stops first with
# Docker's default, as in production: a service that ignored TERM held the whole stop for PGU_STOP_S (PDK-1414).
services="$(compose --profile '*' config --services </dev/null)" || die "cannot list the services; nothing was changed"
clusters=() rest=()
for s in $services; do
  case "$s" in
    postgres | audit-postgres | authentik-postgres) clusters+=("$s") ;;
    *) rest+=("$s") ;;
  esac
done
echo "+ compose stop (every service but the clusters; no container, network or volume is removed)"
((${#rest[@]} == 0)) || compose --profile '*' stop "${rest[@]}" </dev/null || die "cannot stop the stack; nothing was changed"
echo "+ compose stop -t $PGU_STOP_S ${clusters[*]}"
((${#clusters[@]} == 0)) || compose --profile '*' stop -t "$PGU_STOP_S" "${clusters[@]}" </dev/null ||
  die "cannot stop the stack; nothing was changed"

for mode in check upgrade; do
  done_lines=()
  for line in "${lines[@]}"; do
    if ! pgu_tool "$mode" "$line"; then
      for d in "${done_lines[@]}"; do
        [[ "$mode" == upgrade ]] || break
        pgu_run "${PADDOCK_PROJECT}_$(pgu_field "$d" volume)" --entrypoint rm "$IMAGE" -rf "/var/lib/postgresql/$NEW/docker" </dev/null || true
      done
      die "paddock-pg-upgrade $mode of $(pgu_field "$line" cluster) failed (see above); the PostgreSQL $OLD clusters are unchanged: start the stack of the previous commit, or fix the cause and run make pg-upgrade again"
    fi
    done_lines+=("$line")
  done
done
echo "pg-upgrade: upgraded to PostgreSQL $NEW: ${todo[*]%% *}"
