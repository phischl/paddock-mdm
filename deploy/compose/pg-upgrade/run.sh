#!/usr/bin/env bash
# The entry point of the image paddock-pg-upgrade (plan M23 decision 10): pg_upgrade of one cluster in copy mode.
#   paddock-pg-upgrade check|upgrade --old <major> --new <major> --superuser <name> --locale <name>
#                      --encoding <name> --checksums on|off
# The cluster's volume is mounted at /var/lib/postgresql; the old cluster lives in <old>/docker, the new one is created
# in <new>/docker. `check` runs `pg_upgrade --check` and removes the new directory again; `upgrade` keeps it, with the
# old cluster's pg_hba.conf and postgresql.auto.conf. The old cluster's files are only read: it stays the rollback
# (ADR 0047 amendment 2026-12-10). Everything this script writes lies below <new>/ and the work directory.
# Exit codes: 0 ok, 1 the check or the upgrade failed, 2 usage or a precondition.
set -euo pipefail

ROOT="${PADDOCK_PG_UPGRADE_ROOT:-/var/lib/postgresql}"
WORK="$ROOT/pg-upgrade-work"

usage() {
  echo "usage: paddock-pg-upgrade check|upgrade --old <major> --new <major> --superuser <name> --locale <name> --encoding <name> --checksums on|off" >&2
  exit 2
}

die() {
  echo "paddock-pg-upgrade: $1" >&2
  exit "${2:-1}"
}

# official_conf <file>: the edit the official postgres image makes to its sample postgresql.conf when it is built; the
# image's entry point changes nothing else in the file, so this line is the only one a Paddock cluster's postgresql.conf
# may differ by from a fresh initdb of its major.
official_conf() { sed -ri "s!^#?(listen_addresses)\s*=\s*\S+.*!\1 = '*'!" "$1"; }

# cleanup removes what this run created; the old cluster is never touched.
cleanup() {
  [[ -z "${NEW_CREATED:-}" ]] || rm -rf "$NEW_DIR"
  rm -rf "$WORK"
}

mode="${1:-}"
[[ "$mode" == check || "$mode" == upgrade ]] || usage
shift
old="" new="" superuser="" locale="" encoding="" checksums=""
while (($#)); do
  [[ $# -ge 2 ]] || usage
  case "$1" in
    --old) old="$2" ;;
    --new) new="$2" ;;
    --superuser) superuser="$2" ;;
    --locale) locale="$2" ;;
    --encoding) encoding="$2" ;;
    --checksums) checksums="$2" ;;
    *) usage ;;
  esac
  shift 2
done
[[ "$old" =~ ^[1-9][0-9]*$ && "$new" =~ ^[1-9][0-9]*$ ]] || usage
((new == old + 1)) || die "--new $new is not the major after --old $old: pg_upgrade here moves one major at a time" 2
[[ "$superuser" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "--superuser '$superuser' is no role name" 2
[[ "$locale" =~ ^[A-Za-z0-9_.@-]+$ ]] || die "--locale '$locale' is no locale name" 2
[[ "$encoding" =~ ^[A-Za-z0-9_]+$ ]] || die "--encoding '$encoding' is no encoding name" 2
case "$checksums" in
  on) checksum_flag=--data-checksums ;;
  off) checksum_flag=--no-data-checksums ;;
  *) usage ;;
esac

OLD_BIN="/usr/lib/postgresql/$old/bin"
NEW_BIN="/usr/lib/postgresql/$new/bin"
OLD_DIR="$ROOT/$old/docker"
NEW_DIR="$ROOT/$new/docker"
[[ -x "$OLD_BIN/pg_ctl" && -x "$NEW_BIN/pg_upgrade" ]] || die "this image has no PostgreSQL $old and $new binaries" 2
[[ "$(cat "$OLD_DIR/PG_VERSION" 2>/dev/null)" == "$old" ]] || die "$OLD_DIR/PG_VERSION does not say $old: no cluster of PostgreSQL $old here" 2
state="$(LC_ALL=C "$OLD_BIN/pg_controldata" "$OLD_DIR" 2>/dev/null | sed -n 's/^Database cluster state: *//p')"
[[ "$state" == "shut down" ]] ||
  die "the cluster in $OLD_DIR is '${state:-unreadable}', not 'shut down': stop it cleanly first (./paddock down)" 2
if [[ -d "$NEW_DIR" && -n "$(ls -A "$NEW_DIR")" ]]; then
  die "$NEW_DIR exists and is not empty: an earlier upgrade's cluster? It is never overwritten" 2
fi
[[ ! -e "$WORK" ]] || rm -rf "$WORK"

trap 'cleanup' EXIT
NEW_CREATED=1
mkdir -p "$WORK" "$ROOT/$new"
echo "paddock-pg-upgrade: initdb of PostgreSQL $new in $NEW_DIR (libc, $locale, $encoding, checksums $checksums)"
"$NEW_BIN/initdb" -D "$NEW_DIR" --username="$superuser" --locale-provider=libc --locale="$locale" --encoding="$encoding" \
  "$checksum_flag" >"$WORK/initdb.log" 2>&1 || {
  cat "$WORK/initdb.log" >&2
  die "initdb of the new cluster failed"
}

# postgresql.conf: the new initdb's file. The old file may differ from a fresh initdb of its own major only by the
# official image's edit; anything else is a setting this upgrade would silently drop, so it stops and names the lines.
"$OLD_BIN/initdb" -D "$WORK/fresh" --username="$superuser" --locale-provider=libc --locale="$locale" --encoding="$encoding" \
  "$checksum_flag" >"$WORK/fresh.log" 2>&1 || {
  cat "$WORK/fresh.log" >&2
  die "initdb of a fresh PostgreSQL $old cluster (the comparison of postgresql.conf) failed"
}
official_conf "$WORK/fresh/postgresql.conf"
if ! foreign="$(diff "$WORK/fresh/postgresql.conf" "$OLD_DIR/postgresql.conf")"; then
  echo "paddock-pg-upgrade: $OLD_DIR/postgresql.conf differs from a fresh PostgreSQL $old file in these lines (< fresh, > this cluster):" >&2
  grep '^[<>]' <<<"$foreign" >&2 || true
  die "settings belong in postgresql.auto.conf (ALTER SYSTEM) or the Compose command, not in postgresql.conf; nothing was changed"
fi

cd "$WORK"
upgrade=("$NEW_BIN/pg_upgrade" --old-bindir="$OLD_BIN" --new-bindir="$NEW_BIN" --old-datadir="$OLD_DIR"
  --new-datadir="$NEW_DIR" --username="$superuser" --socketdir="$WORK" --copy)
echo "paddock-pg-upgrade: pg_upgrade --check"
"${upgrade[@]}" --check || die "pg_upgrade --check failed (see above); nothing was changed"
if [[ "$mode" == check ]]; then
  echo "paddock-pg-upgrade: check passed; the new directory is removed again"
  exit 0
fi

echo "paddock-pg-upgrade: pg_upgrade --copy"
"${upgrade[@]}" || die "pg_upgrade failed (see above); the new directory is removed, the old cluster is unchanged"
official_conf "$NEW_DIR/postgresql.conf"
cp -p "$OLD_DIR/pg_hba.conf" "$NEW_DIR/pg_hba.conf"
cp -p "$OLD_DIR/postgresql.auto.conf" "$NEW_DIR/postgresql.auto.conf"
NEW_CREATED=""
echo "paddock-pg-upgrade: PostgreSQL $old in $OLD_DIR upgraded to $new in $NEW_DIR; the old directory stays for the rollback"
