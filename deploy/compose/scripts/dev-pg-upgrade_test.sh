#!/usr/bin/env bash
# Test (`make test`, plan M23 amendment 2026-12-16 b, decisions-alpha13 §M32) of dev-pg-upgrade.sh, the in-place
# PostgreSQL major upgrade of a development stack (`make pg-upgrade`). It refuses outside development; it never takes the
# stack down or removes a volume (OpenBao and the other volumes stay); with backups the old cluster stops and the spool is
# pushed before the stack stops; every cluster is checked before any is upgraded; a failed check changes nothing and a
# failed upgrade removes the new directories again; a volume on the pinned major is left alone; Authentik's is never read;
# --after-up runs vacuumdb and, with backups, stanza-upgrade. docker is a stub on PATH that answers from
# FIXTURE_<volume> (the <major>/docker directories it holds) and logs every call.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
check() { # check <name> <condition results, 0 or 1 each: all must be 0>
  if [[ "$2" =~ ^0+$ ]]; then echo "ok   $1"; else echo "FAIL $1"; failures=$((failures + 1)); fi
}

mkdir -p "$work/bin" "$work/c/scripts"
cat >"$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
printf 'docker %s\n' "${*//$'\n'/ }" >>"$FIXTURE_CALLS"
[[ -z "${PADDOCK_PG_KEPT_MAJOR:-}" ]] || echo "kept-major=$PADDOCK_PG_KEPT_MAJOR" >>"$FIXTURE_CALLS"
var() { local v="${1#t_}"; v="${v%%:*}"; v="${v//-/_}"; echo "FIXTURE_${v}"; }
case "$1 $2" in
  "volume inspect") n="$(var "$3")"; [[ -n "${!n+set}" ]] ;;
  "run "*)
    vol=""
    for a in "$@"; do case "$a" in t_*:/var/lib/postgresql) vol="${a%%:*}" ;; esac; done
    case " $* " in
      *"for d in /var/lib/postgresql/*/docker"*) n="$(var "$vol")"; printf '%b' "${!n:-}" ;;
      *pg_controldata*)
        echo "Data page checksum version:           ${FIXTURE_CHECKSUM:-1}"
        case " $* " in
          *"/18/bin/pg_controldata"*)
            echo "pg_control last modified:             ${FIXTURE_MOD_18-Tue Dec 15 18:46:45 2026}"
            echo "Time of latest checkpoint:            ${FIXTURE_CKPT_18-Tue Dec 15 18:46:45 2026}" ;;
          *"/19/bin/pg_controldata"*)
            echo "pg_control last modified:             ${FIXTURE_MOD_19-Wed Dec 16 11:51:22 2026}"
            echo "Time of latest checkpoint:            ${FIXTURE_CKPT_19-Wed Dec 16 11:51:22 2026}" ;;
        esac
        ;;
      *" check --old "*) exit "${FIXTURE_CHECK_EXIT:-0}" ;;
      *" upgrade --old "*) [[ "$vol" != "${FIXTURE_UPGRADE_FAIL:-none}" ]] ;;
    esac
    ;;
  "compose "*)
    case " $* " in
      *" _ flush "*) exit "${FIXTURE_FLUSH_EXIT:-0}" ;;
      *" ps -q --status running postgres "*) [[ -n "${FIXTURE_STOPPED:-}" ]] || echo c ;;
      *pg_control_system*) echo "${FIXTURE_SYSID-7451284569873654321}" ;;
      *" config --services "*) printf '%s\n' server postgres audit-postgres authentik-postgres pgbackrest pgbackrest-authentik ;;
      *" pgbackrest stanza-upgrade "*) exit "${FIXTURE_STANZA_EXIT:-0}" ;;
    esac
    ;;
esac
STUB
chmod +x "$work/bin/docker"
cp "$here/lib.sh" "$here/pg-upgrade.sh" "$here/dev-pg-upgrade.sh" "$work/c/scripts/"
printf 'POSTGRES_IMAGE=postgres:19.0@sha256:aa\nAUTHENTIK_POSTGRES_IMAGE=postgres:18.7@sha256:bb\n' >"$work/c/versions.env"
export PATH="$work/bin:$PATH" FIXTURE_CALLS="$work/calls"
calls="$work/calls"

# up <PADDOCK_ENV> <assignments…> [-- <arguments>]: runs the script; output in $out, status in $rc.
up() {
  local env="$1" args=()
  shift
  while (($#)) && [[ "$1" != -- ]]; do args+=("$1"); shift; done
  [[ "${1:-}" != -- ]] || shift
  printf 'PADDOCK_ENV=%s\nPADDOCK_PROJECT=t\n%b' "$env" "${DOTENV_EXTRA:-}" >"$work/c/.env"
  : >"$calls"
  rm -f "$work/c/.pg-upgrade"
  rc=0
  out="$(env -u PADDOCK_INSTANCE -u POSTGRES_IMAGE -u AUTHENTIK_POSTGRES_IMAGE -u PADDOCK_PROJECT -u BACKUP "${args[@]}" \
    bash "$work/c/scripts/dev-pg-upgrade.sh" "$@" 2>&1)" || rc=$?
}
line_of() { grep -nE -- "$1" "$calls" | head -n 1 | cut -d: -f1; }
before() { # before <a> <b>: 0 when the first call matching a comes before the first matching b
  local a b
  a="$(line_of "$1")" b="$(line_of "$2")"
  [[ -n "$a" && -n "$b" ]] && ((a < b)) && echo 0 || echo 1
}
never() { if grep -qE -- "$1" "$calls"; then echo 1; else echo 0; fi; }
SAFE=' down| rm -v| volume rm| -v$| --volumes|authentik-postgres-data'
# The stack stops in two calls: every other service with Docker's default timeout, then the clusters with 300 s.
STOP_REST="compose .* --profile \\* stop server pgbackrest pgbackrest-authentik$"
STOP_CLUSTERS="compose .* --profile \\* stop -t 300 postgres audit-postgres authentik-postgres$"

up production FIXTURE_postgres_data='18/docker\n'
check "refused outside development (exit $rc)" "$([[ $rc == 1 ]] && grep -q 'refusing to run' <<<"$out" && echo 0 || echo 1)"
check "... before any docker call" "$([[ ! -s $calls ]] && echo 0 || echo 1)"

up development BACKUP=1 FIXTURE_postgres_data='18/docker\n' FIXTURE_audit_postgres_data='18/docker\n' \
  FIXTURE_pgbackrest_spool_paddock=
check "both Paddock clusters are upgraded (exit $rc)" "$([[ $rc == 0 ]] && grep -q 'upgraded to PostgreSQL 19: postgres audit-postgres' <<<"$out" && echo 0 || echo 1)"
check "with backups the old cluster stops before the spool is pushed" \
  "$(before 'compose .* stop -t 300 postgres$' 'compose .* run --rm --no-deps -T --entrypoint bash -e PADDOCK_PG_KEPT_MAJOR pgbackrest -c .* _ flush$')"
check "the old major reaches the push by name, with the value 18" \
  "$(grep -qx 'kept-major=18' "$calls" && ! grep -qE -- '-e [A-Z_]+=[0-9]' "$calls" && echo 0 || echo 1)"
check "the spool is pushed before the stack stops" "$(before ' _ flush$' "$STOP_REST")"
check "every service but the clusters stops with Docker's default timeout (PDK-1414)" \
  "$(grep -qE -- "$STOP_REST" "$calls" && echo 0 || echo 1)$(never 'stop -t [0-9]+ .*(server|pgbackrest)')"
check "... before the clusters stop with 300 s" "$(before "$STOP_REST" "$STOP_CLUSTERS")"
check "the stack stops before the first check" "$(before "$STOP_CLUSTERS" 't_postgres-data:/var/lib/postgresql paddock-pg-upgrade:dev check ')"
check "every cluster is checked before any is upgraded" \
  "$(before 't_audit-postgres-data:/var/lib/postgresql paddock-pg-upgrade:dev check ' 't_postgres-data:/var/lib/postgresql paddock-pg-upgrade:dev upgrade ')"
check "the tool gets the image defaults and the control file's checksums" \
  "$(grep -q 'paddock-pg-upgrade:dev upgrade --old 18 --new 19 --superuser postgres --locale en_US.utf8 --encoding UTF8 --checksums on$' "$calls" && echo 0 || echo 1)"
check "nothing is taken down or removed, Authentik's volume is not read" "$(never "$SAFE")"
# Plan M23 amendment 2026-12-16 c, decision 25: the running old cluster's system identifier is recorded for the backup
# role (lib.sh exports it from .pg-upgrade), before the stack stops.
check "the old system identifier is recorded in .pg-upgrade" \
  "$(grep -qx 'system-identifier=7451284569873654321' "$work/c/.pg-upgrade" && echo 0 || echo 1)"
check "... before the stack stops" "$(before 'pg_control_system' "$STOP_REST")"
# shellcheck disable=SC2016 # expanded by the inner shell
check "lib.sh hands it to the backup role" \
  "$(grep -qx 7451284569873654321 < <(env -u PADDOCK_INSTANCE -u POSTGRES_IMAGE -u AUTHENTIK_POSTGRES_IMAGE bash -c '. "$1/scripts/lib.sh" && echo "$PADDOCK_BACKUP_PRIOR_SYSTEM_IDENTIFIER"' _ "$work/c") && echo 0 || echo 1)"
rm -f "$work/c/.pg-upgrade"

up development FIXTURE_postgres_data='18/docker\n' FIXTURE_CHECKSUM=0
check "without backups no spool push (exit $rc)" "$([[ $rc == 0 ]] && echo 0 || echo 1)$(never ' _ flush$')"
check "a cluster without checksums keeps them off" "$(grep -q -- '--checksums off$' "$calls" && echo 0 || echo 1)"

up development FIXTURE_postgres_data='19/docker\n' FIXTURE_audit_postgres_data='19/docker\n'
check "volumes on the pinned major are left alone (exit $rc)" \
  "$([[ $rc == 0 ]] && grep -q 'nothing to upgrade' <<<"$out" && echo 0 || echo 1)$(never ' stop | check --old | upgrade --old ')"

# PDK-1417: both majors in a volume are the normal state after an upgrade (the old cluster is kept); a stale new-major
# directory next to an old cluster that ran later must not read as "already upgraded".
up development FIXTURE_postgres_data='18/docker\n19/docker\n' FIXTURE_audit_postgres_data='18/docker\n19/docker\n'
check "both majors, the new one ran last: already upgraded, left alone (exit $rc)" \
  "$([[ $rc == 0 ]] && grep -q 'already holds PostgreSQL 19' <<<"$out" && echo 0 || echo 1)$(never ' stop | check --old | upgrade --old ')"
up development FIXTURE_postgres_data='18/docker\n19/docker\n' FIXTURE_MOD_18='Wed Dec 16 14:00:00 2026' FIXTURE_CKPT_18='Wed Dec 16 14:00:00 2026'
check "both majors, the old one ran last: refused, naming both and the way out (exit $rc)" \
  "$([[ $rc == 1 ]] && grep -q 'holds both 18/docker and 19/docker' <<<"$out" && grep -q '/v/19.stale' <<<"$out" && echo 0 || echo 1)"
check "... never reported as already upgraded, nothing stopped, checked or upgraded" \
  "$(grep -q 'already holds' <<<"$out" && echo 1 || echo 0)$(never ' stop | check --old | upgrade --old ')"
# The old cluster started after the new one and has not checkpointed since: its checkpoint time is still the older one.
up development FIXTURE_postgres_data='18/docker\n19/docker\n' FIXTURE_MOD_18='Wed Dec 16 14:00:00 2026'
check "both majors, the old one started last without a checkpoint: refused (exit $rc)" \
  "$([[ $rc == 1 ]] && grep -q 'holds both' <<<"$out" && echo 0 || echo 1)$(never ' stop | check --old | upgrade --old ')"
up development FIXTURE_postgres_data='18/docker\n19/docker\n' FIXTURE_MOD_19=
check "both majors, a control file that cannot be read: refused (exit $rc)" \
  "$([[ $rc == 1 ]] && grep -q 'holds both' <<<"$out" && echo 0 || echo 1)"

up development FIXTURE_postgres_data='17/docker\n'
check "two majors back are refused (exit $rc)" "$([[ $rc == 1 ]] && grep -q 'one major at a time' <<<"$out" && echo 0 || echo 1)$(never ' stop ')"

up development FIXTURE_postgres_data='18/docker\n' FIXTURE_audit_postgres_data='18/docker\n' FIXTURE_CHECK_EXIT=1
check "a failed check upgrades nothing (exit $rc)" \
  "$([[ $rc == 1 ]] && grep -q 'clusters are unchanged' <<<"$out" && echo 0 || echo 1)$(never ' upgrade --old ')"

up development FIXTURE_postgres_data='18/docker\n' FIXTURE_audit_postgres_data='18/docker\n' FIXTURE_UPGRADE_FAIL=t_audit-postgres-data
check "a failed upgrade of the second cluster removes the first one's new directory (exit $rc)" \
  "$([[ $rc == 1 ]] && grep -q 't_postgres-data:/var/lib/postgresql --entrypoint rm paddock-pg-upgrade:dev -rf /var/lib/postgresql/19/docker$' "$calls" && echo 0 || echo 1)"

up development BACKUP=1 FIXTURE_postgres_data='18/docker\n' FIXTURE_FLUSH_EXIT=3
check "a spool that cannot be pushed stops before the stack stops (exit $rc)" \
  "$([[ $rc == 1 ]] && grep -q 'nothing was changed' <<<"$out" && echo 0 || echo 1)$(never "--profile \\* stop|check --old")"
check "... and postgres starts again" "$(grep -q 'compose .* start postgres$' "$calls" && echo 0 || echo 1)"

# Review 2: a stack that is already stopped has no backup role, so no key: nothing to push, no flush.
up development BACKUP=1 FIXTURE_STOPPED=1 FIXTURE_postgres_data='18/docker\n'
check "a stopped stack with backups is upgraded without a push (exit $rc)" "$([[ $rc == 0 ]] && echo 0 || echo 1)$(never ' _ flush$')"
check "... and records no system identifier it cannot read" "$([[ ! -e $work/c/.pg-upgrade ]] && echo 0 || echo 1)"
up development FIXTURE_SYSID=oops FIXTURE_postgres_data='18/docker\n'
check "an unreadable system identifier stops before the stack stops (exit $rc)" \
  "$([[ $rc == 1 ]] && echo 0 || echo 1)$(never "--profile \\* stop")"

DOTENV_EXTRA='PADDOCK_PG_UPGRADE_IMAGE=paddock-pg-upgrade:dev-3\n' \
  up development PADDOCK_PG_UPGRADE_IMAGE=paddock-pg-upgrade:explicit FIXTURE_postgres_data='18/docker\n'
check "an explicit image wins over .env (make pg-upgrade PG_UPGRADE_IMAGE=…, exit $rc)" \
  "$([[ $rc == 0 ]] && grep -q 'paddock-pg-upgrade:explicit upgrade --old 18' "$calls" && echo 0 || echo 1)$(never 'paddock-pg-upgrade:dev')"
DOTENV_EXTRA='PADDOCK_PG_UPGRADE_IMAGE=paddock-pg-upgrade:dev-3\n' up development FIXTURE_postgres_data='18/docker\n'
check "without one, .env's instance image is taken (exit $rc)" \
  "$([[ $rc == 0 ]] && grep -q 'paddock-pg-upgrade:dev-3 upgrade --old 18' "$calls" && echo 0 || echo 1)"

up development BACKUP=1 FIXTURE_postgres_data='19/docker\n' FIXTURE_audit_postgres_data='19/docker\n' -- --after-up
check "--after-up runs vacuumdb in both clusters and stanza-upgrade with backups (exit $rc)" \
  "$([[ $rc == 0 ]] && grep -q 'exec -T postgres vacuumdb -U postgres --all --analyze-in-stages --missing-stats-only$' "$calls" &&
    grep -q 'exec -T audit-postgres vacuumdb ' "$calls" && grep -q 'run --rm --no-deps -T pgbackrest stanza-upgrade$' "$calls" && echo 0 || echo 1)"
up development FIXTURE_postgres_data='19/docker\n' -- --after-up
check "--after-up without backups runs no stanza-upgrade (exit $rc)" "$([[ $rc == 0 ]] && echo 0 || echo 1)$(never 'stanza-upgrade')"

if ((failures > 0)); then
  echo "dev-pg-upgrade: $failures check(s) failed"
  exit 1
fi
echo "dev-pg-upgrade: all checks passed"
