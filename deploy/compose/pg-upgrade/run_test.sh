#!/usr/bin/env bash
# Test of the image paddock-pg-upgrade (`make test`, needs Docker and the image built by `make image-pg-upgrade`; plan
# M23 decisions 9 and 10, §8): on throwaway volumes with a small seeded cluster of the old major, `check` and `upgrade`
# pass; the upgraded cluster starts on the new
# major with every row, row-level security as paddock_api and uuidv7(); pg_hba.conf and postgresql.auto.conf are carried
# over; the old cluster keeps its file list, system identifier and clean shutdown and starts again with the same
# pg_dumpall (its files are not byte-identical: pg_upgrade starts and stops it). Refused with exit 2 and nothing written: an old cluster that was not shut down cleanly, a non-empty target, a
# wrong PG_VERSION. A `pg_upgrade --check` failure (an incompatible column) exits 1 without a new directory, and a
# foreign line in postgresql.conf fails and is named. The image build fails when PG_UPGRADE_OLD_PACKAGE is below the
# previous release's minor.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
versions="$here/../versions.env"
new_pg="$(grep '^POSTGRES_IMAGE=' "$versions" | cut -d= -f2-)"
# Authentik's pin runs the old major (ADR 0064 amendment 2026-12-10 point 5): the cluster the upgrade starts from.
old_pg="$(grep '^AUTHENTIK_POSTGRES_IMAGE=' "$versions" | cut -d= -f2-)"
majors="$(bash -c '. "$1/../scripts/lib.sh" && echo "$AUTHENTIK_PG_MAJOR $PADDOCK_PG_MAJOR"' _ "$here")"
old="${majors% *}" new="${majors#* }"
image="${PADDOCK_PG_UPGRADE_IMAGE:-paddock-pg-upgrade:dev}"
id="paddock-pg-upgrade-test-$$"
failures=0
# shellcheck disable=SC2317 # cleanup runs from the EXIT trap
cleanup() {
  docker rm -f "$id-pg" >/dev/null 2>&1 || true
  docker volume rm "$id-a" "$id-b" "$id-c" "$id-d" "$id-e" "$id-f" "$id-pdata" "$id-psock" "$id-pspool" "$id-pstate" \
    "$id-prepo" "$id-prt" "$id-rdata" "$id-rspool" >/dev/null 2>&1 || true
}
trap cleanup EXIT
check() { # check <name> <condition result 0|1>
  if [[ "$2" == 0 ]]; then echo "ok   $1"; else echo "FAIL $1"; failures=$((failures + 1)); fi
}
ok() { if "$@"; then echo 0; else echo 1; fi; }
# absent <volume>: 0 when the volume has no directory of the new major.
absent() { if has_new "$1"; then echo 1; else echo 0; fi; }

if ((new != old + 1)); then
  echo "SKIP the pins run PostgreSQL $old (Authentik) and $new (Paddock): no major upgrade to test"
  exit 0
fi

org1=0193a1b2-0000-7000-8000-000000000001
# The backup set's installation identity (plan M23 amendment 2026-12-16 c): a row of a platform table, which must
# survive pg_upgrade and stay in the kept cluster.
installation=6f1c2d3e-4a5b-5c6d-8e7f-0a1b2c3d4e5f
org2=0193a1b2-0000-7000-8000-000000000002

# start <volume> <image>: a server on the volume; waits until it accepts TCP connections, which the official entry
# point allows only after its initialization.
start() {
  docker run -d --name "$id-pg" --network none -e POSTGRES_PASSWORD=test -e POSTGRES_DB=paddock \
    -v "$1:/var/lib/postgresql" "$2" >/dev/null
  for _ in $(seq 1 60); do
    if docker exec "$id-pg" pg_isready -q -h 127.0.0.1 -U postgres 2>/dev/null; then return 0; fi
    sleep 1
  done
  docker logs "$id-pg" >&2
  return 1
}
# stop: a clean shutdown (the image's stop signal is SIGINT, a fast shutdown); the container goes.
stop() {
  docker stop -t 60 "$id-pg" >/dev/null
  docker rm "$id-pg" >/dev/null
}
sql() { docker exec -i "$id-pg" psql -X -v ON_ERROR_STOP=1 -U postgres -d paddock -Atq "$@"; }

# seed <volume>: an old-major cluster with a table under row-level security as Paddock's schema has it (FORCE, a
# policy on paddock.org_id without missing_ok) and rows of two organizations; stopped cleanly.
seed() {
  start "$1" "$old_pg"
  sql <<SQL
create role paddock_api nologin;
create table device (organization_id uuid not null, id uuid not null default uuidv7() primary key, name text not null);
alter table device enable row level security;
alter table device force row level security;
create policy org on device using (organization_id = current_setting('paddock.org_id')::uuid);
grant select on device to paddock_api;
insert into device (organization_id, name) select '$org1', 'd' || g from generate_series(1, 300) g;
insert into device (organization_id, name) select '$org2', 'd' || g from generate_series(1, 200) g;
alter system set work_mem = '8MB';
create table backup_installation (id boolean primary key default true check (id), installation_id uuid not null,
  source text not null, recorded_at timestamptz not null default now());
insert into backup_installation (installation_id, source) values ('$installation', 'system_identifier');
SQL
  seed_dump="$(dump_sum)"
  stop
}

# snapshot <volume>: what pg_upgrade must leave as it was in the old directory, read without starting a server: the
# file list, the control file's system identifier and its state "shut down". The file list ignores pg_internal.init,
# the relation cache every server start writes, and pg_wal/, where the shutdown checkpoint may begin a new segment. pg_upgrade starts and stops the old server to read its catalog, so the
# control file's checkpoint, the current WAL segment, the statistics file and hint bits in catalog pages change on
# every run; whether the data is the same is what dump_sum compares.
snapshot() {
  docker run --rm --network none -v "$1:/v:ro" --entrypoint sh "$old_pg" -c \
    "cd /v/$old/docker && find . -printf '%P\n' | grep -v -e 'pg_internal.init\$' -e '^pg_wal/' | sort &&
     LC_ALL=C pg_controldata . | grep -E '^(Database system identifier|Database cluster state):'"
}
# dump_sum: the checksum of pg_dumpall of the running server (roles, schema and rows), without the \restrict lines,
# whose key pg_dumpall draws anew for every dump.
dump_sum() { docker exec "$id-pg" pg_dumpall -U postgres | grep -v '^\\\(un\)\{0,1\}restrict ' | md5sum | cut -d' ' -f1; }
# old_dump_sum <volume>: dump_sum of the old cluster, started on its own directory with the old image and stopped
# cleanly again.
old_dump_sum() {
  start "$1" "$old_pg" && dump_sum && stop
}
# same_snapshot <volume> <before>: 0 when the snapshot is unchanged; the difference goes to stderr.
same_snapshot() {
  local now
  now="$(snapshot "$1")"
  [[ "$now" == "$2" ]] && { echo 0; return; }
  diff <(echo "$2") <(echo "$now") >&2 || true
  echo 1
}
# has_new <volume>: the volume has the new major's directory.
has_new() { docker run --rm --network none -v "$1:/v:ro" --entrypoint sh "$old_pg" -c "test -e /v/$new/docker"; }
# run_tool <volume> <check|upgrade> [<option overrides>…]
run_tool() {
  local vol="$1" mode="$2"
  shift 2
  docker run --rm --network none -v "$vol:/var/lib/postgresql" "$image" "$mode" --old "$old" --new "$new" \
    --superuser postgres --locale en_US.utf8 --encoding UTF8 --checksums on "$@"
}

seed "$id-a"
a_dump="$seed_dump"
before="$(snapshot "$id-a")"

rc=0
out="$(run_tool "$id-a" check 2>&1)" || rc=$?
check "check on a clean $old cluster exits 0 (exit $rc)" "$(ok test "$rc" = 0)"
check "check leaves no $new directory" "$(absent "$id-a")"
check "check leaves the old directory's file list, system identifier and clean shutdown as they were" "$(same_snapshot "$id-a" "$before")"

rc=0
out="$(run_tool "$id-a" upgrade 2>&1)" || rc=$?
((rc == 0)) || tail -n 20 <<<"$out" >&2
check "upgrade exits 0 (exit $rc)" "$(ok test "$rc" = 0)"
check "upgrade leaves the old directory's file list, system identifier and clean shutdown as they were" "$(same_snapshot "$id-a" "$before")"
rc=0
out="$(docker run --rm --network none -u 999:999 -v "$id-a:/var/lib/postgresql" --entrypoint pg_checksums "$old_pg" \
  --check -D "/var/lib/postgresql/$old/docker" 2>&1)" || rc=$?
check "the old cluster's data checksums verify after the upgrade (pg_checksums --check, exit $rc)" "$(ok test "$rc" = 0)"
same="$(docker run --rm --network none -v "$id-a:/v:ro" --entrypoint sh "$old_pg" -c \
  "cmp /v/$old/docker/pg_hba.conf /v/$new/docker/pg_hba.conf && cmp /v/$old/docker/postgresql.auto.conf /v/$new/docker/postgresql.auto.conf && echo same" || true)"
check "pg_hba.conf and postgresql.auto.conf are identical in the new directory" "$(ok test "$same" = same)"
work_left="$(docker run --rm --network none -v "$id-a:/v:ro" --entrypoint sh "$old_pg" -c 'ls -A /v | tr "\n" " "')"
check "the work directory is gone ($work_left)" "$([[ " $work_left " != *" pg-upgrade-work "* ]] && echo 0 || echo 1)"

start "$id-a" "$new_pg"
check "the new cluster runs PostgreSQL $new" "$(ok test "$(sql -c 'show server_version_num' | cut -c1-2)" = "$new")"
check "the new cluster has every row (500)" "$(ok test "$(sql -c 'select count(*) from device')" = 500)"
check "as paddock_api, organization 1 sees its 300 rows" \
  "$(ok test "$(sql -c "set role paddock_api; set paddock.org_id = '$org1'; select count(*) from device")" = 300)"
check "as paddock_api, organization 2 sees its 200 rows" \
  "$(ok test "$(sql -c "set role paddock_api; set paddock.org_id = '$org2'; select count(*) from device")" = 200)"
check "as paddock_api without paddock.org_id the query fails closed" \
  "$(sql -c 'set role paddock_api; select count(*) from device' >/dev/null 2>&1 && echo 1 || echo 0)"
check "uuidv7() works on the new cluster" "$(ok test "$(sql -c 'select uuid_extract_version(uuidv7())')" = 7)"
check "ALTER SYSTEM's setting is carried over (work_mem 8MB)" "$(ok test "$(sql -c 'show work_mem')" = 8MB)"
check "the backup set's installation identity is in the new cluster" \
  "$(ok test "$(sql -c 'select installation_id from backup_installation')" = "$installation")"
stop
start "$id-a" "$old_pg"
check "... and in the kept cluster on PostgreSQL $old" \
  "$(ok test "$(sql -c 'select installation_id from backup_installation')" = "$installation")"
stop
check "the old cluster still starts on PostgreSQL $old with the same roles, schema and rows (pg_dumpall)" \
  "$(ok test "$(old_dump_sum "$id-a")" = "$a_dump")"

# Not shut down: a killed server leaves the control file "in production".
seed "$id-b"
start "$id-b" "$old_pg"
docker kill "$id-pg" >/dev/null
docker rm "$id-pg" >/dev/null
rc=0
out="$(run_tool "$id-b" upgrade 2>&1)" || rc=$?
check "an old cluster that was not shut down is refused with exit 2 (exit $rc)" \
  "$([[ $rc == 2 ]] && grep -q "not 'shut down'" <<<"$out" && echo 0 || echo 1)"
check "... and nothing is written" "$(absent "$id-b")"

# A non-empty target is never overwritten.
docker run --rm --network none -v "$id-c:/v" --entrypoint sh "$old_pg" -c \
  "mkdir -p /v/$new/docker && echo kept >/v/$new/docker/marker && chown -R 999:999 /v" >/dev/null
docker run --rm --network none -v "$id-a:/src:ro" -v "$id-c:/v" --entrypoint sh "$old_pg" -c \
  "cp -a /src/$old /v/" >/dev/null
rc=0
out="$(run_tool "$id-c" check 2>&1)" || rc=$?
check "a non-empty $new/docker is refused with exit 2 (exit $rc)" "$([[ $rc == 2 ]] && grep -q 'not empty' <<<"$out" && echo 0 || echo 1)"
marker="$(docker run --rm --network none -v "$id-c:/v:ro" --entrypoint cat "$old_pg" "/v/$new/docker/marker")"
check "... and the target keeps its content" "$(ok test "$marker" = kept)"

# A wrong PG_VERSION.
docker run --rm --network none -v "$id-d:/v" --entrypoint sh "$old_pg" -c \
  "mkdir -p /v/$old/docker && echo $((old - 1)) >/v/$old/docker/PG_VERSION && chown -R 999:999 /v" >/dev/null
rc=0
out="$(run_tool "$id-d" check 2>&1)" || rc=$?
check "a PG_VERSION that does not say $old is refused with exit 2 (exit $rc)" "$([[ $rc == 2 ]] && grep -q PG_VERSION <<<"$out" && echo 0 || echo 1)"

# pg_upgrade --check fails on a column of a reg* type, which a new major cannot read.
seed "$id-e"
start "$id-e" "$old_pg"
# shellcheck disable=SC2016 # SQL dollar quoting
sql -c 'create table incompatible (f regproc); insert into incompatible values ($$now$$)'
e_dump="$(dump_sum)"
stop
before="$(snapshot "$id-e")"
rc=0
out="$(run_tool "$id-e" upgrade 2>&1)" || rc=$?
check "an injected pg_upgrade --check failure exits 1 (exit $rc)" "$([[ $rc == 1 ]] && grep -q 'check failed' <<<"$out" && echo 0 || echo 1)"
check "... leaves no $new directory" "$(absent "$id-e")"
check "... and leaves the old directory's file list, system identifier and clean shutdown as they were" \
  "$(same_snapshot "$id-e" "$before")"
check "... and the old cluster starts with the same roles, schema and rows" "$(ok test "$(old_dump_sum "$id-e")" = "$e_dump")"

# A foreign line in postgresql.conf.
seed "$id-f"
docker run --rm --network none -v "$id-f:/v" --entrypoint sh "$old_pg" -c \
  "echo \"shared_preload_libraries = 'pg_stat_statements'\" >>/v/$old/docker/postgresql.conf" >/dev/null
rc=0
out="$(run_tool "$id-f" upgrade 2>&1)" || rc=$?
check "a foreign line in postgresql.conf fails (exit $rc) and is named" \
  "$([[ $rc == 1 ]] && grep -qF "> shared_preload_libraries = 'pg_stat_statements'" <<<"$out" && echo 0 || echo 1)"
check "... and leaves no $new directory" "$(absent "$id-f")"

rc=0
docker run --rm --network none "$image" upgrade --old "$old" --new "$((new + 1))" >/dev/null 2>&1 || rc=$?
check "a step of two majors is a usage error, exit 2 (exit $rc)" "$(ok test "$rc" = 2)"

# The build check: the old major's package below the previous release's minor stops the build before apt.
pkg="$(grep '^PG_UPGRADE_OLD_PACKAGE=' "$versions" | cut -d= -f2-)"
rc=0
out="$(docker build -q -f "$here/Dockerfile" --build-arg POSTGRES_IMAGE="$new_pg" --build-arg AUTHENTIK_POSTGRES_IMAGE="$old_pg" \
  --build-arg PG_UPGRADE_OLD_PACKAGE="$pkg" --build-arg PG_UPGRADE_FROM_MINOR=999 "$root" 2>&1)" || rc=$?
check "the build fails when PG_UPGRADE_OLD_PACKAGE is below the previous release's minor (exit $rc)" \
  "$([[ $rc != 0 ]] && grep -q 'below the previous release' <<<"$out" && echo 0 || echo 1)"
rc=0
out="$(docker build -q -f "$here/Dockerfile" --build-arg POSTGRES_IMAGE="$new_pg" --build-arg AUTHENTIK_POSTGRES_IMAGE="postgres:$old.99" \
  --build-arg PG_UPGRADE_OLD_PACKAGE="$pkg" --build-arg PG_UPGRADE_FROM_MINOR=0 "$root" 2>&1)" || rc=$?
check "the build fails when PG_UPGRADE_OLD_PACKAGE is below AUTHENTIK_POSTGRES_IMAGE's minor (exit $rc)" \
  "$([[ $rc != 0 ]] && grep -q 'below AUTHENTIK_POSTGRES_IMAGE' <<<"$out" && echo 0 || echo 1)"

# pgBackRest across the major (plan M23 decisions 12.7 and 13, ADR 0064 amendment 2026-12-10 point 2), with the image
# paddock-pgbackrest (PADDOCK_PGBACKREST_IMAGE, built by make test before this test) and its run.sh as the services
# run it: a full backup on the old major; pg_upgrade; stanza-upgrade on the new major and a full backup there; the
# pre-upgrade set restored to a point before the upgrade gives a working cluster of the old major (restore.md); the
# rollback's stanza-upgrade without a server back to the kept cluster, which then archives and backs up again.
pgb_image="${PADDOCK_PGBACKREST_IMAGE:-paddock-pgbackrest:dev}"
if ! docker image inspect "$pgb_image" >/dev/null 2>&1; then
  echo "FAIL the pgBackRest image $pgb_image is missing (make image-pgbackrest)"
  failures=$((failures + 1))
else
  repo_path=pgbackrest/bk-20261101-0a0b0c0d
  docker run --rm -u 0 --network none --entrypoint sh -v "$id-pspool:/spool" -v "$id-pstate:/state" -v "$id-psock:/sock" \
    -v "$id-prepo:/repo" -v "$id-prt:/rt" -v "$id-rspool:/rspool" "$pgb_image" \
    -c 'mkdir -p /repo/pgbackrest && chown -R 999:999 /spool /state /repo /rt /rspool && chmod 777 /sock'
  docker run --rm -u 999 --network none --entrypoint sh -v "$id-prt:/rt" -e P="$repo_path" "$pgb_image" -c \
    'printf %s paddock-pg-upgrade-test-pass >/rt/key && printf "PADDOCK_BACKUP_REPO_PATH=%s\nPADDOCK_BACKUP_RETENTION_FULL=4\nPADDOCK_BACKUP_FULL_INTERVAL_S=86400\n" "$P" >/rt/schedule.env'
  # pg_start <image>: the cluster on the throwaway volumes, archiving into the spool as compose.backup.yaml does.
  pg_start() {
    docker run -d --name "$id-pg" --network none -e POSTGRES_PASSWORD=test -e POSTGRES_DB=paddock \
      -v "$id-pdata:/var/lib/postgresql" -v "$id-psock:/var/run/postgresql" -v "$id-pspool:/pgbackrest-spool/paddock" \
      "$1" -c archive_mode=on -c 'archive_command=cp %p /pgbackrest-spool/paddock/%f' >/dev/null
    for _ in $(seq 1 60); do
      if docker exec "$id-pg" pg_isready -q -h 127.0.0.1 -U postgres 2>/dev/null; then return 0; fi
      sleep 1
    done
    docker logs "$id-pg" >&2
    return 1
  }
  # pgb <major> <run.sh arguments…>: run.sh one-off for stanza paddock on the cluster of that major.
  pgb() {
    local major="$1"
    shift
    docker run --rm --network none -v "$id-pdata:/var/lib/postgresql" -v "$id-psock:/var/run/postgresql" \
      -v "$id-pspool:/pgbackrest-spool/paddock" -v "$id-pstate:/var/lib/pgbackrest" -v "$id-prepo:/backup-repo" \
      -v "$id-prt:/run/paddock-backup:ro" -e PADDOCK_BACKUP_STANZA=paddock -e PADDOCK_PG_MAJOR="$major" "$@"
  }
  pg_start "$old_pg"
  sql <<SQL
create table device (id int primary key);
insert into device select generate_series(1, 300);
SQL
  rc=0
  out="$(pgb "$old" "$pgb_image" backup 2>&1)" || rc=$?
  check "a full backup of the PostgreSQL $old cluster (exit $rc)" "$(ok test "$rc" = 0)"
  ((rc == 0)) || tail -n 20 <<<"$out" >&2
  # The point is a whole second: taken in the second the backup stopped (18:20:48.3 stop, point 18:20:48), it lies
  # before the stop time and pgBackRest finds no set to restore it from (ERROR [075]). One second later its floor is
  # after the stop; the 2 s before the next insert keep that insert after the point (CI run 49862713869).
  sleep 1
  point="$(date -u '+%Y-%m-%d %H:%M:%S+00')"
  sleep 2
  sql -c 'insert into device select generate_series(301, 400)'
  sql -c 'select pg_switch_wal()' >/dev/null
  # As ./paddock upgrade does: the server stops first, archiving its last segments into the spool, then the spool is
  # pushed empty; a segment of the old cluster left there would block the new major's archive behind it.
  stop
  rc=0
  out="$(pgb "$old" "$pgb_image" flush 2>&1)" || rc=$?
  check "the old cluster's last WAL is pushed after its shutdown (exit $rc)" "$(ok test "$rc" = 0)"
  rc=0
  out="$(run_tool "$id-pdata" upgrade 2>&1)" || rc=$?
  check "pg_upgrade of the archived cluster (exit $rc)" "$(ok test "$rc" = 0)"
  pg_start "$new_pg"
  rc=0
  out="$(pgb "$new" "$pgb_image" stanza-upgrade 2>&1)" || rc=$?
  check "stanza-upgrade on PostgreSQL $new (exit $rc)" "$(ok test "$rc" = 0)"
  ((rc == 0)) || tail -n 20 <<<"$out" >&2
  rc=0
  out="$(pgb "$new" "$pgb_image" backup 2>&1)" || rc=$?
  check "a full backup on PostgreSQL $new into the same repository path (exit $rc)" "$(ok test "$rc" = 0)"
  ((rc == 0)) || tail -n 20 <<<"$out" >&2
  sql -c 'insert into device select generate_series(401, 450)'

  # restore.md after the upgrade: the pre-upgrade set to a point before the upgrade, into a fresh volume, on the old
  # major.
  rc=0
  out="$(docker run --rm --network none -v "$id-rdata:/var/lib/postgresql" -v "$id-rspool:/pgbackrest-spool/paddock" \
    -v "$id-pstate:/var/lib/pgbackrest" -v "$id-prepo:/backup-repo" -v "$id-prt:/run/paddock-backup:ro" \
    -e PADDOCK_BACKUP_STANZA=paddock -e PADDOCK_PG_MAJOR="$old" "$pgb_image" restore --at "$point" 2>&1)" || rc=$?
  check "the pre-upgrade set is restored on PostgreSQL $old after the upgrade (exit $rc)" "$(ok test "$rc" = 0)"
  ((rc == 0)) || tail -n 20 <<<"$out" >&2
  docker rm -f "$id-pg" >/dev/null
  docker run -d --name "$id-pg" --network none -e POSTGRES_PASSWORD=test -v "$id-rdata:/var/lib/postgresql" \
    -v "$id-rspool:/pgbackrest-spool/paddock" "$old_pg" >/dev/null
  restored=""
  for _ in $(seq 1 90); do
    restored="$(docker exec "$id-pg" psql -X -U postgres -d paddock -Atc \
      "select case when pg_is_in_recovery() then 'recovering' else (select count(*)::text from device) end" 2>/dev/null)" || restored=""
    [[ -z "$restored" || "$restored" == recovering ]] || break
    sleep 1
  done
  check "the restored cluster runs PostgreSQL $old with the rows of the point (300, got ${restored:-none})" "$(ok test "$restored" = 300)"
  docker rm -f "$id-pg" >/dev/null

  # The rollback: stanza-upgrade back to the kept cluster without a server, the new directory set aside, the spool
  # emptied of the new major's WAL; the kept cluster archives and backs up again.
  pg_start "$new_pg"
  stop
  rc=0
  out="$(pgb "$old" -e PGBACKREST_ONLINE=n "$pgb_image" stanza-upgrade 2>&1)" || rc=$?
  check "stanza-upgrade without a server back to the kept PostgreSQL $old cluster (exit $rc)" "$(ok test "$rc" = 0)"
  ((rc == 0)) || tail -n 20 <<<"$out" >&2
  docker run --rm --network none -u 999 -v "$id-pdata:/v" -v "$id-pspool:/s" --entrypoint sh "$image" -c \
    "mv /v/$new/docker /v/$new/rolled-back-test && find /s -maxdepth 1 -type f -delete"
  pg_start "$old_pg"
  check "the kept cluster has the rows of the moment the upgrade stopped it (400)" "$(ok test "$(sql -c 'select count(*) from device')" = 400)"
  sql -c 'insert into device select generate_series(1001, 1010)'
  rc=0
  out="$(pgb "$old" "$pgb_image" backup 2>&1)" || rc=$?
  check "the kept cluster archives and takes a backup again (exit $rc)" "$(ok test "$rc" = 0)"
  ((rc == 0)) || tail -n 20 <<<"$out" >&2
  stop
fi

if ((failures > 0)); then
  echo "$failures check(s) failed"
  exit 1
fi
echo "all checks passed"
