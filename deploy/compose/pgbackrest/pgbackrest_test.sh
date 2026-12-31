#!/usr/bin/env bash
# Test of the pgBackRest behaviour run.sh relies on (`make test`, needs Docker and the image paddock-pgbackrest:dev,
# built by `make image-pgbackrest`): two containers that share the lock path on a volume cannot back up the same stanza
# at once (the second exits 50, and flock(1) sees the lock), `verify --output=text --verbose` reports a backup set with a missing file as
# "status: error" while its exit code stays 0; and run.sh on the local posix repository (plan M15 decision 17): serve
# waits without the key file, ends on TERM at once (waiting or idle, exit 143; a push in flight completes, the next
# file stays in the spool; PDK-1414), refuses a repository that holds the stanza for another cluster until its
# `stanza-upgrade` runs, verifies the whole stanza after a full backup and writes verify-ok (the new backup alone when
# the whole verify does not finish in time, then verify-ok stays), starts a new stanza with a full backup at once
# (with --start-fast, a scheduled full without) when schedule.env names a new key's path, `restore` passes --at and --repo-path to pgBackRest, and `verify` writes
# verify-ok only when the whole stanza verifies, after a running backup's lock and never older than the one there. Throwaway PostgreSQL and encrypted posix repositories in
# volumes. The image and its build (plan M23 decisions 2–4): no file names a major's data directory literally, run.sh
# derives the directory per stanza and fails without its major, says that a stanza of the previous major needs
# stanza-upgrade, creates the directory of a restore into a fresh volume; the image holds the pinned PGDG pgBackRest,
# and its build fails on a key file with another key or an extra key and on an apt pin that lets PGDG supply more.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
pg_image="$(grep '^POSTGRES_IMAGE=' "$here/../versions.env" | cut -d= -f2-)"
base_image="$(grep '^COMPILER_RUNTIME_IMAGE=' "$here/../versions.env" | cut -d= -f2-)"
pgbackrest_version="$(grep '^PGBACKREST_VERSION=' "$here/../versions.env" | cut -d= -f2-)"
# The major as ./paddock and the Makefile derive it (lib.sh).
major="$(bash -c '. "$1/../scripts/lib.sh" && echo "$PADDOCK_PG_MAJOR"' _ "$here")"
image="${PADDOCK_PGBACKREST_IMAGE:-paddock-pgbackrest:dev}"
id="paddock-pgbackrest-test-$$"
failures=0
# shellcheck disable=SC2317,SC2329 # cleanup runs from the EXIT trap
cleanup() {
  kill "${pusher_pid:-}" 2>/dev/null || true
  docker rm -f "$id-pg" "$id-pg2" "$id-serve" "$id-serve-wait" "$id-lock" >/dev/null 2>&1 || true
  docker volume rm "$id-data" "$id-sock" "$id-repo" "$id-state" "$id-data2" "$id-sock2" "$id-spool2" "$id-state2" \
    "$id-bin" "$id-brepo" "$id-runtime" "$id-empty" "$id-rec" "$id-tl" "$id-prev" "$id-state3" "$id-fresh" \
    "$id-slow" "$id-spool3" \
    >/dev/null 2>&1 || true
  docker rmi "$id-keystage" >/dev/null 2>&1 || true
  rm -rf "${ctx:-}"
}
trap cleanup EXIT
# The cipher pass the backup role would write into the runtime tmpfs (any text; pgBackRest derives the key from it).
pass="paddock-pgbackrest-test-pass"
check() { # check <name> <condition result 0|1>
  if [[ "$2" == 0 ]]; then echo "ok   $1"; else echo "FAIL $1"; failures=$((failures + 1)); fi
}

# The literal is split so that this file does not match itself.
literal="postgresql/""18"
hits="$(cd "$root" && { grep -rn "$literal" deploy test .github Makefile || true; })"
check "no file in deploy, test, .github or the Makefile names $literal${hits:+: $hits}" "$([[ -z $hits ]] && echo 0 || echo 1)"
check "lib.sh derives the major of POSTGRES_IMAGE ($major)" "$([[ $major =~ ^[0-9]+$ ]] && echo 0 || echo 1)"
got="$(docker run --rm --entrypoint pgbackrest "$image" version)"
check "the image holds the pinned pgBackRest $pgbackrest_version ($got)" \
  "$([[ $got == "pgBackRest ${pgbackrest_version%%-*}" ]] && echo 0 || echo 1)"
for stanza in paddock authentik; do
  var=PADDOCK_PG_MAJOR
  [[ $stanza == authentik ]] && var=AUTHENTIK_PG_MAJOR
  rc=0
  out="$(docker run --rm -e PADDOCK_BACKUP_STANZA=$stanza "$image" info 2>&1)" || rc=$?
  check "run.sh for stanza $stanza without $var fails and names it (exit $rc)" \
    "$([[ $rc != 0 ]] && grep -q "$var is not set" <<<"$out" && echo 0 || echo 1)"
done

# The key and pin checks of the build, in a build context of their own with a changed key file or pin.
ctx="$(mktemp -d)"
mkdir -p "$ctx/deploy/compose/pgbackrest"
cp "$here/Dockerfile" "$here/pgdg.asc" "$here/pgdg.pref" "$here/run.sh" "$ctx/deploy/compose/pgbackrest/"
# build_ctx <target or ""> prints the build's output; its status is the build's.
build_ctx() {
  docker build --progress=plain ${1:+--target "$1"} -f "$ctx/deploy/compose/pgbackrest/Dockerfile" \
    --build-arg COMPILER_RUNTIME_IMAGE="$base_image" --build-arg PGBACKREST_VERSION="$pgbackrest_version" "$ctx" 2>&1
}
rc=0
build_ctx pgdg-key >/dev/null || rc=$?
check "the key stage accepts the repository's key file (exit $rc)" "$([[ $rc == 0 ]] && echo 0 || echo 1)"
# The key stage has gpg, which the host may lack: it writes the binary form of the key for the extra-key case.
docker build -q --target pgdg-key -t "$id-keystage" -f "$ctx/deploy/compose/pgbackrest/Dockerfile" \
  --build-arg COMPILER_RUNTIME_IMAGE="$base_image" "$ctx" >/dev/null
# A second key: the Debian archive key of the base image.
docker run --rm --entrypoint cat "$base_image" /usr/share/keyrings/debian-archive-trixie-stable.pgp \
  >"$ctx/deploy/compose/pgbackrest/pgdg.asc"
rc=0
out="$(build_ctx pgdg-key)" || rc=$?
check "the build fails on a key file with another key's fingerprint (exit $rc)" \
  "$([[ $rc != 0 ]] && grep -q 'want exactly B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8' <<<"$out" && echo 0 || echo 1)"
docker run --rm --entrypoint sh "$id-keystage" -c 'gpg --dearmor </pgdg.asc' >"$ctx/deploy/compose/pgbackrest/pgdg.asc"
docker run --rm --entrypoint cat "$base_image" /usr/share/keyrings/debian-archive-trixie-stable.pgp \
  >>"$ctx/deploy/compose/pgbackrest/pgdg.asc"
rc=0
out="$(build_ctx pgdg-key)" || rc=$?
check "the build fails on a key file with an extra key (exit $rc)" \
  "$([[ $rc != 0 ]] && grep -q 'want exactly' <<<"$out" && echo 0 || echo 1)"
cp "$here/pgdg.asc" "$ctx/deploy/compose/pgbackrest/pgdg.asc"
sed -i '0,/^Pin-Priority: 1$/s//Pin-Priority: 990/' "$ctx/deploy/compose/pgbackrest/pgdg.pref"
rc=0
out="$(build_ctx "")" || rc=$?
check "the build fails when the pin lets PGDG supply other packages (exit $rc)" \
  "$([[ $rc != 0 ]] && grep -q 'apt pin: postgresql-common from PGDG has priority 990, want 1' <<<"$out" && echo 0 || echo 1)"
# A package that only PGDG has (postgresql-client-18) gets past priority 1 when apt wants it; the origin check after the
# install refuses it.
cp "$here/pgdg.pref" "$ctx/deploy/compose/pgbackrest/pgdg.pref"
# shellcheck disable=SC2016 # the Dockerfile's own variable, matched literally
sed -i 's/"pgbackrest=$PGBACKREST_VERSION" \\$/"pgbackrest=$PGBACKREST_VERSION" postgresql-client-18 \\/' "$ctx/deploy/compose/pgbackrest/Dockerfile"
rc=0
out="$(build_ctx "")" || rc=$?
check "the build fails when a package other than pgbackrest and libpq5 comes from PGDG (exit $rc)" \
  "$([[ $rc != 0 ]] && grep -q 'apt pin: postgresql-client-18 was installed from PGDG' <<<"$out" && echo 0 || echo 1)"

for v in data sock repo state; do docker volume create "$id-$v" >/dev/null; done
docker run --rm -u 0 --entrypoint sh -v "$id-repo:/repo" -v "$id-state:/state" -v "$id-sock:/sock" "$image" \
  -c 'chown 999:999 /repo /state && chmod 777 /sock'
# The archive_command must name pgbackrest (pgBackRest checks it); the spool stands in for compose.backup.yaml's.
docker run -d --name "$id-pg" -e POSTGRES_PASSWORD=test -v "$id-data:/var/lib/postgresql" \
  -v "$id-sock:/var/run/postgresql" "$pg_image" -c archive_mode=on \
  -c 'archive_command=mkdir -p /var/run/postgresql/pgbackrest-spool && cp %p /var/run/postgresql/pgbackrest-spool/%f' >/dev/null
for _ in $(seq 1 60); do docker exec "$id-pg" pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
sleep 2
docker exec -u postgres "$id-pg" psql -qc 'create table t as select g, md5(g::text) from generate_series(1, 200000) g'

pgb() {
  docker run --rm -v "$id-data:/var/lib/postgresql" -v "$id-sock:/var/run/postgresql" -v "$id-repo:/repo" \
    -v "$id-state:/state" -e PGBACKREST_LOCK_PATH=/state/lock -e PGBACKREST_STANZA=test -e PGBACKREST_REPO1_PATH=/repo \
    -e PGBACKREST_REPO1_RETENTION_FULL=2 -e PGBACKREST_PG1_PATH="/var/lib/postgresql/$major/docker" \
    -e PGBACKREST_REPO1_CIPHER_TYPE=aes-256-cbc -e PGBACKREST_REPO1_CIPHER_PASS="$pass" \
    -e PGBACKREST_PG1_SOCKET_PATH=/var/run/postgresql -e PGBACKREST_LOG_LEVEL_CONSOLE=error \
    --entrypoint pgbackrest "$image" "$@"
}
pgb stanza-create
(
  while true; do
    for f in $(docker exec "$id-pg" sh -c 'ls /var/run/postgresql/pgbackrest-spool 2>/dev/null'); do
      pgb archive-push "/var/run/postgresql/pgbackrest-spool/$f" >/dev/null 2>&1 &&
        docker exec "$id-pg" rm -f "/var/run/postgresql/pgbackrest-spool/$f"
    done
    sleep 1
  done
) &
pusher_pid=$!

pgb backup --type=full --start-fast >/dev/null 2>&1 &
first=$!
sleep 1
held=0
docker run --rm --entrypoint flock -v "$id-state:/state" "$image" -n /state/lock/test-backup-1.lock true || held=$?
check "flock(1) sees the lock of the running backup (run.sh waits on it)" "$([[ $held != 0 ]] && echo 0 || echo 1)"
second=0
pgb backup --type=full --start-fast >/dev/null 2>&1 || second=$?
first_rc=0
wait "$first" || first_rc=$?
check "a second backup of the stanza waits for the lock (exit $second, want 50)" "$([[ $second == 50 ]] && echo 0 || echo 1)"
check "the first backup completes (exit $first_rc)" "$([[ $first_rc == 0 ]] && echo 0 || echo 1)"

label="$(pgb info --output=json | grep -o '"label":"[^"]*"' | tail -1 | cut -d'"' -f4)"
report="$(pgb verify --set="$label" --output=text --verbose)"
check "verify reports an intact set as status: ok" "$(grep -q '^status: ok$' <<<"$report" && echo 0 || echo 1)"
# The file is moved aside and put back after the check: this repository is the old key's repository below, and a
# damaged set left in it would fail every later whole-stanza verify (plan M15, amendment 2026-11-05, A7).
docker run --rm -u 0 --entrypoint sh -v "$id-repo:/repo" "$image" \
  -c "f=\"\$(find /repo/backup/test/$label/pg_data/base -type f -size +10k | head -1)\"; mv \"\$f\" /repo/aside && echo \"\$f\" >/repo/aside.path"
rc=0
report="$(pgb verify --set="$label" --output=text --verbose)" || rc=$?
check "verify reports a set with a missing file as status: error, exit $rc" \
  "$(grep -q '^status: error$' <<<"$report" && grep -q 'missing: 1' <<<"$report" && echo 0 || echo 1)"
docker run --rm -u 0 --entrypoint sh -v "$id-repo:/repo" "$image" \
  -c 'mv /repo/aside "$(cat /repo/aside.path)" && rm /repo/aside.path'

# run.sh against a second cluster of the same major. The first repository (stanza test of the first cluster) is the
# repository of an older key, mounted at its path in the set; schedule.env and the key file stand in for the backup
# role's runtime tmpfs.
kill "$pusher_pid" 2>/dev/null || true
old_path=pgbackrest/bk-20261104-00000009
new_path=pgbackrest/bk-20261105-00000002
for v in data2 sock2 spool2 state2 bin brepo runtime empty; do docker volume create "$id-$v" >/dev/null; done
docker run --rm -u 0 --entrypoint sh -v "$id-spool2:/spool" -v "$id-state2:/state" -v "$id-sock2:/sock" \
  -v "$id-brepo:/brepo" -v "$id-runtime:/rt" -v "$id-empty:/empty" "$image" \
  -c 'mkdir -p /brepo/pgbackrest && chown -R 999:999 /spool /state /brepo /rt /empty && chmod 777 /sock'
# runtime <repo path> <full interval s>: writes the key file and schedule.env as the backup role does.
runtime() {
  docker run --rm -u 999 --entrypoint sh -v "$id-runtime:/rt" -e PASS="$pass" -e P="$1" -e S="$2" "$image" -c \
    'printf %s "$PASS" >/rt/key && printf "PADDOCK_BACKUP_REPO_PATH=%s\nPADDOCK_BACKUP_RETENTION_FULL=2\nPADDOCK_BACKUP_FULL_INTERVAL_S=%s\n" "$P" "$S" >/rt/schedule.env'
}
docker run -d --name "$id-pg2" -e POSTGRES_PASSWORD=test -v "$id-data2:/var/lib/postgresql" \
  -v "$id-sock2:/var/run/postgresql" -v "$id-spool2:/pgbackrest-spool/test" "$pg_image" -c archive_mode=on \
  -c 'archive_command=cp %p /pgbackrest-spool/test/%f' >/dev/null
for _ in $(seq 1 60); do docker exec "$id-pg2" pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
sleep 2
run_sh_args=(-v "$id-data2:/var/lib/postgresql" -v "$id-sock2:/var/run/postgresql" -v "$id-brepo:/backup-repo"
  -v "$id-repo:/backup-repo/$old_path" -v "$id-spool2:/pgbackrest-spool/test" -v "$id-state2:/var/lib/pgbackrest"
  -v "$id-runtime:/run/paddock-backup:ro" -e PADDOCK_BACKUP_STANZA=test -e PADDOCK_PG_MAJOR="$major" "$image")
sets_before="$(pgb info --output=json | grep -o '"label":"[^"]*"' | wc -l)"

# wait_log <container> <pattern> <seconds>: 0 when the pattern appears in the container's log in time.
wait_log() {
  for _ in $(seq 1 "$3"); do
    if grep -q "$2" < <(docker logs "$1" 2>&1); then return 0; fi
    sleep 1
  done
  return 1
}

# stop_serve <container>: `docker stop -t 30`; prints the milliseconds it took and the container's exit code. serve is
# PID 1 and must end on TERM by itself instead of being killed at the end of the grace period (PDK-1414).
stop_serve() {
  local t0 t1
  t0="$(date +%s%N)"
  docker stop -t 30 "$1" >/dev/null
  t1="$(date +%s%N)"
  echo "$(((t1 - t0) / 1000000)) $(docker inspect -f '{{.State.ExitCode}}' "$1")"
}
stopped_fast() { read -r ms code <<<"$1"; ((ms <= 3000 && code == 143)) && echo 0 || echo 1; }

docker run -d --name "$id-serve" "${run_sh_args[@]}" serve >/dev/null
rc=0
wait_log "$id-serve" "waiting for the backup key" 30 || rc=1
sleep 12
check "serve without the key file waits and says so" "$rc"
check "serve logs the wait once, not every round" \
  "$(($(docker logs "$id-serve" 2>&1 | grep -c 'waiting for the backup key') == 1 ? 0 : 1))"
marker=0
docker run --rm --entrypoint test -v "$id-state2:/state" "$image" -e /state/repo-path || marker=$?
check "without the key serve touches no repository" "$([[ $marker != 0 ]] && echo 0 || echo 1)"
# A second serve without a runtime directory waits for the key as well; it is stopped while the first one goes on.
docker run -d --name "$id-serve-wait" -e PADDOCK_BACKUP_RUNTIME_DIR=/no-runtime "${run_sh_args[@]}" serve >/dev/null
rc=0
wait_log "$id-serve-wait" "waiting for the backup key" 30 || rc=1
stopped="$(stop_serve "$id-serve-wait")"
docker rm -f "$id-serve-wait" >/dev/null
check "serve waiting for the key ends on TERM within 3 s with 143 (ms exit: $stopped)" \
  "$( ((rc == 0)) && stopped_fast "$stopped" || echo 1)"

runtime "$old_path" 86400
refused=1
wait_log "$id-serve" "holds stanza test for another cluster" 60 && refused=0
for _ in $(seq 1 30); do
  (($(docker logs "$id-serve" 2>&1 | grep -c "holds stanza test for another cluster") >= 2)) && break
  sleep 1
done
serve_log="$(docker logs "$id-serve" 2>&1)"
docker rm -f "$id-serve" >/dev/null
check "with the key serve reads it and refuses a stanza of another cluster" "$refused"
check "serve logs pgBackRest's own stanza-create error" "$(grep -q 'ERROR: \[028\]' <<<"$serve_log" && echo 0 || echo 1)"
check "serve keeps running after the refusal (a second round logs it again)" \
  "$(($(grep -c 'holds stanza test for another cluster' <<<"$serve_log") >= 2 ? 0 : 1))"
marker=0
docker run --rm --entrypoint test -v "$id-state2:/state" "$image" -e /state/stanza || marker=$?
check "a refused stanza writes no marker" "$([[ $marker != 0 ]] && echo 0 || echo 1)"
sets_after="$(pgb info --output=json | grep -o '"label":"[^"]*"' | wc -l)"
check "a refused stanza takes no backup ($sets_before sets before, $sets_after after)" \
  "$([[ $sets_after == "$sets_before" ]] && echo 0 || echo 1)"
rc=0
docker run --rm "${run_sh_args[@]}" stanza-upgrade >/dev/null 2>&1 || rc=$?
check "the stanza-upgrade subcommand succeeds (exit $rc)" "$([[ $rc == 0 ]] && echo 0 || echo 1)"
rc=0
out="$(docker run --rm "${run_sh_args[@]}" backup --start-fast 2>&1)" || rc=$?
check "after stanza-upgrade a backup of the new cluster verifies (exit $rc)" \
  "$([[ $rc == 0 ]] && grep -q 'pgbackrest: backup .* of test verified' <<<"$out" && echo 0 || echo 1)"
check "a full backup verifies the whole stanza first" \
  "$(grep -q 'pgbackrest: stanza test verified' <<<"$out" && echo 0 || echo 1)"
verify_ok() { docker run --rm --entrypoint cat -v "$id-state2:/state" "$image" /state/verify-ok 2>/dev/null || echo none; }
first_ok="$(verify_ok)"
check "a verified stanza writes verify-ok ($first_ok)" "$([[ $first_ok =~ ^[0-9]+$ ]] && echo 0 || echo 1)"
# A whole-stanza verify that does not finish in time (plan M15, amendment 2026-11-05, A7): the new backup alone is
# verified, the backup succeeds and verify-ok stays, so the backup role keeps the WAL on the targets.
sleep 1
rc=0
out="$(docker run --rm -e PADDOCK_BACKUP_VERIFY_S=0.01 "${run_sh_args[@]}" backup --start-fast 2>&1)" || rc=$?
check "past the verify time the backup alone is verified (exit $rc)" \
  "$([[ $rc == 0 ]] && grep -q 'did not finish within' <<<"$out" && grep -q 'pgbackrest: backup .* of test verified' <<<"$out" && echo 0 || echo 1)"
check "past the verify time verify-ok stays" "$([[ "$(verify_ok)" == "$first_ok" ]] && echo 0 || echo 1)"

# A key rotation: schedule.env names a new path, and serve starts a stanza there with a full backup at once although
# the interval has not passed. A pgbackrest earlier in PATH records the arguments of every backup: the path switch's
# full forces the checkpoint (--start-fast), a scheduled full does not (decisions-alpha9 item 87).
docker volume create "$id-rec" >/dev/null
docker run --rm -i -u 0 --entrypoint sh -v "$id-rec:/rec" "$image" \
  -c 'cat >/rec/pgbackrest && chmod 755 /rec/pgbackrest && chown 999:999 /rec' <<'RECORDER'
#!/bin/sh
case " $* " in *" backup "*) echo "$*" >>/rec/backup-args ;; esac
exec /usr/bin/pgbackrest "$@"
RECORDER
rec_args=(-v "$id-rec:/rec" -e PATH=/rec:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "${run_sh_args[@]}")
runtime "$new_path" 86400
docker run -d --name "$id-serve" "${rec_args[@]}" serve >/dev/null
switched=1
wait_log "$id-serve" "repository of test is now $new_path" 30 && switched=0
verified=1
wait_log "$id-serve" "pgbackrest: backup .* of test verified" 240 && verified=0
check "serve switches to the new key's repository path" "$switched"
check "serve takes a verified full backup in the new path at once" "$verified"
# The same path with a short interval: the next full is a scheduled one.
runtime "$new_path" 1
scheduled=1
for _ in $(seq 1 240); do
  if (($(docker logs "$id-serve" 2>&1 | grep -c "pgbackrest: backup .* of test verified") >= 2)); then
    scheduled=0
    break
  fi
  sleep 1
done
docker rm -f "$id-serve" >/dev/null
runtime "$new_path" 86400
backups="$(docker run --rm --entrypoint cat -v "$id-rec:/rec" "$image" /rec/backup-args 2>/dev/null || true)"
check "serve takes a scheduled full after the switch" "$scheduled"
check "the path switch's full passes --start-fast" \
  "$(grep -q -- '--type=full --start-fast' < <(sed -n 1p <<<"$backups") && echo 0 || echo 1)"
check "a scheduled full does not pass --start-fast" \
  "$(grep -q -- '--type=full' < <(sed -n 2p <<<"$backups") && ! grep -q -- '--start-fast' < <(sed -n 2p <<<"$backups") && echo 0 || echo 1)"
rc=0
docker run --rm --entrypoint sh -v "$id-brepo:/backup-repo" "$image" -c \
  "ls -d /backup-repo/$new_path/backup/test/*F >/dev/null && test -s /backup-repo/$new_path/archive/test/archive.info" || rc=$?
check "the new path holds the stanza and its full backup" "$rc"
sets_kept="$(pgb info --output=json | grep -o '"label":"[^"]*"' | wc -l)"
check "the old key's repository stays for the role's expire ($sets_kept sets)" \
  "$([[ $sets_kept -gt $sets_before ]] && echo 0 || echo 1)"

# A request made while a full was running (after its start, before its end) asks for a new full: serve does not take
# the running one as the answer (decisions-alpha9 item 89).
state_epoch() { docker run --rm --entrypoint cat -v "$id-state2:/state" "$image" "/state/$1" 2>/dev/null || echo 0; }
full_start="$(state_epoch last-full-start)"
full_end="$(state_epoch last-full)"
check "a full records its start and end ($full_start, $full_end)" \
  "$([[ $full_start =~ ^[0-9]+$ && $full_end =~ ^[0-9]+$ ]] && ((full_start > 0 && full_start <= full_end)) && echo 0 || echo 1)"
docker run --rm -u 999 --entrypoint sh -v "$id-runtime:/rt" -e R="$((full_start + 1))" "$image" -c 'printf %s "$R" >/rt/request-test'
docker run -d --name "$id-serve" "${rec_args[@]}" serve >/dev/null
answered=1
for _ in $(seq 1 240); do
  if [[ "$(state_epoch last-full-start)" -gt "$full_end" ]]; then
    answered=0
    break
  fi
  sleep 1
done
docker rm -f "$id-serve" >/dev/null
docker run --rm -u 999 --entrypoint rm -v "$id-runtime:/rt" "$image" -f /rt/request-test
check "a request made while a full ran gets a full that starts after it" "$answered"
backups="$(docker run --rm --entrypoint cat -v "$id-rec:/rec" "$image" /rec/backup-args 2>/dev/null || true)"
check "a requested full passes --start-fast (decisions-alpha13 M25)" \
  "$(grep -q -- '--type=full --start-fast' < <(tail -n 1 <<<"$backups") && echo 0 || echo 1)"
# With the key and no full due serve idles between rounds; a stop there ends at once as well.
docker run -d --name "$id-serve" "${rec_args[@]}" serve >/dev/null
sleep 5
stopped="$(stop_serve "$id-serve")"
docker rm -f "$id-serve" >/dev/null
idle="$(docker run --rm --entrypoint cat -v "$id-rec:/rec" "$image" /rec/backup-args 2>/dev/null || true)"
check "serve idling with the key ends on TERM within 3 s with 143 (ms exit: $stopped)" "$(stopped_fast "$stopped")"
check "... without a backup in between" "$([[ "$idle" == "$backups" ]] && echo 0 || echo 1)"
# A stop while the pusher pushes a WAL file: that push completes and its file leaves the spool, the next file is not
# pushed and stays in the spool for the next start. A pgbackrest earlier in PATH plays a 3 s archive-push and logs it;
# the spool is a volume of its own, so PostgreSQL's archiving adds no files.
docker volume create "$id-slow" >/dev/null
docker volume create "$id-spool3" >/dev/null
docker run --rm -i -u 0 --entrypoint sh -v "$id-slow:/slow" -v "$id-spool3:/spool" "$image" -c \
  'cat >/slow/pgbackrest && chmod 755 /slow/pgbackrest && touch /spool/000000010000000000000101 /spool/000000010000000000000102 &&
   chown -R 999:999 /slow /spool' <<'SLOW'
#!/bin/sh
case " $* " in
  *" archive-push "*) echo "start ${*##*/}" >>/slow/log; sleep 3; echo "done ${*##*/}" >>/slow/log; exit 0 ;;
esac
exec /usr/bin/pgbackrest "$@"
SLOW
slow_args=()
for a in "${rec_args[@]}"; do
  a="${a/#$id-spool2:/$id-spool3:}"
  slow_args+=("${a/#PATH=\/rec:/PATH=/slow:}")
done
docker run -d --name "$id-serve" -v "$id-slow:/slow" "${slow_args[@]}" serve >/dev/null
for _ in $(seq 1 30); do
  docker run --rm --entrypoint grep -v "$id-slow:/slow" "$image" -q '^start ' /slow/log 2>/dev/null && break
  sleep 1
done
stopped="$(stop_serve "$id-serve")"
docker rm -f "$id-serve" >/dev/null
slow_log="$(docker run --rm --entrypoint cat -v "$id-slow:/slow" "$image" /slow/log 2>/dev/null || true)"
spool_left="$(docker run --rm --entrypoint ls -v "$id-spool3:/spool" "$image" /spool | tr '\n' ' ')"
check "serve stopped during a push ends with 143 after it (ms exit: $stopped)" \
  "$([[ ${stopped#* } == 143 ]] && echo 0 || echo 1)"
check "... the file being pushed completes and leaves the spool (log: ${slow_log//$'\n'/; })" \
  "$(grep -qx 'done 000000010000000000000101' <<<"$slow_log" && [[ $spool_left != *101* ]] && echo 0 || echo 1)"
check "... the next file is not pushed and stays in the spool (spool: $spool_left)" \
  "$(! grep -q '000000010000000000000102' <<<"$slow_log" && [[ $spool_left == *000000010000000000000102* ]] && echo 0 || echo 1)"

# restore --at and --repo-path: a pgbackrest earlier in PATH records what run.sh passes and plays an archive without
# further segments.
docker run --rm -i -u 0 --entrypoint sh -v "$id-bin:/bin-vol" "$image" \
  -c 'cat >/bin-vol/pgbackrest && chmod 755 /bin-vol/pgbackrest && chown 999:999 /bin-vol' <<'WRAPPER'
#!/bin/sh
case " $* " in
  *" restore "*) echo "$PGBACKREST_REPO1_PATH $*" >/opt/test-bin/restore-args
    echo "P00   INFO: repo1: restore backup set 20261104-100000F, recovery will start at 2026-11-04 10:00:00" ;;
  # As pgBackRest prints it after a major upgrade (plan M23 decision 13): one archive per cluster, the archive of the
  # restored backup's database first, the other one's segment names past it.
  *" info "*) echo '[{"archive":[{"database":{"id":1,"repo-key":1},"id":"18-1","max":"000000020000000000000001","min":"000000010000000000000001"},{"database":{"id":2,"repo-key":1},"id":"19-2","max":"00000001000000000000000A","min":"000000010000000000000008"}],"backup":[{"archive":{"start":"000000010000000000000003"},"database":{"id":1,"repo-key":1},"label":"20261104-100000F"}]}]' ;;
  *" archive-get "*) exit 1 ;;
esac
WRAPPER
restore_args=(-v "$id-bin:/opt/test-bin" -e PATH=/opt/test-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  "${run_sh_args[@]}")
rc=0
docker run --rm "${restore_args[@]}" restore --at "2026-11-04 10:30:00+00" --repo-path "$old_path" >/dev/null 2>&1 || rc=$?
args="$(docker run --rm --entrypoint cat -v "$id-bin:/opt/test-bin" "$image" /opt/test-bin/restore-args)"
check "restore --at --repo-path succeeds (exit $rc)" "$([[ $rc == 0 ]] && echo 0 || echo 1)"
# Fix (a) of plan M23 amendment 2026-12-16 b: the other database's archive ends at a segment name of the restored
# backup's timeline past anything staged; measured against it, as before the fix, the restore failed as incomplete.
check "after a major upgrade the restore measures the staging against its backup's own archive, not the other database's (exit $rc)" \
  "$([[ $rc == 0 ]] && echo 0 || echo 1)"
check "restore --at restores to that time and promotes" \
  "$(grep -q -- '--type=time --target=2026-11-04 10:30:00+00 --target-action=promote' <<<"$args" && echo 0 || echo 1)"
check "restore --repo-path reads the named key's repository" \
  "$(grep -q "^/backup-repo/$old_path " <<<"$args" && echo 0 || echo 1)"
rc=0
docker run --rm "${restore_args[@]}" restore --repo-path ../../etc >/dev/null 2>&1 || rc=$?
check "restore refuses a repository path outside the set (exit $rc)" "$([[ $rc == 3 ]] && echo 0 || echo 1)"
# A restore into a fresh volume: the image has no major's directory, run.sh creates the one of the stanza's major.
docker volume create "$id-fresh" >/dev/null
rc=0
docker run --rm -v "$id-fresh:/var/lib/postgresql" -v "$id-bin:/opt/test-bin" -v "$id-brepo:/backup-repo" \
  -v "$id-spool2:/pgbackrest-spool/test" -v "$id-runtime:/run/paddock-backup:ro" \
  -e PATH=/opt/test-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin -e PADDOCK_BACKUP_STANZA=test \
  -e PADDOCK_PG_MAJOR="$major" "$image" restore >/dev/null 2>&1 || rc=$?
mode="$(docker run --rm --entrypoint stat -v "$id-fresh:/v" "$image" -c '%u %a' "/v/$major/docker" 2>/dev/null || true)"
check "a restore into a fresh volume creates /var/lib/postgresql/$major/docker, uid 999, mode 700 (exit $rc, $mode)" \
  "$([[ $rc == 0 && $mode == "999 700" ]] && echo 0 || echo 1)"

# A repository whose stanza belongs to the previous major (the cluster before its pg_upgrade) is not refused as another
# cluster: run.sh says that stanza-upgrade is needed and takes no backup. A pgbackrest earlier in PATH plays
# stanza-create's mismatch (exit 28) and the repository's database list.
for v in prev state3; do docker volume create "$id-$v" >/dev/null; done
docker run --rm -i -u 0 --entrypoint sh -v "$id-prev:/bin-vol" -v "$id-state3:/state" "$image" \
  -c 'cat >/bin-vol/pgbackrest && chmod 755 /bin-vol/pgbackrest && chown 999:999 /bin-vol /state' <<'MISMATCH'
#!/bin/sh
case " $* " in
  *" stanza-create "*) echo "ERROR: [028]: backup and archive info files exist but do not match the database" >&2; exit 28 ;;
  *" info "*) echo "[{\"db\":[{\"id\":1,\"system-id\":7,\"version\":\"$REPO_MAJOR\"}],\"name\":\"test\"}]" ;;
  *" backup "*) echo "backup ran" >/opt/test-bin/backup-ran ;;
esac
MISMATCH
# mismatch <repository major>: run.sh backup against the played repository; prints its output.
mismatch() {
  docker run --rm -v "$id-prev:/opt/test-bin" -v "$id-state3:/var/lib/pgbackrest" -v "$id-runtime:/run/paddock-backup:ro" \
    -e PATH=/opt/test-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin -e PADDOCK_BACKUP_STANZA=test \
    -e PADDOCK_PG_MAJOR="$major" -e REPO_MAJOR="$1" "$image" backup 2>&1
}
rc=0
out="$(mismatch "$((major - 1))")" || rc=$?
check "a stanza of the previous major $((major - 1)) asks for stanza-upgrade, no refusal (exit $rc)" \
  "$([[ $rc != 0 ]] && grep -q "for PostgreSQL $((major - 1)), the major before this cluster's $major; no backups until stanza-upgrade runs" <<<"$out" &&
    grep -q 'Restoring a rebuilt host? Restore first (docs/operations/restore.md), never run stanza-upgrade' <<<"$out" &&
    ! grep -q 'for another cluster' <<<"$out" && echo 0 || echo 1)"
rc=0
out="$(mismatch "$major")" || rc=$?
check "a stanza of another cluster of the same major is still refused (exit $rc)" \
  "$([[ $rc != 0 ]] && grep -q "holds stanza test for another cluster" <<<"$out" && echo 0 || echo 1)"
rc=0
out="$(mismatch "$((major - 2))")" || rc=$?
check "a stanza two majors back is refused as another cluster (exit $rc)" \
  "$([[ $rc != 0 ]] && grep -q "holds stanza test for another cluster" <<<"$out" && echo 0 || echo 1)"
marker=0
docker run --rm --entrypoint test -v "$id-state3:/state" -v "$id-prev:/opt/test-bin" "$image" \
  -e /state/stanza -o -e /opt/test-bin/backup-ran || marker=$?
check "a stanza of the previous major writes no marker and takes no backup" "$([[ $marker != 0 ]] && echo 0 || echo 1)"

# Several timelines (after a restore and its promotion, gate BS4; decisions-alpha9 item 89): the staging starts at the
# backup pgBackRest restored, on its timeline, with the timeline's history, not at the oldest backup's timeline.
docker volume create "$id-tl" >/dev/null
docker run --rm -i -u 0 --entrypoint sh -v "$id-tl:/bin-vol" "$image" \
  -c 'cat >/bin-vol/pgbackrest && chmod 755 /bin-vol/pgbackrest && chown 999:999 /bin-vol' <<'TIMELINES'
#!/bin/sh
case " $* " in
  *" restore "*) echo "P00   INFO: repo1: restore backup set 20261104-110000F, recovery will start at 2026-11-04 11:00:00" ;;
  *" --set=20261104-110000F "*) echo '[{"backup":[{"archive":{"start":"000000020000000000000005"},"database":{"id":1,"repo-key":1},"label":"20261104-110000F"}]}]' ;;
  *" --set=20261104-100000F "*) echo '[{"backup":[{"archive":{"start":"000000010000000000000003"},"database":{"id":1,"repo-key":1},"label":"20261104-100000F"}]}]' ;;
  *" info "*) echo '[{"archive":[{"database":{"id":1,"repo-key":1},"id":"18-1","max":"000000020000000000000006","min":"000000010000000000000001"}],"backup":[{"archive":{"start":"000000010000000000000003"},"database":{"id":1,"repo-key":1},"label":"20261104-100000F"},{"archive":{"start":"000000020000000000000005"},"database":{"id":1,"repo-key":1},"label":"20261104-110000F"}]}]' ;;
  *" archive-get "*)
    name="$(echo "$*" | sed 's/.* archive-get \([^ ]*\) .*/\1/')"
    echo "$name" >>/opt/test-bin/gets
    case "$name" in
      00000002.history|000000020000000000000005|000000020000000000000006) : >"$(echo "$*" | sed 's/.* archive-get [^ ]* \([^ ]*\).*/\1/')" ;;
      *) exit 1 ;;
    esac
    ;;
esac
TIMELINES
tl_args=(-v "$id-tl:/opt/test-bin" -e PATH=/opt/test-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  "${run_sh_args[@]}")
rc=0
out="$(docker run --rm "${tl_args[@]}" restore --at "2026-11-04 11:30:00+00" --repo-path "$old_path" 2>&1)" || rc=$?
gets="$(docker run --rm --entrypoint cat -v "$id-tl:/opt/test-bin" "$image" /opt/test-bin/gets 2>/dev/null || true)"
check "a point-in-time restore stages the restored backup's timeline (exit $rc)" \
  "$([[ $rc == 0 ]] && grep -q 'restored test from backup 20261104-110000F; staged 2 WAL segments from 000000020000000000000005 to 000000020000000000000006' <<<"$out" && echo 0 || echo 1)"
check "the staging fetches the timeline's history and not the older timeline's segments" \
  "$(grep -qx '00000002.history' <<<"$gets" && ! grep -q '^00000001000' <<<"$gets" && echo 0 || echo 1)"

# The operator's verify (decisions-alpha9 item 33): a verify that reports a problem leaves verify-ok absent, the
# whole-stanza verify without a time limit writes it.
docker run --rm -u 0 --entrypoint rm -v "$id-state2:/state" "$image" -f /state/verify-ok
rc=0
out="$(docker run --rm "${restore_args[@]}" verify 2>&1)" || rc=$?
check "a verify that does not report ok fails (exit $rc)" \
  "$([[ $rc == 1 ]] && grep -q 'WAL stays on the backup targets' <<<"$out" && echo 0 || echo 1)"
check "a failed verify leaves verify-ok absent" "$([[ "$(verify_ok)" == none ]] && echo 0 || echo 1)"
before="$(date +%s)"
rc=0
out="$(docker run --rm "${run_sh_args[@]}" verify 2>&1)" || rc=$?
check "verify checks the whole stanza without a time limit (exit $rc)" \
  "$([[ $rc == 0 ]] && grep -q 'pgbackrest: stanza test verified' <<<"$out" && echo 0 || echo 1)"
ok_at="$(verify_ok)"
check "a successful verify writes verify-ok with its start time ($ok_at)" \
  "$([[ $ok_at =~ ^[0-9]+$ ]] && ((ok_at >= before)) && echo 0 || echo 1)"
# A full that runs beside the verify would be newer than verify-ok without being covered (PDK-733 review 1): the verify
# waits for a running backup's lock and starts after it.
docker run -d --name "$id-lock" --entrypoint flock -v "$id-state2:/var/lib/pgbackrest" "$image" \
  /var/lib/pgbackrest/lock/test-backup-1.lock sleep 6 >/dev/null
sleep 2
rc=0
out="$(docker run --rm "${run_sh_args[@]}" verify 2>&1)" || rc=$?
released="$(docker inspect -f '{{.State.FinishedAt}}' "$id-lock")"
docker rm -f "$id-lock" >/dev/null
lock_ok="$(verify_ok)"
check "verify waits for a running backup's lock (exit $rc)" \
  "$([[ $rc == 0 ]] && grep -q 'waiting for the running backup of test' <<<"$out" && echo 0 || echo 1)"
check "verify-ok is the start after the lock ($lock_ok, lock released $released)" \
  "$([[ $lock_ok =~ ^[0-9]+$ ]] && ((lock_ok >= $(date -d "$released" +%s))) && echo 0 || echo 1)"
# serve's own verify may record a later time than the operator's start: it is never replaced by an older one.
docker run --rm -u 0 --entrypoint sh -v "$id-state2:/state" "$image" -c 'echo 4102444800 >/state/verify-ok'
rc=0
docker run --rm "${run_sh_args[@]}" verify >/dev/null 2>&1 || rc=$?
check "verify keeps a newer verify-ok (exit $rc)" "$([[ $rc == 0 && "$(verify_ok)" == 4102444800 ]] && echo 0 || echo 1)"
rc=0
docker run --rm -v "$id-data2:/var/lib/postgresql" -v "$id-sock2:/var/run/postgresql" -v "$id-brepo:/backup-repo" \
  -v "$id-state2:/var/lib/pgbackrest" -v "$id-empty:/run/paddock-backup:ro" -e PADDOCK_BACKUP_STANZA=test \
  -e PADDOCK_PG_MAJOR="$major" "$image" \
  verify >/dev/null 2>&1 || rc=$?
check "verify without the key file fails (exit $rc)" "$([[ $rc == 3 ]] && echo 0 || echo 1)"
rc=0
docker run --rm -v "$id-data2:/var/lib/postgresql" -v "$id-sock2:/var/run/postgresql" -v "$id-brepo:/backup-repo" \
  -v "$id-state2:/var/lib/pgbackrest" -v "$id-empty:/run/paddock-backup:ro" -e PADDOCK_BACKUP_STANZA=test \
  -e PADDOCK_PG_MAJOR="$major" "$image" \
  backup >/dev/null 2>&1 || rc=$?
check "a one-off backup without the key file fails (exit $rc)" "$([[ $rc == 3 ]] && echo 0 || echo 1)"

exit "$((failures > 0))"
