#!/usr/bin/env bash
# Tests of ./paddock rollback (PDK-743, `make bundle-test`): the decision by the Schema: line, the restore of the
# pre-upgrade set through the OLD release's restore.sh (a fake here, which logs what it is asked; restore_test.sh tests
# the real one), the Fleet dump on a changed FLEET_IMAGE, the key choice before anything stops, and the order down →
# restore → old up. docker is a stub on PATH, the old bundle's ./paddock a fake; both log to one file.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
scripts="$here/../compose/scripts"
fixtures="$here/ci/testdata/upgrade-check"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
pass() { echo "ok   $1"; }
fail() {
  echo "FAIL $1" >&2
  failures=$((failures + 1))
}

calls="$work/calls.log"
mkdir -p "$work/bin"
# The running stack: `ps -q` lists one container, `inspect` its vendor and version labels (FIXTURE_RUNNING, one line
# per container; empty: nothing runs).
cat >"$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >>"$FIXTURE_CALLS"
# The kept major reaches a one-off by name only (secrets-argv_test.sh): the value the command runs with.
[[ -z "${PADDOCK_PG_KEPT_MAJOR:-}" ]] || echo "kept-major=$PADDOCK_PG_KEPT_MAJOR" >>"$FIXTURE_CALLS"
case "$1 $*" in
  "compose "*" ps -q") [[ -z "$FIXTURE_RUNNING" ]] || sed 's/.*/c/' <<<"$FIXTURE_RUNNING" ;;
  "compose "*" exec -T postgres psql "*"max(bundle_seq)"*) [[ -n "${FIXTURE_STACK_MAX:-}" ]] && echo "$FIXTURE_STACK_MAX" ;;
  inspect*) printf '%s\n' "$FIXTURE_RUNNING" ;;
  # The PostgreSQL major rollback (pg-upgrade.sh): the read-only check of the kept clusters and stanza-upgrade.
  "run "*"PG_VERSION"*) exit "${FIXTURE_PG_KEPT_EXIT:-0}" ;;
  "compose "*" -e PADDOCK_PG_KEPT_MAJOR -e PGBACKREST_ONLINE=n pgbackrest -c "*" _ stanza-upgrade") exit "${FIXTURE_STANZA_EXIT:-0}" ;;
esac
exit 0
STUB
chmod +x "$work/bin/docker"
export PATH="$work/bin:$PATH" FIXTURE_CALLS="$calls" FIXTURE_RUNNING="Paddock|0.1.0-alpha.10"

cat >"$work/old-paddock" <<'FAKE'
#!/usr/bin/env bash
echo "old $*" >>"$FIXTURE_CALLS"
[[ "${1:-}" != up ]] || exit "${FIXTURE_OLD_UP_EXIT:-0}"
FAKE
chmod +x "$work/old-paddock"

# The old release's restore.sh as far as ./paddock rollback uses it.
cat >"$work/old-restore.sh" <<'FAKE'
# shellcheck shell=bash
RESTORE_KEY_PATH=restore/backup_key
restore_die() { echo "restore: $1" >&2; exit "${2:-1}"; }
# As the real one: a second call while the restore's trap is set returns 1.
restore_trap_set() {
  [[ -z "${FAKE_TRAP:-}" ]] || return 1
  FAKE_TRAP=1
}
restore_trap_reset() { FAKE_TRAP=""; }
restore_set_opts() {
  echo "restore_set_opts source=$RESTORE_SOURCE dir=$COMPOSE_DIR" >>"$FIXTURE_CALLS"
  RESTORE_SET_MOUNT=() RESTORE_SET_DIR=/backup-repo
}
# The manifest names the schema of the newest backup: the new release's (decisions-alpha10 item 62), and a schema the
# old release does not have.
restore_read_set() {
  declare -gA RESTORE_SET=([key_fingerprint]="$FIXTURE_SET_FP" [key_id]=bk-20261101-0a0b0c0d [repo_path]=pgbackrest/bk-20261101-0a0b0c0d
    [schema.paddock]="${FIXTURE_MANIFEST_SCHEMA:-125}" [schema.newcomer]=3)
  echo "restore_read_set at=$RESTORE_AT" >>"$FIXTURE_CALLS"
}
# The old bundle's images: `migrate --version` answers its schema versions, `backup manifest` the manifest as above.
restore_backup_run() {
  echo "restore_backup_run $*" >>"$FIXTURE_CALLS"
  case "$*" in
    "-- migrate --version") echo "paddock ${FIXTURE_BUNDLE_SCHEMA:-112}" ;;
    "-- backup manifest --at $RESTORE_AT /backup-repo")
      printf 'key_fingerprint=%s\nkey_id=bk-20261101-0a0b0c0d\nschema.newcomer=3\nschema.paddock=%s\n' \
        "$FIXTURE_SET_FP" "${FIXTURE_MANIFEST_SCHEMA:-125}"
      ;;
  esac
}
restore_key_fingerprint() {
  local n
  n="$(base64 -d <"$1" 2>/dev/null | wc -c)" || return 1
  [[ "$n" == 32 ]] || return 1
  base64 -d <"$1" | sha256sum | cut -c1-16
}
restore_prompt_key() {
  local key=""
  IFS= read -r key || true
  mkdir -p "$(dirname "$1")"
  printf '%s\n' "$key" >"$1"
  RESTORE_KEY_WRITTEN="$1"
}
restore_normalize_at() { [[ "$1" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$ ]] && echo "$1"; }
# As the real one: it reads the set again and refuses a schema newer than the old bundle's.
restore_preflight() {
  local name schema=""
  echo "restore_preflight at=$RESTORE_AT only=${RESTORE_ONLY[*]} key=${RESTORE_KEY_FILE#"$COMPOSE_DIR"/}" >>"$FIXTURE_CALLS"
  [[ -z "${FIXTURE_PREFLIGHT_FAIL:-}" ]] || restore_die "the backup set's paddock schema is version 106, this bundle knows up to 104"
  restore_read_set
  for name in $(printf '%s\n' "${!RESTORE_SET[@]}" | sort); do
    [[ "$name" == schema.* ]] || continue
    schema+=" $name=${RESTORE_SET[$name]}"
    [[ "$name" == schema.paddock ]] && ((RESTORE_SET[$name] <= ${FIXTURE_BUNDLE_SCHEMA:-112})) ||
      restore_die "the backup set's ${name#schema.} schema is version ${RESTORE_SET[$name]}, this bundle knows up to ${FIXTURE_BUNDLE_SCHEMA:-112}"
  done
  echo "restore_preflight_schema$schema" >>"$FIXTURE_CALLS"
}
restore_confirm() {
  local answer=""
  IFS= read -r answer || true
  echo "restore_confirm source=$RESTORE_SOURCE_LABEL answer=$answer" >>"$FIXTURE_CALLS"
  [[ "$answer" == restore ]] || restore_die "not confirmed; nothing was changed"
}
restore_flush_wal() { echo "restore_flush_wal only=${RESTORE_ONLY[*]}" >>"$FIXTURE_CALLS"; }
# The pieces of the real restore_postgres the PostgreSQL major rollback reuses for Authentik's database alone.
RESTORE_PG_SCRIPT='exec /usr/local/bin/paddock-pgbackrest restore "$@"'
restore_postgres() { echo "restore_postgres of both databases" >>"$FIXTURE_CALLS"; }
restore_log() { echo "restore_log $*" >>"$FIXTURE_CALLS"; }
restore_volume_rm() { echo "restore_volume_rm $*" >>"$FIXTURE_CALLS"; }
restore_wait_recovered() { echo "restore_wait_recovered $*" >>"$FIXTURE_CALLS"; }
restore_stop_writers() { echo "restore_stop_writers" >>"$FIXTURE_CALLS"; }
restore_run() {
  local confirm=""
  IFS= read -r confirm || true
  restore_trap_set || true
  echo "restore_run $* key=${RESTORE_KEY_FILE#"$COMPOSE_DIR"/} confirm=$confirm" >>"$FIXTURE_CALLS"
  # As the real one: its preflight again, after down.
  restore_preflight
  echo "restore_high_water=${RESTORE_HIGH_WATER:-}" >>"$FIXTURE_CALLS"
  [[ "${FIXTURE_RESTORE_EXIT_EARLY:-0}" == 0 ]] || exit "$FIXTURE_RESTORE_EXIT_EARLY"
  restore_stop_writers
  [[ "${FIXTURE_RESTORE_EXIT:-0}" == 0 ]] || exit "$FIXTURE_RESTORE_EXIT"
  if [[ " ${RESTORE_ONLY[*]} " == *" postgres "* ]]; then restore_postgres; fi
}
restore_cleanup() {
  [[ -z "${RESTORE_KEY_WRITTEN:-}" ]] || rm -f "$RESTORE_KEY_WRITTEN"
  RESTORE_KEY_WRITTEN=""
}
FAKE

AT=2026-11-06T10:00:00Z
ATTEMPT=0123456789abcdef
# setup <host> <schema line>: an upgraded new directory (alpha.10) and the old one (alpha.9) under $work/t.
setup() {
  local host="$1" schema="$2" s
  rm -rf "$work/t"
  mkdir -p "$work/t/new/scripts" "$work/t/old/scripts" "$work/t/old/.secrets"
  cp -a "$fixtures/new/." "$work/t/new/"
  cp "$here/paddock" "$work/t/new/paddock"
  for s in lib.sh upgrade-check.sh upgrade.sh rollback.sh pg-upgrade.sh pg-major-guard.sh legacy-alpha8.sh openbao-restore.sh bundle-seq.sh valkey-headroom.sh object-store-restart.sh; do cp "$scripts/$s" "$work/t/new/scripts/$s"; done
  sed -i 's/^version=.*/version=0.1.0-alpha.10/' "$work/t/new/VERSION"
  printf '%s\n' "$schema" >"$work/t/new/RELEASE-NOTES"
  echo "FLEET_IMAGE=fleetdm/fleet:v4.94.0" >>"$work/t/new/versions.env"
  cp "$fixtures/old/VERSION" "$work/t/old/VERSION"
  sed -i 's/^version=.*/version=0.1.0-alpha.9/' "$work/t/old/VERSION"
  cp "$work/old-paddock" "$work/t/old/paddock"
  cp "$scripts/lib.sh" "$work/t/old/scripts/lib.sh"
  cp "$work/old-restore.sh" "$work/t/old/scripts/restore.sh"
  cp "$work/t/new/versions.env" "$work/t/old/versions.env"
  sed "s/^PADDOCK_HOST=.*/PADDOCK_HOST=$host/" "$fixtures/old/.env" >"$work/t/old/.env"
  cp "$work/t/old/.env" "$work/t/new/.env"
  head -c 32 /dev/urandom | base64 >"$work/t/old/.secrets/backup_encryption_key"
  chmod 600 "$work/t/old/.secrets/backup_encryption_key"
  FIXTURE_SET_FP="$(base64 -d <"$work/t/old/.secrets/backup_encryption_key" | sha256sum | cut -c1-16)"
  export FIXTURE_SET_FP
  printf 'old=%s\nfrom=0.1.0-alpha.9\nto=0.1.0-alpha.10\nbackup=yes\nlabel=pre-upgrade-0.1.0-alpha.10\nat=%s\nattempt=%s\nschema.paddock=112\n' \
    "$work/t/old" "$AT" "$ATTEMPT" >"$work/t/new/.upgrade-rollback"
  : >"$calls"
}

input=""
run() {
  local want="$1" name="$2" got=0
  shift 2
  out="$(cd "$work/t/new" && ./paddock rollback "$@" <<<"$input" 2>&1)" || got=$?
  if [[ "$got" == "$want" ]]; then pass "$name (exit $got)"; else
    fail "$name: exit $got, want $want"
    printf '%s\n' "$out" >&2
  fi
}
has() { if grep -qE -- "$2" <<<"$out"; then pass "$1"; else
  fail "$1: no output line matches '$2'"
  printf '%s\n' "$out" >&2
fi; }
called() { if grep -qE -- "$2" "$calls"; then pass "$1"; else
  fail "$1: no call matches '$2'"
  cat "$calls" >&2
fi; }
hasnt() { if grep -qE -- "$2" <<<"$out"; then
  fail "$1: an output line matches '$2'"
  printf '%s\n' "$out" >&2
else pass "$1"; fi; }
not_called() { if grep -qE -- "$2" "$calls"; then
  fail "$1: a call matches '$2'"
  cat "$calls" >&2
else pass "$1"; fi; }
line_of() { grep -nE -- "$1" "$calls" | head -n 1 | cut -d: -f1 || echo 0; }
before() {
  local a b
  a="$(line_of "$2")" b="$(line_of "$3")"
  if [[ -n "$a" && -n "$b" && "$a" -gt 0 && "$b" -gt 0 && "$a" -lt "$b" ]]; then pass "$1"; else
    fail "$1: '$2' (line ${a:-0}) is not before '$3' (line ${b:-0})"
    cat "$calls" >&2
  fi
}
DOWN='^docker compose .*/t/new/.* down$'
OLDUP='^old up$'

# Schema: migrations: the key is checked, then down, the restore through the old release's restore.sh, old up.
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
run 0 "rollback after a schema change" "$work/t/old" --yes
called "the set is read from the local repository with the old directory's libraries" "^restore_set_opts source=repo dir=$work/t/old$"
called "the set is read at the rollback point" "^restore_read_set at=$AT$"
before "the WAL is flushed before down" '^restore_flush_wal only=postgres openbao escrow$' "$DOWN"
before "down before the restore" "$DOWN" '^restore_run '
called "the restore takes the components without Fleet and the legacy key" \
  "^restore_run fresh repo --at $AT --only postgres --only openbao --only escrow key=.secrets/backup_encryption_key confirm=restore$"
before "the restore before the old up" '^restore_run ' "$OLDUP"
has "the loss is stated" "Every change after $AT is lost"
has "the set is named" 'pre-upgrade-0.1.0-alpha.10'
if [[ -f "$work/t/old/.secrets/backup_encryption_key" ]]; then pass "the legacy key file stays"; else fail "the legacy key file was deleted"; fi
if grep -qx "rolled-back=$ATTEMPT" "$work/t/new/.upgrade-state" && ! grep -q '^done=' "$work/t/new/.upgrade-state"; then
  pass "a later upgrade starts again at the check and copies .env and .secrets/ again"
else fail ".upgrade-state: $(cat "$work/t/new/.upgrade-state" 2>&1)"; fi

# PDK-1054d: the four offboarding key files of the new release's .secrets/ reach the old directory, so that a later
# upgrade (which copies .secrets/ again) reuses the users instead of creating two more.
offboard_files=(rustfs_bundles_offboard_access_key rustfs_bundles_offboard_secret_key rustfs_escrow_offboard_access_key
  rustfs_escrow_offboard_secret_key)
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
mkdir -p "$work/t/new/.secrets"
for f in "${offboard_files[@]}" rustfs_root_user; do printf 'new-%s' "$f" >"$work/t/new/.secrets/$f"; done
# The mode gen-prod-secrets.sh gives secret files, so that the services' uid 65532 reads them (PDK-1084).
chmod 644 "$work/t/new/.secrets/"*
run 0 "rollback with the new release's offboarding key files" "$work/t/old" --yes
carried=1
for f in "${offboard_files[@]}"; do
  [[ "$(cat "$work/t/old/.secrets/$f" 2>/dev/null)" == "new-$f" ]] || carried=""
done
if [[ -n "$carried" ]]; then pass "the four offboarding key files are carried into the old directory"; else fail "the offboarding key files did not reach the old directory"; fi
modes=""
for f in "${offboard_files[@]}"; do modes+="$(stat -c %a "$work/t/old/.secrets/$f" 2>/dev/null) "; done
if [[ "$modes" == "644 644 644 644 " ]]; then pass "the carried key files keep the source mode 0644"
else fail "the carried key files do not keep the source mode 0644: $modes"; fi
if ! compgen -G "$work/t/old/.secrets/.*.tmp" >/dev/null; then pass "no temporary copy is left behind"; else fail "a temporary copy is left in the old .secrets/"; fi
if [[ ! -e "$work/t/old/.secrets/rustfs_root_user" ]]; then pass "no other key file is carried"; else fail "the rollback carried a file that is no offboarding key"; fi
# Upgrade again (PDK-1084): its migrate-from step copies .secrets/ from the old directory into a fresh one, and the
# production check needs every offboarding key readable by the services' uid 65532, which is neither the owner nor in
# the operator's group: the copy the upgrade ends up with must be world-readable inside the 0700 .secrets/.
mkdir -p "$work/t/again/scripts"
cp "$work/t/new/paddock" "$work/t/again/paddock"
cp "$work/t/new/scripts/"* "$work/t/again/scripts/"
cp "$work/t/new/VERSION" "$work/t/new/versions.env" "$work/t/again/"
again_rc=0
again_out="$(cd "$work/t/again" && ./paddock migrate-from "$work/t/old" 2>&1)" || again_rc=$?
if [[ "$again_rc" == 0 ]]; then pass "upgrade again: migrate-from copies .secrets/ from the old directory"
else fail "upgrade again: migrate-from exit $again_rc: $again_out"; fi
unreadable=""
for f in "${offboard_files[@]}"; do
  [[ "$(stat -c %A "$work/t/again/.secrets/$f" 2>/dev/null)" == ???????r?? ]] || unreadable+="$f "
done
if [[ -z "$unreadable" ]]; then pass "upgrade again: the offboarding keys are readable by the services' uid 65532"
else fail "upgrade again: not readable by uid 65532 (no read bit for others): $unreadable"; fi
# A key the old directory holds already is kept, and a new release without the files is no failure.
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
mkdir -p "$work/t/new/.secrets"
for f in "${offboard_files[@]}"; do printf 'new-%s' "$f" >"$work/t/new/.secrets/$f"; done
printf 'old-held' >"$work/t/old/.secrets/${offboard_files[0]}"
run 0 "rollback with an offboarding key the old directory holds" "$work/t/old" --yes
if [[ "$(cat "$work/t/old/.secrets/${offboard_files[0]}")" == old-held ]]; then pass "a key the old directory holds is not replaced"; else fail "the old directory's key was replaced"; fi
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
run 0 "rollback of a release without offboarding key files" "$work/t/old" --yes
if compgen -G "$work/t/old/.secrets/rustfs_*" >/dev/null; then fail "key files appeared from nothing"; else pass "nothing is carried when the new release has no offboarding key files"; fi

# Across a schema change (decisions-alpha10 item 62): the manifest names the new release's schema, the restored point
# has the one the upgrade recorded before its `up`. The old restore.sh sees the recorded schema in both of its reads.
setup controlplane "Schema: migrations 00113–00125"
run 0 "rollback while the manifest names the new release's schema" "$work/t/old" --yes
called "the old bundle's schema versions are read" '^restore_backup_run -- migrate --version$'
called "the preflight's own read sees the recorded schema only" '^restore_preflight_schema schema.paddock=112$'
before "the schema is checked before down" '^restore_backup_run -- migrate --version$' "$DOWN"
called "the restore runs" "^restore_run fresh repo --at $AT "
if [[ "$(grep -c '^restore_preflight_schema schema.paddock=112$' "$calls")" == 2 ]]; then
  pass "both preflights, before down and in restore_run, see the recorded schema"
else fail "preflight schema lines: $(grep '^restore_preflight_schema' "$calls" | paste -sd'|' -)"; fi
# The same with the real restore_read_set of this release's restore.sh (the old release of the next rollback;
# 0.1.0-alpha.9's is the same function): the wrapper keeps its body and replaces what it read.
setup controlplane "Schema: migrations 00113–00125"
sed -n '/^restore_read_set() {/,/^}/p' "$scripts/restore.sh" >>"$work/t/old/scripts/restore.sh"
run 0 "rollback with the real restore_read_set" "$work/t/old" --yes
called "the real function reads the manifest at the point" "^restore_backup_run -- backup manifest --at $AT /backup-repo$"
not_called "the fake function is replaced" '^restore_read_set '
if [[ "$(grep -c '^restore_preflight_schema schema.paddock=112$' "$calls")" == 2 ]]; then
  pass "both reads of the real function see the recorded schema"
else fail "preflight schema lines: $(grep '^restore_preflight_schema' "$calls" | paste -sd'|' -)"; fi
setup controlplane "Schema: migrations 00113–00125"
FIXTURE_MANIFEST_SCHEMA=112 run 0 "rollback while the manifest still names the old schema" "$work/t/old" --yes
called "the newer schema in the manifest is dropped as well" '^restore_preflight_schema schema.paddock=112$'
setup controlplane "Schema: migrations 00113–00125"
sed -i '/^schema\./d' "$work/t/new/.upgrade-rollback"
run 1 "a record without a schema is refused" "$work/t/old" --yes
has "the refusal names the missing schema and the manual restore" 'records no valid schema version of the pre-upgrade set.*restore by hand with ./paddock restore'
not_called "no schema: it stops before down" "$DOWN"
not_called "no schema: the old restore.sh is not asked" '^restore_'
setup controlplane "Schema: migrations 00113–00125"
sed -i 's/^schema\.paddock=.*/schema.paddock=11x/' "$work/t/new/.upgrade-rollback"
run 1 "a record with an invalid schema is refused" "$work/t/old" --yes
not_called "an invalid schema stops before down" "$DOWN"
setup controlplane "Schema: migrations 00113–00125"
sed -i 's/^schema\.paddock=.*/schema.paddock=125/' "$work/t/new/.upgrade-rollback"
run 1 "a recorded schema newer than the old bundle is refused" "$work/t/old" --yes
has "the refusal names both versions" "paddock schema is version 125 \(.upgrade-rollback\), 0.1.0-alpha.9's bundle knows up to 112.*restore by hand"
not_called "a newer schema stops before the preflight" '^restore_preflight '
setup controlplane "Schema: migrations 00113–00125"
sed -i 's/^schema\.paddock=.*/schema.paddock=125/' "$work/t/new/.upgrade-rollback"
rm "$work/t/old/.secrets/backup_encryption_key"
input="$(head -c 32 /dev/urandom | base64)" run 1 "a newer schema is refused before the key is asked" "$work/t/old" --yes
hasnt "no key prompt for a refused schema" 'The pre-upgrade set was made with backup key'
not_called "a newer schema stops before down" "$DOWN"
setup controlplane "Schema: migrations 00113–00125"
echo "schema.audit=11" >>"$work/t/new/.upgrade-rollback"
run 1 "a recorded schema the old bundle does not know is refused" "$work/t/old" --yes
has "the unknown schema is named" "audit schema is version 11 \(.upgrade-rollback\), 0.1.0-alpha.9's bundle knows up to none"
not_called "an unknown schema stops before down" "$DOWN"

# The bundle sequence (decisions-alpha9 item 68): the highest is read and recorded before down with this release's
# libraries and handed to the old restore.sh, which runs after down.
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_STACK_MAX=1000003 run 0 "rollback with a readable stack" "$work/t/old" --yes
before "the highest is read before down" '^docker compose .* exec -T postgres psql .*max\(bundle_seq\)' "$DOWN"
# The record script spans several lines of the log: its first names the container, its last the value.
before "the high-water file is written through postgres before down" '^docker compose .* exec -T -u postgres postgres sh -c set -eu$' "$DOWN"
before "the highest is recorded before down" ' bundle-seq /paddock-bundle-seq 1000003$' "$DOWN"
called "the old restore.sh receives the highest" '^restore_high_water=1000003$'
setup controlplane "Schema: migrations 00105–00106"
mkdir -p "$work/t/new/bundle-seq" && echo 1500000 >"$work/t/new/bundle-seq/high-water"
run 0 "rollback with a stopped stack" "$work/t/old" --yes
called "a stopped stack hands over the high-water file's value" '^restore_high_water=1500000$'
setup controlplane "Schema: migrations 00105–00106"
run 0 "rollback without a source" "$work/t/old" --yes
called "without a source the old restore.sh decides" '^restore_high_water=$'
has "the missing source is warned about" 'warning: bundle sequence: neither the running stack nor'

# An implausible highest sequence stops the rollback before down (Review 1, Major 2).
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_STACK_MAX=999999000001 run 1 "rollback with an implausible highest sequence" "$work/t/old" --yes
has "the implausible sequence is named" 'is above 999999000000'
not_called "nothing stops with an implausible sequence" "$DOWN"
not_called "no restore with an implausible sequence" '^restore_run '

# A changed FLEET_IMAGE adds Fleet's dump.
setup controlplane "Schema: migrations 00105–00106"
sed -i 's/^FLEET_IMAGE=.*/FLEET_IMAGE=fleetdm\/fleet:v4.93.2/' "$work/t/old/versions.env"
run 0 "rollback with a Fleet change" "$work/t/old" --yes
called "Fleet's dump is restored" '^restore_run fresh repo --at .* --only postgres --only openbao --only fleet --only escrow '

# The installation runs on a portal key: the operator enters it before anything stops; it is deleted afterwards.
setup controlplane "Schema: migrations 00105–00106"
portal="$(head -c 32 /dev/urandom | base64)"
FIXTURE_SET_FP="$(base64 -d <<<"$portal" | sha256sum | cut -c1-16)"
input="$portal" run 0 "rollback with an entered key" "$work/t/old" --yes
called "the entered key is used" '^restore_run .* key=.secrets/restore/backup_key confirm=restore$'
if [[ ! -e "$work/t/old/.secrets/restore/backup_key" ]]; then pass "the entered key is deleted"; else fail "the entered key file stays"; fi
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_SET_FP=0123456789abcdef input="$(head -c 32 /dev/urandom | base64)" run 1 "a wrong key is refused" "$work/t/old" --yes
not_called "a wrong key stops before down" "$DOWN"
has "a wrong key changes nothing" 'stopped before any change'

# Without --yes: the rollback asks for yes, the restore for its own word.
setup controlplane "Schema: migrations 00105–00106"
input=no run 1 "not confirmed" "$work/t/old"
not_called "no down without yes" "$DOWN"
setup controlplane "Schema: migrations 00105–00106"
input=$'yes\nrestore' run 0 "confirmed interactively" "$work/t/old"
called "the restore gets the operator's word" '^restore_run .* confirm=restore$'

# A failed restore: the new stack stays down, the old one is not started; the message tells whether volumes changed.
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_RESTORE_EXIT=3 run 3 "failed restore" "$work/t/old" --yes
not_called "no old up after a failed restore" "$OLDUP"
has "a failure after the writers stopped names the partly restored volumes" \
  'failed while it replaced the data.*partly restored volumes; do not start 0.1.0-alpha.10 on them'
if [[ -f "$work/t/new/.upgrade-rollback" ]]; then pass "a failed restore keeps the rollback point"; else fail "a failed restore retired the record"; fi
run 0 "a failed restore can be run again" "$work/t/old" --yes
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_RESTORE_EXIT_EARLY=3 run 3 "restore fails before any volume changed" "$work/t/old" --yes
has "an early failure says the volumes are untouched" 'before it changed any volume.*is down; its volumes are untouched'
has "an early failure offers the new release's up" 'or start 0.1.0-alpha.10 again with ./paddock up'

# Every precondition of the restore and its confirmation come before down (Agent design contract 8).
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_PREFLIGHT_FAIL=1 run 1 "a failed restore preflight" "$work/t/old" --yes
not_called "a failed preflight stops before down" "$DOWN"
has "a failed preflight changes nothing" 'stopped before any change'
setup controlplane "Schema: migrations 00105–00106"
run 0 "the preflight runs with the rollback's settings" "$work/t/old" --yes
called "the preflight gets the point, the components and the key" \
  "^restore_preflight at=$AT only=postgres openbao escrow key=.secrets/backup_encryption_key$"
before "the preflight before down" '^restore_preflight ' "$DOWN"
not_called "--yes answers the restore question" '^restore_confirm '
setup controlplane "Schema: migrations 00105–00106"
input=$'yes\nno' run 1 "the restore question is not confirmed" "$work/t/old"
not_called "no down without the restore word" "$DOWN"
setup controlplane "Schema: migrations 00105–00106"
input=$'yes\nrestore' run 0 "the restore question before down" "$work/t/old"
before "the restore question before down" '^restore_confirm source=the local backup repository answer=restore$' "$DOWN"

# The rollback point holds for its upgrade attempt only: a second rollback, or one after a later attempt, is refused.
setup controlplane "Schema: migrations 00105–00106"
run 0 "the first rollback" "$work/t/old" --yes
if [[ ! -e "$work/t/new/.upgrade-rollback" && -f "$work/t/new/.upgrade-rollback.rolled-back-$ATTEMPT" ]]; then
  pass "a successful rollback retires the record"
else fail "the record was not retired: $(ls -a "$work/t/new")"; fi
: >"$calls"
run 1 "a second rollback is refused" "$work/t/old" --yes
not_called "a second rollback stops before down" "$DOWN"
not_called "a second rollback restores nothing" '^restore_'
has "the refusal says it was rolled back" 'was rolled back already'
setup controlplane "Schema: unchanged"
run 0 "the first rollback without a schema change" "$work/t/old" --yes
: >"$calls"
run 1 "a second rollback without a schema change is refused" "$work/t/old" --yes
not_called "it stops before down" "$DOWN"
setup controlplane "Schema: migrations 00105–00106"
printf 'old=%s\ndone=migrate-from\ndone=upgrade-check\n' "$work/t/old" >"$work/t/new/.upgrade-state"
run 1 "a later attempt that did not reach up does not reuse the record" "$work/t/old" --yes
not_called "the stale record stops before down" "$DOWN"
has "the refusal names the stale record" 'is stale \(it belongs to the upgrade attempt 0123456789abcdef'
setup controlplane "Schema: migrations 00105–00106"
printf 'old=%s\ndone=migrate-from\nattempt=fedcba9876543210\nup-started=%s\n' "$work/t/old" "$AT" >"$work/t/new/.upgrade-state"
run 1 "a record of another attempt is refused" "$work/t/old" --yes
not_called "another attempt's record stops before down" "$DOWN"
setup controlplane "Schema: migrations 00105–00106"
printf 'old=%s\ndone=migrate-from\nattempt=%s\nup-started=%s\n' "$work/t/old" "$ATTEMPT" "$AT" >"$work/t/new/.upgrade-state"
run 0 "the record of the unfinished attempt in .upgrade-state is used" "$work/t/old" --yes
called "it restores that attempt's point" "^restore_run fresh repo --at $AT "
setup controlplane "Schema: migrations 00105–00106"
sed -i 's/^to=.*/to=0.1.0-alpha.11/' "$work/t/new/.upgrade-rollback"
run 1 "a record of other versions is refused" "$work/t/old" --yes
not_called "other versions stop before down" "$DOWN"
setup controlplane "Schema: migrations 00105–00106"
sed -i '/^attempt=/d' "$work/t/new/.upgrade-rollback"
run 1 "a record without an attempt is refused" "$work/t/old" --yes
not_called "no attempt stops before down" "$DOWN"

# A→B→C (R2-M1): the upgrade from this directory (alpha.10) to alpha.11 completed, so alpha.11 runs. The record of
# alpha.9→alpha.10 is intact here, so only the check of the running version refuses.
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_RUNNING="Paddock|0.1.0-alpha.11" run 1 "a rollback while a later release runs is refused" "$work/t/old" --yes
not_called "it stops before down" "$DOWN"
not_called "it restores nothing" '^restore_'
has "the refusal names the running release" 'running stack is not 0.1.0-alpha.10.*running: 0.1.0-alpha.11'
setup controlplane "Schema: unchanged"
FIXTURE_RUNNING="Paddock|0.1.0-alpha.11" run 1 "also without a schema change" "$work/t/old" --yes
not_called "it stops before down without a schema change" "$DOWN"
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_RUNNING="" run 1 "a rollback while nothing runs is refused" "$work/t/old" --yes
not_called "nothing runs: it stops before down" "$DOWN"
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_RUNNING="|" run 1 "images without the version label are refused" "$work/t/old" --yes
has "the version cannot be determined" 'running: no container of a versioned Paddock image'
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_RUNNING="Paddock|0.1.0-alpha.10"$'\n'"Paddock|" run 1 "a container without a version is refused" "$work/t/old" --yes
has "the container without a version is named" 'running: \(no version label\) 0.1.0-alpha.10|running: 0.1.0-alpha.10 \(no version label\)'
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_RUNNING="Paddock|0.1.0-alpha.9" run 1 "the old release running after a completed upgrade is refused" "$work/t/old" --yes
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_RUNNING="Paddock|0.1.0-alpha.10"$'\n'"|17.2" run 0 "third-party containers do not count" "$work/t/old" --yes
# A failed `up` of the unfinished attempt may leave the old release running, or nothing.
setup controlplane "Schema: migrations 00105–00106"
printf 'old=%s\nattempt=%s\nup-started=%s\n' "$work/t/old" "$ATTEMPT" "$AT" >"$work/t/new/.upgrade-state"
FIXTURE_RUNNING="Paddock|0.1.0-alpha.9"$'\n'"Paddock|0.1.0-alpha.10" run 0 "after a failed up the old release may run" "$work/t/old" --yes
setup controlplane "Schema: migrations 00105–00106"
printf 'old=%s\nattempt=%s\nup-started=%s\n' "$work/t/old" "$ATTEMPT" "$AT" >"$work/t/new/.upgrade-state"
FIXTURE_RUNNING="Paddock|0.1.0-alpha.11" run 1 "after a failed up a third release is refused" "$work/t/old" --yes
# A run after a failed rollback finds the stack down: the record notes that this rollback took it down.
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_RESTORE_EXIT=3 run 3 "a rollback that fails in the restore" "$work/t/old" --yes
if grep -q '^rollback-started=' "$work/t/new/.upgrade-rollback"; then pass "the record notes the started rollback"; else
  fail "no rollback-started= in the record"
fi
FIXTURE_RUNNING="" run 0 "its re-run with the stack down" "$work/t/old" --yes
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_PREFLIGHT_FAIL=1 run 1 "a rollback that stops before down" "$work/t/old" --yes
if grep -q '^rollback-started=' "$work/t/new/.upgrade-rollback"; then fail "rollback-started= before down"; else
  pass "no rollback-started= when nothing stopped"
fi

# The rollback point was superseded by an upgrade from this directory (upgrade.sh renames it).
setup controlplane "Schema: unchanged"
mv "$work/t/new/.upgrade-rollback" "$work/t/new/.upgrade-rollback.superseded-by-0.1.0-alpha.11"
run 1 "a superseded rollback point is refused" "$work/t/old" --yes
not_called "a superseded point stops before down" "$DOWN"
has "the refusal names the later release" 'superseded by the upgrade to 0.1.0-alpha.11'

# Schema: unchanged: down and old up only, unless Fleet's image changed.
setup controlplane "Schema: unchanged"
run 0 "rollback without a schema change" "$work/t/old" --yes
before "down before the old up" "$DOWN" "$OLDUP"
not_called "no restore without a schema change" '^restore_'
setup controlplane "Schema: unchanged"
sed -i 's/^FLEET_IMAGE=.*/FLEET_IMAGE=fleetdm\/fleet:v4.93.2/' "$work/t/old/versions.env"
run 0 "rollback of a Fleet change only" "$work/t/old" --yes
called "only Fleet's dump is restored" "^restore_run fresh repo --at $AT --only fleet key="

# The audit host: down and old up, also after audit migrations (additive within a guaranteed pair).
setup audit "Schema: migrations 00105 (control-plane database); audit migrations 00011"
run 0 "rollback of the audit host" "$work/t/old" --yes
not_called "the audit host restores nothing" '^restore_'
called "the audit host starts the old release" "$OLDUP"
setup audit "Schema: migrations 00105 (control-plane database); audit migrations 00011"
FIXTURE_OLD_UP_EXIT=1 run 1 "a failed old up after down and up only" "$work/t/old" --yes
has "nothing restored: the data is the new release's" "nothing was restored, the data is the one 0.1.0-alpha.10 left"
hasnt "no claim of the pre-upgrade state" 'the data is the pre-upgrade state'
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_OLD_UP_EXIT=1 run 1 "a failed old up after a restore" "$work/t/old" --yes
has "restored: the data is the pre-upgrade state" 'the data is the pre-upgrade state'

# Preconditions: nothing stops when the restore cannot run.
setup controlplane "Schema: migrations 00105–00106"
rm "$work/t/new/.upgrade-rollback"
run 1 "no recorded rollback point" "$work/t/old" --yes
not_called "nothing stops without a rollback point" "$DOWN"
setup controlplane "Schema: migrations 00105–00106"
sed -i 's/^backup=.*/backup=no/' "$work/t/new/.upgrade-rollback"
run 1 "an upgrade without backup cannot restore" "$work/t/old" --yes
setup controlplane "Schema: migrations 00105–00106"
rm "$work/t/old/scripts/restore.sh"
run 1 "an old release without restore.sh" "$work/t/old" --yes
not_called "nothing stops without restore.sh" "$DOWN"
setup controlplane "Schema: migrations 00105–00106"
mkdir -p "$work/t/other"
cp -a "$work/t/old/." "$work/t/other/"
run 2 "another old directory than the upgrade's" "$work/t/other" --yes
run 2 "no argument"
run 2 "unknown flag" "$work/t/old" --force
run 2 "this directory" "$work/t/new"

# The rollback to 0.1.0-alpha.8 (decisions-alpha9 items 46 and 49): that release's restore procedure through its own
# ./paddock compose, every precondition before down. The fake alpha.8 ./paddock answers what the procedure asks;
# openbao-restore.sh is a fake as well (openbao-restore_test.sh tests the real one).
cat >"$work/alpha8-paddock" <<'FAKE'
#!/usr/bin/env bash
printf 'old %s\n' "${*//$'\n'/ }" >>"$FIXTURE_CALLS"
case "${1:-}" in
  up) exit "${FIXTURE_OLD_UP_EXIT:-0}" ;;
  compose)
    case "$*" in
      *" pgbackrest info") echo "        full backup: ${FIXTURE_NEWEST-20261106-100000F}" ;;
      *" pgbackrest-authentik info") echo "        full backup: 20261106-100100F" ;;
      *" la8-s3 get "*)
        [[ -z "${FIXTURE_S3_GET_FAIL:-}" ]] || exit 1
        echo "sealed object"
        ;;
      *" backup decrypt /in /dev/null") exit "${FIXTURE_DECRYPT_EXIT:-0}" ;;
      *" backup decrypt /in -") echo "plain snapshot" ;;
      *" la8-fleet check") exit "${FIXTURE_FLEET_CHECK_EXIT:-0}" ;;
      *" exec -T openbao sh -c cat >/tmp/snapshot") cat >/dev/null ;;
      *" psql "*"pg_is_in_recovery()"*) echo f ;;
      *" psql "*"min(bundle_seq)"*) echo "${FIXTURE_LA8_MIN:-2}" ;;
      *" ps --format "*) echo healthy ;;
      *" pgbackrest restore") exit "${FIXTURE_PG_RESTORE_EXIT:-0}" ;;
    esac
    ;;
esac
exit 0
FAKE
cat >"$work/fake-openbao-restore.sh" <<'FAKE'
# shellcheck shell=bash
openbao_status() { printf '{"initialized": %s, "sealed": false}\n' "${FAKE_BAO_INITIALIZED:-${FIXTURE_BAO_INITIALIZED:-false}}"; }
openbao_wait() { echo "openbao_wait" >>"$FIXTURE_CALLS"; }
openbao_restore_sealed() {
  echo "openbao_restore_sealed bao=$(declare -F bao) restart=$(declare -F bao_restart)" >>"$FIXTURE_CALLS"
  echo "temporary root token" >"$1/init.json"
  FAKE_BAO_INITIALIZED=true
}
FAKE
# setup_alpha8 [fleet]: the new directory is 0.1.0-alpha.9, upgraded from an alpha.8 directory by its own backup.
setup_alpha8() {
  setup controlplane "Schema: migrations 00100–00106"
  sed -i 's/^version=.*/version=0.1.0-alpha.9/' "$work/t/new/VERSION"
  sed -i 's/^version=.*/version=0.1.0-alpha.8/' "$work/t/old/VERSION"
  cp "$work/alpha8-paddock" "$work/t/old/paddock"
  echo "PADDOCK_AUTO_UNSEAL=yes" >>"$work/t/old/.env"
  rm "$work/t/old/scripts/restore.sh"
  cp "$work/fake-openbao-restore.sh" "$work/t/new/scripts/openbao-restore.sh"
  [[ "${1:-}" != fleet ]] || sed -i 's/^FLEET_IMAGE=.*/FLEET_IMAGE=fleetdm\/fleet:v4.93.2/' "$work/t/old/versions.env"
  head -c 24 /dev/urandom | base64 >"$work/t/old/.secrets/backup_pgbackrest_access_key"
  head -c 24 /dev/urandom | base64 >"$work/t/old/.secrets/backup_pgbackrest_secret_key"
  printf 'old=%s\nfrom=0.1.0-alpha.8\nto=0.1.0-alpha.9\nbackup=yes\nlabel=pre-upgrade-0.1.0-alpha.9\nat=%s\nattempt=%s\n' \
    "$work/t/old" "$AT" "$ATTEMPT" >"$work/t/new/.upgrade-rollback"
  printf 'method=legacy-0.1.0-alpha.8\nlegacy-paddock=20261106-100000F\nlegacy-authentik=20261106-100100F\n' >>"$work/t/new/.upgrade-rollback"
  printf 'legacy-openbao=openbao/20261106T095900Z.snap.enc\nlegacy-fleet=fleet/20261106T095930Z.sql.gz.enc\nlegacy-at=2026-11-06T09:59:40Z\n' \
    >>"$work/t/new/.upgrade-rollback"
  export FIXTURE_RUNNING="Paddock|0.1.0-alpha.9"
}
VOLRM='^docker volume rm '
setup_alpha8
run 0 "rollback to 0.1.0-alpha.8 by its restore procedure" "$work/t/old" --yes
has "the plan names alpha.8's restore procedure" "0\.1\.0-alpha\.8's restore procedure"
has "the plan names the loss from the backup on" 'Every change after the pre-upgrade backup \(2026-11-06T09:59:40Z\) can be lost'
has "the plan names the custodians" 'unsealed by three custodians or the automatic unseal'
has "the plan names the fence as the archive's end" 'reaches the WAL 0\.1\.0-alpha\.8 archived until the upgrade stopped its pgBackRest right before \./paddock up'
not_called "no restore.sh function" '^restore_'
before "the newest paddock backup is checked before down" '^old compose run --rm --no-deps -T pgbackrest info$' "$DOWN"
before "the newest authentik backup is checked before down" '^old compose run --rm --no-deps -T pgbackrest-authentik info$' "$DOWN"
before "the snapshot is downloaded before down" '^old compose run .* la8-s3 get openbao/20261106T095900Z\.snap\.enc$' "$DOWN"
before "the snapshot decrypts before down" '^old compose run .* paddock-worker backup decrypt /in /dev/null$' "$DOWN"
before "down before the first volume goes" "$DOWN" "$VOLRM"
before "the volumes go before the pgBackRest restore" "${VOLRM}.*_postgres-data$" '^old compose run --rm --no-deps -T pgbackrest restore$'
before "paddock's stanza, then authentik's" '^old compose run --rm --no-deps -T pgbackrest restore$' '^old compose run --rm --no-deps -T pgbackrest-authentik restore$'
before "the databases start after the restore" '^old compose run --rm --no-deps -T pgbackrest-authentik restore$' '^old compose up -d --no-deps postgres authentik-postgres$'
before "OpenBao after PostgreSQL" '^old compose up -d --no-deps postgres authentik-postgres$' "${VOLRM}.*_openbao-data$"
before "the fresh OpenBao starts before its restore" '^old compose up -d --no-deps openbao$' '^openbao_restore_sealed'
called "openbao-restore.sh runs with alpha.8's bao" '^openbao_restore_sealed bao=bao restart=bao_restart$'
before "the snapshot reaches OpenBao before its restore" '^old compose exec -T openbao sh -c cat >/tmp/snapshot$' '^openbao_restore_sealed'
before "OpenBao before the restore commands" '^openbao_restore_sealed' '^old compose run --rm --no-deps -T paddock-worker admin bump-bundle-seq --by 1000000$'
before "the compiler stops before bump-bundle-seq" '^old compose --profile paddock stop paddock-compiler$' 'admin bump-bundle-seq'
before "bump-bundle-seq before the compiler starts" 'admin bump-bundle-seq' '^old compose --profile paddock up -d --no-deps paddock-compiler$'
before "the compiler before rebuild-cache" '^old compose --profile paddock up -d --no-deps paddock-compiler$' 'admin rebuild-cache$'
before "rebuild-cache before recompile" 'admin rebuild-cache$' 'admin recompile --all$'
before "pgBackRest starts after the restore commands" 'admin recompile --all$' '^old compose up -d --no-deps pgbackrest pgbackrest-authentik$'
before "alpha.8 starts last" '^old compose up -d --no-deps pgbackrest pgbackrest-authentik$' "$OLDUP"
called "the automatic unseal starts" '^old compose --profile paddock up -d --no-deps paddock-unsealer$'
deleted="$(grep -E "$VOLRM" "$calls" | sed -E 's/.*_//' | sort | paste -sd' ' -)"
if [[ "$deleted" == "authentik-postgres-data openbao-data pgbackrest-spool-authentik pgbackrest-spool-paddock pgbackrest-state-authentik pgbackrest-state-paddock postgres-data" ]]; then
  pass "exactly the volumes of decisions-alpha9 item 49 are deleted"
else fail "deleted volumes: $deleted"; fi
not_called "no Compose down with volumes" 'down (-v|--volumes)'
not_called "Fleet is untouched when its image stays" 'fleet-mysql|la8-fleet'
if compgen -G "$work/t/new/.rollback-legacy.*" >/dev/null; then fail "the work directory is left"; else pass "the work directory is removed"; fi
if [[ -f "$work/t/new/.upgrade-rollback.rolled-back-$ATTEMPT" ]]; then pass "the alpha.8 record is retired"; else fail "the alpha.8 record is not retired"; fi
for f in backup_pgbackrest_access_key backup_pgbackrest_secret_key backup_encryption_key; do
  if grep -qF -- "$(cat "$work/t/old/.secrets/$f")" "$calls" <<<"$out" || grep -qF -- "$(cat "$work/t/old/.secrets/$f")" <<<"$out"; then
    fail "$f appears in a command or the output"
  else pass "$f appears in no command and no output"; fi
done

# The case of the upgrade job (#488): a restore on alpha.9 after the upgrade raised the sequences to 1000003, which the
# device applied; alpha.8's restore brings back 2. The raise puts the device above 1000003 without a compile.
setup_alpha8
FIXTURE_STACK_MAX=1000003 FIXTURE_LA8_MIN=2 run 0 "rollback to alpha.8 after a restore on alpha.9" "$work/t/old" --yes
before "the highest is read before down" '^docker compose .* exec -T postgres psql .*max\(bundle_seq\)' "$DOWN"
called "the lowest is read from alpha.8's restored database" '^old compose exec -T postgres psql -U postgres -d paddock -Atc select coalesce\(min\(bundle_seq\), 0\) from device$'
called "alpha.8 raises to the highest + 1,000,000" '^old compose run --rm --no-deps -T paddock-worker admin bump-bundle-seq --by 2000001$'
before "the compiler stops before the raise" '^old compose --profile paddock stop paddock-compiler$' 'admin bump-bundle-seq --by 2000001$'
if ((2 + 2000001 > 1000003)); then pass "the device's next bundle (2000003) is newer than the one it applied (1000003)"; else fail "arithmetic"; fi

# alpha.8 has only --by in steps of 1,000,000,000: a highest sequence that would take more than 10 of them is refused
# before down; a corrupt high-water file the same way (Review 1, Major 2).
setup_alpha8
FIXTURE_STACK_MAX=9999000001 run 1 "rollback to alpha.8 with a sequence beyond 10 bump steps" "$work/t/old" --yes
has "the step bound is named" 'needs more than 10 calls'
not_called "nothing stops beyond the step bound" "$DOWN"
setup_alpha8
mkdir -p "$work/t/new/bundle-seq" && echo 999999999999999999 >"$work/t/new/bundle-seq/high-water"
run 1 "rollback to alpha.8 with a corrupt high-water file" "$work/t/old" --yes
has "the corrupt file is named" 'correct or remove the high-water file'
not_called "nothing stops with a corrupt file" "$DOWN"
not_called "no bump with a corrupt file" 'bump-bundle-seq'
setup_alpha8
FIXTURE_STACK_MAX=9999000000 FIXTURE_LA8_MIN=0 run 0 "rollback to alpha.8 at the step bound" "$work/t/old" --yes
if [[ "$(grep -c 'admin bump-bundle-seq --by 1000000000$' "$calls")" == 10 ]]; then pass "the bound takes exactly 10 bump calls"; else
  fail "bump calls: $(grep -c 'admin bump-bundle-seq' "$calls")"
fi

# A changed FLEET_IMAGE: the dump is downloaded and checked before down, Fleet's database replaced, its volume kept.
setup_alpha8 fleet
run 0 "rollback to alpha.8 with Fleet's dump" "$work/t/old" --yes
before "the dump is downloaded before down" '^old compose run .* la8-s3 get fleet/20261106T095930Z\.sql\.gz\.enc$' "$DOWN"
before "the dump decrypts before down" ' la8-fleet check$' "$DOWN"
before "OpenBao before Fleet" '^openbao_restore_sealed' '^old compose up -d --no-deps fleet-mysql$'
before "fleet-mysql runs before the load" '^old compose up -d --no-deps fleet-mysql$' ' la8-fleet load$'
before "Fleet before the restore commands" ' la8-fleet load$' 'admin bump-bundle-seq'
not_called "fleet-mysql's volume is kept" "${VOLRM}.*fleet"
has "the plan names Fleet's dump" "Fleet's database from fleet/20261106T095930Z\.sql\.gz\.enc"

# Without the automatic unseal: the custodians are asked.
setup_alpha8
sed -i '/^PADDOCK_AUTO_UNSEAL=/d' "$work/t/old/.env"
run 0 "rollback to alpha.8 with custodians" "$work/t/old" --yes
has "the custodians are asked" 'Three custodians unseal it now'
not_called "no unsealer without the automatic unseal" 'paddock-unsealer'

# Every precondition fails before anything stops.
setup_alpha8
FIXTURE_NEWEST=20261106-120000F run 1 "a newer backup in alpha.8's stanza" "$work/t/old" --yes
has "the newer backup is named" 'newest backup of pgbackrest in the bucket is 20261106-120000F, not the pre-upgrade backup 20261106-100000F'
not_called "nothing stops when the newest backup is another" "$DOWN"
has "the stack still runs" 'stopped before any change'
setup_alpha8
FIXTURE_S3_GET_FAIL=1 run 1 "the snapshot cannot be downloaded" "$work/t/old" --yes
has "the download failure is named" 'cannot download openbao/20261106T095900Z\.snap\.enc'
not_called "nothing stops without the snapshot" "$DOWN"
setup_alpha8
FIXTURE_DECRYPT_EXIT=1 run 1 "the snapshot does not decrypt" "$work/t/old" --yes
has "the decryption failure is named" 'the OpenBao snapshot does not decrypt'
not_called "nothing stops with a wrong key" "$DOWN"
setup_alpha8 fleet
FIXTURE_FLEET_CHECK_EXIT=1 run 1 "Fleet's dump does not decrypt" "$work/t/old" --yes
not_called "nothing stops with a broken dump" "$DOWN"
setup_alpha8
rm "$work/t/old/.secrets/backup_pgbackrest_secret_key"
run 1 "alpha.8's pgBackRest credential is missing" "$work/t/old" --yes
has "the missing file is named" 'backup_pgbackrest_secret_key is missing or empty'
not_called "nothing stops without the credential" "$DOWN"
if compgen -G "$work/t/new/.rollback-legacy.*" >/dev/null; then fail "a failed preflight leaves the work directory"; else pass "a failed preflight removes the work directory"; fi
# Both directories must name the project whose volumes go (Review 1, m1): checked before anything stops.
setup_alpha8
echo "PADDOCK_PROJECT=paddock-old" >>"$work/t/old/.env"
run 1 "the old directory names another Compose project" "$work/t/old" --yes
has "the differing projects are named" 'names the project paddock-old, this directory.s \.env paddock'
not_called "nothing stops with differing projects" "$DOWN"
not_called "no volume goes with differing projects" "$VOLRM"
setup_alpha8
echo "PADDOCK_PROJECT=paddock" >>"$work/t/old/.env"
run 0 "the old directory names the default project explicitly" "$work/t/old" --yes
called "the restore runs when the projects match" '^old compose run --rm --no-deps -T pgbackrest restore$'
setup_alpha8
echo "PADDOCK_PROJECT=paddock-old" >>"$work/t/old/.env"
echo "PADDOCK_PROJECT=paddock-old" >>"$work/t/new/.env"
run 0 "both directories name the same project" "$work/t/old" --yes
called "the volumes of the named project go" "${VOLRM}paddock-old_postgres-data$"
setup_alpha8
sed -i '/^legacy-/d; /^method=/d' "$work/t/new/.upgrade-rollback"
run 1 "a record without alpha.8's backup" "$work/t/old" --yes
has "the record's problem is named" "cannot be restored by 0\.1\.0-alpha\.8's procedure \(it records no backup of 0\.1\.0-alpha\.8's own procedure\)"
not_called "nothing runs without alpha.8's backup in the record" '^(old compose|docker compose .* down$)'
setup_alpha8
sed -i 's/^legacy-openbao=.*/legacy-openbao=openbao\/..\/x/' "$work/t/new/.upgrade-rollback"
run 1 "an invalid snapshot name in the record" "$work/t/old" --yes
not_called "nothing runs with an invalid name" '^old compose'

# Failures after down: the message tells the host's state; an initialized OpenBao is never initialized again.
setup_alpha8
FIXTURE_PG_RESTORE_EXIT=1 run 1 "alpha.8's pgBackRest restore fails" "$work/t/old" --yes
has "the partial restore is named" 'the restore failed while it replaced the data'
not_called "alpha.8 is not started on a partial restore" "$OLDUP"
setup_alpha8
FIXTURE_BAO_INITIALIZED=true run 1 "the fresh OpenBao reports initialized" "$work/t/old" --yes
has "the refusal to initialize is named" 'it is not initialized again'
not_called "no second initialization" '^openbao_restore_sealed'
# A repeated rollback after that failure finds the stack down and restores again.
FIXTURE_RUNNING="" run 0 "the repeated rollback to alpha.8" "$work/t/old" --yes
called "the repeated rollback restores OpenBao" '^openbao_restore_sealed'

# PDK-1032 (plan M19 D1.3): above 100 connections, a rollback to a release that starts PostgreSQL with 100 whatever
# .env says (its compose.yaml does not know PADDOCK_PG_MAX_CONNECTIONS) is refused before anything stops.
FIXTURE_RUNNING="Paddock|0.1.0-alpha.10"
setup controlplane "Schema: migrations 00113–00125"
echo "PADDOCK_PG_MAX_CONNECTIONS=150" >>"$work/t/new/.env"
run 1 "a rollback to a release without the setting at 150 is refused" "$work/t/old" --yes
has "the refusal names the setting and the way out (M19 amendment c)" \
  "^rollback: PADDOCK_PG_MAX_CONNECTIONS is above 100, which the previous release does not support\. Set it to 100 \(or remove it\) in \.env and run \./paddock rollback again; nothing was changed$"
not_called "nothing stops after the refusal" "$DOWN"
not_called "nothing is restored after the refusal" '^restore_'
if [[ ! -e "$work/t/new/.upgrade-state" ]] || ! grep -q '^rolled-back=' "$work/t/new/.upgrade-state"; then
  pass "the refusal leaves the rollback record usable"
else fail ".upgrade-state after the refusal: $(cat "$work/t/new/.upgrade-state")"; fi
setup controlplane "Schema: unchanged"
echo "PADDOCK_PG_MAX_CONNECTIONS=150" >>"$work/t/new/.env"
run 1 "a rollback without a restore is refused at 150 too" "$work/t/old" --yes
not_called "nothing stops after that refusal" "$DOWN"
setup controlplane "Schema: migrations 00113–00125"
echo "PADDOCK_PG_MAX_CONNECTIONS=100" >>"$work/t/new/.env"
run 0 "a rollback at 100 runs" "$work/t/old" --yes
setup controlplane "Schema: migrations 00113–00125"
echo 'PADDOCK_PG_MAX_CONNECTIONS="150"' >>"$work/t/new/.env"
run 1 "a quoted value is refused instead of read as not above 100" "$work/t/old" --yes
has "the refusal asks for a plain number" "PADDOCK_PG_MAX_CONNECTIONS is '.*', not a whole number"
not_called "nothing stops after the quoted-value refusal" "$DOWN"
setup controlplane "Schema: migrations 00113–00125"
echo "PADDOCK_PG_MAX_CONNECTIONS=150" >>"$work/t/new/.env"
# shellcheck disable=SC2016 # the literal Compose interpolation
printf 'services:\n  postgres:\n    command: ["postgres", "-c", "max_connections=${PADDOCK_PG_MAX_CONNECTIONS:-100}"]\n' \
  >"$work/t/old/compose.yaml"
run 0 "a rollback at 150 to a release that knows the setting runs" "$work/t/old" --yes
called "that rollback restores" "^restore_run fresh repo --at $AT "

# The old release's restore.sh is an interface between releases: the real one defines every function rollback.sh
# calls and reads every variable it sets.
contract="$(cd "$scripts/.." && bash -c '. scripts/lib.sh && . scripts/restore.sh && declare -F' 2>&1)" || true
while read -r f; do
  if grep -qx "declare -f $f" <<<"$contract"; then pass "restore.sh defines $f"; else fail "restore.sh lacks $f, which rollback.sh calls"; fi
done < <(grep -oE '\brestore_[a-z_]+' "$scripts/rollback.sh" | sort -u)
while read -r v; do
  if grep -qw -- "$v" "$scripts/restore.sh"; then pass "restore.sh uses $v"; else fail "restore.sh has no $v, which rollback.sh sets"; fi
done < <(grep -oE '\bRESTORE_[A-Z_]+' "$scripts/rollback.sh" | sort -u)
run_body="$(sed -n '/^restore_run() {/,/^}/p' "$scripts/restore.sh")"
# shellcheck disable=SC2016 # the literal restore_$c of restore_run's component loop
if [[ "$(grep -n 'restore_stop_writers' <<<"$run_body" | head -n 1 | cut -d: -f1)" -lt \
  "$(grep -nE 'restore_\$c|restore_backup_repo$|restore_paddock$' <<<"$run_body" | head -n 1 | cut -d: -f1)" ]]; then
  pass "restore_run stops the writers before it replaces any volume"
else fail "restore_run replaces volumes before restore_stop_writers"; fi
if grep -q 'restore_preflight' <<<"$run_body" && grep -q 'restore_confirm' <<<"$run_body"; then
  pass "restore_run asks its preflight and its question (answered by the rollback)"
else fail "restore_run lacks restore_preflight or restore_confirm"; fi

# After a PostgreSQL major upgrade (.pg-upgrade records step 4; plan M23 decision 13): the kept clusters are checked
# first, the stanza goes back to the kept cluster with this release's pgBackRest before down, the new directories become
# rolled-back-<time> after down, the old release's restore brings back Authentik's database only, and the old release
# starts on the kept clusters; the loss is stated and the record retired.
pg_record() { # pg_record <cluster line>…
  {
    printf 'step=1 at=2026-11-06T09:59:00Z\n'
    printf '%s\n' "$@"
    printf 'step=2 at=2026-11-06T10:00:30Z\nstep=3 at=2026-11-06T10:01:00Z\nstep=4 at=2026-11-06T10:02:00Z\nstep=5 at=2026-11-06T10:03:00Z\n'
    # The upgrade's step 7 moved the stanza (only on a host with pgBackRest).
    if [[ "${1:-}" == cluster=postgres* ]]; then printf 'stanza=19 at=2026-11-06T10:04:00Z\n'; fi
  } >"$work/t/new/.pg-upgrade"
}
PGLINE='cluster=postgres volume=postgres-data database=paddock old=18 new=19 superuser=postgres locale=en_US.utf8 encoding=UTF8 checksums=on'
AUDITLINE='cluster=audit-postgres volume=audit-postgres-data database=paddock_audit old=18 new=19 superuser=postgres locale=en_US.utf8 encoding=UTF8 checksums=on'
KEPT='^docker run .*_postgres-data:/var/lib/postgresql --entrypoint sh paddock-pg-upgrade:dev -c .*PG_VERSION.* _ 18$'
PGSTOP='^docker compose .*/t/new/.* stop -t 300 postgres pgbackrest$'
# The one-off's script spans lines in the log: its first line, and its last with the arguments.
PGKEYSTANZA='^docker compose .*/t/new/.* run --rm --no-deps -T --entrypoint bash -e PADDOCK_PG_KEPT_MAJOR -e PGBACKREST_ONLINE=n -e PADDOCK_BACKUP_RUNTIME_DIR=/tmp/rollback-runtime pgbackrest -c set -euo pipefail$'
PGKEYARGS='^exec /usr/local/bin/paddock-pgbackrest stanza-upgrade stanza-upgrade pgbackrest/bk-20261101-0a0b0c0d$'
PGSTANZA='^docker compose .*/t/new/.* run --rm --no-deps -T --entrypoint bash -e PADDOCK_PG_KEPT_MAJOR -e PGBACKREST_ONLINE=n pgbackrest -c export PADDOCK_PG_MAJOR=.* _ stanza-upgrade$'
PGMV='^docker run .*_postgres-data:/var/lib/postgresql --entrypoint sh paddock-pg-upgrade:dev -c .*mv docker .* _ 19 [0-9]{8}T[0-9]{6}Z$'
PGSPOOL='^docker run .*_pgbackrest-spool-paddock:/spool --entrypoint find paddock-pg-upgrade:dev /spool -maxdepth 1 -type f -delete$'
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
pg_record "$PGLINE"
run 0 "rollback after a PostgreSQL major upgrade" "$work/t/old" --yes
before "the kept cluster is checked before anything stops" "$KEPT" "$PGSTOP"
before "the new major's server and pgBackRest stop before stanza-upgrade" "$PGSTOP" "$PGSTANZA"
before "stanza-upgrade with this release's pgBackRest and the old major, before down" "$PGSTANZA" "$DOWN"
called "the old major reaches it by name, with the value 18" '^kept-major=18$'
not_called "no value on a docker command line" '^docker .* -e [A-Z_]+=[0-9]'
before "the new directory is set aside after down" "$DOWN" "$PGMV"
before "the new major's WAL leaves the spool after down" "$DOWN" "$PGSPOOL"
before "and before the old release's restore" "$PGMV" '^restore_run '
called "the old release's restore brings back Authentik's database" '^docker compose .* --profile paddock rm -sf authentik-postgres pgbackrest-authentik paddock-backup$'
called "Authentik's volumes are emptied" '^restore_volume_rm authentik-postgres-data$'
called "Authentik's database is restored with pgbackrest-authentik" '^docker compose .* run --rm --no-deps -T --entrypoint bash -e PADDOCK_BACKUP_RUNTIME_DIR=/tmp/restore-runtime pgbackrest-authentik -c '
not_called "the Paddock database's volume is not replaced" '^restore_volume_rm postgres-data$|restore_postgres of both databases'
before "the old release starts after the restore" '^restore_run ' "$OLDUP"
has "the plan names the kept cluster" 'postgres: PostgreSQL 18 again on its kept cluster, no restore; 19/docker becomes 19/rolled-back-'
has "the plan states the loss" 'Everything written on PostgreSQL 19 since the upgrade \(2026-11-06T10:02:00Z\) is lost'
has "the kept directory is named" 'rollback: kept 19/rolled-back-[0-9]{8}T[0-9]{6}Z in [a-z0-9-]*_postgres-data'
has "the end says what runs" 'it runs on the PostgreSQL clusters the major upgrade kept'
if [[ ! -e "$work/t/new/.pg-upgrade" ]] && compgen -G "$work/t/new/.pg-upgrade.rolled-back-*" >/dev/null &&
  grep -qE '^rolled-back-at=[0-9]{8}T[0-9]{6}Z$' "$work/t/new"/.pg-upgrade.rolled-back-* &&
  grep -qE '^stanza-back=18 at=' "$work/t/new"/.pg-upgrade.rolled-back-*; then
  pass "the record is retired with the time of the rolled-back directories"
else fail "record: $(cd "$work/t/new" && echo .pg-upgrade*)"; fi

# Review 1, finding 3 (a): an upgrade whose up failed before step 7 left the stanza on the old major; the rollback moves
# nothing and needs no key.
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
pg_record "$PGLINE"
sed -i '/^stanza=/d' "$work/t/new/.pg-upgrade"
run 0 "rollback after an up that failed before stanza-upgrade" "$work/t/old" --yes
not_called "no stanza-upgrade when the stanza never moved" 'stanza-upgrade'
not_called "postgres and pgbackrest are not stopped for it" "$PGSTOP"
before "the new directory is still set aside" "$DOWN" "$PGMV"

# Review 1, finding 3 (b): a rollback run again after a failure past down finds stanza-back= and does not ask the
# stopped backup role for a key.
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
pg_record "$PGLINE"
printf 'stanza-back=18 at=2026-11-06T11:00:00Z\nrolled-back-at=20261106T110000Z\n' >>"$work/t/new/.pg-upgrade"
FIXTURE_STANZA_EXIT=3 run 0 "a rollback run again after the stanza moved back" "$work/t/old" --yes
not_called "the stanza is not moved twice" 'stanza-upgrade'
hasnt "nothing claims that nothing was changed" 'nothing was changed'
called "the directory keeps the first run's name" '_ 19 20261106T110000Z$'

# Review 1, finding 3: the backup role does not run (no key in its tmpfs, exit 3): the restore path moves the stanza with
# the backup key the operator entered, through a one-off container.
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
pg_record "$PGLINE"
FIXTURE_STANZA_EXIT=3 run 0 "rollback while the backup role does not run" "$work/t/old" --yes
before "the role's key is tried first" "$PGSTANZA" "$PGKEYSTANZA"
before "the entered key moves the stanza before down" "$PGKEYSTANZA" "$DOWN"
called "with the pre-upgrade set's repository path" "$PGKEYARGS"
has "the output says which key it takes" 'the backup role holds no key .* stanza-upgrade with the backup key entered above'

# Without a restore (Schema: unchanged) there is no entered key: the rollback stops and says how to get one.
setup controlplane "Schema: unchanged"
pg_record "$PGLINE"
FIXTURE_STANZA_EXIT=3 run 1 "rollback without a restore while the backup role does not run" "$work/t/old" --yes
has "the failure says to start the backup role" 'Start this release with \./paddock up .* then run \./paddock rollback again'
not_called "no down" "$DOWN"

# A rollback without a restore onto the kept cluster raises the bundle sequences as a restore does (review 1, medium).
setup controlplane "Schema: unchanged"
pg_record "$PGLINE"
run 0 "rollback without a restore after a PostgreSQL major upgrade" "$work/t/old" --yes
before "the old release starts first" "$OLDUP" '^old compose run --rm --no-deps -T paddock-worker admin (raise-bundle-seq --at-least|bump-bundle-seq --by) '
before "then the sequences are raised before the cache is rebuilt" '^old compose run --rm --no-deps -T paddock-worker admin (raise|bump)-bundle-seq' '^old compose run --rm --no-deps -T paddock-worker admin rebuild-cache$'
called "and everything is recompiled" '^old compose run --rm --no-deps -T paddock-worker admin recompile --all$'

# A lab without backups and with a schema change rolls back onto the kept clusters: no backup set is needed.
setup lab "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
pg_record "$PGLINE" "$AUDITLINE"
sed -i '/^stanza=/d' "$work/t/new/.pg-upgrade"
run 0 "rollback of a lab without backups after a PostgreSQL major upgrade" "$work/t/old" --yes
hasnt "no refusal for the missing backup set" 'there is no pre-upgrade set to restore'
called "the audit index's new directory is set aside too" '_audit-postgres-data:/var/lib/postgresql --entrypoint sh paddock-pg-upgrade:dev -c .*mv docker '
called "the bundle sequences are raised" '^old compose run --rm --no-deps -T paddock-worker admin (raise|bump)-bundle-seq'

# The stanza cannot be moved back: postgres and pgbackrest start again, nothing else happens.
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
pg_record "$PGLINE"
FIXTURE_STANZA_EXIT=1 run 1 "a failed stanza-upgrade in the rollback" "$work/t/old" --yes
called "postgres and pgbackrest start again" '^docker compose .*/t/new/.* start postgres pgbackrest$'
not_called "no down" "$DOWN"
not_called "no directory is set aside" "$PGMV"
has "the failure says nothing changed" 'the stanza could not be moved back \(see above\); nothing was changed'
if [[ -f "$work/t/new/.pg-upgrade" ]]; then pass "the record stays"; else fail "the record is gone"; fi

# A kept cluster that is missing or was not shut down cleanly: nothing starts.
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
pg_record "$PGLINE"
FIXTURE_PG_KEPT_EXIT=1 run 1 "a kept cluster that is missing" "$work/t/old" --yes
not_called "nothing stops" "$PGSTOP|$DOWN"
has "the failure names the kept cluster" 'the kept PostgreSQL 18 cluster of postgres in [a-z0-9-]*_postgres-data is missing or was not shut down cleanly'

# The audit host: no restore, no pgBackRest; its audit index is set aside and the old release starts.
setup audit "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
pg_record "$AUDITLINE"
run 0 "rollback of the audit host after a PostgreSQL major upgrade" "$work/t/old" --yes
not_called "no stanza-upgrade on the audit host" 'stanza-upgrade'
before "the audit index's new directory is set aside after down" "$DOWN" '^docker run .*_audit-postgres-data:/var/lib/postgresql --entrypoint sh paddock-pg-upgrade:dev -c .*mv docker '
before "then the old release starts" '_audit-postgres-data:/var/lib/postgresql --entrypoint sh paddock-pg-upgrade:dev -c .*mv docker ' "$OLDUP"

# Without step 4 (the upgrade stopped before pg_upgrade), the rollback is the usual one.
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
pg_record "$PGLINE"
sed -i '/^step=[45] /d' "$work/t/new/.pg-upgrade"
run 0 "rollback when pg_upgrade did not finish" "$work/t/old" --yes
not_called "no PostgreSQL major steps" 'stanza-upgrade|--entrypoint sh paddock-pg-upgrade'
called "the usual restore of both databases" 'restore_postgres of both databases'

if ((failures > 0)); then
  echo "rollback: $failures check(s) failed" >&2
  exit 1
fi
echo "rollback: all checks passed"
