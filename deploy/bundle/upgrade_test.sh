#!/usr/bin/env bash
# Tests of ./paddock upgrade (PDK-743, `make bundle-test`): the step order of plan M16 decision 6, the stop on a FAIL of
# the check, --allow-unsupported-agents, the --skip-backup rules, the resumable .upgrade-state and the post-checks.
# docker is a stub on PATH and the old bundle's ./paddock is a fake; both write every call to one log, so the test
# reads the order in which the steps ran.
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
cat >"$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >>"$FIXTURE_CALLS"
case "$1" in
  inspect) printf '%s\n' "${FIXTURE_RUNNING-}" ;;
  manifest) printf '{\n "config": {"size": 1000},\n "layers": [{"size": 1000}]\n}\n' ;;
  info) printf '%s\n' "$FIXTURE_ROOT" ;;
  run)
    # paddock-pg-upgrade (plan M23 decision 12): FIXTURE_PG_CHECK_EXIT, and FIXTURE_PG_UPGRADE_FAIL names the volume
    # whose upgrade fails.
    case " $* " in
      *" check --old "*) exit "${FIXTURE_PG_CHECK_EXIT:-0}" ;;
      *" upgrade --old "*) [[ -z "${FIXTURE_PG_UPGRADE_FAIL:-}" || " $* " != *"${FIXTURE_PG_UPGRADE_FAIL}:"* ]] || exit 1; exit 0 ;;
    esac
    cat >/dev/null; exit "${FIXTURE_CHECK_EXIT:-0}" ;;
  # The stack's postgres images are present once ./paddock pull ran (the up guard reads volumes with them); every other
  # image is missing, so pull fetches it.
  image) [[ "$*" == *" postgres:"* ]] || exit 1 ;;
  compose)
    case " $* " in
      *" config --images "*) printf '%s\n' ghcr.io/x/a:1@sha256:0000 docker.io/x/b:2@sha256:1111 ;;
      # The services of a directory's shipped Compose files (the old release's: upgrade.sh ug_old_services).
      *" config --no-interpolate --services "*)
        dir="$(sed -n 's/.*--project-directory \([^ ]*\) .*/\1/p' <<<"$*")"
        if [[ -f "$dir/services" ]]; then cat "$dir/services"; else printf '%s\n' paddock-api postgres fleet-backup; fi
        exit "${FIXTURE_SERVICES_EXIT:-0}"
        ;;
      *" admin upgrade-check "*) printf '%s\n' "${FIXTURE_NEW_REPORT-PASS  migrations  00104 = 00104}" ;;
      *" run --rm --no-deps -T pgbackrest stanza-upgrade "*) exit "${FIXTURE_STANZA_EXIT:-0}" ;;
      # Without a fixture: a status with no target.
      *" backup status "*) printf '%b' "${FIXTURE_BACKUP_STATUS-key  bk-1\n\nTARGET  TYPE  ENABLED  HOST STATE  KIND  LAST SUCCESS  ERROR  ERROR AT\n}"; exit "${FIXTURE_STATUS_EXIT:-0}" ;;
      # The new major's pgBackRest refuses a segment of the old cluster left in the spool, and every segment behind it
      # waits: the backup on the new major times out on its WAL (exit 82, plan M23 amendment 2026-12-16 b, fix b).
      *" backup now --label post-upgrade-"*) [[ -z "$(ls -A "${FIXTURE_SPOOL:-/nonexistent}" 2>/dev/null)" ]] || exit 82 ;;
      *" ps -q"*) echo c ;;
      *" ps "*) printf '%s\n' "${FIXTURE_NEW_PS-paddock-api|running|healthy|0}" ;;
      *" config "*) echo '{}' ;;
      *" up -d"*) exit "${FIXTURE_UP_EXIT:-0}" ;;
    esac
    ;;
esac
exit 0
STUB
chmod +x "$work/bin/docker"
export PATH="$work/bin:$PATH" FIXTURE_ROOT="$work" FIXTURE_CALLS="$calls"

# The old bundle's ./paddock: it answers what upgrade and upgrade-check ask, and prints a usage with or without the
# backup commands (0.1.0-alpha.8 has none). For 0.1.0-alpha.8's own backup it reports what that release's commands
# print, and the bucket (the AWS CLI one-off) answers FIXTURE_S3_EXIT. A one-off's script is logged on the same line.
cat >"$work/old-paddock" <<'FAKE'
#!/usr/bin/env bash
printf 'old %s\n' "${*//$'\n'/ }" >>"$FIXTURE_CALLS"
case "${1:-}" in
  verify) echo "all shipped files unchanged" ;;
  ps) printf '%s\n' "paddock-api|running|healthy|0" "postgres|running|healthy|0" ;;
  compose)
    if [[ "$*" == *"admin upgrade-check"* ]]; then
      printf '%s\n' "${FIXTURE_REPORT-PASS  migrations  ok}"
      exit "${FIXTURE_REPORT_EXIT:-0}"
    fi
    case "$*" in
      # As the real one: no configuration is printed while the rendered backup targets are in the file set.
      "compose config"*)
        [[ ! -e "$(dirname "$0")/compose.backup-targets.yaml" ]] ||
          { echo "paddock: compose config: refusing to print the configuration: compose.backup-targets.yaml holds the SMB passwords" >&2; exit 1; }
        ;;
      "compose rm -sf "*) exit "${FIXTURE_RM_EXIT:-0}" ;;
      *" pgbackrest backup --start-fast")
        echo "pgbackrest: backup 20261106-100000F of paddock verified"
        exit "${FIXTURE_PG_EXIT:-0}"
        ;;
      *" pgbackrest-authentik backup --start-fast") echo "pgbackrest: backup 20261106-100100F of authentik verified" ;;
      *" pgbackrest info") printf 'stanza: paddock\n        full backup: 20261105-000000F\n        full backup: %s\n' "${FIXTURE_NEWEST-20261106-100000F}" ;;
      *" pgbackrest-authentik info") echo "        full backup: ${FIXTURE_NEWEST_AUTHENTIK-20261106-100100F}" ;;
      *" paddock-worker backup openbao")
        [[ -n "${FIXTURE_NO_SNAPSHOT:-}" ]] || echo 'time=2026-11-06T10:02:00Z level=INFO msg="OpenBao snapshot stored" key=openbao/20261106T100200Z.snap.enc'
        ;;
      *" fleet-backup once") echo "fleet backup: dumped 20261106T100300Z.sql.gz.enc" ;;
      *" fleet-backup-upload "*) exit "${FIXTURE_S3_EXIT:-0}" ;;
      *" stop pgbackrest pgbackrest-authentik") exit "${FIXTURE_STOP_EXIT:-0}" ;;
      *" pgbackrest-authentik flush") exit "${FIXTURE_FLUSH_EXIT:-0}" ;;
      *" -T pgbackrest flush")
        # As the real one: after `down` the backup role's tmpfs and its key are gone until `up` (exit 3).
        [[ ! -e "$(dirname "$0")/.fake-down" ]] || exit 3
        [[ "${FIXTURE_PG_FLUSH_EXIT:-0}" != 0 ]] || rm -f "${FIXTURE_SPOOL:-/nonexistent}"/*
        exit "${FIXTURE_PG_FLUSH_EXIT:-0}"
        ;;
      *" ps -q --status running postgres") [[ -e "$(dirname "$0")/.fake-down" ]] || echo c ;;
      *" psql "*"datlocprovider"*) echo c ;;
      *" psql "*"pg_control_system"*) printf '%s\n' "${FIXTURE_SYSID-7451284569873654321}" ;;
      *" psql "*"backup_target"*) echo 1 ;;
      *" psql "*) echo "postgres en_US.utf8 UTF8 on" ;;
      *" paddock-backup backup manifest /backup-repo")
        printf 'key_id=bk-20261101-0a0b0c0d\nstanzas=authentik,paddock\n'
        [[ -z "${FIXTURE_SET_SCHEMA-schema.paddock=104}" ]] || printf '%s\n' "${FIXTURE_SET_SCHEMA-schema.paddock=104}"
        exit "${FIXTURE_MANIFEST_EXIT:-0}"
        ;;
    esac
    ;;
  backup) exit "${FIXTURE_BACKUP_EXIT:-0}" ;;
  up) rm -f "$(dirname "$0")/.fake-down" ;;
  down) touch "$(dirname "$0")/.fake-down" ;;
  *)
    echo "usage: ./paddock <command> [arguments]" >&2
    [[ -n "${FIXTURE_OLD_NO_BACKUP:-}" ]] || echo "  backup now [--kind k]... [--label l] [--wait]" >&2
    exit 2
    ;;
esac
FAKE
chmod +x "$work/old-paddock"

# setup <host> <schema line>: a fresh new directory (alpha.10) and an old installation (alpha.9) under $work/t.
setup() {
  local host="$1" schema="$2" s
  rm -rf "$work/t"
  mkdir -p "$work/t/new/scripts" "$work/t/old"
  cp -a "$fixtures/new/." "$work/t/new/"
  cp "$here/paddock" "$work/t/new/paddock"
  for s in lib.sh upgrade-check.sh upgrade.sh rollback.sh pg-upgrade.sh pg-major-guard.sh legacy-alpha8.sh openbao-restore.sh bundle-seq.sh valkey-headroom.sh object-store-restart.sh; do cp "$scripts/$s" "$work/t/new/scripts/$s"; done
  # The item reads the running object store; a stub shows that ./paddock check calls it where the host has one.
  # shellcheck disable=SC2016 # the stub expands FIXTURE_CALLS when it runs
  printf '#!/usr/bin/env bash\necho "offboard-users-check" >>"$FIXTURE_CALLS"\necho "PASS  object store: one organization deletion user per policy"\n' \
    >"$work/t/new/scripts/offboard-users-check.sh"
  chmod +x "$work/t/new/scripts/offboard-users-check.sh"
  for s in gen-prod-secrets.sh wait-healthy.sh caddy-config-sync.sh openbao-configure.sh rustfs-bundles-bootstrap.sh rabbitmq-definitions.sh \
    authentik-apply-blueprints.sh; do
    # shellcheck disable=SC2016 # the stub expands its arguments when it runs
    printf '#!/usr/bin/env bash\necho "script %s $*" >>"$FIXTURE_CALLS"\n' "$s" >"$work/t/new/scripts/$s"
    chmod +x "$work/t/new/scripts/$s"
  done
  # shellcheck disable=SC2016 # the stub expands the variable when it runs
  echo '[[ "${1:-}" != --import ]] || exit "${FIXTURE_BROKER_IMPORT_EXIT:-0}"' >>"$work/t/new/scripts/rabbitmq-definitions.sh"
  # shellcheck disable=SC2016 # the stub expands the variable when it runs
  echo '[[ "${1:-}" != --check ]] || exit "${FIXTURE_BROKER_CHECK_EXIT:-0}"' >>"$work/t/new/scripts/rabbitmq-definitions.sh"
  # shellcheck disable=SC2016 # the stub expands the variable when it runs
  echo 'exit "${FIXTURE_BUCKETS_EXIT:-0}"' >>"$work/t/new/scripts/rustfs-bundles-bootstrap.sh"
  sed -i 's/^version=.*/version=0.1.0-alpha.10/' "$work/t/new/VERSION"
  echo 0.1.0-alpha.10 >>"$work/t/new/RELEASES"
  printf '%s\nUpgrade: from 0.1.0-alpha.9: automatic\nAgents: supports 0.1.0-alpha.8, 0.1.0-alpha.9, 0.1.0-alpha.10\n' \
    "$schema" >"$work/t/new/RELEASE-NOTES"
  echo "FLEET_IMAGE=fleetdm/fleet:v4.94.0" >>"$work/t/new/versions.env"
  cp -a "$fixtures/old/." "$work/t/old/"
  cp "$work/old-paddock" "$work/t/old/paddock"
  sed -i 's/^version=.*/version=0.1.0-alpha.9/' "$work/t/old/VERSION"
  sed -i "s/^PADDOCK_HOST=.*/PADDOCK_HOST=$host/" "$work/t/old/.env"
  printf 'PADDOCK_SMTP_HOST=mail.example.org\nPADDOCK_AUTO_UNSEAL=yes\n' >>"$work/t/old/.env"
  cp "$work/t/new/versions.env" "$work/t/old/versions.env"
  mkdir -p "$work/t/old/scripts"
  cp "$scripts/lib.sh" "$work/t/old/scripts/lib.sh"
  # As a real 0.1.0-alpha.12 or later bundle ships it: the check's item "backup schema history" reads it.
  cp "$scripts/restore.sh" "$work/t/old/scripts/restore.sh"
  mkdir -p "$work/t/old/.secrets/release-production" "$work/t/old/.secrets/approle/paddock-api" "$work/t/old/.secrets/openbao"
  touch "$work/t/old/.secrets/db_password" "$work/t/old/.secrets/release-production/minisign.pub" \
    "$work/t/old/.secrets/approle/paddock-api/role_id" "$work/t/old/.secrets/openbao/auto-unseal-shares"
  : >"$calls"
}

# run <expected exit> <name> <args…>: ./paddock upgrade in the new directory, stdin from $input; output in $out.
input=""
run() {
  local want="$1" name="$2" got=0
  shift 2
  out="$(cd "$work/t/new" && ./paddock upgrade "$@" <<<"$input" 2>&1)" || got=$?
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
# line_of <regex>: the line number of the first matching call (0 when none).
line_of() { grep -nE -- "$1" "$calls" | head -n 1 | cut -d: -f1 || echo 0; }
before() {
  local a b
  a="$(line_of "$2")" b="$(line_of "$3")"
  if [[ -n "$a" && -n "$b" && "$a" -gt 0 && "$b" -gt 0 && "$a" -lt "$b" ]]; then pass "$1"; else
    fail "$1: '$2' (line ${a:-0}) is not before '$3' (line ${b:-0})"
    cat "$calls" >&2
  fi
}
UP='^docker compose .* up -d$'
BACKUP='^old backup now --label pre-upgrade-0.1.0-alpha.10 --wait$'

# The whole run on the control plane.
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
mkdir -p "$work/t/old/bundle-seq" && echo 2000003 >"$work/t/old/bundle-seq/high-water"
chmod 0644 "$work/t/old/bundle-seq/high-water"
run 0 "upgrade of the control plane" "$work/t/old" --yes
if [[ "$(cat "$work/t/new/bundle-seq/high-water" 2>&1)" == 2000003 &&
  "$(stat -c %a "$work/t/new/bundle-seq/high-water")" == 644 ]] && ! compgen -G "$work/t/new/bundle-seq/*.tmp" >/dev/null; then
  pass "migrate-from carries the bundle sequence's high-water file, with its mode"
else fail "high-water file after migrate-from: $(ls -l "$work/t/new/bundle-seq" 2>&1)"; fi
before "migrate-from before secrets" '^script gen-prod-secrets.sh controlplane' '^docker pull '
before "pull before the configuration check" '^docker pull ' '^docker run .*prod-check'
before "configuration check before the backup" '^docker run .*prod-check' "$BACKUP"
before "the backup completes before up uses the pulled images" "$BACKUP" "$UP"
before "up before the post-check report" "$UP" '^docker compose .*admin upgrade-check --target-version 0.1.0-alpha.10'
# Plan M17 amendment k: the users a release adds to the object store are created after up, adding only what is missing.
before "the bucket bootstrap adds the missing users after up" "$UP" '^script rustfs-bundles-bootstrap.sh --add-missing$'
before "and before the post-checks" '^script rustfs-bundles-bootstrap.sh --add-missing$' '^docker compose .*admin upgrade-check --target-version 0.1.0-alpha.10'
not_called "the upgrade never runs the full bucket bootstrap" '^script rustfs-bundles-bootstrap.sh$'
# Plan M12h-2 amendment g: the new release's up applies the Authentik blueprints in order before it waits for the stack.
before "up applies the Authentik blueprints after starting the containers" "$UP" '^script authentik-apply-blueprints.sh $'
before "and before it waits for paddock-api" '^script authentik-apply-blueprints.sh $' '^script wait-healthy.sh '
has "the plan names the bucket step" 'buckets +\./paddock bootstrap buckets --add-missing'
# PDK-1017, main §45: the broker's users and permissions are imported into the running broker before up, once the
# secrets step has rendered them and the backup has completed, so that the new services find them when up waits for
# them; the exact comparison runs after up, before the buckets.
BROKER_IMPORT='^script rabbitmq-definitions.sh --import$'
BROKER_CHECK='^script rabbitmq-definitions.sh --check$'
before "the broker import follows the secrets step" '^script gen-prod-secrets.sh controlplane' "$BROKER_IMPORT"
before "and the backup" "$BACKUP" "$BROKER_IMPORT"
before "the broker definitions are imported before up" "$BROKER_IMPORT" "$UP"
before "the broker's permissions are compared after up" "$UP" "$BROKER_CHECK"
before "and before the bucket bootstrap" "$BROKER_CHECK" '^script rustfs-bundles-bootstrap.sh --add-missing$'
not_called "the upgrade never runs the broker's apply-and-check in one" '^script rabbitmq-definitions.sh $'
has "the plan names the broker import before up" 'broker +\./paddock bootstrap broker --import \(imports the RabbitMQ users and permissions of this release into the running broker before up'
has "the plan names the broker check after up" 'broker-check +\./paddock bootstrap broker --check'
if grep -qx 'broker up broker-check' < <(grep -nE '^  (broker|up|broker-check) ' <<<"$out" | cut -d: -f2 | awk '{print $1}' | paste -sd ' ' -); then
  pass "the plan lists broker, up, broker-check in this order"
else fail "plan order: $(grep -E '^  (broker|up|broker-check) ' <<<"$out")"; fi
not_called "only an upgrade from 0.1.0-alpha.8 stops the old pgBackRest" 'compose stop pgbackrest'
if [[ -f "$work/t/new/.env" && -d "$work/t/new/.secrets" ]]; then pass "migrate-from copied .env and .secrets/"; else fail "no .env or .secrets/ here"; fi
if [[ ! -e "$work/t/new/.upgrade-state" ]]; then pass "success deletes .upgrade-state"; else fail ".upgrade-state is left"; fi
rec="$work/t/new/.upgrade-rollback"
if grep -qx "old=$work/t/old" "$rec" && grep -qx 'backup=yes' "$rec" && grep -qx 'label=pre-upgrade-0.1.0-alpha.10' "$rec" &&
  grep -qE '^at=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$' "$rec" && grep -qx 'from=0.1.0-alpha.9' "$rec" &&
  grep -qx 'to=0.1.0-alpha.10' "$rec" && grep -qE '^attempt=[0-9a-f]{16}$' "$rec"; then pass ".upgrade-rollback names the rollback point and its attempt"; else
  fail ".upgrade-rollback: $(cat "$rec" 2>&1)"
fi
has "every step prints its command" '^\+ \./paddock pull$'
MANIFEST='^old compose --profile paddock run --rm --no-deps -T -e PADDOCK_LOG_LEVEL=error paddock-backup backup manifest /backup-repo$'
before "the pre-upgrade set's schema is read after the backup" "$BACKUP" "$MANIFEST"
before "and before up" "$MANIFEST" "$UP"
if [[ "$(grep -c '^schema\.' "$rec")" == 1 ]] && grep -qx 'schema.paddock=104' "$rec"; then
  pass ".upgrade-rollback names the pre-upgrade set's schema (decisions-alpha10 item 62)"
else fail ".upgrade-rollback schema: $(cat "$rec" 2>&1)"; fi
has "the old directory is named as the rollback" "Keep $work/t/old until the next upgrade: it is the rollback"
has "the plan names the versions" 'from 0.1.0-alpha.9 to 0.1.0-alpha.10'
has "without BAO_TOKEN the OpenBao step is skipped" 'skipped: BAO_TOKEN is not set'
not_called "the control plane stops no audit writer" 'paddock-audit-writer'
called "the old release's services are read from its shipped Compose files" \
  "^docker compose --project-directory $work/t/old -p paddock -f $work/t/old/compose.yaml .* --profile \\* config --no-interpolate --services$"
not_called "an old release without retired services removes nothing" ' rm '
hasnt "the plan names no removal" 'compose rm -sf'
not_called "the control plane runs no online check" 'prod-check .*--online'

# BAO_TOKEN set: openbao-configure.sh runs after up.
setup controlplane "Schema: unchanged"
BAO_TOKEN=fixture-token run 0 "upgrade with BAO_TOKEN" "$work/t/old" --yes
before "openbao-configure.sh after up" "$UP" '^script openbao-configure.sh'

# A FAIL of the check stops before migrate-from; --allow-unsupported-agents downgrades the agents FAIL only.
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_REPORT=$'FAIL  agents  9 agents outside the window' FIXTURE_REPORT_EXIT=1 run 1 "check FAIL stops" "$work/t/old" --yes
if [[ ! -e "$work/t/new/.env" ]]; then pass "no migrate-from after a FAIL"; else fail "migrate-from ran after a FAIL"; fi
if [[ ! -e "$work/t/new/.upgrade-state" ]]; then pass "a failed check leaves no .upgrade-state"; else fail ".upgrade-state after a failed check"; fi
not_called "no backup after a FAIL" '^old backup'
has "the failure says nothing changed" 'Nothing changed on the running stack'
FIXTURE_REPORT=$'FAIL  agents  9 agents outside the window' FIXTURE_REPORT_EXIT=1 \
  run 0 "--allow-unsupported-agents accepts the agents FAIL" "$work/t/old" --yes --allow-unsupported-agents
has "the accepted FAIL is named" 'the agents FAIL is accepted'
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_REPORT=$'FAIL  agents  9 agents outside the window\nFAIL  migrations  the database is ahead' FIXTURE_REPORT_EXIT=1 \
  run 1 "--allow-unsupported-agents does not accept another server FAIL" "$work/t/old" --yes --allow-unsupported-agents
if [[ ! -e "$work/t/new/.env" ]]; then pass "nothing changed on another FAIL"; else fail "migrate-from ran"; fi
rm -rf "$work/t/old/.secrets/approle"
run 1 "--allow-unsupported-agents does not accept a secrets FAIL" "$work/t/old" --yes --allow-unsupported-agents
has "the blocking item is named" 'the check failed \(secrets\)'

# An old release whose restore.sh predates the backup schema history (PDK-1197): the upgrade stops at the check with
# nothing changed, and --allow-unsupported-agents does not accept that FAIL.
for flags in "" --allow-unsupported-agents; do
  setup controlplane "Schema: migrations 00105–00106"
  grep -vF 'schema.exact' "$scripts/restore.sh" >"$work/t/old/scripts/restore.sh"
  # shellcheck disable=SC2086 # an empty flag is no argument
  run 1 "an old release without the schema history stops the upgrade ${flags:-(no flag)}" "$work/t/old" --yes $flags
  has "the check names the item ${flags:-(no flag)}" '^FAIL +backup schema history +0\.1\.0-alpha\.9 predates the backup schema history: .*upgrade through 0\.1\.0-alpha\.12 first'
  has "the blocking item is the schema history ${flags:-(no flag)}" 'the check failed \(backup schema history\)'
  has "it stops at the step upgrade-check ${flags:-(no flag)}" '^== upgrade-check$'
  hasnt "no later step starts ${flags:-(no flag)}" '^== (migrate-from|secrets|pull|backup|up)$'
  if [[ ! -e "$work/t/new/.env" && ! -e "$work/t/new/.upgrade-state" ]]; then pass "nothing changed ${flags:-(no flag)}"; else
    fail "migrate-from or the state ran after the schema history FAIL ${flags:-(no flag)}"
  fi
  not_called "no backup and no up ${flags:-(no flag)}" '^(old backup|docker compose .* up -d$)'
done

# --skip-backup: refused on the control plane unless Schema: unchanged and Fleet's image stays.
setup controlplane "Schema: migrations 00105–00106"
run 2 "--skip-backup with migrations is refused" "$work/t/old" --yes --skip-backup
not_called "the refusal runs nothing" '^(docker|script|old [a-z])'
setup controlplane "Schema: unchanged"
sed -i 's/^FLEET_IMAGE=.*/FLEET_IMAGE=fleetdm\/fleet:v4.93.2/' "$work/t/old/versions.env"
run 2 "--skip-backup with a Fleet change is refused" "$work/t/old" --yes --skip-backup
setup controlplane "Schema: unchanged"
run 0 "--skip-backup with Schema: unchanged" "$work/t/old" --yes --skip-backup
not_called "no backup with --skip-backup" '^old backup'
if grep -qx 'backup=no' "$work/t/new/.upgrade-rollback"; then pass "the record says no backup"; else fail "record: $(cat "$work/t/new/.upgrade-rollback")"; fi
not_called "no set, no schema read with --skip-backup" 'backup manifest'
if ! grep -q '^schema\.' "$work/t/new/.upgrade-rollback"; then pass "no schema without a backup"; else fail "record: $(cat "$work/t/new/.upgrade-rollback")"; fi

# The pre-upgrade set's schema: every schema.* line of its manifest; without one, or when the manifest cannot be read,
# up does not run and no record is written.
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_SET_SCHEMA=$'schema.audit=11\nschema.paddock=104' run 0 "upgrade with two schemas in the set" "$work/t/old" --yes
if grep -qx 'schema.audit=11' "$work/t/new/.upgrade-rollback" && grep -qx 'schema.paddock=104' "$work/t/new/.upgrade-rollback"; then
  pass "every schema of the set is recorded"
else fail "record: $(cat "$work/t/new/.upgrade-rollback")"; fi
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_MANIFEST_EXIT=1 run 1 "an unreadable manifest stops before up" "$work/t/old" --yes
has "the unreadable manifest is named" 'cannot read the schema versions of the pre-upgrade set'
not_called "no up without the set's schema" "$UP"
if [[ ! -e "$work/t/new/.upgrade-rollback" ]] && ! grep -q '^up-started=' "$work/t/new/.upgrade-state"; then
  pass "no record and no up-started without the set's schema"
else fail "record or up-started without the set's schema"; fi
has "an unreadable manifest says that up did not run" '\./paddock up did not run: 0\.1\.0-alpha\.9 still runs unchanged from'
: >"$calls"
run 0 "the run after an unreadable manifest" "$work/t/old" --yes
not_called "it takes no second backup" '^old backup'
if grep -qx 'schema.paddock=104' "$work/t/new/.upgrade-rollback"; then pass "it records the schema"; else fail "record: $(cat "$work/t/new/.upgrade-rollback")"; fi
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_SET_SCHEMA="" run 1 "a manifest without a schema stops before up" "$work/t/old" --yes
not_called "no up without a schema in the manifest" "$UP"
has "the missing schema is named" 'cannot read the schema versions of the pre-upgrade set'
if [[ ! -e "$work/t/new/.upgrade-rollback" ]] && ! grep -q '^up-started=' "$work/t/new/.upgrade-state"; then
  pass "no record and no up-started without a schema in the manifest"
else fail "record or up-started without a schema in the manifest"; fi
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_SET_SCHEMA=$'schema.paddock=104\nschema.audit=x' run 1 "a manifest with an invalid schema stops before up" "$work/t/old" --yes
not_called "no up with an invalid schema in the manifest" "$UP"
if [[ ! -e "$work/t/new/.upgrade-rollback" ]]; then pass "no record with an invalid schema"; else fail "a record with an invalid schema"; fi

# An old release other than 0.1.0-alpha.8 without the labelled backup: refused before anything runs.
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_OLD_NO_BACKUP=1 run 1 "an old release without backup now is refused" "$work/t/old" --yes
has "the refusal names the missing command" 'has no ./paddock backup now --label'
not_called "nothing runs for the refused old release" '^(docker|script)'

# 0.1.0-alpha.8 (decisions-alpha9 item 46): its own backup through its own Compose files, checked in the bucket, before
# up; the record names what its restore procedure needs.
LEGACY_PG='^old compose run --rm --no-deps -T pgbackrest backup --start-fast$'
RETIRE='^old compose rm -sf fleet-backup-upload$'
LEGACY_FLEET_HEAD='^old compose run .* fleet-backup-upload .* la8-s3 head fleet/20261106T100300Z\.sql\.gz\.enc$'
FENCE_STOP='^old compose stop pgbackrest pgbackrest-authentik$'
FENCE_FLUSH='^old compose run --rm --no-deps -T pgbackrest flush$'
FENCE_FLUSH_AUTHENTIK='^old compose run --rm --no-deps -T pgbackrest-authentik flush$'
FENCE_RESTART='^old compose start pgbackrest pgbackrest-authentik$'
setup_alpha8() {
  setup controlplane "Schema: migrations 00100–00106"
  sed -i 's/^version=.*/version=0.1.0-alpha.8/' "$work/t/old/VERSION"
  sed -i '/^0\.1\.0-alpha\.10$/d' "$work/t/new/RELEASES"
  sed -i 's/^version=.*/version=0.1.0-alpha.9/' "$work/t/new/VERSION"
  printf '%s\n' paddock-api postgres pgbackrest pgbackrest-authentik fleet-backup fleet-backup-upload >"$work/t/old/services"
}
setup_alpha8
FIXTURE_OLD_NO_BACKUP=1 run 0 "upgrade from 0.1.0-alpha.8 with its own backup" "$work/t/old" --yes
has "the plan names alpha.8's own backup" "0\.1\.0-alpha\.8's own backup through .*/paddock compose"
has "the plan names alpha.8's restore procedure for the rollback" "It runs 0\.1\.0-alpha\.8's restore procedure"
not_called "no backup now for alpha.8" '^old backup'
before "paddock's full backup first" "$LEGACY_PG" '^old compose run --rm --no-deps -T pgbackrest-authentik backup --start-fast$'
before "then authentik's" '^old compose run --rm --no-deps -T pgbackrest-authentik backup --start-fast$' '^old compose run --rm --no-deps -T paddock-worker backup openbao$'
before "then the OpenBao snapshot" '^old compose run --rm --no-deps -T paddock-worker backup openbao$' '^old compose run --rm --no-deps -T fleet-backup once$'
before "then Fleet's dump" '^old compose run --rm --no-deps -T fleet-backup once$' '^old compose run --rm --no-deps -T pgbackrest info$'
before "the snapshot is checked in the bucket" '^old compose run .* la8-s3 head openbao/20261106T100200Z\.snap\.enc$' "$UP"
before "the dump's upload is awaited before up" "$LEGACY_FLEET_HEAD" "$UP"
before "the check before the backup" '^docker run .*prod-check' "$LEGACY_PG"
not_called "alpha.8's backup has no manifest to read" 'backup manifest'
called "the bucket is read with the pgBackRest credential mounted as files" \
  "-v $work/t/old/\.secrets/backup_pgbackrest_access_key:/run/paddock-legacy/access_key:ro -v $work/t/old/\.secrets/backup_pgbackrest_secret_key:/run/paddock-legacy/secret_key:ro --entrypoint /bin/bash fleet-backup-upload"
rec="$work/t/new/.upgrade-rollback"
if grep -qx 'method=legacy-0.1.0-alpha.8' "$rec" && grep -qx 'legacy-paddock=20261106-100000F' "$rec" &&
  grep -qx 'legacy-authentik=20261106-100100F' "$rec" && grep -qx 'legacy-openbao=openbao/20261106T100200Z.snap.enc' "$rec" &&
  grep -qx 'legacy-fleet=fleet/20261106T100300Z.sql.gz.enc' "$rec" && grep -qE '^legacy-at=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$' "$rec" &&
  grep -qx 'from=0.1.0-alpha.8' "$rec" && grep -qx 'backup=yes' "$rec"; then pass "the record names alpha.8's backups"; else
  fail "the record of alpha.8's backups: $(cat "$rec" 2>&1)"
fi
# The bucket's WAL archive ends before up (Review 1, M1): alpha.8's pusher must not push this release's migration WAL.
has "the plan names the fence of alpha.8's WAL archive" 'stop pgbackrest pgbackrest-authentik and flush both \(the backup bucket.s WAL archive ends here\), then '
before "the fence follows the bucket checks" "$LEGACY_FLEET_HEAD" "$FENCE_STOP"
before "alpha.8's pgBackRest stops before the flush" "$FENCE_STOP" "$FENCE_FLUSH"
before "paddock's spool is flushed, then authentik's" "$FENCE_FLUSH" "$FENCE_FLUSH_AUTHENTIK"
before "the fence ends before up" "$FENCE_FLUSH_AUTHENTIK" "$UP"
not_called "a fenced archive is not started again" "$FENCE_RESTART"
# PDK-845: the services 0.1.0-alpha.9 retired go through alpha.8's own Compose files after its backup has reached the
# bucket and after the fence, right before up; nothing else is removed.
has "the plan names the removal of the retired service before up" "flush both .*, then $work/t/old/paddock compose rm -sf fleet-backup-upload \(services 0\.1\.0-alpha\.9 retired\), then \./paddock up"
before "the dump's upload is checked before its uploader goes" "$LEGACY_FLEET_HEAD" "$RETIRE"
before "the fence precedes the removal" "$FENCE_FLUSH_AUTHENTIK" "$RETIRE"
before "the retired service goes before up" "$RETIRE" "$UP"
has "the removal prints its command" "^\+ $work/t/old/paddock compose rm -sf fleet-backup-upload$"
if [[ "$(grep -cE ' rm ' "$calls")" == 1 && "$(grep -cE "$RETIRE" "$calls")" == 1 ]]; then pass "one removal, of fleet-backup-upload only"; else
  fail "removals: $(grep -E ' rm ' "$calls" | paste -sd ';' -)"
fi
not_called "no volume removed and no orphan sweep" '(volume rm|--remove-orphans|compose .*down)'

# A failed fence: up does not run, no record is written, alpha.8 archives again, and the next run repeats the fence.
setup_alpha8
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_FLUSH_EXIT=1 run 1 "a failed flush of alpha.8's spool" "$work/t/old" --yes
has "the failed fence is named" "cannot end 0\.1\.0-alpha\.8's WAL archive in the backup bucket"
has "a failed fence says that up did not run" '\./paddock up did not run: 0\.1\.0-alpha\.8 still runs unchanged from'
has "a failed fence names the next run" "Fix the cause, then run \./paddock upgrade $work/t/old again\.$"
hasnt "a failed fence does not send to the rollback" 'Roll back|may be partly running'
not_called "no up after a failed fence" "$UP"
not_called "a failed fence leaves the retired service running" "$RETIRE"
called "alpha.8's pgBackRest starts again after a failed fence" "$FENCE_RESTART"
if [[ ! -e "$work/t/new/.upgrade-rollback" ]]; then pass "no record after a failed fence"; else fail "a record after a failed fence"; fi
FIXTURE_OLD_NO_BACKUP=1 run 0 "the second run after a failed fence" "$work/t/old" --yes
if [[ "$(grep -cE "$FENCE_STOP" "$calls")" == 2 ]]; then pass "the second run repeats the fence"; else fail "the fence ran $(grep -cE "$FENCE_STOP" "$calls") times"; fi
if [[ "$(grep -cE "$LEGACY_PG" "$calls")" == 1 ]]; then pass "the second run keeps alpha.8's backup"; else fail "alpha.8's backup ran $(grep -cE "$LEGACY_PG" "$calls") times"; fi
# Review 2, M2: a run stopped between the backup and up leaves alpha.8's pgBackRest running, which takes a newer full
# backup once the last is 24 h old; its restore takes the newest, so the recorded point is checked after the fence.
setup_alpha8
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_FLUSH_EXIT=1 run 1 "a run stopped after alpha.8's backup" "$work/t/old" --yes
: >"$calls"
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_NEWEST=20261107-100000F run 1 "a newer paddock backup since the recorded one" "$work/t/old" --yes
has "the newer backup is named" 'the newest backup of stanza paddock in the bucket is 20261107-100000F, not the recorded pre-upgrade backup 20261106-100000F'
has "the newer backup says that up did not run" '\./paddock up did not run: 0\.1\.0-alpha\.8 still runs unchanged from'
hasnt "a newer backup does not send to the rollback" 'Roll back|may be partly running'
not_called "no up after a newer backup" "$UP"
if [[ ! -e "$work/t/new/.upgrade-rollback" ]]; then pass "no record after a newer backup"; else fail "a record after a newer backup"; fi
if ! grep -qE '^(done=backup|legacy-)' "$work/t/new/.upgrade-state"; then pass "the step backup and its names are forgotten"; else
  fail "state after a newer backup: $(cat "$work/t/new/.upgrade-state")"
fi
before "alpha.8's pgBackRest starts again after the newest check" "$FENCE_FLUSH_AUTHENTIK" "$FENCE_RESTART"
: >"$calls"
FIXTURE_OLD_NO_BACKUP=1 run 0 "the run after a newer backup" "$work/t/old" --yes
called "the run after a newer backup repeats alpha.8's backup" "$LEGACY_PG"
before "the repeated backup precedes up" "$LEGACY_PG" "$UP"
if grep -qx 'legacy-paddock=20261106-100000F' "$work/t/new/.upgrade-rollback"; then pass "the record names the repeated backup"; else
  fail "the record after a repeated backup: $(cat "$work/t/new/.upgrade-rollback" 2>&1)"
fi
setup_alpha8
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_FLUSH_EXIT=1 run 1 "a run stopped after alpha.8's backup (authentik)" "$work/t/old" --yes
: >"$calls"
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_NEWEST_AUTHENTIK=20261107-100100F run 1 "a newer authentik backup since the recorded one" "$work/t/old" --yes
has "the newer authentik backup is named" 'the newest backup of stanza authentik in the bucket is 20261107-100100F'
not_called "no up after a newer authentik backup" "$UP"
if ! grep -qx 'done=backup' "$work/t/new/.upgrade-state"; then pass "the step backup is forgotten (authentik)"; else fail "done=backup kept"; fi

setup_alpha8
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_STOP_EXIT=1 run 1 "alpha.8's pgBackRest does not stop" "$work/t/old" --yes
not_called "no flush when the stop failed" "$FENCE_FLUSH"
not_called "no up when the stop failed" "$UP"

# Every failure of alpha.8's backup stops before up, with nothing changed on the running stack.
setup_alpha8
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_PG_EXIT=1 run 1 "a failed pgBackRest backup of alpha.8" "$work/t/old" --yes
not_called "no up after alpha.8's failed backup" "$UP"
has "nothing changed after alpha.8's failed backup" 'Nothing changed on the running stack'
setup_alpha8
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_NEWEST=20261106-110000F run 1 "a newer backup than alpha.8's pre-upgrade one" "$work/t/old" --yes
has "the newest-backup check is named" 'the newest backup of stanza paddock in the bucket is not 20261106-100000F'
not_called "no up when the newest backup is another" "$UP"
setup_alpha8
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_NO_SNAPSHOT=1 run 1 "alpha.8's snapshot not reported" "$work/t/old" --yes
has "the unreported backup is named" "OpenBao '\?'"
not_called "no up without the snapshot's name" "$UP"
setup_alpha8
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_S3_EXIT=1 LA8_UPLOAD_TIMEOUT=0 run 1 "alpha.8's objects not in the bucket" "$work/t/old" --yes
has "the missing object is named" 'openbao/20261106T100200Z\.snap\.enc is not in the backup bucket'
not_called "no up when an object is missing" "$UP"
if [[ ! -e "$work/t/new/.upgrade-rollback" ]]; then pass "no record without alpha.8's backup"; else fail "a record without alpha.8's backup"; fi

# A failed up after alpha.8's backup: the second run continues at up, without a second backup, and keeps its names.
setup_alpha8
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_UP_EXIT=1 run 1 "up fails after alpha.8's backup" "$work/t/old" --yes
FIXTURE_OLD_NO_BACKUP=1 run 0 "the second run after alpha.8's backup" "$work/t/old" --yes
if [[ "$(grep -cE "$LEGACY_PG" "$calls")" == 1 ]]; then pass "alpha.8's backup ran once"; else fail "alpha.8's backup ran $(grep -cE "$LEGACY_PG" "$calls") times"; fi
if [[ "$(grep -cE "$FENCE_STOP" "$calls")" == 1 ]]; then pass "the fence before the recorded point ran once"; else fail "the fence ran $(grep -cE "$FENCE_STOP" "$calls") times"; fi
if grep -qx 'legacy-openbao=openbao/20261106T100200Z.snap.enc' "$work/t/new/.upgrade-rollback"; then pass "the resumed run's record keeps alpha.8's names"; else
  fail "the resumed record: $(cat "$work/t/new/.upgrade-rollback")"
fi
last_retire="$(grep -nE "$RETIRE" "$calls" | tail -n 1 | cut -d: -f1)" last_up="$(grep -nE "$UP" "$calls" | tail -n 1 | cut -d: -f1)"
if [[ "$(grep -cE "$RETIRE" "$calls")" == 2 && "$(grep -cE "$UP" "$calls")" == 2 && "$last_retire" -lt "$last_up" ]]; then
  pass "the resumed step up removes the retired service again before its up"
else
  fail "removal and up on resume: $(grep -nE "$RETIRE|$UP" "$calls" | paste -sd ';' -)"
fi

# A failed removal of the retired service: up does not run, the rollback point is recorded (./paddock rollback starts
# alpha.8's services again), and the next run repeats the removal without a second fence.
setup_alpha8
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_RM_EXIT=1 run 1 "the removal of the retired service fails" "$work/t/old" --yes
has "the failed removal is named" 'cannot remove the services 0\.1\.0-alpha\.9 retired; \./paddock up did not run'
not_called "no up after a failed removal" "$UP"
hasnt "a failed removal does not claim the new release may be running" 'may be partly running'
if [[ -f "$work/t/new/.upgrade-rollback" ]]; then pass "the rollback point is recorded before the removal"; else fail "no record before the removal"; fi
FIXTURE_OLD_NO_BACKUP=1 run 0 "the run after a failed removal" "$work/t/old" --yes
if [[ "$(grep -cE "$RETIRE" "$calls")" == 2 ]]; then pass "the next run repeats the removal"; else fail "the removal ran $(grep -cE "$RETIRE" "$calls") times"; fi
if [[ "$(grep -cE "$FENCE_STOP" "$calls")" == 1 ]]; then pass "the repeated removal does not fence again"; else fail "the fence ran $(grep -cE "$FENCE_STOP" "$calls") times"; fi
setup_alpha8
FIXTURE_OLD_NO_BACKUP=1 FIXTURE_SERVICES_EXIT=1 run 1 "the old release's services cannot be read" "$work/t/old" --yes
has "the unreadable services are named" 'cannot read the services of .*/old'
not_called "no removal and no up without the old release's services" "$RETIRE|$UP"

# Fix round 6: with backup targets the old directory holds compose.backup-targets.yaml (the SMB passwords), and its
# ./paddock compose config refuses to print anything; the upgrade reads the old services from the shipped Compose files
# and still removes the retired ones.
setup_alpha8
: >"$work/t/old/compose.backup-targets.yaml"
FIXTURE_OLD_NO_BACKUP=1 run 0 "an upgrade from an installation with backup targets" "$work/t/old" --yes
not_called "the old ./paddock compose config is not asked" '^old compose config'
called "the retired service is removed" "$RETIRE"
called "up runs" "$UP"

# A failed backup stops before up; the old stack is untouched.
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_BACKUP_EXIT=1 run 1 "failed backup" "$work/t/old" --yes
not_called "no up after a failed backup" "$UP"
has "the failed backup leaves the old stack running" 'Nothing changed on the running stack: 0.1.0-alpha.9 still runs'

# A failure of up leaves .upgrade-state; the next run continues at up and keeps the first rollback point.
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_UP_EXIT=1 run 1 "up fails" "$work/t/old" --yes
if [[ -f "$work/t/new/.upgrade-state" ]]; then pass "a failed up leaves .upgrade-state"; else fail "no .upgrade-state after a failed up"; fi
has "the failure names the rollback" "Roll back: ./paddock rollback $work/t/old"
hasnt "a failed up gives no second, contradicting instruction" 'Fix the cause, then run'
first_at="$(sed -n 's/^at=//p' "$work/t/new/.upgrade-rollback")"
first_attempt="$(sed -n 's/^attempt=//p' "$work/t/new/.upgrade-rollback")"
if grep -qx "attempt=$first_attempt" "$work/t/new/.upgrade-state" && grep -qx "up-started=$first_at" "$work/t/new/.upgrade-state"; then
  pass ".upgrade-state binds the record to this attempt"
else fail "state: $(cat "$work/t/new/.upgrade-state")"; fi
: >"$calls"
sleep 1
run 0 "the second run continues" "$work/t/old" --yes
not_called "the second run does not pull again" '^docker pull '
not_called "the second run takes no second backup" '^old backup'
not_called "the second run does not migrate again" '^script gen-prod-secrets'
called "the second run runs up" "$UP"
has "done steps are reported" '== backup: done in an earlier run'
if [[ "$(sed -n 's/^at=//p' "$work/t/new/.upgrade-rollback")" == "$first_at" &&
  "$(sed -n 's/^attempt=//p' "$work/t/new/.upgrade-rollback")" == "$first_attempt" ]]; then pass "the rollback point stays the first up's"; else fail "the rollback point moved"; fi
if [[ ! -e "$work/t/new/.upgrade-state" ]]; then pass "the completed second run deletes .upgrade-state"; else fail ".upgrade-state left"; fi

# A failed post-check: the next run runs the post-checks only.
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_NEW_REPORT='FAIL  migrations  the database is behind' run 1 "post-check fails without the migrations PASS" "$work/t/old" --yes
if grep -qx 'done=up' "$work/t/new/.upgrade-state"; then pass "up is recorded as done"; else fail "state: $(cat "$work/t/new/.upgrade-state")"; fi
has "a failed post-check continues" "Fix the cause, then run ./paddock upgrade $work/t/old again: it continues at the step post-checks"
hasnt "a failed post-check does not send to the rollback first" '^  Roll back: '

: >"$calls"
run 0 "the post-checks pass on the second run" "$work/t/old" --yes
not_called "up is not repeated" "$UP"
called "the report is read again" '^docker compose .*admin upgrade-check --target-version 0.1.0-alpha.10'
setup controlplane "Schema: migrations 00105–00106"
FIXTURE_NEW_PS='paddock-api|running|unhealthy|0' run 1 "post-check fails on an unhealthy service" "$work/t/old" --yes

# The rollback point cannot be written: up does not run (errexit is off inside a step).
setup controlplane "Schema: migrations 00105–00106"
mkdir "$work/t/new/.upgrade-rollback.tmp"
run 1 "an unwritable rollback point stops before up" "$work/t/old" --yes
not_called "no up without a rollback point" "$UP"
has "the failure names the rollback point" 'cannot record the rollback point'
if ! grep -q '^up-started=' "$work/t/new/.upgrade-state"; then pass "no up-started without a record"; else fail "up-started was recorded"; fi
has "an unwritten record says that up did not run" '\./paddock up did not run: 0\.1\.0-alpha\.9 still runs unchanged from'
hasnt "an unwritten record does not send to the rollback" 'Roll back|may be partly running'
setup_alpha8
mkdir "$work/t/new/.upgrade-rollback.tmp"
FIXTURE_OLD_NO_BACKUP=1 run 1 "an unwritable rollback point after alpha.8's fence" "$work/t/old" --yes
not_called "no up without alpha.8's rollback point" "$UP"
before "alpha.8's pgBackRest starts again after an unwritten record" "$FENCE_FLUSH_AUTHENTIK" "$FENCE_RESTART"

# A partial migrate-from (an interrupted copy) is removed and copied again on the next run.
setup controlplane "Schema: migrations 00105–00106"
printf 'old=%s\ndone=upgrade-check\n' "$work/t/old" >"$work/t/new/.upgrade-state"
echo PARTIAL=1 >"$work/t/new/.env"
mkdir -p "$work/t/new/.secrets"
touch "$work/t/new/.secrets/partial" "$work/t/new/.compose.backup-targets.yaml.AbC123"
run 0 "a partial migrate-from is resumed" "$work/t/old" --yes
if cmp -s "$work/t/old/.env" "$work/t/new/.env" && [[ ! -e "$work/t/new/.secrets/partial" && -e "$work/t/new/.secrets/db_password" &&
  ! -e "$work/t/new/.compose.backup-targets.yaml.AbC123" ]]; then pass "the partial copy is replaced by a full one"; else
  fail "the partial copy stays: $(ls -a "$work/t/new" "$work/t/new/.secrets")"
fi
has "the removal is printed" '^\+ rm -rf \.env \.secrets \.compose\.backup-targets\.yaml\.AbC123 '

# The confirmation: anything but "yes" stops before migrate-from, and the check runs again next time.
setup controlplane "Schema: migrations 00105–00106"
input=no run 1 "not confirmed" "$work/t/old"
if [[ ! -e "$work/t/new/.env" && ! -e "$work/t/new/.upgrade-state" ]]; then pass "nothing changed without yes"; else fail "changed without yes"; fi
input=yes run 0 "confirmed with yes" "$work/t/old"
input=""

# After a rollback (R2-m1, R2-m2): a "no" removes only the check's result, the next run checks and copies .env again,
# and a failed check keeps .upgrade-state.
setup controlplane "Schema: migrations 00105–00106"
cp "$work/t/old/.env" "$work/t/new/.env"
echo STALE=1 >>"$work/t/new/.env"
cp -a "$work/t/old/.secrets" "$work/t/new/.secrets"
printf 'old=%s\nrolled-back=0123456789abcdef\n' "$work/t/old" >"$work/t/new/.upgrade-state"
input=no run 1 "not confirmed after a rollback" "$work/t/old"
if grep -q '^rolled-back=' "$work/t/new/.upgrade-state" && ! grep -q '^done=' "$work/t/new/.upgrade-state"; then
  pass "a no after a rollback removes only the check's result"
else fail ".upgrade-state after a no: $(cat "$work/t/new/.upgrade-state" 2>&1)"; fi
input=""
FIXTURE_REPORT=$'FAIL  migrations  the database is ahead' FIXTURE_REPORT_EXIT=1 run 1 "a failed check after a rollback" "$work/t/old" --yes
if [[ -f "$work/t/new/.upgrade-state" ]]; then pass "a failed check after a rollback keeps .upgrade-state"; else
  fail "a failed check after a rollback deleted .upgrade-state"
fi
run 0 "the upgrade after a rollback" "$work/t/old" --yes
has "the check runs again" '^== upgrade-check$'
has "migrate-from runs again" '^== migrate-from$'
if cmp -s "$work/t/old/.env" "$work/t/new/.env"; then pass "migrate-from copies .env again"; else fail "the stale .env stays"; fi

# After a rollback from the same directory (PDK-980): B ran here, so its bundle-seq/ is uid 999's, and the rollback
# raised A's high-water file above B's. A read-only bundle-seq/ stands in for the foreign owner; root writes anyway.
if ((EUID == 0)); then
  echo "skip the upgrade again into a foreign bundle-seq/: root may write it"
else
  setup controlplane "Schema: migrations 00105–00106"
  mkdir -p "$work/t/old/bundle-seq" "$work/t/new/bundle-seq"
  echo 3000005 >"$work/t/old/bundle-seq/high-water"
  echo 2000003 >"$work/t/new/bundle-seq/high-water"
  chmod 0644 "$work/t/old/bundle-seq/high-water"
  chmod 0555 "$work/t/new/bundle-seq"
  printf 'old=%s\nrolled-back=0123456789abcdef\n' "$work/t/old" >"$work/t/new/.upgrade-state"
  run 0 "the upgrade again into a bundle-seq/ the operator cannot write" "$work/t/old" --yes
  aside=("$work/t/new"/.bundle-seq.replaced.*)
  if [[ "$(cat "$work/t/new/bundle-seq/high-water" 2>&1)" == 3000005 &&
    "$(stat -c %a "$work/t/new/bundle-seq" "$work/t/new/bundle-seq/high-water" | tr '\n' ' ')" == "755 644 " ]]; then
    pass "migrate-from replaces the foreign bundle-seq/ with A's higher high-water file"
  else fail "bundle-seq/ after the upgrade again: $(ls -la "$work/t/new/bundle-seq" 2>&1)"; fi
  if ((${#aside[@]} == 1)) && [[ "$(cat "${aside[0]}/high-water" 2>&1)" == 2000003 ]] &&
    ! compgen -G "$work/t/new/.bundle-seq.new.*" >/dev/null; then
    pass "the replaced bundle-seq/ is kept aside, no temporary directory is left"
  else fail "after the replacement: $(ls -a "$work/t/new")"; fi
  has "the operator learns about the kept directory and how to remove it" \
    "^bundle-seq/ of an earlier run here is kept as $work/t/new/\\.bundle-seq\\.replaced\\.[^ ]+ \\(uid [0-9]+'s; remove it with: sudo rm -rf $work/t/new/\\.bundle-seq\\.replaced\\."
  chmod -R u+w "$work/t/new"

  # When the bundle directory itself is not writable either, nothing changes and the message names the owner.
  setup controlplane "Schema: migrations 00105–00106"
  mkdir -p "$work/t/old/bundle-seq" "$work/t/new/bundle-seq"
  echo 3000005 >"$work/t/old/bundle-seq/high-water"
  echo 2000003 >"$work/t/new/bundle-seq/high-water"
  chmod 0555 "$work/t/new/bundle-seq" "$work/t/new"
  got=0
  out="$(cd "$work/t/new" && ./paddock migrate-from "$work/t/old" 2>&1)" || got=$?
  chmod u+w "$work/t/new" "$work/t/new/bundle-seq"
  if [[ "$got" != 0 && "$(cat "$work/t/new/bundle-seq/high-water")" == 2000003 && ! -e "$work/t/new/.env" ]] &&
    ! compgen -G "$work/t/new/.bundle-seq.*" >/dev/null; then
    pass "an unwritable bundle directory fails migrate-from and changes nothing (exit $got)"
  else fail "migrate-from in an unwritable directory: exit $got, $(ls -a "$work/t/new")"; fi
  has "the failure names the directory" "^paddock: migrate-from: cannot write $work/t/new\$"
fi

# migrate-from reads both high-water files as one validated number and fails closed on anything else
# (PDK-980 reviews 1 and 2, decisions-alpha10 §43): nothing is copied, neither entry changes, and no content reaches
# bash arithmetic, where PATH[$(…)] runs a command as the operator. B's file is uid 999's.
# seq_entry <path> <spec>: file:<content>, dir, link (a symlink to a file holding 9) or fifo.
seq_entry() {
  case "$2" in
    file:*) printf '%s\n' "${2#file:}" >"$1" ;;
    dir) mkdir "$1" ;;
    link) echo 9 >"$work/elsewhere" && ln -s "$work/elsewhere" "$1" ;;
    fifo) mkfifo "$1" ;;
  esac
}
# seq_refused <name> <A spec> <B spec> <path the message names>
seq_refused() {
  local got=0 before
  setup controlplane "Schema: migrations 00105–00106"
  mkdir -p "$work/t/old/bundle-seq" "$work/t/new/bundle-seq"
  seq_entry "$work/t/old/bundle-seq/high-water" "$2"
  seq_entry "$work/t/new/bundle-seq/high-water" "$3"
  before="$(ls -l "$work/t/new/bundle-seq"; cat "$work/t/new/bundle-seq/high-water" 2>/dev/null || true)"
  out="$(cd "$work/t/new" && ./paddock migrate-from "$work/t/old" 2>&1)" || got=$?
  if [[ "$got" != 0 && ! -e "$work/injected" && ! -e "$work/t/new/.env" &&
    "$(ls -l "$work/t/new/bundle-seq"; cat "$work/t/new/bundle-seq/high-water" 2>/dev/null || true)" == "$before" &&
    "$out" == *"migrate-from: $work/t/$4/bundle-seq/high-water "*"; nothing changed"* ]]; then
    pass "$1 fails migrate-from, runs nothing and changes nothing (exit $got)"
  else fail "$1: exit $got, injected=$([[ -e "$work/injected" ]] && echo yes || echo no), $out"; fi
  rm -rf "$work/injected" "$work/elsewhere"
}
# shellcheck disable=SC2016 # the payloads must reach the files unexpanded
inject='PATH[$(touch '"$work"'/injected)]'
for bad in "$inject" '' 'garbage' '99999999999999999999' $'8\n'"$inject"; do
  seq_refused "B's high-water '${bad//$'\n'/\\n}'" file:3000005 "file:$bad" new
  seq_refused "A's high-water '${bad//$'\n'/\\n}'" "file:$bad" file:2000003 old
done
for kind in dir link; do
  seq_refused "B's high-water as a $kind" file:3000005 "$kind" new
  seq_refused "A's high-water as a $kind" "$kind" file:2000003 old
done
if ((EUID != 0)); then
  setup controlplane "Schema: migrations 00105–00106"
  mkdir -p "$work/t/old/bundle-seq" "$work/t/new/bundle-seq"
  echo 3000005 >"$work/t/old/bundle-seq/high-water"
  chmod 0000 "$work/t/old/bundle-seq/high-water"
  got=0
  out="$(cd "$work/t/new" && ./paddock migrate-from "$work/t/old" 2>&1)" || got=$?
  chmod 0644 "$work/t/old/bundle-seq/high-water"
  if [[ "$got" != 0 && ! -e "$work/t/new/.env" && ! -e "$work/t/new/bundle-seq/high-water" &&
    "$out" == "paddock: migrate-from: cannot read $work/t/old/bundle-seq/high-water; correct it"*"; nothing changed" ]]; then
    pass "an unreadable high-water file fails with an actionable message (exit $got)"
  else fail "unreadable high-water file: exit $got, $out"; fi
fi

# A FIFO is refused by type, without a read that could block.
seq_refused "A's high-water as a FIFO" fifo file:2000003 old

# PDK-984: no write follows a name planted in bundle-seq/. In a directory this user owns, the temp file is created
# exclusively under a random name; a planted high-water.tmp symlink stays untouched.
setup controlplane "Schema: migrations 00105–00106"
mkdir -p "$work/t/old/bundle-seq" "$work/t/new/bundle-seq"
echo 3000005 >"$work/t/old/bundle-seq/high-water"
echo 2000003 >"$work/t/new/bundle-seq/high-water"
echo victim >"$work/victim"
ln -s "$work/victim" "$work/t/new/bundle-seq/high-water.tmp"
got=0
out="$(cd "$work/t/new" && ./paddock migrate-from "$work/t/old" 2>&1)" || got=$?
if [[ "$got" == 0 && "$(cat "$work/victim")" == victim && -L "$work/t/new/bundle-seq/high-water.tmp" &&
  ! -L "$work/t/new/bundle-seq/high-water" && "$(cat "$work/t/new/bundle-seq/high-water")" == 3000005 ]] &&
  ! compgen -G "$work/t/new/bundle-seq/.high-water.*" >/dev/null; then
  pass "a planted high-water.tmp symlink is not written through"
else fail "planted symlink: exit $got, victim=$(cat "$work/victim"), $(ls -la "$work/t/new/bundle-seq"), $out"; fi
rm -f "$work/victim"

# As root, in B's bundle-seq/ of uid 999 with a planted symlink, migrate-from writes nothing inside it and swaps it.
as_root=()
if ((EUID != 0)); then as_root=(sudo -n); fi
if ((EUID == 0)) || sudo -n true 2>/dev/null; then
  setup controlplane "Schema: migrations 00105–00106"
  mkdir -p "$work/t/old/bundle-seq" "$work/t/new/bundle-seq"
  echo 3000005 >"$work/t/old/bundle-seq/high-water"
  echo 2000003 >"$work/t/new/bundle-seq/high-water"
  echo victim >"$work/victim"
  for n in high-water.tmp .high-water.tmp; do ln -s "$work/victim" "$work/t/new/bundle-seq/$n"; done
  "${as_root[@]}" chown -hR 999:999 "$work/t/new/bundle-seq"
  got=0
  out="$(cd "$work/t/new" && "${as_root[@]}" ./paddock migrate-from "$work/t/old" 2>&1)" || got=$?
  aside=("$work/t/new"/.bundle-seq.replaced.*)
  if [[ "$got" == 0 && "$(cat "$work/victim")" == victim && "$(cat "$work/t/new/bundle-seq/high-water")" == 3000005 &&
    ! -L "$work/t/new/bundle-seq/high-water" && ${#aside[@]} == 1 && "$(stat -c %u "${aside[0]}")" == 999 &&
    "$out" == *"(uid 999's; remove it with: sudo rm -rf ${aside[0]})"* ]]; then
    pass "as root, uid 999's bundle-seq/ is replaced, and nothing is written through a planted symlink"
  else fail "root with uid 999's bundle-seq/: exit $got, victim=$(cat "$work/victim"), $(ls -la "$work/t/new" "$work/t/new/bundle-seq"), $out"; fi
  "${as_root[@]}" rm -rf "$work/t"
  rm -f "$work/victim"
else
  echo "skip migrate-from as root: neither root nor sudo -n"
fi

# B's higher value is kept, with its leading zeros, and nothing is written.
setup controlplane "Schema: migrations 00105–00106"
mkdir -p "$work/t/old/bundle-seq" "$work/t/new/bundle-seq"
echo 8 >"$work/t/old/bundle-seq/high-water"
echo 0000009 >"$work/t/new/bundle-seq/high-water"
got=0
out="$(cd "$work/t/new" && ./paddock migrate-from "$work/t/old" 2>&1)" || got=$?
if [[ "$got" == 0 && "$(cat "$work/t/new/bundle-seq/high-water")" == 0000009 ]]; then
  pass "B's higher high-water (0000009 against 8) is kept"
else fail "B higher: exit $got, $(cat "$work/t/new/bundle-seq/high-water"), $out"; fi

# B's bundle-seq that is no directory is refused, nothing changed.
for kind in link file; do
  setup controlplane "Schema: migrations 00105–00106"
  mkdir -p "$work/t/old/bundle-seq" "$work/elsewhere-dir"
  echo 3000005 >"$work/t/old/bundle-seq/high-water"
  rm -rf "$work/t/new/bundle-seq"
  if [[ "$kind" == link ]]; then ln -s "$work/elsewhere-dir" "$work/t/new/bundle-seq"; else echo 1 >"$work/t/new/bundle-seq"; fi
  got=0
  out="$(cd "$work/t/new" && ./paddock migrate-from "$work/t/old" 2>&1)" || got=$?
  if [[ "$got" != 0 && ! -e "$work/t/new/.env" && -z "$(ls -A "$work/elsewhere-dir")" &&
    "$out" == *"migrate-from: $work/t/new/bundle-seq is not a directory; remove it; nothing changed"* ]] &&
    { [[ "$kind" == link && -L "$work/t/new/bundle-seq" ]] || [[ "$kind" == file && "$(cat "$work/t/new/bundle-seq")" == 1 ]]; }; then
    pass "B's bundle-seq as a $kind is refused and nothing changes (exit $got)"
  else fail "B's bundle-seq as a $kind: exit $got, $out"; fi
  rm -rf "$work/elsewhere-dir"
done

# Leading zeros are decimal, not octal; the written file holds the plain number.
setup controlplane "Schema: migrations 00105–00106"
mkdir -p "$work/t/old/bundle-seq" "$work/t/new/bundle-seq"
echo 0003000009 >"$work/t/old/bundle-seq/high-water"
echo 02000009 >"$work/t/new/bundle-seq/high-water"
got=0
out="$(cd "$work/t/new" && ./paddock migrate-from "$work/t/old" 2>&1)" || got=$?
if [[ "$got" == 0 && "$(cat "$work/t/new/bundle-seq/high-water")" == 3000009 &&
  "$(stat -c %a "$work/t/new/bundle-seq/high-water")" == 644 ]]; then
  pass "leading zeros compare as decimal and the plain number is written"
else fail "leading zeros: exit $got, $(cat "$work/t/new/bundle-seq/high-water" 2>&1), $out"; fi

# A→B→C (R2-M1): the upgrade supersedes the old directory's own rollback point, so a rollback from there is refused
# even where the running version cannot tell (FIXTURE_RUNNING claims the old release).
setup controlplane "Schema: unchanged"
mkdir -p "$work/t/older"
cp "$work/t/old/.env" "$work/t/older/.env"
cp "$work/old-paddock" "$work/t/older/paddock"
sed 's/^version=.*/version=0.1.0-alpha.8/' "$work/t/old/VERSION" >"$work/t/older/VERSION"
cp "$work/t/old/versions.env" "$work/t/older/versions.env"
printf 'old=%s\nfrom=0.1.0-alpha.8\nto=0.1.0-alpha.9\nbackup=yes\nlabel=pre-upgrade-0.1.0-alpha.9\nat=2026-11-01T10:00:00Z\nattempt=0123456789abcdef\n' \
  "$work/t/older" >"$work/t/old/.upgrade-rollback"
run 0 "the upgrade from an upgraded directory" "$work/t/old" --yes
if [[ ! -e "$work/t/old/.upgrade-rollback" && -f "$work/t/old/.upgrade-rollback.superseded-by-0.1.0-alpha.10" ]]; then
  pass "the old directory's rollback point is superseded"
else fail "the old directory's rollback point stays: $(ls -a "$work/t/old")"; fi
cp "$here/paddock" "$work/t/old/paddock"
mkdir -p "$work/t/old/scripts"
for f in lib.sh upgrade-check.sh upgrade.sh rollback.sh pg-upgrade.sh pg-major-guard.sh legacy-alpha8.sh openbao-restore.sh bundle-seq.sh valkey-headroom.sh object-store-restart.sh; do cp "$scripts/$f" "$work/t/old/scripts/$f"; done
for f in compose.yaml compose.prod.yaml compose.backup.yaml; do cp "$fixtures/new/$f" "$work/t/old/$f"; done
echo "Schema: unchanged" >"$work/t/old/RELEASE-NOTES"
: >"$calls"
out="$(cd "$work/t/old" && FIXTURE_RUNNING="Paddock|0.1.0-alpha.9" ./paddock rollback "$work/t/older" --yes 2>&1)" && got=0 || got=$?
if [[ "$got" == 1 ]]; then pass "the rollback from the superseded directory is refused (exit 1)"; else
  fail "the rollback from the superseded directory: exit $got, want 1"
  printf '%s\n' "$out" >&2
fi
has "the refusal names the superseding upgrade" 'superseded by the upgrade to 0.1.0-alpha.10'
not_called "the superseded rollback stops before down" '^docker compose .* down$'
not_called "the superseded rollback starts nothing" '^old up$'
input=""

# The audit host: no backup, the old audit writer stopped before up on audit migrations, check --online afterwards.
setup audit "Schema: migrations 00105 (control-plane database); audit migrations 00011–00012"
run 0 "upgrade of the audit host" "$work/t/old" --yes
not_called "the audit host takes no backup" '^old backup'
before "the old audit writer stops before up" '^old compose stop paddock-audit-writer$' "$UP"
called "the audit host runs the online check" '^docker run .*prod-check .*--online'
before "the audit host checks online before up" '^docker run .*prod-check .*--online' "$UP"
has "the audit host's plan names the online check" '^  check +\./paddock check --online '
# Plan M12h decision 10: before up the old release still runs, so only the post-checks compare the containers.
before "the audit host lists its containers only after up" "$UP" '^docker ps -q'
before "the audit host checks the container matrix only after up" "$UP" '^docker run .*prod-check .*--containers '
not_called "the audit host asks no server report" '^docker compose .*admin upgrade-check'
not_called "the audit host runs no bucket bootstrap" 'rustfs-bundles-bootstrap'
not_called "the audit host applies no broker definitions" 'rabbitmq-definitions'
not_called "the audit host lists no broker permissions" 'list_permissions'
not_called "the audit host applies no Authentik blueprints" 'authentik-apply-blueprints'
setup audit "Schema: migrations 00105 (control-plane database); audit unchanged"
run 0 "audit host without audit migrations" "$work/t/old" --yes
not_called "no audit writer stop without audit migrations" 'paddock-audit-writer'

# The audit host without a Schema line: its migrations are unknown, so the writer stops.
setup audit ""
run 0 "audit host without a Schema line" "$work/t/old" --yes
before "the writer stops without a Schema line" '^old compose stop paddock-audit-writer$' "$UP"

# A lab host without backups needs --skip-backup for a schema change or a Fleet change.
setup lab "Schema: migrations 00105–00106"
run 2 "lab without backups and a schema change" "$work/t/old" --yes
not_called "the lab refusal runs nothing" '^(docker|script|old [a-z])'
setup lab "Schema: migrations 00105–00106"
run 0 "lab without backups and --skip-backup" "$work/t/old" --yes --skip-backup
has "the plan states that a rollback restores nothing" 'no pre-upgrade backup exists, so a rollback is only \./paddock down and .*/paddock up'
has "the plan states the data loss" 'The pre-upgrade data is lost'
hasnt "no plain rollback line" '^Rollback afterwards: \./paddock rollback'
not_called "the lab takes no backup" '^old backup'
called "the lab runs the online check" '^docker run .*prod-check .*--online'
before "the lab checks online before up" '^docker run .*prod-check .*--online' "$UP"
setup lab "Schema: unchanged"
sed -i 's/^FLEET_IMAGE=.*/FLEET_IMAGE=fleetdm\/fleet:v4.93.2/' "$work/t/old/versions.env"
run 2 "lab without backups and a Fleet change" "$work/t/old" --yes
has "the Fleet refusal names FLEET_IMAGE" 'FLEET_IMAGE changes'
run 0 "lab without backups, a Fleet change and --skip-backup" "$work/t/old" --yes --skip-backup
has "a Fleet change states that a rollback restores nothing" 'no pre-upgrade backup exists'
# A lab host with backups takes the labelled backup like the control plane.
setup lab "Schema: migrations 00105–00106"
echo PADDOCK_LAB_BACKUP=yes >>"$work/t/old/.env"
run 0 "lab with backups" "$work/t/old" --yes
has "a lab with backups names the rollback" '^Rollback afterwards: \./paddock rollback '
before "the lab backup completes before up" "$BACKUP" "$UP"
called "the lab with backups runs the online check" '^docker run .*prod-check .*--online'
# PDK-1017: the old broker keeps the old permissions until the step broker; only the post-checks compare them.
has "the lab's check before up does not compare the old broker" 'not checked: the old release still runs; the upgrade checks them in its step broker-check'
before "the lab lists the broker's permissions only after up" "$UP" 'rabbitmqctl -q list_permissions -p paddock --formatter json'
called "the lab's post-check compares the broker's permissions" '^docker run .*prod-check .*--broker-permissions '
before "the lab imports the broker definitions before up" '^script rabbitmq-definitions.sh --import$' "$UP"
before "the lab compares the broker's permissions after up" "$UP" '^script rabbitmq-definitions.sh --check$'
before "the lab with backups checks online before up" '^docker run .*prod-check .*--online' "$UP"
before "the lab adds the missing object-store users after up" "$UP" '^script rustfs-bundles-bootstrap.sh --add-missing$'
# PDK-1054d: the pre-up check runs with the old store (no such users yet) and skips the item; the post-check, after the
# bucket step, runs it.
if [[ "$(grep -c '^offboard-users-check$' "$calls")" == 1 ]]; then pass "the object-store users item runs once, in the post-check"; else
  fail "offboard-users-check ran $(grep -c '^offboard-users-check$' "$calls") times"; fi
before "the object-store users item runs after the bucket step" '^script rustfs-bundles-bootstrap.sh --add-missing$' '^offboard-users-check$'
before "the lab with backups reads the targets' revisions only after up" "$UP" 'admin backup-targets revisions'

# A failed broker import (main §45): up does not run, the old release runs on, and the next run continues at the import.
setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
FIXTURE_BROKER_IMPORT_EXIT=1 run 1 "a failed broker import stops before up" "$work/t/old" --yes
not_called "no up after a failed broker import" "$UP"
has "the failed import names the state" '\./paddock up did not run: 0\.1\.0-alpha\.9 still runs from'
hasnt "a failed import does not claim the new release runs" 'may be partly running|runs on the migrated data'
if grep -qx 'done=backup' "$work/t/new/.upgrade-state" && ! grep -qx 'done=broker' "$work/t/new/.upgrade-state"; then
  pass "the failed import is not recorded as done"
else fail ".upgrade-state after a failed import: $(cat "$work/t/new/.upgrade-state" 2>&1)"; fi
run 0 "the run after a failed broker import" "$work/t/old" --yes
has "the second run continues at the import" '^== backup: done in an earlier run$'
if [[ "$(grep -cE "$BACKUP" "$calls")" == 1 && "$(grep -cE '^script rabbitmq-definitions.sh --import$' "$calls")" == 2 ]]; then
  pass "the import runs again, the backup does not"
else fail "backups $(grep -cE "$BACKUP" "$calls"), imports $(grep -cE '^script rabbitmq-definitions.sh --import$' "$calls")"; fi
before "the repeated import precedes up" '^script rabbitmq-definitions.sh --import$' "$UP"

# A failure after up (PDK-1017b): the new release runs, so the message must not say nothing changed.
for failing in broker-check buckets; do
  setup controlplane "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
  if [[ "$failing" == broker-check ]]; then
    FIXTURE_BROKER_CHECK_EXIT=1 run 1 "a failed $failing stops the upgrade" "$work/t/old" --yes
  else
    FIXTURE_BUCKETS_EXIT=1 run 1 "a failed $failing stops the upgrade" "$work/t/old" --yes
  fi
  called "$failing runs after up" "$UP"
  has "a failed $failing says the new release runs" 'The new release 0\.1\.0-alpha\.10 runs on the migrated data'
  has "a failed $failing names the rollback" "\./paddock rollback $work/t/old"
  has "a failed $failing names the resume path" "it continues at the step $failing"
  hasnt "a failed $failing does not say nothing changed" 'Nothing changed on the running stack'
done

# The PostgreSQL major upgrade (plan M23 decision 12): when POSTGRES_IMAGE's major changes, the settings are read from
# the running cluster, the stack goes down, paddock-pg-upgrade checks and upgrades every cluster of the host, then up,
# vacuumdb, stanza-upgrade and the post-upgrade backup, all before "completed"; .pg-upgrade records each step.
pg_setup() {
  setup "$1" "Schema: migrations 00105–00106 (control-plane database); audit unchanged"
  sed -i 's/^POSTGRES_IMAGE=postgres:18\.[0-9]*@/POSTGRES_IMAGE=postgres:19.0@/' "$work/t/new/versions.env"
  grep -q '^POSTGRES_IMAGE=postgres:19\.0@' "$work/t/new/versions.env" || fail "the fixture has no POSTGRES_IMAGE on 18"
}
PGCHECK='^docker run .*paddock-pg-upgrade:dev check --old 18 --new 19 --superuser postgres --locale en_US.utf8 --encoding UTF8 --checksums on$'
PGUP='^docker run .*paddock-pg-upgrade:dev upgrade --old 18 --new 19 '
OLDDOWN='^old down$'
STANZA='^docker compose .* run --rm --no-deps -T pgbackrest stanza-upgrade$'
POSTBACKUP='^docker compose .* paddock-backup backup now --label post-upgrade-0.1.0-alpha.10 --wait$'
pg_setup controlplane
run 0 "upgrade to PostgreSQL 19 on the control plane" "$work/t/old" --yes
pgrec="$work/t/new/.pg-upgrade"
before "the settings are read from the running cluster after the backup" "$BACKUP" '^old compose exec -T postgres psql '
before "the tool is pulled while the old release runs" '^docker pull paddock-pg-upgrade:dev$' "$OLDDOWN"
before "the old release goes down after the settings" '^old compose exec -T postgres psql ' "$OLDDOWN"
before "the old cluster stops before the last WAL is pushed" '^old compose stop -t 300 postgres$' '^old compose run --rm --no-deps -T pgbackrest flush$'
before "the spool is pushed empty before down" '^old compose run --rm --no-deps -T pgbackrest flush$' "$OLDDOWN"
# Review 2: step 4 follows step 3's down; the old cluster does not run and the backup role's key is gone, so step 4
# pushes nothing (its flush would exit 3) and goes straight to its down.
if [[ "$(grep -c '^old compose run --rm --no-deps -T pgbackrest flush$' "$calls")" == 1 ]]; then
  pass "the first run pushes the spool once, in step 3 only"
else fail "flush calls: $(grep -c 'pgbackrest flush' "$calls")"; fi
before "the check runs on the stopped stack" "$OLDDOWN" "$PGCHECK"
before "the upgrade follows the check" "$PGCHECK" "$PGUP"
called "the tool runs without network or capabilities, as uid 999, on the cluster's volume" \
  '^docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 -u 999:999 -v paddock_postgres-data:/var/lib/postgresql paddock-pg-upgrade:dev check '
before "up follows the upgrade" "$PGUP" "$UP"
before "vacuumdb after up" "$UP" '^docker compose .* exec -T postgres vacuumdb -U postgres --all --analyze-in-stages --missing-stats-only$'
before "stanza-upgrade after vacuumdb" '^docker compose .* exec -T postgres vacuumdb ' "$STANZA"
before "the post-upgrade backup after stanza-upgrade" "$STANZA" "$POSTBACKUP"
before "the post-upgrade backup before the post-checks" "$POSTBACKUP" '^docker compose .*admin upgrade-check --target-version 0.1.0-alpha.10'
not_called "Authentik's cluster is not touched" 'authentik-postgres-data:/var/lib/postgresql|exec -T authentik-postgres'
if grep -qx 'cluster=postgres volume=postgres-data database=paddock old=18 new=19 superuser=postgres locale=en_US.utf8 encoding=UTF8 checksums=on' "$pgrec" &&
  [[ "$(grep -oE '^step=[0-9]+' "$pgrec" | paste -sd ' ' -)" == "step=1 step=2 step=3 step=4 step=5 step=6 step=7 step=8" ]] &&
  grep -qE '^stanza=19 at=' "$pgrec" && grep -qx 'system-identifier=7451284569873654321' "$pgrec" &&
  grep -qE '^post-upgrade-backup-at=' "$pgrec" &&
  ! grep -qvE '^(cluster=.*|system-identifier=[0-9]+|(step=[1-8]|stanza=19) at=[0-9-]{10}T[0-9:]{8}Z|post-upgrade-backup-at=[0-9-]{10}T[0-9:]{8}Z)$' "$pgrec"; then
  pass ".pg-upgrade holds the cluster's settings, the old system identifier, steps 1 to 8 and the stanza's move to 19"
else fail ".pg-upgrade: $(cat "$pgrec" 2>&1)"; fi
has "the plan names the PostgreSQL steps" 'pg-upgrade +paddock-pg-upgrade upgrade per cluster: PostgreSQL 18 → 19'
has "the plan names the post-upgrade backup" 'pg-stanza +pgBackRest stanza-upgrade of paddock, then \./paddock backup now --label post-upgrade-0\.1\.0-alpha\.10'
has "the run completes" 'upgrade: 0\.1\.0-alpha\.9 → 0\.1\.0-alpha\.10 completed'

# Decision 25 of plan M23 amendment 2026-12-16 c: the old cluster's system identifier cannot be read: step 2 fails,
# nothing stops, the old release keeps running.
pg_setup controlplane
FIXTURE_SYSID='' run 1 "an unreadable system identifier" "$work/t/old" --yes
has "the failure names the identity" 'cannot read the system identifier of postgres'
not_called "nothing goes down" "$OLDDOWN"
has "the old release still runs unchanged" 'Nothing changed on the running stack: 0\.1\.0-alpha\.9 still runs'
if [[ ! -e "$work/t/new/.pg-upgrade" ]]; then pass "no record is left"; else fail ".pg-upgrade: $(cat "$work/t/new/.pg-upgrade")"; fi

# Step 3: a failed check starts the old release again; nothing was upgraded.
pg_setup controlplane
FIXTURE_PG_CHECK_EXIT=1 run 1 "a failed pg_upgrade --check" "$work/t/old" --yes
before "the old release starts again after the failed check" "$PGCHECK" '^old up$'
not_called "no upgrade after a failed check" "$PGUP"
not_called "no up of the new release" "$UP"
has "the failure names the unchanged clusters and the resume path" 'The PostgreSQL 18 clusters are unchanged and 0\.1\.0-alpha\.9 was started again'
if ! grep -q '^step=3 ' "$work/t/new/.pg-upgrade"; then pass ".pg-upgrade records no step 3"; else fail ".pg-upgrade: $(cat "$work/t/new/.pg-upgrade")"; fi
: >"$calls"
run 0 "the rerun after the fix continues at the check" "$work/t/old" --yes
before "the rerun takes the stack down again before the check" "$OLDDOWN" "$PGCHECK"
not_called "the rerun takes no second pre-upgrade backup" "$BACKUP"

# Fix (b) of plan M23 amendment 2026-12-16 b: a segment of the old cluster left in the spool (archived at its
# shutdown) is pushed by the old release's pgBackRest before down; left there, the backup on the new major fails.
pg_setup controlplane
mkdir -p "$work/spool" && : >"$work/spool/000000010000000000000005"
FIXTURE_SPOOL="$work/spool" run 0 "a leftover old-major WAL segment is pushed before down" "$work/t/old" --yes
if [[ -z "$(ls -A "$work/spool")" ]]; then pass "the spool is empty before the upgrade"; else fail "the spool still holds $(ls "$work/spool")"; fi
before "the push precedes down" '^old compose run --rm --no-deps -T pgbackrest flush$' "$OLDDOWN"
called "the post-upgrade backup ran on the emptied spool" "$POSTBACKUP"

# A rerun after a failed step 4 finds the old release running again; its down pushes the spool empty as well (review 1,
# finding 2): the old cluster wrote WAL after the failure.
pg_setup controlplane
FIXTURE_PG_UPGRADE_FAIL=paddock_postgres-data run 1 "a failed pg_upgrade" "$work/t/old" --yes
called "the old release runs again after the failed pg_upgrade" '^old up$'
: >"$work/spool/000000010000000000000007"
: >"$calls"
FIXTURE_SPOOL="$work/spool" run 0 "the rerun after a failed pg_upgrade" "$work/t/old" --yes
not_called "the rerun does not check again" "$PGCHECK"
before "the rerun stops the old cluster" '^old compose stop -t 300 postgres$' '^old compose run --rm --no-deps -T pgbackrest flush$'
before "the rerun pushes the spool before its down" '^old compose run --rm --no-deps -T pgbackrest flush$' "$OLDDOWN"
before "and only then upgrades" "$OLDDOWN" "$PGUP"
if [[ -z "$(ls -A "$work/spool")" ]]; then pass "the rerun leaves the spool empty"; else fail "the spool still holds $(ls "$work/spool")"; fi

# The old cluster's last WAL cannot be pushed: the old release starts again before anything is checked.
pg_setup controlplane
FIXTURE_PG_FLUSH_EXIT=1 run 1 "a failed push of the old cluster's last WAL" "$work/t/old" --yes
not_called "no down after a failed push" "$OLDDOWN"
not_called "no check after a failed push" "$PGCHECK"
called "the old release starts again" '^old up$'

# Step 4 on a lab: the second cluster's upgrade fails; the first one's new directory is removed, the old release runs.
pg_setup lab
printf 'PADDOCK_LAB_BACKUP=yes\n' >>"$work/t/old/.env"
FIXTURE_PG_UPGRADE_FAIL=paddock_audit-postgres-data run 1 "a failed pg_upgrade of the second cluster" "$work/t/old" --yes
called "the lab upgrades the Paddock cluster" '^docker run .*paddock_postgres-data:/var/lib/postgresql paddock-pg-upgrade:dev upgrade '
called "the first cluster's new directory is removed" '^docker run .*paddock_postgres-data:/var/lib/postgresql --entrypoint rm paddock-pg-upgrade:dev -rf /var/lib/postgresql/19/docker$'
not_called "the failing cluster's own run cleans up after itself" 'paddock_audit-postgres-data:/var/lib/postgresql --entrypoint rm'
before "the old release starts again" '--entrypoint rm' '^old up$'
not_called "no up of the new release after a failed upgrade" "$UP"
has "the failure says the old release runs again" 'was started again on them'

# Step 7: a failed stanza-upgrade leaves the new release running and names the rollback.
pg_setup controlplane
FIXTURE_STANZA_EXIT=1 run 1 "a failed stanza-upgrade" "$work/t/old" --yes
called "up ran" "$UP"
not_called "no post-upgrade backup without the stanza" "$POSTBACKUP"
not_called "the old release is not started again" '^old up$'
has "the failure says the new release runs on 19" 'The new release 0\.1\.0-alpha\.10 runs on PostgreSQL 19'
has "the failure names the rollback onto the kept clusters" "\./paddock rollback $work/t/old: 0\.1\.0-alpha\.9 on the kept clusters"
hasnt "completed is not printed" 'completed on this host'

# Decision 27 of plan M23 amendment 2026-12-16 c: after the post-upgrade backup every enabled target is listed with
# "mirrored", its error class or "not mirrored yet"; an error class ends the summary WITH WARNINGS, the exit code
# stays 0. The times of the fixture lie after (2999) or before (2000) the backup.
STATUS_HEAD='key  bk-1\n\nTARGET    TYPE   ENABLED  HOST STATE  KIND      LAST SUCCESS          ERROR        ERROR AT\n'
pg_setup controlplane
FIXTURE_BACKUP_STATUS="${STATUS_HEAD}nas       smb    true     mounted     postgres  2999-01-01T00:00:00Z  -            -\noffsite   s3     true     n/a         postgres  2000-01-01T00:00:00Z  foreign_set  2999-01-01T00:00:01Z\nold       local  false    n/a         postgres  -                     -            -\n" \
  run 0 "an upgrade whose post-upgrade backup a target refuses" "$work/t/old" --yes
has "a mirrored target is listed" '^  nas +mirrored$'
has "a refusing target is listed with its class" '^  offsite +foreign_set$'
hasnt "a disabled target is not listed" '^  old '
has "the summary ends WITH WARNINGS" 'completed WITH WARNINGS on this host: a backup target did not take the post-upgrade backup, or its status could not be read \(\./paddock backup status'
before "the targets are read after the post-upgrade backup" "$POSTBACKUP" '^docker compose .* paddock-backup backup status$'
pg_setup controlplane
FIXTURE_BACKUP_STATUS="${STATUS_HEAD}nas       smb    true     mounted     postgres  2000-01-01T00:00:00Z  dial         2000-01-01T00:00:01Z\n" \
  PADDOCK_UPGRADE_TARGET_WAIT_S=0 run 0 "an upgrade whose target has not mirrored yet" "$work/t/old" --yes
has "an older error is no warning: not mirrored yet" '^  nas +not mirrored yet$'
has "without an error class the upgrade completes" 'upgrade: 0\.1\.0-alpha\.9 → 0\.1\.0-alpha\.10 completed on this host\.'

# Review 5, M2: a status that cannot be read is named and ends the summary WITH WARNINGS.
pg_setup controlplane
FIXTURE_BACKUP_STATUS="" FIXTURE_STATUS_EXIT=1 run 0 "an upgrade whose backup status cannot be read" "$work/t/old" --yes
has "the unread status is named" 'Backup targets after the post-upgrade backup: not read \(\./paddock backup status failed\)'
has "and the summary ends WITH WARNINGS" 'completed WITH WARNINGS on this host'
# A rerun that resumes behind pg-stanza still reports the targets from the recorded time of the post-upgrade backup.
pg_setup controlplane
FIXTURE_BUCKETS_EXIT=1 run 1 "an upgrade that fails after the post-upgrade backup" "$work/t/old" --yes
if grep -q '^post-upgrade-backup-at=' "$work/t/new/.pg-upgrade"; then pass "the time of the post-upgrade backup is recorded"; else
  fail "no post-upgrade-backup-at in .pg-upgrade: $(cat "$work/t/new/.pg-upgrade")"
fi
: >"$calls"
FIXTURE_BACKUP_STATUS="${STATUS_HEAD}offsite   s3     true     n/a         postgres  2000-01-01T00:00:00Z  foreign_set  2999-01-01T00:00:01Z\n" \
  run 0 "the rerun after the failure" "$work/t/old" --yes
not_called "the rerun takes no second post-upgrade backup" "$POSTBACKUP"
has "the rerun lists the refusing target" '^  offsite +foreign_set$'
has "the rerun ends WITH WARNINGS" 'completed WITH WARNINGS on this host'

# The audit host: its audit index, no pgBackRest.
pg_setup audit
run 0 "upgrade to PostgreSQL 19 on the audit host" "$work/t/old" --yes
called "the audit index is upgraded" '^docker run .*paddock_audit-postgres-data:/var/lib/postgresql paddock-pg-upgrade:dev upgrade '
not_called "no stanza-upgrade on the audit host" "$STANZA"
called "the audit index stops with the long timeout" '^old compose stop -t 300 audit-postgres$'
not_called "no WAL push on the audit host" 'pgbackrest flush'
not_called "no Paddock cluster on the audit host" 'paddock_postgres-data:/var/lib/postgresql'

# Usage and preconditions.
setup controlplane "Schema: unchanged"
run 2 "no argument"
run 2 "unknown flag" "$work/t/old" --force
run 2 "this directory" "$work/t/new"
touch "$work/t/new/.env"
run 2 "an existing .env without .upgrade-state" "$work/t/old" --yes
rm -f "$work/t/new/.env"
printf 'old=/elsewhere\n' >"$work/t/new/.upgrade-state"
run 2 "a state of another old directory" "$work/t/old" --yes

# build.sh ships the scripts the commands source.
"$here/build.sh" --version 0.1.0-alpha.7 --channel stable --images local --out "$work/b" >/dev/null 2>&1 || true
for s in upgrade.sh rollback.sh pg-upgrade.sh pg-major-guard.sh legacy-alpha8.sh; do
  if [[ -f "$work/b/paddock-deploy-0.1.0-alpha.7/scripts/$s" ]]; then pass "bundle ships scripts/$s"; else fail "bundle lacks scripts/$s"; fi
done

if ((failures > 0)); then
  echo "upgrade: $failures check(s) failed" >&2
  exit 1
fi
echo "upgrade: all checks passed"
