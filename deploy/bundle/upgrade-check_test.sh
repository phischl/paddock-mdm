#!/usr/bin/env bash
# Tests of ./paddock upgrade-check (PDK-742, `make bundle-test`): the ten items against the fixture bundles under
# ci/testdata/upgrade-check/, the exit codes, the JSON form, and that the command writes nothing. docker is a stub on
# PATH; the old bundle's ./paddock is a fixture that answers verify, ps and compose.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fixtures="$here/ci/testdata/upgrade-check"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
pass() { echo "ok   $1"; }
fail() {
  echo "FAIL $1" >&2
  failures=$((failures + 1))
}

mkdir -p "$work/bin"
cat >"$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  manifest)
    [[ -z "${FIXTURE_OFFLINE:-}" ]] || exit 1
    # As the real CLI once the tag moved past the pin: name:tag@digest is resolved by the tag and fails the digest
    # check, while name@digest is found.
    name="${3%%@*}"
    if [[ "$3" == *@* && "${name##*/}" == *:* ]]; then echo "manifest verification failed for digest ${3#*@}" >&2; exit 1; fi
    printf '{\n "config": {"size": 1000},\n "layers": [{"size": %s}]\n}\n' "${FIXTURE_LAYER_SIZE:-1000000}" ;;
  info) printf '%s\n' "$FIXTURE_ROOT" ;;
  volume) [[ -z "${FIXTURE_NO_VOLUME:-}" ]] || exit 1 ;;
  # The read-only inspection of a cluster's volume (pg-upgrade.sh): its answer, and the call for the test to read.
  run)
    printf '%s\n' "$*" >>"${FIXTURE_COMPOSE_LOG:-/dev/null}"
    # The local repository's manifest.json (the row "backup identity"): present unless FIXTURE_NO_MANIFEST.
    if [[ "$*" == *"backup-repo:/v:ro"* ]]; then [[ -z "${FIXTURE_NO_MANIFEST:-}" ]]; exit; fi
    printf '%b\n' "${FIXTURE_INSPECT:-}"
    ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$work/bin/docker"
export PATH="$work/bin:$PATH" FIXTURE_ROOT="$work" FIXTURE_COMPOSE_LOG="$work/compose.log"
unset FIXTURE_OFFLINE FIXTURE_LAYER_SIZE FIXTURE_PS FIXTURE_REPORT FIXTURE_REPORT_EXIT FIXTURE_NO_VOLUME FIXTURE_INSPECT FIXTURE_PROVIDER

# new_bundle <dir>: this bundle's fixture with the real entry script and check script.
new_bundle() {
  mkdir -p "$1"
  cp -a "$fixtures/new/." "$1/"
  mkdir -p "$1/scripts"
  cp "$here/paddock" "$1/paddock"
  cp "$here/../compose/scripts/upgrade-check.sh" "$1/scripts/upgrade-check.sh"
  cp "$here/../compose/scripts/pg-upgrade.sh" "$1/scripts/pg-upgrade.sh"
}
# old_bundle <dir>: a writable copy of the old fixture, with this tree's restore.sh as a real old bundle ships it (the
# item "backup schema history" reads it; the read-only fixture itself has none).
old_bundle() {
  mkdir -p "$1/scripts"
  cp -a "$fixtures/old/." "$1/"
  cp "$here/../compose/scripts/restore.sh" "$1/scripts/restore.sh"
}
tree_sum() { (cd "$1" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum); }

# uc_manifest_ref asks the registry by digest when the reference pins one, as docker pull does.
(
  # shellcheck source=/dev/null # linted as an input of its own (Makefile lint)
  . "$here/../compose/scripts/upgrade-check.sh"
  d=sha256:1111111111111111111111111111111111111111111111111111111111111111
  for c in "caddy:2.11.7@$d|caddy@$d" "ghcr.io/o/paddock-server:0.1.0@$d|ghcr.io/o/paddock-server@$d" \
    "registry.example.org:5000/x:1@$d|registry.example.org:5000/x@$d" "registry.example.org:5000/x@$d|registry.example.org:5000/x@$d" \
    "caddy:2.11.7|caddy:2.11.7"; do
    got="$(uc_manifest_ref "${c%%|*}")"
    if [[ "$got" == "${c#*|}" ]]; then echo "ok   manifest reference of ${c%%|*}"; else echo "FAIL manifest reference of ${c%%|*}: $got" >&2; exit 1; fi
  done
) || fail "uc_manifest_ref"
new_bundle "$work/new"
# Compose files far beyond the pipe buffer: a reader that stops at the first match must still find every missing key.
for f in "$work"/new/compose*.yaml; do awk 'BEGIN { for (i = 0; i < 20000; i++) print "# padding after the last reference of a setting" }' >>"$f"; done
export FIXTURE_REPORT=$'upgrade check for 0.1.0-alpha.9 (agent window: 0.1.0-alpha.7, 0.1.0-alpha.8)\nPASS  migrations  ok\nWARN  agents  2 agents outside the window\nINFO  openbao  unsealed'

# run <expected exit> <name> <args…>: runs in the new directory, keeps the output in $out.
run() {
  local want="$1" name="$2" got=0
  shift 2
  out="$(cd "$work/new" && ./paddock upgrade-check "$@" 2>&1)" || got=$?
  if [[ "$got" == "$want" ]]; then pass "$name (exit $got)"; else
    fail "$name: exit $got, want $want"
    printf '%s\n' "$out" >&2
  fi
}
# has <name> <pattern>: the output of the last run has a line matching the extended regex.
has() { if grep -qE -- "$2" <<<"$out"; then pass "$1"; else
  fail "$1: no line matches '$2'"
  printf '%s\n' "$out" >&2
fi; }
hasnt() { if grep -qE -- "$2" <<<"$out"; then
  fail "$1: a line matches '$2'"
  printf '%s\n' "$out" >&2
else pass "$1"; fi; }

# The fixture directories are only read: checksums before and after (the new one including its copied scripts).
before="$(tree_sum "$fixtures/old")$(tree_sum "$work/new")"
run 1 "fixture upgrade (missing key)" "$fixtures/old"
after="$(tree_sum "$fixtures/old")$(tree_sum "$work/new")"
if [[ "$before" == "$after" ]]; then pass "the command wrote nothing into either directory"; else fail "a directory changed"; fi
[[ -z "$(find "$fixtures/old" -newer "$work/bin/docker" -type f)" ]] || fail "a file of the old fixture is newer than the test start"

has "old bundle verified PASS" '^PASS +old bundle verified'
has "versions adjacent PASS" '^PASS +versions adjacent +0.1.0-alpha.8 is the release directly before 0.1.0-alpha.9'
has "backup schema history FAIL without scripts/restore.sh" '^FAIL +backup schema history +0.1.0-alpha.8 predates the backup schema history: .*upgrade through 0.1.0-alpha.12 first$'
has "release notes PASS with the lines" '^PASS +release notes +Upgrade: from 0.1.0-alpha.8: automatic; Agents: supports'
has "env FAIL names the key and its comment" '^FAIL +env +add to .env before the upgrade: PADDOCK_SMTP_HOST \(The new mail relay of the notifier\. It must accept TLS\.\)'
hasnt "env does not list keys with a default" 'PADDOCK_LOG_LEVEL \('
has "secrets: files that cannot be generated are a FAIL" '^FAIL +secrets +files that ./paddock secrets cannot generate .*: approle/paddock-api/role_id release-production/minisign.pub'
has "secrets INFO names the generated file" '^INFO +secrets +./paddock secrets will generate: db_password'
hasnt "secrets: an overridden secret's old path is not named" 'release/minisign\.pub'
has "disk PASS" '^PASS +disk '
has "images pullable PASS" '^PASS +images pullable +2 image\(s\)'
has "server report WARN keeps the findings" '^WARN +server report +WARN +agents +2 agents outside the window'
has "unseal path WARN" '^WARN +openbao unseal path +three custodians'
has "running stack PASS" '^PASS +running stack healthy'
has "table ends with the verdict" 'upgrade check: FAIL'
# alpha.8 predates the command: the new image runs it through an override of the worker's image.
if grep -q -- "-f .* run --rm --no-deps -T --entrypoint /paddock-server paddock-worker admin upgrade-check --target-version 0.1.0-alpha.9" "$work/compose.log"; then
  pass "the old alpha.8 stack is asked with the new image"
else fail "compose log: $(cat "$work/compose.log")"; fi
hasnt "no secret or setting value is printed" 'paddock.example.org|debug'
hasnt "a changed default the old .env does not set is not reported" 'changed default'

# --json: {items, exit}.
run 1 "--json" "$fixtures/old" --json
if [[ "$(head -c 10 <<<"$out")" == '{"items":[' && "$out" == *',"exit":1}' ]] &&
  grep -q '"name":"env","status":"FAIL","detail":"add to .env' <<<"$out"; then pass "--json document"; else
  fail "--json document: $out"
fi
if grep -qE '"name":"versions adjacent","status":"[A-Z]+","detail":"[^"]*"\},\{"name":"backup schema history","status":"FAIL","detail":"0\.1\.0-alpha\.8 predates' <<<"$out"; then
  pass "--json has backup schema history directly after versions adjacent"
else fail "--json item order: $out"; fi

# Old .env complete, plus an unknown key (env WARN; a key an earlier release retired counts as unknown) and a key
# this release retired (env INFO), no FAIL left except the generated secrets (provided here).
old_bundle "$work/old2"
mkdir -p "$work/old2/.secrets/release-production" "$work/old2/.secrets/approle/paddock-api"
touch "$work/old2/.secrets/db_password" "$work/old2/.secrets/release-production/minisign.pub" \
  "$work/old2/.secrets/approle/paddock-api/role_id"
printf 'PADDOCK_SMTP_HOST=mail.example.org\nPADDOCK_REMOVED_SETTING=1\nPADDOCK_RETIRED_SETTING=1\nPADDOCK_AUTO_UNSEAL=yes\n' >>"$work/old2/.env"
printf 'PADDOCK_CHANGED_SETTING=old\nPADDOCK_LOG_LEVEL=info\n' >>"$work/old2/.env"
mkdir -p "$work/old2/.secrets/openbao"
touch "$work/old2/.secrets/openbao/auto-unseal-shares"
run 0 "complete old installation" "$work/old2"
has "unknown old key is a WARN" '^WARN +env +settings this bundle does not know .*: PADDOCK_REMOVED_SETTING$'
has "a key this release retired is an INFO" '^INFO +env +retired by this release; kept for the rollback: PADDOCK_RETIRED_SETTING$'
has "a set key whose default this release changed is a WARN" '^WARN +env +changed default: this release changed the default of PADDOCK_CHANGED_SETTING;'
hasnt "a default an earlier release changed is not reported" 'default of .*PADDOCK_LOG_LEVEL'
has "secrets PASS" '^PASS +secrets '
has "auto-unseal with shares PASS" '^PASS +openbao unseal path'
has "backup schema history PASS with the marker in restore.sh" '^PASS +backup schema history +0.1.0-alpha.8 records the schema history in the backup set: it survives a rollback$'
has "table ends with no FAIL" 'upgrade check: no FAIL'
run 0 "--json without FAIL" "$work/old2" --json
if [[ "$out" == *',"exit":0}' ]]; then pass "--json exit 0"; else fail "--json exit: $out"; fi

# A lab: the changed defaults are values of its proxy and networks, so the WARN points at lab-install.md instead of
# "remove the line", and names the lab's trusted proxies too (PDK-819).
old_bundle "$work/oldlab"
cp -a "$work/old2/.secrets" "$work/oldlab/"
cp "$work/old2/.env" "$work/oldlab/.env"
sed -i 's/^PADDOCK_HOST=.*/PADDOCK_HOST=lab/' "$work/oldlab/.env"
printf 'PADDOCK_EDGE_TRUSTED_PROXIES=172.30.0.1\n' >>"$work/oldlab/.env"
out="$(cd "$work/new" && ./paddock upgrade-check "$work/oldlab" 2>&1)" || true
has "a lab's changed default points at lab-install.md" \
  '^WARN +env +changed default on a lab: this release changed what PADDOCK_CHANGED_SETTING PADDOCK_EDGE_TRUSTED_PROXIES must name; do not remove the lines, set each again as docs/operations/lab-install.md sections 4 and 5'
hasnt "a lab is not told to remove the line" 'remove the line to take the new default'
has "backup schema history n/a on a lab without backups" '^INFO +backup schema history +n/a: this lab host takes no backups$'
printf 'PADDOCK_LAB_BACKUP=yes\n' >>"$work/oldlab/.env"
out="$(cd "$work/new" && ./paddock upgrade-check "$work/oldlab" 2>&1)" || true
has "backup schema history PASS on a lab with backups" '^PASS +backup schema history +0.1.0-alpha.8 records the schema history'

# The old release's restore.sh lacks the preflight of the schema history: the item fails and names the release to
# upgrade through; everything else of the complete installation passes.
old_bundle "$work/oldsh"
cp -a "$work/old2/.secrets" "$work/oldsh/"
cp "$work/old2/.env" "$work/oldsh/.env"
grep -vF 'schema.exact' "$here/../compose/scripts/restore.sh" >"$work/oldsh/scripts/restore.sh"
run 1 "old restore.sh without the schema history" "$work/oldsh"
has "backup schema history FAIL names 0.1.0-alpha.12" '^FAIL +backup schema history +0.1.0-alpha.8 predates the backup schema history: after a rollback to it the backup set would no longer record which schema ran when; upgrade through 0.1.0-alpha.12 first$'
if [[ "$(grep -cE '^FAIL ' <<<"$out")" == 1 ]]; then pass "the only FAIL is the schema history"; else
  fail "more than the schema history FAILs: $(grep -E '^FAIL ' <<<"$out" | tr '\n' ';')"
fi

# Adjacency: a two-step jump names the intermediate release; a newer or equal old version fails.
old_bundle "$work/old3"
sed -i 's/^version=.*/version=0.1.0-alpha.7/' "$work/old3/VERSION"
(cd "$work/old3" && sha256sum paddock VERSION >SHA256SUMS)
run 1 "two-step jump" "$work/old3"
has "intermediate version is named" '^FAIL +versions adjacent +0.1.0-alpha.7 to 0.1.0-alpha.9 skips releases: upgrade through 0.1.0-alpha.8 first'
sed -i 's/^version=.*/version=0.1.0-alpha.9/' "$work/old3/VERSION"
(cd "$work/old3" && sha256sum paddock VERSION >SHA256SUMS)
run 1 "same version" "$work/old3"
has "equal version fails" '^FAIL +versions adjacent +the old version 0.1.0-alpha.9 is not older'
sed -i 's/^version=.*/version=0.1.0-alpha.1/' "$work/old3/VERSION"
(cd "$work/old3" && sha256sum paddock VERSION >SHA256SUMS)
run 1 "unknown old version" "$work/old3"
has "unknown version fails" '^FAIL +versions adjacent +the old version 0.1.0-alpha.1 is not a known release'

# A modified old file: verification fails.
old_bundle "$work/old4"
echo tampered >>"$work/old4/VERSION"
run 1 "old bundle with a changed file" "$work/old4"
has "old bundle verified FAIL" '^FAIL +old bundle verified +VERSION: FAILED'

# Offline: manifests unreadable are WARNs, not FAILs. Disk: not enough space is a FAIL.
FIXTURE_OFFLINE=1 run 1 "offline" "$fixtures/old"
has "disk WARN offline" '^WARN +disk '
has "images pullable WARN offline" '^WARN +images pullable +no manifest for: .*ghcr.io/example/paddock-server'
FIXTURE_LAYER_SIZE=900000000000000 run 1 "images larger than the disk" "$work/old2"
has "disk FAIL" '^FAIL +disk +.* MiB free on .*, .* MiB needed'

# The server report: its FAIL becomes the item's FAIL; a stack that cannot answer is a WARN; a newer old release is
# asked with its own binary.
FIXTURE_REPORT_EXIT=1 FIXTURE_REPORT=$'FAIL  agents  9 agents outside the window' run 1 "server report FAIL" "$work/old2"
has "server report FAIL" '^FAIL +server report +FAIL +agents +9 agents outside the window'
FIXTURE_REPORT='no such service' FIXTURE_REPORT_EXIT=1 run 0 "stack cannot answer" "$work/old2"
has "server report WARN" '^WARN +server report +the report could not be produced \(exit 1\): no such service'
printf '0.1.0-alpha.6\n0.1.0-alpha.7\n0.1.0-alpha.8\n0.1.0-alpha.9\n0.1.0-alpha.10\n' >"$work/new/RELEASES"
sed -i 's/^version=.*/version=0.1.0-alpha.10/' "$work/new/VERSION"
sed -i 's/^version=.*/version=0.1.0-alpha.9/' "$work/old2/VERSION"
(cd "$work/old2" && sha256sum paddock VERSION >SHA256SUMS)
: >"$work/compose.log"
run 0 "release after alpha.9" "$work/old2" >/dev/null
if grep -q -- "^compose run --rm --no-deps -T paddock-worker admin upgrade-check --target-version 0.1.0-alpha.10" "$work/compose.log"; then
  pass "a later old release is asked with its own binary"
else fail "compose log: $(cat "$work/compose.log")"; fi
new_bundle "$work/new"
sed -i 's/^version=.*/version=0.1.0-alpha.8/' "$work/old2/VERSION"
(cd "$work/old2" && sha256sum paddock VERSION >SHA256SUMS)

# Stack health.
FIXTURE_PS=$'paddock-api|running|unhealthy|0\npaddock-worker|exited||2' run 0 "unhealthy stack" "$work/old2"
has "unhealthy services named" '^WARN +running stack healthy +not healthy: paddock-api \(unhealthy\) paddock-worker \(exit 2\)'

# A stopped stack is not asked: compose run would create networks and volumes first.
: >"$work/compose.log"
FIXTURE_PS='' run 0 "stopped stack" "$work/old2"
has "server report skipped" '^WARN +server report +skipped: the old stack is not running'
if [[ ! -s "$work/compose.log" ]]; then pass "no compose run against a stopped stack"; else fail "compose log: $(cat "$work/compose.log")"; fi

# The audit host has no worker and no OpenBao: both items are n/a, and nothing is asked.
old_bundle "$work/old5"
sed -i 's/^PADDOCK_HOST=.*/PADDOCK_HOST=audit/' "$work/old5/.env"
: >"$work/compose.log"
run 1 "audit host" "$work/old5"
has "server report n/a on audit" '^INFO +server report +n/a on the audit host'
has "unseal path n/a on audit" '^INFO +openbao unseal path +n/a on the audit host'
has "backup schema history n/a on audit" '^INFO +backup schema history +n/a on the audit host: it runs no backup role$'
if [[ ! -s "$work/compose.log" ]]; then pass "the audit host's stack is not asked for a report"; else fail "compose log: $(cat "$work/compose.log")"; fi

# The PostgreSQL major upgrade (plan M23 decision 11): rows only when POSTGRES_IMAGE's major changes; FAIL below
# 1.5 × the old cluster (write-ahead log included), on a non-empty target, on a step of two majors and on a non-libc
# provider; the downtime estimate and the left-overs as INFO.
hasnt "no PostgreSQL major rows without a major change" '^[A-Z]+ +pg-major-'
old_bundle "$work/oldpg"
cp -a "$work/old2/.secrets" "$work/oldpg/"
cp "$work/old2/.env" "$work/oldpg/.env"
printf 'PADDOCK_PROJECT=pgtest\n' >>"$work/oldpg/.env"
grep '_IMAGE=' "$fixtures/new/versions.env" >"$work/oldpg/versions.env"
# The old ./paddock answers the locale provider query with FIXTURE_PROVIDER.
cat >"$work/oldpg/paddock" <<'FAKE'
#!/usr/bin/env bash
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1
case "${1:-}" in
  verify) sha256sum -c --quiet SHA256SUMS && echo "all shipped files unchanged" ;;
  ps) printf '%s\n' paddock-api\|running\|healthy\|0 postgres\|running\|healthy\|0 ;;
  compose)
    printf '%s\n' "$*" >>"${FIXTURE_COMPOSE_LOG:-/dev/null}"
    case "$*" in
      *pg_control_system*) printf '%s\n' "${FIXTURE_SYSID-7451284569873654321}" ;;
      *backup_target*) printf '%s\n' "${FIXTURE_TARGETS-1}" ;;
      *" psql "*) printf '%s\n' "${FIXTURE_PROVIDER-c}" ;;
      *) printf '%s\n' "${FIXTURE_REPORT:-}" ;;
    esac
    ;;
esac
FAKE
(cd "$work/oldpg" && sha256sum paddock VERSION >SHA256SUMS)
new_bundle "$work/newpg"
sed -i 's/^POSTGRES_IMAGE=postgres:18\.[0-9]*@/POSTGRES_IMAGE=postgres:19.0@/' "$work/newpg/versions.env"
grep -q '^POSTGRES_IMAGE=postgres:19\.0@' "$work/newpg/versions.env" || fail "the new fixture has no POSTGRES_IMAGE to move to 19"
export FIXTURE_INSPECT='size=1073741824\navail=2147483648\nfs=/dev/sda1:/var/lib/docker\ntarget=empty\nleftover=19/rolled-back-20261215T100000Z 524288000'
# pgrun <expected exit> <name> <args…>: run in the directory of the major change.
pgrun() {
  local want="$1" name="$2" got=0
  shift 2
  out="$(cd "$work/newpg" && ./paddock upgrade-check "$work/oldpg" "$@" 2>&1)" || got=$?
  if [[ "$got" == "$want" ]]; then pass "$name (exit $got)"; else
    fail "$name: exit $got, want $want"
    printf '%s\n' "$out" >&2
  fi
}
: >"$work/compose.log"
pgrun 0 "major 18 → 19 with room"
has "pg-major-step PASS" '^PASS +pg-major-step +PostgreSQL 18 → 19'
has "backup identity PASS through the local manifest" '^PASS +backup identity +carried by the local manifest.json'
has "pg-major-space PASS at 2 GiB free for 1 GiB" '^PASS +pg-major-space +free space .* \(postgres 1\.0 GiB\)'
has "pg-major-target-empty PASS" '^PASS +pg-major-target-empty '
has "pg-major-locale-provider PASS" '^PASS +pg-major-locale-provider +template0 uses the libc'
has "pg-major-downtime INFO, at least 2 minutes" '^INFO +pg-major-downtime +estimate: about 2 min '
has "pg-major-leftovers INFO names the directory and its size" '^INFO +pg-major-leftovers +.*postgres: 19/rolled-back-20261215T100000Z 500 MiB'
if grep -q -- '--pull never --network none -v pgtest_postgres-data:/v:ro --entrypoint sh postgres:18' "$work/compose.log"; then
  pass "the volume is read with the old release's image, read-only, offline and without a pull"
else fail "compose log: $(cat "$work/compose.log")"; fi
FIXTURE_INSPECT='size=1073741824\navail=1503238553\nfs=/dev/sda1:/var/lib/docker\ntarget=empty' pgrun 1 "less than 1.5 × free"
has "pg-major-space FAIL" '^FAIL +pg-major-space +1\.4 GiB free on /var/lib/docker, 1\.5 GiB needed'
FIXTURE_INSPECT='size=1073741824\ndata=1073741824\navail=2147483648\nfs=/dev/sda1:/var/lib/docker\ntarget=empty' pgrun 0 "room for the copy, not for the post-upgrade backup"
has "pg-major-space WARN beyond the rule" '^WARN +pg-major-space +2\.0 GiB free on /var/lib/docker, 2\.5 GiB with the new images and the post-upgrade full backup: 1\.5 × the old cluster fits'
FIXTURE_INSPECT='size=1073741824\navail=2147483648\nfs=/dev/sda1:/var/lib/docker\ntarget=nonempty' pgrun 1 "a non-empty target"
has "pg-major-target-empty FAIL" '^FAIL +pg-major-target-empty +postgres: 19/docker in pgtest_postgres-data is not empty'
FIXTURE_PROVIDER=i pgrun 1 "an ICU cluster"
has "pg-major-locale-provider FAIL" "^FAIL +pg-major-locale-provider +postgres \(template0 uses provider 'i', not libc\)"
FIXTURE_PROVIDER='' pgrun 0 "the provider cannot be read"
has "pg-major-locale-provider WARN" '^WARN +pg-major-locale-provider +postgres \(not running'
FIXTURE_NO_VOLUME=1 pgrun 0 "no volume"
has "pg-major-space WARN without the volume" '^WARN +pg-major-space +not measured: postgres \(no volume pgtest_postgres-data\)'
FIXTURE_NO_MANIFEST=1 pgrun 0 "no local manifest, a readable system identifier"
has "backup identity PASS through the system identifier" '^PASS +backup identity +carried by the old cluster.s system identifier'
FIXTURE_NO_MANIFEST=1 FIXTURE_SYSID='' pgrun 1 "no manifest, no system identifier, a target"
has "backup identity FAIL names foreign_set and the remedy" '^FAIL +backup identity +.*every backup target \(1\) would refuse the set as foreign_set\. Start the old release.s database'
FIXTURE_NO_MANIFEST=1 FIXTURE_SYSID='' FIXTURE_TARGETS=0 pgrun 0 "no manifest, no system identifier, no target"
has "backup identity WARN without a target" '^WARN +backup identity +.*a new identity \(no backup target is configured\)'
pgrun 0 "--json with the major rows" --json
for row in pg-major-space pg-major-target-empty pg-major-step pg-major-locale-provider pg-major-downtime pg-major-leftovers; do
  if grep -q "\"name\":\"$row\"" <<<"$out"; then pass "--json has $row"; else fail "--json lacks $row: $out"; fi
done
sed -i 's/^POSTGRES_IMAGE=postgres:19\.0@/POSTGRES_IMAGE=postgres:20.0@/' "$work/newpg/versions.env"
pgrun 1 "a step of two majors"
has "pg-major-step FAIL" '^FAIL +pg-major-step +PostgreSQL 18 → 20 is not one major'
sed -i 's/^PADDOCK_HOST=.*/PADDOCK_HOST=lab/' "$work/oldpg/.env"
sed -i 's/^POSTGRES_IMAGE=postgres:20\.0@/POSTGRES_IMAGE=postgres:19.0@/' "$work/newpg/versions.env"
FIXTURE_INSPECT='size=1073741824\navail=2684354560\nfs=/dev/sda1:/var/lib/docker\ntarget=empty' pgrun 1 "a lab: both clusters on one file system"
has "a lab needs 1.5 × both clusters" '^FAIL +pg-major-space +2\.5 GiB free on /var/lib/docker, 3\.0 GiB needed .*postgres 1\.0 GiB audit-postgres 1\.0 GiB'

# Usage: exit 2.
run 2 "no argument"
run 2 "unknown flag" "$fixtures/old" --yaml
run 2 "two directories" "$fixtures/old" "$work/old2"
run 2 "missing directory" "$work/does-not-exist"
run 2 "this directory" "$work/new"
if [[ ! -e "$work/new/.env" ]]; then pass "needs no .env in this directory"; else fail ".env appeared in the new directory"; fi

# Authentik 2026.11 needs a base URL: the item fails while the bundle's Compose files leave AUTHENTIK_WEB__BASE_URL
# empty, passes once they set it, and is absent for an older Authentik.
ak_ref=ghcr.io/goauthentik/server
printf 'AUTHENTIK_IMAGE=%s:2026.11.0@sha256:3333333333333333333333333333333333333333333333333333333333333333\n' "$ak_ref" >>"$work/new/versions.env"
printf 'services:\n  authentik-server:\n    environment:\n      AUTHENTIK_WEB__WORKERS: 4\n' >>"$work/new/compose.yaml"
run 1 "Authentik 2026.11 without a base URL" "$work/old2"
has "authentik FAIL names the setting" '^FAIL +authentik +Authentik 2026\.11\.0 needs a base URL .*AUTHENTIK_WEB__BASE_URL'
printf 'services:\n  authentik-server:\n    environment:\n      AUTHENTIK_WEB__BASE_URL: ""\n' >>"$work/new/compose.prod.yaml"
run 1 "Authentik 2026.11 with an empty base URL" "$work/old2"
has "an empty value is a FAIL too" '^FAIL +authentik '
# shellcheck disable=SC2016 # the Compose interpolation is written literally
printf 'services:\n  authentik-server:\n    environment:\n      AUTHENTIK_WEB__BASE_URL: https://auth.${PADDOCK_DOMAIN}\n' >>"$work/new/compose.prod.yaml"
run 0 "Authentik 2026.11 with a base URL" "$work/old2"
has "authentik PASS" '^PASS +authentik +AUTHENTIK_WEB__BASE_URL is set'
cp "$work/new/compose.prod.yaml" "$work/compose.prod.saved"
printf 'services:\n  authentik-server:\n    environment:\n      AUTHENTIK_WEB__BASE_URL: ""\n' >>"$work/new/compose.prod.yaml"
run 1 "Authentik 2026.11 with a later empty override" "$work/old2"
has "a later empty override is a FAIL" '^FAIL +authentik '
cp "$work/compose.prod.saved" "$work/new/compose.prod.yaml"
sed -i "s#^AUTHENTIK_IMAGE=.*#AUTHENTIK_IMAGE=$ak_ref:2026.8.6@sha256:3333333333333333333333333333333333333333333333333333333333333333#" "$work/new/versions.env"
sed -i '/AUTHENTIK_WEB__BASE_URL/d' "$work/new/compose.prod.yaml"
run 0 "Authentik 2026.8 needs no base URL" "$work/old2"
hasnt "no authentik item for 2026.8" '^(PASS|FAIL) +authentik '

# build.sh ships what the check reads.
"$here/build.sh" --version 0.1.0-alpha.7 --channel stable --images local --out "$work/b" >/dev/null 2>&1 || true
if [[ -f "$work/b/paddock-deploy-0.1.0-alpha.7/RELEASES" ]]; then
  bd="$work/b/paddock-deploy-0.1.0-alpha.7"
  if [[ -f "$bd/scripts/upgrade-check.sh" ]]; then pass "bundle ships scripts/upgrade-check.sh"; else fail "bundle lacks scripts/upgrade-check.sh"; fi
  if [[ "$(tail -n 1 "$bd/RELEASES")" == 0.1.0-alpha.7 ]]; then pass "RELEASES ends with the stable bundle's version"; else fail "RELEASES: $(tail -n 2 "$bd/RELEASES")"; fi
  if [[ "$(head -n 1 "$bd/RELEASES")" == 0.1.0-alpha.1 ]]; then pass "RELEASES is oldest first"; else fail "RELEASES: $(head -n 1 "$bd/RELEASES")"; fi
  if [[ -f "$bd/RELEASE-NOTES" ]]; then pass "bundle ships RELEASE-NOTES (alpha.7 predates the Upgrade lines, so it is empty)"; else fail "no RELEASE-NOTES"; fi
  if grep -qE '^0\.1\.0-alpha\.9 PADDOCK_BACKUP_S3_ENDPOINT$' "$bd/RETIRED-SETTINGS" 2>/dev/null; then
    pass "bundle ships RETIRED-SETTINGS"
  else fail "no RETIRED-SETTINGS with the settings 0.1.0-alpha.9 retired"; fi
  if grep -qE '^0\.1\.0-alpha\.10 PADDOCK_TRUSTED_PROXY_CIDRS$' "$bd/CHANGED-DEFAULTS" 2>/dev/null; then
    pass "bundle ships CHANGED-DEFAULTS"
  else fail "no CHANGED-DEFAULTS with the defaults 0.1.0-alpha.10 changed"; fi
else
  fail "build.sh produced no RELEASES file"
fi

if ((failures > 0)); then
  echo "upgrade-check: $failures check(s) failed" >&2
  exit 1
fi
echo "upgrade-check: all checks passed"
