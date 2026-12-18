#!/usr/bin/env bash
# Tests of the upgrade job's helpers (deploy/bundle/ci/upgrade.sh, `make bundle-test`) without a stack: the judgement of
# ./paddock upgrade-check, the staging of the previous release's agent files, the unsealer's guard, the restore drill's
# point in time, the orphan report, the refusal of a previous release before 0.1.0-alpha.9, the upgrade run again after the rollback and the
# failure report (step named on stderr and as a GitHub annotation, logs collected; also after a TERM). docker, sudo and git are stubs; upgrade.sh is sourced with UPGRADE_LIB_ONLY=1, which
# stops it before the first step.
# The snippets in single quotes run in the shell that sourced upgrade.sh, which also assigns its own `work` there;
# pass and failed always succeed.
# shellcheck disable=SC2016,SC2031,SC2015
# shellcheck source-path=SCRIPTDIR
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
pass() { echo "ok   $1"; }
failed() {
  echo "FAIL $1" >&2
  failures=$((failures + 1))
}

mkdir -p "$work/bin" "$work/prev-artifacts" "$work/w"
: >"$work/prev.tar.gz"
: >"$work/cand.tar.gz"
cat >"$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
printf 'docker %s\n' "$*" >>"$STUB_LOG"
case "$*" in
  "ps -a --filter label=com.docker.compose.project=paddock-cp"*) printf '%s\n' postgres ${STUB_ORPHAN:-} paddock-api ;;
  # The services of the shipped files; the rendered backup targets must not be among the files (fix round 7).
  *" config --no-interpolate --services"*)
    [[ "$*" != *compose.backup-targets.yaml* ]] || { echo "the backup targets overlay was passed" >&2; exit 1; }
    printf '%s\n' postgres paddock-api
    ;;
esac
exit 0
STUB
chmod +x "$work/bin/docker"
export PATH="$work/bin:$PATH" STUB_LOG="$work/calls.log"
: >"$STUB_LOG"

# lib <command…>: runs the command in a shell that sourced upgrade.sh up to its first step.
lib() {
  (
    set -euo pipefail
    UPGRADE_LIB_ONLY=1
    # shellcheck source=upgrade.sh
    . "$here/upgrade.sh" "$work/prev.tar.gz" "$work/cand.tar.gz" --prev-agent-artifacts "$work/prev-artifacts" --work "$work/w"
    "$@"
  )
}

# --- check_upgrade ---------------------------------------------------------------------------------------------------
item() { printf '{"name":"%s","status":"%s","detail":"d"}' "$1" "$2"; }
doc() { printf '{"items":[%s],"exit":0}' "$(IFS=,; echo "$*")"; }
json="$(doc "$(item "old bundle verified" PASS)" "$(item "openbao unseal path" WARN)" "$(item "secrets" INFO)")"
if out="$(lib check_upgrade "$json" 2>&1)"; then pass "the custodians WARN passes"; else failed "custodians WARN: $out"; fi
json="$(doc "$(item "images pullable" WARN)" "$(item "disk" WARN)" "$(item "release notes" WARN)")"
if out="$(UPGRADE_CANDIDATE_UNRELEASED=1 lib check_upgrade "$json" 2>&1)"; then pass "a candidate from a tree passes the release WARNs"; else
  failed "tree WARNs: $out"
fi
if out="$(lib check_upgrade "$json" 2>&1)"; then failed "a published candidate passes the release WARNs"; elif
  [[ "$out" == *"WARN images pullable"* && "$out" == *"WARN release notes"* ]]; then pass "a published candidate names the release WARNs"; else
  failed "release WARNs: $out"
fi
# A published release whose notes announce manual steps passes that WARN; one without an Upgrade line does not.
steps='{"name":"release notes","status":"WARN","detail":"Upgrade: from 0.1.0-alpha.8: steps: BAO_TOKEN for ./paddock upgrade; Agents: supports 0.1.0-alpha.9"}'
json="$(doc "$steps" "$(item "openbao unseal path" WARN)")"
if out="$(lib check_upgrade "$json" 2>&1)"; then pass "a published release with Upgrade steps passes"; else failed "Upgrade steps: $out"; fi
json="$(doc '{"name":"release notes","status":"WARN","detail":"this bundle carries no Upgrade line: read the release notes of 0.1.0-alpha.9"}')"
if out="$(lib check_upgrade "$json" 2>&1)"; then failed "a published release without an Upgrade line passes"; elif
  [[ "$out" == *"WARN release notes"* ]]; then pass "a published release without an Upgrade line fails"; else failed "no Upgrade line: $out"; fi
json="$(doc "$steps" "$(item "images pullable" WARN)")"
if out="$(lib check_upgrade "$json" 2>&1)"; then failed "Upgrade steps excuse an image WARN"; elif
  [[ "$out" == *"WARN images pullable"* && "$out" != *"WARN release notes"* ]]; then pass "Upgrade steps excuse only the notes"; else
  failed "steps and images: $out"
fi
json="$(doc "$(item "versions adjacent" WARN)" "$(item "running stack healthy" WARN)" "$(item "server report" FAIL)")"
if out="$(UPGRADE_CANDIDATE_UNRELEASED=1 lib check_upgrade "$json" 2>&1)"; then failed "a FAIL passes"; elif
  [[ "$out" == *"upgrade-check: WARN versions adjacent WARN running stack healthy FAIL server report"* ]]; then
  pass "a skipped release, an unknown WARN and a FAIL are named"; else
  failed "FAIL: $out"
fi

for json in '' 'Error: the upgrade-check failed before its report'; do
  if out="$(UPGRADE_CANDIDATE_UNRELEASED=1 lib check_upgrade "$json" 2>&1)"; then failed "output without items passes: '$json'"; elif
    [[ "$out" == *"upgrade-check: no item in its output"* ]]; then pass "output without items fails: '${json:0:12}'"; else
    failed "no items: $out"
  fi
done

# --- prev_artifacts_staged ------------------------------------------------------------------------------------------
v=0.1.0-alpha.8
for f in "paddockd_${v}_linux_amd64" "paddock-agent_${v}_amd64.deb" "paddock-supervisor_${v}_amd64.deb" \
  "paddock-revoke_${v}_amd64-unsigned.deb" "paddockd_${v}_linux_amd64.minisig"; do echo "$f" >"$work/prev-artifacts/$f"; done
staged="$(version=$v lib prev_artifacts_staged "$work/prev-artifacts")"
got="$(find "$staged" -mindepth 1 -printf '%f\n' | LC_ALL=C sort | paste -sd' ')"
if [[ "$got" == "paddock-agent_${v}_amd64-unsigned.deb paddock-revoke_${v}_amd64-unsigned.deb paddock-supervisor_${v}_amd64-unsigned.deb paddockd_${v}_linux_amd64-unsigned" ]]; then
  pass "the published agent files are staged under the names smoke_agent_release reads"
else failed "staged: $got"; fi

# --- unsealer --------------------------------------------------------------------------------------------------------
# lib_unseal <status json>: one round of the unsealer against a stubbed cp_paddock; prints the unseal calls.
lib_unseal() {
  STATUS="$1" lib eval '
    cp_paddock() {
      if [[ "$1 $2" == "bao status" ]]; then printf "%s\n" "$STATUS"; rm -f "$W/unsealer.run"; return 2; fi
      printf "unseal %s\n" "$(cat)" >>"$W/unseal.log"
    }
    rm -f "$W/unseal.log"
    printf "{\"unseal_keys_b64\": [\n  \"s1\",\n  \"s2\",\n  \"s3\",\n  \"s4\",\n  \"s5\"\n], \"root_token\": \"r\"}\n" >"$W/init.json"
    : >"$W/unsealer.run"
    unsealer >/dev/null
    cat "$W/unseal.log" 2>/dev/null || true'
}
out="$(lib_unseal '{"initialized": true, "sealed": true, "t": 3, "n": 5}')"
if [[ "$(grep -c '^unseal ' <<<"$out")" == 3 && "$out" == *"unseal s1"* && "$out" == *"unseal s3"* && "$out" != *"unseal s4"* ]]; then
  pass "a sealed OpenBao of the first initialisation gets three shares on stdin"
else failed "sealed t=3: $out"; fi
out="$(lib_unseal '{"initialized": true, "sealed": true, "t": 1, "n": 1}')"
[[ "$out" != *unseal\ s* ]] && pass "a restore's one-share initialisation is left alone" || failed "t=1: $out"
out="$(lib_unseal '{"initialized": false, "sealed": true, "t": 0}')"
[[ "$out" != *unseal\ s* ]] && pass "an uninitialised OpenBao is left alone" || failed "uninitialised: $out"
out="$(lib_unseal '{"initialized": true, "sealed": false, "t": 3}')"
[[ "$out" != *unseal\ s* ]] && pass "an unsealed OpenBao is left alone" || failed "unsealed: $out"

# --- drill_point -----------------------------------------------------------------------------------------------------
# lib_drill <wal_max paddock> <wal_max authentik> <archived: switched|older> [<snippet>]: drill_point against stubbed
# databases (postgres switches to segment …07, authentik-postgres to …03, each archives it 5 s in the future unless
# "older") and a local target whose manifest.json was generated an hour from now; prints the SQL log, drill_at and
# set_dir. The snippet runs first (a no-op sleep).
lib_drill() {
  rm -rf "$work/w/target" "$work/w/sql.log"
  mkdir -p "$work/w/target/set1/paddock-backup"
  cat >"$work/w/target/set1/paddock-backup/manifest.json" <<JSON
{
  "generated_at": "$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)",
  "contents": {
    "pgbackrest": {
      "stanzas": [
        {
          "name": "paddock",
          "wal_max": "$1"
        },
        {
          "name": "authentik",
          "last_full": "x",
          "wal_max": "$2"
        }
      ]
    }
  }
}
JSON
  ARCHIVED="$3" lib eval "${4:-}"'
    local_target="$W/target"
    sudo() { "$@"; }
    db_sql() {
      local seg=000000010000000000000003
      [[ "$1" != postgres ]] || seg=000000010000000000000007
      printf "%s %s %s\n" "$(date +%s.%N)" "$1" "$4" >>"$W/sql.log"
      case "$4" in
        *pg_switch_wal*) echo "$seg" ;;
        *pg_stat_archiver*)
          [[ "$ARCHIVED" == switched ]] || seg=000000010000000000000002
          echo "$seg|$(($(date +%s) + 5))" ;;
      esac
    }
    drill_point
    cat "$W/sql.log"
    echo "drill_at $drill_at"
    echo "set_dir $set_dir"'
}
seg_p=000000010000000000000007 seg_a=000000010000000000000003
if out="$(lib_drill "$seg_p" "$seg_a" switched 2>&1)"; then
  at="$(date -u -d "$(sed -n 's/^drill_at //p' <<<"$out")" +%s)"
  order="$(awk '{print $2, $3, $4}' <<<"$out" | grep -E '^(postgres|authentik-postgres) select (txid_current|pg_walfile_name)' | paste -sd,)"
  early="$(awk -v at="$at" '$4 == "txid_current()" && $1 < at + 1' <<<"$out")"
  if [[ "$order" == "postgres select txid_current(),postgres select pg_walfile_name(pg_switch_wal()),authentik-postgres select txid_current(),authentik-postgres select pg_walfile_name(pg_switch_wal())" &&
    -z "$early" && "$out" == *"set_dir $work/w/target/set1/paddock-backup"* ]]; then
    pass "the drill's point precedes both databases' commits by a second; their WAL is switched after the commit"
  else failed "drill order (at $at): $out"; fi
else failed "drill_point: $out"; fi
nosleep='sleep() { :; }; '
if out="$(lib_drill 000000010000000000000006 "$seg_a" switched "$nosleep" 2>&1)"; then failed "a set without postgres' segment is taken: $out"; elif
  [[ "$out" == *"the local target holds no backup set with the WAL past"*"paddock $seg_p"* ]]; then
  pass "a mirror set that does not hold a switched segment is not taken"
else failed "older wal_max: $out"; fi
if out="$(lib_drill "$seg_p" "$seg_a" older "$nosleep" 2>&1)"; then failed "an unarchived segment passes: $out"; elif
  [[ "$out" == *"postgres archived no WAL past"*"(segment $seg_p) within 5 minutes"* ]]; then
  pass "a switched segment the archiver has not reached fails the drill"
else failed "unarchived: $out"; fi
if out="$(lib_drill 00000002000000000000000A 00000002000000000000000B switched "$nosleep" 2>&1)"; then
  pass "a set with later segments (a later timeline) is taken"
else failed "later segments: $out"; fi

# --- orphans ---------------------------------------------------------------------------------------------------------
: >"$STUB_LOG"
set +e
out="$(GITHUB_ACTIONS=true STUB_ORPHAN=fleet-backup-upload lib eval '
  smoke_logs() { :; }
  smoke_down() { :; }
  trap finish EXIT
  step "4.3 upgrade: the release'"'"'s bootstrap and orphans"
  shipped_services() { printf "%s\n" postgres paddock-api; }
  orphans
  echo "not failed"' 2>&1)"
rc=$?
set -e
if ((rc == 1)) && [[ "$out" == *"upgrade: orphaned containers after the upgrade: fleet-backup-upload"* &&
  "$out" == *"::error title=upgrade::step '4.3 upgrade: the release's bootstrap and orphans' failed"* &&
  "$out" != *"not failed"* ]] && ! grep -q 'docker rm' "$STUB_LOG"; then
  pass "an orphaned container fails the step that found it"
else failed "orphans (exit $rc): $out $(cat "$STUB_LOG")"; fi
if out="$(lib eval 'shipped_services() { printf "%s\n" postgres paddock-api; }; orphans' 2>&1)" && [[ "$out" == *"no orphaned containers"* ]]; then
  pass "without orphans the step passes"
else failed "no orphans: $out"; fi
# Fix round 7: a control plane with a local backup target holds compose.backup-targets.yaml, and its ./paddock compose
# config refuses to print anything; the orphan check reads the services from the shipped Compose files instead.
mkdir -p "$work/cpdir/scripts" "$work/cpdir/.secrets"
cp "$here/../../compose/scripts/lib.sh" "$work/cpdir/scripts/lib.sh"
printf 'PADDOCK_ENV=production\nPADDOCK_HOST=controlplane\nPADDOCK_PROJECT=paddock-cp\n' >"$work/cpdir/.env"
printf 'POSTGRES_IMAGE=postgres:19.0@sha256:aa\nAUTHENTIK_POSTGRES_IMAGE=postgres:18.7@sha256:bb\n' >"$work/cpdir/versions.env"
: >"$work/cpdir/compose.backup-targets.yaml"
: >"$STUB_LOG"
if out="$(STUB_CPDIR="$work/cpdir" lib eval '
  CP_DIR="$STUB_CPDIR" CP_OVERLAY=""
  cp_paddock() { [[ " $* " != *" config "* ]] || { echo "refusing to print the configuration" >&2; return 1; }; }
  orphans' 2>&1)" && [[ "$out" == *"no orphaned containers"* ]] &&
  grep -q "^docker compose --project-directory $work/cpdir -p paddock-cp -f $work/cpdir/compose.yaml .*config --no-interpolate --services" "$STUB_LOG"; then
  pass "with a backup targets overlay the orphans are read from the shipped Compose files"
else failed "orphans with backup targets: $out $(cat "$STUB_LOG")"; fi

# --- rollback --------------------------------------------------------------------------------------------------------
# A key-shaped test value built at run time, so no literal key sits in the repository for the secret scanner.
key="$(printf 0123456789abcdef0123456789abcdef | base64)"
# lib_rollback <cp|audit>: step 6 against stubbed hosts; prints the call and what it read on stdin.
lib_rollback() {
  KEY="$key" lib eval '
    mkdir -p "$W/seed"
    printf "%s\n" "$KEY" >"$W/seed/backup.key"
    cp_paddock() { printf "cp %s stdin=[%s]\n" "$*" "$(cat)"; }
    audit_paddock() { printf "audit %s stdin=[%s]\n" "$*" "$(cat)"; }
    rollback_host '"$1"
}
out="$(lib_rollback cp)"
if [[ "$out" == "cp rollback $work/w/prev/cp --yes stdin=[$key]" ]]; then
  pass "the control plane's rollback to a release with restore.sh gets the backup key on stdin, not on its command line"
else failed "rollback cp: $out"; fi
out="$(lib_rollback audit)"
if [[ "$out" == "audit rollback $work/w/prev/audit --yes stdin=[]" ]]; then
  pass "the audit host's rollback, which restores nothing, gets no key"
else failed "rollback audit: $out"; fi

# --- prev_supported ------------------------------------------------------------------------------------------------
# PDK-981: the job tests the consecutive path from 0.1.0-alpha.9 or newer and refuses an older previous release.
if out="$(lib prev_supported 0.1.0-alpha.8 2>&1)"; then failed "0.1.0-alpha.8 as the previous release passes: $out"; elif
  [[ "$out" == *"the previous release 0.1.0-alpha.8 is older than 0.1.0-alpha.9"* ]]; then pass "0.1.0-alpha.8 as the previous release is refused"
else failed "prev_supported 0.1.0-alpha.8: $out"; fi
for v in 0.1.0-alpha.9 0.1.0-alpha.10 0.1.0-alpha.18 0.1.0 0.2.0-alpha.1; do
  if out="$(lib prev_supported "$v" 2>&1)"; then pass "$v as the previous release is accepted"; else failed "prev_supported $v: $out"; fi
done

# --- upgrade_hosts ---------------------------------------------------------------------------------------------------
# The upgrade again after the rollback (step 8): the same candidate directories, the previous release's as <old dir>,
# the root token for bootstrap openbao, and the step names and log phase of that run. The object store is snapshotted
# before the upgrade and asserted after it (PDK-1054b): the upgrade's own --add-missing, then a second run that changes
# nothing; the job runs no full bucket bootstrap and no ./paddock up of its own, which would hide a broken upgrade path.
# The broker's permissions are asserted after both hosts' upgrade and before anything of the job's own (PDK-1017); the
# stub replaces assert-broker.sh, which assert-broker_test.sh covers.
mkdir -p "$work/ci-stubs"
printf '#!/usr/bin/env bash\necho "assert-broker $*"\n' >"$work/ci-stubs/assert-broker.sh"
chmod +x "$work/ci-stubs/assert-broker.sh"
export CI_STUBS="$work/ci-stubs"
out="$(lib eval '
  here="$CI_STUBS"
  printf "{\"root_token\": \"s.root\"}" >"$W/init.json"
  start_unsealer() { :; }
  use_prev
  cp_paddock() { printf "cp %s %s token=%s\n" "$CP_DIR" "$*" "${BAO_TOKEN:-}"; }
  audit_paddock() { printf "audit %s %s\n" "$AUDIT_DIR" "$*"; }
  buckets() { printf "buckets %s\n" "$*"; }
  orphans() { echo orphans; }
  upgrade_hosts 8 upgrade-again
  echo "phase=$phase"' 2>&1)"
b="$work/w/buckets-upgrade-again"
order="*8.1 upgrade-again: control plane*buckets $work/w/prev/cp plant*buckets $work/w/prev/cp snapshot $b/before*"
order+="cp $work/w/cand/cp upgrade $work/w/prev/cp --yes token=s.root*"
order+="8.2 upgrade-again: audit host*audit $work/w/cand/audit upgrade $work/w/prev/audit --yes*assert-broker paddock-cp*"
order+="8.3 upgrade-again: the upgrade's bucket bootstrap and orphans*"
order+="buckets $work/w/cand/cp upgraded $b/before $b/after*"
order+="cp $work/w/cand/cp bootstrap buckets --add-missing token=*buckets $work/w/cand/cp unchanged $b/after $b/again*"
order+="orphans*phase=upgrade-again*"
# shellcheck disable=SC2053
if [[ "$out" == $order ]]; then
  pass "the upgrade again runs from the previous release's directories into the candidate's"
else failed "upgrade_hosts: $out"; fi
if grep -Eq '^cp [^ ]+ (bootstrap buckets token=|up )' <<<"$out"; then
  failed "the job runs a full bucket bootstrap or ./paddock up of its own after the upgrade: $out"
else pass "the job runs no full bucket bootstrap and no ./paddock up of its own after the upgrade"; fi
# The helper hands the control plane's project and stdin /dev/null to assert-buckets.sh.
out="$(lib eval '
  here="$W/fake"
  mkdir -p "$here"
  printf "#!/usr/bin/env bash\nprintf \"args=%%s stdin=[%%s]\\\\n\" \"\$*\" \"\$(cat)\"\n" >"$here/assert-buckets.sh"
  chmod +x "$here/assert-buckets.sh"
  echo typed | buckets /b snapshot /s' 2>&1)"
if [[ "$out" == "args=paddock-cp /b snapshot /s stdin=[]" ]]; then
  pass "buckets runs assert-buckets.sh on paddock-cp without stdin"
else failed "buckets: $out"; fi

# --- seq_high_water_carried ------------------------------------------------------------------------------------------
# Step 8.4 (PDK-980): the candidate's high-water file holds at least the previous release's value read before step 8.
mkdir -p "$work/w/prev/cp/bundle-seq" "$work/w/cand/cp/bundle-seq"
echo 3000005 >"$work/w/prev/cp/bundle-seq/high-water"
echo 3000007 >"$work/w/cand/cp/bundle-seq/high-water"
if out="$(lib eval 'seq_high_water_carried "$(prev_high_water)"' 2>&1)" && [[ "$out" == *"candidate 3000007, previous 3000005"* ]]; then
  pass "a candidate high-water file at or above the previous release's passes"
else failed "seq_high_water_carried, carried: $out"; fi
echo 2000003 >"$work/w/cand/cp/bundle-seq/high-water"
if out="$(lib eval 'seq_high_water_carried 3000005' 2>&1)"; then failed "a lower candidate high-water file passes: $out"; elif
  [[ "$out" == *"holds '2000003', below the previous release's 3000005"* ]]; then pass "a lower candidate high-water file fails"
else failed "seq_high_water_carried, lower: $out"; fi
rm "$work/w/cand/cp/bundle-seq/high-water"
if out="$(lib eval 'seq_high_water_carried 3000005' 2>&1)"; then failed "a missing candidate high-water file passes: $out"; else
  pass "a missing candidate high-water file fails"
fi
rm "$work/w/prev/cp/bundle-seq/high-water"
if out="$(lib eval 'seq_high_water_carried "$(prev_high_water)"' 2>&1)" && [[ "$out" == *"no high-water file in the previous"* ]]; then
  pass "without a previous high-water file there is nothing to carry"
else failed "seq_high_water_carried, no previous file: $out"; fi

# --- ladder_key_generated -------------------------------------------------------------------------------------------
# Steps 5 and 9 (ADR 0065, plan M4c.2 decision 22): the upgrade created the ladder key; the output never holds it.
mkdir -p "$work/w/prev/cp/.secrets" "$work/w/cand/cp/.secrets"
key="$work/w/cand/cp/.secrets/time_ticket_ladder_key"
token="AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE"
printf '%s\n' "$token" >"$key"
chmod 644 "$key"
if out="$(lib ladder_key_generated 2>&1)" && [[ "$out" == *"ladder key generated"* && "$out" != *"$token"* ]]; then
  pass "a 43-character key with mode 644 and none before passes"
else failed "ladder_key_generated, valid: $out"; fi
chmod 600 "$key"
if out="$(lib ladder_key_generated 2>&1)"; then failed "mode 600 passes: $out"; elif [[ "$out" == *"mode 600"* && "$out" != *"$token"* ]]; then
  pass "mode 600 fails"
else failed "ladder_key_generated, mode: $out"; fi
chmod 644 "$key"
printf '%sx\n' "$token" >"$key"
if out="$(lib ladder_key_generated 2>&1)"; then failed "44 characters pass: $out"; elif [[ "$out" != *"$token"* ]]; then
  pass "44 characters fail without printing the key"
else failed "ladder_key_generated, 44 characters: $out"; fi
printf '%s\n' "$token" >"$key"
cp -p "$key" "$work/w/prev/cp/.secrets/time_ticket_ladder_key"
if out="$(lib ladder_key_generated 2>&1)" && [[ "$out" == *"ladder key kept"* && "$out" != *"$token"* ]]; then
  pass "the previous release's key kept unchanged passes"
else failed "ladder_key_generated, kept: $out"; fi
printf '%s\n' "${token%E}F" >"$work/w/prev/cp/.secrets/time_ticket_ladder_key"
if out="$(lib ladder_key_generated 2>&1)"; then failed "a replaced key passes: $out"; elif [[ "$out" == *"replaced"* && "$out" != *"$token"* ]]; then
  pass "a key that differs from the previous release's fails without printing it"
else failed "ladder_key_generated, replaced: $out"; fi
rm "$work/w/prev/cp/.secrets/time_ticket_ladder_key" "$key"
if out="$(lib ladder_key_generated 2>&1)"; then failed "a missing key passes: $out"; else pass "a missing key fails"; fi

# --- config_secrets_key_present -------------------------------------------------------------------------------------
# Steps 5 and 9 (PDK-1186): ./paddock check --online with the root token reports the config-secrets item as PASS.
printf '{"root_token": "s.fixture-root"}\n' >"$work/w/init.json"
lib_cs() {
  CHECK_TEXT="$1" lib eval 'cp_paddock() { [[ "$BAO_TOKEN" == s.fixture-root && "$*" == "check --online" ]] || return 3; printf "%s\n" "$CHECK_TEXT"; return 1; }; config_secrets_key_present'
}
if out="$(lib_cs 'FAIL  postgres: something else
PASS  openbao: transit key config-secrets and its policies' 2>&1)" && [[ "$out" == *"present"* && "$out" != *fixture-root* ]]; then
  pass "a PASS line of the item passes, whatever the other items say"
else failed "config_secrets_key_present, PASS: $out"; fi
if out="$(lib_cs 'FAIL  openbao: transit key config-secrets and its policies
      - the key does not exist' 2>&1)"; then failed "a FAIL of the item passes: $out"; elif [[ "$out" == *"does not exist"* && "$out" != *fixture-root* ]]; then
  pass "a FAIL of the item fails and names the problem"
else failed "config_secrets_key_present, FAIL: $out"; fi
if out="$(lib_cs 'WARN  openbao: transit key config-secrets and its policies' 2>&1)"; then failed "a WARN of the item passes: $out"; else
  pass "a WARN of the item fails"
fi
if out="$(lib_cs 'PASS  postgres: connection budget' 2>&1)"; then failed "a check without the item passes: $out"; else
  pass "a check without the item fails"
fi
rm "$work/w/init.json"

# --- old_agent_warned -----------------------------------------------------------------------------------------------
# Steps 5 and 9 (PDK-1192): the previous release's device must have one agent_too_old warning per network profile; the
# helper runs the probe's network-warnings against the seed and fails with the probe's verdict.
mkdir -p "$work/w/seed"
if out="$(lib eval 'probe_env() { shift; [[ "$*" == "network-warnings --state $W/seed --agent-version 0.1.0-alpha.12" ]]; }; UPGRADEPROBE=x; prev_version=0.1.0-alpha.12; old_agent_warned' 2>&1)"; then
  pass "the old agent's warnings are probed in the seed's state"
else failed "old_agent_warned: $out"; fi
if out="$(lib eval 'probe_env() { return 1; }; UPGRADEPROBE=x; prev_version=0.1.0-alpha.12; old_agent_warned' 2>&1)"; then failed "a failing probe passes: $out"; else
  pass "a missing agent_too_old warning fails"
fi
if out="$(lib eval 'probe_env() { return 1; }; UPGRADEPROBE=x; prev_version=0.1.0-alpha.13; old_agent_warned' 2>&1)" &&
  [[ "$out" == *"skipped: previous release already ships network profiles"* ]]; then
  pass "a previous release from alpha.13 skips the old-agent warnings and says so"
else failed "alpha.13 not skipped: $out"; fi
for v in 0.1.0-alpha.9 0.1.0-alpha.12; do
  if lib prev_lacks_network "$v"; then pass "$v lacks the network section"; else failed "$v: network assumed"; fi
done
for v in 0.1.0-alpha.13 0.1.0-alpha.14 0.1.0; do
  if lib prev_lacks_network "$v"; then failed "$v: lack assumed"; else pass "$v ships network profiles"; fi
done

# --- compiler_acl_current -------------------------------------------------------------------------------------------
# lib_acl <reply>: the three probes against a stubbed Valkey that answers <reply> to every command.
lib_acl() {
  REPLY_TEXT="$1" lib eval 'cp_paddock() { printf "%s" "$REPLY_TEXT"; [[ "$REPLY_TEXT" != *NOPERM* ]]; }; compiler_acl_current'
}
if out="$(lib_acl '' 2>&1)" && [[ "$out" == *"valkey ACL of the candidate in effect"* ]]; then
  pass "empty replies to the compiler and worker probes pass"
else failed "compiler_acl_current, empty: $out"; fi
if out="$(lib_acl '(nil)' 2>&1)" && [[ "$out" == *"valkey ACL of the candidate in effect"* ]]; then
  pass "a nil reply passes"
else failed "compiler_acl_current, nil: $out"; fi
if out="$(lib_acl "(error) NOPERM User compiler has no permissions to run the 'hget' command" 2>&1)"; then
  failed "a NOPERM reply passes: $out"
elif [[ "$out" == *"still enforces the previous release's ACL"* && "$out" == *NOPERM* ]]; then pass "a NOPERM reply fails"
else failed "compiler_acl_current, NOPERM: $out"; fi

# --- failure report ----------------------------------------------------------------------------------------------------
: >"$STUB_LOG"
set +e
out="$(GITHUB_ACTIONS=true lib eval '
  smoke_logs() { echo "logs $1"; }
  smoke_down() { echo down; }
  trap finish EXIT
  step "5.2 probes: the seeded set"
  fail "GET /api/v1/managed-files/x: HTTP 404"' 2>&1)"
rc=$?
set -e
if ((rc == 1)) && [[ "$out" == *"upgrade: GET /api/v1/managed-files/x: HTTP 404"* &&
  "$out" == *"upgrade: step '5.2 probes: the seeded set' failed"* &&
  "$out" == *"::error title=upgrade::step '5.2 probes: the seeded set' failed"* && "$out" == *"logs -prev"* &&
  "$out" == *down* && "$out" == *"upgrade: failed after"* ]]; then
  pass "a failing probe names its step, annotates it, collects the logs and takes everything down"
else failed "failure report (exit $rc): $out $(cat "$STUB_LOG")"; fi

# --- an interrupted run (the workflow's timeout sends TERM) ----------------------------------------------------------
: >"$STUB_LOG"
set +e
out="$(lib eval '
  smoke_logs() { echo "logs $1"; }
  smoke_down() { echo down; }
  install_traps
  step "6 restore drill: backup"
  kill -TERM "$BASHPID"
  echo "not interrupted"' 2>&1)"
rc=$?
set -e
if ((rc == 143)) && [[ "$out" == *"upgrade: step '6 restore drill: backup' failed"* && "$out" == *"logs -prev"* &&
  "$out" == *down* && "$out" == *"upgrade: failed after"* && "$out" != *"not interrupted"* ]]; then
  pass "a TERM fails the run through finish, which names the step and collects the logs"
else failed "TERM (exit $rc): $out"; fi

# --- target_identity (plan M23 amendment 2026-12-16 c, decision 23; review 5, M1) -------------------------------------
# The target still holds the earlier set's manifest with the right installation_id while the mirror of the new backup
# has not run: only a LAST SUCCESS of the Paddock database at or after the time before the run counts.
mkdir -p "$work/tgt/ci/paddock-backup"
printf '{\n  "installation_id": "6f1c2d3e-4a5b-5c6d-8e7f-0a1b2c3d4e5f"\n}\n' >"$work/tgt/ci/paddock-backup/manifest.json"
# run_ident runs in the shell that sourced upgrade.sh: its stubs replace the library's sudo, sleep and cp_paddock.
# shellcheck disable=SC2317,SC2329 # the stubs are called by target_identity
ci_stubs() {
  sudo() { "$@"; }
  sleep() { :; }
  cp_paddock() {
    if [[ "$*" == "backup now "* ]]; then
      # As the real one: a line per requested run and its outcome on stdout.
      printf 'requested postgres 01a27b3c-0000-7000-8000-000000000001\nrequested authentik 01a27b3c-0000-7000-8000-000000000002\npostgres succeeded\nauthentik succeeded\n'
      return 0
    fi
    printf 'TARGET    TYPE   ENABLED  HOST STATE  KIND      LAST SUCCESS          ERROR  ERROR AT\n'
    printf 'ci-local  local  true     mounted     postgres  %s  %s  -\n' "$STUB_LAST" "$STUB_ERR"
  }
  local_target="$STUB_TGT"
}
run_ident() {
  ci_stubs
  target_identity "$@"
}
ident() { # ident <last success of ci-local's postgres row> <error> <arguments of target_identity…>
  local last="$1" err="$2"
  shift 2
  STUB_LAST="$last" STUB_ERR="$err" STUB_TGT="$work/tgt" lib run_ident "$@"
}
ci_id=6f1c2d3e-4a5b-5c6d-8e7f-0a1b2c3d4e5f
if out="$(ident 2026-12-16T10:00:00Z - 2026-12-16T11:00:00Z "$ci_id" 2>&1)"; then
  failed "a mirror older than the backup passed: $out"
elif [[ "$out" == *"no mirror of a backup after 2026-12-16T11:00:00Z"* ]]; then pass "an older mirror does not count, and the failure says so"; else
  failed "older mirror: $out"
fi
if out="$(ident 2026-12-16T11:00:05Z - 2026-12-16T11:00:00Z "$ci_id" 2>&1)" && [[ "$out" == "$ci_id" ]]; then
  pass "a mirror after the backup with the same installation_id passes"
else failed "newer mirror: $out"; fi
if out="$(ident 2026-12-16T11:00:05Z - 2026-12-16T11:00:00Z 00000000-0000-5000-8000-000000000000 2>&1)"; then
  failed "another installation_id passed: $out"
else pass "another installation_id fails"; fi
if out="$(ident 2026-12-16T11:00:05Z foreign_set 2026-12-16T11:00:00Z "$ci_id" 2>&1)"; then
  failed "a target error passed: $out"
elif [[ "$out" == *"error foreign_set"* ]]; then pass "a target error fails and is named"; else failed "target error: $out"; fi

# Fix round 8: backup_and_mirror's stdout is the installation_id alone, which step 2.1 captures and 4.4, 7.4 and 8.5
# compare; backup now's own lines (the stub prints them as the real one does) go to stderr.
# shellcheck disable=SC2317,SC2329 # date is called by backup_and_mirror
run_bam() {
  ci_stubs
  date() { echo 2026-12-16T11:00:00Z; }
  backup_and_mirror "$@"
}
bam() { STUB_LAST=2026-12-16T11:00:05Z STUB_ERR=- STUB_TGT="$work/tgt" lib run_bam "$@" 2>/dev/null; }
if got="$(bam ci-previous "")" && [[ "$got" == "$ci_id" ]]; then pass "backup_and_mirror prints the installation_id alone"; else
  failed "backup_and_mirror printed: $got"
fi
if got="$(bam ci-upgraded "$ci_id")" && [[ "$got" == "$ci_id" ]]; then pass "its id compares with the captured one"; else
  failed "backup_and_mirror with want: $got"
fi

# --- the backup schema history (PDK-1197) ---------------------------------------------------------------------------
# run_hist runs in the shell that sourced upgrade.sh: cp_paddock answers `backup manifest` with STUB_MANIFEST (or, with
# --at, STUB_MANIFEST_AT) and `migrate --version` with STUB_VERSION, and counts the manifest reads in STUB_READS.
# shellcheck disable=SC2317,SC2329 # the stubs are called by the helpers
run_hist() {
  sleep() { :; }
  cp_paddock() {
    case "$*" in
      *" paddock-backup backup manifest --at "*" /backup-repo")
        printf '%b\n' "$STUB_MANIFEST_AT"
        return "${STUB_AT_EXIT:-0}"
        ;;
      *" paddock-backup backup manifest /backup-repo")
        echo read >>"$STUB_READS"
        printf '%b\n' "$STUB_MANIFEST"
        return "${STUB_EXIT:-0}"
        ;;
      *" paddock-backup migrate --version") printf '%b\n' "$STUB_VERSION" ;;
      *) return 9 ;;
    esac
  }
  "$@"
}
hist() { STUB_READS="$work/reads" WAIT_TIMEOUT=10 lib run_hist "$@"; }
head_lines='installation_id=x\ngenerated_at=2026-12-17T10:00:00Z\nstanzas=authentik,paddock'
if out="$(STUB_MANIFEST_AT="$head_lines\nschema.audit=40\nschema.paddock=166\nschema.exact=true" hist schema_at_is 2026-12-17T09:00:00Z 166 2>&1)" &&
  [[ "$out" == *"schema paddock=166, exact"* ]]; then
  pass "schema_at_is passes on the version and schema.exact=true"
else failed "schema_at_is, both lines: $out"; fi
if out="$(STUB_MANIFEST_AT="$head_lines\nschema.paddock=164\nschema.exact=true" hist schema_at_is 2026-12-17T09:00:00Z 166 2>&1)"; then
  failed "schema_at_is passes on another version: $out"
elif [[ "$out" == *"does not report schema.paddock=166"* && "$out" == *"schema.paddock=164"* ]]; then
  pass "schema_at_is fails on another version and shows what it read"
else failed "schema_at_is, other version: $out"; fi
if out="$(STUB_MANIFEST_AT="$head_lines\nschema.paddock=166\nschema.exact=false" hist schema_at_is 2026-12-17T09:00:00Z 166 2>&1)"; then
  failed "schema_at_is passes on schema.exact=false: $out"
else pass "schema_at_is fails on schema.exact=false"; fi
if out="$(STUB_MANIFEST_AT="$head_lines\nschema.paddock=166" hist schema_at_is 2026-12-17T09:00:00Z 166 2>&1)"; then
  failed "schema_at_is passes without schema.exact: $out"
else pass "schema_at_is fails without schema.exact"; fi
if out="$(STUB_MANIFEST_AT="$head_lines\nschema.paddock=1660\nschema.exact=true" hist schema_at_is 2026-12-17T09:00:00Z 166 2>&1)"; then
  failed "schema_at_is passes on a version with the wanted one as a prefix: $out"
else pass "schema_at_is compares whole lines"; fi
if out="$(STUB_MANIFEST_AT="$head_lines" hist schema_at_is 2026-12-17T09:00:00Z 166 2>&1)"; then
  failed "schema_at_is passes without a schema line: $out"
elif [[ "$out" == *"printed no schema. line"* ]]; then pass "schema_at_is names a manifest without a schema line"; else
  failed "schema_at_is, no schema line: $out"
fi
if out="$(STUB_MANIFEST_AT='refused: the point is outside the set' STUB_AT_EXIT=1 hist schema_at_is 2026-12-17T09:00:00Z 166 2>&1)"; then
  failed "schema_at_is passes on a failed read: $out"
elif [[ "$out" == *"backup manifest --at 2026-12-17T09:00:00Z failed"* && "$out" == *"outside the set"* ]]; then
  pass "schema_at_is names a failed read and its output"
else failed "schema_at_is, failed read: $out"; fi

rm -f "$work/reads"
if out="$(STUB_MANIFEST="$head_lines\nschema.audit=40\nschema.paddock=164" hist newest_schema_is 166 2>&1)"; then
  failed "newest_schema_is passes on another newest schema: $out"
elif [[ "$out" == *"not paddock=166 within 10 s"* && "$out" == *"schema.paddock=164"* ]] && (($(wc -l <"$work/reads") == 2)); then
  pass "newest_schema_is fails after the timeout with the last output"
else failed "newest_schema_is, timeout ($(wc -l <"$work/reads" 2>/dev/null) reads): $out"; fi
if out="$(STUB_MANIFEST="$head_lines\nschema.paddock=166" STUB_EXIT=1 hist newest_schema_is 166 2>&1)"; then
  failed "newest_schema_is passes on a failed read that printed the schema: $out"
elif [[ "$out" == *"not paddock=166 within 10 s; last read (exit 1)"* && "$out" == *"schema.paddock=166"* ]]; then
  pass "newest_schema_is does not count a failed read, and shows its exit and output"
else failed "newest_schema_is, failed read: $out"; fi
if out="$(STUB_MANIFEST="$head_lines\nschema.paddock=166" hist newest_schema_is 166 2>&1)" && [[ "$out" == *"newest schema paddock=166"* ]]; then
  pass "newest_schema_is passes once the manifest holds the schema"
else failed "newest_schema_is, present: $out"; fi

if out="$(STUB_VERSION='paddock 166\naudit 40' hist bundle_schema 2>&1)" && [[ "$out" == 166 ]]; then
  pass "bundle_schema prints the Paddock schema alone"
else failed "bundle_schema: $out"; fi
if out="$(STUB_VERSION='audit 40' hist bundle_schema 2>&1)"; then failed "bundle_schema passes without a paddock line: $out"
elif [[ "$out" == *"named no Paddock schema"* ]]; then pass "bundle_schema fails without a paddock <n> line"; else
  failed "bundle_schema, no line: $out"
fi

((failures == 0)) || { echo "upgrade-ci: $failures check(s) failed" >&2; exit 1; }
echo "upgrade-ci: all checks passed"
