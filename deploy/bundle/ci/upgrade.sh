#!/usr/bin/env bash
# The upgrade job (plan M16 decisions 10–12, ADR 0047 decision 5): N → N+1 upgrades, restores and rolls back, on one
# machine with the two Compose projects of smoke.sh (paddock-cp, paddock-audit).
#   upgrade.sh <previous tarball> <candidate tarball> --prev-agent-artifacts <dir> [--agent-artifacts <dir>]
#              [--work <dir>]
# The steps, each named in the log and on failure:
#    1  the previous release installed as smoke.sh does, with its agent artifacts (re-signed with throwaway keys);
#    2  seeded (seed.sh) with a device of the previous release's devicesim package (upgradesim built from the previous
#       tag's checkout);
#    3  ./paddock upgrade-check on both hosts: no FAIL, no WARN but the known ones;
#    4  the previous release's object store given the obsolete paddock-escrow-read beside the api's grant and two
#       escrowed header versions (assert-buckets.sh plant), then ./paddock upgrade --yes on the control plane, then on
#       the audit host; its step broker (before up) gave the audit writer and the worker exactly the permissions of
#       this tree's definitions, without a broker restart, so that the new worker became healthy in up
#       (assert-broker.sh); its bucket bootstrap (--add-missing) added the users of organization deletion and changed
#       nothing else but removing paddock-escrow-read, and a second run of it changes nothing (snapshots of
#       assert-buckets.sh, checksums only);
#    5  probes: the hosts, the hardening, every seeded object with its ID, the audit count, the chain verification, the
#       API token, the escrowed password revealed with a step-up, the old device's check-in and events, its agent_too_old
#       warnings for a CA certificate, a Wi-Fi and a WireGuard profile without a secret (M22 decision 104), a new device;
#       5.5 the candidate's backup role recorded its schema as the set's newest (plan M19 amendment 2026-12-15 a);
#    6  ./paddock rollback --yes on the control plane (the backup key on stdin), then on the audit host (the
#       candidate's audit writer reads what the previous control plane sends, never the other way round);
#    7  probes on the previous release: the pre-upgrade set; 7.3 the backup schema history read with the previous
#       release's bundle after a backup of its own: the rollback point reports the previous schema, the point at
#       which the candidate ran the candidate's, both exact, and the previous schema is the newest;
#       After a candidate that moves POSTGRES_IMAGE to the next major (plan M23 decision 15): 4.4 both Paddock clusters
#       on it and Authentik's on its pin, 7.4 the previous release on the kept clusters with the new major's
#       rolled-back directory and one backup of its own, 8.5 the new major again beside that directory; in 4.4, 7.4
#       and 8.5 the local backup target of step 2.1 mirrors without an error and keeps its installation_id.
#    8  ./paddock upgrade --yes again from the same directories: after a rollback it starts again at the check, copies
#       .env and .secrets/ again, carries the raised high-water file into the bundle-seq/ its release handed to uid 999
#       (PDK-980) and takes its own pre-upgrade backup (rollback.sh); the object store is planted again (the rollback
#       restores no RustFS user or policy) and the bucket bootstrap is asserted as in step 4;
#    9  the probes of step 5 on the release upgraded again; 9.5 the backup schema history read with the candidate's
#       bundle: the points of 7.3 report the same, the point after the rollback the previous schema, and the
#       candidate's schema is the newest again;
#   10  restore drill, backup: a confirmed backup key, the local target, ./paddock backup now --label ci --wait;
#   11  restore drill, loss and restore: ./paddock down --volumes, ./paddock secrets, ./paddock restore --from --at;
#   12  probes again.
# The rollback comes before the drill, as an operator rolls back right after an upgrade and not after a disaster
# restore: the drill's restore replaces the local backup repository and with it the pre-upgrade set a rollback
# restores (PDK-973).
# The job tests the consecutive path from the previous release (0.1.0-alpha.9 or newer); 0.1.0-alpha.8-specific legacy
# steps are no longer exercised, because 0.1.0-alpha.8 operators upgrade through 0.1.0-alpha.9 (ADR 0047 decision 1;
# PDK-981), and an older previous release is refused. A background unsealer gives OpenBao the shares of step 1 whenever it is sealed with
# the threshold 3 of that initialisation; it never touches an OpenBao with another seal configuration.
# Exit 0: every step passed; 1: a step failed (named on stderr, and as a GitHub annotation); 2: usage. Needs what
# smoke.sh needs, plus git with the previous tag and sudo (the local backup target below /srv/paddock-backup).
# Environment: WAIT_TIMEOUT (default 900 s per wait); UPGRADE_CANDIDATE_UNRELEASED=1 for a candidate built from a tree
# (its images are local, its release notes unwritten; check_upgrade); UPGRADE_SKIP_REVEAL=1 skips the escrow reveal while the job is
# being brought up (decisions-alpha9 item 53: on and green before a release tag). The Compose logs of both projects
# (each phase) end up in <work>/logs/.
# shellcheck source-path=SCRIPTDIR
set -euo pipefail

usage() {
  echo "usage: upgrade.sh <previous tarball> <candidate tarball> --prev-agent-artifacts <dir> [--agent-artifacts <dir>] [--work <dir>]" >&2
  exit 2
}

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
prev_tarball="${1:-}" cand_tarball="${2:-}"
[[ -f "$prev_tarball" && -f "$cand_tarball" ]] || usage
shift 2
prev_artifacts='' agent_artifacts='' work=''
while (($#)); do
  case "$1" in
    --prev-agent-artifacts) prev_artifacts="${2:-}"; shift 2 || usage ;;
    --agent-artifacts) agent_artifacts="${2:-}"; shift 2 || usage ;;
    --work) work="${2:-}"; shift 2 || usage ;;
    *) usage ;;
  esac
done
[[ -d "$prev_artifacts" && (-z "$agent_artifacts" || -d "$agent_artifacts") ]] || usage
abs() { printf '%s/%s' "$(cd "$(dirname "$1")" && pwd)" "$(basename "$1")"; }
prev_tarball="$(abs "$prev_tarball")" cand_tarball="$(abs "$cand_tarball")"
W="${work:-$(mktemp -d)}"
mkdir -p "$W"
W="$(cd "$W" && pwd)"
export PADDOCK_CI_DIR="$here" WAIT_TIMEOUT="${WAIT_TIMEOUT:-900}"
started=$SECONDS
ci_overlay="$here/compose.ci.yaml"
SMOKE_NAME=upgrade CP_DIR="$W/prev/cp" AUDIT_DIR="$W/prev/audit" CP_OVERLAY="$ci_overlay"
# shellcheck source=lib-smoke.sh
. "$here/lib-smoke.sh"
UPGRADE_LIB_ONLY="${UPGRADE_LIB_ONLY:-}"

phase=prev              # whose Compose logs the next collection names
export UPGRADEPROBE="$W/bin/upgradeprobe"
probe_env() {
  PADDOCK_SECRETS_DIR="$CP_DIR/.secrets" PADDOCK_TEST_ADMIN_URL=https://admin.paddock.localhost \
    PADDOCK_TEST_AUTH_URL=https://auth.paddock.localhost "$@"
}

# use_prev / use_cand: the bundle directories that cp_paddock and audit_paddock run in; both name the same projects.
use_prev() { CP_DIR="$W/prev/cp" AUDIT_DIR="$W/prev/audit"; }
use_cand() { CP_DIR="$W/cand/cp" AUDIT_DIR="$W/cand/audit"; }

annotate() { [[ -z "${GITHUB_ACTIONS:-}" ]] || echo "::$1 title=upgrade::$2"; }

# --- the unsealer ----------------------------------------------------------------------------------------------------

# unsealer: every 3 s, while <W>/unsealer.run exists, the three shares of <W>/init.json to an OpenBao that reports
# initialised, sealed and threshold 3. A restore's temporary one-share initialisation (threshold 1) is left alone.
unsealer() {
  local status shares share
  smoke_unseal_shares shares
  while [[ -f "$W/unsealer.run" ]]; do
    status="$(cp_paddock bao status -format=json </dev/null 2>/dev/null || true)"
    if grep -q '"initialized": *true' <<<"$status" && grep -q '"sealed": *true' <<<"$status" &&
      grep -Eq '"t": *3[,}[:space:]]' <<<"$status"; then
      echo "unsealer: OpenBao is sealed; giving it the shares of the first initialisation"
      for share in "${shares[@]}"; do printf '%s' "$share" | cp_paddock bao write sys/unseal key=- >/dev/null 2>&1 || true; done
    fi
    sleep 3
  done
}
unsealer_pid=
start_unsealer() {
  : >"$W/unsealer.run"
  (CP_DIR="$CP_DIR" CP_OVERLAY="$CP_OVERLAY" unsealer >>"$W/logs/unsealer.log" 2>&1) &
  unsealer_pid=$!
}
stop_unsealer() {
  rm -f "$W/unsealer.run"
  [[ -z "$unsealer_pid" ]] || wait "$unsealer_pid" 2>/dev/null || true
  unsealer_pid=
}

# --- teardown --------------------------------------------------------------------------------------------------------

finish() {
  local rc=$?
  set +e
  stop_unsealer
  if ((rc != 0)); then
    echo "upgrade: step '$current' failed" >&2
    annotate error "step '$current' failed (logs: the artifact upgrade-logs)"
  fi
  smoke_logs "-$phase"
  [[ ! -f "$W/prev/cp/.env" ]] || (use_prev && smoke_logs "-prev-dir")
  smoke_down
  [[ ! -d "$W/prev-src" ]] || git -C "$repo" worktree remove --force "$W/prev-src" >/dev/null 2>&1
  echo "upgrade: $( ((rc == 0)) && echo passed || echo failed) after $((SECONDS - started)) s (logs: $W/logs/)"
  exit "$rc"
}

# --- step helpers ----------------------------------------------------------------------------------------------------

# check_upgrade <json>: no FAIL; a WARN only for the item every run shows (custodians unseal OpenBao), for release
# notes whose Upgrade line announces manual steps (`Upgrade: from <release>: steps: …`, by design for a release that
# needs them; a missing Upgrade line still fails a published release) and, for a candidate built from a tree that is
# no published release (UPGRADE_CANDIDATE_UNRELEASED=1: a pull request, main), the items that judge a published
# release: its notes and its images in the registry. Output without a single item (empty, not JSON) fails: a check
# that inspected nothing must not pass.
check_upgrade() {
  local json="$1" allowed=("openbao unseal path") name status bad=() items=0
  if [[ "${UPGRADE_CANDIDATE_UNRELEASED:-}" == 1 ]]; then allowed+=("release notes" "images pullable" "disk"); fi
  if grep -qE '"name":"release notes","status":"WARN","detail":"Upgrade: from [^":]+: steps: ' <<<"$json"; then
    allowed+=("release notes")
  fi
  while IFS=$'\t' read -r name status; do
    items=$((items + 1))
    case "$status" in
      FAIL) bad+=("FAIL $name") ;;
      WARN) grep -qxF "$name" <<<"$(printf '%s\n' "${allowed[@]}")" || bad+=("WARN $name") ;;
    esac
  done < <(grep -o '"name":"[^"]*","status":"[A-Z]*"' <<<"$json" | sed 's/"name":"\([^"]*\)","status":"\([A-Z]*\)"/\1\t\2/')
  ((items > 0)) || fail "upgrade-check: no item in its output"
  ((${#bad[@]} == 0)) || fail "upgrade-check: ${bad[*]}"
}

# prev_artifacts_staged <dir>: the previous release's published agent files under the names smoke_agent_release
# reads (-unsigned): the published ones carry the production signature in a separate .minisig, the bytes are the same.
prev_artifacts_staged() {
  local out="$W/prev-artifacts" deb
  rm -rf "$out"
  mkdir -p "$out"
  cp "$1/paddockd_${version}_linux_amd64" "$out/paddockd_${version}_linux_amd64-unsigned"
  for deb in "$1"/*_amd64.deb; do cp "$deb" "$out/$(basename "$deb" .deb)-unsigned.deb"; done
  cp "$1"/*_amd64-unsigned.deb "$out/"
  printf '%s' "$out"
}

# orphans: containers of paddock-cp whose service the running release does not define. ./paddock upgrade removes the
# services the release retired (PDK-845: 0.1.0-alpha.8's fleet-backup-upload), so any such container fails the job.
# shipped_services: the services of the control plane's Compose file set without the rendered backup targets, by
# docker compose itself: ./paddock compose config refuses to print any configuration while compose.backup-targets.yaml
# (the SMB passwords) is in the set, and the overlay defines no service. lib.sh's BACKUP_TARGETS_OVERLAY= leaves it out;
# without interpolation no value is read or printed.
shipped_services() {
  # shellcheck disable=SC2016 # expanded by the inner shell, which sourced the bundle's lib.sh
  PADDOCK_COMPOSE_EXTRA="$CP_OVERLAY" BACKUP_TARGETS_OVERLAY='' bash -c 'set -euo pipefail
    . "$1/scripts/lib.sh"
    args=()
    while IFS= read -r f; do [[ -z "$f" ]] || args+=(-f "$f"); done < <(compose_files)
    docker compose --project-directory "$COMPOSE_DIR" -p "$PADDOCK_PROJECT" "${args[@]}" --profile "*" config --no-interpolate --services' \
    _ "$CP_DIR" </dev/null
}

orphans() {
  local services found=() svc
  services="$(shipped_services)"
  while read -r svc; do
    grep -qxF "$svc" <<<"$services" || found+=("$svc")
  done < <(docker ps -a --filter label=com.docker.compose.project=paddock-cp \
    --format '{{.Label "com.docker.compose.service"}}')
  ((${#found[@]} == 0)) || fail "orphaned containers after the upgrade: ${found[*]} (services the release does not define; PDK-845)"
  echo "no orphaned containers"
}

# prev_high_water: the previous release's high-water file, read before the upgrade again; empty without one. Its
# pre-upgrade backup may raise it after migrate-from copied it.
prev_high_water() { head -n 1 "$W/prev/cp/bundle-seq/high-water" 2>/dev/null || true; }

# seq_high_water_carried <before>: after the upgrade again, the candidate's high-water file holds at least <before>, the
# previous release's, which the rollback raised above the candidate's own; otherwise a disaster restore would raise
# the restored sequences too little (decisions-alpha9 item 68, PDK-980).
seq_high_water_carried() {
  local p="$1" c
  if [[ -z "$p" ]]; then
    echo "no high-water file in the previous release's directory"
    return 0
  fi
  c="$(head -n 1 "$W/cand/cp/bundle-seq/high-water" 2>/dev/null || true)"
  if ! [[ "$p" =~ ^[0-9]+$ && "$c" =~ ^[0-9]+$ ]] || ((10#$c < 10#$p)); then
    fail "the candidate's high-water file holds '${c:-nothing}', below the previous release's $p (PDK-980)"
  fi
  echo "high-water: candidate $c, previous $p"
}

# ladder_key_generated: after ./paddock upgrade the candidate holds the time-ticket ladder key (ADR 0065) without an
# operator step: one 43-character base64url token with mode 644. A previous release without the key (alpha.11 and
# older) gets a new one; a previous release that has it (alpha.12 and later) keeps exactly that key, since a new key
# would invalidate the time tickets devices already hold. Only the verdict is printed, never the content.
ladder_key_generated() {
  local f="$W/cand/cp/.secrets/time_ticket_ladder_key"
  [[ -f "$f" && ! -L "$f" ]] || fail "the upgrade did not create .secrets/time_ticket_ladder_key"
  [[ "$(stat -c %a "$f")" == 644 ]] || fail ".secrets/time_ticket_ladder_key has mode $(stat -c %a "$f"), want 644"
  if ! grep -qxE '[A-Za-z0-9_-]{43}' "$f" || (($(wc -l <"$f") > 1)) || [[ "$(tr -d '\n' <"$f" | wc -c)" -ne 43 ]]; then
    fail ".secrets/time_ticket_ladder_key is not a single 43-character base64url token"
  fi
  local prev="$W/prev/cp/.secrets/time_ticket_ladder_key"
  if [[ -e "$prev" ]]; then
    cmp -s "$prev" "$f" || fail "the upgrade replaced the previous release's .secrets/time_ticket_ladder_key"
    echo "time-ticket ladder key kept"
    return
  fi
  echo "time-ticket ladder key generated"
}

# config_secrets_key_present: the upgrade's step openbao created the Transit key config-secrets and its policies (plan
# M22 decision 19, PDK-1186), as ./paddock check --online reports them with the root token. Only that item decides:
# the other items of the check are the job's other probes'. The token reaches the check by the environment only.
config_secrets_key_present() {
  local out
  out="$(BAO_TOKEN="$(sed -n 's/.*"root_token": *"\([^"]*\)".*/\1/p' "$W/init.json")" cp_paddock check --online 2>&1 </dev/null)" || true
  grep -q '^PASS  openbao: transit key config-secrets and its policies' <<<"$out" ||
    fail "./paddock check --online does not report the Transit key config-secrets and its policies: $(grep -A3 'openbao: transit key config-secrets' <<<"$out" || echo 'item missing')"
  echo "config-secrets key and policies present"
}

# old_agent_warned: the device of the previous release, which the probe's CA certificate, Wi-Fi and WireGuard profiles
# (without a secret) apply to, got its bundle without the network section and one agent_too_old compile warning for
# each of them (plan M22 decision 104). The previous release's simulator decodes a bundle with its own schema, so the
# warnings are the evidence that the section was left out.
old_agent_warned() {
  if ! prev_lacks_network "$prev_version"; then
    echo "old_agent_warned skipped: previous release already ships network profiles"
    return 0
  fi
  probe_env "$UPGRADEPROBE" network-warnings --state "$W/seed" --agent-version "$prev_version"
}
# prev_lacks_network <version>: succeeds for a previous release before 0.1.0-alpha.13, whose agent gets no network
# section; from alpha.13 on the agent receives the profiles and no agent_too_old warning is due.
prev_lacks_network() {
  case "$1" in
    0.1.0-alpha.[0-9] | 0.1.0-alpha.1[0-2]) return 0 ;;
    *) return 1 ;;
  esac
}

# compiler_acl_current: the candidate's Valkey enforces its own ACL (PDK-1328a). The entrypoint renders the ACL only at
# container start, so a container that was not recreated keeps the previous release's rules and the new time-ticket
# commands fail with NOPERM. The probes touch keys that do not exist: an absent key answers nil, empty or 0, anything
# else (NOPERM, WRONGPASS) is an error. Only the verdict is printed, never a password.
compiler_acl_current() {
  local out
  valkey_probe() {
    local user="$1"
    shift
    # shellcheck disable=SC2016 # the command runs in the container's shell, where the variables expand
    out="$(cp_paddock compose exec -T valkey sh -c \
      'u="$1"; shift; REDISCLI_AUTH="$(cat "/run/secrets/valkey_${u}_password")" valkey-cli --no-auth-warning --user "$u" "$@"' \
      sh "$user" "$@" 2>&1 </dev/null)" || fail "the candidate's Valkey still enforces the previous release's ACL: $user $1 failed: $out"
    out="$(tr -d '[:space:]' <<<"$out")"
    [[ -z "$out" || "$out" == 0 || "$out" == '(nil)' || "$out" == '(emptyarray)' ]] ||
      fail "the candidate's Valkey still enforces the previous release's ACL: $user $1: $out"
  }
  valkey_probe compiler HGET tts:ci-upgrade-acl-probe issued_at
  valkey_probe compiler HKEYS tt:ci-upgrade-acl-probe:ladder
  valkey_probe worker DEL tts:ci-upgrade-acl-probe
  valkey_probe worker HKEYS tt:ci-upgrade-acl-probe:ladder
  valkey_probe worker HGETALL tts:ci-upgrade-acl-probe
  echo "valkey ACL of the candidate in effect"
}

# hosts_healthy: the probes of smoke.sh step 8 on the running release.
hosts_healthy() {
  smoke_probes
  grep -qx 'paddock-notifier healthy' <<<"$(cp_paddock ps --format '{{.Service}} {{.Health}}' </dev/null)" ||
    fail "./paddock ps does not list paddock-notifier as healthy"
}

# seeded <label> [probe options]: the seeded set through the admin API (upgradeprobe probe).
seeded() {
  local label="$1"
  shift
  probe_env "$UPGRADEPROBE" probe --state "$W/seed" --label "$label" --since pre "$@"
}
# reveal: the probe option that reveals the escrowed password, unless UPGRADE_SKIP_REVEAL=1 while the job is being
# brought up (decisions-alpha9 item 53).
reveal=(--reveal "$W/seed/device.json")
if [[ "${UPGRADE_SKIP_REVEAL:-}" == 1 ]]; then reveal=(); fi
# device_checks_in <sim> <want>: the seeded device checks in, receives a newer bundle with <want> and reports it.
device_checks_in() { probe_env "$1" checkin --state "$W/seed/device.json" --want "$2"; }

# local_target: the directory the local backup target mirrors to (step 10).
local_target=/srv/paddock-backup/ci
# backup_and_mirror <label> <want|"">: a backup run, then target_identity for it; the time is taken before the run.
# The run's own output goes to stderr (the log): callers capture stdout, which is the installation_id alone.
backup_and_mirror() {
  local since
  since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  cp_paddock backup now --label "$1" --wait </dev/null >&2
  target_identity "$since" "$2"
}

# target_identity <since> <want|"">: waits up to 3 minutes until the local target ci-local has mirrored a backup of the
# Paddock database taken after <since> (its LAST SUCCESS in ./paddock backup status; backup now --wait waits for the
# local backup only, and the target still holds the earlier manifest), shows no error and holds a manifest.json, and
# prints the manifest's installation_id; with <want>, until it is that one (plan M23 amendment 2026-12-16 c, decision
# 23: the identity of the backup set survives the major upgrade, the rollback and the second upgrade).
target_identity() {
  local since="$1" want="$2" m id="" err="" last="" status i
  for ((i = 0; i < 36; i++)); do
    m="$(sudo find "$local_target" -maxdepth 3 -name manifest.json -path '*/paddock-backup/*' 2>/dev/null | head -1 || true)"
    id=""
    if [[ -n "$m" ]]; then id="$(sudo cat "$m" | sed -n 's/.*"installation_id": *"\([^"]*\)".*/\1/p' | head -1)"; fi
    status="$(cp_paddock backup status </dev/null || true)"
    err="$(awk -F '  +' '$1 == "ci-local" && NF >= 7 && $7 != "-" { print $7; exit }' <<<"$status")"
    last="$(awk -F '  +' '$1 == "ci-local" && $5 == "postgres" { print $6; exit }' <<<"$status")"
    if [[ -n "$id" && -z "$err" && "$last" != - && ! "$last" < "$since" && (-z "$want" || "$id" == "$want") ]]; then
      echo "$id"
      return 0
    fi
    sleep 5
  done
  fail "backup target ci-local: no mirror of a backup after $since within 3 minutes (last success ${last:-none}), installation_id ${id:-none} (want ${want:-any}), error ${err:-none}"
}

# db_sql <service> <user> <database> <sql>: one statement through psql in the service's container, unaligned.
db_sql() { cp_paddock compose exec -T "$1" psql -U "$2" -d "$3" -Atc "$4" </dev/null; }

# archived_past <service> <user> <database> <segment> <epoch>: polls pg_stat_archiver every 5 s, at most 5 minutes,
# until the WAL segment <segment> and a later archive time than <epoch> are reached; sets archived_at (epoch).
archived_past() {
  local row wal at i
  for ((i = 0; i < 60; i++)); do
    row="$(db_sql "$1" "$2" "$3" "select coalesce(last_archived_wal, ''), coalesce(extract(epoch from last_archived_time)::bigint, 0) from pg_stat_archiver")" || row=''
    IFS='|' read -r wal at <<<"$row"
    [[ "$at" =~ ^[0-9]+$ ]] || at=0
    # The archiver works in segment order, so a later segment name means <segment> is archived too.
    if [[ ! "${wal:0:24}" < "$4" ]] && ((at > $5)); then
      archived_at=$at
      return 0
    fi
    sleep 5
  done
  return 1
}

# wal_max <manifest> <stanza>: the newest archived WAL segment manifest.json records for the stanza.
wal_max() {
  sudo cat "$1" | awk -v want="\"$2\"," '$1 == "\"name\":" { name = $2 } $1 == "\"wal_max\":" && name == want { gsub(/[",]/, "", $2); print $2 }'
}

# drill_point: the restore drill's point in time, as gate BS4 of test/system/backup_test.go does it. drill_at is taken
# first; a second later both databases commit and switch their WAL, because a recovery to a time ends with FATAL
# "recovery ended before configured recovery target was reached" unless a commit after that time reaches it. The wait
# ends once both databases have archived the switched segment after drill_at and a mirror set on the local target was
# generated after those archives and records the segments: a round lists the repository before it writes the
# manifest, so its time alone does not prove the segments are in it. Polled every 5 s, at most 10 minutes for the
# set. Sets drill_at and set_dir.
drill_point() {
  local at spec svc user db stanza seg last=0 want=() manifest generated i ok w
  drill_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  at="$(date -u -d "$drill_at" +%s)"
  sleep 1
  for spec in "postgres postgres paddock paddock" "authentik-postgres authentik authentik authentik"; do
    read -r svc user db stanza <<<"$spec"
    db_sql "$svc" "$user" "$db" 'select txid_current()' >/dev/null
    seg="$(db_sql "$svc" "$user" "$db" 'select pg_walfile_name(pg_switch_wal())')"
    archived_past "$svc" "$user" "$db" "$seg" "$at" ||
      fail "$svc archived no WAL past $drill_at (segment $seg) within 5 minutes"
    ((archived_at <= last)) || last=$archived_at
    want+=("$stanza $seg")
  done
  for ((i = 0; i < 120; i++)); do
    manifest="$(sudo find "$local_target" -maxdepth 3 -name manifest.json -path '*/paddock-backup/*' 2>/dev/null | head -1 || true)"
    generated="$(sudo sed -n 's/.*"generated_at": *"\([^"]*\)".*/\1/p' "${manifest:-/nonexistent}" 2>/dev/null | head -1 || true)"
    if [[ -n "$generated" ]] && (($(date -u -d "$generated" +%s) > last)); then
      ok=true
      for w in "${want[@]}"; do
        read -r stanza seg <<<"$w"
        if [[ "$(wal_max "$manifest" "$stanza")" < "$seg" ]]; then ok=false; fi
      done
      if $ok; then
        set_dir="$(dirname "$manifest")"
        return 0
      fi
    fi
    sleep 5
  done
  fail "the local target holds no backup set with the WAL past $drill_at (${want[*]}) within 10 minutes"
}

# rollback_host <cp|audit>: step 6, ./paddock rollback --yes with on stdin what an operator types, never on a command
# line. --yes answers the confirmations. The control plane's rollback to a release with scripts/restore.sh restores the
# pre-upgrade set and asks for the backup key that made it: the key of step 2. The audit host restores nothing.
rollback_host() {
  local input=/dev/null
  if [[ "$1" == cp ]]; then input="$W/seed/backup.key"; fi
  if [[ "$1" == cp ]]; then cp_paddock rollback "$W/prev/cp" --yes <"$input"; else
    audit_paddock rollback "$W/prev/audit" --yes <"$input"
  fi
}

# prev_supported <version>: fails for a previous release before 0.1.0-alpha.9: the job carries no 0.1.0-alpha.8-specific
# legacy steps (S3 backups, legacy rollback), because 0.1.0-alpha.8 operators upgrade through 0.1.0-alpha.9 (ADR 0047
# decision 1; PDK-981).
prev_supported() {
  case "$1" in
    0.1.0-alpha.[1-8]) fail "the previous release $1 is older than 0.1.0-alpha.9; the job tests the consecutive path from 0.1.0-alpha.9 or newer, and 0.1.0-alpha.8 upgrades through 0.1.0-alpha.9" ;;
  esac
}

# pg_pin_major <bundle dir> <variable>: the PostgreSQL major of a postgres pin in the bundle's versions.env.
pg_pin_major() { sed -n "s/^$2=\([^@]*\/\)\{0,1\}postgres:\([0-9][0-9]*\)\..*/\2/p" "$1/versions.env" | tail -n 1; }
# pg_running_major <cp|audit> <service> <user> <database>: the major the running server reports.
pg_running_major() {
  local out
  if [[ "$1" == cp ]]; then out="$(cp_paddock compose exec -T "$2" psql -U "$3" -d "$4" -Atc 'show server_version_num' </dev/null)"
  else out="$(audit_paddock compose exec -T "$2" psql -U "$3" -d "$4" -Atc 'show server_version_num' </dev/null)"; fi
  echo "$((10#${out:-0} / 10000))"
}
# pg_majors_are <want Paddock> <want Authentik>: the control plane's database and the audit index run the first major,
# Authentik's database the second.
pg_majors_are() {
  local got
  got="$(pg_running_major cp postgres postgres paddock) $(pg_running_major audit audit-postgres postgres paddock_audit) $(pg_running_major cp authentik-postgres authentik authentik)"
  [[ "$got" == "$1 $1 $2" ]] || fail "PostgreSQL majors (control plane, audit index, Authentik): $got, want $1 $1 $2"
}
# pg_rolled_back_kept <major>: the control plane's volume keeps the new major's rolled-back directory of the rollback.
pg_rolled_back_kept() {
  cp_paddock compose exec -T postgres sh -c "ls -d /var/lib/postgresql/$1/rolled-back-*" </dev/null ||
    fail "no $1/rolled-back-* directory in the control plane's PostgreSQL volume"
}

# buckets <bundle dir> <command…>: assert-buckets.sh on the control plane's project.
buckets() { "$here/assert-buckets.sh" paddock-cp "$@" </dev/null; }

# upgrade_hosts <n> <name>: step 4, and step 8 after the rollback: ./paddock upgrade --yes from the previous
# release's directories on the control plane, then on the audit host, then what the upgrade's bucket bootstrap did to
# the object store and the orphans. No bootstrap of the job's own runs between the upgrade and the assertions: a full
# `./paddock bootstrap buckets` sets every user and policy again and would hide a broken --add-missing (PDK-1054b).
# The second run uses the same candidate directories, as rollback.sh and docs/operations/upgrade.md tell an operator:
# their .upgrade-state records the rollback, so the upgrade starts again at the check, and migrate-from replaces the
# bundle-seq/ that the candidate's release handed to uid 999 with the previous release's raised high-water file
# (PDK-980).
upgrade_hosts() {
  step "$1.1 $2: control plane"
  phase=$2
  use_cand
  stop_unsealer
  start_unsealer
  buckets "$W/prev/cp" plant
  buckets "$W/prev/cp" snapshot "$W/buckets-$2/before"
  # BAO_TOKEN lets the upgrade run ./paddock bootstrap openbao for the new release's policies and AppRoles.
  BAO_TOKEN="$(sed -n 's/.*"root_token": *"\([^"]*\)".*/\1/p' "$W/init.json")" cp_paddock upgrade "$W/prev/cp" --yes </dev/null
  step "$1.2 $2: audit host"
  audit_paddock upgrade "$W/prev/audit" --yes </dev/null
  # After both hosts' upgrade and before anything of the job's own, so that only the upgrade's step broker can have
  # applied them.
  "$here/assert-broker.sh" paddock-cp </dev/null
  step "$1.3 $2: the upgrade's bucket bootstrap and orphans"
  buckets "$W/cand/cp" upgraded "$W/buckets-$2/before" "$W/buckets-$2/after"
  # The upgrade's buckets step again, as a rerun of ./paddock upgrade after a failure later on would run it.
  cp_paddock bootstrap buckets --add-missing </dev/null
  buckets "$W/cand/cp" unchanged "$W/buckets-$2/after" "$W/buckets-$2/again"
  orphans
}

# upgraded_probes <n> <name> <label> <touch>: step 5, and step 9 after the upgrade again: the hosts, the seeded set
# probed under <label> with the managed file rewritten to <touch>, the old device receiving <touch>, a new device of the
# candidate and, with --agent-artifacts, the candidate's agent release.
upgraded_probes() {
  step "$1.1 $2: hosts"
  hosts_healthy
  ladder_key_generated
  config_secrets_key_present
  compiler_acl_current
  smoke_hardening
  # The candidate's trust zones after the upgrade recreated every container (ADR 0051 decision 1).
  "$here/assert-segmentation.sh" paddock-cp
  step "$1.2 $2: the seeded set"
  if ((${#reveal[@]} == 0)); then
    echo "upgrade: the escrow reveal is skipped (UPGRADE_SKIP_REVEAL=1); it must run before a release tag" >&2
    annotate warning "escrow reveal skipped (UPGRADE_SKIP_REVEAL=1)"
  fi
  network_opt=()
  if prev_lacks_network "$prev_version"; then network_opt=(--network); fi
  seeded "$3" --touch "$4" "${network_opt[@]}" "${reveal[@]}"
  step "$1.3 $2: the device of v$prev_version"
  device_checks_in "$W/bin/upgradesim-prev" "$4"
  old_agent_warned
  step "$1.4 $2: a device of the candidate"
  probe_env "$W/bin/upgradesim" enroll --state "$W/seed/device-candidate.json" --hostname ci-upgrade-candidate \
    <"$W/seed/enroll.json"
  if [[ -n "$agent_artifacts" ]]; then smoke_agent_release "$agent_artifacts"; fi
}

# --- the backup schema history (plan M19 amendment 2026-12-15 a point 3, PDK-1197) -------------------------------------
# Steps 5.5, 7.3 and 9.5 read one backup set with the candidate's bundle and the previous release's: a manifest that
# release N cannot parse would make it start a new history, and the abandoned period would report the old schema.

# set_schema [<at>]: the schema.* lines of the set's manifest through the bundle of CP_DIR (use_prev / use_cand), read
# as upgrade.sh's ug_set_schema reads them; with <at>, for that point in time (also schema.exact). Exit 1 when the
# command fails, 2 when it prints no schema line.
set_schema() {
  local out at_arg=()
  if [[ -n "${1:-}" ]]; then at_arg=(--at "$1"); fi
  out="$(cp_paddock compose --profile paddock run --rm --no-deps -T -e PADDOCK_LOG_LEVEL=error paddock-backup \
    backup manifest "${at_arg[@]}" /backup-repo </dev/null)" || { printf '%s\n' "$out"; return 1; }
  grep '^schema\.' <<<"$out" || { printf '%s\n' "$out"; return 2; }
}

# bundle_schema: the Paddock schema version the bundle of CP_DIR embeds (its `migrate --version` line `paddock <n>`).
bundle_schema() {
  local out n
  out="$(cp_paddock compose --profile paddock run --rm --no-deps -T -e PADDOCK_LOG_LEVEL=error paddock-backup \
    migrate --version </dev/null)" || fail "migrate --version failed in $CP_DIR: $out"
  n="$(sed -n 's/^paddock \([0-9][0-9]*\)$/\1/p' <<<"$out" | head -n 1)"
  [[ -n "$n" ]] || fail "migrate --version in $CP_DIR named no Paddock schema: $out"
  echo "$n"
}

# newest_schema_is <n>: polls set_schema every 5 s, at most WAIT_TIMEOUT seconds, until the set's newest Paddock
# schema is <n>: the running release's backup role has written the manifest.
newest_schema_is() {
  local out="" i rc
  for ((i = 0; i < (WAIT_TIMEOUT + 4) / 5; i++)); do
    rc=0
    out="$(set_schema 2>&1)" || rc=$?
    if ((rc == 0)) && grep -qx "schema\.paddock=$1" <<<"$out"; then
      echo "backup set: newest schema paddock=$1"
      return 0
    fi
    sleep 5
  done
  fail "the backup set's newest schema is not paddock=$1 within $WAIT_TIMEOUT s; last read (exit $rc): $(tr '\n' ' ' <<<"$out")"
}

# schema_at_is <at> <n>: the set reports the Paddock schema <n> at <at>, and knows it (schema.exact=true).
schema_at_is() {
  local out rc=0
  out="$(set_schema "$1" 2>&1)" || rc=$?
  ((rc != 1)) || fail "backup manifest --at $1 failed in $CP_DIR: $(tr '\n' ' ' <<<"$out")"
  ((rc != 2)) || fail "backup manifest --at $1 in $CP_DIR printed no schema. line: $(tr '\n' ' ' <<<"$out")"
  if ! grep -qx "schema\.paddock=$2" <<<"$out" || ! grep -qx 'schema\.exact=true' <<<"$out"; then
    fail "the backup set at $1 does not report schema.paddock=$2 with schema.exact=true: $(tr '\n' ' ' <<<"$out")"
  fi
  echo "backup set at $1: schema paddock=$2, exact"
}

# install_traps: finish on every exit. A TERM (the workflow's timeout) or an INT exits non-zero through finish, which
# collects the logs; without these traps bash would run finish with the status 0 of the interrupted command and report
# a pass.
install_traps() {
  trap finish EXIT
  trap 'exit 143' TERM
  trap 'exit 130' INT
}

[[ -z "$UPGRADE_LIB_ONLY" ]] || return 0

mkdir -p "$W/logs" "$W/bin"
install_traps

# --- 1 previous release ------------------------------------------------------------------------------------------------
step "1.1 previous: extract and verify"
smoke_extract "$prev_tarball"
prev_version="$version"
prev_supported "$prev_version"
echo "previous release $prev_version"
step "1.2 previous: devicesim of v$prev_version"
git -C "$repo" worktree add --detach "$W/prev-src" "v$prev_version" >/dev/null
mkdir -p "$W/prev-src/test/acceptance/cmd/upgradesim"
cp "$repo/test/acceptance/cmd/upgradesim/main.go" "$W/prev-src/test/acceptance/cmd/upgradesim/"
(cd "$W/prev-src/test/acceptance" && GOTOOLCHAIN=auto go build -o "$W/bin/upgradesim-prev" ./cmd/upgradesim)
(cd "$repo/test/acceptance" && go build -o "$W/bin/upgradesim" ./cmd/upgradesim && go build -o "$UPGRADEPROBE" ./cmd/upgradeprobe)
step "1.3 previous: settings and secrets"
smoke_settings
smoke_secrets
step "1.4 previous: audit host"
smoke_audit_infra
step "1.5 previous: control plane"
smoke_cp_infra
step "1.6 previous: production checks"
smoke_checks
step "1.7 previous: start both hosts"
smoke_start
step "1.8 previous: probes"
hosts_healthy
smoke_agent_release "$(prev_artifacts_staged "$prev_artifacts")"
start_unsealer
prev_schema="$(bundle_schema)"

# --- 2 seed ----------------------------------------------------------------------------------------------------------
step "2 seed"
# The seeded device reports the previous release's version: devicesim's own 0.0.0-devicesim is a development build,
# which the server never treats as an old agent.
UPGRADESIM_AGENT_VERSION="$prev_version" CP_OVERLAY="$CP_OVERLAY" "$here/seed.sh" "$W" "$CP_DIR" "$W/bin/upgradesim-prev"
probe_env "$UPGRADEPROBE" backup-key --state "$W/seed" --key-out "$W/seed/backup.key"
# The local directory target of backup-key mirrors on the previous release already: its manifest's installation_id
# is the identity every later step must keep (plan M23 amendment 2026-12-16 c, decision 23).
step "2.1 seed: the local backup target mirrors on v$prev_version"
sudo install -d -m 0755 -o root -g root /srv/paddock-backup
sudo install -d -m 0750 -o 999 -g 999 "$local_target"
cp_paddock backup-target apply
cp_paddock up
ci_installation="$(backup_and_mirror ci-previous "")"
echo "backup set installation_id $ci_installation"

# --- 3 upgrade-check -------------------------------------------------------------------------------------------------
step "3 upgrade-check"
use_cand
smoke_extract "$cand_tarball"
cand_version="$version"
echo "candidate $cand_version"
for host in cp audit; do
  if [[ "$host" == cp ]]; then json="$(cp_paddock upgrade-check "$W/prev/cp" --json </dev/null)" || true; else
    json="$(audit_paddock upgrade-check "$W/prev/audit" --json </dev/null)" || true
  fi
  printf '%s: %s\n' "$host" "$json"
  check_upgrade "$json"
done

# --- 4 upgrade -------------------------------------------------------------------------------------------------------
upgrade_hosts 4 upgrade
# A candidate that moves POSTGRES_IMAGE to the next major (plan M23 decision 15): both Paddock clusters run it after
# the upgrade, Authentik's keeps its pin, and the post-upgrade backup completed before "upgrade complete" (step 7 of
# .pg-upgrade, recorded only after it).
pg_prev="$(pg_pin_major "$W/prev/cp" POSTGRES_IMAGE)" pg_cand="$(pg_pin_major "$W/cand/cp" POSTGRES_IMAGE)"
pg_authentik="$(pg_pin_major "$W/cand/cp" AUTHENTIK_POSTGRES_IMAGE)"
pg_authentik="${pg_authentik:-$pg_prev}"
if [[ "$pg_prev" != "$pg_cand" ]]; then
  step "4.4 upgrade: PostgreSQL $pg_prev → $pg_cand"
  pg_majors_are "$pg_cand" "$pg_authentik"
  if ! grep -q '^step=7 ' "$W/cand/cp/.pg-upgrade" || ! grep -q '^step=8 ' "$W/cand/cp/.pg-upgrade"; then
    fail "the control plane's .pg-upgrade records no post-upgrade backup before the end: $(cat "$W/cand/cp/.pg-upgrade" 2>&1)"
  fi
  backup_and_mirror ci-upgraded "$ci_installation" >/dev/null
fi

# --- 5 probes --------------------------------------------------------------------------------------------------------
upgraded_probes 5 probes upgraded "phase=upgraded"
step "5.5 probes: the backup role recorded the candidate's schema"
use_cand
cand_schema="$(bundle_schema)"
newest_schema_is "$cand_schema"
history_pre_at="$(sed -n 's/^at=//p' "$W/cand/cp/.upgrade-rollback" | tail -n 1)"
[[ -n "$history_pre_at" ]] || fail "the control plane's .upgrade-rollback records no at= line"
history_new_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# --- 6 rollback ------------------------------------------------------------------------------------------------------
step "6.1 rollback: control plane"
phase=rollback
rollback_host cp
step "6.2 rollback: audit host"
rollback_host audit

# --- 7 probes on the previous release --------------------------------------------------------------------------------
step "7.1 previous again: hosts"
use_prev
hosts_healthy
step "7.2 previous again: the pre-upgrade set and the device"
seeded rolled-back "${reveal[@]}"
device_checks_in "$W/bin/upgradesim-prev" /etc/paddock-ci/upgrade.conf
if [[ "$pg_prev" != "$pg_cand" ]]; then
  # The rollback after the major upgrade (plan M23 decision 15): the previous release on the kept clusters, the new
  # major's directory set aside, and one backup by the previous release's pgBackRest after the stanza went back.
  step "7.4 previous again: PostgreSQL $pg_prev on the kept clusters and a backup"
  pg_majors_are "$pg_prev" "$pg_authentik"
  pg_rolled_back_kept "$pg_cand"
  backup_and_mirror ci-after-rollback "$ci_installation" >/dev/null
fi
step "7.3 previous again: the backup schema history"
use_prev
# Without a major change block 7 takes no backup of its own; the history needs one by the previous release.
if [[ "$pg_prev" == "$pg_cand" ]]; then cp_paddock backup now --label history --wait </dev/null; fi
newest_schema_is "$prev_schema"
schema_at_is "$history_pre_at" "$prev_schema"
schema_at_is "$history_new_at" "$cand_schema"
history_back_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# --- 8 upgrade again -------------------------------------------------------------------------------------------------
prev_hw="$(prev_high_water)"
upgrade_hosts 8 "upgrade-again"
step "8.4 upgrade-again: the bundle sequence's high-water file"
seq_high_water_carried "$prev_hw"
if [[ "$pg_prev" != "$pg_cand" ]]; then
  step "8.5 upgrade-again: PostgreSQL $pg_cand beside the rolled-back directory"
  pg_majors_are "$pg_cand" "$pg_authentik"
  pg_rolled_back_kept "$pg_cand"
  backup_and_mirror ci-upgraded-again "$ci_installation" >/dev/null
fi

# --- 9 probes after the upgrade again --------------------------------------------------------------------------------
upgraded_probes 9 "probes after the upgrade again" upgraded-again "phase=upgraded-again"
step "9.5 upgrade-again: the backup schema history"
use_cand
newest_schema_is "$cand_schema"
schema_at_is "$history_pre_at" "$prev_schema"
schema_at_is "$history_new_at" "$cand_schema"
schema_at_is "$history_back_at" "$prev_schema"

# --- 10 restore drill: backup ----------------------------------------------------------------------------------------
step "10 restore drill: backup"
probe_env "$UPGRADEPROBE" backup-key --state "$W/seed" --key-out "$W/seed/backup.key"
sudo install -d -m 0755 -o root -g root /srv/paddock-backup
sudo install -d -m 0750 -o 999 -g 999 "$local_target"
cp_paddock backup-target apply
cp_paddock up
cp_paddock backup now --label ci --wait </dev/null
drill_point

# --- 11 restore drill: loss and restore ------------------------------------------------------------------------------
step "11 restore drill: down --volumes, secrets, restore --from --at $drill_at"
# The set is root's and the backup role's; the operator restores from a copy it can read.
rm -rf "$W/drill-set"
sudo cp -a "$set_dir" "$W/drill-set"
sudo chown -R "$(id -u):$(id -g)" "$W/drill-set"
cp_paddock down --volumes </dev/null
cp_paddock secrets
# The key and the confirmation on stdin, as an operator types them: never on a command line. As root, as
# docs/operations/restore.md says (sudo ./paddock restore): staging hands the set to the backup role's uid 999. sudo
# resets the environment, so the job's PADDOCK_* settings and the CI overlay are passed on.
restore_env=("PATH=$PATH" "PADDOCK_COMPOSE_EXTRA=$CP_OVERLAY" "WAIT_TIMEOUT=$WAIT_TIMEOUT")
while IFS= read -r v; do restore_env+=("$v"); done < <(env | grep -E '^PADDOCK_[A-Z0-9_]*=' | grep -v '^PADDOCK_COMPOSE_EXTRA=')
{
  cat "$W/seed/backup.key"
  echo restore
} | (cd "$CP_DIR" && sudo -n env "${restore_env[@]}" ./paddock restore --from "$W/drill-set" --at "$drill_at")

# --- 12 probes after the restore -------------------------------------------------------------------------------------
step "12.1 probes after the restore: hosts"
phase=restore
hosts_healthy
step "12.2 probes after the restore: the seeded set and the device"
seeded restored
device_checks_in "$W/bin/upgradesim-prev" /etc/paddock-ci/upgrade.conf

step "done"
