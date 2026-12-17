#!/usr/bin/env bash
# The rollback of a host to the release it was upgraded from (plan M16 decision 7, ADR 0047 decision 3), sourced by
# `./paddock rollback <old dir> [--yes]` after lib.sh. It runs in the directory of the NEW bundle and decides by this
# release's `Schema:` line:
#   - Schema: unchanged (or the audit host, whose migrations are additive within a guaranteed pair): down here, up in
#     the old directory; when FLEET_IMAGE changed, Fleet's dump is restored first, because Fleet migrated its MySQL;
#   - Schema: migrations …: down here, the restore of the pre-upgrade set, up in the old directory.
# The restore is the OLD release's restore.sh with the old directory's lib.sh: the restored data is the old schema, so
# the old images restore it and start on it; the new paddock-migrate must never see it. It restores from the local
# backup repository to the point ./paddock upgrade recorded just before its first `up` (.upgrade-rollback), which lies
# after the labelled pre-upgrade backup.
# 0.1.0-alpha.8 has no restore.sh: a rollback to it runs that release's documented procedure (legacy-alpha8.sh).
# After an upgrade that moved PostgreSQL to the next major (.pg-upgrade records pg_upgrade as done, pg-upgrade.sh), the
# Paddock database and the audit index are not restored: the old release starts on the clusters pg_upgrade kept
# (ADR 0047 amendment 2026-12-10); Authentik's database and everything else follow the rules above.
# shellcheck shell=bash

rb_usage() {
  echo "usage: ./paddock rollback <old bundle directory> [--yes]" >&2
  exit 2
}

rb_die() {
  echo "rollback: $1" >&2
  exit "${2:-1}"
}

rb_value() { grep "^$2=" "$1" 2>/dev/null | tail -n 1 | cut -d= -f2- || true; }

# rb_fleet_changed <new dir> <old dir>: Fleet migrated its MySQL at the upgrade when its image changed.
rb_fleet_changed() { [[ "$(rb_value "$1/versions.env" FLEET_IMAGE)" != "$(rb_value "$2/versions.env" FLEET_IMAGE)" ]]; }

# rb_running_versions <new dir>: the image version (OCI label) of every running container of a Paddock image in this
# host's Compose project, one per line, `?` without the label; fails when docker cannot list or inspect them. The label is set by the release
# build on all three Paddock images; the bundle's VERSION carries the same version.
rb_running_versions() {
  local out ids=() line
  out="$("$1/paddock" ps -q </dev/null)" || return 1
  while IFS= read -r line; do [[ -z "$line" ]] || ids+=("$line"); done <<<"$out"
  ((${#ids[@]} > 0)) || return 0
  out="$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.vendor"}}|{{index .Config.Labels "org.opencontainers.image.version"}}' "${ids[@]}")" ||
    return 1
  sed -n -e 's/^Paddock|$/?/p' -e 's/^Paddock|//p' <<<"$out"
}

# rb_mark_started: notes in the record, right before the first `down`, that this rollback changes the stack, so that a
# run after a failure finds the stack down or on the old release and may continue.
rb_mark_started() {
  [[ -z "$RB_RECORD" ]] || printf 'rollback-started=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$RB_RECORD"
}

# rb_record_schema <record>: the schema.* lines the upgrade recorded for the pre-upgrade set (ug_set_schema); fails
# when the record has none or an invalid one.
rb_record_schema() {
  local lines
  lines="$(grep '^schema\.' "$1")" || return 1
  ! grep -qvE '^schema\.[a-z][a-z0-9_]*=(0|[1-9][0-9]*)$' <<<"$lines" || return 1
  printf '%s\n' "$lines"
}

# rb_check_schema <old version>: refuses when the old bundle (its `migrate --version`) does not know every schema
# version recorded for the pre-upgrade set: its images could not start on the restored data. The old preflight checks
# the same, but its refusal sends the operator to a newer bundle; this one names the record and the manual restore.
rb_check_schema() {
  local name v line have bundle
  declare -A bundle_schema=()
  while read -r name v; do
    [[ "$name" =~ ^[a-z][a-z0-9_]*$ && "$v" =~ ^[0-9]+$ ]] && bundle_schema["$name"]="$v"
  done < <(restore_backup_run -- migrate --version </dev/null) || true
  ((${#bundle_schema[@]} > 0)) ||
    restore_die "cannot read the schema versions of $1's bundle (paddock-server migrate --version); nothing was changed"
  for line in "${RB_SCHEMA[@]}"; do
    name="${line%%=*}" have="${line#*=}"
    bundle="${bundle_schema[${name#schema.}]:-}"
    if [[ -z "$bundle" ]] || ((10#$have > 10#$bundle)); then
      restore_die "the pre-upgrade set's ${name#schema.} schema is version $have (.upgrade-rollback), $1's bundle knows up to ${bundle:-none}: it cannot start on that data; restore by hand with ./paddock restore (docs/operations/restore.md); nothing was changed"
    fi
  done
}

# rb_carry_offboard_keys <new dir> <old dir>: copies the four rustfs_*_offboard_* key files of the new release's .secrets/
# into the old directory's, where the old release ignores them. A later ./paddock upgrade copies .secrets/ from the old
# directory again; without these files its `secrets` step would generate new keys and the bucket bootstrap would add two
# more users beside the two this upgrade created (PDK-1054d). Only absent files are copied, so a key the old directory
# holds is never replaced. Best effort: the rollback does not fail on it, the bootstrap removes stale users anyway.
rb_carry_offboard_keys() {
  local f name
  for f in "$1"/.secrets/rustfs_*_offboard_*; do
    [[ -f "$f" ]] || continue
    name="$(basename "$f")"
    [[ ! -e "$2/.secrets/$name" ]] || continue
    # Through a temporary name, so that an interrupted copy never leaves half a key behind. With the source's mode
    # (0644 from gen-prod-secrets.sh inside the 0700 .secrets/): the services' uid 65532 must read the copy a later
    # upgrade takes over (PDK-1084); the umask only keeps the half-written temporary file private.
    (umask 077 && cp --preserve=mode -- "$f" "$2/.secrets/.$name.tmp" && mv -- "$2/.secrets/.$name.tmp" "$2/.secrets/$name") ||
      echo "rollback: could not carry $name into $2/.secrets; a later upgrade creates new organization deletion keys and its bucket bootstrap removes the users of these" >&2
  done
}

# rb_restore <old dir> <new dir> <at> <yes> <components…>: in a subshell with the old directory's libraries. Every
# precondition of the old release's restore (the key, its preflight: schema versions, stanzas, the oldest backup, the
# OpenBao snapshot and the Fleet dump at the point) and its confirmation run before anything stops (Agent design
# contract 8); RB_PHASE records when the stack went down and when the restore started to replace volumes.
rb_restore() {
  local old="$1" new="$2" at="$3" yes="$4" fp legacy only=() c hw
  shift 4
  for c in "$@"; do only+=(--only "$c"); done
  trap - EXIT INT TERM HUP
  # Read with this release's libraries, before the old ones replace them; the old restore.sh comes after this
  # rollback's down and finds the stack stopped (decisions-alpha9 item 68).
  hw="$(bundle_seq_high_water "$new" compose)" || rb_die "the highest bundle sequence is implausible (see above); nothing was changed"
  unset SECRETS_DIR
  # shellcheck source=/dev/null # the old release's library, not this bundle's
  . "$old/scripts/lib.sh"
  # shellcheck source=/dev/null # the old release's library, not this bundle's
  . "$old/scripts/restore.sh"
  restore_trap_set
  if [[ -n "$RB_PG" ]]; then rb_pg_restore_authentik_only; fi
  # The manifest names the schema of the newest backup, which the new release's backup role wrote soon after its
  # `up`; the restored point has the schema the upgrade recorded before that `up` (decisions-alpha10 item 62). A
  # wrapper, not a single override: restore_run's preflight reads the set again (a copy of the old release's function,
  # which stays its interface).
  declare -F restore_read_set >/dev/null ||
    restore_die "the old release's restore.sh has no restore_read_set; nothing was changed"
  eval "rb_restore_read_set() $(declare -f restore_read_set | tail -n +2)"
  # shellcheck disable=SC2317 # called by the old release's restore_preflight
  restore_read_set() {
    local name line
    rb_restore_read_set
    for name in "${!RESTORE_SET[@]}"; do
      [[ "$name" != schema.* ]] || unset 'RESTORE_SET[$name]'
    done
    for line in "${RB_SCHEMA[@]}"; do RESTORE_SET["${line%%=*}"]="${line#*=}"; done
  }
  # shellcheck disable=SC2034 # read by the old release's restore.sh
  RESTORE_SOURCE=repo RESTORE_SOURCE_LABEL="the local backup repository" RESTORE_ONLY=("$@") RESTORE_HIGH_WATER="$hw"
  # shellcheck disable=SC2034 # read by the old release's restore.sh
  RESTORE_AT="$(restore_normalize_at "$at")" || restore_die "the rollback point $at is no RFC 3339 time; nothing was changed"
  restore_set_opts
  restore_read_set
  # Before the key prompt: a schema the old bundle cannot start on needs no key.
  rb_check_schema "$(sed -n 's/^version=//p' "$old/VERSION" 2>/dev/null | head -n 1)"
  [[ "${RESTORE_SET[key_fingerprint]:-}" =~ ^[0-9a-f]{16}$ ]] ||
    restore_die "the backup set at $at names no key fingerprint; nothing was changed"
  # The legacy key file of the old directory (PDK-732) when it made the set, else the key the operator enters.
  legacy="$SECRETS_DIR/backup_encryption_key"
  if [[ -f "$legacy" && "$(restore_key_fingerprint "$legacy" || true)" == "${RESTORE_SET[key_fingerprint]}" ]]; then
    RESTORE_KEY_FILE="$legacy"
  else
    RESTORE_KEY_FILE="$SECRETS_DIR/$RESTORE_KEY_PATH"
    echo "The pre-upgrade set was made with backup key ${RESTORE_SET[key_id]:-?} (fingerprint ${RESTORE_SET[key_fingerprint]})."
    restore_prompt_key "$RESTORE_KEY_FILE"
    fp="$(restore_key_fingerprint "$RESTORE_KEY_FILE")" || fp=""
    [[ "$fp" == "${RESTORE_SET[key_fingerprint]}" ]] ||
      restore_die "the key entered has fingerprint ${fp:-invalid}, the set needs ${RESTORE_SET[key_fingerprint]}; nothing was changed"
  fi
  restore_preflight
  [[ -n "$yes" ]] || restore_confirm
  # The WAL the new stack wrote after the rollback point lets the recovery find its end; best effort, as in a restore.
  restore_flush_wal
  # restore_run stops the writers first and only then replaces volumes; the wrapper marks that boundary for the
  # failure message (a copy of the old release's function, which stays its interface).
  declare -F restore_stop_writers >/dev/null ||
    restore_die "the old release's restore.sh has no restore_stop_writers; nothing was changed"
  eval "rb_restore_stop_writers() $(declare -f restore_stop_writers | tail -n +2)"
  # shellcheck disable=SC2317,SC2329 # called by the old release's restore_run
  restore_stop_writers() {
    echo restore >"$RB_PHASE"
    rb_restore_stop_writers
  }
  rb_mark_started
  if [[ -n "$RB_PG" ]]; then
    pgu_rb_before_down "$new" "$RESTORE_KEY_FILE" "${RESTORE_SET[repo_path]:-}" ||
      rb_die "the stanza could not be moved back (see above); nothing was changed"
  fi
  echo down >"$RB_PHASE"
  echo "+ ./paddock down"
  "$new/paddock" down </dev/null
  if [[ -n "$RB_PG" ]]; then
    pgu_rb_after_down "$new" || rb_die "the new clusters' directories could not be set aside (see above); the stack is down, run ./paddock rollback $old again"
    echo pg >"$RB_PHASE"
  fi
  echo "+ restore of ${*} from the local backup repository at $at (the old release's restore.sh)"
  # The operator confirmed above (or passed --yes); restore_run repeats its preflight and its question.
  restore_run fresh repo --at "$at" "${only[@]}" <<<restore
  restore_cleanup
  restore_trap_reset
}

# rb_pg_restore_authentik_only: after a PostgreSQL major upgrade the old release's restore_postgres would delete the
# volume that holds the kept cluster; this replacement restores Authentik's database alone, with the old release's own
# functions and the same steps (ADR 0047 amendment 2026-12-10: clusters that kept their major follow decision 3). Paddock's
# cluster is the kept one, which the old release's next start runs. Checked before anything stops.
rb_pg_restore_authentik_only() {
  local f
  for f in compose restore_log restore_volume_rm restore_wait_recovered; do
    declare -F "$f" >/dev/null || restore_die "the old release's restore.sh has no $f; nothing was changed"
  done
  [[ -n "${RESTORE_PG_SCRIPT:-}" ]] || restore_die "the old release's restore.sh has no RESTORE_PG_SCRIPT; nothing was changed"
  # shellcheck disable=SC2317,SC2329 # called by the old release's restore_run
  restore_postgres() {
    local v pg_at=()
    # shellcheck disable=SC2034 # read by the old release's restore.sh
    RESTORE_COMPONENT=postgres
    restore_log "PostgreSQL: the Paddock database is the cluster the major upgrade kept, no restore; restoring Authentik's"
    compose --profile paddock rm -sf authentik-postgres pgbackrest-authentik paddock-backup
    for v in authentik-postgres-data pgbackrest-spool-authentik pgbackrest-state-authentik; do restore_volume_rm "$v"; done
    if [[ -n "$RESTORE_AT" ]]; then pg_at=(--at "$(date -u -d "$RESTORE_AT" '+%Y-%m-%d %H:%M:%S+00')"); fi
    restore_log "PostgreSQL: pgbackrest restore with pgbackrest-authentik (${RESTORE_AT:-latest point})"
    compose run --rm --no-deps -T --entrypoint bash -e PADDOCK_BACKUP_RUNTIME_DIR=/tmp/restore-runtime pgbackrest-authentik \
      -c "$RESTORE_PG_SCRIPT" restore "${RESTORE_SET[repo_path]}" "${pg_at[@]}" <"$RESTORE_KEY_FILE"
    compose up -d --no-deps authentik-postgres
    restore_wait_recovered authentik-postgres authentik authentik
    restore_log "PostgreSQL: Authentik's database recovered"
  }
}

# rb_pg_raise_bundle_seq <old dir> <H>: the rollback onto a kept cluster without a restore brings the Paddock database
# back to the moment of the upgrade, so the devices' bundle sequences move back as after a restore (decisions-alpha9
# item 68): the old release raises every device past H, then rebuilds the cache and recompiles, as restore_paddock does.
rb_pg_raise_bundle_seq() {
  local old="$1" hw="$2" raise cmd
  if [[ -n "$hw" ]]; then
    raise=(raise-bundle-seq --at-least "$(bundle_seq_at_least "$hw")")
  else
    raise=(bump-bundle-seq --by "$BUNDLE_SEQ_STEP")
  fi
  for cmd in "${raise[*]}" rebuild-cache "recompile --all"; do
    echo "+ $old/paddock compose run --rm --no-deps -T paddock-worker admin $cmd"
    # shellcheck disable=SC2086 # the command's words
    "$old/paddock" compose run --rm --no-deps -T paddock-worker admin $cmd </dev/null ||
      rb_die "admin $cmd failed (see above); $(basename "$old") runs on the kept clusters. Run it again with $old/paddock compose run --rm --no-deps -T paddock-worker admin $cmd, then the steps after it (raise, rebuild-cache, recompile --all)"
  done
}

# rb_legacy_restore <old dir> <new dir> <record> <with fleet: yes|no>: the rollback to 0.1.0-alpha.8 by that release's
# restore procedure (legacy-alpha8.sh), in a subshell. Its preconditions run before anything stops; RB_PHASE as in
# rb_restore.
rb_legacy_restore() {
  local old="$1" new="$2" record="$3" fleet="$4" hw
  trap - EXIT INT TERM HUP
  RB_LEGACY_WORK="$(mktemp -d "$new/.rollback-legacy.XXXXXX")"
  # The downloaded sets and the temporary OpenBao root token of the fresh instance live here only.
  trap 'rm -rf "$RB_LEGACY_WORK"' EXIT
  la8_preflight "$old" "$record" "$RB_LEGACY_WORK" "$fleet" "$PADDOCK_PROJECT"
  hw="$(bundle_seq_high_water "$new" compose)" || rb_die "the highest bundle sequence is implausible (see above); nothing was changed"
  bundle_seq_by_fits "$hw" ||
    rb_die "the highest bundle sequence $hw needs more than $BUNDLE_SEQ_MAX_STEPS calls of 0.1.0-alpha.8's bump-bundle-seq; nothing was changed"
  rb_mark_started
  echo down >"$RB_PHASE"
  echo "+ ./paddock down"
  "$new/paddock" down </dev/null
  echo restore >"$RB_PHASE"
  la8_restore "$old" "$PADDOCK_PROJECT" "$RB_LEGACY_WORK" "$fleet" "$hw"
}

# rollback_main <new dir> <arguments of ./paddock rollback>
rollback_main() {
  local new="$1" old="" yes="" arg schema record state at="" attempt="" stale="" old_version new_version components=()
  local answer="" status=0 current superseded running="" lenient="" v bad="" legacy="" fleet=no problem pg_max
  shift
  for arg in "$@"; do
    case "$arg" in
      --yes) yes=1 ;;
      -*) rb_usage ;;
      *)
        [[ -z "$old" ]] || rb_usage
        old="$arg"
        ;;
    esac
  done
  [[ -n "$old" && -d "$old" ]] || rb_usage
  old="$(cd "$old" && pwd)"
  [[ "$old" != "$new" ]] || rb_die "<old dir> is this directory" 2
  [[ -x "$old/paddock" && -f "$old/.env" ]] || rb_die "$old is no bundle directory of an installation (no ./paddock or .env)" 2
  old_version="$(sed -n 's/^version=//p' "$old/VERSION" 2>/dev/null | head -n 1)"
  new_version="$(sed -n 's/^version=//p' "$new/VERSION" 2>/dev/null | head -n 1)"
  # A release whose Compose files do not know PADDOCK_PG_MAX_CONNECTIONS (0.1.0-alpha.10 and older) starts PostgreSQL
  # with 100 connections, and a database or backup written with more pauses its recovery there (plan M19 D1.3).
  pg_max="$(env_value PADDOCK_PG_MAX_CONNECTIONS)"
  # Compose also reads quoted or commented values ("150", 150 # note) as a number, so anything but a plain number is
  # refused rather than taken as "not above 100".
  [[ "$pg_max" =~ ^[0-9]*$ ]] ||
    rb_die "PADDOCK_PG_MAX_CONNECTIONS is '$pg_max', not a whole number: write it as a plain number in .env; nothing was changed"
  if [[ -n "$pg_max" ]] && ((10#$pg_max > 100)) && ! grep -qs PADDOCK_PG_MAX_CONNECTIONS "$old/compose.yaml"; then
    rb_die "PADDOCK_PG_MAX_CONNECTIONS is above 100, which the previous release does not support. Set it to 100 (or remove it) in .env and run ./paddock rollback again; nothing was changed"
  fi
  record="$new/.upgrade-rollback"
  state="$new/.upgrade-state"
  RB_RECORD=""
  # A later upgrade from this directory supersedes its record: a rollback from here would stop that release and
  # restore a point before every change since then (Agent design contract 8).
  if [[ ! -f "$record" ]]; then
    for superseded in "$new"/.upgrade-rollback.superseded-by-*; do
      [[ -e "$superseded" ]] || continue
      rb_die "the rollback point of this directory was superseded by the upgrade to ${superseded##*.superseded-by-} ($(basename "$superseded")): roll back from the directory of the release that runs; nothing was changed"
    done
  fi
  # The record holds only for the upgrade attempt that wrote it: the versions of both directories, and the attempt in
  # .upgrade-state while that attempt is unfinished. A record of an earlier attempt would restore a point that lies
  # before every change since then (Agent design contract 8).
  if [[ -f "$record" ]]; then
    [[ "$(rb_value "$record" old)" == "$old" ]] ||
      rb_die "this directory was upgraded from $(rb_value "$record" old), not from $old (.upgrade-rollback)" 2
    attempt="$(rb_value "$record" attempt)"
    if [[ ! "$attempt" =~ ^[0-9a-f]{16}$ || "$(rb_value "$record" from)" != "$old_version" ||
      "$(rb_value "$record" to)" != "$new_version" ]]; then
      stale="it names no upgrade attempt from $old_version to $new_version"
    elif [[ -f "$state" && "$(rb_value "$state" attempt)" != "$attempt" ]]; then
      current="$(rb_value "$state" attempt)"
      stale="it belongs to the upgrade attempt $attempt, .upgrade-state to ${current:-an attempt that did not reach ./paddock up}"
    else
      at="$(rb_value "$record" at)"
      [[ "$(rb_value "$record" backup)" == yes ]] || at=""
    fi
    [[ -z "$stale" ]] || attempt=""
  fi
  if [[ -z "$attempt" ]] && grep -q '^rolled-back=' "$state" 2>/dev/null; then
    rb_die "this directory was rolled back already and no upgrade attempt reached ./paddock up since: $old_version runs from $old (start it with $old/paddock up if it does not run); nothing was changed"
  fi
  # The running stack must be this directory's release, the record's `to`. While its upgrade attempt is unfinished
  # (a failed `up`) or after this rollback took the stack down, it may also be the old release or down.
  if [[ -n "$attempt" ]]; then
    RB_RECORD="$record"
    if [[ "$(rb_value "$state" attempt)" == "$attempt" ]] || grep -q '^rollback-started=' "$record"; then lenient=1; fi
  fi
  running="$(rb_running_versions "$new")" ||
    rb_die "cannot read the versions of the running containers (docker); nothing was changed"
  while IFS= read -r v; do
    [[ -n "$v" ]] || continue
    [[ "$v" == "$new_version" ]] || [[ -n "$lenient" && "$v" == "$old_version" ]] || bad=1
  done <<<"$running"
  if [[ -z "$running" && -z "$lenient" ]] || [[ -n "$bad" ]]; then
    if [[ -n "$running" ]]; then
      running="$(sort -u <<<"$running" | sed 's/^?$/(no version label)/' | paste -sd ' ' -)"
    else
      running="no container of a versioned Paddock image"
    fi
    rb_die "the running stack is not $new_version, the release this directory rolls back (running: $running): a rollback from here would stop it and restore data from before its changes; roll back from the directory of the release that runs; nothing was changed"
  fi
  schema="$(grep -m1 '^Schema:' "$new/RELEASE-NOTES" 2>/dev/null || true)"

  # What has to be restored (decision 7). No Schema line counts as a schema change: a restore is the safe side.
  if [[ "$PADDOCK_HOST" != audit ]] && backup_host; then
    if [[ "$schema" != "Schema: unchanged" ]]; then
      components=(postgres openbao)
      if rb_fleet_changed "$new" "$old"; then components+=(fleet); fi
      components+=(escrow)
    elif rb_fleet_changed "$new" "$old"; then
      components=(fleet)
    fi
  elif [[ "$PADDOCK_HOST" == lab && "$schema" != "Schema: unchanged" ]] && ! pgu_rb_kept "$new"; then
    # After a PostgreSQL major upgrade the kept clusters hold the pre-upgrade data: no backup set is needed.
    rb_die "this lab host takes no backups and the release changed the schema (${schema:-no Schema line}): there is no pre-upgrade set to restore; nothing was changed"
  fi
  if ((${#components[@]} > 0)); then
    [[ -z "$stale" ]] ||
      rb_die "the rollback point in .upgrade-rollback is stale ($stale): restoring it would lose every change since that attempt; restore by hand with ./paddock restore (docs/operations/restore.md); nothing was changed"
    [[ -n "$at" ]] ||
      rb_die "no pre-upgrade backup is recorded in .upgrade-rollback (the upgrade did not take one, or did not reach ./paddock up); restore by hand with ./paddock restore (docs/operations/restore.md); nothing was changed"
    if la8_applies "$old_version"; then
      legacy=1
      problem="$(la8_record_problem "$record")"
      [[ -z "$problem" ]] ||
        rb_die "the rollback point in .upgrade-rollback cannot be restored by $old_version's procedure ($problem); restore by hand (docs/operations/restore.md of $old_version); nothing was changed"
      [[ " ${components[*]} " != *" fleet "* ]] || fleet=yes
    else
      [[ -f "$old/scripts/restore.sh" ]] ||
        rb_die "the old release $old_version ships no scripts/restore.sh; follow docs/operations/upgrade.md for this rollback; nothing was changed"
      mapfile -t RB_SCHEMA < <(rb_record_schema "$record" || true)
      ((${#RB_SCHEMA[@]} > 0)) ||
        rb_die "the rollback point in .upgrade-rollback records no valid schema version of the pre-upgrade set (schema.<name>=<version>): the restore cannot tell which schema it brings back; restore by hand with ./paddock restore (docs/operations/restore.md); nothing was changed"
    fi
  fi

  RB_PG=""
  unset RB_PG_HW
  if pgu_rb_kept "$new"; then
    [[ -z "$legacy" ]] || rb_die "a rollback to $old_version after a PostgreSQL major upgrade is not supported; nothing was changed"
    RB_PG=1
    pgu_rb_preflight "$new" ||
      rb_die "the kept clusters of the PostgreSQL major upgrade are needed for this rollback; nothing was changed"
  fi

  echo "Rollback of this host ($PADDOCK_HOST, project $PADDOCK_PROJECT) from $new_version to $old_version (${schema:-no Schema line}):"
  echo "  1. ./paddock down"
  if [[ -n "$RB_PG" ]]; then
    echo "     PostgreSQL major upgrade:"
    pgu_rb_lines "$new"
    if [[ " ${components[*]} " == *" postgres "* ]]; then
      echo "     The restore below brings back Authentik's database only; the old release's restore names both databases."
    fi
  fi
  if [[ -n "$legacy" ]]; then
    echo "  2. $old_version's restore procedure (its docs/operations/restore.md) from the backup bucket:"
    echo "     PostgreSQL to the newest archived WAL after the backups $(rb_value "$record" legacy-paddock) (paddock) and $(rb_value "$record" legacy-authentik) (authentik);"
    echo "     OpenBao from $(rb_value "$record" legacy-openbao) into a fresh OpenBao, unsealed by three custodians or the automatic unseal;"
    if [[ "$fleet" == yes ]]; then echo "     Fleet's database from $(rb_value "$record" legacy-fleet);"; fi
    echo "     then the restore commands (bump-bundle-seq, rebuild-cache, recompile --all). The escrow bucket is not part of it."
    echo "  3. $old/paddock up"
    echo "Every change after the pre-upgrade backup ($(rb_value "$record" legacy-at)) can be lost: the restore reaches the WAL $old_version archived until the upgrade stopped its pgBackRest right before ./paddock up ($at)."
  elif ((${#components[@]} > 0)); then
    echo "  2. restore ${components[*]} from the local backup repository at $at (the pre-upgrade set $(rb_value "$record" label))"
    echo "  3. $old/paddock up"
    echo "Every change after $at is lost."
  else
    echo "  2. $old/paddock up"
  fi
  if [[ -z "$yes" ]]; then
    IFS= read -r -p 'Type "yes" to roll back: ' answer || true
    [[ "$answer" == yes ]] || rb_die "not confirmed; nothing was changed"
  fi

  RB_PHASE="$(mktemp)"
  if ((${#components[@]} > 0)); then
    set +e
    (
      set -e
      if [[ -n "$legacy" ]]; then
        rb_legacy_restore "$old" "$new" "$record" "$fleet"
      else
        rb_restore "$old" "$new" "$at" "$yes" "${components[@]}"
      fi
    )
    status=$?
    set -e
    if ((status != 0)); then
      case "$(cat "$RB_PHASE")" in
        restore)
          echo "rollback: the restore failed while it replaced the data (see above). Containers of $old_version may run on partly restored volumes; do not start $new_version on them." >&2
          echo "  Fix the cause and run ./paddock rollback $old again: it restores the set again." >&2
          ;;
        pg)
          echo "rollback: the restore failed after the new release's PostgreSQL directories were set aside as rolled-back-… (see above)." >&2
          echo "  Do not start $new_version again: its PostgreSQL would start without its data. Fix the cause and run ./paddock rollback $old again." >&2
          ;;
        down)
          echo "rollback: the restore failed before it changed any volume (see above). The stack of $new_version is down; its volumes are untouched." >&2
          echo "  Fix the cause and run ./paddock rollback $old again, or start $new_version again with ./paddock up." >&2
          ;;
        *) echo "rollback: stopped before any change (see above); $new_version still runs." >&2 ;;
      esac
      rm -f "$RB_PHASE"
      exit "$status"
    fi
  else
    rb_mark_started || {
      rm -f "$RB_PHASE"
      rb_die "cannot write to .upgrade-rollback; nothing was changed"
    }
    if [[ -n "$RB_PG" ]] && ! pgu_rb_before_down "$new"; then
      rm -f "$RB_PHASE"
      rb_die "the stanza could not be moved back (see above); nothing was changed"
    fi
    if [[ -n "$RB_PG" ]] && pgu_record_clusters "$new" | grep -q '^cluster=postgres '; then
      RB_PG_HW="$(bundle_seq_high_water "$new" compose)" ||
        rb_die "the highest bundle sequence is implausible (see above); nothing was changed"
    fi
    echo "+ ./paddock down"
    "$new/paddock" down </dev/null || {
      rm -f "$RB_PHASE"
      rb_die "./paddock down failed; run ./paddock rollback $old again"
    }
    if [[ -n "$RB_PG" ]] && ! pgu_rb_after_down "$new"; then
      rm -f "$RB_PHASE"
      rb_die "the new clusters' directories could not be set aside (see above); the stack is down, run ./paddock rollback $old again"
    fi
  fi
  rm -f "$RB_PHASE"
  rb_carry_offboard_keys "$new" "$old"
  # The record is retired before the old release starts: the data is the pre-upgrade state now, and a second rollback
  # must not restore it again. A later ./paddock upgrade starts again at the check and copies .env and .secrets/ again:
  # the old release runs in between and may be reconfigured.
  if [[ -n "$attempt" ]]; then mv "$record" "$record.rolled-back-$attempt"; fi
  if [[ -n "$RB_PG" ]]; then pgu_rb_retire "$new"; fi
  printf 'old=%s\nrolled-back=%s\n' "$old" "${attempt:-none}" >"$state"
  echo "+ $old/paddock up"
  if ((${#components[@]} > 0)); then
    "$old/paddock" up </dev/null ||
      rb_die "$old/paddock up failed (see above); the data is the pre-upgrade state. Fix the cause and run $old/paddock up again."
  else
    "$old/paddock" up </dev/null ||
      rb_die "$old/paddock up failed (see above); nothing was restored, the data is the one $new_version left. Fix the cause and run $old/paddock up again."
    if [[ -n "${RB_PG_HW+set}" ]]; then rb_pg_raise_bundle_seq "$old" "$RB_PG_HW"; fi
  fi
  echo "rollback: $old_version runs again from $old."
  if [[ -n "$RB_PG" ]]; then
    echo "rollback: it runs on the PostgreSQL clusters the major upgrade kept; everything written on the new major since the upgrade is lost."
  fi
}
