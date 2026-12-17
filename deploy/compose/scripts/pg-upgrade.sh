#!/usr/bin/env bash
# The PostgreSQL major upgrade of the operator bundle (plan M23 decisions 11–13, ADR 0064 and its amendment of
# 2026-12-10, ADR 0047 amendment 2026-12-10), sourced by ./paddock upgrade-check, upgrade and rollback. It applies when
# the major of POSTGRES_IMAGE differs between the running release's versions.env and this bundle's. The clusters it
# moves are the Paddock database (service postgres) and the audit index (audit-postgres), each in its volume at
# /var/lib/postgresql/<major>/docker; Authentik's cluster keeps its own pin and is never touched. The image
# paddock-pg-upgrade (deploy/compose/pg-upgrade/run.sh) does the pg_upgrade in copy mode, so the old cluster stays on
# disk as the rollback; a rollback renames the new cluster's directory to rolled-back-<UTC time>. Neither is removed by
# this release (the release after next does, ADR 0064 decision 6).
# The record <new bundle dir>/.pg-upgrade holds one `cluster=` line per cluster and one `step=<n> at=<time>` line per
# finished step of decision 12.
# shellcheck shell=bash

# pgu_value <file> <name>: the last value of NAME= in an env file.
pgu_value() { grep "^$2=" "$1" 2>/dev/null | tail -n 1 | cut -d= -f2- || true; }

# pgu_major <image reference>: the major of an official postgres image reference; fails for anything else.
pgu_major() {
  [[ "${1:-}" =~ ^([^@]*/)?postgres:([0-9]+)\. ]] || return 1
  echo "${BASH_REMATCH[2]}"
}

# pgu_majors <new dir> <old dir>: "<old major> <new major>" of POSTGRES_IMAGE when they differ; fails when they are the
# same or one cannot be read.
pgu_majors() {
  local old new
  old="$(pgu_major "$(pgu_value "$2/versions.env" POSTGRES_IMAGE)")" || return 1
  new="$(pgu_major "$(pgu_value "$1/versions.env" POSTGRES_IMAGE)")" || return 1
  [[ "$old" != "$new" ]] || return 1
  echo "$old $new"
}

# pgu_clusters <host>: "<service> <volume> <database>" of every cluster the major upgrade moves on the host.
pgu_clusters() {
  case "$1" in
    controlplane) echo "postgres postgres-data paddock" ;;
    audit) echo "audit-postgres audit-postgres-data paddock_audit" ;;
    lab) printf '%s\n' "postgres postgres-data paddock" "audit-postgres audit-postgres-data paddock_audit" ;;
  esac
}

# pgu_stanza_host <dir>: the host runs pgBackRest for the Paddock database (a control plane, a lab with backups).
pgu_stanza_host() {
  case "$(pgu_value "$1/.env" PADDOCK_HOST)" in
    controlplane) return 0 ;;
    lab) [[ "$(pgu_value "$1/.env" PADDOCK_LAB_BACKUP)" == yes ]] ;;
    *) return 1 ;;
  esac
}

# pgu_project <dir>: the Compose project of an installation directory.
pgu_project() {
  local p
  p="$(pgu_value "$1/.env" PADDOCK_PROJECT)"
  echo "${p:-paddock}"
}

# pgu_tool_image <bundle dir>: the reference of paddock-pg-upgrade: PADDOCK_PG_UPGRADE_IMAGE of the environment (make
# pg-upgrade PG_UPGRADE_IMAGE=…), else .env, which overrides versions.env (a mirrored registry).
pgu_tool_image() {
  local ref="${PADDOCK_PG_UPGRADE_IMAGE:-}"
  [[ -n "$ref" ]] || ref="$(pgu_value "$1/.env" PADDOCK_PG_UPGRADE_IMAGE)"
  [[ -n "$ref" ]] || ref="$(pgu_value "$1/versions.env" PADDOCK_PG_UPGRADE_IMAGE)"
  echo "${ref:-paddock-pg-upgrade:dev}"
}

# pgu_run <volume> <docker run arguments…>: a one-off container on a cluster's volume as the postgres user, without a
# network or capabilities.
pgu_run() {
  local vol="$1"
  shift
  docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 -u 999:999 \
    -v "$vol:/var/lib/postgresql" "$@"
}

# pgu_volume_exists <volume>
pgu_volume_exists() { docker volume inspect "$1" >/dev/null 2>&1; }

# --- upgrade-check (decision 11) --------------------------------------------------------------------------------------

# PGU_INSPECT: the shell of the read-only inspection, in the old release's postgres image (present on the host, so
# nothing is pulled); arguments <old major> <new major>. Prints size= (with the WAL), data= (without), avail=, fs=,
# target=empty|nonempty and one
# leftover=<path> <bytes> per directory below /var/lib/postgresql that is neither cluster.
# shellcheck disable=SC2016 # expanded by the container's shell
PGU_INSPECT='old="$1" new="$2"
echo "size=$(du -sb "/v/$old/docker" | cut -f1)"
echo "data=$(du -sb --exclude=pg_wal "/v/$old/docker" | cut -f1)"
df -PB1 /v | awk "NR == 2 { print \"avail=\" \$4; print \"fs=\" \$1 \":\" \$6 }"
if [ -d "/v/$new/docker" ] && [ -n "$(ls -A "/v/$new/docker")" ]; then echo target=nonempty; else echo target=empty; fi
for d in /v/*; do
  [ -e "$d" ] || continue
  b="${d#/v/}"
  case "$b" in
    *[!0-9]*) echo "leftover=$b $(du -sb "$d" | cut -f1)" ;;
    *) for e in "$d"/*; do
         [ -e "$e" ] || continue
         case "${e#/v/}" in "$old/docker" | "$new/docker") continue ;; esac
         echo "leftover=${e#/v/} $(du -sb "$e" | cut -f1)"
       done ;;
  esac
done'

# pgu_human <bytes>: a size in MiB or GiB.
pgu_human() { LC_ALL=C awk -v b="$1" 'BEGIN { if (b >= 1073741824) printf "%.1f GiB", b / 1073741824; else printf "%d MiB", b / 1048576 }'; }

# pgu_check_items <new dir> <old dir>: the rows pg-major-* of upgrade-check (uc_add) when the major changes.
pgu_check_items() {
  local new="$1" old="$2" majors om nm host project image svc vol db out size avail fs target provider total=0
  local space_fail=() space_ok=() space_tight=() target_bad=() locale_bad=() locale_warn=() leftovers=() unreadable=() line
  local data
  declare -A fs_need=() fs_avail=() fs_more=()
  majors="$(pgu_majors "$new" "$old")" || return 0
  om="${majors% *}" nm="${majors#* }"
  if ((nm == om + 1)); then
    uc_add pg-major-step PASS "PostgreSQL $om → $nm: pg_upgrade of the Paddock databases (Authentik's stays on its own pin)"
  else
    uc_add pg-major-step FAIL "PostgreSQL $om → $nm is not one major: upgrade through the release in between"
  fi
  host="$(pgu_value "$old/.env" PADDOCK_HOST)"
  project="$(pgu_project "$old")"
  image="$(pgu_value "$old/versions.env" POSTGRES_IMAGE)"
  while read -r svc vol db; do
    [[ -n "$svc" ]] || continue
    if ! pgu_volume_exists "${project}_$vol"; then
      unreadable+=("$svc (no volume ${project}_$vol)")
      continue
    fi
    if ! out="$(docker run --rm --pull never --network none -v "${project}_$vol:/v:ro" --entrypoint sh "$image" \
      -c "$PGU_INSPECT" _ "$om" "$nm" </dev/null 2>/dev/null)"; then
      unreadable+=("$svc (its volume could not be read with $image)")
      continue
    fi
    size="$(sed -n 's/^size=//p' <<<"$out")" avail="$(sed -n 's/^avail=//p' <<<"$out")" fs="$(sed -n 's/^fs=//p' <<<"$out")"
    target="$(sed -n 's/^target=//p' <<<"$out")"
    if [[ ! "$size" =~ ^[0-9]+$ || ! "$avail" =~ ^[0-9]+$ ]]; then
      unreadable+=("$svc (no size of $om/docker)")
      continue
    fi
    total=$((total + size))
    fs_need["$fs"]=$((${fs_need["$fs"]:-0} + size * 3 / 2))
    # Beyond the rule of ADR 0064 (a WARN, not a FAIL): the post-upgrade full backup lands in the volume backup-repo,
    # on the same file system unless Docker's volumes are spread; its uncompressed data is the bound.
    data="$(sed -n 's/^data=//p' <<<"$out")"
    if [[ "$svc" == postgres && "$data" =~ ^[0-9]+$ ]] && pgu_stanza_host "$old"; then
      fs_more["$fs"]=$((${fs_more["$fs"]:-0} + data))
    fi
    fs_avail["$fs"]="$avail"
    space_ok+=("$svc $(pgu_human "$size")")
    [[ "$target" != nonempty ]] || target_bad+=("$svc: $nm/docker in ${project}_$vol is not empty")
    while IFS= read -r line; do
      [[ -n "$line" ]] && leftovers+=("$svc: ${line% *} $(pgu_human "${line##* }")")
    done < <(sed -n 's/^leftover=//p' <<<"$out")
    provider="$("$old/paddock" compose exec -T "$svc" psql -U postgres -d "$db" -Atc \
      "select datlocprovider from pg_database where datname = 'template0'" </dev/null 2>/dev/null)" || provider=""
    case "$provider" in
      c) ;;
      "") locale_warn+=("$svc (not running: the provider could not be read)") ;;
      *) locale_bad+=("$svc (template0 uses provider '$provider', not libc)") ;;
    esac
  done < <(pgu_clusters "$host")
  for fs in "${!fs_need[@]}"; do
    # The new images of the disk row, when Docker keeps them on the volumes' file system.
    if [[ -n "${uc_image_fs:-}" && "${fs%%:*}" == "$uc_image_fs" ]]; then
      fs_more["$fs"]=$((${fs_more["$fs"]:-0} + ${uc_image_need:-0}))
    fi
    if ((fs_avail["$fs"] < fs_need["$fs"])); then
      space_fail+=("$(pgu_human "${fs_avail[$fs]}") free on ${fs#*:}, $(pgu_human "${fs_need[$fs]}") needed")
    elif ((fs_avail["$fs"] < fs_need["$fs"] + ${fs_more["$fs"]:-0})); then
      space_tight+=("$(pgu_human "${fs_avail[$fs]}") free on ${fs#*:}, $(pgu_human "$((fs_need["$fs"] + ${fs_more["$fs"]:-0}))") with the new images and the post-upgrade full backup")
    fi
  done
  if ((${#unreadable[@]} > 0)); then
    uc_add pg-major-space WARN "not measured: ${unreadable[*]}"
  elif ((${#space_fail[@]} > 0)); then
    uc_add pg-major-space FAIL "${space_fail[*]} (1.5 × the old cluster with its write-ahead log: ${space_ok[*]})"
  elif ((${#space_tight[@]} > 0)); then
    uc_add pg-major-space WARN "${space_tight[*]}: 1.5 × the old cluster fits (${space_ok[*]}), the rest may not"
  else
    uc_add pg-major-space PASS "free space ≥ 1.5 × the old cluster with its write-ahead log (${space_ok[*]})"
  fi
  if ((${#target_bad[@]} > 0)); then
    uc_add pg-major-target-empty FAIL "${target_bad[*]}: an earlier attempt's cluster? It is never overwritten"
  elif ((${#unreadable[@]} == 0)); then
    uc_add pg-major-target-empty PASS "no cluster of PostgreSQL $nm yet"
  else
    uc_add pg-major-target-empty WARN "not checked: ${unreadable[*]}"
  fi
  if ((${#locale_bad[@]} > 0)); then
    uc_add pg-major-locale-provider FAIL "${locale_bad[*]}: the upgrade creates the new cluster with libc"
  elif ((${#locale_warn[@]} > 0)); then
    uc_add pg-major-locale-provider WARN "${locale_warn[*]}"
  else
    uc_add pg-major-locale-provider PASS "template0 uses the libc locale provider"
  fi
  local secs=$((total * 20 / 1073741824))
  ((secs >= 120)) || secs=120
  uc_add pg-major-downtime INFO "estimate: about $((secs / 60)) min with the stack down for pg_upgrade ($(pgu_human "$total") × 20 s/GiB, at least 2 min)"
  if pgu_clusters "$host" | grep -q '^postgres '; then pgu_identity_item "$old" "$project" "$image"; fi
  if ((${#leftovers[@]} > 0)); then
    uc_add pg-major-leftovers INFO "kept below /var/lib/postgresql (removed by a later release): ${leftovers[*]}"
  else
    uc_add pg-major-leftovers INFO "nothing below /var/lib/postgresql but the cluster"
  fi
}

# pgu_identity_item <old dir> <project> <old postgres image>: the row "backup identity" (plan M23 amendment 2026-12-16 c,
# decision 26). pg_upgrade gives the cluster a new system identifier; the backup set keeps its identity through the
# local manifest.json, else through the old cluster's system identifier, which the upgrade records while the old
# release runs. Without either the backups would start a new identity, which every configured target refuses as
# foreign_set.
pgu_identity_item() {
  local old="$1" project="$2" image="$3" targets sysid manifest=no
  if pgu_volume_exists "${project}_backup-repo" &&
    docker run --rm --pull never --network none -v "${project}_backup-repo:/v:ro" --entrypoint sh "$image" \
      -c 'test -f /v/manifest.json' </dev/null >/dev/null 2>&1; then
    manifest=yes
  fi
  if [[ "$manifest" == yes ]]; then
    uc_add "backup identity" PASS "carried by the local manifest.json across the upgrade"
    return
  fi
  sysid="$("$old/paddock" compose exec -T postgres psql -U postgres -d paddock -Atc \
    'select system_identifier from pg_control_system()' </dev/null 2>/dev/null)" || sysid=""
  if [[ "$sysid" =~ ^-?[0-9]{1,20}$ ]]; then
    uc_add "backup identity" PASS "carried by the old cluster's system identifier, which the upgrade records (no local manifest.json)"
    return
  fi
  targets="$("$old/paddock" compose exec -T postgres psql -U postgres -d paddock -Atc 'select count(*) from backup_target' \
    </dev/null 2>/dev/null)" || targets=""
  if [[ "$targets" == 0 ]]; then
    uc_add "backup identity" WARN "no local manifest.json and the old cluster's system identifier cannot be read: the backups start a new identity (no backup target is configured)"
  else
    uc_add "backup identity" FAIL "no local manifest.json and the old cluster's system identifier cannot be read: every backup target (${targets:-count unknown}) would refuse the set as foreign_set. Start the old release's database ($old/paddock up) or take a backup first ($old/paddock backup now --wait)"
  fi
}

# --- upgrade (decision 12); runs inside upgrade.sh with its UG_* variables ------------------------------------------

# pgu_field <record line> <key>: the value of key= in a cluster= line.
pgu_field() { tr ' ' '\n' <<<"$1" | sed -n "s/^$2=//p" | head -n 1; }

# pgu_record_clusters <bundle dir>: the cluster= lines of its .pg-upgrade.
pgu_record_clusters() { grep '^cluster=' "$1/.pg-upgrade" 2>/dev/null || true; }

# pgu_record_step <n>: notes a finished step in .pg-upgrade, once.
pgu_record_step() {
  grep -q "^step=$1 " "$UG_NEW/.pg-upgrade" 2>/dev/null && return 0
  printf 'step=%s at=%s\n' "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$UG_NEW/.pg-upgrade"
}

# pgu_tool <check|upgrade> <record line>: paddock-pg-upgrade for one cluster, with the settings the record holds.
pgu_tool() {
  local line="$2" vol
  vol="${UG_PROJECT}_$(pgu_field "$line" volume)"
  echo "+ paddock-pg-upgrade $1 for $(pgu_field "$line" cluster) (volume $vol, PostgreSQL $(pgu_field "$line" old) → $(pgu_field "$line" new))"
  pgu_run "$vol" "$(pgu_tool_image "$UG_NEW")" "$1" --old "$(pgu_field "$line" old)" --new "$(pgu_field "$line" new)" \
    --superuser "$(pgu_field "$line" superuser)" --locale "$(pgu_field "$line" locale)" \
    --encoding "$(pgu_field "$line" encoding)" --checksums "$(pgu_field "$line" checksums)" </dev/null
}

# pgu_old_up <what failed>: starts the old release again on its untouched clusters (decision 12 steps 3 and 4).
pgu_old_up() {
  echo "upgrade: $1 failed (see above); starting $UG_OLD_VERSION again on its unchanged PostgreSQL $UG_PG_OLD clusters" >&2
  ug_show "$UG_OLD/paddock" up </dev/null ||
    echo "upgrade: $UG_OLD/paddock up failed as well (see above): start it by hand with $UG_OLD/paddock up" >&2
}

# pgu_settings_step (step 2): the tool image is pulled while the old release still runs, then superuser, locale,
# encoding and checksum setting of each old cluster are read from the running server into .pg-upgrade.
pgu_settings_step() {
  local image tmp svc vol db out superuser locale encoding checksums
  image="$(pgu_tool_image "$UG_NEW")"
  docker image inspect "$image" >/dev/null 2>&1 || ug_show docker pull "$image" </dev/null || return 1
  tmp="$UG_NEW/.pg-upgrade.tmp"
  printf 'step=1 at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$tmp" || return 1
  while read -r svc vol db; do
    [[ -n "$svc" ]] || continue
    echo "+ $UG_OLD/paddock compose exec -T $svc psql (superuser, locale, encoding and checksums of PostgreSQL $UG_PG_OLD)"
    out="$("$UG_OLD/paddock" compose exec -T "$svc" psql -U postgres -d "$db" -AtF ' ' -c \
      "select r.rolname, d.datcollate, pg_encoding_to_char(d.encoding), current_setting('data_checksums')
       from pg_roles r, pg_database d where r.oid = 10 and d.datname = 'template0'" </dev/null)" || {
      echo "upgrade: cannot read the settings of $svc (is it running?)" >&2
      rm -f "$tmp"
      return 1
    }
    read -r superuser locale encoding checksums <<<"$out"
    if [[ ! "$superuser" =~ ^[A-Za-z_][A-Za-z0-9_]*$ || ! "$locale" =~ ^[A-Za-z0-9_.@-]+$ ||
      ! "$encoding" =~ ^[A-Za-z0-9_]+$ || ! "$checksums" =~ ^(on|off)$ ]]; then
      echo "upgrade: unexpected settings of $svc: '$out'" >&2
      rm -f "$tmp"
      return 1
    fi
    printf 'cluster=%s volume=%s database=%s old=%s new=%s superuser=%s locale=%s encoding=%s checksums=%s\n' "$svc" "$vol" \
      "$db" "$UG_PG_OLD" "$UG_PG_NEW" "$superuser" "$locale" "$encoding" "$checksums" >>"$tmp"
  done < <(pgu_clusters "$UG_HOST")
  if pgu_clusters "$UG_HOST" | grep -q '^postgres '; then
    pgu_record_system_identifier "$tmp" "$UG_OLD/paddock" compose || {
      rm -f "$tmp"
      return 1
    }
  fi
  printf 'step=2 at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$tmp"
  mv -T "$tmp" "$UG_NEW/.pg-upgrade"
}

# pgu_record_system_identifier <record file> <compose command…>: the old cluster postgres's system identifier as the
# line system-identifier=<decimal> (plan M23 amendment 2026-12-16 c, decision 25). lib.sh hands it to the backup role
# as PADDOCK_BACKUP_PRIOR_SYSTEM_IDENTIFIER: the source of the backup set's identity when no local manifest.json
# carries it. Fails when the running cluster does not answer with a decimal integer.
pgu_record_system_identifier() {
  local record="$1" id
  shift
  echo "+ old release: compose exec -T postgres psql (the system identifier of the old cluster, the backup set's identity)"
  id="$("$@" exec -T postgres psql -U postgres -d paddock -Atc 'select system_identifier from pg_control_system()' \
    </dev/null)" || id=""
  if [[ ! "$id" =~ ^-?[0-9]{1,20}$ ]]; then
    echo "upgrade: cannot read the system identifier of postgres ('$id'); it carries the backup set's identity" >&2
    return 1
  fi
  printf 'system-identifier=%s\n' "$id" >>"$record"
}

# PGU_STOP_S: how long a cluster may take to shut down before Docker kills it. A killed cluster is "in production",
# which paddock-pg-upgrade refuses: the default 10 s is short for the shutdown checkpoint of a busy database.
PGU_STOP_S=300

# pgu_down_old: the old release goes down, its clusters cleanly. Every cluster stops first with PGU_STOP_S. On a host
# with pgBackRest, stopping archives the last segments into the spool, and the old release's pgBackRest then pushes the
# spool empty while its backup role still holds the key: a segment of the old cluster left there would reach the new
# release's pgBackRest after stanza-upgrade, which refuses it and then pushes no segment behind it (plan M23 amendment
# 2026-12-16 b, fix b). Every `down` of steps 3 and 4 goes through here, a rerun's as well: the old release may have run
# again in between. The push needs the running backup role's key: when the old Paddock cluster does not run (step 4
# right after step 3 took the stack down) it wrote nothing since the last push, and the push is skipped. A failure
# starts the old release again.
pgu_down_old() {
  local line running=""
  if pgu_stanza_host "$UG_NEW" && [[ -n "$("$UG_OLD/paddock" compose ps -q --status running postgres </dev/null 2>/dev/null)" ]]; then
    running=1
  fi
  while IFS= read -r line; do
    ug_show "$UG_OLD/paddock" compose stop -t "$PGU_STOP_S" "$(pgu_field "$line" cluster)" </dev/null || {
      pgu_old_up "stopping $(pgu_field "$line" cluster)"
      return 1
    }
  done < <(pgu_record_clusters "$UG_NEW")
  if [[ -n "$running" ]]; then
    ug_show "$UG_OLD/paddock" compose run --rm --no-deps -T pgbackrest flush </dev/null || {
      pgu_old_up "pushing the old cluster's last WAL"
      return 1
    }
  fi
  ug_show "$UG_OLD/paddock" down </dev/null || {
    pgu_old_up "./paddock down"
    return 1
  }
}

# pgu_check_step (step 3): the old release goes down (pgu_down_old) and pg_upgrade --check runs for every cluster; a
# failure starts the old release again, nothing changed.
pgu_check_step() {
  local line
  pgu_down_old || return 1
  while IFS= read -r line; do
    pgu_tool check "$line" || {
      pgu_old_up "pg_upgrade --check of $(pgu_field "$line" cluster)"
      return 1
    }
  done < <(pgu_record_clusters "$UG_NEW")
  pgu_record_step 3
}

# pgu_upgrade_step (step 4): the old release goes down again (a rerun finds it running), then pg_upgrade for every
# cluster. A failure removes the new directories of the clusters already upgraded (the failing run removes its own) and
# starts the old release again.
pgu_upgrade_step() {
  local line done=() d
  pgu_down_old || return 1
  while IFS= read -r line; do
    if ! pgu_tool upgrade "$line"; then
      for d in "${done[@]}"; do
        echo "+ rm -rf $(pgu_field "$d" new)/docker in ${UG_PROJECT}_$(pgu_field "$d" volume) (the cluster upgraded before the failure)"
        pgu_run "${UG_PROJECT}_$(pgu_field "$d" volume)" --entrypoint rm "$(pgu_tool_image "$UG_NEW")" -rf \
          "/var/lib/postgresql/$(pgu_field "$d" new)/docker" </dev/null ||
          echo "upgrade: could not remove it; the next attempt's upgrade-check names it" >&2
      done
      pgu_old_up "pg_upgrade of $(pgu_field "$line" cluster)"
      return 1
    fi
    done+=("$line")
  done < <(pgu_record_clusters "$UG_NEW")
  pgu_record_step 4
}

# pgu_vacuum_step (step 6): the planner statistics pg_upgrade does not carry over.
pgu_vacuum_step() {
  local line
  while IFS= read -r line; do
    ug_show "$UG_NEW/paddock" compose exec -T "$(pgu_field "$line" cluster)" vacuumdb -U "$(pgu_field "$line" superuser)" \
      --all --analyze-in-stages --missing-stats-only </dev/null || return 1
  done < <(pgu_record_clusters "$UG_NEW")
  pgu_record_step 6
}

# pgu_stanza_step (step 7): pgBackRest moves the stanza paddock to the new cluster (stanza-upgrade, the same repository
# path, ADR 0064 amendment point 2), then the full backup post-upgrade-<release>. The key reaches pgBackRest through
# the backup role, which writes it soon after `up`: exit 3 (no key yet) is retried for two minutes.
pgu_stanza_step() {
  local i rc
  if ! pgu_stanza_host "$UG_NEW"; then
    echo "skipped: no pgBackRest on this host"
    pgu_record_step 7
    return 0
  fi
  for i in $(seq 1 24); do
    rc=0
    ug_show "$UG_NEW/paddock" compose run --rm --no-deps -T pgbackrest stanza-upgrade </dev/null || rc=$?
    ((rc == 3)) || break
    echo "waiting for the backup role to hand pgBackRest the key ($i/24)"
    sleep 5
  done
  ((rc == 0)) || return 1
  # The time before the post-upgrade backup, for the summary of the targets at the end (decision 27), also after a
  # rerun that resumes behind this step; a rerun of this step takes a new backup and records its own time.
  grep -v '^post-upgrade-backup-at=' "$UG_NEW/.pg-upgrade" >"$UG_NEW/.pg-upgrade.tmp" || true
  printf 'post-upgrade-backup-at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$UG_NEW/.pg-upgrade.tmp"
  mv -T "$UG_NEW/.pg-upgrade.tmp" "$UG_NEW/.pg-upgrade"
  # The rollback moves the stanza back only when this line says it moved (decision 13).
  grep -q '^stanza=' "$UG_NEW/.pg-upgrade" ||
    printf 'stanza=%s at=%s\n' "$UG_PG_NEW" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$UG_NEW/.pg-upgrade"
  ug_show "$UG_NEW/paddock" backup now --label "post-upgrade-$UG_NEW_VERSION" --wait </dev/null || return 1
  pgu_record_step 7
}

# PGU_TARGET_WAIT_S and PGU_TARGET_POLL_S: how long the summary waits for every target's mirror of the post-upgrade
# backup, and how often it reads the status (decision 27). PADDOCK_UPGRADE_TARGET_WAIT_S exists for the tests only.
PGU_TARGET_WAIT_S="${PADDOCK_UPGRADE_TARGET_WAIT_S:-120}"
PGU_TARGET_POLL_S=10

# pgu_target_summary: the summary of the targets after the post-upgrade backup, from the time .pg-upgrade recorded
# before it (post-upgrade-backup-at=): nothing on a host without pgBackRest or before that backup.
pgu_target_summary() {
  local at
  PGU_TARGET_LINES="" PGU_TARGET_UNREAD=""
  at="$(sed -n 's/^post-upgrade-backup-at=//p' "$UG_NEW/.pg-upgrade" 2>/dev/null | tail -n 1 || true)"
  [[ -n "$at" ]] || return 0
  pgu_target_poll "$at"
}

# pgu_target_poll <time before the post-upgrade backup>: one line per enabled target into PGU_TARGET_LINES (name,
# a tab, the state), read from ./paddock backup status (plan M23 amendment 2026-12-16 c, decision 27): its error class
# when its last error of the Paddock database's kind came after the time, "mirrored" when its last success did, else
# "not mirrored yet" once PGU_TARGET_WAIT_S passed. The mirror runs in the target's lane after the backup, so the
# summary polls; an error never fails the upgrade: the local backup is whole. A status that cannot be read sets
# PGU_TARGET_UNREAD: the summary says so instead of going silent.
pgu_target_poll() {
  local at="$1" deadline=$((SECONDS + PGU_TARGET_WAIT_S)) out lines=""
  while :; do
    if ! out="$("$UG_NEW/paddock" backup status </dev/null 2>/dev/null)" || ! grep -q '^TARGET  ' <<<"$out"; then
      PGU_TARGET_UNREAD=1
      return 0
    fi
    lines="$(awk -F '  +' -v at="$at" '
      /^TARGET  / { seen = 1; next }
      seen && NF >= 8 && $3 == "true" && ($5 == "postgres" || $5 == "-") {
        if ($7 != "-" && $8 >= at) state = $7
        else if ($6 != "-" && $6 >= at) state = "mirrored"
        else state = "not mirrored yet"
        print $1 "\t" state
      }' <<<"$out")"
    if ! grep -q $'\tnot mirrored yet$' <<<"$lines" || ((SECONDS >= deadline)); then break; fi
    sleep "$PGU_TARGET_POLL_S"
  done
  PGU_TARGET_LINES="$lines"
}

# pgu_target_report: the summary block of decision 27, last before the end of the upgrade; fails when a target has an
# error class, which ends the summary WITH WARNINGS (the exit code stays 0).
pgu_target_report() {
  local name state warn=0
  if [[ -n "${PGU_TARGET_UNREAD:-}" ]]; then
    echo "Backup targets after the post-upgrade backup: not read (./paddock backup status failed)"
    return 1
  fi
  [[ -n "${PGU_TARGET_LINES:-}" ]] || return 0
  echo "Backup targets after the post-upgrade backup:"
  while IFS=$'\t' read -r name state; do
    printf '  %-24s %s\n' "$name" "$state"
    [[ "$state" == mirrored || "$state" == "not mirrored yet" ]] || warn=1
  done <<<"$PGU_TARGET_LINES"
  ((warn == 0))
}

# --- rollback (decision 13); runs inside rollback.sh with lib.sh, after ./paddock upgrade finished step 4 ---------------

# pgu_rb_kept <new dir>: the upgrade of this directory finished pg_upgrade (step 4): the clusters run the new major and
# the old ones are kept.
pgu_rb_kept() { grep -q '^step=4 ' "$1/.pg-upgrade" 2>/dev/null; }

# pgu_rb_lines <new dir>: what the rollback does with the clusters, for its plan.
pgu_rb_lines() {
  local line first
  while IFS= read -r line; do
    echo "     $(pgu_field "$line" cluster): PostgreSQL $(pgu_field "$line" old) again on its kept cluster, no restore; $(pgu_field "$line" new)/docker becomes $(pgu_field "$line" new)/rolled-back-<UTC time>"
  done < <(pgu_record_clusters "$1")
  if pgu_stanza_host "$1"; then
    echo "     pgBackRest: stanza-upgrade of paddock back to the kept cluster with this release's pgBackRest, before the old release's backup role starts"
  fi
  first="$(pgu_record_clusters "$1" | head -n 1)"
  echo "     Everything written on PostgreSQL $(pgu_field "$first" new) since the upgrade ($(sed -n 's/^step=4 at=//p' "$1/.pg-upgrade")) is lost."
}

# pgu_rb_preflight <new dir>: every kept cluster is there with its PG_VERSION and was shut down cleanly; read only.
pgu_rb_preflight() {
  local line vol old
  while IFS= read -r line; do
    vol="${PADDOCK_PROJECT}_$(pgu_field "$line" volume)" old="$(pgu_field "$line" old)"
    # shellcheck disable=SC2016 # expanded by the container's shell
    pgu_run "$vol" --entrypoint sh "$(pgu_tool_image "$1")" -c \
      'd="/var/lib/postgresql/$1/docker"; [ "$(cat "$d/PG_VERSION" 2>/dev/null)" = "$1" ] && LC_ALL=C "/usr/lib/postgresql/$1/bin/pg_controldata" "$d" | grep -q "^Database cluster state: *shut down$"' \
      _ "$old" </dev/null || {
      echo "rollback: the kept PostgreSQL $old cluster of $(pgu_field "$line" cluster) in $vol is missing or was not shut down cleanly" >&2
      return 1
    }
  done < <(pgu_record_clusters "$1")
}

# PGU_KEPT_ENTRY: the entry of a pgBackRest one-off for the kept cluster's major. Values never go on a docker command
# line (secrets-argv_test.sh): the major arrives by name as PADDOCK_PG_KEPT_MAJOR, because ./paddock derives
# PADDOCK_PG_MAJOR from its own pin and would replace a value passed under that name.
# shellcheck disable=SC2016 # expanded by the container's shell
PGU_KEPT_ENTRY='export PADDOCK_PG_MAJOR="$PADDOCK_PG_KEPT_MAJOR"; exec /usr/local/bin/paddock-pgbackrest "$@"'

# PGU_RB_KEY_SCRIPT: stanza-upgrade in a one-off pgBackRest container with the key on stdin, for a rollback whose
# backup role does not run: the key lives in the container's tmpfs only, as in a restore's one-off; $1 is the
# repository path of the stanza.
# shellcheck disable=SC2016 # expanded by the container's shell
PGU_RB_KEY_SCRIPT='set -euo pipefail
export PADDOCK_PG_MAJOR="$PADDOCK_PG_KEPT_MAJOR"
umask 077
mkdir -p "$PADDOCK_BACKUP_RUNTIME_DIR"
cat >"$PADDOCK_BACKUP_RUNTIME_DIR/key"
printf "PADDOCK_BACKUP_REPO_PATH=%s\nPADDOCK_BACKUP_RETENTION_FULL=1\nPADDOCK_BACKUP_FULL_INTERVAL_S=86400\n" "$1" \
  >"$PADDOCK_BACKUP_RUNTIME_DIR/schedule.env"
exec /usr/local/bin/paddock-pgbackrest stanza-upgrade'

# pgu_rb_stanza_needed <new dir>: the upgrade moved the stanza paddock to the new major (stanza= in .pg-upgrade, written
# when step 7's stanza-upgrade succeeded) and no rollback has moved it back yet (stanza-back=). An upgrade that failed
# before step 7 left the stanza on the old major.
pgu_rb_stanza_needed() {
  grep -q '^stanza=' "$1/.pg-upgrade" 2>/dev/null && ! grep -q '^stanza-back=' "$1/.pg-upgrade"
}

# pgu_rb_before_down <new dir> [<key file> <repository path>]: when the stanza moved, the new major's server and
# pgBackRest stop and this release's pgBackRest points the stanza paddock at the kept cluster (stanza-upgrade without a
# server: the kept cluster must not start before the new release is down; plan M23 amendment 2026-12-16 b, item 2).
# The key comes from the running backup role; without it (exit 3: the role does not run) from the key file the
# operator entered for the restore, if any. stanza-back= records the move, so a rollback run again skips it. A failure
# starts both services again: nothing changed.
pgu_rb_before_down() {
  local new="$1" key="${2:-}" repo="${3:-}" old rc=0
  pgu_rb_stanza_needed "$new" || return 0
  old="$(pgu_field "$(pgu_record_clusters "$new" | grep '^cluster=postgres ')" old)"
  echo "+ ./paddock compose stop -t $PGU_STOP_S postgres pgbackrest"
  "$new/paddock" compose stop -t "$PGU_STOP_S" postgres pgbackrest </dev/null || return 1
  echo "+ PADDOCK_PG_KEPT_MAJOR=$old ./paddock compose run --rm --no-deps -T --entrypoint bash -e PADDOCK_PG_KEPT_MAJOR -e PGBACKREST_ONLINE=n pgbackrest stanza-upgrade"
  PADDOCK_PG_KEPT_MAJOR="$old" "$new/paddock" compose run --rm --no-deps -T --entrypoint bash -e PADDOCK_PG_KEPT_MAJOR \
    -e PGBACKREST_ONLINE=n pgbackrest -c "$PGU_KEPT_ENTRY" _ stanza-upgrade </dev/null || rc=$?
  if ((rc == 3)) && [[ -n "$key" && -f "$key" ]]; then
    echo "rollback: the backup role holds no key (it does not run); stanza-upgrade with the backup key entered above"
    echo "+ PADDOCK_PG_KEPT_MAJOR=$old ./paddock compose run --rm --no-deps -T --entrypoint bash -e PADDOCK_PG_KEPT_MAJOR -e PGBACKREST_ONLINE=n pgbackrest (key on stdin)"
    rc=0
    PADDOCK_PG_KEPT_MAJOR="$old" "$new/paddock" compose run --rm --no-deps -T --entrypoint bash -e PADDOCK_PG_KEPT_MAJOR -e PGBACKREST_ONLINE=n \
      -e PADDOCK_BACKUP_RUNTIME_DIR=/tmp/rollback-runtime pgbackrest -c "$PGU_RB_KEY_SCRIPT" stanza-upgrade "$repo" <"$key" || rc=$?
  fi
  if ((rc != 0)); then
    if ((rc == 3)); then
      echo "rollback: pgBackRest has no backup key: the backup role does not run. Start this release with ./paddock up (its backup role hands pgBackRest the key), then run ./paddock rollback again" >&2
    else
      echo "rollback: stanza-upgrade of paddock to the kept PostgreSQL $old cluster failed (see above)" >&2
    fi
    echo "rollback: starting postgres and pgbackrest again" >&2
    "$new/paddock" compose start postgres pgbackrest </dev/null || true
    return 1
  fi
  printf 'stanza-back=%s at=%s\n' "$old" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$new/.pg-upgrade"
}

# pgu_rb_after_down <new dir>: with the stack down, each new cluster's directory is renamed to rolled-back-<UTC time>
# (kept until the release after next, ADR 0064 decision 6) and the new major's WAL left in the spool of stanza paddock
# is deleted (the kept cluster's archive must not wait behind a segment of another cluster). The time is recorded in
# .pg-upgrade first (rolled-back-at=), so a rollback run again after a later failure renames what is left under the
# same name and still knows that the kept clusters hold the data: no restore may replace their volumes.
pgu_rb_after_down() {
  local new="$1" ts line vol nm image size
  ts="$(sed -n 's/^rolled-back-at=//p' "$new/.pg-upgrade" | tail -n 1)"
  if [[ ! "$ts" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    printf 'rolled-back-at=%s\n' "$ts" >>"$new/.pg-upgrade" || return 1
  fi
  image="$(pgu_tool_image "$new")"
  while IFS= read -r line; do
    vol="${PADDOCK_PROJECT}_$(pgu_field "$line" volume)" nm="$(pgu_field "$line" new)"
    echo "+ mv $nm/docker $nm/rolled-back-$ts (volume $vol)"
    # shellcheck disable=SC2016 # expanded by the container's shell
    pgu_run "$vol" --entrypoint sh "$image" -c \
      'cd "/var/lib/postgresql/$1" 2>/dev/null || exit 0; [ ! -e docker ] || mv docker "rolled-back-$2"' _ "$nm" "$ts" </dev/null ||
      return 1
  done < <(pgu_record_clusters "$new")
  if pgu_stanza_host "$new"; then
    echo "+ deleting the PostgreSQL $nm WAL left in the spool of stanza paddock"
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges -u 999:999 \
      -v "${PADDOCK_PROJECT}_pgbackrest-spool-paddock:/spool" --entrypoint find "$image" /spool -maxdepth 1 -type f -delete \
      </dev/null || return 1
  fi
  while IFS= read -r line; do
    vol="${PADDOCK_PROJECT}_$(pgu_field "$line" volume)" nm="$(pgu_field "$line" new)"
    size="$(pgu_run "$vol" --entrypoint du "$image" -sh "/var/lib/postgresql/$nm/rolled-back-$ts" </dev/null 2>/dev/null | cut -f1)" || size=""
    echo "rollback: kept $nm/rolled-back-$ts in $vol (${size:-size unknown}); a later release removes it"
  done < <(pgu_record_clusters "$new")
}

# pgu_rb_retire <new dir>: once the old release runs on the kept clusters, the record is retired, so that a later
# ./paddock upgrade from this directory starts the major upgrade again.
pgu_rb_retire() {
  local ts
  ts="$(sed -n 's/^rolled-back-at=//p' "$1/.pg-upgrade" | tail -n 1)"
  mv -T "$1/.pg-upgrade" "$1/.pg-upgrade.rolled-back-${ts:-$(date -u +%Y%m%dT%H%M%SZ)}"
}
