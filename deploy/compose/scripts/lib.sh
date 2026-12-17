# Shared helpers for the bootstrap scripts and the operator bundle's ./paddock. Sourced, not executed.
# shellcheck shell=bash

COMPOSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECRETS_DIR="${SECRETS_DIR:-$COMPOSE_DIR/.secrets}"

# The Compose file sets: the single source of truth for the Makefile, the operator bundle (deploy/bundle/) and
# server/internal/prodcheck/compose_test.go, which read these lines literally (plan M7b decision 18).
DEV_FILES="compose.yaml compose.audit.yaml compose.auto-unseal.yaml compose.dev.yaml"
DEV_BACKUP_FILES="compose.backup.yaml compose.backup.dev.yaml"
PROD_FILES_controlplane="compose.yaml compose.prod.yaml compose.backup.yaml"
PROD_FILES_audit="compose.audit.yaml compose.audit.prod.yaml"
PROD_FILES_lab="compose.yaml compose.prod.yaml compose.audit.yaml compose.lab.yaml"
LAB_BACKUP_FILES="compose.backup.yaml"
# The unsealer of the automatic unseal of OpenBao (ADR 0035), on a control-plane or lab host with PADDOCK_AUTO_UNSEAL=yes.
AUTO_UNSEAL_FILES="compose.auto-unseal.yaml"
# The import of the host key file of an installation older than 0.1.0-alpha.9 (decisions-alpha9 item 63): compose_files
# appends it on a host with backups only while .secrets/backup_encryption_key exists, which fresh installations never get.
BACKUP_LEGACY_KEY_FILES="compose.backup-legacy-key.yaml"
# The volume backup targets rendered by ./paddock backup-target apply (plan M15 decision 20): host-local, mode 0600, it
# holds the SMB passwords, never shipped or committed. compose_files appends it on a host with backups.
BACKUP_TARGETS_FILE="$COMPOSE_DIR/compose.backup-targets.yaml"

# redact_tokens replaces the value of every token=<value> field, and of every "token": "<value>" field of the JSON
# lines Authentik writes in a container, in a log stream: Authentik 2026.8.3 logs the raw refresh token of a refused
# refresh ("Refresh token is revoked", providers/oauth2/token/refresh_token.py), and Paddock's rule is that no secret
# is ever printed (RR-63). -u keeps `logs -f` live instead of block-buffered.
redact_tokens() { sed -u -E -e 's/(token=)[A-Za-z0-9._~+\/=-]+/\1<redacted>/g' -e 's/("token": ?")[^"]*/\1<redacted>/g'; }

# redact_mount_secrets replaces everything after password= on a line: Docker prints a volume's mount options in its mount
# errors, and Compose prints them in its configuration (decisions-alpha9 item 35). The password is the last option of a
# rendered SMB volume, so only it is lost. Behind Docker's own mask the errno stays (": permission denied" tells a wrong
# login from an unreachable share); it is only lower-case words, so no quoted Compose value passes as one.
redact_mount_secrets() { sed -u -E 's/(password=)(\*{8}(: [a-z][a-z ]*)|.*)$/\1<redacted>\3/'; }

# run_redacted <command…>: runs the command with its stderr through redact_mount_secrets and keeps its exit code.
run_redacted() { { "$@" 2>&1 1>&3 3>&- | redact_mount_secrets >&2; } 3>&1; }

# env_value <name>: value from the process environment, else from .env, else from .env.example.
env_value() {
  local name="$1" file
  if [[ -n "${!name:-}" ]]; then
    printf '%s' "${!name}"
    return
  fi
  for file in "$COMPOSE_DIR/.env" "$COMPOSE_DIR/.env.example"; do
    if [[ -f "$file" ]] && grep -q "^${name}=" "$file"; then
      grep "^${name}=" "$file" | tail -1 | cut -d= -f2-
      return
    fi
  done
}

# pg_major_of <image reference>: the PostgreSQL major of an official postgres image reference (postgres:18.7@sha256:…
# prints 18), the directory below /var/lib/postgresql in which that image keeps its cluster (plan M23 decision 2). Any
# other reference returns 2.
pg_major_of() {
  if [[ "${1:-}" =~ ^([^@]*/)?postgres:([0-9]+)\. ]]; then
    printf '%s\n' "${BASH_REMATCH[2]}"
    return 0
  fi
  echo "pg_major_of: '${1:-}' is no postgres:<major>.<minor> image reference" >&2
  return 2
}

# require_development refuses to run the development-only path in production (plan M0 decision 20).
require_development() {
  local env
  env="$(env_value PADDOCK_ENV)"
  if [[ "$env" != "development" ]]; then
    echo "refusing to run: PADDOCK_ENV is '${env:-unset}', this script is for development only." >&2
    echo "For production follow docs/operations/install.md." >&2
    exit 1
  fi
}

# compose_files prints the Compose files of this host, one per line: the development set (plus the backup files when
# BACKUP is set) or the production set of PADDOCK_HOST (on a control-plane or lab host plus the unsealer when
# PADDOCK_AUTO_UNSEAL is yes, on a lab host plus the backup file when PADDOCK_LAB_BACKUP is yes, on a host with backups
# plus the legacy key import while .secrets/backup_encryption_key exists), then every path of PADDOCK_COMPOSE_EXTRA (space-separated absolute paths; the CI smoke test's overlay, empty
# otherwise). Returns 2 when a production host has no valid PADDOCK_HOST.
# backup_root_mount <root>: the docker run arguments that make the parent of the local backup root (default
# /srv/paddock-backup) visible at its own path, read-only. prod-check lstats the root itself, so a symlink, a file or an
# open mode is seen as it is on the host; a mount of the root would follow a symlink. A root that is not a clean
# absolute path of two elements or more, or whose parent is missing, mounts nothing (prod-check reports the root).
backup_root_mount() {
  local root="${1:-/srv/paddock-backup}" parent
  [[ "$root" == /*/* && "$root" != */ && "$root" != *//* && "$root" != */./* && "$root" != */../* ]] || return 0
  parent="${root%/*}"
  [[ "$parent" == /?* && -d "$parent" ]] || return 0
  printf '%s\n' --mount "type=bind,src=$parent,dst=$parent,readonly"
}

# remove_seq_leftovers <bundle dir> removes the .bundle-seq.replaced.<mktemp suffix> directories that migrate-from
# keeps aside (PDK-980, plan M16 note 2026-11-11) and reports each one. Only root can delete them (uid 999 owns them),
# so without root it does nothing and ./paddock check keeps warning. It never follows a symlink (the bundle directory
# and every entry are checked), matches only the exact name below the directory, and does nothing while bundle-seq/ is
# missing: after migrate-from's double failure the aside is then the release's only copy of the high-water file.
remove_seq_leftovers() {
  local dir="$1" d
  [[ "$(id -u)" == 0 ]] || return 0
  [[ -d "$dir" && ! -L "$dir" && -d "$dir/bundle-seq" && ! -L "$dir/bundle-seq" ]] || return 0
  for d in "$dir"/.bundle-seq.replaced.*; do
    [[ "${d##*/}" =~ ^\.bundle-seq\.replaced\.[A-Za-z0-9]+$ && -d "$d" && ! -L "$d" ]] || continue
    if rm -rf --one-file-system -- "$d"; then
      echo "removed the bundle-seq/ kept aside by an earlier upgrade: $d"
    else
      echo "WARN  could not remove $d; remove it with: sudo rm -rf $d" >&2
    fi
  done
  return 0
}

# backup_host succeeds on a production host that runs the backup role: the control plane, or a lab host with
# PADDOCK_LAB_BACKUP=yes.
backup_host() {
  [[ "$(env_value PADDOCK_ENV)" != development ]] || return 1
  case "$(env_value PADDOCK_HOST)" in
    controlplane) return 0 ;;
    lab) [[ "$(env_value PADDOCK_LAB_BACKUP)" == yes ]] ;;
    *) return 1 ;;
  esac
}

compose_files() {
  local files f host
  if [[ "$(env_value PADDOCK_ENV)" == development ]]; then
    files="$DEV_FILES${BACKUP:+ $DEV_BACKUP_FILES}"
  else
    host="$(env_value PADDOCK_HOST)"
    case "$host" in
      controlplane)
        files="$PROD_FILES_controlplane"
        if [[ "$(env_value PADDOCK_AUTO_UNSEAL)" == yes ]]; then files+=" $AUTO_UNSEAL_FILES"; fi
        ;;
      audit) files="$PROD_FILES_audit" ;;
      # compose.backup.yaml last: its worker secrets add to the !override list of compose.prod.yaml (plan M8a).
      lab)
        files="$PROD_FILES_lab"
        if [[ "$(env_value PADDOCK_AUTO_UNSEAL)" == yes ]]; then files+=" $AUTO_UNSEAL_FILES"; fi
        if [[ "$(env_value PADDOCK_LAB_BACKUP)" == yes ]]; then files+=" $LAB_BACKUP_FILES"; fi
        ;;
      *)
        echo "set PADDOCK_HOST to controlplane, audit or lab in .env (is '${host:-unset}')" >&2
        return 2
        ;;
    esac
  fi
  # -e or -L: a present but broken key file (a directory, a dangling link) is mounted and fails the start, never skipped.
  f="$COMPOSE_DIR/.secrets/backup_encryption_key"
  if [[ -e "$f" || -L "$f" ]] && backup_host; then files+=" $BACKUP_LEGACY_KEY_FILES"; fi
  for f in $files; do printf '%s\n' "$COMPOSE_DIR/$f"; done
  # BACKUP_TARGETS_OVERLAY replaces the rendered file (backup-target apply tries a new one first); empty leaves it out.
  f="${BACKUP_TARGETS_OVERLAY-$BACKUP_TARGETS_FILE}"
  if [[ -n "$f" && -f "$f" ]] && backup_host; then printf '%s\n' "$f"; fi
  for f in ${PADDOCK_COMPOSE_EXTRA:-}; do printf '%s\n' "$f"; done
}

compose() {
  local files f args=()
  files="$(compose_files)" || exit 2
  while IFS= read -r f; do args+=(-f "$f"); done <<<"$files"
  docker compose --project-directory "$COMPOSE_DIR" -p "$PADDOCK_PROJECT" \
    --env-file "$COMPOSE_DIR/versions.env" --env-file "$COMPOSE_DIR/.env" "${args[@]}" "$@"
}

# export_rc_host <alias> <endpoint> <access key variable> <secret key variable>: exports RC_HOST_<alias>, from which
# the rc client defines the alias, so the RustFS credentials reach the container by name (`-e RC_HOST_<alias>`) and
# never travel on a command line the way `rc alias set` would put them (PDK-036). Both keys are percent-encoded,
# which rc decodes.
export_rc_host() {
  local alias="$1" endpoint="$2" access="${!3}" secret="${!4}"
  export "RC_HOST_$alias=${endpoint%%://*}://$(percent_encode "$access"):$(percent_encode "$secret")@${endpoint#*://}"
}

# percent_encode <value>: the value with every byte outside the URL's unreserved set as %XX.
percent_encode() {
  local LC_ALL=C s="$1" out="" c i
  for ((i = 0; i < ${#s}; i++)); do
    c="${s:i:1}"
    case "$c" in
      [A-Za-z0-9._~-]) out+="$c" ;;
      *) out+="$(printf '%%%02X' "'$c")" ;;
    esac
  done
  printf '%s' "$out"
}

# rc_user_absent <command…>: runs the command, an `rc admin user info` of one user, and succeeds when rc reports the
# user as not found, fails when the user exists and aborts the script on every other error. `rc admin user add` on an
# existing user replaces its secret and keeps its policy (PDK-036 review 1), so a timeout or an auth failure must not
# be taken for a missing user. rc v0.1.36 exits 5 for any missing resource, an unknown alias included, hence the text.
rc_user_absent() {
  local out status=0
  out="$("$@" 2>&1 >/dev/null)" || status=$?
  case "$status" in
    0) return 1 ;;
    5) [[ "$out" == *"User '"*"' not found"* ]] && return 0 ;;
  esac
  printf 'rc admin user info failed (exit %s): %s\n' "$status" "$out" >&2
  exit 1
}

# rc_policy_absent <command…>: rc_user_absent for an `rc admin policy info` of one policy. Taking an error for a missing
# policy would skip a removal that narrows a credential, and the bootstrap would report success.
rc_policy_absent() {
  local out status=0
  out="$("$@" 2>&1 >/dev/null)" || status=$?
  case "$status" in
    0) return 1 ;;
    5) [[ "$out" == *"Policy '"*"' not found"* ]] && return 0 ;;
  esac
  printf 'rc admin policy info failed (exit %s): %s\n' "$status" "$out" >&2
  exit 1
}

# rc_policy_missing <rc function> <alias> <policy>: whether the policy does not exist; aborts on any other rc error.
rc_policy_missing() { rc_policy_absent "$1" "rc admin policy info $2 $3"; }

# rc_require_successor <rc function> <alias> <obsolete policy> <access key variable> <successor policy>: when the obsolete
# policy still exists, aborts unless the user also holds the successor, so that removing the obsolete one cannot leave
# the user without the grant it needs; nothing when the obsolete policy is gone.
rc_require_successor() {
  local rcf="$1" alias="$2" name="$3" key="$4" successor="$5" info
  if rc_policy_absent "$rcf" "rc admin policy info $alias $name"; then
    return 0
  fi
  info="$("$rcf" "rc admin user info --json -- $alias \"\$$key\"")" || {
    echo "rc admin user info failed for the holder of $name" >&2
    exit 1
  }
  if [[ "$info" != *"\"$successor\""* ]]; then
    echo "refusing to remove the former policy $name: its holder lacks $successor; run ./paddock bootstrap buckets" >&2
    exit 1
  fi
}

# rc_ensure_policies <rc function> <alias> <access key variable> <policy>…: attaches the named policies the user lacks
# and keeps every policy it holds, in both modes of the bucket bootstrap, so that an upgrade gives an existing user a
# grant that ships as a new policy (plan M17 amendment w point 2). rc admin policy attach replaces a user's policies
# with the ones it names, hence one attach of the union. Nothing when the user holds them all. Aborts on every rc error
# and on an answer without a policy list, which would otherwise drop the user's other policies; prints policy names
# only, never a key.
rc_ensure_policies() {
  local rcf="$1" alias="$2" key="$3" info p held missing=() union
  shift 3
  info="$("$rcf" "rc admin user info --json -- $alias \"\$$key\"" </dev/null)" || {
    echo "rc admin user info failed for the bundles user for $1" >&2
    exit 1
  }
  # Fail closed: only a list of quoted names opening on the line of "policies", or an explicit null (no policies), is
  # read; any other shape would attach the named policies alone and drop the user's others.
  held="$(awk '
    function done(v) { print v; finished = 1; exit }
    /"policies":/ && !collecting {
      rest = substr($0, index($0, "\"policies\":") + 11)
      if (rest ~ /^[ \t]*null[ \t\r]*(,|}|$)/) done("")
      if (rest !~ /^[ \t]*\[/) exit
      collecting = 1
      text = substr(rest, index(rest, "[") + 1)
    }
    collecting && !/"policies":/ { text = text " " $0 }
    collecting && /\]/ {
      sub(/\].*/, "", text)
      n = split(text, names, ",")
      out = ""
      for (i = 1; i <= n; i++) {
        if (names[i] ~ /^[ \t\r\n]*$/ && n == 1) break
        if (names[i] !~ /^[ \t\r\n]*"[A-Za-z0-9_.@=+-]+"[ \t\r\n]*$/) exit
        gsub(/[ \t\r\n"]/, "", names[i])
        out = out (out == "" ? "" : ",") names[i]
      }
      done(out)
    }
    END { if (!finished) exit 3 }
  ' <<<"$info")" || {
    echo "rc admin user info returned no policy list for the bundles user for $1" >&2
    exit 1
  }
  for p in "$@"; do
    [[ ",$held," == *",$p,"* ]] || missing+=("$p")
  done
  if ((${#missing[@]} == 0)); then
    echo "bundles user for $1 holds $(IFS=,; echo "$*"), left as it is"
    return 0
  fi
  union="$held"
  for p in "${missing[@]}"; do union+="${union:+,}$p"; done
  "$rcf" "rc admin policy attach $alias $union --user=\"\$$key\" >/dev/null" </dev/null || {
    echo "rc admin policy attach failed for the bundles user for $1" >&2
    exit 1
  }
  echo "attached $(IFS=,; echo "${missing[*]}") to the bundles user for $1"
}

# rc_remove_policy <rc function> <alias> <policy> <access key variable>: detaches the policy from the user, if attached,
# and removes it; nothing when the policy is absent, so a rerun after a partial removal completes it. RustFS refuses
# to remove a policy still attached ("policy in use"), and every rc error aborts the script.
rc_remove_policy() {
  local rcf="$1" alias="$2" name="$3" key="$4" info
  if rc_policy_absent "$rcf" "rc admin policy info $alias $name"; then
    return 0
  fi
  info="$("$rcf" "rc admin user info --json -- $alias \"\$$key\"")" || {
    echo "rc admin user info failed for the holder of $name" >&2
    exit 1
  }
  if [[ "$info" == *"\"$name\""* ]]; then
    "$rcf" "rc admin policy detach $alias $name --user=\"\$$key\" >/dev/null" || {
      echo "rc admin policy detach $name failed" >&2
      exit 1
    }
  fi
  "$rcf" "rc admin policy rm $alias $name >/dev/null" || {
    echo "rc admin policy rm $name failed" >&2
    exit 1
  }
  echo "removed the former policy $name"
}

# rc_policy_holders <rc function> <alias> <policy>: the access keys of the users that hold the policy, one per line, from
# `rc admin user list --json`; aborts when the listing fails. Only access keys leave this function. With a fourth
# argument `detail`, each line is `<access key><TAB><all policies of the user, comma separated>`.
rc_policy_holders() {
  local rcf="$1" alias="$2" policy="$3" detail="${4:-}" out
  out="$("$rcf" "rc admin user list $alias --json" </dev/null)" || {
    echo "rc admin user list failed" >&2
    exit 1
  }
  awk -v want="\"$policy\"" -v detail="$detail" '
    /"accessKey":/ { split($0, f, "\""); key = f[4] }
    /"policies":/ {
      collecting = 1
      text = substr($0, index($0, "[") + 1)
    }
    collecting && !/"policies":/ { text = text " " $0 }
    collecting && /\]/ {
      collecting = 0
      sub(/\].*/, "", text)
      n = split(text, names, ",")
      all = ""
      hit = 0
      for (i = 1; i <= n; i++) {
        gsub(/[ \t\r\n]/, "", names[i])
        if (names[i] == want) hit = 1
        gsub(/"/, "", names[i])
        all = all (i > 1 ? "," : "") names[i]
      }
      if (hit) print detail == "" ? key : key "\t" all
    }
  ' <<<"$out"
}

# rc_prune_policy_holders <rc function> <alias> <policy> <current access key> [<protected access key>…]: leaves exactly
# one user with the policy, the current one, and takes it from every other holder (PDK-1054d). A stale holder whose only
# policy this is is removed; one that holds another policy too keeps its account and loses only this policy (detach,
# which leaves the others attached), with a warning, so that nothing else's access is taken away. It changes nothing
# unless the current key is listed as a holder, so a listing it cannot read never empties the store, and never touches a
# protected key (the other policy's current user). Matches by the policy name only. Prints the access key ID of an
# affected user, never a secret; rc output stays out of the log because a listing names keys. The rc commands name the
# key as $STALE_ACCESS_KEY, which the rc function must pass into its container.
rc_prune_policy_holders() {
  local rcf="$1" alias="$2" policy="$3" current="$4" out line h pols seen="" p protected holders=()
  shift 4
  out="$(rc_policy_holders "$rcf" "$alias" "$policy" detail)" || exit 1
  # An array, not a here-string loop: the rc container reads stdin and would swallow the remaining holders.
  mapfile -t holders <<<"$out"
  for line in "${holders[@]}"; do
    [[ "${line%%$'\t'*}" != "$current" ]] || seen=1
  done
  if [[ -z "$seen" ]]; then
    echo "cannot confirm the current holder of $policy in the user listing: no stale user was changed" >&2
    exit 1
  fi
  for line in "${holders[@]}"; do
    h="${line%%$'\t'*}" pols="${line#*$'\t'}"
    [[ -n "$h" && "$h" != "$current" ]] || continue
    protected=""
    for p in "$@"; do [[ "$h" != "$p" ]] || protected=1; done
    [[ -z "$protected" ]] || continue
    if [[ "$pols" == "$policy" ]]; then
      STALE_ACCESS_KEY="$h" "$rcf" "rc admin user rm -- $alias \"\$STALE_ACCESS_KEY\" >/dev/null" </dev/null || {
        echo "rc admin user rm failed for a stale holder of $policy" >&2
        exit 1
      }
      echo "removed the stale $policy user $h (its key is in no key file)"
    else
      STALE_ACCESS_KEY="$h" "$rcf" "rc admin policy detach $alias $policy --user=\"\$STALE_ACCESS_KEY\" >/dev/null" </dev/null || {
        echo "rc admin policy detach $policy failed for a stale holder" >&2
        exit 1
      }
      echo "warning: the user $h holds $policy and other policies: kept its account, detached $policy only"
    fi
  done
}

# offboard_users_check <rc function> <alias> <bundles offboard access key> <escrow offboard access key>: the
# `./paddock check` item for the organization deletion's users (PDK-1054d), in the checklist's format. FAIL when a
# policy is held by more than one user or by a key that is not the key file's, or by none; WARN when the store cannot be
# listed (the stack is down). Returns 1 on FAIL. Only access key IDs are printed.
offboard_users_check() {
  local rcf="$1" alias="$2" pair policy key holders h n problems=()
  for pair in "paddock-bundles-offboard $3" "paddock-escrow-offboard $4"; do
    policy="${pair%% *}" key="${pair#* }"
    if ! holders="$(rc_policy_holders "$rcf" "$alias" "$policy" 2>/dev/null)"; then
      echo "WARN  object store: one organization deletion user per policy"
      echo "      - not checked: listing the users of the object store failed"
      return 0
    fi
    n=0
    while IFS= read -r h; do
      [[ -n "$h" ]] || continue
      n=$((n + 1))
      [[ "$h" == "$key" ]] || problems+=("$policy is held by the access key $h, which is not the key file's")
    done <<<"$holders"
    ((n > 0)) || problems+=("no user holds $policy: run ./paddock bootstrap buckets")
    ((n < 2)) || problems+=("$n users hold $policy: run ./paddock bootstrap buckets --add-missing to remove the stale ones")
  done
  if ((${#problems[@]} == 0)); then
    echo "PASS  object store: one organization deletion user per policy"
    return 0
  fi
  echo "FAIL  object store: one organization deletion user per policy"
  printf '      - %s\n' "${problems[@]}"
  return 1
}

# config_secrets_check <bao command...>: the `./paddock check` item for the Transit key of the configuration secrets
# (plan M22 decision 19, PDK-1186): config-secrets exists and is derived, paddock-api may encrypt with it and
# paddock-compiler may decrypt with it. The command runs the bao CLI with a token that may read keys and policies (the
# root token in BAO_TOKEN). WARN when OpenBao cannot be asked (no token, sealed, unreachable), never a pass. Returns 1 on
# FAIL. Prints no key material: Transit never returns it for a key that is not exportable.
config_secrets_check() {
  local item="openbao: transit key config-secrets and its policies" problems=() policy derived
  if ! "$@" token lookup >/dev/null 2>&1; then
    echo "WARN  $item"
    echo "      - not checked: OpenBao refused the token in BAO_TOKEN or is sealed or unreachable"
    return 0
  fi
  if ! derived="$("$@" read -field=derived transit/keys/config-secrets 2>/dev/null)"; then
    problems+=("the key does not exist: run ./paddock bootstrap openbao with the root token in BAO_TOKEN")
  elif [[ "$derived" != true ]]; then
    problems+=("the key is not derived; see docs/operations/openbao.md")
  fi
  policy="$("$@" policy read paddock-api 2>/dev/null)" || policy=""
  grep -q '^path "transit/encrypt/config-secrets"' <<<"$policy" ||
    problems+=("paddock-api may not encrypt with it: run ./paddock bootstrap openbao")
  policy="$("$@" policy read paddock-compiler 2>/dev/null)" || policy=""
  grep -q '^path "transit/decrypt/config-secrets"' <<<"$policy" ||
    problems+=("paddock-compiler may not decrypt with it: run ./paddock bootstrap openbao")
  if ((${#problems[@]} == 0)); then
    echo "PASS  $item"
    return 0
  fi
  echo "FAIL  $item"
  printf '      - %s\n' "${problems[@]}"
  return 1
}

# offboard_bundles_statements <bucket>, offboard_escrow_statements <bucket>: the policy statements of the organization
# deletion's credentials (plan M17 amendment k point 1). List and delete only, each limited to the organizations'
# prefixes; no s3:GetObject, so a leaked credential destroys but never discloses (RR-140). rustfs-offboard_test.sh
# parses them.
offboard_bundles_statements() {
  printf '[{"Effect":"Allow","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::%s"],"Condition":{"StringLike":{"s3:prefix":["org/*","apt/*"]}}},{"Effect":"Allow","Action":["s3:DeleteObject"],"Resource":["arn:aws:s3:::%s/org/*","arn:aws:s3:::%s/apt/*"]}]' \
    "$1" "$1" "$1"
}
offboard_escrow_statements() {
  printf '[{"Effect":"Allow","Action":["s3:ListBucket","s3:ListBucketVersions"],"Resource":["arn:aws:s3:::%s"],"Condition":{"StringLike":{"s3:prefix":["org/*"]}}},{"Effect":"Allow","Action":["s3:DeleteObject","s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::%s/org/*/devices/*/luks-header/*","arn:aws:s3:::%s/org/*/devices/*/diagnostics/*"]}]' \
    "$1" "$1" "$1"
}

PADDOCK_PROJECT="${PADDOCK_PROJECT:-$(env_value PADDOCK_PROJECT)}"
PADDOCK_PROJECT="${PADDOCK_PROJECT:-paddock}"

# A second development stack of the host runs from its own checkout, whose .env names its PADDOCK_INSTANCE
# (docs/operations/local-dev.md, "Running a second dev stack"): a command meant for one instance must never reach the
# stack of another checkout, which other people may be using.
if [[ -n "${PADDOCK_INSTANCE:-}" && -f "$COMPOSE_DIR/.env" ]]; then
  _instance="$(sed -n 's/^PADDOCK_INSTANCE=//p' "$COMPOSE_DIR/.env" | tail -1)"
  if [[ "$PADDOCK_INSTANCE" != "${_instance:-1}" ]]; then
    echo "refusing to run: PADDOCK_INSTANCE is $PADDOCK_INSTANCE, but $COMPOSE_DIR/.env belongs to instance ${_instance:-1}" >&2
    exit 1
  fi
  unset _instance
fi

set -a
# shellcheck disable=SC1091
. "$COMPOSE_DIR/versions.env"
set +a

# The majors of the two PostgreSQL pins (plan M23 decision 2), derived from this directory's versions.env and never set
# by hand: compose.backup.yaml hands them to pgBackRest, which finds each cluster in /var/lib/postgresql/<major>/docker.
# Derived here, after versions.env, so that a script that sources another release's lib.sh (rollback.sh) gets that
# release's majors.
PADDOCK_PG_MAJOR="$(pg_major_of "${POSTGRES_IMAGE:-}")" || { echo "versions.env: POSTGRES_IMAGE has no PostgreSQL major" >&2; exit 2; }
AUTHENTIK_PG_MAJOR="$(pg_major_of "${AUTHENTIK_POSTGRES_IMAGE:-}")" ||
  { echo "versions.env: AUTHENTIK_POSTGRES_IMAGE has no PostgreSQL major" >&2; exit 2; }
export PADDOCK_PG_MAJOR AUTHENTIK_PG_MAJOR

# The system identifier of the Paddock cluster before a PostgreSQL major upgrade, which ./paddock upgrade (and make
# pg-upgrade) record in .pg-upgrade: compose.backup.yaml hands it to the backup role, which derives the backup set's
# identity from it when no local manifest.json carries one (plan M23 amendment 2026-12-16 c, decision 25). Empty
# without the record.
PADDOCK_BACKUP_PRIOR_SYSTEM_IDENTIFIER="$(sed -n 's/^system-identifier=//p' "$COMPOSE_DIR/.pg-upgrade" 2>/dev/null | tail -n 1 || true)"
export PADDOCK_BACKUP_PRIOR_SYSTEM_IDENTIFIER

# Compose prefers the process environment over its env files, and the line above has just exported versions.env; so
# an operator's .env override of the Paddock images (a mirrored registry, plan M7b decision 12) is applied here.
for _image_var in PADDOCK_IMAGE PADDOCK_COMPILER_IMAGE PADDOCK_PGBACKREST_IMAGE PADDOCK_PG_UPGRADE_IMAGE; do
  if [[ -f "$COMPOSE_DIR/.env" ]] && grep -q "^${_image_var}=" "$COMPOSE_DIR/.env"; then
    export "$_image_var=$(grep "^${_image_var}=" "$COMPOSE_DIR/.env" | tail -1 | cut -d= -f2-)"
  fi
done
unset _image_var
