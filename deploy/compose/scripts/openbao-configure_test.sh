#!/usr/bin/env bash
# Regression test (`make test`, PDK-729): openbao-configure.sh creates the Transit key backup-wrap exactly once over two
# runs, non-exportable and without plaintext backup; the api's policy may encrypt with it and never decrypt, the backup
# role's policy may decrypt (plan M15 decision 5); the same for the repository keys and for config-secrets (plan M22
# decision 19), including the ./paddock check item of config-secrets. A fake docker plays OpenBao: it keeps keys and
# policies in a directory, so no stack is needed.
# shellcheck disable=SC2016 # check's conditions are expanded by its eval, not where they are written
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/state" "$work/secrets"
failures=0

cat >"$work/bin/docker" <<'FAKE'
#!/usr/bin/env bash
# docker compose … exec -T [-e …] openbao bao <args>: everything before "openbao bao" is Compose's.
state="$FAKE_BAO_STATE"
while [[ $# -gt 0 && "$1" != openbao ]]; do shift; done
shift 2
case "$1 ${2:-}" in
  "secrets list") printf 'transit/\nsecret/\n' ;;
  "auth list") printf 'approle/\n' ;;
  "kv get") exit 0 ;;
  "policy write") cat >"$state/policy-$3" ;;
  "read -field=derived") echo true ;;
  "read -field=role_id") echo role-id ;;
  "write -f") echo secret-id ;;
  "read transit/keys/"*) [[ -e "$state/key-${2#transit/keys/}" ]] ;;
  "write transit/keys/"*)
    touch "$state/key-${2#transit/keys/}"
    echo "$*" >>"$state/key-writes"
    ;;
  *) : ;;
esac
FAKE
chmod +x "$work/bin/docker"

configure() {
  PATH="$work/bin:$PATH" FAKE_BAO_STATE="$work/state" SECRETS_DIR="$work/secrets" PADDOCK_ENV=development \
    BAO_TOKEN=test-token bash "$here/openbao-configure.sh" >/dev/null
}

check() {
  if eval "$2"; then
    echo "ok   $1"
  else
    echo "FAIL $1"
    failures=$((failures + 1))
  fi
}

configure
configure

writes="$(grep -c '^write transit/keys/backup-wrap ' "$work/state/key-writes" || true)"
check "backup-wrap created once over two runs (got $writes)" '[[ "$writes" == 1 ]]'
check "backup-wrap is aes256-gcm96, not exportable, no plaintext backup, not derived" \
  'grep -qx "write transit/keys/backup-wrap type=aes256-gcm96 exportable=false allow_plaintext_backup=false" "$work/state/key-writes"'
check "paddock-api may encrypt with backup-wrap" \
  'grep -q "^path \"transit/encrypt/backup-wrap\"" "$work/state/policy-paddock-api"'
check "paddock-api has no other path on backup-wrap" \
  '[[ "$(grep -c "backup-wrap" "$work/state/policy-paddock-api")" == 1 ]]'
check "paddock-backup may decrypt with backup-wrap" \
  'grep -q "^path \"transit/decrypt/backup-wrap\"" "$work/state/policy-paddock-backup"'
check "paddock-backup keeps the Raft snapshot" \
  'grep -q "^path \"sys/storage/raft/snapshot\"" "$work/state/policy-paddock-backup"'
for policy in "$work"/state/policy-*; do
  name="${policy##*/policy-}"
  [[ "$name" == paddock-backup ]] && continue
  check "$name cannot decrypt with backup-wrap" '! grep -q "transit/decrypt/backup-wrap" "$policy"'
done

# The repository credentials (plan M13c amendment 2026-11-09 (PDK-812)): the api encrypts, the compiler alone decrypts,
# and no role but the worker (PDK-813) touches software-repo-wrap, the key of the signing keys.
writes="$(grep -c '^write transit/keys/software-repo-credential ' "$work/state/key-writes" || true)"
check "software-repo-credential created once over two runs (got $writes)" '[[ "$writes" == 1 ]]'
check "software-repo-credential is aes256-gcm96, derived, not exportable, no plaintext backup" \
  'grep -qx "write transit/keys/software-repo-credential type=aes256-gcm96 derived=true exportable=false allow_plaintext_backup=false" "$work/state/key-writes"'
check "paddock-api may encrypt with software-repo-credential" \
  'grep -q "^path \"transit/encrypt/software-repo-credential\"" "$work/state/policy-paddock-api"'
check "paddock-compiler may decrypt with software-repo-credential" \
  'grep -q "^path \"transit/decrypt/software-repo-credential\"" "$work/state/policy-paddock-compiler"'
for policy in "$work"/state/policy-*; do
  name="${policy##*/policy-}"
  [[ "$name" == paddock-worker ]] || check "$name has nothing on software-repo-wrap" '! grep -q "software-repo-wrap" "$policy"'
  [[ "$name" == paddock-compiler ]] && continue
  check "$name cannot decrypt with software-repo-credential" '! grep -q "transit/decrypt/software-repo-credential" "$policy"'
done

# The repositories' signing keys (ADR 0050 decision 3, PDK-813): software-repo-wrap is derived, and the worker alone
# encrypts and decrypts with it.
writes="$(grep -c '^write transit/keys/software-repo-wrap ' "$work/state/key-writes" || true)"
check "software-repo-wrap created once over two runs (got $writes)" '[[ "$writes" == 1 ]]'
check "software-repo-wrap is aes256-gcm96, derived, not exportable, no plaintext backup" \
  'grep -qx "write transit/keys/software-repo-wrap type=aes256-gcm96 derived=true exportable=false allow_plaintext_backup=false" "$work/state/key-writes"'
check "paddock-worker may encrypt with software-repo-wrap" \
  'grep -q "^path \"transit/encrypt/software-repo-wrap\"" "$work/state/policy-paddock-worker"'
check "paddock-worker may decrypt with software-repo-wrap" \
  'grep -q "^path \"transit/decrypt/software-repo-wrap\"" "$work/state/policy-paddock-worker"'
check "paddock-worker keeps command-signing" \
  'grep -q "^path \"transit/sign/command-signing\"" "$work/state/policy-paddock-worker"'
check "paddock-worker has nothing on software-repo-credential" '! grep -q "software-repo-credential" "$work/state/policy-paddock-worker"'

# The configuration secrets (plan M22 decision 19, PDK-1186): config-secrets is derived; no role but the api may encrypt
# and no role but the compiler may decrypt with it, over every policy the script writes.
writes="$(grep -c '^write transit/keys/config-secrets ' "$work/state/key-writes" || true)"
check "config-secrets created once over two runs (got $writes)" '[[ "$writes" == 1 ]]'
check "config-secrets is aes256-gcm96, derived, not exportable, no plaintext backup" \
  'grep -qx "write transit/keys/config-secrets type=aes256-gcm96 derived=true exportable=false allow_plaintext_backup=false" "$work/state/key-writes"'
check "paddock-api may encrypt with config-secrets" \
  'grep -q "^path \"transit/encrypt/config-secrets\"" "$work/state/policy-paddock-api"'
check "paddock-compiler may decrypt with config-secrets" \
  'grep -q "^path \"transit/decrypt/config-secrets\"" "$work/state/policy-paddock-compiler"'
policies=0
for policy in "$work"/state/policy-*; do
  policies=$((policies + 1))
  name="${policy##*/policy-}"
  if [[ "$name" == paddock-api ]]; then
    check "$name holds exactly one path on config-secrets" '[[ "$(grep -c "config-secrets" "$policy")" == 1 ]]'
  elif [[ "$name" == paddock-compiler ]]; then
    check "$name holds exactly one path on config-secrets" '[[ "$(grep -c "config-secrets" "$policy")" == 1 ]]'
  else
    check "$name has nothing on config-secrets" '! grep -q "config-secrets" "$policy"'
  fi
done
check "every policy of the script was checked (got $policies)" '[[ "$policies" -ge 8 ]]'

# The ./paddock check item config_secrets_check (lib.sh): a fake bao CLI answers from FAKE_KEY (absent, true, false)
# and FAKE_POLICIES (the policy directory); FAKE_TOKEN=bad refuses the token.
fake_bao() {
  case "$1 ${2:-}" in
    "token lookup") [[ "${FAKE_TOKEN:-}" != bad ]] ;;
    "read -field=derived") [[ "$FAKE_KEY" != absent ]] && echo "$FAKE_KEY" ;;
    "policy read") cat "$FAKE_POLICIES/policy-$3" 2>/dev/null ;;
    *) return 1 ;;
  esac
}
item() { (
  # shellcheck source=lib.sh
  . "$here/lib.sh"
  config_secrets_check fake_bao
) }
out="$(FAKE_KEY=true FAKE_POLICIES="$work/state" item)" && rc=0 || rc=$?
check "check item: PASS after the configuration (rc $rc)" '[[ "$rc" == 0 && "$out" == PASS* ]]'
out="$(FAKE_KEY=absent FAKE_POLICIES="$work/state" item)" && rc=0 || rc=$?
check "check item: FAIL for a missing key (rc $rc)" '[[ "$rc" == 1 && "$out" == FAIL* && "$out" == *"does not exist"* ]]'
out="$(FAKE_KEY=false FAKE_POLICIES="$work/state" item)" && rc=0 || rc=$?
check "check item: FAIL for a key that is not derived (rc $rc)" '[[ "$rc" == 1 && "$out" == *"not derived"* ]]'
mkdir -p "$work/old"
grep -v "config-secrets" "$work/state/policy-paddock-api" >"$work/old/policy-paddock-api"
cp "$work/state/policy-paddock-compiler" "$work/old/policy-paddock-compiler"
out="$(FAKE_KEY=true FAKE_POLICIES="$work/old" item)" && rc=0 || rc=$?
check "check item: FAIL for a policy of the previous release (rc $rc)" '[[ "$rc" == 1 && "$out" == *"paddock-api may not encrypt"* && "$out" != *"paddock-compiler"* ]]'
out="$(FAKE_TOKEN=bad FAKE_KEY=true FAKE_POLICIES="$work/state" item)" && rc=0 || rc=$?
check "check item: WARN, never PASS, without a usable token (rc $rc)" '[[ "$rc" == 0 && "$out" == WARN*"not checked"* ]]'

if [[ "$failures" -gt 0 ]]; then
  echo "$failures check(s) failed"
  exit 1
fi
