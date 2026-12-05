#!/usr/bin/env bash
# Regression test (`make test`, PDK-1156): the mount guards of openbao-configure.sh do not depend on pipe timing. A fake
# docker plays OpenBao and lists an existing mount first, followed by far more output than a pipe holds, so a reader
# that stops at the first match makes the writer fail with SIGPIPE on every run. `enable` must then not be called.
# shellcheck disable=SC2016 # check's conditions are expanded by its eval, not where they are written
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/secrets"
failures=0

cat >"$work/bin/docker" <<'FAKE'
#!/usr/bin/env bash
# docker compose … exec -T [-e …] openbao bao <args>: everything before "openbao bao" is Compose's.
state="$FAKE_BAO_STATE"
while [[ $# -gt 0 && "$1" != openbao ]]; do shift; done
shift 2
# The padding exceeds the pipe capacity (64 KiB) many times over.
listing() {
  if [[ "$FAKE_MOUNTS" == present ]]; then printf '%s\n' "$@"; fi
  seq 1 200000
}
case "$1 ${2:-}" in
  "secrets list") listing transit/ secret/ ;;
  "auth list") listing approle/ ;;
  "secrets enable" | "auth enable") echo "$*" >>"$state/enable-calls" ;;
  "kv get") exit 0 ;;
  "policy write") cat >/dev/null ;;
  "read -field=derived") echo true ;;
  "read -field=role_id") echo role-id ;;
  "write -f") echo secret-id ;;
  "read transit/keys/"*) [[ -e "$state/key-${2#transit/keys/}" ]] ;;
  "write transit/keys/"*) touch "$state/key-${2#transit/keys/}" ;;
  *) : ;;
esac
FAKE
chmod +x "$work/bin/docker"

# configure <present|absent>: one run against a fresh fake state; sets $enables and $status.
configure() {
  local state
  state="$(mktemp -d -p "$work")"
  status=0
  PATH="$work/bin:$PATH" FAKE_BAO_STATE="$state" FAKE_MOUNTS="$1" SECRETS_DIR="$work/secrets" PADDOCK_ENV=development \
    BAO_TOKEN=test-token bash "$here/openbao-configure.sh" >/dev/null 2>&1 || status=$?
  enables="$(cat "$state/enable-calls" 2>/dev/null || true)"
}

check() {
  if eval "$2"; then
    echo "ok   $1"
  else
    echo "FAIL $1"
    failures=$((failures + 1))
  fi
}

configure present
check "existing mounts: the run succeeds (exit $status)" '[[ "$status" == 0 ]]'
check "existing mounts: no mount is enabled again (got: ${enables//$'\n'/; })" '[[ -z "$enables" ]]'

configure absent
check "missing mounts: the run succeeds (exit $status)" '[[ "$status" == 0 ]]'
check "missing mounts: transit, secret and approle are enabled" \
  '[[ "$enables" == "secrets enable transit"$'"'"'\n'"'"'"secrets enable -path=secret kv-v2"$'"'"'\n'"'"'"auth enable approle" ]]'

if ((failures > 0)); then
  echo "$failures check(s) failed" >&2
  exit 1
fi
