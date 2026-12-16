#!/usr/bin/env bash
# Test (`make test`, plan M23 amendment 2026-12-16 b) of pg-major-guard.sh, which ./paddock up and make up run first:
# a PostgreSQL volume holding a cluster of another major but none of the pinned one refuses the start, naming
# ./paddock upgrade, the rollback's previous release or, on a development stack, make pg-upgrade; a missing volume, an
# empty one and a volume with the pinned major beside the old one pass; Authentik's volume is compared with its own pin.
# docker is a stub on PATH that answers from FIXTURE_<volume> (the <major>/docker directories it holds).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
check() { # check <name> <condition result 0|1>
  if [[ "$2" == 0 ]]; then echo "ok   $1"; else echo "FAIL $1"; failures=$((failures + 1)); fi
}

mkdir -p "$work/bin" "$work/c/scripts"
cat >"$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >>"$FIXTURE_CALLS"
var() { local v="${1#t_}"; v="${v//-/_}"; echo "FIXTURE_${v}"; }
case "$1 $2" in
  "volume inspect") n="$(var "$3")"; [[ -n "${!n+set}" ]] ;;
  "run "*)
    for a in "$@"; do
      case "$a" in *:/v:ro) n="$(var "${a%%:*}")"; printf '%b' "${!n:-}" ;; esac
    done
    ;;
esac
STUB
chmod +x "$work/bin/docker"
cp "$here/lib.sh" "$here/pg-major-guard.sh" "$work/c/scripts/"
printf 'POSTGRES_IMAGE=postgres:19.0@sha256:aa\nAUTHENTIK_POSTGRES_IMAGE=postgres:18.7@sha256:bb\n' >"$work/c/versions.env"
export PATH="$work/bin:$PATH" FIXTURE_CALLS="$work/calls"

# guard <PADDOCK_ENV> <fixture assignments…>: runs the guard with the volumes the assignments define; output in $out.
guard() {
  local env="$1" rc=0
  shift
  printf 'PADDOCK_ENV=%s\nPADDOCK_PROJECT=t\nPADDOCK_HOST=%s\n' "$env" "${GUARD_HOST:-lab}" >"$work/c/.env"
  : >"$work/calls"
  out="$(env -u PADDOCK_INSTANCE -u POSTGRES_IMAGE -u AUTHENTIK_POSTGRES_IMAGE -u PADDOCK_PROJECT "$@" \
    bash "$work/c/scripts/pg-major-guard.sh" 2>&1)" || rc=$?
  return "$rc"
}

rc=0
guard production || rc=$?
check "no volume yet (a new installation) passes (exit $rc)" "$([[ $rc == 0 ]] && echo 0 || echo 1)"

rc=0
guard production FIXTURE_postgres_data='' || rc=$?
check "an empty volume passes (exit $rc)" "$([[ $rc == 0 ]] && echo 0 || echo 1)"

rc=0
guard production FIXTURE_postgres_data='18/docker\n19/docker\n' FIXTURE_authentik_postgres_data='18/docker\n' || rc=$?
check "the pinned major beside the kept old one, Authentik on its own pin, passes (exit $rc)" "$([[ $rc == 0 ]] && echo 0 || echo 1)"
check "the volume is read read-only, without a network or a pull, with the pinned image" \
  "$(grep -q -- '--pull never --network none --cap-drop ALL --security-opt no-new-privileges -v t_postgres-data:/v:ro --entrypoint sh postgres:19.0@sha256:aa' "$work/calls" && echo 0 || echo 1)"

rc=0
guard production FIXTURE_postgres_data='18/docker\n' || rc=$?
check "a cluster of PostgreSQL 18 without one of 19 refuses the start (exit $rc)" \
  "$([[ $rc == 1 ]] && grep -q 'refusing to start: the volume t_postgres-data holds a PostgreSQL cluster in 18/docker but none in 19/docker' <<<"$out" && echo 0 || echo 1)"
check "... and names ./paddock upgrade" "$(grep -q 'run ./paddock upgrade <old bundle directory> from this directory' <<<"$out" && echo 0 || echo 1)"

rc=0
guard production FIXTURE_audit_postgres_data='18/docker\n' || rc=$?
check "the audit index's volume is guarded too (exit $rc)" "$([[ $rc == 1 ]] && grep -q 't_audit-postgres-data' <<<"$out" && echo 0 || echo 1)"

rc=0
guard production FIXTURE_authentik_postgres_data='17/docker\n' || rc=$?
check "Authentik's volume is compared with AUTHENTIK_POSTGRES_IMAGE's major (exit $rc)" \
  "$([[ $rc == 1 ]] && grep -q 'none in 18/docker' <<<"$out" && echo 0 || echo 1)"

rc=0
GUARD_HOST=audit guard production FIXTURE_authentik_postgres_data='17/docker\n' FIXTURE_postgres_data='18/docker\n' || rc=$?
check "the audit host reads only its audit index's volume (exit $rc)" \
  "$([[ $rc == 0 ]] && ! grep -q 'authentik-postgres-data\|t_postgres-data' "$work/calls" && echo 0 || echo 1)"

touch "$work/c/.pg-upgrade.rolled-back-20261216T100000Z"
printf 'old=/srv/paddock-0.1.0-alpha.12\nrolled-back=0123456789abcdef\n' >"$work/c/.upgrade-state"
rc=0
guard production FIXTURE_postgres_data='18/docker\n' || rc=$?
check "after a rollback the refusal names the previous release's directory (exit $rc)" \
  "$([[ $rc == 1 ]] && grep -q 'This directory was rolled back (.pg-upgrade.rolled-back-20261216T100000Z): .* start it with /srv/paddock-0.1.0-alpha.12/paddock up' <<<"$out" && echo 0 || echo 1)"
rm -f "$work/c/.pg-upgrade.rolled-back-"* "$work/c/.upgrade-state"

rc=0
guard development FIXTURE_postgres_data='18/docker\n' || rc=$?
check "on a development stack the refusal names make pg-upgrade, never a wipe (exit $rc)" \
  "$([[ $rc == 1 ]] && grep -q 'make pg-upgrade' <<<"$out" && ! grep -q 'down V=1' <<<"$out" && echo 0 || echo 1)"

if ((failures > 0)); then
  echo "pg-major-guard: $failures check(s) failed"
  exit 1
fi
echo "pg-major-guard: all checks passed"
