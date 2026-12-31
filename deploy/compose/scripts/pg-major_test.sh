#!/usr/bin/env bash
# Test (`make test`, plan M23 decisions 1 and 2): pg_major_of of lib.sh prints the major of a postgres image reference
# and returns 2 for any other; lib.sh exports PADDOCK_PG_MAJOR and AUTHENTIK_PG_MAJOR from versions.env, each from its
# own pin; authentik-postgres runs AUTHENTIK_POSTGRES_IMAGE, so a changed POSTGRES_IMAGE leaves it as it is.
# shellcheck disable=SC2016 # the bash -c scripts expand their arguments in the inner shell
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
compose_dir="$(cd "$here/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
check() { # check <name> <condition result 0|1>
  if [[ "$2" == 0 ]]; then echo "ok   $1"; else echo "FAIL $1"; failures=$((failures + 1)); fi
}
# major <reference>: pg_major_of's output and status in a fresh shell with lib.sh.
major() { env -u PADDOCK_INSTANCE bash -c '. "$1/lib.sh" >/dev/null && pg_major_of "$2"' _ "$here" "$1" 2>&1; }

for c in "postgres:18.7@sha256:x 18" "postgres:19.0 19" "postgres:18.7 18" "registry.example.org/library/postgres:18.7@sha256:x 18"; do
  ref="${c% *}" want="${c##* }"
  rc=0
  got="$(major "$ref")" || rc=$?
  check "pg_major_of $ref prints $want (got '$got', exit $rc)" "$([[ $rc == 0 && $got == "$want" ]] && echo 0 || echo 1)"
done
for ref in ghcr.io/x/y:1 postgres:18 mypostgres:18.7 postgres:latest ""; do
  rc=0
  got="$(major "$ref")" || rc=$?
  check "pg_major_of '$ref' returns 2 and says why (exit $rc)" \
    "$([[ $rc == 2 ]] && grep -q 'is no postgres:<major>.<minor> image reference' <<<"$got" && echo 0 || echo 1)"
done

# lib.sh of a directory whose versions.env pins the two clusters on different majors; a value in the environment does
# not count (the majors are derived, never set by hand).
mkdir -p "$work/c/scripts"
cp "$here/lib.sh" "$work/c/scripts/lib.sh"
printf 'POSTGRES_IMAGE=postgres:19.1@sha256:aa\nAUTHENTIK_POSTGRES_IMAGE=postgres:18.7@sha256:bb\n' >"$work/c/versions.env"
got="$(env -u PADDOCK_INSTANCE -u POSTGRES_IMAGE -u AUTHENTIK_POSTGRES_IMAGE PADDOCK_PG_MAJOR=17 bash -c '. "$1/scripts/lib.sh" && echo "$PADDOCK_PG_MAJOR $AUTHENTIK_PG_MAJOR" &&
  bash -c "echo \$PADDOCK_PG_MAJOR \$AUTHENTIK_PG_MAJOR"' _ "$work/c")"
got="${got//$'\n'/ }"
check "lib.sh exports each cluster's major from its own pin (got '$got')" "$([[ $got == "19 18 19 18" ]] && echo 0 || echo 1)"
printf 'POSTGRES_IMAGE=postgres:19.1@sha256:aa\n' >"$work/c/versions.env"
rc=0
out="$(env -u PADDOCK_INSTANCE -u POSTGRES_IMAGE -u AUTHENTIK_POSTGRES_IMAGE bash -c '. "$1/scripts/lib.sh"' _ "$work/c" 2>&1)" || rc=$?
check "lib.sh stops when a pin has no major (exit $rc)" \
  "$([[ $rc == 2 ]] && grep -q 'AUTHENTIK_POSTGRES_IMAGE has no PostgreSQL major' <<<"$out" && echo 0 || echo 1)"

# image_of <service>: the image of the service in the rendered development Compose configuration.
image_of() {
  local files f args=()
  files="$(sed -n 's/^DEV_FILES="\(.*\)"$/\1/p' "$here/lib.sh")"
  for f in $files; do args+=(-f "$compose_dir/$f"); done
  docker compose --project-directory "$compose_dir" -p paddock-pg-major-test --env-file "$compose_dir/versions.env" \
    --env-file "$compose_dir/.env.example" "${args[@]}" --profile '*' config "$1" 2>/dev/null |
    awk -v svc="  $1:" '$0 == svc { in_svc = 1; next } in_svc && /^  [^ ]/ { in_svc = 0 } in_svc && $1 == "image:" { print $2; exit }'
}
pinned="$(grep '^AUTHENTIK_POSTGRES_IMAGE=' "$compose_dir/versions.env" | cut -d= -f2-)"
before="$(image_of authentik-postgres)"
check "authentik-postgres runs AUTHENTIK_POSTGRES_IMAGE ($before)" "$([[ -n $before && $before == "$pinned" ]] && echo 0 || echo 1)"
other="postgres:99.1@sha256:$(printf '9%.0s' $(seq 1 64))"
after="$(POSTGRES_IMAGE="$other" image_of authentik-postgres)"
paddock="$(POSTGRES_IMAGE="$other" image_of postgres)"
check "a changed POSTGRES_IMAGE moves postgres ($paddock)" "$([[ $paddock == "$other" ]] && echo 0 || echo 1)"
check "a changed POSTGRES_IMAGE leaves authentik-postgres unchanged ($after)" "$([[ $after == "$before" ]] && echo 0 || echo 1)"

exit "$((failures > 0))"
