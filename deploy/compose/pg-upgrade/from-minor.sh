#!/usr/bin/env bash
# The build argument PG_UPGRADE_FROM_MINOR of the image paddock-pg-upgrade (plan M23 decision 9):
#   from-minor.sh <new major>
# prints the minor of the previous release's POSTGRES_IMAGE when that release ran the major before <new major>, else 0
# (nothing of that release for the old binaries to open). The previous release is PADDOCK_PREVIOUS_TAG or the nearest
# v* tag reachable from HEAD that does not point at HEAD, as for lint-migrations-frozen. Without any v* tag it prints
# nothing and fails in CI (CI or GITHUB_ACTIONS set: a clone without tags, check out with fetch-depth: 0); elsewhere (a
# fresh fork) it prints 0 and says so.
set -euo pipefail

new="${1:-}"
[[ "$new" =~ ^[1-9][0-9]*$ ]] || { echo "usage: from-minor.sh <new PostgreSQL major>" >&2; exit 2; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"

tag="${PADDOCK_PREVIOUS_TAG:-}"
if [[ -z "$tag" ]]; then
  excludes=()
  while IFS= read -r t; do [[ -z "$t" ]] || excludes+=(--exclude "$t"); done < <(git -C "$repo" tag --points-at HEAD --list 'v*')
  tag="$(git -C "$repo" describe --tags --abbrev=0 --match 'v*' "${excludes[@]}" HEAD 2>/dev/null || true)"
fi
if [[ -z "$tag" ]]; then
  if [[ -n "${CI:-}${GITHUB_ACTIONS:-}" ]]; then
    echo "from-minor.sh: no v* tag in this clone; fetch the tags (checkout with fetch-depth: 0)" >&2
    exit 1
  fi
  echo "from-minor.sh: no v* tag in this clone, the previous release's PostgreSQL minor is not checked" >&2
  echo 0
  exit 0
fi
ref="$(git -C "$repo" show "$tag:deploy/compose/versions.env" | sed -n 's/^POSTGRES_IMAGE=//p' | tail -n 1)" ||
  { echo "from-minor.sh: cannot read deploy/compose/versions.env of $tag" >&2; exit 1; }
if [[ "$ref" =~ ^([^@]*/)?postgres:([0-9]+)\.([0-9]+) ]] && ((BASH_REMATCH[2] + 1 == new)); then
  echo "${BASH_REMATCH[3]}"
else
  echo 0
fi
