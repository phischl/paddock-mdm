#!/usr/bin/env bash
# make lint-shell (PDK-1198, PDK-1428, ADR 0054 amendment 2026-12-17): ShellCheck runs only from the digest-pinned
# SHELLCHECK_IMAGE, identically on a developer host and in CI; a host shellcheck is never used, so its version cannot
# drift. The image gets no network, a read-only root file system and the tree mounted read-only.
#
# usage: SHELLCHECK_IMAGE=<ref> bash test/lint-shell.sh [<repository root>]
set -euo pipefail

root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
image="${SHELLCHECK_IMAGE:-}"

fail() {
  echo "lint-shell: $1" >&2
  exit 1
}

if ! [[ "$image" =~ ^[^@[:space:]]+:[^@[:space:]]+@sha256:[0-9a-f]{64}$ ]]; then
  fail "SHELLCHECK_IMAGE must be a tag@sha256 reference from deploy/compose/versions.env (run make lint-shell), got '$image'"
fi
command -v docker >/dev/null || fail "docker not found; shellcheck runs only from the pinned SHELLCHECK_IMAGE (no host shellcheck is used)"

# The shell is taken from the shebang; a file without one (the dracut module-setup.sh, sourced by dracut's bash) is
# checked as bash. Fixtures under testdata/ stand in for other scripts and are not linted.
sh_files=()
bash_files=()
while IFS= read -r f; do
  [[ "$f" == */testdata/* ]] && continue
  first=""
  IFS= read -r first <"$root/$f" || true
  case "$first" in
    '#!/bin/sh'* | '#!/usr/bin/env sh'*) sh_files+=("$f") ;;
    *) bash_files+=("$f") ;;
  esac
done < <(git -C "$root" ls-files '*.sh' 'deploy/bundle/paddock')

n=$((${#sh_files[@]} + ${#bash_files[@]}))
((n > 0)) || fail "no shell scripts found"

run_shellcheck() {
  local shell="$1" rc=0
  shift
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    -u "$(id -u):$(id -g)" -v "$root:/mnt:ro" -w /mnt "$image" -x -P SCRIPTDIR -s "$shell" "$@" || rc=$?
  if ((rc != 0)); then
    ((rc < 125)) || echo "lint-shell: docker could not run $image (exit $rc)" >&2
    exit "$rc"
  fi
}

if ((${#sh_files[@]} > 0)); then run_shellcheck sh "${sh_files[@]}"; fi
if ((${#bash_files[@]} > 0)); then run_shellcheck bash "${bash_files[@]}"; fi
echo "lint-shell: $n scripts checked with $image"
