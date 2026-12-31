#!/usr/bin/env bash
# Regression test of test/lint-shell.sh (PDK-1428, `make test`) with a fake docker: the pinned, hardened invocation
# and the file selection, a failing or unrunnable ShellCheck, no host shellcheck fallback, the guard on the image
# reference, an empty file list, and the Makefile wiring.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
script="$root/test/lint-shell.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
image='koalaman/shellcheck:v0.12.0@sha256:0000000000000000000000000000000000000000000000000000000000000000'

mkdir "$work/fakebin"
cat >"$work/fakebin/docker" <<'FAKE'
#!/usr/bin/env bash
echo "$*" >>"$FAKE_DOCKER_LOG"
exit "${FAKE_DOCKER_RC:-0}"
FAKE
chmod +x "$work/fakebin/docker"

scratch="$work/repo"
mkdir -p "$scratch/deploy/bundle" "$scratch/x/testdata"
git -C "$scratch" init -q
printf '#!/bin/sh\n' >"$scratch/a.sh"
printf '#!/usr/bin/env bash\n' >"$scratch/b.sh"
printf 'echo no shebang\n' >"$scratch/nohead.sh"
printf '#!/usr/bin/env bash\n' >"$scratch/deploy/bundle/paddock"
printf '#!/bin/sh\n' >"$scratch/x/testdata/t.sh"
echo docs >"$scratch/README.md"
git -C "$scratch" add -A

readme_only="$work/readme-only"
mkdir "$readme_only"
git -C "$readme_only" init -q
echo docs >"$readme_only/README.md"
git -C "$readme_only" add -A

check() {
  local desc="$1" ok="$2"
  if [[ "$ok" == yes ]]; then
    echo "ok   $desc"
  else
    echo "FAIL $desc"
    failures=$((failures + 1))
  fi
}

# run_lint <repo> <image> [<rc>]: runs the script with the fake docker first on the PATH; sets rc, out, calls.
run_lint() {
  local repo="$1" img="$2" docker_rc="${3:-0}"
  : >"$work/calls"
  rc=0
  out="$(PATH="$work/fakebin:$PATH" FAKE_DOCKER_LOG="$work/calls" FAKE_DOCKER_RC="$docker_rc" \
    SHELLCHECK_IMAGE="$img" bash "$script" "$repo" 2>&1)" || rc=$?
  mapfile -t calls <"$work/calls"
}

uid_gid="$(id -u):$(id -g)"
prefix="run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges -u $uid_gid -v $scratch:/mnt:ro -w /mnt $image -x -P SCRIPTDIR -s"

# 1. success
run_lint "$scratch" "$image"
ok=no
if ((rc == 0)) && ((${#calls[@]} == 2)) &&
  [[ "${calls[0]}" == "$prefix sh a.sh" ]] &&
  [[ "${calls[1]}" == "$prefix bash b.sh deploy/bundle/paddock nohead.sh" ]] &&
  [[ "$out" == "lint-shell: 4 scripts checked with $image" ]]; then
  ok=yes
fi
check "success runs sh then bash with the hardened invocation and selects 4 files" "$ok"
if [[ "$ok" == no ]]; then
  printf '       rc=%s out=%s\n' "$rc" "$out"
  printf '       %s\n' "${calls[@]}"
fi

# 2. findings
run_lint "$scratch" "$image" 1
ok=no
if ((rc == 1)) && ((${#calls[@]} == 1)) && [[ "$out" != *"scripts checked"* ]]; then ok=yes; fi
check "findings end the run after the first call with exit 1" "$ok"

# 3. docker cannot run the image
run_lint "$scratch" "$image" 125
ok=no
if ((rc == 125)) && [[ "$out" == *"docker could not run"* ]]; then ok=yes; fi
check "a docker failure is reported and its status passed on" "$ok"

# 4. no docker, a host shellcheck must not be used
mkdir "$work/nodocker"
for cmd in git id dirname; do ln -s "$(command -v "$cmd")" "$work/nodocker/$cmd"; done
printf '#!/bin/sh\ntouch %s\nexit 0\n' "$work/marker" >"$work/nodocker/shellcheck"
chmod +x "$work/nodocker/shellcheck"
rc=0
out="$(PATH="$work/nodocker" SHELLCHECK_IMAGE="$image" "$(command -v bash)" "$script" "$scratch" 2>&1)" || rc=$?
ok=no
if ((rc == 1)) && [[ "$out" == *"docker not found"* ]] && [[ ! -e "$work/marker" ]]; then ok=yes; fi
check "without docker it fails and never runs a host shellcheck" "$ok"

# 5. image reference guard
ok=yes
for bad in "" "koalaman/shellcheck:v0.12.0"; do
  run_lint "$scratch" "$bad"
  if ! ((rc == 1)) || [[ "$out" != *"must be a tag@sha256 reference"* ]] || ((${#calls[@]} != 0)); then ok=no; fi
done
check "an unset or digest-less SHELLCHECK_IMAGE is refused before docker runs" "$ok"

# 6. empty file list
run_lint "$readme_only" "$image"
ok=no
if ((rc == 1)) && [[ "$out" == *"no shell scripts found"* ]] && ((${#calls[@]} == 0)); then ok=yes; fi
check "an empty file list fails" "$ok"

# 7. Makefile wiring
: >"$work/calls"
rc=0
PATH="$work/fakebin:$PATH" FAKE_DOCKER_LOG="$work/calls" make --no-print-directory -s -C "$root" lint-shell >/dev/null 2>&1 || rc=$?
pinned="$(grep -h '^SHELLCHECK_IMAGE=' "$root/deploy/compose/versions.env")"
pinned="${pinned#SHELLCHECK_IMAGE=}"
ok=no
if ((rc == 0)) && [[ -n "$pinned" ]] && grep -qF -- " $pinned -x -P SCRIPTDIR -s " "$work/calls"; then ok=yes; fi
check "make lint-shell passes the pin of versions.env to docker" "$ok"

exit $((failures > 0))
