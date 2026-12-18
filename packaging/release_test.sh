#!/usr/bin/env bash
# Tests of the release version rules in the Makefile (`make test`): which versions release-check accepts, that every
# release image is tagged with exactly the release version (never latest), and how a version maps to the Debian
# version of the packages (a pre-release sorts before its release), that the release assets are named with the
# release version and only characters GitHub keeps, and that the signed agent files and SHA256SUMS line up.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
failures=0

check() {
  if [[ "$2" == "$3" ]]; then
    echo "ok   $1"
  else
    echo "FAIL $1: got '$2', want '$3'"
    failures=$((failures + 1))
  fi
}

# value <variable> <make arguments>...: the value of a Makefile variable.
value() {
  local var="$1"
  shift
  make -s -C "$root" --no-print-directory --eval "print-value: ; @echo \$($var)" print-value "$@"
}

notes_dir="$(mktemp -d)"
notes="$notes_dir/CHANGELOG.md"
accepted=(0.1.0 1.20.3 0.1.0-alpha.1 0.1.0-alpha.12 0.1.0-beta.1 0.1.0-rc.1 0.1.0-rc.0)
for v in "${accepted[@]}"; do
  printf '## [%s] - 2026-11-04\nSchema: unchanged\nUpgrade: from 0.0.1: automatic\nAgents: supports 0.1.0, 0.1.0, 0.1.0\n\n' "$v"
done >"$notes"
# The release targets depend on release-check, which now also requires the release notes of the version.
export RELEASE_CHANGELOG="$notes"
for v in "${accepted[@]}"; do
  if make -s -C "$root" --no-print-directory release-check RELEASE_VERSION="$v" >/dev/null 2>&1; then got=0; else got=1; fi
  check "release-check accepts $v" "$got" 0
done
if make -s -C "$root" --no-print-directory release-check RELEASE_VERSION=2.0.0 >/dev/null 2>&1; then got=0; else got=1; fi
check "release-check rejects a release without release notes" "$got" 1
for v in "" 0.1 v0.1.0 0.1.0-foo 0.1.0-alpha 0.1.0-alpha.01 0.1.0-alpha.1.2 0.1.0-ALPHA.1 0.1.0-dev 0.1.0+build.1 \
  0.1.0-rc.1+build.1 01.0.0 "0.1.0 " 0.1.0-alpha.-1; do
  if make -s -C "$root" --no-print-directory release-check RELEASE_VERSION="$v" >/dev/null 2>&1; then got=0; else got=1; fi
  check "release-check rejects '$v'" "$got" 1
done

for v in 0.1.0 0.1.0-alpha.1; do
  check "images of $v" "$(value RELEASE_IMAGES RELEASE_VERSION="$v")" \
    "server=ghcr.io/phischl/paddock-server:$v compiler=ghcr.io/phischl/paddock-compiler:$v pgbackrest=ghcr.io/phischl/paddock-pgbackrest:$v pgupgrade=ghcr.io/phischl/paddock-pg-upgrade:$v"
done

# Tags (plan M7b decisions 4-5): a pre-release only its version; a plain x.y.z also <major>.<minor> and latest only as
# the highest plain x.y.z among the v* tags; an edge build its version and edge, never latest.
tags() { value RELEASE_TAGS RELEASE_GIT_TAGS="v0.1.0-alpha.1 v1.1.0 v1.0.0 v1.2.0-rc.1" "$@" | xargs; }
check "tags of a new highest stable 1.1.1" "$(tags RELEASE_VERSION=1.1.1)" "1.1.1 1.1 latest"
check "tags of the tagged highest stable 1.1.0" "$(tags RELEASE_VERSION=1.1.0)" "1.1.0 1.1 latest"
check "tags of the older stable 1.0.1" "$(tags RELEASE_VERSION=1.0.1)" "1.0.1 1.0"
check "tags of the pre-release 1.2.0-rc.1" "$(tags RELEASE_VERSION=1.2.0-rc.1)" "1.2.0-rc.1"
check "tags of the pre-release 9.0.0-alpha.1" "$(tags RELEASE_VERSION=9.0.0-alpha.1)" "9.0.0-alpha.1"
check "tags of an edge build" "$(tags RELEASE_VERSION=edge-20261010-abcdef0 RELEASE_CHANNEL=edge)" \
  "edge-20261010-abcdef0 edge"

if make -s -C "$root" --no-print-directory release-check RELEASE_VERSION=edge-20261010-abcdef0 RELEASE_CHANNEL=edge \
  >/dev/null 2>&1; then got=0; else got=1; fi
check "release-check accepts the edge version edge-20261010-abcdef0" "$got" 0
for v in 0.1.0 edge-2026101-abcdef0 edge-20261010-ABCDEF0 edge-20261010-abcdef01 edge; do
  if make -s -C "$root" --no-print-directory release-check RELEASE_VERSION="$v" RELEASE_CHANNEL=edge >/dev/null 2>&1; then
    got=0
  else got=1; fi
  check "release-check rejects the edge version '$v'" "$got" 1
done
if make -s -C "$root" --no-print-directory release-check RELEASE_VERSION=edge-20261010-abcdef0 >/dev/null 2>&1; then
  got=0
else got=1; fi
check "release-check rejects an edge version on the stable channel" "$got" 1

# The printed buildx commands: four multi-platform images, every label of decision 6, never latest for a pre-release.
dry_dir="$(mktemp -d)"
recipe="$(make -s -C "$root" --no-print-directory release-images RELEASE_VERSION=0.1.0-alpha.1 DRY_RUN=1 \
  RELEASE_DIR="$dry_dir")"
check "release-images builds four images" \
  "$(grep -c 'docker buildx build --platform linux/amd64,linux/arm64 --push' <<<"$recipe")" 4
if grep -q latest <<<"$recipe"; then got=1; else got=0; fi
check "release-images never tags a pre-release latest" "$got" 0
for label in source url documentation title description version revision created licenses vendor; do
  check "label org.opencontainers.image.$label on every image" \
    "$(grep -c "org.opencontainers.image.$label=" <<<"$recipe")" 4
done
check "label io.paddock.channel on every image" "$(grep -c 'io.paddock.channel=stable' <<<"$recipe")" 4

# PDK-1144: the module cache downloaded in the release run is the named context of the images built from the compose
# Dockerfile (server, compiler), not of pgBackRest; without it no command has a build context.
cached="$(make -s -C "$root" --no-print-directory release-images RELEASE_VERSION=0.1.0-alpha.1 DRY_RUN=1 \
  RELEASE_DIR="$dry_dir" PADDOCK_CI_GOMODCACHE=/x)"
for image in paddock-server paddock-compiler; do
  check "release-images gives $image the module cache context" \
    "$(grep -c -- "--build-context gomodcache=/x .* -t ghcr.io/phischl/$image:" <<<"$cached")" 1
done
for image in paddock-pgbackrest paddock-pg-upgrade; do
  check "release-images gives $image no module cache context" \
    "$(grep -- "-t ghcr.io/phischl/$image:" <<<"$cached" | grep -c -- '--build-context')" 0
done
check "release-images builds paddock-pg-upgrade from the pinned PostgreSQL with the old major's package and both minor bounds" \
  "$(grep -- '-t ghcr.io/phischl/paddock-pg-upgrade:' <<<"$recipe" | grep -- '--build-arg POSTGRES_IMAGE=postgres:' |
    grep -- '--build-arg AUTHENTIK_POSTGRES_IMAGE=postgres:' | grep -- '--build-arg PG_UPGRADE_OLD_PACKAGE=' |
    grep -c -- '--build-arg PG_UPGRADE_FROM_MINOR=[0-9]')" 1
check "release-images passes the context unquoted" "$(grep -c "'gomodcache" <<<"$cached")" 0
# The words are asserted one by one: a single word "--build-context gomodcache=/x" would pass a substring match.
server_words="$(grep -- '-t ghcr.io/phischl/paddock-server:' <<<"$cached" | tr ' ' '\n')"
check "release-images passes --build-context as a word of its own" "$(grep -cx -- '--build-context' <<<"$server_words")" 1
check "release-images passes gomodcache=/x as a word of its own" "$(grep -cx -- 'gomodcache=/x' <<<"$server_words")" 1
# PDK-1203: only the cache serves the modules of a release image, no network fallback.
for image in paddock-server paddock-compiler; do
  words="$(grep -- "-t ghcr.io/phischl/$image:" <<<"$cached" | tr ' ' '\n')"
  check "release-images pins the GOPROXY of $image to the cache" \
    "$(grep -cx -- 'GOPROXY=file:///gomodcache' <<<"$words")" 1
  check "release-images gives $image no network proxy" "$(grep -c -- 'proxy.golang.org' <<<"$words")" 0
done
check "release-images passes no GOPROXY to the images without the cache" \
  "$(grep -- "-t ghcr.io/phischl/paddock-pgbackrest:" <<<"$cached" | grep -c -- 'GOPROXY')" 0
check "release-images without the module cache has no build context" \
  "$(env -u PADDOCK_CI_GOMODCACHE make -s -C "$root" --no-print-directory release-images RELEASE_VERSION=0.1.0-alpha.1 \
    DRY_RUN=1 RELEASE_DIR="$dry_dir" | grep -c -- '--build-context')" 0
check "release-images without the module cache has no GOPROXY argument" "$(grep -c -- 'GOPROXY' <<<"$recipe")" 0
check "the image build takes its GOPROXY from a build argument" \
  "$(grep -c '^ARG GOPROXY=file:///gomodcache,https://proxy.golang.org,direct$' "$root/deploy/compose/Dockerfile")" 1

# PDK-1203: the module-file guard of the release workflow sees an untracked go.sum and a changed go.mod, and the
# checkout keeps no credentials.
check "the release build checkout does not persist credentials" \
  "$(grep -c 'persist-credentials: false # the' "$root/.github/workflows/release.yml")" 1
guard="$(grep -F 'git status --porcelain' "$root/.github/workflows/release.yml" | head -1)"
guard_repo="$(mktemp -d)"
mkdir -p "$guard_repo/server" "$guard_repo/test/load"
echo sum >"$guard_repo/go.work.sum"
echo mod >"$guard_repo/server/go.mod"
echo mod >"$guard_repo/test/load/go.mod"
git -C "$guard_repo" init -q
git -C "$guard_repo" add -A
git -C "$guard_repo" -c user.name=t -c user.email=t@t commit -q -m init
if (cd "$guard_repo" && bash -c "$guard" >/dev/null 2>&1); then got=0; else got=1; fi
check "the module-file guard passes a clean checkout" "$got" 0
echo sum >"$guard_repo/test/load/go.sum"
if (cd "$guard_repo" && bash -c "$guard" >/dev/null 2>&1); then got=0; else got=1; fi
check "the module-file guard fails on an untracked go.sum below test/load" "$got" 1
rm -rf "$guard_repo"

# The printed cosign commands: every index recursively, one attestation per image and platform, both blobs.
echo sums >"$dry_dir/SHA256SUMS"
signing="$(make -s -C "$root" --no-print-directory release-sign RELEASE_VERSION=0.1.0 DRY_RUN=1 RELEASE_DIR="$dry_dir")"
check "release-sign signs four indexes recursively" "$(grep -c 'sign --yes --recursive' <<<"$signing")" 4
check "release-sign attests eight platform manifests" "$(grep -c 'attest --yes --type spdxjson' <<<"$signing")" 8
check "release-sign signs SHA256SUMS" \
  "$(grep -c 'sign-blob --yes --bundle /work/SHA256SUMS.sigstore.json /work/SHA256SUMS' <<<"$signing")" 1
check "release-sign signs the bundle" \
  "$(grep -c 'sign-blob --yes --bundle /work/paddock-deploy-0.1.0.tar.gz.sigstore.json' <<<"$signing")" 1
rm -rf "$dry_dir"

sequence=(0.1.0-alpha.1 0.1.0-alpha.2 0.1.0-beta.1 0.1.0-rc.1 0.1.0)
debian=(0.1.0~alpha.1 0.1.0~alpha.2 0.1.0~beta.1 0.1.0~rc.1 0.1.0)
for i in "${!sequence[@]}"; do
  check "Debian version of ${sequence[$i]}" "$(value DEB_VERSION VERSION="${sequence[$i]}")" "${debian[$i]}"
done
check "Debian version of the development build" "$(value DEB_VERSION VERSION=0.0.0-dev)" "0.0.0~dev"
if command -v dpkg >/dev/null; then
  for ((i = 0; i + 1 < ${#debian[@]}; i++)); do
    if dpkg --compare-versions "${debian[$i]}" lt "${debian[$((i + 1))]}"; then got=0; else got=1; fi
    check "dpkg orders ${debian[$i]} before ${debian[$((i + 1))]}" "$got" 0
  done
else
  echo "skip Debian ordering: dpkg is not installed"
fi

# Release assets: GitHub renames names with characters outside [A-Za-z0-9._+-] (such as ~), which would no longer
# match SHA256SUMS, so the packages are published under the release version.
work="$(mktemp -d)"
trap 'rm -rf "$work" "$notes_dir"' EXIT
mkdir -p "$work/deb" "$work/out"
mkdir -p "$work/selfservice"
for pkg in paddock-agent paddock-supervisor paddock-revoke; do : >"$work/deb/${pkg}_0.1.0~alpha.1_amd64.deb"; done
: >"$work/selfservice/paddock-self-service_0.1.0~alpha.1_all.deb"
make -s -C "$root" --no-print-directory release-debs RELEASE_VERSION=0.1.0-alpha.1 RELEASE_DEB_DIR="$work/deb" \
  RELEASE_SELFSERVICE_DIR="$work/selfservice" RELEASE_DIR="$work/out"
# shellcheck disable=SC2012 # the test asserts on the names as ls prints them
check "release package names" "$(ls "$work/out" | LC_ALL=C sort | tr '\n' ' ')" \
  "paddock-agent_0.1.0-alpha.1_amd64-unsigned.deb paddock-revoke_0.1.0-alpha.1_amd64-unsigned.deb paddock-self-service_0.1.0-alpha.1_all-unsigned.deb paddock-supervisor_0.1.0-alpha.1_amd64-unsigned.deb "
# shellcheck disable=SC2010 # the test asserts on the names as ls prints them
if grep -qv '^[A-Za-z0-9._+-]*$' < <(ls "$work/out"); then got=1; else got=0; fi
check "release file names keep to [A-Za-z0-9._+-]" "$got" 0
if make -s -C "$root" --no-print-directory release-names-check RELEASE_DIR="$work/out" >/dev/null 2>&1; then got=0; else got=1; fi
check "release-names-check accepts the release files" "$got" 0
: >"$work/out/paddock-agent_0.1.0~alpha.1_amd64-unsigned.deb"
if make -s -C "$root" --no-print-directory release-names-check RELEASE_DIR="$work/out" >/dev/null 2>&1; then got=0; else got=1; fi
check "release-names-check rejects a ~ in a file name" "$got" 1

# Signing in the sign job (ADR 0006 amendment 2026-10-11): a throwaway key pair with a passphrase, read from
# PADDOCK_RELEASE_KEY_PASSPHRASE on stdin; the four agent files and the self-service package lose -unsigned,
# paddock-revoke stays unsigned, and
# SHA256SUMS names exactly the files the publish job attaches.
v=0.1.0-alpha.1
rel="$work/rel/$v" signed="$work/signed" keys="$work/keys"
mkdir -p "$rel" "$keys"
(cd "$root/agent" && GOTOOLCHAIN=auto go build -o "$keys/minisign" aead.dev/minisign/cmd/minisign)
printf 'throwaway passphrase\nthrowaway passphrase\n' | "$keys/minisign" -G -E -p "$keys/release.pub" -s "$keys/release.key" >/dev/null
printf 'other passphrase\nother passphrase\n' | "$keys/minisign" -G -E -p "$keys/other.pub" -s "$keys/other.key" >/dev/null
for arch in amd64 arm64; do echo "paddockd $arch" >"$rel/paddockd_${v}_linux_${arch}-unsigned"; done
for pkg in paddock-agent paddock-supervisor paddock-revoke; do echo "$pkg" >"$rel/${pkg}_${v}_amd64-unsigned.deb"; done
echo paddock-self-service >"$rel/paddock-self-service_${v}_all-unsigned.deb"
echo bundle >"$rel/paddock-deploy-$v.tar.gz"
echo old >"$rel/SHA256SUMS"
echo old >"$rel/SHA256SUMS.sigstore.json"
echo "server=ghcr.io/x" >"$rel/images.txt"
sign_release() {
  "$root/packaging/sign-release.sh" --version "$v" --in "$rel" --key "$keys/release.key" \
    --minisign "$keys/minisign" "$@" >/dev/null 2>&1
}
if PADDOCK_RELEASE_KEY_PASSPHRASE='throwaway passphrase' sign_release --out "$signed" --public-key "$keys/release.pub"; then
  got=0
else got=1; fi
check "sign-release signs with the passphrase from the environment" "$got" 0
check "sign-release output" "$(find "$signed" -type f -printf '%f\n' | LC_ALL=C sort | tr '\n' ' ')" \
  "paddock-agent_${v}_amd64.deb paddock-agent_${v}_amd64.deb.minisig paddock-self-service_${v}_all.deb paddock-self-service_${v}_all.deb.minisig paddock-supervisor_${v}_amd64.deb paddock-supervisor_${v}_amd64.deb.minisig paddockd_${v}_linux_amd64 paddockd_${v}_linux_amd64.minisig paddockd_${v}_linux_arm64 paddockd_${v}_linux_arm64.minisig "
check "trusted comment of paddockd arm64" \
  "$("$keys/minisign" -V -p "$keys/release.pub" -m "$signed/paddockd_${v}_linux_arm64" -Q)" \
  "paddock-agent version=$v arch=arm64"
check "trusted comment of paddock-supervisor" \
  "$("$keys/minisign" -V -p "$keys/release.pub" -m "$signed/paddock-supervisor_${v}_amd64.deb" -Q)" \
  "paddock-agent version=$v arch=amd64"
check "trusted comment of paddock-self-service" \
  "$("$keys/minisign" -V -p "$keys/release.pub" -m "$signed/paddock-self-service_${v}_all.deb" -Q)" \
  "paddock-agent version=$v arch=all"
check "sign-release copies the files unchanged" "$(cat "$signed/paddockd_${v}_linux_amd64")" "paddockd amd64"
if PADDOCK_RELEASE_KEY_PASSPHRASE='wrong' sign_release --out "$work/s-wrong" --public-key "$keys/release.pub"; then
  got=0
else got=1; fi
check "sign-release fails with a wrong passphrase" "$got" 1
got=0
sign_release --out "$work/s-none" --public-key "$keys/release.pub" || got=$?
check "sign-release refuses to run without a passphrase (exit 2)" "$got" 2
if PADDOCK_RELEASE_KEY_PASSPHRASE='throwaway passphrase' sign_release --out "$work/s-other" \
  --public-key "$keys/other.pub"; then got=0; else got=1; fi
check "sign-release fails when the signature does not verify with the public key" "$got" 1
mv "$rel/paddockd_${v}_linux_arm64-unsigned" "$work/arm64"
got=0
PADDOCK_RELEASE_KEY_PASSPHRASE='throwaway passphrase' sign_release --out "$work/s-missing" \
  --public-key "$keys/release.pub" || got=$?
check "sign-release refuses a release without paddockd for arm64 (exit 2)" "$got" 2
mv "$work/arm64" "$rel/paddockd_${v}_linux_arm64-unsigned"
mv "$rel/paddock-self-service_${v}_all-unsigned.deb" "$work/selfservice.deb"
got=0
PADDOCK_RELEASE_KEY_PASSPHRASE='throwaway passphrase' sign_release --out "$work/s-noapp" \
  --public-key "$keys/release.pub" || got=$?
check "sign-release refuses a release without the self-service package (exit 2)" "$got" 2
mv "$work/selfservice.deb" "$rel/paddock-self-service_${v}_all-unsigned.deb"

make -s -C "$root" --no-print-directory release-merge-signed RELEASE_VERSION="$v" RELEASE_DIR="$rel" \
  RELEASE_SIGNED_DIR="$signed" >/dev/null
make -s -C "$root" --no-print-directory release-sums RELEASE_VERSION="$v" RELEASE_DIR="$rel" >/dev/null
published="$(find "$rel" -maxdepth 1 -type f ! -name images.txt ! -name SHA256SUMS ! -name '*.sigstore.json' \
  -printf '%f\n' | LC_ALL=C sort | tr '\n' ' ')"
check "published files after signing" "$published" \
  "paddock-agent_${v}_amd64.deb paddock-agent_${v}_amd64.deb.minisig paddock-deploy-$v.tar.gz paddock-revoke_${v}_amd64-unsigned.deb paddock-self-service_${v}_all.deb paddock-self-service_${v}_all.deb.minisig paddock-supervisor_${v}_amd64.deb paddock-supervisor_${v}_amd64.deb.minisig paddockd_${v}_linux_amd64 paddockd_${v}_linux_amd64.minisig paddockd_${v}_linux_arm64 paddockd_${v}_linux_arm64.minisig "
check "SHA256SUMS names exactly the published files" \
  "$(awk '{print $2}' "$rel/SHA256SUMS" | tr '\n' ' ')" "$published"
if (cd "$rel" && sha256sum --quiet -c SHA256SUMS >/dev/null 2>&1); then got=0; else got=1; fi
check "SHA256SUMS verifies the published files" "$got" 0
dry="$(make -s -C "$root" --no-print-directory release-sign-sums RELEASE_VERSION="$v" DRY_RUN=1 RELEASE_DIR="$rel")"
check "release-sign-sums signs only SHA256SUMS" \
  "$(grep -c 'sign-blob --yes --bundle /work/SHA256SUMS.sigstore.json /work/SHA256SUMS$' <<<"$dry")/$(grep -c . <<<"$dry")" "1/1"

mkdir -p "$work/rel2" "$work/signed2"
echo x >"$work/rel2/paddockd_${v}_linux_amd64-unsigned"
echo x >"$work/rel2/paddockd_${v}_linux_arm64-unsigned"
cp "$signed/paddockd_${v}_linux_amd64" "$signed/paddockd_${v}_linux_amd64.minisig" "$work/signed2/"
if make -s -C "$root" --no-print-directory release-merge-signed RELEASE_VERSION="$v" RELEASE_DIR="$work/rel2" \
  RELEASE_SIGNED_DIR="$work/signed2" >/dev/null 2>&1; then got=0; else got=1; fi
check "release-merge-signed refuses an agent file left unsigned" "$got" 1
echo x >"$work/signed2/paddock-revoke_${v}_amd64.deb"
echo x >"$work/signed2/paddock-revoke_${v}_amd64.deb.minisig"
echo x >"$work/rel2/paddockd_${v}_linux_arm64-unsigned"
cp "$signed/paddockd_${v}_linux_arm64" "$signed/paddockd_${v}_linux_arm64.minisig" "$work/signed2/"
if make -s -C "$root" --no-print-directory release-merge-signed RELEASE_VERSION="$v" RELEASE_DIR="$work/rel2" \
  RELEASE_SIGNED_DIR="$work/signed2" >/dev/null 2>&1; then got=0; else got=1; fi
check "release-merge-signed refuses a signed paddock-revoke" "$got" 1
rm "$work/signed2/paddock-revoke_${v}_amd64.deb" "$work/signed2/paddock-revoke_${v}_amd64.deb.minisig" \
  "$work/signed2/paddockd_${v}_linux_arm64.minisig"
if make -s -C "$root" --no-print-directory release-merge-signed RELEASE_VERSION="$v" RELEASE_DIR="$work/rel2" \
  RELEASE_SIGNED_DIR="$work/signed2" >/dev/null 2>&1; then got=0; else got=1; fi
check "release-merge-signed refuses a file without its .minisig" "$got" 1
cp "$signed/paddockd_${v}_linux_arm64.minisig" "$work/signed2/"
echo x >"$work/rel2/paddock-self-service_${v}_all-unsigned.deb"
if make -s -C "$root" --no-print-directory release-merge-signed RELEASE_VERSION="$v" RELEASE_DIR="$work/rel2" \
  RELEASE_SIGNED_DIR="$work/signed2" >/dev/null 2>&1; then got=0; else got=1; fi
check "release-merge-signed refuses the self-service package left unsigned" "$got" 1
cp "$signed/paddock-self-service_${v}_all.deb" "$work/signed2/"
if make -s -C "$root" --no-print-directory release-merge-signed RELEASE_VERSION="$v" RELEASE_DIR="$work/rel2" \
  RELEASE_SIGNED_DIR="$work/signed2" >/dev/null 2>&1; then got=0; else got=1; fi
check "release-merge-signed refuses the self-service package without its .minisig" "$got" 1
cp "$signed/paddock-self-service_${v}_all.deb.minisig" "$work/signed2/"
if make -s -C "$root" --no-print-directory release-merge-signed RELEASE_VERSION="$v" RELEASE_DIR="$work/rel2" \
  RELEASE_SIGNED_DIR="$work/signed2" >/dev/null 2>&1; then got=0; else got=1; fi
check "release-merge-signed accepts the signed self-service package" "$got" 0

# The broken supervisor of gate S-UP2b (plan M8d decision 34) never reaches a published release.
for tags in paddock_testbroken_supervisor "paddock_dev,paddock_testbroken_supervisor"; do
  out="$(make -s -C "$root" --no-print-directory agent-release VERSION=1.2.3 TAGS="$tags" 2>&1)" && got=0 || got=1
  [[ "$out" == *"never builds a broken supervisor"* ]] || got="$got: $out"
  check "agent-release refuses TAGS=$tags" "$got" 1
done

# The in-place encryption test delays (plan M8e decision 19, PDK-391) never reach a published release. MAKE=false stops
# the target at its first build step if the guard is missing, so the test never builds or uploads anything.
for tags in paddock_dev "paddock_testbroken_probation,paddock_dev" "paddock_testbroken_selftest paddock_dev"; do
  out="$(make -s -C "$root" --no-print-directory MAKE=false agent-release VERSION=1.2.3 TAGS="$tags" 2>&1)" && got=0 || got=1
  [[ "$out" == *"never builds with paddock_dev"* ]] || got="$got: $out"
  check "agent-release refuses TAGS=$tags" "$got" 1
done
for tags in "" paddock_testbroken_probation; do
  out="$(make -s -C "$root" --no-print-directory MAKE=false agent-release VERSION=1.2.3 TAGS="$tags" 2>&1)" || true
  if [[ "$out" == *"never builds"* ]]; then got="refused: $out"; else got=passed; fi
  check "agent-release guards pass TAGS=$tags" "$got" passed
done

if ((failures > 0)); then
  echo "$failures failure(s)"
  exit 1
fi
