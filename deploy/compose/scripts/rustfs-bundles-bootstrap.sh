#!/usr/bin/env bash
# Bootstrap of the control-plane buckets on the bundled RustFS (plan M7b decision 19): paddock-bundles (plan M2a
# decision 3) and paddock-agent-artifacts (plan M2b decision 19; public-read below packages/, plan M4b decision 1), both
# without versioning and without Object Lock, and paddock-escrow (plan M4b decision 13, versioning on, no Object Lock); a
# user for the compiler with read/write on bundles and, through a second policy, delete on the bundle versions below
# org/*/devices/*/bundles/ only, so that it prunes superseded versions (plan M17 amendment w point 2), a user for the api with read/write on artifacts and, on escrow, read
# on headers and diagnostics bundles and list and delete on diagnostics bundles only (ADR 0048), a user for the worker
# with read on escrow and delete on diagnostics bundles (ADR 0048), a user for the gateway with read-only access to
# bundles and artifacts and write access to escrowed headers and diagnostics bundles only (the gateway only computes
# presigned URLs with it), and a user for the revocation-issuer that may list and delete header versions only (plan
# M4c decision 9), and a user for the api that writes, reads and deletes the packages stored in Paddock below apt/ of
# bundles and presigns their GETs, nothing else (plan M13c decision 12, ADR 0050), and a user for the worker that writes
# the repositories' signed index below apt/*/dists/ of bundles, nothing else (plan M13c decision 13), and the two users of
# the organization deletion (plan M17 amendment k), of which only the one whose key is in the key file survives
# (PDK-1054d). Idempotent.
#   rustfs-bundles-bootstrap.sh [--add-missing]
# --add-missing (./paddock upgrade) only adds what is missing: an existing bucket keeps its versioning and bucket
# policy, an existing policy its statements and an existing user its secret and policies, so an upgrade never rewrites
# what an installation already holds (the escrowed headers above all); it only removes the known-obsolete policies
# below and attaches the compiler's prune policy next to the compiler's other policies. Without it, every policy and
# secret is set again.
set -euo pipefail

ADD_MISSING=
case "${1:-}" in
  "") ;;
  --add-missing) ADD_MISSING=1 ;;
  *)
    echo "usage: $0 [--add-missing]" >&2
    exit 2
    ;;
esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"

BUCKET="${PADDOCK_BUNDLES_S3_BUCKET:-paddock-bundles}"
ARTIFACTS_BUCKET="${PADDOCK_ARTIFACTS_S3_BUCKET:-paddock-agent-artifacts}"
ESCROW_BUCKET="${PADDOCK_ESCROW_S3_BUCKET:-paddock-escrow}"
NETWORK="${NETWORK:-${PADDOCK_PROJECT}_data}"
ENDPOINT="${ENDPOINT:-http://rustfs:9000}"

AWS_ACCESS_KEY_ID="$(cat "$SECRETS_DIR/rustfs_root_user")"
AWS_SECRET_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_root_password")"
COMPILER_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_bundles_compiler_access_key")"
COMPILER_SECRET_KEY="$(cat "$SECRETS_DIR/rustfs_bundles_compiler_secret_key")"
GATEWAY_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_bundles_gateway_access_key")"
GATEWAY_SECRET_KEY="$(cat "$SECRETS_DIR/rustfs_bundles_gateway_secret_key")"
BUNDLES_API_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_bundles_api_access_key")"
BUNDLES_API_SECRET_KEY="$(cat "$SECRETS_DIR/rustfs_bundles_api_secret_key")"
BUNDLES_WORKER_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_bundles_worker_access_key")"
BUNDLES_WORKER_SECRET_KEY="$(cat "$SECRETS_DIR/rustfs_bundles_worker_secret_key")"
ARTIFACTS_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_artifacts_api_access_key")"
ARTIFACTS_SECRET_KEY="$(cat "$SECRETS_DIR/rustfs_artifacts_api_secret_key")"
ESCROW_WORKER_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_escrow_worker_access_key")"
ESCROW_WORKER_SECRET_KEY="$(cat "$SECRETS_DIR/rustfs_escrow_worker_secret_key")"
ESCROW_API_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_escrow_api_access_key")"
ESCROW_API_SECRET_KEY="$(cat "$SECRETS_DIR/rustfs_escrow_api_secret_key")"
ESCROW_REVOCATION_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_escrow_revocation_access_key")"
ESCROW_REVOCATION_SECRET_KEY="$(cat "$SECRETS_DIR/rustfs_escrow_revocation_secret_key")"
ESCROW_BACKUP_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_escrow_backup_access_key")"
ESCROW_BACKUP_SECRET_KEY="$(cat "$SECRETS_DIR/rustfs_escrow_backup_secret_key")"
BUNDLES_OFFBOARD_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_bundles_offboard_access_key")"
BUNDLES_OFFBOARD_SECRET_KEY="$(cat "$SECRETS_DIR/rustfs_bundles_offboard_secret_key")"
ESCROW_OFFBOARD_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_escrow_offboard_access_key")"
ESCROW_OFFBOARD_SECRET_KEY="$(cat "$SECRETS_DIR/rustfs_escrow_offboard_secret_key")"
export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY COMPILER_ACCESS_KEY COMPILER_SECRET_KEY GATEWAY_ACCESS_KEY GATEWAY_SECRET_KEY \
  BUNDLES_API_ACCESS_KEY BUNDLES_API_SECRET_KEY BUNDLES_WORKER_ACCESS_KEY BUNDLES_WORKER_SECRET_KEY \
  ARTIFACTS_ACCESS_KEY ARTIFACTS_SECRET_KEY ESCROW_WORKER_ACCESS_KEY ESCROW_WORKER_SECRET_KEY ESCROW_API_ACCESS_KEY \
  ESCROW_API_SECRET_KEY ESCROW_REVOCATION_ACCESS_KEY ESCROW_REVOCATION_SECRET_KEY ESCROW_BACKUP_ACCESS_KEY \
  ESCROW_BACKUP_SECRET_KEY BUNDLES_OFFBOARD_ACCESS_KEY BUNDLES_OFFBOARD_SECRET_KEY ESCROW_OFFBOARD_ACCESS_KEY \
  ESCROW_OFFBOARD_SECRET_KEY
export_rc_host bundles "$ENDPOINT" AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY

# Credentials travel as inherited environment variables, never as command-line arguments.
aws() {
  docker run --rm -i --network "$NETWORK" -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \
    -e AWS_DEFAULT_REGION=us-east-1 -e AWS_PAGER= "$AWS_CLI_IMAGE" --endpoint-url "$ENDPOINT" "$@"
}
rc() {
  docker run --rm -i --network "$NETWORK" -e HOME=/tmp -e RC_HOST_bundles \
    -e COMPILER_ACCESS_KEY -e COMPILER_SECRET_KEY -e GATEWAY_ACCESS_KEY -e GATEWAY_SECRET_KEY \
    -e BUNDLES_API_ACCESS_KEY -e BUNDLES_API_SECRET_KEY -e BUNDLES_WORKER_ACCESS_KEY -e BUNDLES_WORKER_SECRET_KEY \
    -e ARTIFACTS_ACCESS_KEY -e ARTIFACTS_SECRET_KEY -e ESCROW_WORKER_ACCESS_KEY -e ESCROW_WORKER_SECRET_KEY \
    -e ESCROW_API_ACCESS_KEY -e ESCROW_API_SECRET_KEY -e ESCROW_REVOCATION_ACCESS_KEY -e ESCROW_REVOCATION_SECRET_KEY \
    -e ESCROW_BACKUP_ACCESS_KEY -e ESCROW_BACKUP_SECRET_KEY -e BUNDLES_OFFBOARD_ACCESS_KEY -e BUNDLES_OFFBOARD_SECRET_KEY \
    -e ESCROW_OFFBOARD_ACCESS_KEY -e ESCROW_OFFBOARD_SECRET_KEY -e STALE_ACCESS_KEY --entrypoint sh "$RC_IMAGE" -c "$1"
}

for _ in $(seq 1 30); do
  if aws s3api list-buckets >/dev/null 2>&1; then break; fi
  sleep 1
done

declare -A created=()
for b in "$BUCKET" "$ARTIFACTS_BUCKET" "$ESCROW_BUCKET"; do
  if aws s3api head-bucket --bucket "$b" >/dev/null 2>&1; then
    echo "bucket $b exists"
  else
    aws s3api create-bucket --bucket "$b" >/dev/null
    created[$b]=1
    echo "created bucket $b"
  fi
done
# configure <bucket>: whether this run sets the bucket's own configuration (versioning, bucket policy).
configure() { [[ -z "$ADD_MISSING" || -n "${created[$1]:-}" ]]; }

# policy <name> <statements>: create or replace a policy; with --add-missing create it only when it is missing.
policy() {
  if [[ -n "$ADD_MISSING" ]] && ! rc_policy_missing rc bundles "$1"; then
    echo "policy $1 exists, left as it is"
    return
  fi
  printf '{"Version":"2012-10-17","Statement":%s}' "$2" |
    rc "cat >/tmp/policy.json && rc admin policy create bundles $1 /tmp/policy.json >/dev/null"
}
# user <access key variable> <policy>: create the user once, set its secret and attach the policy. Generated keys may
# start with "-", hence "--" before positional arguments and "--user=". rc admin user add takes the secret only as an
# argument, so the user is created with a throwaway one and holds no policy until passwd has set the real secret from
# the environment; passwd runs on every pass, so an interrupted earlier run cannot leave the throwaway secret in place.
user() {
  if rc_user_absent rc "rc admin user info -- bundles \"\$$1\""; then
    rc "rc admin user add -- bundles \"\$$1\" \"\$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')\" >/dev/null"
    echo "created bundles user for $2"
  elif [[ -n "$ADD_MISSING" ]]; then
    echo "bundles user for $2 exists, left as it is"
    return
  fi
  rc "rc admin user passwd --password-from-env ${1/ACCESS/SECRET} -- bundles \"\$$1\" >/dev/null"
  rc "rc admin policy attach bundles $2 --user=\"\$$1\" >/dev/null"
}

policy paddock-bundles-compiler "[
  {\"Effect\":\"Allow\",\"Action\":[\"s3:PutObject\",\"s3:GetObject\"],\"Resource\":[\"arn:aws:s3:::$BUCKET/*\"]},
  {\"Effect\":\"Allow\",\"Action\":[\"s3:ListBucket\"],\"Resource\":[\"arn:aws:s3:::$BUCKET\"]}]"
# A policy of its own, not a changed paddock-bundles-compiler: --add-missing never rewrites an existing policy, but it
# can attach a new one (plan M17 amendment w point 2). No icons, no packages.
policy paddock-bundles-compiler-prune "[
  {\"Effect\":\"Allow\",\"Action\":[\"s3:DeleteObject\"],\"Resource\":[\"arn:aws:s3:::$BUCKET/org/*/devices/*/bundles/*\"]}]"
policy paddock-bundles-gateway "[
  {\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\"],\"Resource\":[\"arn:aws:s3:::$BUCKET/*\",\"arn:aws:s3:::$ARTIFACTS_BUCKET/*\"]},
  {\"Effect\":\"Allow\",\"Action\":[\"s3:PutObject\"],\"Resource\":[\"arn:aws:s3:::$ESCROW_BUCKET/org/*/devices/*/luks-header/*\",\"arn:aws:s3:::$ESCROW_BUCKET/org/*/devices/*/diagnostics/*\"]}]"
policy paddock-artifacts-api "[
  {\"Effect\":\"Allow\",\"Action\":[\"s3:PutObject\",\"s3:GetObject\"],\"Resource\":[\"arn:aws:s3:::$ARTIFACTS_BUCKET/*\"]}]"
# Escrowed headers keep every version (an overwritten generation stays recoverable); no Object Lock, so a Destroy can
# delete them (architecture §12.4).
if configure "$ESCROW_BUCKET"; then
  aws s3api put-bucket-versioning --bucket "$ESCROW_BUCKET" --versioning-configuration Status=Enabled
  echo "versioning of $ESCROW_BUCKET enabled"
fi

# Agent packages are public-read (plan M4b decision 1): anonymous GetObject below packages/ only; listing and every
# other prefix still need credentials or a presigned URL.
if configure "$ARTIFACTS_BUCKET"; then
  printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["*"]},"Action":["s3:GetObject"],"Resource":["arn:aws:s3:::%s/packages/*"]}]}' \
    "$ARTIFACTS_BUCKET" | aws s3api put-bucket-policy --bucket "$ARTIFACTS_BUCKET" --policy file:///dev/stdin
  echo "packages/ of $ARTIFACTS_BUCKET is public-read"
fi

# The packages stored in Paddock (plan M13c decision 12): the api uploads and deletes them and presigns the GET apt is
# redirected to, below apt/ only; the worker's repository build (PDK-813) has its own grant.
policy paddock-bundles-api "[
  {\"Effect\":\"Allow\",\"Action\":[\"s3:PutObject\",\"s3:GetObject\",\"s3:DeleteObject\"],\"Resource\":[\"arn:aws:s3:::$BUCKET/apt/*\"]}]"
# The worker's repository build (plan M13c decision 13) writes the signed index of every organization's repository and
# nothing else: no package, no read, no delete.
policy paddock-bundles-worker "[
  {\"Effect\":\"Allow\",\"Action\":[\"s3:PutObject\"],\"Resource\":[\"arn:aws:s3:::$BUCKET/apt/*/dists/*\"]}]"
user COMPILER_ACCESS_KEY paddock-bundles-compiler
rc_ensure_policies rc bundles COMPILER_ACCESS_KEY paddock-bundles-compiler paddock-bundles-compiler-prune
# Version 0 is never published and the nil organization holds no devices, so the probe deletes nothing; RustFS answers
# a delete of a missing key with success only when the grant allows it. Only the outcome is printed, never a key.
if ! AWS_ACCESS_KEY_ID="$COMPILER_ACCESS_KEY" AWS_SECRET_ACCESS_KEY="$COMPILER_SECRET_KEY" aws s3api delete-object \
  --bucket "$BUCKET" \
  --key org/00000000-0000-0000-0000-000000000000/devices/00000000-0000-0000-0000-000000000000/bundles/0.dsse \
  >/dev/null 2>&1; then
  echo "the compiler's credential cannot delete superseded bundle versions in $BUCKET: run ./paddock bootstrap buckets" >&2
  exit 1
fi
echo "compiler prune credential of $BUCKET verified"
user GATEWAY_ACCESS_KEY paddock-bundles-gateway
user ARTIFACTS_ACCESS_KEY paddock-artifacts-api
user BUNDLES_API_ACCESS_KEY paddock-bundles-api
user BUNDLES_WORKER_ACCESS_KEY paddock-bundles-worker
# The worker verifies headers and diagnostics bundles and deletes every version of a diagnostics bundle whose retention
# ended (ADR 0048 decision 5); it deletes nothing else.
policy paddock-escrow-worker "[
  {\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\"],\"Resource\":[\"arn:aws:s3:::$ESCROW_BUCKET/*\"]},
  {\"Effect\":\"Allow\",\"Action\":[\"s3:ListBucket\",\"s3:ListBucketVersions\"],\"Resource\":[\"arn:aws:s3:::$ESCROW_BUCKET\"]},
  {\"Effect\":\"Allow\",\"Action\":[\"s3:DeleteObject\",\"s3:DeleteObjectVersion\"],\"Resource\":[\"arn:aws:s3:::$ESCROW_BUCKET/org/*/devices/*/diagnostics/*\"]}]"
user ESCROW_WORKER_ACCESS_KEY paddock-escrow-worker
# The api reads headers for a header recovery (plan M4b decision 14) and diagnostics bundles for their download, lists
# and deletes every version of a diagnostics bundle an administrator purges (ADR 0048 decision 5, amendment 2026-11-05);
# it deletes nothing else and lists no other prefix (RustFS evaluates s3:prefix on ListBucket and ListBucketVersions).
policy paddock-escrow-api "[
  {\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\"],\"Resource\":[\"arn:aws:s3:::$ESCROW_BUCKET/org/*/devices/*/luks-header/*\",\"arn:aws:s3:::$ESCROW_BUCKET/org/*/devices/*/diagnostics/*\"]},
  {\"Effect\":\"Allow\",\"Action\":[\"s3:ListBucket\",\"s3:ListBucketVersions\"],\"Resource\":[\"arn:aws:s3:::$ESCROW_BUCKET\"],\"Condition\":{\"StringLike\":{\"s3:prefix\":[\"org/*/devices/*/diagnostics/*\"]}}},
  {\"Effect\":\"Allow\",\"Action\":[\"s3:DeleteObject\",\"s3:DeleteObjectVersion\"],\"Resource\":[\"arn:aws:s3:::$ESCROW_BUCKET/org/*/devices/*/diagnostics/*\"]}]"
user ESCROW_API_ACCESS_KEY paddock-escrow-api
# Known-obsolete policies, one removal each, in both modes: an upgrade keeps what an installation needs, not a grant
# that voids a narrower one. Installations bootstrapped before carry the former policy paddock-escrow-read (GetObject
# on the whole bucket); left attached, it would void the scope above. --add-missing never attaches paddock-escrow-api
# to an existing api user, so the removal first requires it: it must not strip the api's only escrow grant.
rc_require_successor rc bundles paddock-escrow-read ESCROW_API_ACCESS_KEY paddock-escrow-api
rc_remove_policy rc bundles paddock-escrow-read ESCROW_API_ACCESS_KEY
# The revocation-issuer deletes every version of the headers of a destroyed device (plan M4c decision 9).
policy paddock-escrow-destroy "[
  {\"Effect\":\"Allow\",\"Action\":[\"s3:ListBucket\",\"s3:ListBucketVersions\"],\"Resource\":[\"arn:aws:s3:::$ESCROW_BUCKET\"]},
  {\"Effect\":\"Allow\",\"Action\":[\"s3:DeleteObject\",\"s3:DeleteObjectVersion\"],\"Resource\":[\"arn:aws:s3:::$ESCROW_BUCKET/org/*/devices/*/luks-header/*\"]}]"
user ESCROW_REVOCATION_ACCESS_KEY paddock-escrow-destroy
# The backup role copies the escrowed LUKS headers into the backup set (plan M15 decision 15): list and read them,
# nothing else; diagnostics bundles are not part of a backup.
policy paddock-escrow-backup "[
  {\"Effect\":\"Allow\",\"Action\":[\"s3:ListBucket\"],\"Resource\":[\"arn:aws:s3:::$ESCROW_BUCKET\"]},
  {\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\"],\"Resource\":[\"arn:aws:s3:::$ESCROW_BUCKET/org/*/devices/*/luks-header/*\"]}]"
user ESCROW_BACKUP_ACCESS_KEY paddock-escrow-backup
# Organization deletion (plan M17 amendment k): a credential of its own, used only by the offboarding step, that lists
# and deletes what an organization left below org/ and apt/ of bundles and every version of its escrowed headers and
# diagnostics bundles. It reads nothing (no GetObject), and the worker's and the revocation-issuer's grants stay as they
# are (agent contract 7: offboarding is not a revocation). Residual risk RR-140.
policy paddock-bundles-offboard "$(offboard_bundles_statements "$BUCKET")"
user BUNDLES_OFFBOARD_ACCESS_KEY paddock-bundles-offboard
policy paddock-escrow-offboard "$(offboard_escrow_statements "$ESCROW_BUCKET")"
user ESCROW_OFFBOARD_ACCESS_KEY paddock-escrow-offboard
# A user left from an interrupted run, or one --add-missing kept with an outdated secret, must not pass as ready: the
# offboarding step would fail only when an organization is deleted. Each credential lists org/ of its bucket; only the
# outcome is printed, never a key.
offboard_probe() {
  if ! AWS_ACCESS_KEY_ID="${!1}" AWS_SECRET_ACCESS_KEY="${!2}" aws s3api list-objects-v2 --bucket "$3" --prefix org/ \
    --max-keys 1 >/dev/null 2>&1; then
    echo "the organization deletion's credential cannot list org/ of $3: run ./paddock bootstrap buckets" >&2
    exit 1
  fi
  echo "organization deletion credential of $3 verified"
}
offboard_probe BUNDLES_OFFBOARD_ACCESS_KEY BUNDLES_OFFBOARD_SECRET_KEY "$BUCKET"
offboard_probe ESCROW_OFFBOARD_ACCESS_KEY ESCROW_OFFBOARD_SECRET_KEY "$ESCROW_BUCKET"
# Only now, with both current users created and their probes passed, are the other holders of the two policies removed:
# a rollback and a second upgrade (or keys generated again by hand) leave users whose keys no key file holds any more
# (PDK-1054d). A broken current key file fails the probe above and removes nothing, so there is never a moment without a
# working user.
rc_prune_policy_holders rc bundles paddock-bundles-offboard "$BUNDLES_OFFBOARD_ACCESS_KEY" "$ESCROW_OFFBOARD_ACCESS_KEY"
rc_prune_policy_holders rc bundles paddock-escrow-offboard "$ESCROW_OFFBOARD_ACCESS_KEY" "$BUNDLES_OFFBOARD_ACCESS_KEY"
echo "bundles, agent artifacts and escrow bucket bootstrap complete"
