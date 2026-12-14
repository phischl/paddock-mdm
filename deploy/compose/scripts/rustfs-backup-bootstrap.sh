#!/usr/bin/env bash
# Development bootstrap of the bucket of the development S3 backup target (plan M15 decision 18): bucket paddock-backup
# on the audit host's RustFS, versioned without Object Lock, and the target's credential
# (.secrets/backup_dev_target_*): the backup role mirrors the backup set there, so it reads, writes, lists and
# deletes (an expired file leaves the set).
# Idempotent. Usage: rustfs-backup-bootstrap.sh [Compose project] (default PADDOCK_PROJECT, else paddock).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"

require_development

PROJECT="${1:-$PADDOCK_PROJECT}"
BUCKET="${PADDOCK_BACKUP_S3_BUCKET:-paddock-backup}"
NETWORK="${NETWORK:-${PROJECT}_audit-store}"
ENDPOINT="${ENDPOINT:-http://audit-rustfs:9000}"

AWS_ACCESS_KEY_ID="$(cat "$SECRETS_DIR/rustfs_audit_root_user")"
AWS_SECRET_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_audit_root_password")"
export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
export_rc_host backup "$ENDPOINT" AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY

aws() {
  docker run --rm -i --network "$NETWORK" -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \
    -e AWS_DEFAULT_REGION=us-east-1 -e AWS_PAGER= "$AWS_CLI_IMAGE" --endpoint-url "$ENDPOINT" "$@"
}
rc() {
  docker run --rm -i --network "$NETWORK" -e HOME=/tmp -e RC_HOST_backup -e USER_ACCESS_KEY -e USER_SECRET_KEY \
    --entrypoint sh "$RC_IMAGE" -c "$1"
}

for _ in $(seq 1 30); do
  if aws s3api list-buckets >/dev/null 2>&1; then break; fi
  sleep 1
done
if aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
  echo "bucket $BUCKET exists"
else
  aws s3api create-bucket --bucket "$BUCKET" >/dev/null
  echo "created bucket $BUCKET"
fi
# Overwritten or deleted backups stay as noncurrent versions (docs/operations/restore.md, "Backup bucket").
aws s3api put-bucket-versioning --bucket "$BUCKET" --versioning-configuration Status=Enabled
# Without expiry every object the mirror deletes stays as a noncurrent version and a delete marker: no space is freed,
# and RustFS walks them all before it returns a list page, which stalled the mirror (PDK-972). One day is the shortest
# expiry S3 allows; docs/operations/backup.md asks operators for the same rule with 30 days.
aws s3api put-bucket-lifecycle-configuration --bucket "$BUCKET" --lifecycle-configuration \
  '{"Rules":[{"ID":"paddock-expire-noncurrent","Status":"Enabled","Filter":{"Prefix":""},"NoncurrentVersionExpiration":{"NoncurrentDays":1},"Expiration":{"ExpiredObjectDeleteMarker":true}}]}'

LIST="{\"Effect\":\"Allow\",\"Action\":[\"s3:ListBucket\",\"s3:GetBucketLocation\"],\"Resource\":[\"arn:aws:s3:::$BUCKET\"]}"
# policy <name> <statement>...: creates or replaces the policy.
policy() {
  local name="$1" IFS=,
  shift
  printf '{"Version":"2012-10-17","Statement":[%s]}' "$*" |
    rc "cat >/tmp/policy.json && rc admin policy create backup $name /tmp/policy.json >/dev/null"
}
objects() { printf '{"Effect":"Allow","Action":%s,"Resource":["arn:aws:s3:::%s/%s*"]}' "$1" "$BUCKET" "$2"; }
policy paddock-backup-target "$(objects '["s3:PutObject","s3:GetObject","s3:DeleteObject"]' '')" "$LIST"

USER_ACCESS_KEY="$(cat "$SECRETS_DIR/backup_dev_target_access_key")"
USER_SECRET_KEY="$(cat "$SECRETS_DIR/backup_dev_target_secret_key")"
export USER_ACCESS_KEY USER_SECRET_KEY
# Generated keys may start with "-", hence "--" before positional arguments and "--user=". rc admin user add takes
# the secret only as an argument, so the user is created with a throwaway one and holds no policy until passwd has
# set the real secret from the environment; passwd runs on every pass, so an interrupted earlier run cannot leave
# the throwaway secret in place.
# shellcheck disable=SC2016 # the command runs in the rc wrapper shell, where the variables expand
if rc_user_absent rc 'rc admin user info -- backup "$USER_ACCESS_KEY"'; then
  rc 'rc admin user add -- backup "$USER_ACCESS_KEY" "$(head -c 24 /dev/urandom | od -An -tx1 | tr -d " \n")" >/dev/null'
  echo "created the backup target user"
fi
# shellcheck disable=SC2016 # the command runs in the rc wrapper shell, where the variables expand
rc 'rc admin user passwd --password-from-env USER_SECRET_KEY -- backup "$USER_ACCESS_KEY" >/dev/null'
rc "rc admin policy attach backup paddock-backup-target --user=\"\$USER_ACCESS_KEY\" >/dev/null"
echo "backup bucket bootstrap complete"
