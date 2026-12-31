#!/usr/bin/env bash
# Development only (PDK-1416): removes the noncurrent versions and the delete markers from the bucket of the development
# S3 backup target (paddock-backup on the audit host's RustFS, rustfs-backup-bootstrap.sh), once at start and then
# every PURGE_INTERVAL_S seconds. The bucket's lifecycle rule should do this, but the RustFS scanner that applies it
# never finishes a cycle on a long-lived development stack. Every object the mirror deletes then stays as a delete
# marker with a noncurrent version behind it. With a full backup every 20 minutes that adds about 370 000 per day,
# and the mirror's two listings per run walk all of them (PDK-972, PDK-1416).
# Runs in the aws-cli container of the service backup-dev-purge (compose.backup.dev.yaml). Never for production: an
# operator's bucket keeps its noncurrent versions for 30 days on purpose (docs/operations/backup.md, "S3 targets").
# Environment: PADDOCK_ENV=development, PURGE_ENDPOINT, PURGE_BUCKET, PURGE_INTERVAL_S (default 3600), and the RustFS
# root credential in PURGE_ACCESS_KEY_FILE and PURGE_SECRET_KEY_FILE.
set -euo pipefail

# purge_noncurrent reads one list-object-versions page (JSON) and prints the delete-objects request for its noncurrent
# object versions. The current version of every key stays.
purge_noncurrent() {
  jq -c '{Objects: [(.Versions // [])[] | select(.IsLatest == false) | {Key, VersionId}], Quiet: true}'
}

# purge_markers <cutoff epoch> reads one list-object-versions page (JSON) and prints the delete-objects request for its
# delete markers that are older than the cutoff. The aws CLI prints the times as 2026-12-16T04:03:10+00:00; another
# offset fails the purge rather than being misread.
purge_markers() {
  jq -c --argjson cut "$1" '{Objects: [(.DeleteMarkers // [])[]
    | select((.LastModified | sub("\\.[0-9]+"; "") | sub("\\+00:00$"; "Z") | fromdateiso8601) < $cut)
    | {Key, VersionId}], Quiet: true}'
}

# purge_pass <bucket> <filter> [filter args]: pages through the bucket's versions, 1000 at a time, deletes what the
# filter selects on each page and prints the number deleted. Deleting entries of a page does not move the listing:
# the next page starts after the page's last key and version.
purge_pass() {
  local bucket="$1" filter="$2"
  shift 2
  local key="" vid="" page n total=0 req="${TMPDIR:-/tmp}/rustfs-backup-purge.json"
  while :; do
    local args=(s3api list-object-versions --bucket "$bucket" --max-keys 1000 --no-paginate --output json)
    if [[ -n "$key" ]]; then
      args+=(--key-marker "$key")
      [[ -z "$vid" ]] || args+=(--version-id-marker "$vid")
    fi
    # purge_once runs on the left of || in purge_main, where errexit is off: every step returns its failure itself.
    page="$(s3 "${args[@]}")" || return 1
    "$filter" "$@" <<<"$page" >"$req" || return 1
    n="$(jq '.Objects | length' "$req")" || return 1
    if ((n > 0)); then
      # A request file, not an argument: 1000 keys exceed the 128 KiB a single argument may carry.
      # A quiet delete without errors may print nothing at all, hence -n and inputs.
      s3 s3api delete-objects --bucket "$bucket" --delete "file://$req" --output json |
        jq -n -e '[inputs][0].Errors // [] | if length == 0 then true
          else (.[0] | "delete \(.Key): \(.Code) \(.Message)\n" | halt_error(1)) end' >/dev/null || return 1
      total=$((total + n))
    fi
    [[ "$(jq -r '.IsTruncated // false' <<<"$page")" == true ]] || break
    key="$(jq -r '.NextKeyMarker // ""' <<<"$page")"
    vid="$(jq -r '.NextVersionIdMarker // ""' <<<"$page")"
    # Ending the first pass early would let the second remove markers whose versions the first never saw.
    if [[ -z "$key" ]]; then
      echo "rustfs-backup-purge: a truncated page without a next key marker" >&2
      return 1
    fi
  done
  echo "$total"
}

# purge_once <bucket>: one purge. The second pass removes only delete markers older than the start of the first, so
# every version such a marker covers was already listed and removed by the first pass: a marker removed while a
# noncurrent version still stood behind it would make that version current again, and the mirror would see a deleted
# file reappear.
purge_once() {
  local cut versions markers
  cut="$(date +%s)"
  versions="$(purge_pass "$1" purge_noncurrent)" || return 1
  markers="$(purge_pass "$1" purge_markers "$cut")" || return 1
  echo "purged $versions noncurrent versions and $markers delete markers from $1"
}

s3() { aws --endpoint-url "$PURGE_ENDPOINT" "$@"; }

purge_main() {
  if [[ "${PADDOCK_ENV:-}" != development ]]; then
    echo "rustfs-backup-purge: refused, PADDOCK_ENV is not development" >&2
    exit 2
  fi
  : "${PURGE_ENDPOINT:?}" "${PURGE_BUCKET:?}" "${PURGE_ACCESS_KEY_FILE:?}" "${PURGE_SECRET_KEY_FILE:?}"
  local interval="${PURGE_INTERVAL_S:-3600}"
  AWS_ACCESS_KEY_ID="$(cat "$PURGE_ACCESS_KEY_FILE")"
  AWS_SECRET_ACCESS_KEY="$(cat "$PURGE_SECRET_KEY_FILE")"
  export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
  while :; do
    purge_once "$PURGE_BUCKET" || echo "rustfs-backup-purge: purge failed, next try in ${interval}s" >&2
    sleep "$interval"
  done
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  purge_main
fi
