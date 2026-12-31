#!/usr/bin/env bash
# Tests of rustfs-backup-purge.sh (`make test`, PDK-1416): what a purge removes and keeps, the paging while it deletes,
# and its failures, against a fake S3 that keeps the bucket's versions in a JSON file.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=rustfs-backup-purge.sh
. "$here/rustfs-backup-purge.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export TMPDIR="$work"
failures=0
ok() { echo "ok   $*"; }
fail() {
  echo "FAIL $*"
  failures=$((failures + 1))
}
expect() { # <name> <want> <got>
  if [[ "$2" == "$3" ]]; then ok "$1"; else fail "$1: want [$2], got [$3]"; fi
}

OLD=2020-01-01T00:00:00+00:00 OLD_MS=2020-01-01T00:00:00.000Z NEW=2099-01-01T00:00:00+00:00
state="$work/bucket.json"
# entry <seq> <key> <latest> <marker> <last modified>: one version; the version ID carries the listing order, so the
# fake can continue after a marker whose entry is already deleted, as S3 does with its key and version markers.
entry() { printf '{"seq":%d,"Key":"%s","VersionId":"v%d","IsLatest":%s,"marker":%s,"LastModified":"%s"}\n' "$1" "$2" "$1" "$3" "$4" "$5"; }
fixture() {
  {
    entry 1 a true false "$OLD"   # live object
    entry 2 a false false "$OLD"  # its noncurrent versions
    entry 3 a false false "$OLD"
    entry 4 b true true "$OLD"    # deleted before the purge started
    entry 5 b false false "$OLD"
    entry 6 c true true "$NEW"    # deleted after the purge started
    entry 7 c false false "$OLD"
    entry 8 d true false "$OLD"   # live object without history
    entry 9 e false true "$OLD_MS" # a noncurrent delete marker under a live object
    entry 10 e true false "$OLD"
  } | jq -s '{e: .}' >"$state"
}
left() { jq -r '[.e[] | "\(.Key)/\(.VersionId)"] | join(" ")' "$state"; }

# s3 replaces the real client: a page holds three versions, so every purge pages while it deletes.
s3() {
  [[ "$1 $2" == "s3api list-object-versions" || "$1 $2" == "s3api delete-objects" ]] || return 9
  if [[ "$2" == list-object-versions ]]; then
    [[ -z "${FAIL_LIST:-}" ]] || { echo "list refused" >&2; return 1; }
    local after=0 from=""
    while (($#)); do
      [[ "$1" == --version-id-marker ]] && after="${2#v}"
      [[ "$1" == --key-marker ]] && from="$2"
      shift
    done
    # Like RustFS: after a version marker that is gone, the listing starts again at the first version of the marker's
    # key; the purge then sees that key's remaining versions twice.
    jq --argjson after "$after" --arg from "$from" '
      (if any(.e[]; .seq == $after) then [.e[] | select(.seq > $after)] else [.e[] | select(.Key >= $from)] end) as $rest
      | $rest[:3] as $p | {
      Versions: [$p[] | select(.marker | not) | {Key, VersionId, IsLatest, LastModified}],
      DeleteMarkers: [$p[] | select(.marker) | {Key, VersionId, IsLatest, LastModified}],
      IsTruncated: ($rest | length > 3), NextKeyMarker: (if env.NO_NEXT_KEY then null else $p[-1].Key end),
      NextVersionIdMarker: $p[-1].VersionId}' "$state"
    return
  fi
  local req=""
  while (($#)); do
    [[ "$1" == --delete ]] && req="${2#file://}"
    shift
  done
  jq -c '.Objects | length' "$req" >>"$work/deletes.log"
  if [[ -n "${FAIL_DELETE:-}" ]]; then
    jq -n '{Errors: [{Key: "a", Code: "AccessDenied", Message: "refused"}]}'
    return
  fi
  jq --slurpfile r "$req" '($r[0].Objects | map("\(.Key)/\(.VersionId)")) as $gone
    | .e |= map(select(("\(.Key)/\(.VersionId)" | IN($gone[])) | not))' "$state" >"$state.new"
  mv "$state.new" "$state"
}

fixture
expect "one purge reports what it removed" "purged 4 noncurrent versions and 2 delete markers from bkt" "$(purge_once bkt)"
expect "current versions stay, and the marker newer than the purge's start" "a/v1 c/v6 d/v8 e/v10" "$(left)"
expect "each page's deletions go in one request" "2 1 1 1 1" "$(tr '\n' ' ' <"$work/deletes.log" | sed 's/ $//')"
: >"$work/deletes.log"
expect "a second purge finds nothing more to remove" "purged 0 noncurrent versions and 0 delete markers from bkt" \
  "$(purge_once bkt)"
expect "and sends no delete request" "" "$(cat "$work/deletes.log")"

fixture
if out="$(FAIL_DELETE=1 purge_once bkt 2>"$work/err")"; then
  fail "a refused delete fails the purge: it succeeded with [$out]"
else
  ok "a refused delete fails the purge"
fi
expect "and names the refused key" "delete a: AccessDenied refused" "$(cat "$work/err")"

fixture
if FAIL_LIST=1 purge_once bkt >/dev/null 2>&1; then fail "a refused listing fails the purge"; else ok "a refused listing fails the purge"; fi
expect "and deletes nothing" "a/v1 a/v2 a/v3 b/v4 b/v5 c/v6 c/v7 d/v8 e/v9 e/v10" "$(left)"

fixture
if NO_NEXT_KEY=1 purge_once bkt >/dev/null 2>"$work/err"; then
  fail "a truncated page without a next key marker fails the purge"
else
  ok "a truncated page without a next key marker fails the purge"
fi
expect "and says why" "rustfs-backup-purge: a truncated page without a next key marker" "$(cat "$work/err")"

{
  entry 1 x true true 2020-01-01T00:00:00+01:00
  entry 2 y true true "$OLD"
} | jq -s '{e: .}' >"$state"
: >"$work/deletes.log"
if purge_once bkt >/dev/null 2>&1; then fail "a time with another offset fails the purge"; else ok "a time with another offset fails the purge"; fi
expect "before any delete" "" "$(cat "$work/deletes.log")"
expect "and keeps every marker" "x/v1 y/v2" "$(left)"

rc=0
PADDOCK_ENV=production PURGE_ENDPOINT=x PURGE_BUCKET=x PURGE_ACCESS_KEY_FILE=x PURGE_SECRET_KEY_FILE=x \
  bash "$here/rustfs-backup-purge.sh" >/dev/null 2>"$work/err" || rc=$?
expect "outside development the purge refuses to start" "2 rustfs-backup-purge: refused, PADDOCK_ENV is not development" \
  "$rc $(cat "$work/err")"

if ((failures > 0)); then
  echo "$failures failure(s)"
  exit 1
fi
echo "rustfs-backup-purge_test: all passed"
