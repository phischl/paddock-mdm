#!/usr/bin/env bash
# Tests of bundles-prune.sh (`make test`, PDK-1099): the selection on fixtures, the batching and the audit calls, against
# a fake aws that serves a listing file and a fake compose that records the admin calls.
# shellcheck disable=SC2015
set -euo pipefail

# A shell cannot trap a signal that was ignored when it started: under nohup or a backgrounded job the script ignores HUP
# like its parent and the HUP cases below see no signal at all (PDK-1194). Restart once with the default disposition.
if [[ -r /proc/$$/status ]] && (("0x$(awk '/^SigIgn:/ { print $2 }' "/proc/$$/status")" & 1)); then
  exec env --default-signal=HUP bash "${BASH_SOURCE[0]}" "$@"
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=bundles-prune.sh
. "$here/bundles-prune.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
ok() { echo "ok   $*"; }
fail() {
  echo "FAIL $*"
  failures=$((failures + 1))
}
expect() { # <name> <want> <got>
  if [[ "$2" == "$3" ]]; then ok "$1"; else fail "$1: want [$2], got [$3]"; fi
}

ORG=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa
DA=00000000-0000-0000-0000-00000000000a DB=00000000-0000-0000-0000-00000000000b DC=00000000-0000-0000-0000-00000000000c
OLD=2026-01-01T00:00:00+00:00 NEW=2026-11-16T06:00:00+00:00 CUT=2026-11-16T05:00:00
key() { echo "org/$ORG/devices/$1/bundles/$2.dsse"; }

fixture() {
  local v
  for v in 1 2 3 10 1000004; do printf '%s\t%s\n' "$(key "$DA" "$v")" "$OLD"; done
  for v in 7 8; do printf '%s\t%s\n' "$(key "$DB" "$v")" "$OLD"; done
  printf '%s\t%s\n' "$(key "$DC" 1)" "$NEW" "$(key "$DC" 2)" "$OLD" "$(key "$DC" 3)" "$OLD" "$(key "$DC" 4)" "$OLD"
  printf '%s\t%s\n' "org/$ORG/icons/x.png" "$OLD" "apt/$ORG/pool/p.deb" "$OLD" "$(key "$DA" latest)" "$OLD"
}

sel() { fixture | bundles_prune_select "$1" "$CUT" | LC_ALL=C sort | tr '\n' ' '; }
expect "keep 2: numeric order keeps 10 and 1000004, short device untouched, the recent version stays, foreign keys never" \
  "$(key "$DA" 1) $(key "$DA" 2) $(key "$DA" 3) $(key "$DC" 2) " "$(sel 2)"
expect "keep 3 deletes only A's two oldest" "$(key "$DA" 1) $(key "$DA" 2) " "$(sel 3)"
# A device whose newest version is the only one the listing holds is never selected, even with the smallest keep.
expect "the newest version of a device is never selected" "" "$(printf '%s\t%s\n' "$(key "$DB" 5)" "$OLD" | bundles_prune_select 2 "$CUT")"
newest="$(fixture | bundles_prune_select 2 "$CUT" | grep -c "/$DA/bundles/1000004.dsse" || true)"
expect "keep 2 never selects a device's newest version" 0 "$newest"
for t in "" x "0-garbage" "2026-13"; do
  expect "an unreadable time [$t] keeps the oldest key" "" \
    "$(printf '%s\t%s\n' "$(key "$DA" 1)" "$t" "$(key "$DA" 2)" "$OLD" "$(key "$DA" 3)" "$OLD" | bundles_prune_select 2 "$CUT")"
done
# The key test is exact: a dot is a dot, a UUID has 36 characters, nothing else around the pattern.
odd=""
for k in "org/$ORG/devices/$DA/bundles/1xdsse" "org/$ORG/devices/$DA/bundles/1.dsse.bak" "org/$ORG/devices/$DA/bundles/-1.dsse" \
  "org/${ORG}0/devices/$DA/bundles/1.dsse" "org/$ORG/devices/${DA%?}/bundles/1.dsse" "org/${ORG^^}/devices/$DA/bundles/1.dsse" \
  "x/org/$ORG/devices/$DA/bundles/1.dsse" "org/$ORG/devices/$DA/bundles/sub/1.dsse"; do
  odd+="$(printf '%s\t%s\n' "$k" "$OLD")"$'\n'
done
expect "near misses are no bundle keys" "0 0" "$(printf '%s' "$odd" | bundles_prune_stats)"
expect "stats count bundle keys and devices" "11 3" "$(fixture | bundles_prune_stats)"

# The hint to the runbook (PDK-1107): above 20 000 deleted objects per GiB of the memory limit, never at or below it.
runbook='"Object store after a large deletion"'
hinted() { [[ "$(bundles_prune_hint "$1" "$2")" == *"$runbook"* ]] && echo yes || echo no; }
expect "hint: below 20 000 per GiB" no "$(hinted 39999 2g)"
expect "hint: exactly 20 000 per GiB" no "$(hinted 40000 2g)"
expect "hint: above 20 000 per GiB" yes "$(hinted 40001 2g)"
expect "hint: nothing deleted" no "$(hinted 0 2g)"
expect "hint: a smaller limit lowers the threshold (512m: 10 000)" yes "$(hinted 10001 512m)"
expect "hint: a smaller limit, at the threshold" no "$(hinted 10000 512m)"
expect "hint: a larger limit raises it (4g: 80 000)" no "$(hinted 80000 4g)"
expect "hint: GiB spelling" yes "$(hinted 80001 4GiB)"
expect "hint: plain bytes" yes "$(hinted 40001 2147483648)"
expect "hint: an unreadable limit counts as 2g" yes "$(hinted 40001 lots)"
expect "hint: an empty limit counts as 2g" no "$(hinted 40000 "")"
expect "hint: names the limit and the count" "hint: 50000 objects were deleted, more than 20 000 per GiB of PADDOCK_RUSTFS_MEM_LIMIT (2g); the object store can now be OOM-killed in a loop by its stale usage cache: see docs/operations/capacity.md, $runbook" "$(bundles_prune_hint 50000 2g)"

for bad in "--keep 1" "--keep 0" "--keep x" "--keep 1001" "--keep" "--bogus"; do
  # shellcheck disable=SC2086
  if (bundles_prune_main $bad) >/dev/null 2>"$work/err"; then rc=0; else rc=$?; fi
  expect "$bad: exit 2" 2 "$rc"
  grep -q '^usage:' "$work/err" && ok "$bad: usage on stderr" || fail "$bad: no usage"
done

# The run: SECRETS_DIR holds the credentials, the fake aws serves LISTING and records the delete calls.
SECRETS_DIR="$work/secrets"
mkdir -p "$SECRETS_DIR"
echo u >"$SECRETS_DIR/rustfs_root_user"
echo p >"$SECRETS_DIR/rustfs_root_password"
PADDOCK_PROJECT=t
AWS_CLI_IMAGE=fake
SIGIGN_LOG="$work/record_sigign"
LISTING="$work/listing" calls="$work/calls" adminlog="$work/admin"
aws() {
  case "$2" in
    list-objects-v2) cat "$LISTING" ;;
    delete-objects)
      local body n
      body="$(cat)"
      n="$(grep -o '"Key"' <<<"$body" | wc -l)"
      echo "delete $n" >>"$calls"
      if [[ -n "${FAKE_AWS_DIES_AT:-}" && "$(grep -c '^delete' "$calls")" == "$FAKE_AWS_DIES_AT" ]]; then return 255; fi
      [[ -z "${FAKE_SLEEP_AT:-}" || "$(grep -c '^delete' "$calls")" != "$FAKE_SLEEP_AT" ]] || read -r <"$gate" || true
      # --query 'length(Errors)' --output text: the number of keys that failed.
      if [[ -n "${FAKE_RESP_AT:-}" && "$(grep -c '^delete' "$calls")" == "$FAKE_RESP_AT" ]]; then
        echo "${FAKE_RESP-}"
      elif [[ -n "${FAKE_ERRORS_AT:-}" && "$(grep -c '^delete' "$calls")" == "$FAKE_ERRORS_AT" ]]; then
        echo "${FAKE_ERRORS_N:-$n}"
      else
        echo 0
      fi
      ;;
  esac
}
compose() {
  echo "$*" >>"$adminlog"
  [[ -z "${FAKE_CHECK_FAILS:-}" || "$*" != *--check* ]] || return 1
  # awk is a child process: it inherits the signals the shell ignores, as the container client of the real record call does.
  [[ "$*" == *--check* ]] || awk '/^SigIgn:/ { print $2 }' /proc/self/status >>"$SIGIGN_LOG"
  [[ -z "${FAKE_RECORD_FAILS:-}" || "$*" == *--check* ]] || return 1
}
reset() { : >"$calls"; : >"$adminlog"; }
# main runs in a subshell with errexit on, as ./paddock runs it, with its own work directory.
run() {
  local w
  w="$(mktemp -d -p "$work")"
  set +e
  (
    set -e
    BUNDLES_PRUNE_WORK="$w"
    bundles_prune_main "$@"
  ) >"$work/out" 2>"$work/err"
  rc=$?
  set -e
}

# The fake aws blocks on a fifo in the batch named by FAKE_SLEEP_AT until the test has sent its signal and opens the
# gate: a wall-clock sleep let the batch end before the signal under load (PDK-1128).
gate="$work/gate"
mkfifo "$gate"
# dump_run <name>: out, err and the admin log of the last run, printed when a check of that run failed.
dump_run() {
  echo "---- $1: rc=$rc out/err/adminlog follow"
  cat "$work/out" "$work/err" "$adminlog"
  echo "----"
}
# The signal arrives while the fake aws blocks in the batch named by FAKE_SLEEP_AT; main finishes that batch.
run_signal() {
  local w pid
  w="$(mktemp -d -p "$work")"
  (
    set -e
    BUNDLES_PRUNE_WORK="$w"
    bundles_prune_main --yes
  ) >"$work/out" 2>"$work/err" &
  pid=$!
  until [[ "$(grep -c '^delete' "$calls")" == "${FAKE_SLEEP_AT:?}" ]]; do sleep 0.1; done
  kill "-$1" "$pid"
  : >"$gate"
  set +e
  wait "$pid"
  rc=$?
  set -e
}
run_closed_stdout() {
  local w
  w="$(mktemp -d -p "$work")"
  set +e
  (
    set -e
    BUNDLES_PRUNE_WORK="$w"
    bundles_prune_main --yes
  ) >&- 2>"$work/err"
  rc=$?
  set -e
}
run_broken_pipe() {
  local w
  w="$(mktemp -d -p "$work")"
  set +e
  (
    set -e
    BUNDLES_PRUNE_WORK="$w"
    bundles_prune_main --yes
  ) 2>"$work/err" | (exit 0)
  set -e
}

# One device with 2 503 versions selects 2 501 keys at keep 2.
big=00000000-0000-0000-0000-0000000000ee
for v in $(seq 1 2503); do printf '%s\t%s\n' "$(key "$big" "$v")" "$OLD"; done >"$LISTING"
printf '%s\t%s\n' "$(key "$DB" 7)" "$OLD" "$(key "$DB" 8)" "$OLD" >>"$LISTING"

reset
run
expect "dry run: exit 0" 0 "$rc"
expect "dry run: the would-delete line" \
  "would delete 2501 of 2505 bundle objects of 2 devices (keeping the newest 2 per device)" "$(cat "$work/out")"
expect "dry run: no delete call" 0 "$(wc -l <"$calls")"
expect "dry run: no admin call at all" 0 "$(wc -l <"$adminlog")"

reset
run --yes
expect "--yes: exit 0" 0 "$rc"
expect "--yes: three batches of 1000, 1000 and 501" "delete 1000 delete 1000 delete 501 " "$(tr '\n' ' ' <"$calls")"
expect "--yes: the printed line" "deleted 2501 of 2505 bundle objects of 2 devices" "$(cat "$work/out")"
expect "--yes: --check precedes the first delete and one record follows" \
  "--profile paddock run --rm --no-deps -T paddock-worker admin record-bundle-prune --check|--profile paddock run --rm --no-deps -T paddock-worker admin record-bundle-prune --keep 2 --listed 2505 --devices 2 --selected 2501 --deleted 2501 --failed 0" \
  "$(paste -sd'|' "$adminlog")"
if grep -qE 'rustfs_root|AWS_SECRET' "$work/out" "$work/err" "$adminlog"; then fail "a credential name leaked"; else ok "no credential in the output"; fi

reset
FAKE_ERRORS_AT=2 run --yes
expect "errors in batch 2: exit 1" 1 "$rc"
expect "errors in batch 2: no third batch" "delete 1000 delete 1000 " "$(tr '\n' ' ' <"$calls")"
expect "errors in batch 2: stderr names deleted and failed" "deleted 1000 of 2505 bundle objects of 2 devices; 1000 keys failed" "$(cat "$work/err")"
expect "errors in batch 2: one record with failed 1000" 1 "$(grep -c 'record-bundle-prune --keep 2 --listed 2505 --devices 2 --selected 2501 --deleted 1000 --failed 1000' "$adminlog")"
expect "errors in batch 2: exactly one record" 1 "$(grep -c -- '--failed' "$adminlog")"

reset
FAKE_AWS_DIES_AT=2 run --yes
expect "aws dies in batch 2: exit 1" 1 "$rc"
expect "aws dies in batch 2: no third batch" "delete 1000 delete 1000 " "$(tr '\n' ' ' <"$calls")"
expect "aws dies in batch 2: stderr names deleted and failed" "deleted 1000 of 2505 bundle objects of 2 devices; 1000 keys failed" "$(cat "$work/err")"
expect "aws dies in batch 2: one record with the counts" 1 "$(grep -c -- 'record-bundle-prune --keep 2 --listed 2505 --devices 2 --selected 2501 --deleted 1000 --failed 1000' "$adminlog")"

reset
FAKE_ERRORS_AT=2 FAKE_ERRORS_N=2 run --yes
expect "two failed keys in batch 2: deleted counts the rest of the batch" \
  "deleted 1998 of 2505 bundle objects of 2 devices; 2 keys failed" "$(cat "$work/err")"
expect "two failed keys: one record with deleted 1998 and failed 2" 1 \
  "$(grep -c -- '--selected 2501 --deleted 1998 --failed 2' "$adminlog")"

# A non-numeric or empty answer of the delete call is a failed batch, never a success; a count above the batch is clamped.
for resp in None "" garbage; do
  reset
  FAKE_RESP_AT=2 FAKE_RESP="$resp" run --yes
  expect "non-numeric answer [$resp] in batch 2: exit 1" 1 "$rc"
  expect "non-numeric answer [$resp] in batch 2: no third batch" "delete 1000 delete 1000 " "$(tr '\n' ' ' <"$calls")"
  expect "non-numeric answer [$resp] in batch 2: the whole batch failed" 1 \
    "$(grep -c -- '--selected 2501 --deleted 1000 --failed 1000' "$adminlog")"
done
reset
FAKE_ERRORS_AT=2 FAKE_ERRORS_N=5000 run --yes
expect "more errors than keys in batch 2: clamped to the batch" 1 \
  "$(grep -c -- '--selected 2501 --deleted 1000 --failed 1000' "$adminlog")"
expect "more errors than keys in batch 2: stderr" "deleted 1000 of 2505 bundle objects of 2 devices; 1000 keys failed" "$(cat "$work/err")"

# The record call must not be killed by the terminal's signals: the shell ignores INT, TERM and HUP around it, and the
# record's own process inherits that; the check before the deletion does not (PDK-1105).
reset
: >"$SIGIGN_LOG"
run --yes
sigign="$(cat "$SIGIGN_LOG")"
# Signal n is bit n-1 of the SigIgn mask: HUP 0x1, INT 0x2, TERM 0x4000.
expect "the record call runs with INT, TERM and HUP ignored" 16387 "$((16#$sigign & 16387))"
expect "exactly one record call" 1 "$(wc -l <"$SIGIGN_LOG")"

reset
fails_before=$failures
FAKE_SLEEP_AT=2 run_signal TERM
expect "TERM during batch 2: exit 1" 1 "$rc"
expect "TERM during batch 2: no third batch" "delete 1000 delete 1000 " "$(tr '\n' ' ' <"$calls")"
expect "TERM during batch 2: one record, the rest not deleted" 1 \
  "$(grep -c -- '--selected 2501 --deleted 2000 --failed 501' "$adminlog")"
expect "TERM during batch 2: exactly one record" 1 "$(grep -c -- '--failed' "$adminlog")"
expect "TERM during batch 2: stderr" "interrupted: deleted 2000 of 2505 bundle objects of 2 devices; 501 keys not deleted" "$(cat "$work/err")"
((failures == fails_before)) || dump_run TERM

fails_before=$failures
reset
FAKE_SLEEP_AT=2 run_signal HUP
expect "HUP during batch 2: one record" 1 "$(grep -c -- '--selected 2501 --deleted 2000 --failed 501' "$adminlog")"
expect "HUP during batch 2: exactly one record" 1 "$(grep -c -- '--failed' "$adminlog")"
((failures == fails_before)) || dump_run HUP

# The signal goes to the whole process group (as a terminal Ctrl-C does), so the running fake aws dies with main.
run_group_signal() {
  local w pid
  w="$(mktemp -d -p "$work")"
  set +e
  # Job control puts the background subshell into its own process group, so the signal cannot reach the test itself.
  set -m
  (
    set -e
    BUNDLES_PRUNE_WORK="$w"
    bundles_prune_main --yes
  ) >"$work/out" 2>"$work/err" &
  pid=$!
  until [[ "$(grep -c '^delete' "$calls")" == "${FAKE_SLEEP_AT:?}" ]]; do sleep 0.1; done
  kill "-$1" -- "-$pid"
  wait "$pid"
  rc=$?
  set +m -e
}

reset
FAKE_SLEEP_AT=2 run_group_signal TERM
expect "group TERM during batch 2: exit 1" 1 "$rc"
expect "group TERM during batch 2: exactly one record" 1 "$(grep -c -- '--failed' "$adminlog")"
expect "group TERM during batch 2: deleted + failed == selected" 1 \
  "$(grep -E -- '--selected 2501 --deleted ([0-9]+) --failed ([0-9]+)' "$adminlog" | sed -E 's/.*--deleted ([0-9]+) --failed ([0-9]+).*/\1 \2/' | awk '{ print ($1 + $2 == 2501) }')"

reset
run_closed_stdout
expect "closed stdout: exit 0" 0 "$rc"
expect "closed stdout: all batches deleted" "delete 1000 delete 1000 delete 501 " "$(tr '\n' ' ' <"$calls")"
expect "closed stdout: one record" 1 "$(grep -c -- '--selected 2501 --deleted 2501 --failed 0' "$adminlog")"

reset
run_broken_pipe
expect "broken pipe: one record" 1 "$(grep -c -- '--selected 2501 --deleted 2501 --failed 0' "$adminlog")"
expect "broken pipe: all batches deleted" "delete 1000 delete 1000 delete 501 " "$(tr '\n' ' ' <"$calls")"

reset
FAKE_CHECK_FAILS=1 run --yes
expect "failing --check: exit 1" 1 "$rc"
expect "failing --check: nothing deleted" 0 "$(wc -l <"$calls")"
expect "failing --check: message" "the audit log cannot be written; nothing was deleted" "$(cat "$work/err")"

reset
FAKE_RECORD_FAILS=1 run --yes
expect "failing record: exit 1" 1 "$rc"
expect "failing record: counts on stdout" "deleted 2501 of 2505 bundle objects of 2 devices" "$(cat "$work/out")"
grep -q 'the audit event could not be recorded' "$work/err" && ok "failing record: message and counts on stderr" || fail "failing record: no message"

# Nothing to delete: a confirmed run is still on record, with deleted 0.
printf '%s\t%s\n' "$(key "$DB" 7)" "$OLD" "$(key "$DB" 8)" "$OLD" >"$LISTING"
reset
run --yes
expect "selected 0: exit 0" 0 "$rc"
expect "selected 0: no delete call" 0 "$(wc -l <"$calls")"
expect "selected 0: one record with deleted 0" 1 "$(grep -c -- '--selected 0 --deleted 0 --failed 0' "$adminlog")"

# The 10-minute guard of the run itself (the cutoff is computed by main): a key modified a minute ago stays, one modified
# 20 minutes ago goes.
recent="$(date -u -d '-1 min' +%Y-%m-%dT%H:%M:%S+00:00)" older="$(date -u -d '-20 min' +%Y-%m-%dT%H:%M:%S+00:00)"
printf '%s\t%s\n' "$(key "$DA" 1)" "$older" "$(key "$DA" 2)" "$recent" "$(key "$DA" 3)" "$OLD" "$(key "$DA" 4)" "$OLD" >"$LISTING"
reset
run
expect "cutoff: only the 20-minute-old key is selected" \
  "would delete 1 of 4 bundle objects of 1 devices (keeping the newest 2 per device)" "$(cat "$work/out")"

if ((failures)); then
  echo "$failures failures"
  exit 1
fi
echo "bundles-prune: all tests passed"
