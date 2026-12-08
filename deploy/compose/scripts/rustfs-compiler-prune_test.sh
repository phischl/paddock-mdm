#!/usr/bin/env bash
# Tests of the compiler's delete grant for superseded bundle versions (`make test`, plan M17 amendment w point 2,
# PDK-1100a):
#   0. rc_ensure_policies against a stand-in rc: one attach of the user's policies plus the missing ones, nothing when
#      all are held, an explicit null read as no policies, and an abort on every rc error and on any other shape of the
#      policy list;
#   1. the policy paddock-bundles-compiler-prune the bootstrap creates holds exactly one statement: s3:DeleteObject on
#      org/*/devices/*/bundles/* of the bundles bucket;
#   2. after a full bootstrap the compiler holds both policies, writes, reads and deletes a bundle version, is denied
#      the delete of an icon and of a package, and a DeleteObjects request deletes its bundle key and reports
#      AccessDenied for its icon key;
#   3. --add-missing (./paddock upgrade) attaches the policy to a compiler that holds only paddock-bundles-compiler and
#      changes nothing else: the compiler's secret, every other policy and every other user stay as they were;
#   4. a second --add-missing leaves the compiler as it is and changes nothing;
#   5. a compiler that also holds an unrelated policy keeps it when --add-missing attaches the grant and when it leaves
#      the user as it is;
#   6. a compiler secret in the key file that RustFS does not hold fails the run with the probe's message, and so does a
#      compiler that signs in and holds both policies whose prune policy grants another prefix;
#   7. no access key or secret is ever printed.
# Needs Docker and python3, like the rest of `make test`; it fails rather than skips without them.
# The rc commands name keys as $VARIABLES that only the container expands (SC2016); ok never fails (SC2015).
# shellcheck disable=SC2016,SC2015
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"
failures=0
ok() { echo "ok   $*"; }
fail() {
  echo "FAIL $*"
  failures=$((failures + 1))
}
command -v python3 >/dev/null || {
  echo "FAIL python3 is required"
  exit 1
}
command -v docker >/dev/null || {
  echo "FAIL docker is required"
  exit 1
}
net="paddock-compiler-prune-test-$$"
store="paddock-compiler-prune-rustfs-$$"
work=""
cleanup() {
  docker rm -f "$store" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  [[ -z "$work" ]] || rm -rf "$work"
}
trap cleanup EXIT
work="$(mktemp -d)"

# --- 0. rc_ensure_policies against a stand-in rc ----------------------------------------------------------------------

# fake_rc <shell command>: answers `user info` with $FAKE_INFO (exit $FAKE_INFO_STATUS) and records every other command
# in $work/fake.log (exit $FAKE_ATTACH_STATUS).
fake_rc() {
  case "$1" in
    *"user info"*)
      printf '%s\n' "$FAKE_INFO"
      return "${FAKE_INFO_STATUS:-0}"
      ;;
  esac
  printf '%s\n' "$1" >>"$work/fake.log"
  return "${FAKE_ATTACH_STATUS:-0}"
}
# ensure <info> <policy…>: rc_ensure_policies in a subshell (it exits on errors); output in $work/fake.out.
ensure() {
  local status=0
  : >"$work/fake.log"
  (FAKE_INFO="$1" rc_ensure_policies fake_rc bundles K "${@:2}") >"$work/fake.out" 2>&1 || status=$?
  return "$status"
}
held_ab='{
  "accessKey": "k",
  "policies": [
    "pa",
    "pb"
  ],
  "memberOf": []
}'
if ensure "$held_ab" pb pc && [[ "$(cat "$work/fake.log")" == 'rc admin policy attach bundles pa,pb,pc --user="$K" >/dev/null' ]] &&
  [[ "$(cat "$work/fake.out")" == "attached pc to the bundles user for pb" ]]; then
  ok "rc_ensure_policies attaches the union of the held and the missing policies in one call"
else
  fail "rc_ensure_policies union: $(cat "$work/fake.log" "$work/fake.out")"
fi
if ensure "$held_ab" pb pa && [[ ! -s "$work/fake.log" ]] &&
  [[ "$(cat "$work/fake.out")" == "bundles user for pb holds pb,pa, left as it is" ]]; then
  ok "rc_ensure_policies changes nothing when every named policy is held"
else
  fail "rc_ensure_policies all held: $(cat "$work/fake.log" "$work/fake.out")"
fi
if ensure '{"accessKey": "k", "policies": [], "memberOf": []}' pa pb &&
  [[ "$(cat "$work/fake.log")" == *" pa,pb --user="* ]]; then
  ok "rc_ensure_policies attaches the named policies to a user without any"
else
  fail "rc_ensure_policies empty: $(cat "$work/fake.log" "$work/fake.out")"
fi
if ensure '{"accessKey": "k", "policies": ["pa"], "memberOf": ["g1"]}' pa pb &&
  [[ "$(cat "$work/fake.log")" == *" pa,pb --user="* ]]; then
  ok "rc_ensure_policies reads a one-line policy list and ignores groups"
else
  fail "rc_ensure_policies one line: $(cat "$work/fake.log" "$work/fake.out")"
fi
if FAKE_INFO_STATUS=1 ensure "$held_ab" pa; then
  fail "rc_ensure_policies passed a failed user info"
elif grep -qF "rc admin user info failed for the bundles user for pa" "$work/fake.out" && [[ ! -s "$work/fake.log" ]]; then
  ok "rc_ensure_policies aborts on a failed user info and attaches nothing"
else
  fail "rc_ensure_policies failed user info: $(cat "$work/fake.out")"
fi
if ensure '{"accessKey": "k"}' pa; then
  fail "rc_ensure_policies passed an answer without a policy list"
elif grep -qF "returned no policy list" "$work/fake.out" && [[ ! -s "$work/fake.log" ]]; then
  ok "rc_ensure_policies aborts on an answer without a policy list"
else
  fail "rc_ensure_policies without a policy list: $(cat "$work/fake.out")"
fi
if ensure '{"accessKey": "k", "policies": null, "memberOf": []}' pa pb &&
  [[ "$(cat "$work/fake.log")" == *" pa,pb --user="* ]]; then
  ok "rc_ensure_policies reads an explicit null as no policies"
else
  fail "rc_ensure_policies null: $(cat "$work/fake.log" "$work/fake.out")"
fi
# Any other shape must abort before an attach: read as empty, it would drop the user's other policies.
for shape in '"policies": "pa",' '"policies": {"pa": 1},' $'"policies":\n  [\n    "pa"\n  ],' '"policies": [' \
  '"policies": nullx,'; do
  if ensure "{\"accessKey\": \"k\", $shape \"memberOf\": []}" pa pb; then
    fail "rc_ensure_policies passed the policy list shape ${shape//$'\n'/ }"
  elif grep -qF "returned no policy list" "$work/fake.out" && [[ ! -s "$work/fake.log" ]]; then
    ok "rc_ensure_policies aborts on the policy list shape ${shape//$'\n'/ }"
  else
    fail "rc_ensure_policies shape ${shape//$'\n'/ }: $(cat "$work/fake.out")"
  fi
done
if ensure $'{\n  "policies": [\n    "pa"\n  ],\n  "other": {"policies": ["px"]}\n}' pa &&
  grep -qF "holds pa, left as it is" "$work/fake.out" && ensure $'{\n  "policies": [\n    "pa"\n  ],\n  "other": {"policies": ["px"]}\n}' pa pb &&
  [[ "$(cat "$work/fake.log")" == *" pa,pb --user="* ]]; then
  ok "rc_ensure_policies reads the first policy list only"
else
  fail "rc_ensure_policies first list: $(cat "$work/fake.log" "$work/fake.out")"
fi
if FAKE_ATTACH_STATUS=1 ensure "$held_ab" pc; then
  fail "rc_ensure_policies passed a failed attach"
elif grep -qF "rc admin policy attach failed for the bundles user for pc" "$work/fake.out" &&
  ! grep -qF "attached" "$work/fake.out"; then
  ok "rc_ensure_policies aborts on a failed attach"
else
  fail "rc_ensure_policies failed attach: $(cat "$work/fake.out")"
fi

# --- 1.–7. Against a throwaway RustFS ---------------------------------------------------------------------------------

export SECRETS_DIR="$work/secrets" NETWORK="$net" ENDPOINT="http://rustfs:9000"
mkdir -m 700 "$SECRETS_DIR"
# Keys start with "-" now and then, as generated ones do (rustfs-alias_test.sh).
rand() { head -c 18 /dev/urandom | base64 -w0 | tr '+/' '-_'; }
for name in rustfs_root_user rustfs_root_password; do rand >"$SECRETS_DIR/$name"; done
for role in compiler gateway api worker offboard; do
  for k in access secret; do rand >"$SECRETS_DIR/rustfs_bundles_${role}_${k}_key"; done
done
for k in access secret; do rand >"$SECRETS_DIR/rustfs_artifacts_api_${k}_key"; done
for role in worker api revocation backup offboard; do
  for k in access secret; do rand >"$SECRETS_DIR/rustfs_escrow_${role}_${k}_key"; done
done

RUSTFS_ACCESS_KEY="$(cat "$SECRETS_DIR/rustfs_root_user")" RUSTFS_SECRET_KEY="$(cat "$SECRETS_DIR/rustfs_root_password")"
RC_HOST_t="http://$(percent_encode "$RUSTFS_ACCESS_KEY"):$(percent_encode "$RUSTFS_SECRET_KEY")@rustfs:9000"
export RUSTFS_ACCESS_KEY RUSTFS_SECRET_KEY RC_HOST_t
docker network create "$net" >/dev/null
docker run -d --name "$store" --network "$net" --network-alias rustfs -e RUSTFS_ACCESS_KEY -e RUSTFS_SECRET_KEY \
  -e RUSTFS_CONSOLE_ENABLE=false -e RUSTFS_OBS_LOG_DIRECTORY= "$RUSTFS_IMAGE" >/dev/null

key() { cat "$SECRETS_DIR/$1"; }
# s3 <access key file> <secret key file> <aws arguments…>: the AWS CLI with that credential; keys travel as inherited
# environment variables only.
s3() {
  AWS_ACCESS_KEY_ID="$(key "$1")" AWS_SECRET_ACCESS_KEY="$(key "$2")" \
    docker run --rm -i --network "$net" -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_DEFAULT_REGION=us-east-1 \
    -e AWS_PAGER= "$AWS_CLI_IMAGE" --endpoint-url "$ENDPOINT" "${@:3}"
}
root() { s3 rustfs_root_user rustfs_root_password "$@"; }
comp=(rustfs_bundles_compiler_access_key rustfs_bundles_compiler_secret_key)
# rcx <shell command>: rc with the root alias t; the command names keys only as $VARIABLES of its environment.
rcx() {
  docker run --rm -i --network "$net" -e HOME=/tmp -e RC_HOST_t -e K -e S --entrypoint sh "$RC_IMAGE" -c "$1"
}
compiler_info() { K="$(key rustfs_bundles_compiler_access_key)" S="" rcx 'rc admin user info --json -- t "$K"'; }
# compiler_policies: the compiler user's policies, sorted and comma separated.
compiler_policies() {
  compiler_info | python3 -c 'import json, sys; print(",".join(sorted(json.load(sys.stdin)["policies"])))'
}
compiler_attach() { K="$(key rustfs_bundles_compiler_access_key)" S="" rcx "rc admin policy attach t $1 --user=\"\$K\" >/dev/null"; }
leaked() {
  local f
  for f in "$SECRETS_DIR"/*; do
    if grep -qF -- "$(cat "$f")" "$1"; then
      basename "$f"
      return 0
    fi
  done
  return 1
}
runs=0
# bootstrap [--add-missing]: the bucket bootstrap; its output in $work/out and, for the leak check, $work/run-<n>.out.
bootstrap() {
  local status=0
  "$here/rustfs-bundles-bootstrap.sh" "$@" >"$work/out" 2>&1 || status=$?
  runs=$((runs + 1))
  cp "$work/out" "$work/run-$runs.out"
  return "$status"
}
# shown [lines]: the bootstrap's output, its last lines only when given, with every key replaced, for a failure message.
shown() {
  local t f
  t="$(tail -"${1:-40}" "$work/out")"
  for f in "$SECRETS_DIR"/*; do t="${t//"$(cat "$f")"/<redacted>}"; done
  printf '%s' "$t"
}
said() { grep -qF -- "$1" "$work/out"; }

if bootstrap; then
  ok "fresh bootstrap"
else
  fail "fresh bootstrap: $(shown 3)"
  exit 1
fi

# --- 1. The policy document -------------------------------------------------------------------------------------------

doc="$(K="" S="" rcx 'rc admin policy info t paddock-bundles-compiler-prune --json')"
doc_problems="$(python3 -c '
import json, sys
doc = json.loads(sys.argv[1])["policy"]["policy"]
want = [{"Effect": "Allow", "Action": ["s3:DeleteObject"],
         "Resource": ["arn:aws:s3:::paddock-bundles/org/*/devices/*/bundles/*"]}]
print("" if doc["Statement"] == want else "statements %s, want %s" % (doc["Statement"], want))
' "$doc")"
[[ -z "$doc_problems" ]] && ok "paddock-bundles-compiler-prune: DeleteObject on org/*/devices/*/bundles/* only" ||
  fail "paddock-bundles-compiler-prune: $doc_problems"

# --- 2. The full bootstrap's grant ------------------------------------------------------------------------------------

[[ "$(compiler_policies)" == "paddock-bundles-compiler,paddock-bundles-compiler-prune" ]] &&
  ok "the full bootstrap attaches both policies to the compiler" || fail "the compiler holds: $(compiler_policies)"
said "compiler prune credential of paddock-bundles verified" && ok "the full bootstrap verifies the compiler's grant" ||
  fail "no probe line: $(shown)"

O=org/0f0f0f0f-0000-4000-8000-000000000001 D=devices/0f0f0f0f-0000-4000-8000-000000000002
bundle1="$O/$D/bundles/1.dsse" bundle2="$O/$D/bundles/2.dsse" icon="$O/icons/0123abcd.png" pkg=apt/x/pool/y.deb
put() {
  AWS_ACCESS_KEY_ID="$(key "$1")" AWS_SECRET_ACCESS_KEY="$(key "$2")" docker run --rm --network "$net" \
    -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_DEFAULT_REGION=us-east-1 --entrypoint sh "$AWS_CLI_IMAGE" \
    -c "printf body >/tmp/b && aws --endpoint-url $ENDPOINT s3api put-object --bucket paddock-bundles --key $3 --body /tmp/b >/dev/null"
}
exists() { root s3api head-object --bucket paddock-bundles --key "$1" >/dev/null 2>&1; }
expect() {
  local d="$1" want="$2" err
  shift 2
  if err="$(s3 "$@" 2>&1 >/dev/null)"; then
    [[ "$want" == allowed ]] && ok "$d: allowed" || fail "$d: allowed"
  elif [[ "$want" == denied && "$err" == *AccessDenied* ]]; then
    ok "$d: AccessDenied"
  else
    fail "$d: want $want, got $err"
  fi
}
put "${comp[@]}" "$bundle1" && ok "compiler PutObject of a bundle version" || fail "compiler PutObject of a bundle version"
expect "compiler GetObject of a bundle version" allowed "${comp[@]}" s3api get-object --bucket paddock-bundles --key "$bundle1" /dev/null
expect "compiler DeleteObject of a bundle version" allowed "${comp[@]}" s3api delete-object --bucket paddock-bundles --key "$bundle1"
exists "$bundle1" && fail "the deleted bundle version still exists" || ok "the deleted bundle version is gone"
put rustfs_root_user rustfs_root_password "$icon"
put rustfs_root_user rustfs_root_password "$pkg"
expect "compiler DeleteObject of an icon" denied "${comp[@]}" s3api delete-object --bucket paddock-bundles --key "$icon"
expect "compiler DeleteObject of a package" denied "${comp[@]}" s3api delete-object --bucket paddock-bundles --key "$pkg"
put "${comp[@]}" "$bundle2"
if ! out="$(s3 "${comp[@]}" s3api delete-objects --bucket paddock-bundles --output json \
  --delete "{\"Objects\":[{\"Key\":\"$bundle2\"},{\"Key\":\"$icon\"}],\"Quiet\":true}" 2>&1)"; then
  fail "compiler DeleteObjects: the request failed: $out"
elif python3 -c '
import json, sys
errors = json.loads(sys.argv[1]).get("Errors", [])
sys.exit(0 if [(e["Key"], e["Code"]) for e in errors] == [(sys.argv[2], "AccessDenied")] else 1)
' "$out" "$icon"; then
  ok "compiler DeleteObjects: AccessDenied for the icon key only"
else
  fail "compiler DeleteObjects: $out"
fi
! exists "$bundle2" && exists "$icon" && exists "$pkg" &&
  ok "DeleteObjects removed the bundle key and kept the icon and the package" ||
  fail "after DeleteObjects: bundle exists=$(exists "$bundle2" && echo yes || echo no), icon or package gone"

# --- 3. --add-missing on an alpha.11 installation ---------------------------------------------------------------------

compiler_attach paddock-bundles-compiler
K="" S="" rcx 'rc admin policy rm t paddock-bundles-compiler-prune >/dev/null'
[[ "$(compiler_policies)" == "paddock-bundles-compiler" ]] && ok "setup: the compiler holds paddock-bundles-compiler only" ||
  fail "setup: the compiler holds $(compiler_policies)"
# snapshot <with compiler: yes|no>: every policy other than the prune policy, and every user other than the compiler
# (with yes, the compiler too), as canonical JSON: RustFS lists a policy's sets in varying order. It names access keys,
# so it is compared, never printed.
snapshot() {
  local p f
  for p in $(K="" S="" rcx 'rc admin policy list t --json' | python3 -c '
import json, sys
v = json.load(sys.stdin)
v = v.get("policies", v) if isinstance(v, dict) else v
print(" ".join(sorted(x if isinstance(x, str) else x.get("name", "") for x in v)))
'); do
    [[ "$p" != paddock-bundles-compiler-prune ]] || continue
    echo "policy $p"
    K="" S="" rcx "rc admin policy info t $p --json"
  done
  for f in "$SECRETS_DIR"/rustfs_*_access_key; do
    [[ "$1" == yes || "$f" != *bundles_compiler* ]] || continue
    echo "user $(basename "$f")"
    K="$(cat "$f")" S="" rcx 'rc admin user info --json -- t "$K"'
  done
}
canonical() {
  python3 -c '
import json, sys
def norm(v):
    if isinstance(v, dict):
        return {k: norm(x) for k, x in v.items()}
    if isinstance(v, list):
        return sorted((norm(x) for x in v), key=lambda x: json.dumps(x, sort_keys=True))
    return v
dec, text, i = json.JSONDecoder(), sys.stdin.read(), 0
while i < len(text):
    if text[i].isspace():
        i += 1
    elif text.startswith(("policy ", "user "), i):
        j = text.index("\n", i)
        print(text[i:j])
        i = j
    else:
        v, i = dec.raw_decode(text, i)
        print(json.dumps(norm(v), sort_keys=True))
'
}
snapshot no | canonical >"$work/before"
if grep -q '^policy paddock-bundles-compiler$' "$work/before" && [[ "$(grep -c '^user ' "$work/before")" -eq 10 ]] &&
  grep -q '"s3:DeleteObjectVersion"' "$work/before"; then
  ok "the snapshot holds the policies and the ten other users"
else
  fail "the snapshot is incomplete: $(wc -l <"$work/before") lines, $(grep -c '^user ' "$work/before") users"
fi
if bootstrap --add-missing; then ok "--add-missing"; else fail "--add-missing: $(shown 3)"; fi
said "attached paddock-bundles-compiler-prune to the bundles user for paddock-bundles-compiler" &&
  said "compiler prune credential of paddock-bundles verified" &&
  ok "--add-missing attaches the grant and verifies it" || fail "--add-missing output: $(shown)"
[[ "$(compiler_policies)" == "paddock-bundles-compiler,paddock-bundles-compiler-prune" ]] &&
  ok "the upgraded compiler holds both policies" || fail "the upgraded compiler holds: $(compiler_policies)"
snapshot no | canonical >"$work/after"
if cmp -s "$work/before" "$work/after"; then
  ok "--add-missing keeps paddock-bundles-compiler and every other policy and user"
else
  fail "--add-missing changed: $(diff "$work/before" "$work/after" | grep -E '^[<>] (policy|user) ' | paste -sd, - || true)"
fi
put "${comp[@]}" "$bundle1" && expect "the upgraded compiler's secret still signs in" allowed "${comp[@]}" \
  s3api get-object --bucket paddock-bundles --key "$bundle1" /dev/null || fail "the upgraded compiler cannot write"

# --- 4. A second --add-missing ----------------------------------------------------------------------------------------

snapshot yes | canonical >"$work/after-all"
if bootstrap --add-missing && said "bundles user for paddock-bundles-compiler holds paddock-bundles-compiler,paddock-bundles-compiler-prune, left as it is" &&
  ! said "attached "; then
  ok "a second --add-missing leaves the compiler as it is"
else
  fail "a second --add-missing: $(shown)"
fi
snapshot yes | canonical >"$work/again"
cmp -s "$work/after-all" "$work/again" && ok "a second --add-missing changes nothing" || fail "a second --add-missing changed state"

# --- 5. An unrelated extra policy -------------------------------------------------------------------------------------

K="" S="" rcx 'printf "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:ListBucket\"],\"Resource\":[\"arn:aws:s3:::x\"]}]}" >/tmp/p.json &&
  rc admin policy create t ci-extra /tmp/p.json >/dev/null'
compiler_attach paddock-bundles-compiler,ci-extra
if bootstrap --add-missing && said "attached paddock-bundles-compiler-prune to" &&
  [[ "$(compiler_policies)" == "ci-extra,paddock-bundles-compiler,paddock-bundles-compiler-prune" ]]; then
  ok "attaching the grant keeps an unrelated policy"
else
  fail "attaching with an extra policy: $(compiler_policies): $(shown 3)"
fi
if bootstrap --add-missing && said "left as it is" &&
  [[ "$(compiler_policies)" == "ci-extra,paddock-bundles-compiler,paddock-bundles-compiler-prune" ]]; then
  ok "leaving the compiler as it is keeps an unrelated policy"
else
  fail "a second run with an extra policy: $(compiler_policies): $(shown 3)"
fi

# --- 6. A compiler secret RustFS does not hold ------------------------------------------------------------------------

cp "$SECRETS_DIR/rustfs_bundles_compiler_secret_key" "$work/compiler-secret"
rand >"$SECRETS_DIR/rustfs_bundles_compiler_secret_key"
if bootstrap --add-missing; then
  fail "--add-missing passed with a compiler secret RustFS does not hold"
elif grep -qxF "the compiler's credential cannot delete superseded bundle versions in paddock-bundles: run ./paddock bootstrap buckets" "$work/out" &&
  ! said "compiler prune credential of paddock-bundles verified"; then
  ok "a compiler credential that cannot delete fails the run with the probe's message"
else
  fail "--add-missing failed differently: $(shown 3)"
fi
leak_file="$work/compiler-secret"
if bootstrap; then ok "a full bootstrap repairs it"; else fail "a full bootstrap: $(shown 3)"; fi
# A compiler that signs in and holds both policies, but whose prune policy grants the wrong prefix: --add-missing keeps
# the policy as it is, so only the probe can catch it.
K="" S="" rcx 'printf "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:DeleteObject\"],\"Resource\":[\"arn:aws:s3:::paddock-bundles/org/*/icons/*\"]}]}" >/tmp/p.json &&
  rc admin policy create t paddock-bundles-compiler-prune /tmp/p.json >/dev/null'
[[ "$(compiler_policies)" == "paddock-bundles-compiler,paddock-bundles-compiler-prune" ]] &&
  ok "setup: the compiler holds both policies, the prune policy on the wrong prefix" || fail "setup: the compiler holds $(compiler_policies)"
if bootstrap --add-missing; then
  fail "--add-missing passed with a prune policy that does not grant the bundle versions"
elif said "bundles user for paddock-bundles-compiler holds paddock-bundles-compiler,paddock-bundles-compiler-prune, left as it is" &&
  grep -qxF "the compiler's credential cannot delete superseded bundle versions in paddock-bundles: run ./paddock bootstrap buckets" "$work/out"; then
  ok "a compiler that signs in but lacks the delete right fails the probe"
else
  fail "--add-missing with the wrong prune policy: $(shown 3)"
fi
if bootstrap && said "compiler prune credential of paddock-bundles verified"; then
  ok "a full bootstrap rewrites the prune policy"
else
  fail "a full bootstrap after the wrong prune policy: $(shown 3)"
fi

# --- 7. No key is printed ---------------------------------------------------------------------------------------------

leaks=0
for f in "$work"/run-*.out; do
  name=""
  if name="$(leaked "$f")" || grep -qF -- "$(cat "$leak_file")" "$f"; then
    fail "$(basename "$f") printed the key ${name:-rustfs_bundles_compiler_secret_key (replaced)}"
    leaks=1
  fi
done
((leaks == 0)) && ok "no bootstrap run printed a key or secret ($runs runs)"

if ((failures > 0)); then
  echo "$failures failure(s)"
  exit 1
fi
echo "all compiler prune object-store tests passed"
