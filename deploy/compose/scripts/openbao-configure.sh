#!/usr/bin/env bash
# Configures an initialized and unsealed OpenBao (plan M7b decision 17; content of plan M0 §6.8, M2a decision 15, M4a
# decisions 2 and 9, M4c decisions 2 and 14, M6a decision 5, M9 decision 12): the engines transit, secret (kv-v2) and
# approle, the transit keys audit-chain, bundle-signing, command-signing, revocation-signing, time-ticket (ed25519),
# escrow-wrap (rsa-4096), notification-wrap, notification-pseudonym, software-repo-credential, software-repo-wrap and
# config-secrets (aes256-gcm96, derived), backup-wrap (aes256-gcm96, plan M15 decision 5), the KV secret secret/paddock/session, the policies and the AppRoles, whose
# role_id and secret_id are written to .secrets/approle/<role>/ (paddock-audit-writer's directory is copied to the
# audit host). Idempotent: a stored non-empty secret_id is kept. Needs the root token in BAO_TOKEN. Development:
# openbao-bootstrap.sh calls it; production: `./paddock bootstrap openbao` after the manual init and unseal
# (docs/operations/openbao.md).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"

[[ -n "${BAO_TOKEN:-}" ]] || { echo "set BAO_TOKEN to the root token of OpenBao" >&2; exit 2; }
# Secrets never appear on a command line (ps, /proc): the token reaches the container by name from the environment,
# values by stdin.
export BAO_TOKEN

production=
[[ "$(env_value PADDOCK_ENV)" == development ]] || production=1

# OpenBao listens with TLS of the internal CA in production (compose.prod.yaml) and plain HTTP in development.
bao() {
  if [[ -n "$production" ]]; then
    compose exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/run/secrets/internal_ca_bundle \
      -e BAO_TOKEN openbao bao "$@"
  else
    compose exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN openbao bao "$@"
  fi
}

# Raft needs a moment after unseal to elect itself leader.
for _ in $(seq 1 30); do
  if bao secrets list >/dev/null 2>&1; then break; fi
  sleep 1
done

grep -q '^transit/' <<<"$(bao secrets list)" || bao secrets enable transit
grep -q '^secret/' <<<"$(bao secrets list)" || bao secrets enable -path=secret kv-v2
grep -q '^approle/' <<<"$(bao auth list)" || bao auth enable approle

if ! bao read transit/keys/audit-chain >/dev/null 2>&1; then
  bao write transit/keys/audit-chain type=ed25519 exportable=false allow_plaintext_backup=false >/dev/null
  echo "created transit key audit-chain"
fi

for key in bundle-signing command-signing revocation-signing time-ticket; do
  if ! bao read "transit/keys/$key" >/dev/null 2>&1; then
    bao write "transit/keys/$key" type=ed25519 exportable=false allow_plaintext_backup=false >/dev/null
    echo "created transit key $key"
  fi
done

if ! bao read transit/keys/escrow-wrap >/dev/null 2>&1; then
  bao write transit/keys/escrow-wrap type=rsa-4096 exportable=false allow_plaintext_backup=false >/dev/null
  echo "created transit key escrow-wrap"
fi

# Notification keys (ADR 0031 decision 11, amendment 2026-10-31): notification-wrap holds webhook URL and signing secret
# (the api encrypts), notification-pseudonym the per-organization pseudonym keys (the api only obtains wrapped data
# keys); the notifier alone decrypts. Derived, so every ciphertext is bound to its organization and field (the
# context); derivation cannot be switched on later.
# The read credentials of the organizations' Paddock repositories (plan M13c amendment 2026-11-09 (PDK-812)): the api
# encrypts, the compiler alone decrypts to render them into the bundles; derived like the notification keys, so a
# ciphertext decrypts for its own organization only. No role holds it together with software-repo-wrap, the key of
# the repositories' private signing keys, which the worker alone encrypts and decrypts (ADR 0050 decision 3, PDK-813).
# The configuration secrets (plan M22 decision 19, ADR 0063 decision 3): the api only encrypts (values are write-only in
# the API), the compiler alone decrypts and seals each value to a device's own key; derived, the context binds a
# ciphertext to its organization and secret.
for key in notification-wrap notification-pseudonym software-repo-credential software-repo-wrap config-secrets; do
  if ! bao read "transit/keys/$key" >/dev/null 2>&1; then
    bao write "transit/keys/$key" type=aes256-gcm96 derived=true exportable=false allow_plaintext_backup=false \
      >/dev/null
    echo "created transit key $key"
  elif [[ "$(bao read -field=derived "transit/keys/$key")" != true ]]; then
    # A non-derived key would let a ciphertext of one organization decrypt for another. It exists only on stacks
    # configured by an early build of PDK-122, before any destination.
    cat >&2 <<MSG
transit key $key exists but is not derived. Re-create it (this destroys what it encrypted, so only while no
notification destination exists), then run this configuration again:
  bao write transit/keys/$key/config deletion_allowed=true
  bao delete transit/keys/$key
Development: run both through \`docker compose exec -e BAO_TOKEN openbao bao …\` with the root token, then make up.
Production: prefix both with ./paddock (./paddock bao write …), then ./paddock bootstrap openbao.
MSG
    exit 1
  fi
done

# The backup key and the target credentials (plan M15 decision 5, ADR 0046): the api encrypts, the backup role alone
# decrypts. Not derived: the ciphertexts belong to the platform, not to an organization.
if ! bao read transit/keys/backup-wrap >/dev/null 2>&1; then
  bao write transit/keys/backup-wrap type=aes256-gcm96 exportable=false allow_plaintext_backup=false >/dev/null
  echo "created transit key backup-wrap"
fi

if ! bao kv get secret/paddock/session >/dev/null 2>&1; then
  printf '{"current":"%s","previous":"%s"}' "$(head -c 32 /dev/urandom | base64 -w0)" \
    "$(head -c 32 /dev/urandom | base64 -w0)" | bao kv put secret/paddock/session - >/dev/null
  echo "created secret/paddock/session"
fi

bao policy write paddock-api - >/dev/null <<'EOF'
path "secret/data/paddock/session" {
  capabilities = ["read"]
}
path "transit/keys/bundle-signing" {
  capabilities = ["read"]
}
path "transit/keys/revocation-signing" {
  capabilities = ["read"]
}
path "transit/encrypt/notification-wrap" {
  capabilities = ["update"]
}
path "transit/datakey/wrapped/notification-pseudonym" {
  capabilities = ["update"]
}
path "transit/encrypt/backup-wrap" {
  capabilities = ["update"]
}
path "transit/encrypt/software-repo-credential" {
  capabilities = ["update"]
}
path "transit/encrypt/config-secrets" {
  capabilities = ["update"]
}
EOF

bao policy write paddock-notifier - >/dev/null <<'EOF'
path "transit/decrypt/notification-wrap" {
  capabilities = ["update"]
}
path "transit/decrypt/notification-pseudonym" {
  capabilities = ["update"]
}
EOF

bao policy write paddock-compiler - >/dev/null <<'EOF'
path "transit/sign/bundle-signing" {
  capabilities = ["update"]
}
path "transit/sign/time-ticket" {
  capabilities = ["update"]
}
path "transit/keys/time-ticket" {
  capabilities = ["read"]
}
path "transit/keys/bundle-signing" {
  capabilities = ["read"]
}
path "transit/keys/command-signing" {
  capabilities = ["read"]
}
path "transit/keys/revocation-signing" {
  capabilities = ["read"]
}
path "transit/keys/escrow-wrap" {
  capabilities = ["read"]
}
path "transit/decrypt/software-repo-credential" {
  capabilities = ["update"]
}
path "transit/decrypt/config-secrets" {
  capabilities = ["update"]
}
EOF

# Used only by the api's reveal of escrowed secrets after a step-up (plan M4a decision 9).
bao policy write paddock-escrow-reader - >/dev/null <<'EOF'
path "transit/decrypt/escrow-wrap" {
  capabilities = ["update"]
}
EOF

# The worker signs device commands (plan M4a decision 2) and generates, stores and uses the repositories' signing keys
# (ADR 0050 decision 3); nothing else touches software-repo-wrap.
bao policy write paddock-worker - >/dev/null <<'EOF'
path "transit/sign/command-signing" {
  capabilities = ["update"]
}
path "transit/encrypt/software-repo-wrap" {
  capabilities = ["update"]
}
path "transit/decrypt/software-repo-wrap" {
  capabilities = ["update"]
}
EOF

# The only role that can sign revocations (plan M4c decision 2); the api and the compiler read the public keys only.
bao policy write paddock-revocation-issuer - >/dev/null <<'EOF'
path "transit/sign/revocation-signing" {
  capabilities = ["update"]
}
path "transit/keys/revocation-signing" {
  capabilities = ["read"]
}
EOF

bao policy write paddock-audit-writer - >/dev/null <<'EOF'
path "transit/sign/audit-chain" {
  capabilities = ["update"]
}
path "transit/keys/audit-chain" {
  capabilities = ["read"]
}
EOF

# Raft snapshots for the backup (plan M6a decision 5) and the backup key and target credentials (plan M15 decision 5);
# nothing else.
bao policy write paddock-backup - >/dev/null <<'EOF'
path "sys/storage/raft/snapshot" {
  capabilities = ["read"]
}
path "transit/decrypt/backup-wrap" {
  capabilities = ["update"]
}
EOF

for role in paddock-api paddock-audit-writer paddock-compiler paddock-worker paddock-escrow-reader paddock-revocation-issuer \
  paddock-backup paddock-notifier; do
  bao write "auth/approle/role/$role" token_policies="$role" token_ttl=1h token_max_ttl=4h \
    secret_id_ttl=0 token_no_default_policy=false >/dev/null
  dir="$SECRETS_DIR/approle/$role"
  mkdir -p "$dir"
  bao read -field=role_id "auth/approle/role/$role/role-id" | tr -d '\r\n' >"$dir/role_id"
  if [[ ! -s "$dir/secret_id" ]]; then
    bao write -f -field=secret_id "auth/approle/role/$role/secret-id" | tr -d '\r\n' >"$dir/secret_id"
    echo "created AppRole secret-id for $role"
  fi
  chmod 644 "$dir/role_id" "$dir/secret_id"
done

echo "OpenBao configuration complete"
if [[ -n "$production" ]]; then
  echo "copy .secrets/approle/paddock-audit-writer/ to the audit host"
  echo "revoke the root token now: ./paddock bao token revoke -self"
fi
