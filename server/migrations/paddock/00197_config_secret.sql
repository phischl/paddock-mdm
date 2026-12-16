-- Configuration secrets (PDK-1186, plan M22 decisions 19 to 21, §6.3, ADR 0063 decisions 2 to 4). config_secret holds a
-- value an administrator stored (a Wi-Fi passphrase, a WireGuard preshared key) only as Transit ciphertext of the
-- derived key config-secrets, bound to the organization and the secret's ID: the api encrypts and never reads a value
-- back, the compiler alone decrypts. version counts the replacements of the value. device_sealed_secret is the
-- compiler's cache of each value sealed to a device's encryption key (pkg/secretbox): a row is reused while the secret's
-- version and the SHA-256 of the device's public key are unchanged, so an unchanged device compiles to the same bundle.
-- Forward-only: there is no Down migration.
-- +goose Up

CREATE TABLE config_secret (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organization (id),
  name text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  -- Transit writes "vault:v<key version>:<base64>"; the check refuses any other form, so a write path that skipped the
  -- encryption fails instead of storing a value.
  ciphertext text NOT NULL CHECK (ciphertext ~ '^vault:v[0-9]+:'),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid,
  UNIQUE (organization_id, name)
);
ALTER TABLE config_secret ENABLE ROW LEVEL SECURITY;
ALTER TABLE config_secret FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON config_secret TO paddock_api, paddock_compiler
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON config_secret TO paddock_api;
GRANT SELECT ON config_secret TO paddock_compiler;

CREATE TABLE device_sealed_secret (
  device_id uuid NOT NULL,
  secret_id uuid NOT NULL REFERENCES config_secret (id) ON DELETE CASCADE,
  organization_id uuid NOT NULL,
  secret_version bigint NOT NULL,
  device_key_sha256 text NOT NULL CHECK (device_key_sha256 ~ '^[0-9a-f]{64}$'),
  enc bytea NOT NULL,
  ciphertext bytea NOT NULL,
  PRIMARY KEY (device_id, secret_id),
  FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX device_sealed_secret_secret_idx ON device_sealed_secret (secret_id);
-- Led by organization_id for the offboarding's lookups (plan M17 amendment q point 4) and the key-table foreign key.
CREATE INDEX device_sealed_secret_org_device_idx ON device_sealed_secret (organization_id, device_id);
ALTER TABLE device_sealed_secret ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_sealed_secret FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON device_sealed_secret TO paddock_compiler
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON device_sealed_secret TO paddock_compiler;

-- Plan M22 decisions 89 and 89a: the copy of every resource that names a secret, as the device's latest published bundle
-- holds it (secret IDs only, never a value). A resource whose secrets cannot be sealed for the device is carried forward
-- from this copy instead of being removed; the rows are replaced in the transaction that commits the bundle. The api
-- reads them to refuse deleting a secret a published bundle still names.
CREATE TABLE device_published_secret_use (
  organization_id uuid NOT NULL,
  device_id uuid NOT NULL,
  resource_id text NOT NULL,
  spec jsonb NOT NULL,
  secret_ids uuid[] NOT NULL,
  PRIMARY KEY (device_id, resource_id),
  FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX device_published_secret_use_org_device_idx ON device_published_secret_use (organization_id, device_id);
-- The api's refusal to delete a secret a published bundle names and the device list filter config_secret_id look the
-- secret up with secret_ids @> ARRAY[id] (plan M22 decision 89a).
CREATE INDEX device_published_secret_use_secret_ids_idx ON device_published_secret_use USING gin (secret_ids);
ALTER TABLE device_published_secret_use ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_published_secret_use FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON device_published_secret_use TO paddock_compiler, paddock_api
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON device_published_secret_use TO paddock_compiler;
GRANT SELECT ON device_published_secret_use TO paddock_api;

-- Plan M22 decisions 48 and 89: device_sealed_secret below config_secret and device (690), which it references, and
-- device_published_secret_use below device; config_secret has no lower bound and leaves room below it for the network
-- profiles that reference it (PDK-1187).
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('device_published_secret_use', 688), ('device_sealed_secret', 687),
  ('config_secret', 715);

-- +goose Down
