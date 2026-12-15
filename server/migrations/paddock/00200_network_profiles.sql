-- Network profiles (PDK-1187, plan M22 decisions 25 to 29 and 58, §6.3; ADR 0063 decision 5, ADR 0066 decisions 2, 3,
-- 5 and 12): CA certificates, Wi-Fi and WireGuard profiles per organization or device group, and the WireGuard peer
-- rows of PDK-1345 in their final shape. A profile names its device group through the group's key table with ON DELETE
-- RESTRICT, so deleting a group a profile names fails instead of widening or dropping the profile (decision 25). A
-- Wi-Fi passphrase and a WireGuard preshared key are configuration secrets referenced by ID; their foreign keys make a
-- referenced secret in_use. The compiler reads five columns of revocation_request, never the envelope, for the Lock and
-- Destroy block of decision 58.
-- Forward-only: there is no Down migration.
-- +goose Up

CREATE TABLE network_ca_certificate (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organization (id),
  device_group_id uuid,
  name text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  pem text NOT NULL,
  fingerprint_sha256 text NOT NULL,
  not_after timestamptz NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid,
  UNIQUE NULLS NOT DISTINCT (organization_id, device_group_id, name),
  FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key (organization_id, id) ON DELETE RESTRICT
);

CREATE TABLE network_wifi_profile (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organization (id),
  device_group_id uuid,
  name text NOT NULL,
  ssid text NOT NULL,
  hidden boolean NOT NULL DEFAULT false,
  autoconnect boolean NOT NULL DEFAULT true,
  security text NOT NULL CHECK (security IN ('wpa_psk','wpa_eap')),
  psk_secret_id uuid REFERENCES config_secret (id),
  eap jsonb,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid,
  UNIQUE NULLS NOT DISTINCT (organization_id, device_group_id, name),
  FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key (organization_id, id) ON DELETE RESTRICT
);
CREATE INDEX network_wifi_profile_psk_secret_idx ON network_wifi_profile (psk_secret_id) WHERE psk_secret_id IS NOT NULL;

CREATE TABLE network_wireguard_profile (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organization (id),
  device_group_id uuid,
  name text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  address_pool cidr NOT NULL,
  dns text[] NOT NULL DEFAULT '{}',
  autoconnect boolean NOT NULL DEFAULT false,
  peer_public_key text NOT NULL,
  peer_endpoint text NOT NULL,
  peer_allowed_ips text[] NOT NULL,
  peer_persistent_keepalive int NOT NULL DEFAULT 0 CHECK (peer_persistent_keepalive BETWEEN 0 AND 600),
  preshared_key_secret_id uuid REFERENCES config_secret (id),
  exported_etag text,
  exported_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid,
  UNIQUE (organization_id, name),
  FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key (organization_id, id) ON DELETE RESTRICT
);
CREATE INDEX network_wireguard_profile_group_idx ON network_wireguard_profile (organization_id, device_group_id);
CREATE INDEX network_wireguard_profile_psk_secret_idx ON network_wireguard_profile (preshared_key_secret_id)
  WHERE preshared_key_secret_id IS NOT NULL;

CREATE TABLE network_wireguard_peer (
  profile_id uuid NOT NULL REFERENCES network_wireguard_profile (id) ON DELETE CASCADE,
  device_id uuid NOT NULL,
  organization_id uuid NOT NULL,
  address inet NOT NULL,
  public_key text,
  key_epoch bigint NOT NULL DEFAULT 1 CHECK (key_epoch >= 1),
  key_updated_at timestamptz,
  rotation_requested_at timestamptz,
  retired_public_keys text[] NOT NULL DEFAULT '{}',
  rejected_key_sha256 text,
  admin_revoked_at timestamptz,
  admin_revoked_by uuid,
  admin_revoked_reason text CHECK (char_length(admin_revoked_reason) <= 500),
  -- Set by reinstate; Lock and Destroy requests up to this time no longer block the peer (decision 58).
  lock_cleared_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (profile_id, device_id),
  UNIQUE (profile_id, address),
  UNIQUE (profile_id, public_key),
  FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key (organization_id, id) ON DELETE CASCADE
);
-- Led by organization_id for the offboarding's lookups (plan M17 amendment q point 4) and the key-table foreign key.
CREATE INDEX network_wireguard_peer_org_device_idx ON network_wireguard_peer (organization_id, device_id);

ALTER TABLE network_ca_certificate ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_ca_certificate FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON network_ca_certificate TO paddock_api, paddock_compiler
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON network_ca_certificate TO paddock_api;
GRANT SELECT ON network_ca_certificate TO paddock_compiler;

ALTER TABLE network_wifi_profile ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_wifi_profile FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON network_wifi_profile TO paddock_api, paddock_compiler
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON network_wifi_profile TO paddock_api;
GRANT SELECT ON network_wifi_profile TO paddock_compiler;

ALTER TABLE network_wireguard_profile ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_wireguard_profile FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON network_wireguard_profile TO paddock_api, paddock_compiler, paddock_worker
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON network_wireguard_profile TO paddock_api;
-- The worker reads the audience of a reported key (decision 50, PDK-1345).
GRANT SELECT ON network_wireguard_profile TO paddock_compiler, paddock_worker;

ALTER TABLE network_wireguard_peer ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_wireguard_peer FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON network_wireguard_peer TO paddock_api, paddock_compiler, paddock_worker
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, UPDATE ON network_wireguard_peer TO paddock_api;
GRANT SELECT, INSERT, UPDATE ON network_wireguard_peer TO paddock_worker;
GRANT SELECT ON network_wireguard_peer TO paddock_compiler;

-- Decision 58 and §6.3: the compiler reads which Lock or Destroy request blocks a peer. A column grant only: never the
-- envelope, the reason or the step-up data. Without a policy of its own the compiler's reads would see no row under
-- FORCE ROW LEVEL SECURITY and no device would ever be blocked, so the policy is read-only and fails closed like every
-- tenant policy. Roles that already read the table (api, worker) keep their grants.
GRANT SELECT (organization_id, device_id, action, status, requested_at) ON revocation_request TO paddock_compiler;
CREATE POLICY network_compiler ON revocation_request FOR SELECT TO paddock_compiler
  USING (organization_id = current_setting('paddock.org_id')::uuid);

-- Plan M22 decision 48: each table below the tables it references. network_wireguard_peer below
-- network_wireguard_profile and device (690); the Wi-Fi and WireGuard profiles below config_secret (715); every profile
-- below device_group (730).
INSERT INTO offboarding_table (table_name, delete_order) VALUES
  ('network_wireguard_peer', 686),
  ('network_wifi_profile', 711),
  ('network_wireguard_profile', 712),
  ('network_ca_certificate', 713);

-- +goose Down
