-- WireGuard peers (PDK-1345, plan M22 decisions 49 to 58 and §6.3, ADR 0066): the hand-over records whether it gave
-- the device's VPN profiles a new key (decision 55). A Lock or Destroy block is cleared per device by request ID
-- (decision 98, ADR 0066 Amendment 2026-12-16 a): the peer row's lock_cleared_at gives way to device_vpn_clearance.
-- Forward-only: there is no Down migration.
-- +goose Up

ALTER TABLE device_handover ADD COLUMN rotated_vpn_keys boolean NOT NULL DEFAULT false;

-- The worker weighs the keys of a check-in (decision 50): it reads the audience and the address pool of a profile
-- under the organization's context. Read only; the worker never writes a profile.
GRANT SELECT ON network_wireguard_profile TO paddock_worker;
ALTER POLICY tenant ON network_wireguard_profile TO paddock_api, paddock_compiler, paddock_worker;

ALTER TABLE network_wireguard_peer DROP COLUMN lock_cleared_at;

CREATE TABLE device_vpn_clearance (
  device_id uuid PRIMARY KEY,
  organization_id uuid NOT NULL,
  -- A NULL element makes `<> ALL` NULL for every request and would unblock them all.
  cleared_request_ids uuid[] NOT NULL CHECK (array_position(cleared_request_ids, NULL) IS NULL),
  -- For people; never part of a predicate (decision 98 point 1).
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid,
  FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key (organization_id, id) ON DELETE CASCADE
);
-- The offboarding deletes by organization_id and the key-table foreign key checks (organization_id, device_id).
CREATE INDEX device_vpn_clearance_org_device_idx ON device_vpn_clearance (organization_id, device_id);
ALTER TABLE device_vpn_clearance ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_vpn_clearance FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON device_vpn_clearance TO paddock_api, paddock_compiler, paddock_worker
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE ON device_vpn_clearance TO paddock_api;
GRANT SELECT ON device_vpn_clearance TO paddock_compiler, paddock_worker;
-- Below device (690): the clearance goes before the device it belongs to.
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('device_vpn_clearance', 689);

-- The compiler compares request IDs instead of times (decision 98 point 10): still five columns, read only.
REVOKE SELECT (requested_at) ON revocation_request FROM paddock_compiler;
GRANT SELECT (id) ON revocation_request TO paddock_compiler;

-- +goose Down
