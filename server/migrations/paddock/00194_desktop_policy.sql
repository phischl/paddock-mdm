-- GNOME desktop policy (PDK-1189, plan M22 decisions 36 to 38, ADR 0062). organization_desktop_policy is the
-- organization's policy; without an enabled row, and without an enabled row of a device group, a device gets no
-- desktop section. device_group_desktop_policy is a full row per device group; a device takes the strictest value of
-- the organization's row and the rows of its groups (resolved by the compiler). A NULL idle_lock_minutes leaves the
-- idle lock to the other rows. The api writes both, the compiler renders them. Forward-only: there is no Down
-- migration.
-- +goose Up

CREATE TABLE organization_desktop_policy (
  organization_id uuid PRIMARY KEY REFERENCES organization(id),
  enabled boolean NOT NULL DEFAULT false,
  idle_lock_minutes int CHECK (idle_lock_minutes BETWEEN 1 AND 60),
  lock_on_suspend boolean NOT NULL DEFAULT true,
  hide_lock_screen_notifications boolean NOT NULL DEFAULT false,
  disable_automount boolean NOT NULL DEFAULT false,
  removable_media_read_only boolean NOT NULL DEFAULT false,
  disable_location boolean NOT NULL DEFAULT false,
  disable_telemetry boolean NOT NULL DEFAULT false,
  hide_user_list boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid
);
ALTER TABLE organization_desktop_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_desktop_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON organization_desktop_policy TO paddock_api, paddock_compiler, paddock_worker
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE ON organization_desktop_policy TO paddock_api;
GRANT SELECT ON organization_desktop_policy TO paddock_compiler, paddock_worker;

CREATE TABLE device_group_desktop_policy (
  device_group_id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organization(id),
  enabled boolean NOT NULL DEFAULT false,
  idle_lock_minutes int CHECK (idle_lock_minutes BETWEEN 1 AND 60),
  lock_on_suspend boolean NOT NULL DEFAULT true,
  hide_lock_screen_notifications boolean NOT NULL DEFAULT false,
  disable_automount boolean NOT NULL DEFAULT false,
  removable_media_read_only boolean NOT NULL DEFAULT false,
  disable_location boolean NOT NULL DEFAULT false,
  disable_telemetry boolean NOT NULL DEFAULT false,
  hide_user_list boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid,
  FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX device_group_desktop_policy_org_idx ON device_group_desktop_policy (organization_id);
ALTER TABLE device_group_desktop_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_group_desktop_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON device_group_desktop_policy TO paddock_api, paddock_compiler
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON device_group_desktop_policy TO paddock_api;
GRANT SELECT ON device_group_desktop_policy TO paddock_compiler;

-- The group row before device_group (730), which it references through its key table (plan M22 decision 48).
INSERT INTO offboarding_table (table_name, delete_order) VALUES
  ('device_group_desktop_policy', 137),
  ('organization_desktop_policy', 427);

-- +goose Down
