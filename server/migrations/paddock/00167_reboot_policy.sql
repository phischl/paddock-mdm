-- Reboot policy (PDK-1165, plan M20 decision 1, ADR 0058). organization_reboot_settings is the organization's policy
-- for a pending restart; without a row the mode is off and nothing changes. device_group_reboot_policy overrides the
-- whole row for a device group; a device in several groups with overrides takes the least intrusive mode and the
-- largest value of each number (resolved by the compiler). The api writes both, the compiler renders them into the
-- reboot section of v2 bundles. Forward-only: there is no Down migration.
-- +goose Up

CREATE TABLE organization_reboot_settings (
  organization_id uuid PRIMARY KEY REFERENCES organization(id),
  mode text NOT NULL DEFAULT 'off' CHECK (mode IN ('off','notify','enforce')),
  notify_after_days int NOT NULL DEFAULT 1 CHECK (notify_after_days BETWEEN 0 AND 30),
  deadline_days int NOT NULL DEFAULT 7 CHECK (deadline_days BETWEEN 1 AND 60),
  max_deferrals int NOT NULL DEFAULT 3 CHECK (max_deferrals BETWEEN 0 AND 10),
  deferral_hours int NOT NULL DEFAULT 24 CHECK (deferral_hours BETWEEN 1 AND 72),
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid,
  CHECK (deadline_days > notify_after_days)
);
ALTER TABLE organization_reboot_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_reboot_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON organization_reboot_settings TO paddock_api, paddock_compiler, paddock_worker
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE ON organization_reboot_settings TO paddock_api;
GRANT SELECT ON organization_reboot_settings TO paddock_compiler, paddock_worker;

CREATE TABLE device_group_reboot_policy (
  device_group_id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organization(id),
  mode text NOT NULL CHECK (mode IN ('off','notify','enforce')),
  notify_after_days int NOT NULL CHECK (notify_after_days BETWEEN 0 AND 30),
  deadline_days int NOT NULL CHECK (deadline_days BETWEEN 1 AND 60),
  max_deferrals int NOT NULL CHECK (max_deferrals BETWEEN 0 AND 10),
  deferral_hours int NOT NULL CHECK (deferral_hours BETWEEN 1 AND 72),
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid,
  CHECK (deadline_days > notify_after_days),
  FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX device_group_reboot_policy_org_idx ON device_group_reboot_policy (organization_id);
ALTER TABLE device_group_reboot_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_group_reboot_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON device_group_reboot_policy TO paddock_api, paddock_compiler
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON device_group_reboot_policy TO paddock_api;
GRANT SELECT ON device_group_reboot_policy TO paddock_compiler;

INSERT INTO offboarding_table (table_name, delete_order) VALUES
  ('device_group_reboot_policy', 135),
  ('organization_reboot_settings', 425);

-- +goose Down
