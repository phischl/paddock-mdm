-- Device hand-over (PDK-1171, plan M20 decisions 30 to 34, ADR 0059). One row per hand-over of a device to other
-- people: the owners before and after (user names, kept as the plan's privacy section says), what was moved, and the
-- checklist of what Paddock cannot do (boot PIN, the previous user's data). The rows live as long as the device row.
-- Forward-only: there is no Down migration.
-- +goose Up

CREATE TABLE device_handover (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL,
  device_id uuid NOT NULL,
  previous_owners jsonb NOT NULL,
  new_owners jsonb NOT NULL,
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 2 AND 500),
  moved_login_assignments boolean NOT NULL,
  rotated_local_admin boolean NOT NULL,
  boot_pin_changed boolean NOT NULL DEFAULT false,
  previous_user_data_handled boolean NOT NULL DEFAULT false,
  created_by uuid NOT NULL,
  created_by_name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX device_handover_device_idx ON device_handover (organization_id, device_id, created_at DESC);
ALTER TABLE device_handover ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_handover FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON device_handover TO paddock_api
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE ON device_handover TO paddock_api;

-- Smaller than the order of device (690), which the hand-over references.
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('device_handover', 685);

-- +goose Down
