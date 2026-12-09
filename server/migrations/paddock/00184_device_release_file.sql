-- The offline release file of an uninstall requested with delivery release_file (plan M20 decisions 35–37, ADR 0059
-- decision 3): the signed DSSE envelope the worker published, kept so that an organization administrator can download
-- it after a step-up. The worker stores it in the step that publishes the command and deletes it in its command round
-- once the command is no longer open (finished, expired, cancelled or withdrawn); the api only reads it and counts the
-- downloads. A deleted command takes its file with it. Forward-only: there is no Down migration.
-- +goose Up
CREATE TABLE device_release_file (
  command_id uuid PRIMARY KEY REFERENCES device_command(id) ON DELETE CASCADE,
  organization_id uuid NOT NULL REFERENCES organization(id),
  device_id uuid NOT NULL,
  envelope bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  downloads int NOT NULL DEFAULT 0,
  last_downloaded_at timestamptz
);
CREATE INDEX device_release_file_org_device_idx ON device_release_file (organization_id, device_id);
ALTER TABLE device_release_file ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_release_file FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON device_release_file TO paddock_api, paddock_worker
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, UPDATE (downloads, last_downloaded_at) ON device_release_file TO paddock_api;
GRANT SELECT, INSERT, DELETE ON device_release_file TO paddock_worker;
-- Before device_command (610), which it references.
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('device_release_file', 605);

-- +goose Down
