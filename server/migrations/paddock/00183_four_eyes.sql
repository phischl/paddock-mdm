-- Four-eyes approval (PDK-1179, plan M21 decisions 22 to 32, ADR 0061). organization_approval_settings is the
-- organization's switch; without a row four-eyes is off. change_request is a refused high-risk operation stored for a
-- second administrator's approval: its operation ID, path parameters and body, executed under the approver's session
-- when approved. The worker writes the settings only through paddock-server admin four-eyes disable (the admin command
-- runs with the worker's role), expires open requests after 7 days and deletes decided ones after 400 days. Both
-- tables are registered in offboarding_table (architecture §16.2). Forward-only: there is no Down migration.
-- +goose Up
CREATE TABLE organization_approval_settings (
  organization_id uuid PRIMARY KEY REFERENCES organization(id),
  four_eyes_enabled boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid
);
ALTER TABLE organization_approval_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_approval_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON organization_approval_settings TO paddock_api, paddock_worker
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE ON organization_approval_settings TO paddock_api, paddock_worker;

CREATE TABLE change_request (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organization(id),
  operation text NOT NULL,
  path_params jsonb NOT NULL DEFAULT '{}',
  body jsonb NOT NULL,
  fingerprint text NOT NULL DEFAULT '',
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 2 AND 500),
  change_ref text CHECK (char_length(change_ref) <= 200),
  state text NOT NULL CHECK (state IN ('requested','executed','failed','rejected','cancelled','expired')),
  requested_by uuid NOT NULL,
  requested_by_name text NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  decided_by uuid,
  decided_by_name text,
  decided_at timestamptz,
  decision_reason text,
  result_code text,
  executed_event_id uuid
);
CREATE INDEX change_request_org_state_idx ON change_request (organization_id, state, requested_at DESC);
ALTER TABLE change_request ENABLE ROW LEVEL SECURITY;
ALTER TABLE change_request FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON change_request TO paddock_api, paddock_worker
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE ON change_request TO paddock_api;
GRANT SELECT, UPDATE, DELETE ON change_request TO paddock_worker;

INSERT INTO offboarding_table (table_name, delete_order) VALUES
  ('change_request', 870),
  ('organization_approval_settings', 880);

-- +goose Down
