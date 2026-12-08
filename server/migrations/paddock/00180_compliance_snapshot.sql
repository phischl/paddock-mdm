-- Daily compliance snapshots (plan M21 decisions 14 to 18, amendment 2026-12-08 a, PDK-1177): one row per organization
-- and UTC day, written once by the worker together with the compliance.snapshot_recorded event that seals it, never
-- updated, deleted by the retention round after 1095 days. The api reads only. The table is registered in
-- offboarding_table (architecture §16.2). Forward-only: there is no Down migration.
-- +goose Up
CREATE TABLE compliance_snapshot (
  organization_id uuid NOT NULL REFERENCES organization(id),
  day date NOT NULL,
  taken_at timestamptz NOT NULL DEFAULT now(),
  schema text NOT NULL,
  metrics jsonb NOT NULL,
  metrics_sha256 text NOT NULL CHECK (metrics_sha256 ~ '^[0-9a-f]{64}$'),
  sealed_event_id uuid NOT NULL,
  PRIMARY KEY (organization_id, day)
);
ALTER TABLE compliance_snapshot ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance_snapshot FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON compliance_snapshot TO paddock_api, paddock_worker
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, DELETE ON compliance_snapshot TO paddock_worker;
GRANT SELECT ON compliance_snapshot TO paddock_api;

INSERT INTO offboarding_table (table_name, delete_order) VALUES ('compliance_snapshot', 860);

-- The snapshot counts the active API tokens with the token list's own query (amendment point 5), which the worker
-- runs. It reads the listed columns only: never the secret's hash, and the tokens stay unchangeable for the worker.
CREATE POLICY tenant_worker_read ON api_token FOR SELECT TO paddock_worker
  USING (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT (id, organization_id, name, role, prefix, created_by, created_at, expires_at, last_used_at, revoked_at,
              revoked_by) ON api_token TO paddock_worker;
GRANT SELECT ON api_token_listed TO paddock_worker;

-- +goose Down
