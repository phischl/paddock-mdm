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

-- The active API tokens of the context organization for the compliance snapshot (plan M21 amendment 2026-12-08 b):
-- the same rows as api_token_listed with status active. A function instead of a grant: the worker never reads token
-- rows.
-- +goose StatementBegin
CREATE FUNCTION paddock_compliance_active_api_tokens(count_limit integer) RETURNS bigint
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT count(*) FROM (
    SELECT 1 FROM public.api_token t
    WHERE t.organization_id = current_setting('paddock.org_id')::uuid
      AND t.revoked_at IS NULL AND t.expires_at > now()
    LIMIT count_limit
  ) matching
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION paddock_compliance_active_api_tokens(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paddock_compliance_active_api_tokens(integer) TO paddock_worker;

-- +goose Down
