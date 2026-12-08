-- The record of a user offboarding (plan M20 decisions 24–28, ADR 0059 decision 1): who was offboarded, why, by whom,
-- under which correlation ID, and the outcome of every chosen step. user_id has no foreign key, so the record outlives
-- a deleted user; the worker's retention round deletes it 400 days after finished_at. At most one offboarding of a user
-- runs at a time; run_started_at is when the current run (the first, or a retry) began, so a run's writes apply only
-- while it is still the current run, and the worker's retention round closes a run that has not finished after 60
-- minutes (decision 28a). Forward-only: there is no Down migration.
-- +goose Up
CREATE TABLE user_offboarding (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organization(id),
  user_id uuid NOT NULL,
  username text NOT NULL,
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 2 AND 500),
  state text NOT NULL CHECK (state IN ('running', 'completed', 'completed_with_errors')),
  steps jsonb NOT NULL CHECK (jsonb_typeof(steps) = 'array'),
  requested_by uuid NOT NULL,
  requested_by_name text NOT NULL,
  correlation_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  run_started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  CHECK ((state = 'running') = (finished_at IS NULL))
);
CREATE UNIQUE INDEX user_offboarding_running_idx ON user_offboarding (organization_id, user_id) WHERE state = 'running';
CREATE INDEX user_offboarding_org_created_idx ON user_offboarding (organization_id, created_at);
CREATE INDEX user_offboarding_org_running_idx ON user_offboarding (organization_id, run_started_at) WHERE state = 'running';
CREATE INDEX user_offboarding_org_finished_idx ON user_offboarding (organization_id, finished_at) WHERE finished_at IS NOT NULL;
ALTER TABLE user_offboarding ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_offboarding FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON user_offboarding TO paddock_api, paddock_worker
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE ON user_offboarding TO paddock_api;
-- The retention round closes interrupted runs and deletes expired records (plan M20 decisions 28 and 28a).
GRANT SELECT, UPDATE, DELETE ON user_offboarding TO paddock_worker;
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('user_offboarding', 585);

-- +goose Down
