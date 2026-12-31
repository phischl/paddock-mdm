-- The installation identity of the backup set (plan M23 amendment 2026-12-16 c, decisions 19–21): one row, written once
-- by the backup role (INSERT … ON CONFLICT DO NOTHING) and read from then on as manifest.json's installation_id.
-- pg_upgrade gives the cluster a new system identifier, from which the identity used to be derived; a row survives
-- pg_upgrade (a user table), a pgBackRest restore (physical) and the kept cluster of a rollback. Platform data without
-- organization_id, and therefore without RLS (the pattern of 00127). No seed row and no UPDATE or DELETE grant: the
-- identity never changes. Forward-only: there is no Down migration.
-- +goose Up
CREATE TABLE backup_installation (
  id boolean PRIMARY KEY DEFAULT true CHECK (id),
  installation_id uuid NOT NULL,
  source text NOT NULL CHECK (source IN ('manifest', 'upgrade', 'system_identifier')),
  recorded_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT ON backup_installation TO paddock_backup;

-- +goose Down
