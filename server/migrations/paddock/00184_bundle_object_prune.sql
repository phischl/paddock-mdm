-- The compiler deletes the objects of superseded bundle versions itself (plan M17 amendment 2026-12-08 w point 4,
-- ticket PDK-1100b). object_prune_due_at is NULL for a device's newest two versions and for versions whose object is
-- gone; a value is the time the object becomes due for deletion. The compiler may write only this column of bundle.
-- The UPDATE is the catch-up: every existing version beyond its device's newest two becomes due after the same
-- 10-minute grace as a publish, since a version superseded just before the upgrade may still be downloading. It skips
-- rows already marked, so a re-run after a failed index build changes nothing.
-- The partial index holds only due rows and serves the drain's ORDER BY without a sort. It is built concurrently,
-- outside a transaction, so the table keeps serving writes; a failed build leaves an INVALID index that the re-run drops.
-- Forward-only: there is no Down migration.
-- +goose NO TRANSACTION
-- +goose Up
ALTER TABLE bundle ADD COLUMN IF NOT EXISTS object_prune_due_at timestamptz;
GRANT UPDATE (object_prune_due_at) ON bundle TO paddock_compiler;
UPDATE bundle b SET object_prune_due_at = now() + interval '10 minutes'
FROM (SELECT device_id, version, row_number() OVER (PARTITION BY device_id ORDER BY version DESC) AS rn FROM bundle) r
WHERE b.device_id = r.device_id AND b.version = r.version AND r.rn > 2 AND b.object_prune_due_at IS NULL;
DROP INDEX CONCURRENTLY IF EXISTS bundle_prune_due_idx;
CREATE INDEX CONCURRENTLY bundle_prune_due_idx ON bundle (organization_id, object_prune_due_at, device_id, version)
  WHERE object_prune_due_at IS NOT NULL;
-- +goose Down
