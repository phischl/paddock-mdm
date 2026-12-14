-- Daily compliance snapshots (plan M21 §3.4). The tenant policy limits every statement to the organization of the
-- transaction.

-- name: ComplianceSnapshotTaken :one
-- Whether the day already has its snapshot, checked before any number is computed.
SELECT EXISTS (SELECT 1 FROM compliance_snapshot WHERE day = @day::date) AS taken;

-- name: InsertComplianceSnapshot :execrows
-- A concurrent replica that inserted the day first wins; this insert then adds nothing.
INSERT INTO compliance_snapshot (organization_id, day, schema, metrics, metrics_sha256, sealed_event_id)
VALUES (@organization_id, @day::date, @schema, @metrics, @metrics_sha256, @sealed_event_id)
ON CONFLICT (organization_id, day) DO NOTHING;

-- name: HasExpiredComplianceSnapshots :one
SELECT EXISTS (SELECT 1 FROM compliance_snapshot WHERE day < @cutoff::date) AS expired;

-- name: DeleteExpiredComplianceSnapshots :execrows
DELETE FROM compliance_snapshot
WHERE (organization_id, day) IN (SELECT organization_id, day FROM compliance_snapshot WHERE day < @cutoff::date LIMIT 1000);

-- The portal and the export read the stored snapshots (plan M21 §3.5). List queries (ADR 0018): see device_group.sql.

-- name: ListComplianceSnapshots :many
SELECT * FROM compliance_snapshot
WHERE (sqlc.narg(from_day)::date IS NULL OR day >= sqlc.narg(from_day)::date)
  AND (sqlc.narg(to_day)::date IS NULL OR day <= sqlc.narg(to_day)::date)
  AND (sqlc.narg(q_pattern)::text IS NULL OR metrics_sha256 ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
ORDER BY
  CASE WHEN @sort::text = 'day' THEN day END ASC,
  CASE WHEN @sort::text = '-day' THEN day END DESC,
  day
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountComplianceSnapshots :one
SELECT count(*) FROM (
  SELECT 1 FROM compliance_snapshot
  WHERE (sqlc.narg(from_day)::date IS NULL OR day >= sqlc.narg(from_day)::date)
    AND (sqlc.narg(to_day)::date IS NULL OR day <= sqlc.narg(to_day)::date)
    AND (sqlc.narg(q_pattern)::text IS NULL OR metrics_sha256 ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
  LIMIT @count_limit
) matching;

-- name: GetComplianceSnapshot :one
SELECT * FROM compliance_snapshot WHERE day = @day::date;

-- name: ExportComplianceSnapshots :many
-- At most the 400 days the export allows; the caller checks the range before it asks.
SELECT * FROM compliance_snapshot WHERE day >= @from_day::date AND day <= @to_day::date ORDER BY day LIMIT 400;
