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
