-- Baseline selection and results (plan M21 decisions 6 to 10). The tenant policies limit every statement to the
-- organization of the transaction.

-- name: GetBaselineSelection :one
SELECT COALESCE((SELECT enabled FROM organization_baseline), false)::boolean AS enabled,
       COALESCE((SELECT array_agg(check_key ORDER BY check_key) FROM organization_baseline_exception), '{}')::text[] AS exception_keys;

-- name: GetOrganizationBaseline :one
SELECT * FROM organization_baseline;

-- name: UpsertOrganizationBaseline :one
INSERT INTO organization_baseline (organization_id, enabled, updated_at, updated_by)
VALUES (@organization_id, @enabled, now(), sqlc.narg(updated_by))
ON CONFLICT (organization_id) DO UPDATE
SET enabled = excluded.enabled, updated_at = excluded.updated_at, updated_by = excluded.updated_by
RETURNING *;

-- name: ListBaselineExceptions :many
SELECT * FROM organization_baseline_exception ORDER BY check_key;

-- name: UpsertBaselineException :exec
INSERT INTO organization_baseline_exception (organization_id, check_key, reason, created_by)
VALUES (@organization_id, @check_key, @reason, sqlc.narg(created_by))
ON CONFLICT (organization_id, check_key) DO UPDATE
SET reason = excluded.reason, created_at = now(), created_by = excluded.created_by;

-- name: DeleteBaselineExceptions :exec
DELETE FROM organization_baseline_exception WHERE check_key = ANY(@check_keys::text[]);

-- The stored baseline results that no longer qualify: of every check while the baseline is off, of an excepted check
-- otherwise. disk_encrypted is not a bl_* key and stays.
-- name: DeleteUnselectedBaselineResults :execrows
DELETE FROM inventory_policy_result r
WHERE r.policy_key LIKE 'bl\_%'
  AND (NOT COALESCE((SELECT enabled FROM organization_baseline), false)
       OR EXISTS (SELECT 1 FROM organization_baseline_exception e WHERE e.check_key = r.policy_key));

-- name: CountBaselineActiveDevices :one
SELECT count(*) FROM device WHERE state = 'active';

-- name: BaselineResultCounts :many
SELECT r.policy_key, count(*) FILTER (WHERE r.passing) AS passing, count(*) FILTER (WHERE NOT r.passing) AS failing
FROM inventory_policy_result r JOIN device d ON d.id = r.device_id
WHERE d.state = 'active' AND r.policy_key = ANY(@keys::text[])
GROUP BY r.policy_key;

-- result is failing, passing or unanswered; an unanswered device has no stored result for the key.
-- name: ListBaselineCheckDevices :many
SELECT d.id AS device_id, d.hostname, r.passing, r.failing_since
FROM device d LEFT JOIN inventory_policy_result r ON r.device_id = d.id AND r.policy_key = @policy_key
WHERE d.state = 'active'
  AND (sqlc.narg(q_pattern)::text IS NULL OR d.hostname ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
  AND CASE @result::text WHEN 'failing' THEN r.passing = false WHEN 'passing' THEN r.passing = true
                         ELSE r.device_id IS NULL END
ORDER BY
  CASE WHEN @sort::text = 'hostname' THEN d.hostname END ASC,
  CASE WHEN @sort::text = '-hostname' THEN d.hostname END DESC,
  CASE WHEN @sort::text = 'failing_since' THEN r.failing_since END ASC NULLS LAST,
  CASE WHEN @sort::text = '-failing_since' THEN r.failing_since END DESC NULLS LAST,
  d.hostname, d.id
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountBaselineCheckDevices :one
SELECT count(*) FROM (
  SELECT 1
  FROM device d LEFT JOIN inventory_policy_result r ON r.device_id = d.id AND r.policy_key = @policy_key
  WHERE d.state = 'active'
    AND (sqlc.narg(q_pattern)::text IS NULL OR d.hostname ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
    AND CASE @result::text WHEN 'failing' THEN r.passing = false WHEN 'passing' THEN r.passing = true
                           ELSE r.device_id IS NULL END
  LIMIT @count_limit
) matching;

-- The checks that apply to the organization (the caller passes them as parallel arrays) with the device's stored
-- result; a check without a stored result is unanswered. severity sorts high before medium before low.
-- name: ListDeviceBaseline :many
SELECT c.key::text AS key, c.title::text AS title, c.severity::text AS severity, r.passing, r.failing_since
FROM (SELECT (@keys::text[])[n] AS key, (@titles::text[])[n] AS title, (@severities::text[])[n] AS severity,
             CASE (@severities::text[])[n] WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END AS severity_rank
      FROM generate_series(1, cardinality(@keys::text[])) AS n) c
LEFT JOIN inventory_policy_result r ON r.device_id = @device_id AND r.policy_key = c.key
WHERE sqlc.narg(q_pattern)::text IS NULL OR c.key ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
  OR c.title ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
ORDER BY
  CASE WHEN @sort::text = 'key' THEN c.key END ASC,
  CASE WHEN @sort::text = '-key' THEN c.key END DESC,
  CASE WHEN @sort::text = 'severity' THEN c.severity_rank END ASC,
  CASE WHEN @sort::text = '-severity' THEN c.severity_rank END DESC,
  CASE WHEN @sort::text = 'failing_since' THEN r.failing_since END ASC NULLS LAST,
  CASE WHEN @sort::text = '-failing_since' THEN r.failing_since END DESC NULLS LAST,
  c.key
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountDeviceBaseline :one
SELECT count(*) FROM (SELECT (@keys::text[])[n] AS key, (@titles::text[])[n] AS title
                      FROM generate_series(1, cardinality(@keys::text[])) AS n) c
WHERE sqlc.narg(q_pattern)::text IS NULL OR c.key ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
  OR c.title ILIKE sqlc.narg(q_pattern)::text ESCAPE '\';

-- name: BaselineDeviceTotals :one
-- Active devices with a stored result for every applicable check, and those of them whose every such result passes
-- (plan M21 amendment 2026-12-08 a). @keys are the applicable checks, distinct and not empty.
SELECT count(*) FILTER (WHERE t.answered = cardinality(@keys::text[]))::int AS evaluated,
       count(*) FILTER (WHERE t.answered = cardinality(@keys::text[]) AND t.passed = t.answered)::int AS all_passing
FROM (SELECT r.device_id, count(*) AS answered, count(*) FILTER (WHERE r.passing) AS passed
      FROM inventory_policy_result r JOIN device d ON d.id = r.device_id AND d.state = 'active'
      WHERE r.policy_key = ANY(@keys::text[])
      GROUP BY r.device_id) t;
