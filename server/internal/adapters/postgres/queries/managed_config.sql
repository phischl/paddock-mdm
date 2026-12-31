-- name: InsertManagedFile :one
INSERT INTO managed_file (id, organization_id, device_group_id, path, mode, owner, grp, content, content_encoding,
  triggers, sensitive_confirmed_at, sensitive_confirmed_by)
VALUES (@id, @organization_id, sqlc.narg(device_group_id), @path, @mode, @owner, @grp, @content, @content_encoding,
  @triggers::text[], sqlc.narg(sensitive_confirmed_at), sqlc.narg(sensitive_confirmed_by))
RETURNING *;

-- name: GetManagedFile :one
SELECT * FROM managed_file WHERE id = @id;

-- List queries (ADR 0018): see device_group.sql.

-- name: ListManagedFiles :many
SELECT * FROM managed_file
WHERE (sqlc.narg(q_pattern)::text IS NULL OR path ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
  AND (sqlc.narg(device_group_id)::uuid IS NULL OR device_group_id = sqlc.narg(device_group_id)::uuid)
ORDER BY
  CASE WHEN @sort::text = 'path' THEN path END ASC,
  CASE WHEN @sort::text = '-path' THEN path END DESC,
  CASE WHEN @sort::text = 'created_at' THEN created_at END ASC,
  CASE WHEN @sort::text = '-created_at' THEN created_at END DESC,
  CASE WHEN @sort::text = 'updated_at' THEN updated_at END ASC,
  CASE WHEN @sort::text = '-updated_at' THEN updated_at END DESC,
  id
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountManagedFiles :one
SELECT count(*) FROM (
  SELECT 1 FROM managed_file
  WHERE (sqlc.narg(q_pattern)::text IS NULL OR path ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
    AND (sqlc.narg(device_group_id)::uuid IS NULL OR device_group_id = sqlc.narg(device_group_id)::uuid)
  LIMIT @count_limit
) matching;

-- name: UpdateManagedFile :one
UPDATE managed_file SET path = @path, mode = @mode, owner = @owner, grp = @grp, content = @content,
  content_encoding = @content_encoding, triggers = @triggers::text[], updated_at = now(),
  sensitive_confirmed_at = CASE WHEN @set_sensitive::bool THEN sqlc.narg(sensitive_confirmed_at) ELSE sensitive_confirmed_at END,
  sensitive_confirmed_by = CASE WHEN @set_sensitive::bool THEN sqlc.narg(sensitive_confirmed_by) ELSE sensitive_confirmed_by END
WHERE id = @id
RETURNING *;

-- name: LockBase64ManagedFiles :exec
-- Serializes the writes of managed files with base64 content in the transaction's organization, so two concurrent
-- writes cannot both take the last of the MaxBase64Files slots. Released at the end of the transaction.
SELECT pg_advisory_xact_lock(hashtextextended('managed_file_base64:' || current_setting('paddock.org_id'), 0));

-- name: Base64ManagedFileUsage :one
-- The number and the decoded bytes of the organization's managed files with base64 content, but the one with id (the
-- file an update changes), for the limits of plan M22 decisions 5 and 65. The content is strict padded base64.
SELECT count(*)::bigint AS files,
  coalesce(sum(octet_length(content) / 4 * 3 - (octet_length(content) - octet_length(rtrim(content, '=')))), 0)::bigint AS bytes
FROM managed_file WHERE content_encoding = 'base64' AND id <> @id;

-- name: ConfirmManagedFileSensitive :one
UPDATE managed_file SET sensitive_confirmed_at = now(), sensitive_confirmed_by = sqlc.narg(confirmed_by)
WHERE id = @id
RETURNING *;

-- name: DeleteManagedFile :execrows
DELETE FROM managed_file WHERE id = @id;

-- name: ListAllManagedFiles :many
SELECT * FROM managed_file ORDER BY id;

-- name: InsertManagedUnit :one
INSERT INTO managed_unit (id, organization_id, device_group_id, unit, enabled, active)
VALUES (@id, @organization_id, sqlc.narg(device_group_id), @unit, @enabled, @active)
RETURNING *;

-- name: GetManagedUnit :one
SELECT * FROM managed_unit WHERE id = @id;

-- name: ListManagedUnits :many
SELECT * FROM managed_unit
WHERE (sqlc.narg(q_pattern)::text IS NULL OR unit ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
  AND (sqlc.narg(device_group_id)::uuid IS NULL OR device_group_id = sqlc.narg(device_group_id)::uuid)
ORDER BY
  CASE WHEN @sort::text = 'unit' THEN unit END ASC,
  CASE WHEN @sort::text = '-unit' THEN unit END DESC,
  CASE WHEN @sort::text = 'created_at' THEN created_at END ASC,
  CASE WHEN @sort::text = '-created_at' THEN created_at END DESC,
  CASE WHEN @sort::text = 'updated_at' THEN updated_at END ASC,
  CASE WHEN @sort::text = '-updated_at' THEN updated_at END DESC,
  id
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountManagedUnits :one
SELECT count(*) FROM (
  SELECT 1 FROM managed_unit
  WHERE (sqlc.narg(q_pattern)::text IS NULL OR unit ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
    AND (sqlc.narg(device_group_id)::uuid IS NULL OR device_group_id = sqlc.narg(device_group_id)::uuid)
  LIMIT @count_limit
) matching;

-- name: UpdateManagedUnit :one
UPDATE managed_unit SET unit = @unit, enabled = @enabled, active = @active, updated_at = now()
WHERE id = @id
RETURNING *;

-- name: DeleteManagedUnit :execrows
DELETE FROM managed_unit WHERE id = @id;

-- name: ListAllManagedUnits :many
SELECT * FROM managed_unit ORDER BY id;

-- Operator roots (plan M8s decision 7c). Without a row the list is empty.

-- name: GetManagedFileSettings :one
SELECT * FROM organization_managed_file_settings;

-- name: UpsertManagedFileSettings :one
INSERT INTO organization_managed_file_settings (organization_id, managed_file_operator_roots, updated_at, updated_by)
VALUES (@organization_id, @managed_file_operator_roots, now(), sqlc.narg(updated_by))
ON CONFLICT (organization_id) DO UPDATE
SET managed_file_operator_roots = excluded.managed_file_operator_roots, updated_at = excluded.updated_at,
    updated_by = excluded.updated_by
RETURNING *;
