-- Configuration secrets (PDK-1186, plan M22 decisions 19 to 21). The tenant policy limits every statement to the
-- organization of the transaction. The api's queries never return the ciphertext: a value is write-only.

-- name: InsertConfigSecret :one
INSERT INTO config_secret (id, organization_id, name, ciphertext, created_by)
VALUES (@id, @organization_id, @name, @ciphertext, sqlc.narg(created_by))
RETURNING id, name, version, created_at, updated_at;

-- name: GetConfigSecret :one
SELECT id, name, version, created_at, updated_at FROM config_secret WHERE id = @id;

-- name: GetConfigSecretForUpdate :one
SELECT id, name, version, created_at, updated_at FROM config_secret WHERE id = @id FOR NO KEY UPDATE;

-- name: ReplaceConfigSecretValue :one
UPDATE config_secret SET ciphertext = @ciphertext, version = version + 1, updated_at = now()
WHERE id = @id
RETURNING id, name, version, created_at, updated_at;

-- name: DeleteConfigSecret :execrows
DELETE FROM config_secret WHERE id = @id;

-- List queries (ADR 0018): one ascending and one descending ORDER BY branch per allowed sort value, id as tie-breaker.

-- name: ListConfigSecrets :many
SELECT id, name, version, created_at, updated_at FROM config_secret
WHERE sqlc.narg(q_pattern)::text IS NULL OR name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
ORDER BY
  CASE WHEN @sort::text = 'name' THEN name END ASC,
  CASE WHEN @sort::text = '-name' THEN name END DESC,
  CASE WHEN @sort::text = 'updated_at' THEN updated_at END ASC,
  CASE WHEN @sort::text = '-updated_at' THEN updated_at END DESC,
  CASE WHEN @sort::text = 'created_at' THEN created_at END ASC,
  CASE WHEN @sort::text = '-created_at' THEN created_at END DESC,
  id
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountConfigSecrets :one
SELECT count(*) FROM (
  SELECT 1 FROM config_secret
  WHERE sqlc.narg(q_pattern)::text IS NULL OR name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
  LIMIT @count_limit
) matching;

-- The compiler's reads and writes (plan M22 decision 21).

-- name: ListConfigSecretsForCompile :many
-- Every secret of the organization with its version and Transit ciphertext, read in the compile's one snapshot.
SELECT id, version, ciphertext FROM config_secret ORDER BY id;

-- name: ListDeviceSealedSecrets :many
-- The sealed values of the devices a compile renders, read in its one snapshot.
SELECT device_id, secret_id, secret_version, device_key_sha256, enc, ciphertext FROM device_sealed_secret
WHERE device_id = ANY(@ids::uuid[]) ORDER BY device_id, secret_id;

-- name: UpsertDeviceSealedSecret :exec
INSERT INTO device_sealed_secret (device_id, secret_id, organization_id, secret_version, device_key_sha256, enc, ciphertext)
VALUES (@device_id, @secret_id, @organization_id, @secret_version, @device_key_sha256, @enc, @ciphertext)
ON CONFLICT (device_id, secret_id) DO UPDATE SET secret_version = excluded.secret_version,
  device_key_sha256 = excluded.device_key_sha256, enc = excluded.enc, ciphertext = excluded.ciphertext;

-- name: DeleteDeviceSealedSecretsExcept :exec
-- Removes the sealed values of the secrets a device's new bundle no longer carries.
DELETE FROM device_sealed_secret WHERE device_id = @device_id AND NOT (secret_id = ANY(@keep::uuid[]));

-- The copies of the published resources that name a secret (plan M22 decision 89).

-- name: ListDevicePublishedSecretUses :many
-- The copies of the devices a compile renders, read in its one snapshot.
SELECT device_id, resource_id, spec, secret_ids FROM device_published_secret_use
WHERE device_id = ANY(@ids::uuid[]) ORDER BY device_id, resource_id;

-- name: UpsertDevicePublishedSecretUse :exec
INSERT INTO device_published_secret_use (organization_id, device_id, resource_id, spec, secret_ids)
VALUES (@organization_id, @device_id, @resource_id, @spec, @secret_ids::uuid[])
ON CONFLICT (device_id, resource_id) DO UPDATE SET spec = excluded.spec, secret_ids = excluded.secret_ids;

-- name: DeleteDevicePublishedSecretUsesExcept :exec
-- Removes the copies of the resources a device's new bundle no longer contains.
DELETE FROM device_published_secret_use WHERE device_id = @device_id AND NOT (resource_id = ANY(@keep::text[]));

-- name: CountDevicesPublishingSecret :one
-- The devices whose published bundle still names the secret (plan M22 decision 89a).
SELECT count(DISTINCT device_id) FROM device_published_secret_use WHERE @secret_id::uuid = ANY(secret_ids);

-- name: ListDevicesPublishingSecret :many
-- The first devices by hostname whose published bundle still names the secret, for the problem detail of a refused
-- deletion.
SELECT d.id, d.hostname FROM device d
WHERE EXISTS (SELECT 1 FROM device_published_secret_use u WHERE u.device_id = d.id AND @secret_id::uuid = ANY(u.secret_ids))
ORDER BY d.hostname, d.id
LIMIT @max_rows;
