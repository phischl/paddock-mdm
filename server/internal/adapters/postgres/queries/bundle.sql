-- Compiler (plan M2a decision 13).

-- name: ListActiveDeviceIDs :many
SELECT id FROM device WHERE state = 'active' ORDER BY id;

-- name: ListActiveGroupMemberIDs :many
SELECT d.id FROM device d JOIN device_group_member m ON m.device_id = d.id
WHERE m.device_group_id = @device_group_id AND d.state = 'active'
ORDER BY d.id;

-- name: ListCompileTargets :many
SELECT d.id, d.state, d.bundle_seq, d.logins_suspended, coalesce(s.schema_versions, '{}')::int[] AS schema_versions,
       coalesce(s.agent_version, '')::text AS agent_version,
       coalesce(d.agent_update_requested_version, '')::text AS agent_update_requested_version, d.agent_update_requested_at,
       d.name, d.config_mode, coalesce(s.arch, '')::text AS arch,
       coalesce(d.os_release ->> 'id', '')::text AS os_id, coalesce(d.os_release ->> 'version_id', '')::text AS os_version_id,
       d.secrets_public_key, d.compile_warnings_read_at
FROM device d LEFT JOIN device_status s ON s.device_id = d.id
WHERE d.id = ANY(@ids::uuid[]) ORDER BY d.id;

-- The group memberships of the devices a compile renders, read in its one snapshot so that rendering needs no
-- transaction (plan M17 amendment r point 7).
-- name: ListDeviceGroupIDsOfDevices :many
SELECT device_id, device_group_id FROM device_group_member WHERE device_id = ANY(@ids::uuid[])
ORDER BY device_id, device_group_id;

-- The content digest of the latest bundle of each of the devices a compile renders, read in its one snapshot (plan
-- M17 amendment r point 7); a device without a bundle has no row.
-- name: ListLatestBundleContents :many
SELECT d.id AS device_id, lb.content_sha256 FROM device d
JOIN LATERAL (SELECT b.content_sha256 FROM bundle b WHERE b.device_id = d.id ORDER BY b.version DESC LIMIT 1) lb ON true
WHERE d.id = ANY(@ids::uuid[]);

-- Active devices whose latest bundle has another schema than their agent's newest supported one (v2 when the agent
-- reports 2, else v1); devices without a bundle are compiled at enrollment.
-- name: ListDevicesWithOutdatedSchema :many
SELECT d.id FROM device d
LEFT JOIN device_status s ON s.device_id = d.id
JOIN LATERAL (SELECT b.schema_version FROM bundle b WHERE b.device_id = d.id ORDER BY b.version DESC LIMIT 1) lb ON true
WHERE d.state = 'active'
  AND lb.schema_version <> CASE WHEN 2 = ANY(coalesce(s.schema_versions, '{}')) THEN 2 ELSE 1 END
ORDER BY d.id;

-- Active devices with a bundle whose architecture, os-release (the canonical lowercase keys) or agent version differ
-- from what their latest compile saw (PDK-695, PDK-799). An architecture the agent does not report ("") is no change.
-- name: ListDevicesWithOutdatedPlatform :many
SELECT d.id FROM device d
LEFT JOIN device_status s ON s.device_id = d.id
WHERE d.state = 'active' AND d.bundle_seq > 0
  AND ((coalesce(s.arch, '') <> '' AND d.compiled_arch <> s.arch)
    OR d.compiled_os_id <> coalesce(d.os_release ->> 'id', '')
    OR d.compiled_os_version_id <> coalesce(d.os_release ->> 'version_id', '')
    OR d.compiled_agent_version <> coalesce(s.agent_version, ''))
ORDER BY d.id;

-- The platform inputs a compile of the device saw (PDK-695, PDK-799), only while the device's bundle_seq is still the one
-- that compile left: a concurrent compile that moved it on records its own (plan M17 amendment r point 7).
-- name: SetDeviceCompiledPlatform :exec
UPDATE device SET compiled_arch = @arch, compiled_os_id = @os_id, compiled_os_version_id = @os_version_id,
  compiled_agent_version = @agent_version
WHERE id = @id AND bundle_seq = @bundle_seq AND (compiled_arch, compiled_os_id, compiled_os_version_id, compiled_agent_version)
  IS DISTINCT FROM (@arch::text, @os_id::text, @os_version_id::text, @agent_version::text);

-- Optimistic: a concurrent compile of the same device makes this update no row. A new bundle_seq clears the warning
-- write stamp, which orders writes of one bundle_seq only (PDK-923). The stamp must still be the one the compile's
-- snapshot read: a compile that judged the device since (kept its bundle) wrote another, and an outdated publish
-- must recompile instead of committing (PDK-923a). Equality, never order.
-- name: SetDeviceBundleSeq :execrows
UPDATE device SET bundle_seq = @new_seq, compile_warnings_read_at = NULL
WHERE id = @id AND bundle_seq = @old_seq
  AND compile_warnings_read_at IS NOT DISTINCT FROM sqlc.narg(seen_read_at)::timestamptz;

-- name: InsertBundle :exec
INSERT INTO bundle (device_id, version, organization_id, content_sha256, envelope_sha256, object_key, schema_version,
  config_rollout_id, icons)
VALUES (@device_id, @version, @organization_id, @content_sha256, @envelope_sha256, @object_key, @schema_version,
  sqlc.narg(config_rollout_id), @icons);

-- name: ListLatestBundles :many
SELECT DISTINCT ON (device_id) * FROM bundle ORDER BY device_id, version DESC;

-- The publish that makes a version its device's third-newest marks it due at @due_at (plan M17 amendment w point 1).
-- The version is found from the rows, never computed: versions have gaps after a restore (admin raise-bundle-seq).
-- name: MarkBundleObjectSuperseded :exec
UPDATE bundle SET object_prune_due_at = @due_at::timestamptz
WHERE device_id = @device_id::uuid AND object_prune_due_at IS NULL
  AND version = (SELECT b.version FROM bundle b WHERE b.device_id = @device_id::uuid AND b.version < @new_version::bigint
                 ORDER BY b.version DESC OFFSET 1 LIMIT 1);

-- name: ListDueBundleObjects :many
SELECT device_id, version FROM bundle
WHERE object_prune_due_at IS NOT NULL AND object_prune_due_at <= @now::timestamptz
ORDER BY object_prune_due_at, device_id, version
LIMIT @row_limit;

-- The pairs are zipped with two unnest calls in the select list: sqlc cannot type the multi-argument unnest.
-- name: ClearBundleObjectsPruned :execrows
UPDATE bundle SET object_prune_due_at = NULL
FROM (SELECT unnest(@device_ids::uuid[]) AS device_id, unnest(@versions::bigint[]) AS version) AS p
WHERE bundle.device_id = p.device_id AND bundle.version = p.version AND bundle.object_prune_due_at IS NOT NULL;

-- name: CountDueBundleObjects :one
SELECT count(*) FROM bundle WHERE object_prune_due_at IS NOT NULL AND object_prune_due_at <= @now::timestamptz;

-- name: DeferBundleObjectsPrune :execrows
UPDATE bundle SET object_prune_due_at = @due_at::timestamptz
FROM (SELECT unnest(@device_ids::uuid[]) AS device_id, unnest(@versions::bigint[]) AS version) AS p
WHERE bundle.device_id = p.device_id AND bundle.version = p.version AND bundle.object_prune_due_at IS NOT NULL;
