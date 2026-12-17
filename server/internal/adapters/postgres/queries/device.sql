-- name: InsertDevice :one
INSERT INTO device (id, organization_id, hostname, state, hardware_uuid, machine_id, os_release, enrollment_token_id,
                    enrollment_method, config_mode)
VALUES (@id, @organization_id, @hostname, @state, sqlc.narg(hardware_uuid), sqlc.narg(machine_id), @os_release,
        sqlc.narg(enrollment_token_id), @enrollment_method, @config_mode)
RETURNING *;

-- The os-release the device reported with a check-in (PDK-695): id and version_id replace the stored ones; the
-- enrollment's pretty_name and version_codename described the old release and are dropped.
-- name: UpdateDeviceOSRelease :execrows
UPDATE device
SET os_release = (CASE WHEN jsonb_typeof(os_release) = 'object' THEN os_release ELSE '{}'::jsonb END
                  - 'pretty_name' - 'version_codename')
                 || jsonb_build_object('id', @os_id::text, 'version_id', @version_id::text)
WHERE id = @device_id;

-- The encryption key a check-in reported (plan M22 decision 17); a heartbeat received before the stored key's never
-- replaces it.
-- name: StoreDeviceSecretsKey :execrows
UPDATE device SET secrets_public_key = @secrets_public_key::bytea, secrets_key_updated_at = @received_at::timestamptz
WHERE id = @device_id
  AND (secrets_key_updated_at IS NULL OR secrets_key_updated_at < @received_at::timestamptz);

-- name: GetDevice :one
SELECT * FROM device WHERE id = @id;

-- name: LockDevice :one
SELECT * FROM device WHERE id = @id FOR UPDATE;

-- List queries (ADR 0018): see device_group.sql. Sort and search columns are unambiguous across the join.

-- name: ListDevices :many
SELECT sqlc.embed(device), device_status.last_contact_at, device_status.applied_bundle_version,
       device_status.agent_version, coalesce(device_status.health -> 'disk' ->> 'state', '')::text AS disk_state, -- '' = none
       paddock_device_contact(device.state, device_status.last_contact_at, device_status.presumed_lost_at, open_alert.kind, now())::text AS contact,
       -- The owners as UserRef objects for the list column (plan M8d decision 3).
       (SELECT coalesce(jsonb_agg(jsonb_build_object('id', u.id, 'username', u.username, 'display_name', u.display_name)
                                  ORDER BY u.username), '[]'::jsonb)
        FROM device_owner o JOIN app_user u ON u.id = o.user_id WHERE o.device_id = device.id)::jsonb AS owners,
       -- Hardware facts (plan M8d decision 8): NULL while no inventory row exists.
       inv.hardware_vendor, inv.hardware_model, inv.hardware_serial, inv.cpu_brand, inv.cpu_cores, inv.memory_bytes,
       inv.disk_total_bytes,
       -- The components older than their targets at the last heartbeat (plan M8d decision 54).
       coalesce(device_status.components_outdated, '{}')::text[] AS components_outdated,
       device_status.reboot_pending_since, device_status.reboot_due_at, device_status.reboot_deferrals_used
FROM device LEFT JOIN device_status ON device_status.device_id = device.id
LEFT JOIN device_alert open_alert ON open_alert.device_id = device.id AND open_alert.cleared_at IS NULL
LEFT JOIN device_inventory_ref inv ON inv.device_id = device.id
WHERE (sqlc.narg(q_pattern)::text IS NULL
       OR hostname ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
       OR device.name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
       OR hardware_uuid ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
       OR inv.hardware_serial ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
       OR EXISTS (SELECT 1 FROM device_owner o JOIN app_user u ON u.id = o.user_id WHERE o.device_id = device.id
                  AND (u.username ILIKE sqlc.narg(q_pattern)::text ESCAPE '\' OR u.display_name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')))
  AND (sqlc.narg(states)::text[] IS NULL OR state = ANY(sqlc.narg(states)::text[]))
  AND (sqlc.narg(disk_states)::text[] IS NULL OR device_status.health -> 'disk' ->> 'state' = ANY(sqlc.narg(disk_states)::text[]))
  AND (sqlc.narg(contacts)::text[] IS NULL
       OR paddock_device_contact(device.state, device_status.last_contact_at, device_status.presumed_lost_at, open_alert.kind, now()) = ANY(sqlc.narg(contacts)::text[]))
  -- security_updates=overdue (plan M7c amendment 2026-10-10): contacted, but no successful security run within the window.
  AND (sqlc.narg(security_overdue_window)::interval IS NULL OR (device_status.last_contact_at IS NOT NULL AND (
         device_status.login_state -> 'updates_security' IS NULL
         OR device_status.login_state -> 'updates_security' -> 'params' ->> 'result' IS DISTINCT FROM 'ok'
         OR (device_status.login_state -> 'updates_security' ->> 'occurred_at')::timestamptz < now() - sqlc.narg(security_overdue_window)::interval)))
  AND (sqlc.narg(device_group_id)::uuid IS NULL OR EXISTS (
        SELECT 1 FROM device_group_member m
        WHERE m.device_id = device.id AND m.device_group_id = sqlc.narg(device_group_id)::uuid))
  AND (sqlc.narg(owner_id)::uuid IS NULL OR EXISTS (
        SELECT 1 FROM device_owner o WHERE o.device_id = device.id AND o.user_id = sqlc.narg(owner_id)::uuid))
  AND (sqlc.narg(component_outdated)::boolean IS NULL
       OR (cardinality(device_status.components_outdated) > 0) = sqlc.narg(component_outdated)::boolean)
  AND (sqlc.narg(enrollment_methods)::text[] IS NULL OR enrollment_method = ANY(sqlc.narg(enrollment_methods)::text[]))
  AND (sqlc.narg(config_modes)::text[] IS NULL OR config_mode = ANY(sqlc.narg(config_modes)::text[]))
  AND (sqlc.narg(reboot_pending)::boolean IS NULL
       OR (device_status.reboot_pending_since IS NOT NULL) = sqlc.narg(reboot_pending)::boolean)
  -- config_secret_id (plan M22 decision 89a): the devices whose published bundle still names the secret.
  AND (sqlc.narg(config_secret_id)::uuid IS NULL OR EXISTS (
        SELECT 1 FROM device_published_secret_use u
        WHERE u.device_id = device.id AND device.state IN ('active', 'quarantined') AND u.secret_ids @> ARRAY[sqlc.narg(config_secret_id)::uuid]))
  -- ca_certificate_id (plan M22 decision 89): the devices whose published bundle still carries the CA certificate.
  AND (sqlc.narg(ca_certificate_id)::uuid IS NULL OR EXISTS (
        SELECT 1 FROM device_published_secret_use u
        WHERE u.device_id = device.id AND device.state IN ('active', 'quarantined') AND u.spec -> 'ca' ->> 'id' = CAST(sqlc.narg(ca_certificate_id)::uuid AS text)))
ORDER BY
  CASE WHEN @sort::text = 'hostname' THEN hostname END ASC,
  CASE WHEN @sort::text = '-hostname' THEN hostname END DESC,
  CASE WHEN @sort::text = 'last_contact_at' THEN last_contact_at END ASC,
  CASE WHEN @sort::text = '-last_contact_at' THEN last_contact_at END DESC,
  CASE WHEN @sort::text = 'enrolled_at' THEN enrolled_at END ASC,
  CASE WHEN @sort::text = '-enrolled_at' THEN enrolled_at END DESC,
  CASE WHEN @sort::text = 'state' THEN state END ASC,
  CASE WHEN @sort::text = '-state' THEN state END DESC,
  -- Devices without a pending restart sort last in both directions.
  CASE WHEN @sort::text = 'reboot_pending_since' THEN reboot_pending_since END ASC NULLS LAST,
  CASE WHEN @sort::text = '-reboot_pending_since' THEN reboot_pending_since END DESC NULLS LAST,
  device.id
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountDevices :one
SELECT count(*) FROM (
  SELECT 1 FROM device LEFT JOIN device_status ON device_status.device_id = device.id
  LEFT JOIN device_alert open_alert ON open_alert.device_id = device.id AND open_alert.cleared_at IS NULL
  LEFT JOIN device_inventory_ref inv ON inv.device_id = device.id
  WHERE (sqlc.narg(q_pattern)::text IS NULL
         OR hostname ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
         OR device.name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
         OR hardware_uuid ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
         OR inv.hardware_serial ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
         OR EXISTS (SELECT 1 FROM device_owner o JOIN app_user u ON u.id = o.user_id WHERE o.device_id = device.id
                    AND (u.username ILIKE sqlc.narg(q_pattern)::text ESCAPE '\' OR u.display_name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')))
    AND (sqlc.narg(states)::text[] IS NULL OR state = ANY(sqlc.narg(states)::text[]))
    AND (sqlc.narg(disk_states)::text[] IS NULL OR device_status.health -> 'disk' ->> 'state' = ANY(sqlc.narg(disk_states)::text[]))
    AND (sqlc.narg(contacts)::text[] IS NULL
         OR paddock_device_contact(device.state, device_status.last_contact_at, device_status.presumed_lost_at, open_alert.kind, now()) = ANY(sqlc.narg(contacts)::text[]))
    AND (sqlc.narg(security_overdue_window)::interval IS NULL OR (device_status.last_contact_at IS NOT NULL AND (
           device_status.login_state -> 'updates_security' IS NULL
           OR device_status.login_state -> 'updates_security' -> 'params' ->> 'result' IS DISTINCT FROM 'ok'
           OR (device_status.login_state -> 'updates_security' ->> 'occurred_at')::timestamptz < now() - sqlc.narg(security_overdue_window)::interval)))
    AND (sqlc.narg(device_group_id)::uuid IS NULL OR EXISTS (
          SELECT 1 FROM device_group_member m
          WHERE m.device_id = device.id AND m.device_group_id = sqlc.narg(device_group_id)::uuid))
    AND (sqlc.narg(owner_id)::uuid IS NULL OR EXISTS (
          SELECT 1 FROM device_owner o WHERE o.device_id = device.id AND o.user_id = sqlc.narg(owner_id)::uuid))
    AND (sqlc.narg(component_outdated)::boolean IS NULL
         OR (cardinality(device_status.components_outdated) > 0) = sqlc.narg(component_outdated)::boolean)
    AND (sqlc.narg(enrollment_methods)::text[] IS NULL OR enrollment_method = ANY(sqlc.narg(enrollment_methods)::text[]))
    AND (sqlc.narg(config_modes)::text[] IS NULL OR config_mode = ANY(sqlc.narg(config_modes)::text[]))
    AND (sqlc.narg(reboot_pending)::boolean IS NULL
         OR (device_status.reboot_pending_since IS NOT NULL) = sqlc.narg(reboot_pending)::boolean)
    AND (sqlc.narg(config_secret_id)::uuid IS NULL OR EXISTS (
          SELECT 1 FROM device_published_secret_use u
          WHERE u.device_id = device.id AND device.state IN ('active', 'quarantined') AND u.secret_ids @> ARRAY[sqlc.narg(config_secret_id)::uuid]))
    AND (sqlc.narg(ca_certificate_id)::uuid IS NULL OR EXISTS (
          SELECT 1 FROM device_published_secret_use u
          WHERE u.device_id = device.id AND device.state IN ('active', 'quarantined') AND u.spec -> 'ca' ->> 'id' = CAST(sqlc.narg(ca_certificate_id)::uuid AS text)))
  LIMIT @count_limit
) matching;

-- name: DeviceContact :one
SELECT paddock_device_contact(device.state, device_status.last_contact_at, device_status.presumed_lost_at, open_alert.kind, now())::text AS contact
FROM device LEFT JOIN device_status ON device_status.device_id = device.id
LEFT JOIN device_alert open_alert ON open_alert.device_id = device.id AND open_alert.cleared_at IS NULL
WHERE device.id = @id;

-- name: ListDeviceHostnames :many
-- The devices of the caller's organization among ids (RLS bounds it): the audit list resolves hostnames with it.
SELECT id, hostname FROM device WHERE id = ANY(@ids::uuid[]);

-- name: SetDeviceState :one
UPDATE device SET state = @state, state_changed_at = now()
WHERE id = @id AND state = @from_state
RETURNING *;

-- name: EnforceDevice :one
-- Ends report-only mode (plan M11 decision 42): the device's next bundle is enforced.
UPDATE device SET config_mode = 'enforce', config_mode_changed_at = now()
WHERE id = @id AND config_mode = 'report_only' RETURNING *;

-- name: SetDeviceName :one
-- The managed name of a device (plan M8h decision 4); NULL clears it.
UPDATE device SET name = sqlc.narg(name) WHERE id = @id RETURNING *;

-- name: UpdateReportedHostname :execrows
-- The hostname the device reports at check-in (plan M8h decision 9); unchanged values skip the row so the
-- device_cache_notify trigger does not fire.
UPDATE device SET hostname = @hostname WHERE id = @id AND hostname IS DISTINCT FROM @hostname;

-- name: InsertDeviceIdentityKey :exec
INSERT INTO device_identity_key (key_id, organization_id, device_id, public_key, key_protection, status)
VALUES (@key_id, @organization_id, @device_id, @public_key, @key_protection, 'active');

-- name: GetDeviceIdentityKey :one
SELECT * FROM device_identity_key WHERE key_id = @key_id;

-- name: ListDeviceIdentityKeys :many
SELECT * FROM device_identity_key WHERE device_id = @device_id ORDER BY created_at, key_id;

-- name: RevokeDeviceIdentityKeys :exec
UPDATE device_identity_key SET status = 'revoked' WHERE device_id = @device_id AND status = 'active';

-- name: ListDeviceGroupsOfDevice :many
SELECT g.id, g.name FROM device_group_member m JOIN device_group g ON g.id = m.device_group_id
WHERE m.device_id = @device_id
ORDER BY g.name, g.id;

-- name: ListDeviceGroupIDsOfDevice :many
SELECT device_group_id FROM device_group_member WHERE device_id = @device_id ORDER BY device_group_id;

-- name: InsertDeviceGroupMember :exec
INSERT INTO device_group_member (organization_id, device_group_id, device_id)
VALUES (@organization_id, @device_group_id, @device_id)
ON CONFLICT DO NOTHING;

-- name: DeleteDeviceGroupMember :exec
DELETE FROM device_group_member WHERE device_group_id = @device_group_id AND device_id = @device_id;

-- name: GetDeviceStatus :one
SELECT * FROM device_status WHERE device_id = @device_id;

-- name: GetLatestBundle :one
SELECT * FROM bundle WHERE device_id = @device_id ORDER BY version DESC LIMIT 1;

-- Worker cache sync: identity keys with the state of their device; the caller skips pending devices (plan M2a
-- decision 10). One page of at most @page_size keys after (@after_device, @after_key), keyset-paged by device ID (plan
-- M17 amendment r point 6). The device and its status are scalar subqueries on their primary keys, so no cached
-- generic plan can join them by the organization's rows: a plan built while the worker reconciled a small
-- organization and reused for one of 70 000 devices joined every key with every device (7.5 minutes, PDK-1071).
-- name: ListCachedDeviceKeysPage :many
-- last_seq restores the device's check-in counter together with its key (0 = never checked in).
SELECT k.key_id, k.public_key, k.status AS key_status, k.device_id,
       coalesce((SELECT d.state FROM device d WHERE d.id = k.device_id), 'pending')::text AS state,
       coalesce((SELECT s.last_seq FROM device_status s WHERE s.device_id = k.device_id), 0)::bigint AS last_seq
FROM device_identity_key k
WHERE (k.device_id, k.key_id) > (@after_device::uuid, @after_key::text)
ORDER BY k.device_id, k.key_id
LIMIT @page_size;

-- The identity keys of one device, as ListCachedDeviceKeysPage (a change notification).
-- name: ListCachedDeviceKeysOfDevice :many
SELECT k.key_id, k.public_key, k.status AS key_status, k.device_id,
       coalesce((SELECT d.state FROM device d WHERE d.id = k.device_id), 'pending')::text AS state,
       coalesce((SELECT s.last_seq FROM device_status s WHERE s.device_id = k.device_id), 0)::bigint AS last_seq
FROM device_identity_key k
WHERE k.device_id = @device_id
ORDER BY k.key_id;

-- Update now (plan M8d decisions 26 and 29).

-- name: SetAgentUpdateRequest :exec
UPDATE device SET agent_update_requested_version = @version, agent_update_requested_at = now() WHERE id = @id;

-- name: ClearAgentUpdateRequest :execrows
-- The device reported the outcome of the requested version.
UPDATE device SET agent_update_requested_version = NULL, agent_update_requested_at = NULL
WHERE id = @device_id AND agent_update_requested_version = @version;

-- name: ExpireAgentUpdateRequests :execrows
UPDATE device SET agent_update_requested_version = NULL, agent_update_requested_at = NULL
WHERE agent_update_requested_at < @before::timestamptz;

-- name: ListAgentUpdateRequests :many
SELECT id, agent_update_requested_version, agent_update_requested_at FROM device
WHERE agent_update_requested_at IS NOT NULL ORDER BY id;

-- The device token and the announced enrollment reset the agent reported (ADR 0057), for active devices only; an older
-- report never overwrites a newer one.
-- name: RecordFleetDeviceToken :exec
INSERT INTO device_fleet_binding (device_id, organization_id, pending_token, token_reported_at)
SELECT d.id, d.organization_id, @token::text, @reported_at::timestamptz FROM device d
WHERE d.id = @device_id AND d.state = 'active'
ON CONFLICT (device_id) DO UPDATE
  SET pending_token = EXCLUDED.pending_token, token_reported_at = EXCLUDED.token_reported_at
  WHERE device_fleet_binding.token_reported_at IS NULL
     OR device_fleet_binding.token_reported_at < EXCLUDED.token_reported_at;

-- name: RecordFleetEnrollmentReset :exec
INSERT INTO device_fleet_binding (device_id, organization_id, reset_announced_at)
SELECT d.id, d.organization_id, @reset_at::timestamptz FROM device d WHERE d.id = @device_id AND d.state = 'active'
ON CONFLICT (device_id) DO UPDATE SET reset_announced_at = EXCLUDED.reset_announced_at
  WHERE device_fleet_binding.reset_announced_at IS NULL
     OR device_fleet_binding.reset_announced_at < EXCLUDED.reset_announced_at;
