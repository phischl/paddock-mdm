-- Reboot policy (PDK-1165, plan M20 decision 1, ADR 0058). Without a settings row the mode is off.

-- name: GetRebootSettings :one
SELECT * FROM organization_reboot_settings;

-- name: UpsertRebootSettings :one
INSERT INTO organization_reboot_settings (organization_id, mode, notify_after_days, deadline_days, max_deferrals,
  deferral_hours, updated_at, updated_by)
VALUES (@organization_id, @mode, @notify_after_days, @deadline_days, @max_deferrals, @deferral_hours, now(),
  sqlc.narg(updated_by))
ON CONFLICT (organization_id) DO UPDATE
SET mode = excluded.mode, notify_after_days = excluded.notify_after_days, deadline_days = excluded.deadline_days,
    max_deferrals = excluded.max_deferrals, deferral_hours = excluded.deferral_hours, updated_at = excluded.updated_at,
    updated_by = excluded.updated_by
RETURNING *;

-- name: GetDeviceGroupRebootPolicy :one
SELECT * FROM device_group_reboot_policy WHERE device_group_id = @device_group_id;

-- name: UpsertDeviceGroupRebootPolicy :one
INSERT INTO device_group_reboot_policy (organization_id, device_group_id, mode, notify_after_days, deadline_days,
  max_deferrals, deferral_hours, updated_at, updated_by)
VALUES (@organization_id, @device_group_id, @mode, @notify_after_days, @deadline_days, @max_deferrals, @deferral_hours,
  now(), sqlc.narg(updated_by))
ON CONFLICT (device_group_id) DO UPDATE
SET mode = excluded.mode, notify_after_days = excluded.notify_after_days, deadline_days = excluded.deadline_days,
    max_deferrals = excluded.max_deferrals, deferral_hours = excluded.deferral_hours, updated_at = excluded.updated_at,
    updated_by = excluded.updated_by
RETURNING *;

-- name: DeleteDeviceGroupRebootPolicy :execrows
DELETE FROM device_group_reboot_policy WHERE device_group_id = @device_group_id;

-- name: ListAllDeviceGroupRebootPolicies :many
-- Every override of the organization (compiler), in a stable order.
SELECT * FROM device_group_reboot_policy ORDER BY device_group_id;
