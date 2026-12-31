-- GNOME desktop policy (PDK-1189, plan M22 decisions 36 to 38, ADR 0062). Without a row the policy is off.

-- name: GetDesktopPolicy :one
SELECT * FROM organization_desktop_policy;

-- name: UpsertDesktopPolicy :one
INSERT INTO organization_desktop_policy (organization_id, enabled, idle_lock_minutes, lock_on_suspend,
  hide_lock_screen_notifications, disable_automount, removable_media_read_only, disable_location, disable_telemetry,
  hide_user_list, updated_at, updated_by)
VALUES (@organization_id, @enabled, sqlc.narg(idle_lock_minutes), @lock_on_suspend, @hide_lock_screen_notifications,
  @disable_automount, @removable_media_read_only, @disable_location, @disable_telemetry, @hide_user_list, now(),
  sqlc.narg(updated_by))
ON CONFLICT (organization_id) DO UPDATE
SET enabled = excluded.enabled, idle_lock_minutes = excluded.idle_lock_minutes,
    lock_on_suspend = excluded.lock_on_suspend, hide_lock_screen_notifications = excluded.hide_lock_screen_notifications,
    disable_automount = excluded.disable_automount, removable_media_read_only = excluded.removable_media_read_only,
    disable_location = excluded.disable_location, disable_telemetry = excluded.disable_telemetry,
    hide_user_list = excluded.hide_user_list, updated_at = excluded.updated_at, updated_by = excluded.updated_by
RETURNING *;

-- name: GetDeviceGroupDesktopPolicy :one
SELECT * FROM device_group_desktop_policy WHERE device_group_id = @device_group_id;

-- name: UpsertDeviceGroupDesktopPolicy :one
INSERT INTO device_group_desktop_policy (organization_id, device_group_id, enabled, idle_lock_minutes, lock_on_suspend,
  hide_lock_screen_notifications, disable_automount, removable_media_read_only, disable_location, disable_telemetry,
  hide_user_list, updated_at, updated_by)
VALUES (@organization_id, @device_group_id, @enabled, sqlc.narg(idle_lock_minutes), @lock_on_suspend,
  @hide_lock_screen_notifications, @disable_automount, @removable_media_read_only, @disable_location,
  @disable_telemetry, @hide_user_list, now(), sqlc.narg(updated_by))
ON CONFLICT (device_group_id) DO UPDATE
SET enabled = excluded.enabled, idle_lock_minutes = excluded.idle_lock_minutes,
    lock_on_suspend = excluded.lock_on_suspend, hide_lock_screen_notifications = excluded.hide_lock_screen_notifications,
    disable_automount = excluded.disable_automount, removable_media_read_only = excluded.removable_media_read_only,
    disable_location = excluded.disable_location, disable_telemetry = excluded.disable_telemetry,
    hide_user_list = excluded.hide_user_list, updated_at = excluded.updated_at, updated_by = excluded.updated_by
RETURNING *;

-- name: DeleteDeviceGroupDesktopPolicy :execrows
DELETE FROM device_group_desktop_policy WHERE device_group_id = @device_group_id;

-- name: ListAllDeviceGroupDesktopPolicies :many
-- Every override of the organization (compiler), in a stable order.
SELECT * FROM device_group_desktop_policy ORDER BY device_group_id;
