-- Device hand-over (PDK-1171, plan M20 decisions 30 to 34).

-- name: InsertDeviceHandover :one
INSERT INTO device_handover (id, organization_id, device_id, previous_owners, new_owners, reason,
  moved_login_assignments, rotated_local_admin, rotated_vpn_keys, created_by, created_by_name)
VALUES (@id, @organization_id, @device_id, @previous_owners, @new_owners, @reason, @moved_login_assignments,
  @rotated_local_admin, @rotated_vpn_keys, @created_by, @created_by_name)
RETURNING *;

-- name: GetDeviceHandover :one
SELECT * FROM device_handover WHERE id = @id AND device_id = @device_id;

-- name: LockDeviceHandover :one
SELECT * FROM device_handover WHERE id = @id AND device_id = @device_id FOR UPDATE;

-- name: UpdateDeviceHandoverChecklist :one
UPDATE device_handover SET boot_pin_changed = @boot_pin_changed, previous_user_data_handled = @previous_user_data_handled
WHERE id = @id AND device_id = @device_id
RETURNING *;

-- name: ListDeviceHandovers :many
SELECT * FROM device_handover
WHERE device_id = @device_id
  AND (sqlc.narg(q_pattern)::text IS NULL
    OR reason ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
    OR created_by_name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
    OR EXISTS (
      SELECT 1 FROM jsonb_array_elements(previous_owners || new_owners) o
      WHERE o->>'username' ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'))
ORDER BY
  CASE WHEN @sort::text = 'created_at' THEN created_at END ASC,
  CASE WHEN @sort::text = '-created_at' THEN created_at END DESC,
  id
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountDeviceHandovers :one
SELECT count(*) FROM (
  SELECT 1 FROM device_handover
  WHERE device_id = @device_id
    AND (sqlc.narg(q_pattern)::text IS NULL
      OR reason ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
      OR created_by_name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
      OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(previous_owners || new_owners) o
        WHERE o->>'username' ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'))
  LIMIT @count_limit
) matching;

-- name: DeleteDeviceLoginAssignmentsOfUsers :exec
-- The direct login assignments of users on one device; group assignments stay.
DELETE FROM device_login_assignment
WHERE device_id = @device_id AND subject_type = 'user' AND subject_id = ANY(@user_ids::uuid[]);
