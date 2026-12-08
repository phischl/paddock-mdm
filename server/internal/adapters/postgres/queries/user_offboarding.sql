-- User offboarding (plan M20 decisions 23–28, ADR 0059 decision 1).

-- name: InsertUserOffboarding :one
INSERT INTO user_offboarding (id, organization_id, user_id, username, reason, state, steps, requested_by,
                              requested_by_name, correlation_id)
VALUES (@id, @organization_id, @user_id, @username, @reason, 'running', @steps, @requested_by, @requested_by_name,
        @correlation_id)
RETURNING *;

-- name: GetUserOffboarding :one
SELECT * FROM user_offboarding WHERE id = @id;

-- name: LockUserOffboarding :one
SELECT * FROM user_offboarding WHERE id = @id FOR UPDATE;

-- name: SetUserOffboardingSteps :execrows
-- The steps of a run, written only while that run is the current one (plan M20 decision 24): no row changes once the
-- worker closed the run or a retry started a new one.
UPDATE user_offboarding SET steps = @steps
WHERE id = @id AND state = 'running' AND run_started_at = @run_started_at;

-- name: FinishUserOffboarding :many
-- The final state of a run, under the same condition as SetUserOffboardingSteps; no row means the run was closed.
UPDATE user_offboarding SET state = @state, steps = @steps, finished_at = now()
WHERE id = @id AND state = 'running' AND run_started_at = @run_started_at
RETURNING *;

-- name: RestartUserOffboarding :one
UPDATE user_offboarding SET state = 'running', steps = @steps, finished_at = NULL, run_started_at = now()
WHERE id = @id AND state <> 'running'
RETURNING *;

-- name: ListInterruptedUserOffboardings :many
-- The runs the worker closes (plan M20 decision 28a).
SELECT id, username, correlation_id FROM user_offboarding WHERE state = 'running' AND run_started_at < @cutoff::timestamptz ORDER BY id;

-- name: LockInterruptedUserOffboarding :many
SELECT * FROM user_offboarding WHERE id = @id AND state = 'running' AND run_started_at < @cutoff::timestamptz FOR UPDATE;

-- name: ListUserOffboardings :many
SELECT * FROM user_offboarding
WHERE (sqlc.narg(q_pattern)::text IS NULL OR username ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
  AND (sqlc.narg(states)::text[] IS NULL OR state = ANY(sqlc.narg(states)::text[]))
  AND (sqlc.narg(user_id)::uuid IS NULL OR user_id = sqlc.narg(user_id)::uuid)
ORDER BY
  CASE WHEN @sort::text = 'created_at' THEN created_at END ASC,
  CASE WHEN @sort::text = '-created_at' THEN created_at END DESC,
  id
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountUserOffboardings :one
SELECT count(*) FROM (
  SELECT 1 FROM user_offboarding
  WHERE (sqlc.narg(q_pattern)::text IS NULL OR username ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
    AND (sqlc.narg(states)::text[] IS NULL OR state = ANY(sqlc.narg(states)::text[]))
    AND (sqlc.narg(user_id)::uuid IS NULL OR user_id = sqlc.narg(user_id)::uuid)
  LIMIT @count_limit
) matching;

-- name: HasExpiredUserOffboardings :one
SELECT EXISTS (SELECT 1 FROM user_offboarding WHERE finished_at < @cutoff::timestamptz);

-- name: DeleteExpiredUserOffboardings :execrows
-- One batch of records finished before the cutoff (plan M20 decision 28); the retention round runs each batch in its
-- own transaction until one deletes fewer than 1 000 rows.
DELETE FROM user_offboarding WHERE id IN (
  SELECT id FROM user_offboarding WHERE finished_at < @cutoff::timestamptz LIMIT 1000
);

-- What is attached to a user (the offboarding plan and its steps).

-- name: ListOwnedDevicesOfUser :many
SELECT d.id, d.hostname, d.state FROM device_owner o JOIN device d ON d.id = o.device_id
WHERE o.user_id = @user_id
ORDER BY d.hostname, d.id
LIMIT @max_rows;

-- name: CountOwnedDevicesOfUser :one
SELECT count(*) FROM device_owner WHERE user_id = @user_id;

-- name: CountDevicesSeenWithUser :one
SELECT count(*) FROM device_user_seen WHERE lower(username) = lower(@username::text) AND last_seen_at >= @since::timestamptz;

-- name: ListRotationDevicesOfUser :many
-- The active devices a user owns or was seen on since @since, in ID order; the caller reads one more than its limit
-- to know whether devices were left out.
SELECT d.id FROM device d
WHERE d.state = 'active'
  AND (EXISTS (SELECT 1 FROM device_owner o WHERE o.device_id = d.id AND o.user_id = @user_id)
       OR EXISTS (SELECT 1 FROM device_user_seen s WHERE s.device_id = d.id AND lower(s.username) = lower(@username::text)
                  AND s.last_seen_at >= @since::timestamptz))
ORDER BY d.id
LIMIT @max_rows;

-- name: CountRotationDevicesOfUser :one
SELECT count(*) FROM device d
WHERE d.state = 'active'
  AND (EXISTS (SELECT 1 FROM device_owner o WHERE o.device_id = d.id AND o.user_id = @user_id)
       OR EXISTS (SELECT 1 FROM device_user_seen s WHERE s.device_id = d.id AND lower(s.username) = lower(@username::text)
                  AND s.last_seen_at >= @since::timestamptz));

-- name: ListLoginAssignmentDevicesOfUser :many
SELECT device_id FROM device_login_assignment WHERE subject_type = 'user' AND subject_id = @user_id ORDER BY device_id;

-- name: ListProfileAssignmentsOfUser :many
SELECT id FROM profile_assignment WHERE subject_type = 'user' AND subject_id = @user_id ORDER BY id;

-- name: ListRolesOfIdentity :many
SELECT role FROM organization_role_member WHERE authentik_pk = @authentik_pk ORDER BY role;

-- name: ListAdminAccountsByUsername :many
SELECT * FROM admin_account WHERE lower(username) = lower(@username::text) ORDER BY id;

-- name: ListLiveApiTokensOfCreators :many
SELECT id FROM api_token
WHERE created_by = ANY(@creators::uuid[]) AND revoked_at IS NULL AND expires_at > now()
ORDER BY id;
