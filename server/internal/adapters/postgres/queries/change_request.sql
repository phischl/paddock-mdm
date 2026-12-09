-- Four-eyes approval (plan M21 decisions 22 to 32, ADR 0061). The tenant policies limit every statement to the
-- organization of the transaction.

-- name: GetFourEyesEnabled :one
SELECT COALESCE((SELECT four_eyes_enabled FROM organization_approval_settings), false)::boolean AS enabled;

-- name: LockSettings :exec
-- Serializes the writers of one settings row of the transaction's organization (named by @name), also before the row
-- exists: an approved change request re-checks its fingerprint under this lock, so a second approval of the same
-- settings fails as stale instead of overwriting the first (plan M21 decision 28).
SELECT pg_advisory_xact_lock(hashtextextended('settings:' || @name::text || ':' || current_setting('paddock.org_id'), 0));

-- name: GetApprovalSettings :one
SELECT * FROM organization_approval_settings;

-- name: UpsertApprovalSettings :one
INSERT INTO organization_approval_settings (organization_id, four_eyes_enabled, updated_at, updated_by)
VALUES (@organization_id, @four_eyes_enabled, now(), sqlc.narg(updated_by))
ON CONFLICT (organization_id) DO UPDATE
SET four_eyes_enabled = excluded.four_eyes_enabled, updated_at = excluded.updated_at, updated_by = excluded.updated_by
RETURNING *;

-- name: InsertChangeRequest :one
INSERT INTO change_request (id, organization_id, operation, path_params, body, fingerprint, reason, change_ref, state,
  requested_by, requested_by_name, expires_at)
VALUES (@id, @organization_id, @operation, @path_params, @body, @fingerprint, @reason, sqlc.narg(change_ref), 'requested',
  @requested_by, @requested_by_name, @expires_at)
RETURNING *;

-- name: GetChangeRequest :one
SELECT * FROM change_request WHERE id = @id;

-- name: GetChangeRequestForUpdate :one
SELECT * FROM change_request WHERE id = @id FOR UPDATE;

-- name: ListChangeRequests :many
SELECT * FROM change_request
WHERE (sqlc.narg(q_pattern)::text IS NULL
       OR reason ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
       OR requested_by_name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
  AND (sqlc.narg(states)::text[] IS NULL OR state = ANY(sqlc.narg(states)::text[]))
  AND (sqlc.narg(operations)::text[] IS NULL OR operation = ANY(sqlc.narg(operations)::text[]))
  AND (sqlc.narg(requested_by)::uuid IS NULL OR requested_by = sqlc.narg(requested_by)::uuid)
  AND (sqlc.narg(waiting_for_me)::boolean IS NULL
       OR (@caller_can_approve::boolean AND state = 'requested' AND decided_by IS NULL
           AND expires_at > @now::timestamptz AND requested_by <> @caller::uuid) = sqlc.narg(waiting_for_me)::boolean)
ORDER BY
  CASE WHEN @sort::text = 'requested_at' THEN requested_at END ASC,
  CASE WHEN @sort::text = '-requested_at' THEN requested_at END DESC,
  id
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountChangeRequests :one
SELECT count(*) FROM (
  SELECT 1 FROM change_request
  WHERE (sqlc.narg(q_pattern)::text IS NULL
         OR reason ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
         OR requested_by_name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
    AND (sqlc.narg(states)::text[] IS NULL OR state = ANY(sqlc.narg(states)::text[]))
    AND (sqlc.narg(operations)::text[] IS NULL OR operation = ANY(sqlc.narg(operations)::text[]))
    AND (sqlc.narg(requested_by)::uuid IS NULL OR requested_by = sqlc.narg(requested_by)::uuid)
    AND (sqlc.narg(waiting_for_me)::boolean IS NULL
         OR (@caller_can_approve::boolean AND state = 'requested' AND decided_by IS NULL
             AND expires_at > @now::timestamptz AND requested_by <> @caller::uuid) = sqlc.narg(waiting_for_me)::boolean)
  LIMIT @count_limit
) c;

-- name: ClaimChangeRequestApproval :one
-- The approver claims an open request before it is executed; the state stays requested until FinishChangeRequest, so a
-- second approval or a reject in between finds it decided.
UPDATE change_request SET decided_by = @decided_by, decided_by_name = @decided_by_name, decided_at = @decided_at
WHERE id = @id AND state = 'requested' AND decided_by IS NULL
RETURNING *;

-- name: FinishChangeRequest :one
UPDATE change_request SET state = @state, result_code = sqlc.narg(result_code), executed_event_id = sqlc.narg(executed_event_id)
WHERE id = @id AND state = 'requested' AND decided_by IS NOT NULL
RETURNING *;

-- name: CloseChangeRequest :one
-- Reject or cancel of an open request nobody approved yet.
UPDATE change_request SET state = @state, decided_by = @decided_by, decided_by_name = @decided_by_name,
  decided_at = @decided_at, decision_reason = sqlc.narg(decision_reason)
WHERE id = @id AND state = 'requested' AND decided_by IS NULL
RETURNING *;

-- name: ListChangeRequestsToExpire :many
-- Unclaimed requests past expires_at, and claimed ones whose execution did not finish before claimed_before (the server
-- stopped in between), oldest first.
SELECT * FROM change_request
WHERE state = 'requested'
  AND ((decided_by IS NULL AND expires_at <= @now::timestamptz) OR (decided_by IS NOT NULL AND decided_at < @claimed_before::timestamptz))
ORDER BY expires_at, id
LIMIT @max_rows;

-- name: ExpireChangeRequest :one
-- An unclaimed request expires. A claimed one was interrupted; it fails with result_code interrupted and keeps the
-- approver's decided_at. A gated change ends its request in the executing transaction, so its change did not commit,
-- except for an operation with an identity provider step (RunExternal): its first transaction commits before the
-- request ends, so its change may be in effect (PDK-1180 review 1 finding L2, open for an architect decision).
UPDATE change_request SET
  state = CASE WHEN decided_by IS NULL THEN 'expired' ELSE 'failed' END,
  result_code = CASE WHEN decided_by IS NULL THEN result_code ELSE @interrupted::text END,
  decided_at = CASE WHEN decided_by IS NULL THEN @now::timestamptz ELSE decided_at END
WHERE id = @id AND state = 'requested'
  AND ((decided_by IS NULL AND expires_at <= @now::timestamptz) OR (decided_by IS NOT NULL AND decided_at < @claimed_before::timestamptz))
RETURNING *;

-- name: HasExpiredChangeRequests :one
SELECT EXISTS (SELECT 1 FROM change_request WHERE state <> 'requested' AND decided_at < @cutoff::timestamptz);

-- name: DeleteExpiredChangeRequests :execrows
-- One batch of requests decided before the cutoff (plan M21 decision 32); the retention round runs each batch in its
-- own transaction until one deletes fewer than 1 000 rows.
DELETE FROM change_request WHERE id IN (
  SELECT id FROM change_request WHERE state <> 'requested' AND decided_at < @cutoff::timestamptz LIMIT 1000
);
