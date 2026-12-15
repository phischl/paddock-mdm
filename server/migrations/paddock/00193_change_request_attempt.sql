-- The marker of an approved change request whose change committed before its end was recorded (plan M21 amendment
-- 2026-12-15 a, P1; PDK-1291): attempt_action_id is the executing action's ID, written in the first transaction of an
-- operation with an identity provider step (RunExternal), so it commits exactly when that operation's change commits.
-- A request with a marker that did not end with the second transaction ends failed with result_code outcome_unknown,
-- never interrupted. Never cleared and not part of the API. No new grant: the API and worker roles hold UPDATE on
-- change_request. Forward-only: there is no Down migration.
-- +goose Up
ALTER TABLE change_request ADD COLUMN attempt_action_id uuid;

-- +goose Down
