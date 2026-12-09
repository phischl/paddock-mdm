-- The live compliance view (GET /api/v1/compliance/current, plan M21 amendment 2026-12-09 a) computes the same
-- metrics as the snapshot in the api role, so the api role may run the count of active API tokens. It adds no
-- access: paddock_api already reads api_token under its tenant policy, and the function reads the organization
-- only from paddock.org_id. Forward-only: there is no Down migration.
-- +goose Up
GRANT EXECUTE ON FUNCTION paddock_compliance_active_api_tokens(integer) TO paddock_api;

-- +goose Down
