-- The organization index of inventory_policy_result gains passing and replaces inventory_policy_result_org_idx of 00149
-- (PDK-1122e; plan M5a amendment 2026-12-09 j, J-2.1, in its own migration as main's condition in the alpha.12
-- decisions §27 point 2 requires). With passing as its second column the attention view's baseline_failed branch reads
-- only the organization's failing results, and the deletion's lookups by organization (plan M17 amendment q) still use
-- its first column. An index led by organization_id alone would stay next to it as a trap without statistics, so it is
-- dropped once the new one is valid. Built and dropped concurrently, outside a transaction, so the table keeps serving
-- the inventory round's writes. A build that fails leaves an INVALID index and goose does not record the version; the
-- re-run drops that leftover and builds it again. A valid index of the new name never exists before this migration, so
-- its drop removes only a failed attempt. Forward-only: there is no Down migration.
-- +goose NO TRANSACTION
-- +goose Up
DROP INDEX CONCURRENTLY IF EXISTS inventory_policy_result_org_passing_idx;
CREATE INDEX CONCURRENTLY inventory_policy_result_org_passing_idx
  ON inventory_policy_result (organization_id, passing);
DROP INDEX CONCURRENTLY IF EXISTS inventory_policy_result_org_idx;

-- +goose Down
